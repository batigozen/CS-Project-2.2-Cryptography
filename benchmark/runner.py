# benchmark/runner.py
import random
import time

from algorithms.aes_gcm import AESGCM
from algorithms.double_ratchet import DoubleRatchet
from algorithms.hybrid import HybridEncryption
from algorithms.treekem import TreeKEM
from benchmark.logger import DataLogger


class EncryptionManager:
    """Unified wrapper so Dash can benchmark / chat with any algorithm."""
    def __init__(self, algorithm: str):
        self.mainAlgorithm = algorithm
        self._active_groups = {}

        self.engine_class = {
            "AES-GCM": AESGCM,
            "DoubleRatchet": DoubleRatchet,
            "TreeKEM": TreeKEM,
            "Hybrid": HybridEncryption,
        }[algorithm]

    # ------------------------------------------------------------------ #
    # helpers
    def _ensure_group(self, size: int):
        if size in self._active_groups:
            return self._active_groups[size]

        if self.mainAlgorithm == "Hybrid":
            eng = HybridEncryption(group_size=size)
        elif self.mainAlgorithm == "TreeKEM":
            eng = TreeKEM(tree_height=3)
        elif self.mainAlgorithm == "DoubleRatchet":
            eng = DoubleRatchet()
            eng.initial_key_agreement(list(range(size)))
        else:  # AES-GCM
            eng = AESGCM()

        self._active_groups[size] = eng
        return eng

    # ------------------------------------------------------------------ #
    # test runners
    def run_test(
        self,
        group_size: int,
        message_size: int,
        message: str = "",
        sender_id: int = 0,
    ):
        """Benchmark one shot (used by dashboard ‘Simulate’ button)."""
        engine = self._ensure_group(group_size)
        plaintext = (
            bytes(random.getrandbits(8) for _ in range(message_size))
            if not message
            else message.encode()
        )

        key_material = bytes(random.getrandbits(8) for _ in range(32))

        tot_enc = tot_dec = tot_ovh = 0

        for receiver_id in range(group_size):
            if receiver_id == sender_id:
                continue

            if self.mainAlgorithm == "Hybrid":
                ct, iv, enc_keys, enc_t = engine.encrypt(plaintext)
                _, dec_t = engine.decrypt(enc_keys, iv, ct, receiver_id)

                overhead = len(ct) + len(iv) + sum(len(k) for k in enc_keys.values()) - len(
                    plaintext
                )

            elif self.mainAlgorithm == "TreeKEM":
                ct, iv, enc_key, enc_t = engine.encrypt(plaintext)
                _, dec_t = engine.decrypt(enc_key, iv, ct)

                overhead = len(ct) + len(iv) - len(plaintext)

            elif self.mainAlgorithm == "DoubleRatchet":
                n, ct, tag, enc_t = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_t = engine.decrypt(n, ct, tag, receiver_id, sender_id)

                overhead = len(ct) + len(tag) + len(n) - len(plaintext)

            else:  # AES-GCM
                n, ct, tag, enc_t = engine.encrypt(plaintext, key_material)
                _, dec_t = engine.decrypt(n, ct, tag, key_material)

                overhead = len(ct) + len(tag) + len(n) - len(plaintext)

            tot_enc += enc_t
            tot_dec += dec_t
            tot_ovh += overhead

        avg_enc = tot_enc / (group_size - 1)
        avg_dec = tot_dec / (group_size - 1)
        avg_ovh = tot_ovh / (group_size - 1)

        DataLogger.log_result(
            engine.name, group_size, message_size, avg_enc, avg_dec, avg_ovh
        )

        return avg_enc, avg_dec, avg_ovh

    def run_test2(
        self,
        group_size: int,
        message_size: int,
        message: str,
        sender_id: int = 0,  # ← Dash’s chat pane passes this
    ):
        """Thin wrapper used by chat-simulation; just delegates to run_test()."""
        return self.run_test(group_size, message_size, message, sender_id)

    # ------------------------------------------------------------------ #
    # group-size changes (add / remove user)
    def add_user(self, current_size: int):
        new_size = current_size + 1
        eng = self._ensure_group(current_size)

        start = time.time()
        if self.mainAlgorithm in ("TreeKEM", "DoubleRatchet"):
            eng.update_group(current_size, new_size)
        elapsed = (time.time() - start) * 1000

        self._active_groups[new_size] = eng
        self._active_groups.pop(current_size, None)

        DataLogger.log_rekey_time(self.mainAlgorithm, current_size, elapsed, "add")
        return elapsed

    def remove_user(self, current_size: int):
        if current_size <= 2:
            return 0
        new_size = current_size - 1
        eng = self._active_groups.get(current_size) or self._ensure_group(current_size)

        start = time.time()
        if self.mainAlgorithm in ("TreeKEM", "DoubleRatchet"):
            eng.update_group(current_size, new_size)
        elapsed = (time.time() - start) * 1000

        self._active_groups[new_size] = eng
        self._active_groups.pop(current_size, None)

        DataLogger.log_rekey_time(self.mainAlgorithm, current_size, elapsed, "remove")
        return elapsed