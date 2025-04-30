# benchmark/runner.py
import random
import time

from algorithms.aes_gcm import AESGCM
from algorithms.double_ratchet import DoubleRatchet
from algorithms.hybrid import HybridEncryption
from algorithms.treekem import TreeKEM
from benchmark.logger import DataLogger


class EncryptionManager:
    """
    A thin wrapper that instantiates the right crypto-engine for each
    group size and routes all benchmark calls through a unified API.
    """

    def __init__(self, algorithm: str = "AES-GCM"):
        self.mainAlgorithm = algorithm
        self.active_groups: dict[int, object] = {}

        if algorithm == "AES-GCM":
            self.engine_class = AESGCM
        elif algorithm == "DoubleRatchet":
            self.engine_class = DoubleRatchet
        elif algorithm == "TreeKEM":
            self.engine_class = TreeKEM
        elif algorithm == "Hybrid":
            self.engine_class = HybridEncryption
        else:
            raise ValueError(f"Unsupported encryption algorithm: {algorithm}")

    # ------------------------------------------------------------------ #
    # public benchmark helpers
    # ------------------------------------------------------------------ #
    def run_test(self, group_size: int, message_size: int) -> None:
        engine = self.initialize_group(group_size)

        key = bytes(random.getrandbits(8) for _ in range(32))          # AES-256 key
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        total_enc_time = total_dec_time = total_overhead = 0.0

        for idx in range(group_size):
            user_id = f"user_{idx}"

            if self.mainAlgorithm == "Hybrid":
                # Encrypt for the current user
                ciph, iv, k_sess, enc = engine.encrypt(plaintext, user_id)
                _, dec = engine.decrypt(k_sess, iv, ciph, user_id)

            elif self.mainAlgorithm == "TreeKEM":
                ciph, iv, k_sess, enc = engine.encrypt(plaintext)
                _, dec = engine.decrypt(k_sess, iv, ciph)

            elif self.mainAlgorithm == "DoubleRatchet":
                nonce, ciph, tag, enc = engine.encrypt(plaintext, key)
                _, dec = engine.decrypt(nonce, ciph, tag, key)

            else:  # AES-GCM
                nonce, ciph, tag, enc = engine.encrypt(plaintext, key)
                _, dec = engine.decrypt(nonce, ciph, tag, key)

            total_enc_time += enc
            total_dec_time += dec
            total_overhead += len(ciph) - len(plaintext)

        DataLogger.log_result(
            engine.name,
            group_size,
            message_size,
            total_enc_time / group_size,
            total_dec_time / group_size,
            total_overhead / group_size,
        )

    def run_test2(self, group_size: int, message_size: int, message: str):
        engine = self.initialize_group(group_size)
        key = bytes(random.getrandbits(8) for _ in range(32))
        plaintext = message.encode()

        total_enc_time = total_dec_time = total_overhead = 0.0

        for idx in range(group_size):
            user_id = f"user_{idx}"

            if self.mainAlgorithm == "Hybrid":
                ciph, iv, k_sess, enc = engine.encrypt(plaintext, user_id)
                _, dec = engine.decrypt(k_sess, iv, ciph, user_id)
                total_overhead += len(ciph) + len(iv) + len(k_sess) - len(plaintext)

            elif self.mainAlgorithm == "TreeKEM":
                ciph, iv, k_sess, enc = engine.encrypt(plaintext)
                _, dec = engine.decrypt(k_sess, iv, ciph)
                total_overhead += len(ciph) + len(iv) - len(plaintext)

            else:  # AES-GCM / DoubleRatchet
                nonce, ciph, tag, enc = engine.encrypt(plaintext, key)
                _, dec = engine.decrypt(nonce, ciph, tag, key)
                total_overhead += len(ciph) + len(tag) + len(nonce) - len(plaintext)

            total_enc_time += enc
            total_dec_time += dec

        avg_enc = total_enc_time / group_size
        avg_dec = total_dec_time / group_size
        avg_oh  = total_overhead / group_size

        DataLogger.log_result(engine.name, group_size, message_size, avg_enc, avg_dec, avg_oh)
        return avg_enc, avg_dec, avg_oh

    # ------------------------------------------------------------------ #
    # group-management helpers
    # ------------------------------------------------------------------ #
    def initialize_group(self, group_size: int):
        """
        Instantiate the crypto engine for a given group (or reuse an
        existing one).  HybridEncryption no longer needs extra kwargs.
        """
        if group_size not in self.active_groups:
            self.active_groups[group_size] = self.engine_class()
        return self.active_groups[group_size]

    def add_user(self, group_size: int):
        """
        Benchmark re-keying when a user joins the group.
        """
        if group_size not in self.active_groups:
            self.initialize_group(group_size)

        engine = self.active_groups[group_size]
        start   = time.perf_counter()

        if self.mainAlgorithm == "TreeKEM":
            engine.update_group(group_size, group_size + 1)
        elif self.mainAlgorithm in ("DoubleRatchet", "Hybrid"):
            engine.update_group(group_size, group_size + 1)

        elapsed = (time.perf_counter() - start) * 1000
        DataLogger.log_rekey_time(self.mainAlgorithm, group_size, elapsed, "add")
        return elapsed

    def remove_user(self, group_size: int):
        """
        Benchmark re-keying when a user leaves the group.
        """
        if group_size not in self.active_groups or group_size <= 2:
            return 0.0

        engine   = self.active_groups[group_size]
        new_size = group_size - 1
        start    = time.perf_counter()

        if self.mainAlgorithm == "TreeKEM":
            engine.update_group(group_size, new_size)
        elif self.mainAlgorithm in ("DoubleRatchet", "Hybrid"):
            engine.update_group(group_size, new_size)

        elapsed = (time.perf_counter() - start) * 1000
        DataLogger.log_rekey_time(self.mainAlgorithm, group_size, elapsed, "remove")
        return elapsed
