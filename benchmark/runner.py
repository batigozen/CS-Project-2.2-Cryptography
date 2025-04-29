# runner.py
import random
import time

from algorithms.aes_gcm import AESGCM
from algorithms.double_ratchet import DoubleRatchet
from algorithms.hybrid import HybridEncryption
from algorithms.treekem import TreeKEM
from benchmark.logger import DataLogger


class EncryptionManager:
    def __init__(self, algorithm="AES-GCM"):
        self.mainAlgorithm = algorithm
        self.active_groups = {}

        if algorithm == "AES-GCM":
            self.engine_class = AESGCM
        elif algorithm == "DoubleRatchet":
            self.engine_class = DoubleRatchet
        elif algorithm == "TreeKEM":
            self.engine_class = TreeKEM
        elif algorithm == "Hybrid":
            self.engine_class = HybridEncryption
        else:
            raise ValueError("Unsupported encryption algorithm")

    # ------------------------------------------------------------
    #  run_test  (random message bytes)
    # ------------------------------------------------------------
    def run_test(self, group_size, message_size):
        engine = self.initialize_group(group_size)

        key = bytes(random.getrandbits(8) for _ in range(32))       # AES-256 for AES-GCM / DR
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        total_enc_time = total_dec_time = total_overhead = 0

        for _ in range(group_size):

            # ------------- Hybrid (new API) ----------------------
            if self.mainAlgorithm == "Hybrid":
                ciphertext, iv, enc_keys, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(enc_keys, iv, ciphertext, user_id="user_0")

                overhead = (
                    len(ciphertext) + len(iv) + sum(len(b) for b in enc_keys) - len(plaintext)
                )

            # ------------- TreeKEM --------------------------------
            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key_blob, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(key_blob, iv, ciphertext)
                engine.print_tree()

                overhead = len(ciphertext) + len(iv) - len(plaintext)

            # ------------- Double Ratchet ------------------------
            elif self.mainAlgorithm == "DoubleRatchet":
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, key)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, key)

                overhead = len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            # ------------- AES-GCM --------------------------------
            else:  # AES-GCM
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, key)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, key)

                overhead = len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            # accumulate
            total_enc_time += enc_time
            total_dec_time += dec_time
            total_overhead += overhead

        # averages
        avg_enc = total_enc_time / group_size
        avg_dec = total_dec_time / group_size
        avg_ovh = total_overhead / group_size

        DataLogger.log_result(engine.name, group_size, message_size, avg_enc, avg_dec, avg_ovh)

    # ------------------------------------------------------------
    #  run_test2  (user-supplied message string)
    # ------------------------------------------------------------
    def run_test2(self, group_size, message_size, message):
        engine = self.initialize_group(group_size)
        key = bytes(random.getrandbits(8) for _ in range(32))

        total_enc_time = total_dec_time = total_overhead = 0
        plaintext = message.encode()

        for _ in range(group_size):

            if self.mainAlgorithm == "Hybrid":
                ciphertext, iv, enc_keys, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(enc_keys, iv, ciphertext, user_id="user_0")
                overhead = (
                    len(ciphertext) + len(iv) + sum(len(b) for b in enc_keys) - len(plaintext)
                )

            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key_blob, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(key_blob, iv, ciphertext)
                overhead = len(ciphertext) + len(iv) - len(plaintext)

            elif self.mainAlgorithm == "DoubleRatchet":
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, key)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, key)
                overhead = len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            else:  # AES-GCM
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, key)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, key)
                overhead = len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            total_enc_time += enc_time
            total_dec_time += dec_time
            total_overhead += overhead

        avg_enc = total_enc_time / group_size
        avg_dec = total_dec_time / group_size
        avg_ovh = total_overhead / group_size

        DataLogger.log_result(engine.name, group_size, message_size, avg_enc, avg_dec, avg_ovh)
        return avg_enc, avg_dec, avg_ovh

    # ------------------------------------------------------------
    #  helper: create / cache engine per group size
    # ------------------------------------------------------------
    def initialize_group(self, group_size):
        if group_size not in self.active_groups:
            self.active_groups[group_size] = self.engine_class()   # Hybrid needs no arg now
        return self.active_groups[group_size]

    # ------------------------------------------------------------
    #  group membership helpers (TreeKEM / DR only at the moment)
    # ------------------------------------------------------------
    def add_user(self, group_size):
        if group_size not in self.active_groups:
            self.initialize_group(group_size)

        engine = self.active_groups[group_size]
        start = time.time()

        if self.mainAlgorithm == "TreeKEM":
            engine.update_group(group_size, group_size + 1)
            engine.print_tree()
        elif self.mainAlgorithm == "DoubleRatchet":
            engine.update_group(group_size, group_size + 1)

        elapsed = (time.time() - start) * 1000
        DataLogger.log_rekey_time(self.mainAlgorithm, group_size, elapsed, "add")
        return elapsed

    def remove_user(self, group_size):
        if group_size <= 2:
            return 0

        if group_size not in self.active_groups:
            self.initialize_group(group_size)

        engine = self.active_groups[group_size]
        new_size = group_size - 1
        start = time.time()

        if self.mainAlgorithm == "TreeKEM":
            engine.update_group(group_size, new_size)
            engine.print_tree()
        elif self.mainAlgorithm == "DoubleRatchet":
            engine.update_group(group_size, new_size)

        elapsed = (time.time() - start) * 1000
        DataLogger.log_rekey_time(self.mainAlgorithm, group_size, elapsed, "remove")
        return elapsed
