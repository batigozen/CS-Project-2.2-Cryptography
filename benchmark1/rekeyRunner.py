import random
import time
import psutil

from algorithms.aes_gcm import AESGCM
from algorithms.ratchet_tree import Ratchet
from algorithms.hybrid import HybridEncryption
from algorithms.double_ratchet import DoubleRatchet

from algorithms.treekem import TreeKEM
from benchmark1.logger import DataLogger


class RekeyManager:
    #_active_groups = {}

    def __init__(self, algorithm="AES-GCM"):
        self._active_groups = {}
        self.mainAlgorithm = algorithm

        if algorithm == "AES-GCM":
            self.engine_class = AESGCM

        elif algorithm == "RatchetTree":
            self.engine_class = Ratchet

        elif algorithm == "TreeKEM":
            self.engine_class = TreeKEM

        elif algorithm == "Hybrid":
            self.engine_class = HybridEncryption

        elif algorithm == "DoubleRatchet":
            self.engine_class = DoubleRatchet    

        else:
            raise ValueError("Unsupported encryption algorithm")

    def run_test2(self, group_size, message_size, message):
        engine = self.initialize_group(group_size)
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key
        sender_id = 0
        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0

        if self.mainAlgorithm == "RatchetTree":
            plaintext = message.encode()
            nonce, ciphertext, tag, enc_time = engine.encrypt(
                plaintext, sender_id, 1
            )
            total_enc_time += enc_time

        for receiver_id in range(1, group_size):
            plaintext = message.encode()

            if self.mainAlgorithm == "Hybrid":
                start_enc = time.perf_counter()
                ciphertext, iv, enc_keys, enc_time = engine.encrypt(plaintext)
                end_enc = time.perf_counter()
                enc_time = (end_enc - start_enc) * 1000

                start_dec = time.perf_counter()
                _, dec_time = engine.decrypt(enc_keys, iv, ciphertext, receiver_id)
                end_dec = time.perf_counter()
                dec_time = (end_dec - start_dec) * 1000

                total_overhead += len(ciphertext) + len(iv) + sum(len(k) for k in enc_keys.values()) - len(plaintext)

            elif self.mainAlgorithm == "TreeKEM":
                # This is the clean version. We use the enc_time returned by the function.
                ciphertext, iv, key, enc_time = engine.encrypt(plaintext)

                # The timing for decryption remains the same
                start_dec = time.perf_counter()
                _ = engine.decrypt(key, iv, ciphertext)
                end_dec = time.perf_counter()
                dec_time = (end_dec - start_dec) * 1000

                total_overhead += len(ciphertext) + len(iv) - len(plaintext)

            elif self.mainAlgorithm == "RatchetTree":
                # Encrypt only once (already done), just decrypt here
                start_dec = time.perf_counter()
                _ = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
                end_dec = time.perf_counter()
                dec_time = (end_dec - start_dec) * 1000

                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            elif self.mainAlgorithm == "DoubleRatchet":
                
                start_dec = time.perf_counter()
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
                end_dec = time.perf_counter()
                dec_time = (end_dec - start_dec) * 1000
                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext) 

            else:  # AES-GCM / DoubleRatchet
                password = "shared_password"
                engine.start_session(sender_id, receiver_id, password)

                start_enc = time.perf_counter()
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                end_enc = time.perf_counter()
                enc_time = (end_enc - start_enc) * 1000

                start_dec = time.perf_counter()
                _ = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
                end_dec = time.perf_counter()
                dec_time = (end_dec - start_dec) * 1000

                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            total_enc_time += enc_time
            total_dec_time += dec_time

        avg_enc_time = total_enc_time
        avg_dec_time = total_dec_time
        avg_overhead = total_overhead
        cpu_usage = psutil.cpu_percent(interval=0.1)
        memory_usage = psutil.virtual_memory().percent


        DataLogger.log_result(engine.name,group_size,message_size,avg_enc_time,avg_dec_time,cpu_usage,memory_usage,avg_overhead,total_enc_time + total_dec_time)


        return avg_enc_time, avg_dec_time, avg_overhead

    def initialize_group(self, group_size):
        """Initialize or get existing group engine"""
        if group_size not in self._active_groups:
            if self.mainAlgorithm == "Hybrid":
                self._active_groups[group_size] = self.engine_class()
            elif self.mainAlgorithm == "RatchetTree":
                self._active_groups[group_size] = self.engine_class()
                users = list(range(group_size))
                self._active_groups[group_size].initial_key_agreement(users)
            elif self.mainAlgorithm == "DoubleRatchet":
                self._active_groups[group_size] = self.engine_class()
                users = list(range(group_size))
                self._active_groups[group_size].initial_key_agreement(users)    
            else:
                engine = self.engine_class()
                engine.update_group(0, group_size)
                self._active_groups[group_size] = engine
        return self._active_groups[group_size]

    def add_user(self, current_size):
        new_size = current_size + 1
        if current_size not in self._active_groups:
            self.initialize_group(current_size)

        engine = self._active_groups[current_size]
        # Measure rekey time for the specific algorithm
        start_time = time.perf_counter()
        print(current_size, "", new_size)

        print(f"[DEBUG] Using algorithm: {self.mainAlgorithm}")

        if self.mainAlgorithm == "TreeKEM":
            print(f"Current tree height before update: {engine.tree_height}")
            engine.update_group(current_size, new_size)
            print(f"Current tree height after update: {engine.tree_height}")
            #engine.print_tree()
        elif self.mainAlgorithm == "DoubleRatchet":
            engine.update_group(current_size, new_size)
        else:
            engine.update_group(current_size, new_size)

        self._active_groups[new_size] = engine
        if current_size in self._active_groups:
            del self._active_groups[current_size]

        elapsed = (time.perf_counter() - start_time) * 1000
        DataLogger.log_rekey_time(self.mainAlgorithm, current_size, elapsed, "add")
        return elapsed

    def remove_user(self, current_size):
        new_size = current_size - 1
        if new_size < 2:
            print("[ERROR] Cannot reduce group below 2 users")
            return 0  # Minimum group size

        if current_size not in self._active_groups:
            print(f"[WARNING] No active group for size {current_size}")
            return 0

        try:
            engine = self._active_groups[current_size]

            start_time = time.perf_counter()
            print(current_size, "", new_size)
            if self.mainAlgorithm == "TreeKEM":
                engine.update_group(current_size, new_size)
                engine.print_tree()

            elif self.mainAlgorithm == "DoubleRatchet":
                engine.update_group(current_size, new_size)
            else:
                engine.update_group(current_size, new_size)

            self._active_groups[new_size] = engine
            if current_size in self._active_groups:
                del self._active_groups[current_size]

            elapsed = (time.perf_counter() - start_time) * 1000

            DataLogger.log_rekey_time(self.mainAlgorithm, current_size, elapsed, "remove")
        except Exception as e:
            print(f"[ERROR] Failed to remove user: {str(e)}")
            return 0
        return elapsed
