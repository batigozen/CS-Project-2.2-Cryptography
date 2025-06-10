import os
import random
import time
import tracemalloc

import psutil

from algorithms.aes_gcm import AESGCM
from algorithms.ratchet_tree import Ratchet
from algorithms.double_ratchet import DoubleRatchet
from algorithms.hybrid import HybridEncryption
from algorithms.treekem import TreeKEM
from benchmark1.logger import DataLogger


class EncryptionManager:
    def __init__(self, algorithm="AES-GCM"):
        self.mainAlgorithm = algorithm
        self._active_groups = {}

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
                             
    def run_test(self, group_size, message_size):
        procces = psutil.Process(os.getpid())
        tracemalloc.start()
        cpu_start_time = procces.cpu_percent(interval=None)

        total_start_time = time.perf_counter()

        engine = self.initialize_group(group_size)
        key = bytes(random.getrandbits(8) for _ in range(32))  
        sender_id = 0
        password = "shared_password"
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))
        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0
        # print(f"o {self.mainAlgorithm}, {self.engine_class}, {group_size}, {sender_id}")

        if self.mainAlgorithm == "RatchetTree":
            nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, 1)
            total_enc_time += enc_time

        for receiver_id in range(1,group_size):
            if self.mainAlgorithm == "Hybrid":
                ciphertext, iv, enc_keys, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(enc_keys, iv, ciphertext, receiver_id)
                total_overhead += len(ciphertext) + len(iv) + sum(len(k) for k in enc_keys.values()) - len(plaintext)
            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(key, iv, ciphertext)
                total_overhead += len(ciphertext) + len(iv) - len(plaintext)
            elif self.mainAlgorithm == "RatchetTree":
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext)
            elif self.mainAlgorithm == "DoubleRatchet":
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext)      
            else:
                engine.start_session(sender_id, receiver_id, password)
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext)

            total_enc_time += enc_time
            total_dec_time += dec_time

        cpu_end = procces.cpu_percent(interval=None)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()


        cpu_usage = (cpu_start_time + cpu_end) / 2
        memory_usage = peak / (1024 * 1024)
        avg_enc_time = total_enc_time 
        avg_dec_time = total_dec_time 
        avg_overhead = total_overhead 
        total_end_time = time.perf_counter()
        total_time = (total_end_time - total_start_time) * 1000  # Convert to ms
        #@total_time+= avg_enc_time + avg_dec_time

        DataLogger.log_result(engine.name, group_size, message_size, avg_enc_time, avg_dec_time,cpu_usage, memory_usage, avg_overhead, total_time)

    def initialize_group(self, group_size):
        """Initialize or get existing group engine"""
        if group_size not in self._active_groups:
            if self.mainAlgorithm == "Hybrid":
                self._active_groups[group_size] = self.engine_class(group_size)
            elif self.mainAlgorithm == "RatchetTree":
                self._active_groups[group_size] = self.engine_class()
                users = list(range(group_size))
                self._active_groups[group_size].initial_key_agreement(users)
            elif self.mainAlgorithm == "DoubleRatchet":
                self._active_groups[group_size] = self.engine_class()
                users = list(range(group_size))
                self._active_groups[group_size].initial_key_agreement(users)    
            else:
                self._active_groups[group_size] = self.engine_class()
        return self._active_groups[group_size]
 