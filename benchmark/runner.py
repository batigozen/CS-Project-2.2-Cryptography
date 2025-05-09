import random
import time
from algorithms.aes_gcm import AESGCM
from benchmark.logger import DataLogger
from algorithms.double_ratchet import DoubleRatchet
from algorithms.treekem import TreeKEM
from algorithms.hybrid import HybridEncryption
class EncryptionManager:
    _active_groups = {}
    def __init__(self, algorithm="AES-GCM"):
        self.mainAlgorithm = algorithm
        if not hasattr(self.__class__, '_active_groups'):
            self.__class__._active_groups = {}
        #self.active_groups = {}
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
                             
    def run_test(self, group_size, message_size, sender_id=0):
        engine = self.initialize_group(group_size)
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0
        print(f"o {self.mainAlgorithm}, {self.engine_class}, {group_size}")

        for receiver_id in range(group_size):
            if receiver_id == sender_id:
                continue
            if self.mainAlgorithm == "Hybrid":
                hybrid = HybridEncryption("ok")
                pbkey = hybrid.public_key
                pvkey = hybrid.private_key
                key, ciphertext, tag, nonce, enc_time = engine.encrypt(plaintext, pbkey)
                _, dec_time = engine.decrypt(key, ciphertext, tag, nonce, pvkey)
            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(key, iv, ciphertext)
                engine.print_tree()
            elif self.mainAlgorithm == "DoubleRatchet":
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
            else:
                password = "shared_password"
                self.engine_class.start_session(sender_id, receiver_id, password)
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)

            total_enc_time += enc_time
            total_dec_time += dec_time
            total_overhead += len(ciphertext) - len(plaintext)

        avg_enc_time = total_enc_time / group_size
        avg_dec_time = total_dec_time / group_size
        avg_overhead = total_overhead / group_size

        # Log averaged result
        DataLogger.log_result(engine.name, group_size, message_size, avg_enc_time, avg_dec_time, avg_overhead)

    def run_test2(self, group_size, message_size, message, sender_id=0):
        engine = self.initialize_group(group_size)
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key

        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0

        for receiver_id in range(group_size):
            if receiver_id == sender_id:
                continue

            plaintext = message.encode()  # Convert user input message to bytes

            if self.mainAlgorithm == "Hybrid":
                hybrid = HybridEncryption("ok")
                pbkey = hybrid.public_key
                pvkey = hybrid.private_key
                key, ciphertext, tag, nonce, enc_time = engine.encrypt(plaintext, pbkey)
                _, dec_time = engine.decrypt(key, ciphertext, tag, nonce, pvkey)
            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key, enc_time = engine.encrypt(plaintext)
                _, dec_time = engine.decrypt(key, iv, ciphertext)
            elif self.mainAlgorithm == "DoubleRatchet":
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, sender_id, receiver_id)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, receiver_id, sender_id)
            else:
                nonce, ciphertext, tag, enc_time = engine.encrypt(plaintext, key)
                _, dec_time = engine.decrypt(nonce, ciphertext, tag, key)

            total_enc_time += enc_time
            total_dec_time += dec_time
            if self.mainAlgorithm == "AES-GCM" or self.mainAlgorithm == "DoubleRatchet":
                total_overhead += len(ciphertext) + len(tag) + len(nonce) - len(plaintext) #more accurate overhead calculations
            elif self.mainAlgorithm == "TreeKEM":
                total_overhead += len(ciphertext) + len(iv) - len(plaintext)
            elif self.mainAlgorithm == "Hybrid":
                total_overhead += len(ciphertext) + len(tag) + len(nonce) + len(key) - len(plaintext)

        avg_enc_time = total_enc_time / group_size
        avg_dec_time = total_dec_time / group_size
        avg_overhead = total_overhead / group_size

        # Log the results using the DataLogger
        DataLogger.log_result(engine.name, group_size, message_size, avg_enc_time, avg_dec_time, avg_overhead)

        return avg_enc_time, avg_dec_time, avg_overhead

    def initialize_group(self, group_size):
        """Initialize or get existing group engine"""
        if group_size not in self._active_groups:
            if self.mainAlgorithm == "Hybrid":
                self._active_groups[group_size] = self.engine_class("ok")
            elif self.mainAlgorithm == "DoubleRatchet":
                self._active_groups[group_size] = self.engine_class()
                users = list(range(group_size))
                self._active_groups[group_size].initial_key_agreement(users)
            else:
                self._active_groups[group_size] = self.engine_class()
        return self._active_groups[group_size]
                                  
    def add_user(self, current_size):
        new_size = current_size + 1
        if current_size not in self._active_groups:
            self.initialize_group(current_size)

        engine = self._active_groups[current_size]
        # Measure rekey time for the specific algorithm
        start_time = time.time()
        print(current_size, "", new_size)

        print(f"[DEBUG] Using algorithm: {self.mainAlgorithm}")

        if self.mainAlgorithm == "TreeKEM":
            print(f"Current tree height before update: {engine.tree_height}")
            engine.update_group(current_size, new_size)
            print(f"Current tree height after update: {engine.tree_height}")
            engine.print_tree()
        elif self.mainAlgorithm == "DoubleRatchet":
            engine.update_group(current_size, new_size)
        else:
            engine.update_group(current_size, new_size)

        self._active_groups[new_size] = engine
        if current_size in self._active_groups:
            del self._active_groups[current_size]

        elapsed = (time.time() - start_time) * 1000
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
            
            start_time = time.time()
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

            elapsed = (time.time() - start_time) * 1000
        
            DataLogger.log_rekey_time(self.mainAlgorithm, current_size, elapsed, "remove")
        except Exception as e:
            print(f"[ERROR] Failed to remove user: {str(e)}")
            return 0
        return elapsed
