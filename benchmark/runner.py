import random
from algorithms.aes_gcm import AESGCM
from benchmark.logger import DataLogger
from algorithms.double_ratchet import DoubleRatchet
from algorithms.treekem import TreeKEM
from algorithms.hybrid import HybridEncryption
class EncryptionManager:
    def __init__(self, algorithm="AES-GCM"):
        self.mainAlgorithm = algorithm
        self.groups = {}
        if algorithm == "AES-GCM":
            self.engine = AESGCM()
                        
        elif algorithm == "DoubleRatchet":
            self.engine = DoubleRatchet()
            
        elif algorithm == "TreeKEM":
            self.engine = TreeKEM()
            
        elif algorithm == "Hybrid":
            self.engine = HybridEncryption()
            
        else:
            raise ValueError("Unsupported encryption algorithm")

    def run_test(self, group_size, message_size):
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0

        for _ in range(group_size):
            if self.mainAlgorithm == "Hybrid":
                hybrid = HybridEncryption(rsa_key_size=2048)
                pbkey = hybrid.public_key
                pvkey = hybrid.private_key
                key, ciphertext, tag, nonce, enc_time = self.engine.encrypt(plaintext, pbkey)
                _, dec_time = self.engine.decrypt(key, ciphertext, tag, nonce, pvkey)
            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key, enc_time = self.engine.encrypt(plaintext)
                _, dec_time = self.engine.decrypt(key, iv, ciphertext)
            else:
                nonce, ciphertext, tag, enc_time = self.engine.encrypt(plaintext, key)
                _, dec_time = self.engine.decrypt(nonce, ciphertext, tag, key)

            total_enc_time += enc_time
            total_dec_time += dec_time
            total_overhead += len(ciphertext) - len(plaintext)

        avg_enc_time = total_enc_time / group_size
        avg_dec_time = total_dec_time / group_size
        avg_overhead = total_overhead / group_size

        # Log averaged result
        DataLogger.log_result(self.engine.name, group_size, message_size, avg_enc_time, avg_dec_time, avg_overhead)

    def run_test2(self, group_size, message_size, message):
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key

        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0

        for _ in range(group_size):
            plaintext = message.encode()  # Convert user input message to bytes

            if self.mainAlgorithm == "Hybrid":
                hybrid = HybridEncryption(rsa_key_size=2048)
                pbkey = hybrid.public_key
                pvkey = hybrid.private_key
                key, ciphertext, tag, nonce, enc_time = self.engine.encrypt(plaintext, pbkey)
                _, dec_time = self.engine.decrypt(key, ciphertext, tag, nonce, pvkey)
            elif self.mainAlgorithm == "TreeKEM":
                ciphertext, iv, key, enc_time = self.engine.encrypt(plaintext)
                _, dec_time = self.engine.decrypt(key, iv, ciphertext)
            else:
                nonce, ciphertext, tag, enc_time = self.engine.encrypt(plaintext, key)
                _, dec_time = self.engine.decrypt(nonce, ciphertext, tag, key)

            total_enc_time += enc_time
            total_dec_time += dec_time
            total_overhead += len(ciphertext) - len(plaintext)

        avg_enc_time = total_enc_time / group_size
        avg_dec_time = total_dec_time / group_size
        avg_overhead = total_overhead / group_size

        # Log the results using the DataLogger
        DataLogger.log_result(self.engine.name, group_size, message_size, avg_enc_time, avg_dec_time, avg_overhead)

        return avg_enc_time, avg_dec_time, avg_overhead
