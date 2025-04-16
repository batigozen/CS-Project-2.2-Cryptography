import random
from algorithms.aes_gcm import AESGCM
from benchmark.logger import DataLogger
from algorithms.double_ratchet import DoubleRatchet
from algorithms.treekem import TreeKEM
class EncryptionManager:
    def __init__(self, algorithm="AES-GCM"):
        if algorithm == "AES-GCM":
            self.engine = AESGCM()

        elif algorithm == "Double Ratchet":
            self.engine = DoubleRatchet()
            
        elif algorithm == "TreeKEM":
            self.engine = TreeKEM()

        else:
            raise ValueError("Unsupported encryption algorithm")

    def run_test(self, group_size, message_size):
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        total_enc_time = 0
        total_dec_time = 0
        total_overhead = 0

        for _ in range(group_size):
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

