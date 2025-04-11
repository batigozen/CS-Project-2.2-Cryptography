import random
from algorithms.aes_gcm import AESGCM
from algorithms.treekem import TreeKEM

from benchmark.logger import DataLogger

class EncryptionManager:
    def __init__(self, algorithm="AES-GCM"):
        if algorithm == "AES-GCM":
            self.engine = AESGCM()
        elif algorithm == "TreeKEM":
            self.engine = TreeKEM()
        else:
            raise ValueError("Unsupported encryption algorithm")

    def run_test(self, group_size, message_size):
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        nonce, ciphertext, tag, enc_time = self.engine.encrypt(plaintext, key)
        _, dec_time = self.engine.decrypt(nonce, ciphertext, tag, key)

        overhead = len(ciphertext) - len(plaintext)

        # Log results
        DataLogger.log_result(self.engine.name, group_size, message_size, enc_time, dec_time, overhead)