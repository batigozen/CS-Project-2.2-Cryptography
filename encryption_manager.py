import time
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

class EncryptionManager:
    def __init__(self, algorithm="AES-GCM"):
        self.algorithm = algorithm

    def encrypt(self, plaintext: bytes, key: bytes):
        if self.algorithm == "AES-GCM":
            return self._encrypt_aes_gcm(plaintext, key)
        else:
            raise ValueError("Unsupported encryption algorithm")

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes):
        if self.algorithm == "AES-GCM":
            return self._decrypt_aes_gcm(nonce, ciphertext, tag, key)
        else:
            raise ValueError("Unsupported encryption algorithm")

    def _encrypt_aes_gcm(self, plaintext: bytes, key: bytes):
        cipher = AES.new(key, AES.MODE_GCM)
        start_time = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return cipher.nonce, ciphertext, tag, enc_time

    def _decrypt_aes_gcm(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes):
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return plaintext, dec_time
