import time
from Crypto.Cipher import AES

class DoubleRatchet:
    def __init__(self):
        self.name = "Double Ratchet"

    def encrypt(self, plaintext: bytes, key: bytes):
        cipher = AES.new(key, AES.MODE_GCM)
        start_time = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return cipher.nonce, ciphertext, tag, enc_time

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes):
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return plaintext, dec_time