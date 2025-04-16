import time

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


class HybridEncryption:
    def __init__(self, rsa_key_size=2048):
        self.rsa_key_size = rsa_key_size
        self.name = "Hybrid"
        self.public_key, self.private_key = self.generate_keypair()

    def generate_keypair(self):
        """
        Generates an RSA key pair (public_key, private_key).
        """
        key = RSA.generate(self.rsa_key_size)
        return key.publickey(), key

    def encrypt(self, plaintext: bytes, receiver_public_key: RSA.RsaKey):
        start_time = time.perf_counter()
        aes_key = get_random_bytes(32)
        #AES-GCM encrypt the plaintext
        aes_cipher = AES.new(aes_key, AES.MODE_GCM)
        ciphertext, auth_tag = aes_cipher.encrypt_and_digest(plaintext)
        nonce = aes_cipher.nonce
        #RSA-encrypt the ephemeral AES key
        rsa_cipher = PKCS1_OAEP.new(receiver_public_key)
        encrypted_session_key = rsa_cipher.encrypt(aes_key)
        enc_time = (time.perf_counter() - start_time) * 1000  # ms
        #return nonce, ciphertext, auth_tag, enc_time #switch order to fit the run_test method but what about session key?
        return encrypted_session_key, ciphertext, auth_tag, nonce, enc_time
    
    def decrypt(
        self,
        encrypted_session_key: bytes,
        ciphertext: bytes,
        auth_tag: bytes,
        nonce: bytes,
        receiver_private_key: RSA.RsaKey
    ):
        start_time = time.perf_counter()

        # 1) RSA-decrypt the ephemeral AES key
        rsa_cipher = PKCS1_OAEP.new(receiver_private_key)
        aes_key = rsa_cipher.decrypt(encrypted_session_key)

        # 2) AES-GCM decrypt
        aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = aes_cipher.decrypt_and_verify(ciphertext, auth_tag)

        dec_time = (time.perf_counter() - start_time) * 1000  # ms
        return plaintext, dec_time
if __name__ == "__main__":
    # Quick demonstration of how to use the HybridEncryption class
    hybrid = HybridEncryption(rsa_key_size=2048)

    bob_public = hybrid.public_key
    bob_private = hybrid.private_key

    message = b"Hello, this is a top-secret group message!"
    print("Original Message: ", message)

    # Encrypt
    enc_key, cipher, tag, nonce, enc_time = hybrid.encrypt(message, bob_public)
    print(f"\n--- Encryption ---\n"
          f"Encrypted AES key: {enc_key}\n"
          f"Ciphertext:        {cipher}\n"
          f"Auth tag:          {tag}\n"
          f"Nonce:             {nonce}\n"
          f"Encryption Time:   {enc_time:.3f} ms")

    # Decrypt
    recovered_plaintext, dec_time = hybrid.decrypt(enc_key, cipher, tag, nonce, bob_private)
    print(f"\n--- Decryption ---\n"
          f"Recovered Message: {recovered_plaintext}\n"
          f"Decryption Time:   {dec_time:.3f} ms")
