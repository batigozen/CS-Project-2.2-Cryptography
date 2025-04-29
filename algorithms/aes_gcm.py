from Crypto.Cipher import AES
import hashlib
import time

class AESGCMChat:
    def __init__(self):
        self.name = "AES-GCM"  # Add this attribute
        self.sessions = {}  # Stores encryption sessions for user pairs

    def derive_key(self, password: str) -> bytes:
        """
        Derive a 256-bit key from a password using SHA-256.
        """
        return hashlib.sha256(password.encode()).digest()

    def start_session(self, sender_id: str, receiver_id: str, password: str):
        """
        Initialize a session between two users with a shared password.
        """
        key = self.derive_key(password)
        self.sessions[(sender_id, receiver_id)] = key
        self.sessions[(receiver_id, sender_id)] = key  # Symmetric session

    def encrypt(self, plaintext: str, sender_id: str, receiver_id: str):
        """
        Encrypt a plaintext message using AES-GCM.
        """
        key = self.sessions.get((sender_id, receiver_id))
        if not key:
            raise ValueError("Session not initialized between users.")

        cipher = AES.new(key, AES.MODE_GCM)
        start_time = time.perf_counter()
        ciphertext, auth_tag = cipher.encrypt_and_digest(plaintext.encode())
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return {
            "nonce": cipher.nonce,
            "ciphertext": ciphertext,
            "auth_tag": auth_tag,
            "enc_time": enc_time,
        }

    def decrypt(self, encrypted_message: dict, receiver_id: str, sender_id: str):
        """
        Decrypt a ciphertext message using AES-GCM.
        """
        key = self.sessions.get((receiver_id, sender_id))
        if not key:
            raise ValueError("Session not initialized between users.")

        cipher = AES.new(key, AES.MODE_GCM, nonce=encrypted_message["nonce"])
        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(
            encrypted_message["ciphertext"], encrypted_message["auth_tag"]
        )
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return {
            "plaintext": plaintext.decode(),
            "dec_time": dec_time,
        }