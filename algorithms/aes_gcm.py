import random
from Crypto.Cipher import AES
import hashlib
import time

class AESGCM:
    def __init__(self):
        self.name = "AES-GCM"  # Add this attribute
        self.sessions = {}  # Stores encryption sessions for user pairs
        self.group_members = set()
        self.group_password = None
        self.rekey_times = []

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

    def encrypt(self, plaintext: bytes, sender_id: str, receiver_id: str):
        """
        Encrypt a plaintext message using AES-GCM.
        """
        key = self.sessions.get((sender_id, receiver_id))
        if not key:
            raise ValueError("Session not initialized between users.")

        cipher = AES.new(key, AES.MODE_GCM)
        start_time = time.perf_counter()
        ciphertext, auth_tag = cipher.encrypt_and_digest(plaintext)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return  cipher.nonce, ciphertext, auth_tag, enc_time

    def decrypt(self, nonce:bytes, ciphertext:bytes, tag:bytes, receiver_id: str, sender_id: str):
        """
        Decrypt a ciphertext message using AES-GCM.
        """
        key = self.sessions.get((receiver_id, sender_id))
        if not key:
            raise ValueError("Session not initialized between users.")

        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return plaintext, dec_time 
    
    def _reinitialize_sessions(self):        
        self.group_password = f"group_pwd_{random.randint(1000,9999)}"
        
        self.sessions.clear()
        for sender in self.group_members:
            for receiver in self.group_members:
                if sender != receiver:
                    key = self.derive_key(self.group_password)
                    self.sessions[(sender, receiver)] = key
                    self.sessions[(receiver, sender)] = key
                            
    def update_group(self, old_size: int, new_size: int):
        """Handle group changes with proper timing"""
        self.group_members = set(range(new_size))
        self._reinitialize_sessions()