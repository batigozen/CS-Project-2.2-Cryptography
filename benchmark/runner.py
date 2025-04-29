import random
from algorithms.aes_gcm import AESGCMChat as AESGCM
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
        sender_id = "user1"
        receiver_id = "user2"
        password = "shared_password"

        # Initialize session
        self.engine.start_session(sender_id, receiver_id, password)

        # Generate random plaintext as a string
        plaintext = ''.join(chr(random.randint(32, 126)) for _ in range(message_size))  # ASCII printable characters

        # Encrypt and decrypt
        encrypted_message = self.engine.encrypt(plaintext, sender_id, receiver_id)
        decrypted_message = self.engine.decrypt(encrypted_message, receiver_id, sender_id)

        overhead = len(encrypted_message["ciphertext"]) - len(plaintext)

        # Log results
        DataLogger.log_result(
            self.engine.name,
            group_size,
            message_size,
            encrypted_message["enc_time"],
            decrypted_message["dec_time"],
            overhead,
        )