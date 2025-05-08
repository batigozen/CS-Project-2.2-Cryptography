import base64
import json
import os
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class HybridEncryption:
    def __init__(self, user_id):
        """
        Initialize hybrid encryption with AES and RSA
        """
        self.user_id = user_id
        self.user_keys = {}
        self.generate_keys()
    
    def generate_keys(self):
        """Generate RSA key pair for this user"""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self.public_key = self.private_key.public_key()
        print(f"Keys generated for user {self.user_id}")
    
    def get_public_key(self):
        """Return my public key in bytes format for sharing"""
        # Convert the public key to bytes so we can share it
        public_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.PKCS1
        )
        return public_bytes
    
    def add_user_key(self, user_id, key_bytes):
        """Add another user's public key"""
        public_key = serialization.load_pem_public_key(key_bytes)
        self.user_keys[user_id] = public_key
        print(f"Added public key for user {user_id}")
    
    def update_group(self, old_size, new_size):
        test_group_chat(new_size, message_size=100)
            
    def encrypt_message(self, message, recipient_ids):
        """
        Encrypt a message for multiple users
        
        Steps:
        1. Generate random AES key
        2. Encrypt message with AES
        3. Encrypt AES key with each recipient's RSA public key
        """
        start_time = time.time()
        
        aes_key = os.urandom(32)
        
        iv = os.urandom(16)
        
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(message.encode()) + encryptor.finalize()
        encrypted_keys = {}
        for user_id in recipient_ids:
            if user_id not in self.user_keys:
                print(f"Warning: No public key for user {user_id}, skipping")
                continue
            
            encrypted_key = self.user_keys[user_id].encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            encrypted_keys[user_id] = base64.b64encode(encrypted_key).decode('utf-8')
        
        result = {
            'sender': self.user_id,
            'iv': base64.b64encode(iv).decode('utf-8'),
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'tag': base64.b64encode(encryptor.tag).decode('utf-8'),
            'encrypted_keys': encrypted_keys,
            'timestamp': time.time()
        }
        
        encryption_time = time.time() - start_time
        return result, encryption_time
    

    
    def decrypt_message(self, encrypted_msg):
        """
        Decrypt a message using hybrid encryption
        
        Steps:
        1. Find my encrypted AES key
        2. Decrypt the AES key with my private RSA key
        3. Use the AES key to decrypt the message
        """
        start_time = time.time()
        
        if self.user_id not in encrypted_msg['encrypted_keys']:
            print(f"No key found for me ({self.user_id})")
            return None, 0
        
        # Get my encrypted AES key
        my_encrypted_key = base64.b64decode(encrypted_msg['encrypted_keys'][self.user_id])
        
        # Decrypt the AES key with my private key
        aes_key = self.private_key.decrypt(
            my_encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        iv = base64.b64decode(encrypted_msg['iv'])
        ciphertext = base64.b64decode(encrypted_msg['ciphertext'])
        tag = base64.b64decode(encrypted_msg['tag'])
        
        cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv, tag))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        decryption_time = time.time() - start_time
        return plaintext.decode(), decryption_time

# Simple function to test the encryption with multiple users
def test_group_chat(num_users=5, message_size=256):
    """Test the hybrid encryption in a group chat scenario"""
    # Create users
    users = []
    for i in range(num_users):
        users.append(HybridEncryption(f"user_{i}"))
    
    # Exchange public keys
    print("Exchanging public keys...")
    for user in users:
        for other_user in users:
            if user.user_id != other_user.user_id:
                user.add_user_key(other_user.user_id, other_user.get_public_key())
    
    # Collect performance data
    encryption_times = []
    decryption_times = []
    message_sizes = []
    encrypted_sizes = []
    
    # Simulate sending messages
    for sender in users:
        # Create a test message
        message = "Hello from " + sender.user_id + "! " + "A" * message_size
        
        # Get IDs of all other users
        recipients = [u.user_id for u in users if u.user_id != sender.user_id]
        
        # Encrypt message for all recipients
        print(f"\n{sender.user_id} is sending a message to {len(recipients)} users")
        encrypted_message, enc_time = sender.encrypt_message(message, recipients)
        
        encryption_times.append(enc_time)
        message_sizes.append(len(message))
        encrypted_sizes.append(len(json.dumps(encrypted_message)))
        
        for recipient in users:
            if recipient.user_id != sender.user_id:
                print(f"  {recipient.user_id} is decrypting the message")
                decrypted, dec_time = recipient.decrypt_message(encrypted_message)
                decryption_times.append(dec_time)
                
                if decrypted == message:
                    print(f"  ✓ {recipient.user_id} successfully decrypted the message")
                else:
                    print(f"  ✗ Decryption failed for {recipient.user_id}")
    total_time = sum(encryption_times)
    avg_enc_time = sum(encryption_times) / len(encryption_times)
    avg_dec_time = sum(decryption_times) / len(decryption_times)
    avg_message_size = sum(message_sizes) / len(message_sizes)
    avg_encrypted_size = sum(encrypted_sizes) / len(encrypted_sizes)
    
    #print("\nRESULTS:")
    #print(f"Total encryption time: {total_time:.6f} seconds")
    #print(f"Average encryption time: {avg_enc_time:.6f} seconds")
    #print(f"Average decryption time: {avg_dec_time:.6f} seconds")
    #print(f"Average message size: {avg_message_size} bytes")
    #print(f"Average encrypted size: {avg_encrypted_size} bytes")
    #print(f"Overhead ratio: {avg_encrypted_size / avg_message_size:.2f}x")

if __name__ == "__main__":
    print("Testing hybrid encryption in a group chat")
    test_group_chat(num_users=5, message_size=100)