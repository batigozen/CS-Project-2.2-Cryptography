import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

class TreeKEM:
    def __init__(self, tree_height: int = 3):
        self.name = "TreeKEM"
        self.tree_height = tree_height
        self.nodes = self.generate_tree_nodes(tree_height)

    def generate_keypair(self):
        key = RSA.generate(2048)
        public_key = key.publickey()
        private_key = key
        return public_key, private_key

    def generate_tree_nodes(self, height: int):
        nodes = []
        for _ in range(2 ** height - 1):  # Total nodes in a perfect binary tree
            public_key, private_key = self.generate_keypair()
            nodes.append({'public_key': public_key, 'private_key': private_key})
        return nodes

    def encapsulate(self, public_key, session_key: bytes):
        cipher = PKCS1_OAEP.new(public_key)
        start_time = time.perf_counter()
        encrypted_key = cipher.encrypt(session_key)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return encrypted_key, enc_time

    def decapsulate(self, private_key, encrypted_key: bytes):
        cipher = PKCS1_OAEP.new(private_key)
        start_time = time.perf_counter()
        decrypted_key = cipher.decrypt(encrypted_key)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return decrypted_key, dec_time

    def generate_session_key(self, size: int = 16):
        return get_random_bytes(size)

    def simulate_key_exchange(self):
        # Assume the root node encapsulates a session key
        root_node = self.nodes[0]  # Root of the tree
        session_key = self.generate_session_key()

        # Encapsulate the session key using the root's public key
        encrypted_key, enc_time = self.encapsulate(root_node['public_key'], session_key)

        # Decapsulate the session key using the root's private key
        decrypted_key, dec_time = self.decapsulate(root_node['private_key'], encrypted_key)

        # Check that the decrypted session key matches the original
        assert decrypted_key == session_key
        
        return encrypted_key, decrypted_key, enc_time, dec_time

    # Adapted to match the EncryptionManager interface
    def encrypt(self, plaintext: bytes):
        # Generate session key
        session_key = self.generate_session_key()

        # Encapsulate session key using the root node's public key
        encrypted_key, enc_time = self.encapsulate(self.nodes[0]['public_key'], session_key)
        
        # Encrypt the plaintext using AES with the session key
        cipher_aes = AES.new(session_key, AES.MODE_CBC)
        iv = cipher_aes.iv
        ciphertext = cipher_aes.encrypt(pad(plaintext, AES.block_size))

        return ciphertext, iv, encrypted_key, enc_time
    
    def decrypt(self, encrypted_session_key: bytes, iv: bytes, ciphertext: bytes):
        # Decapsulate the session key using the root node's private key
        decrypted_key, dec_time = self.decapsulate(self.nodes[0]['private_key'], encrypted_session_key)
        
        # Decrypt the cipherttext using the session key
        cipher_aes = AES.new(decrypted_key, AES.MODE_CBC, iv)

        # Return decrypted data (this would be the session key, for now)
        plaintext = unpad(cipher_aes.decrypt(ciphertext), AES.block_size) 

        return plaintext, dec_time
    


