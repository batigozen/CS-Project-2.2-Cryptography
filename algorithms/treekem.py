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
        self.group_size = 2 ** (self.tree_height - 1)  # Number of leaves = users
        self.user_leaves = list(range(self.group_size))  # Just use leaf indices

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
    
    def update_group(self, new_size):
        old_size = len(self.user_leaves)
        
        if new_size > old_size:
            # Add new user: simulate adding new leaf, rekeying path to root
            self.user_leaves.append(len(self.user_leaves))
            
            needed_height = (len(self.user_leaves) - 1).bit_length() + 1
            if needed_height > self.tree_height:
                self.expand_tree(needed_height)
            
            self.rekey_tree()
            
        elif new_size < old_size and new_size >= 2:
            # Remove last user: simulate pruning leaf and updating keys on path to root
            self.user_leaves.pop()
            self.rekey_tree()

    def expand_tree(self, new_height):
        """Add nodes to grow the tree to a new height."""
        additional_nodes = 2 ** new_height - 1 - len(self.nodes)
        for _ in range(additional_nodes):
            public_key, private_key = self.generate_keypair()
            self.nodes.append({'public_key': public_key, 'private_key': private_key})
        self.tree_height = new_height
        
    def rekey_tree(self):
        """Simulate rekeying for a user change by updating keys along affected paths."""
        if not self.user_leaves:
            return

        affected_leaves = [self.user_leaves[-1]]  # Just the most recent for demo
        updated_nodes = set()

        for leaf in affected_leaves:
            path = self.get_path_to_root(leaf)
            for node_index in path:
                if node_index not in updated_nodes:
                    public_key, private_key = self.generate_keypair()
                    self.nodes[node_index] = {
                        'public_key': public_key,
                        'private_key': private_key
                    }
                    updated_nodes.add(node_index)
            
    def get_path_to_root(self, leaf_index):
        """Return list of node indices from a leaf to the root in a binary tree."""
        path = []
        index = leaf_index

        while index >= 0:
            path.append(index)
            if index == 0:
                break
            index = (index - 1) // 2  # Move to parent

        return path  # From leaf to root
    
    def print_tree(self):
        """Print the current tree structure with node indices and public key summaries."""
        level = 0
        count = 0
        next_level_count = 1

        for idx, node in enumerate(self.nodes):
            print(f"Node {idx}: Public Key (n bits) = {node['public_key'].n.bit_length()}", end=" | ")
            count += 1
            if count == next_level_count:
                print("\n" + "-" * 80)
                level += 1
                count = 0
                next_level_count *= 2


