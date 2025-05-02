import random
from Crypto.PublicKey import RSA
import time
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

class TreeKEM:
    def __init__(self, tree_height: int = 3):
        self.name = "TreeKEM"
        self.tree_height = tree_height
        self.nodes = []
        self.user_leaves = []
        self._initialize_tree(tree_height)

    def _initialize_tree(self, height):
        """Internal method to initialize tree structure"""
        self.tree_height = height
        self.nodes = self.generate_tree_nodes(height)
        self._update_leaf_assignments()

    def _update_leaf_assignments(self):
        """Recalculate leaf assignments based on current tree height"""
        start_leaf = 2 ** (self.tree_height - 1) - 1
        end_leaf = 2 ** self.tree_height - 2
        self.user_leaves = list(range(start_leaf, end_leaf + 1))[:len(self.user_leaves)]

    def generate_keypair(self):
        key = RSA.generate(1024)
        return {'public_key': key.publickey(), 'private_key': key}

    def generate_tree_nodes(self, height: int):
        nodes = []
        for _ in range(2 ** height - 1):  # Total nodes in a perfect binary tree
            nodes.append(self.generate_keypair())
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
    
    def update_group(self, old_size, new_size):
        print(f"Old: {old_size}, New: {new_size} [Current Height: {self.tree_height}]")
        
        required_height = 1
        while (2 ** (required_height - 1)) < new_size:
            required_height += 1

        if required_height > self.tree_height:
            print(f"Expanding tree from {self.tree_height} to {required_height}")
            self.expand_tree(required_height)
                        
        if new_size > old_size:
            start_leaf = 2 ** (self.tree_height - 1) - 1
            for i in range(old_size, new_size):
                new_leaf = start_leaf + i
                self.user_leaves.append(new_leaf)
        elif new_size < old_size:
        
            #if len(self.user_leaves) > 2:  # Maintain minimum group size
                #removed_leaf = self.user_leaves.pop()
                #print(f"Removed leaf index: {removed_leaf}")
            #else:
              #  print("[WARNING] Cannot reduce group below 2 users")
             #   return
            if new_size < 2:
                print("[WARNING] Cannot reduce group below 2 users")
                return
            # Remove appropriate number of users
            num_to_remove = old_size - new_size
            self.user_leaves = self.user_leaves[:-num_to_remove]
            print(f"Removed {num_to_remove} users, new count: {len(self.user_leaves)}")

        self.rekey_tree()

    def expand_tree(self, new_height):
        """Expand the binary tree to a new height by adding new nodes."""
        current_users = len(self.user_leaves)
        total_nodes_needed = 2 ** new_height - 1
        while len(self.nodes) < total_nodes_needed:
            self.nodes.append(self.generate_keypair())

        self.tree_height = new_height
        #self._update_leaf_assignments()
        
        start_leaf = 2 ** (self.tree_height - 1) - 1
        end_leaf = 2 ** self.tree_height - 2
        
        # Preserve existing user count with new leaf indices
        self.user_leaves = list(range(start_leaf, start_leaf + current_users))
        #self.user_leaves = self.user_leaves[:current_users]

    def shrink_tree(self):
        """Shrink the binary tree height if too many nodes are unused."""
        if not self.user_leaves or len(self.user_leaves) <= 2:
            print("[WARNING] Cannot shrink below minimum group size")
            return
        
        required_height = 1
        while (2 ** (required_height - 1)) < len(self.user_leaves):
            required_height += 1

        if required_height < self.tree_height:
            print(f"[DEBUG] Shrinking tree from height {self.tree_height} to {required_height}")
            new_node_count = 2 ** required_height - 1
            self.nodes = self.nodes[:new_node_count]
            self.tree_height = required_height
            self.group_size = 2 ** (self.tree_height - 1)

            #self.nodes[0] = self.generate_keypair()

    def rekey_tree(self, affected_leaf=None):
        if not self.user_leaves:
            return

        if affected_leaf is None or affected_leaf >= len(self.nodes):
            affected_leaf = self.user_leaves[-1] if self.user_leaves else 0

        path = self.get_path_to_root(affected_leaf)
        updated_nodes = set()

        for node_index in path:
            if node_index >= len(self.nodes):
                self.expand_tree((node_index + 1).bit_length() + 1)
            
            # Correctly handle the dictionary return value
            self.nodes[node_index] = self.generate_keypair()
            updated_nodes.add(node_index)

   
    def get_path_to_root(self, start_index):
        path = []
        index = start_index

        while index >= 0:
            path.append(index)
            if index == 0:
                break
            index = (index - 1) // 2  # Move to parent

        return path  # From leaf to root
    
    def print_tree(self):
        level = 0
        count = 0
        next_level_count = 1

        for idx, node in enumerate(self.nodes):
            # Handle both tuple and dict formats for backward compatibility
            if isinstance(node, dict):
                pubkey = node['public_key']
            else:  # Handle legacy tuple format
                pubkey = node[0]
                
            print(f"Node {idx}: Public Key (n bits) = {pubkey.n.bit_length()}", end=" | ")
            count += 1
            if count == next_level_count:
                print("\n" + "-" * 80)
                level += 1
                count = 0
                next_level_count *= 2


