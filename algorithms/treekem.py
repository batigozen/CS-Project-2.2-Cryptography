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
        self.nodes = self.generate_tree_nodes(tree_height)
        self.group_size = 2 ** (self.tree_height - 1)  # Number of leaves = users
        self.user_leaves = list(range(self.group_size))  # Just use leaf indices

    def generate_keypair(self):
        key = RSA.generate(1024)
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
    
    def update_group(self, old_size, new_size):
        #old_size = len(self.user_leaves)
        print("Old: ", old_size)
        print("New: ", new_size)
        
        if not self.user_leaves or len(self.user_leaves) != old_size:
            self.user_leaves = list(range(old_size))
        #else:
         #   self.user_leaves = list(range(new_size))

                
        if new_size > old_size:
            # Add new user: simulate adding new leaf, rekeying path to root
            #self.user_leaves.append(old_size)

            needed_height = (len(self.user_leaves) - 1).bit_length() + 1
            print(f"[DEBUG] Users: {len(self.user_leaves)}, Needed height: {needed_height}, Current height: {self.tree_height}")

            if needed_height > self.tree_height:
                print(f"[DEBUG] Expanding tree from height {self.tree_height} to {needed_height}")
                self.expand_tree(needed_height)
            
            self.user_leaves.append(old_size)
            self.rekey_tree(affected_leaf=old_size)
                        
        elif new_size < old_size and new_size >= 2:
            # Remove last user: simulate pruning leaf and updating keys on path to root
            removed_leaf = self.user_leaves.pop()
            parent_index = (removed_leaf - 1) // 2
            print(f"[DEBUG] Removed user at leaf {removed_leaf}")     

            self.rekey_tree(affected_leaf=parent_index)    
            if len(self.user_leaves) <= 2 ** (self.tree_height - 2):
                self.shrink_tree()
                    

    def expand_tree(self, new_height):
        """Expand the binary tree to a new height by adding new nodes."""
        total_nodes_needed = 2 ** new_height - 1
        current_node_count = len(self.nodes)
        nodes_to_add = total_nodes_needed - current_node_count

        for _ in range(nodes_to_add):
            public_key, private_key = self.generate_keypair()

            self.nodes.append({'public_key': public_key, 'private_key': private_key})
            if _ % 10 == 0:
                print(f"[DEBUG] Generated {_}/{nodes_to_add} nodes...")
        
        self.tree_height = new_height
        
    def shrink_tree(self):
        """Shrink the binary tree height if too many nodes are unused."""
        if not self.user_leaves:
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

            self.rekey_tree(affected_leaf=0)  # Rekey from root
            
            #for idx in range(new_node_count):
             #   public_key, private_key = self.generate_keypair()
              #  self.nodes[idx] = {'public_key': public_key, 'private_key': private_key}
               # if idx % 10 == 0:
                #    print(f"[DEBUG] Regenerated keys for node {idx}")


    def rekey_tree(self, affected_leaf =None):
        if not self.user_leaves:
            return

        if affected_leaf is None or affected_leaf >= len(self.nodes):
            affected_leaf = random.choice(self.user_leaves)
            
        path = self.get_path_to_root(affected_leaf)
        #updated_nodes = set()

        for node_index in path:
            if node_index >= len(self.nodes):
                self.expand_tree((node_index + 1).bit_length() + 1)
                
            public_key, private_key = self.generate_keypair()
            self.nodes[node_index] = {
                'public_key': public_key, 
                'private_key': private_key
            }
        #for node_index in path:
         #   if node_index not in updated_nodes:
          #      public_key, private_key = self.generate_keypair()
           #     self.nodes[node_index] = {'public_key': public_key, 'private_key': private_key} # rekey mechanism
            #    print(f"[DEBUG] Rekeyed node {node_index}.")
             #   updated_nodes.add(node_index)
            
    def get_path_to_root(self, start_index):
        """Return list of node indices from a node to the root in a binary tree."""
        path = []
        index = start_index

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


