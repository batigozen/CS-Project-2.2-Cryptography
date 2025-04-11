import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes

class TreeKEM:
    def __init__(self, tree_height: int = 3):
        self.name = "Tree KEM"
        self.tree_height = tree_height
        self.nodes = self.generate_tree_nodes(tree_height)

    def generate_keypair(self):
        """Generate a pair of RSA public and private keys."""
        key = RSA.generate(2048)
        public_key = key.publickey()
        private_key = key
        return public_key, private_key

    def generate_tree_nodes(self, height: int):
        """Generate a binary tree of RSA key pairs (public/private)."""
        nodes = []
        for _ in range(2 ** height - 1):  # Total nodes in a perfect binary tree
            public_key, private_key = self.generate_keypair()
            nodes.append({'public_key': public_key, 'private_key': private_key})
        return nodes

    def encapsulate(self, public_key, session_key: bytes):
        """Encapsulate the session key using the public key of the node."""
        cipher = PKCS1_OAEP.new(public_key)
        start_time = time.perf_counter()
        encrypted_key = cipher.encrypt(session_key)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return encrypted_key, enc_time

    def decapsulate(self, private_key, encrypted_key: bytes):
        """Decapsulate the session key using the private key of the node."""
        cipher = PKCS1_OAEP.new(private_key)
        start_time = time.perf_counter()
        decrypted_key = cipher.decrypt(encrypted_key)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return decrypted_key, dec_time

    def generate_session_key(self, size: int = 16):
        """Generate a random session key."""
        return get_random_bytes(size)

    def simulate_key_exchange(self):
        """Simulate the key exchange in a tree KEM-like structure."""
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

if __name__ == "__main__":
    tree_kem = TreeKEM(tree_height=3)  # Example tree with height 3 (7 nodes)
    encrypted_key, decrypted_key, enc_time, dec_time = tree_kem.simulate_key_exchange()

    print(f"Encrypted session key: {encrypted_key}")
    print(f"Decrypted session key: {decrypted_key}")
    print(f"Encryption time: {enc_time} ms")
    print(f"Decryption time: {dec_time} ms")