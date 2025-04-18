import time
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MSG_LABEL = b"msg"


def derive_key(key_mat: bytes, info: bytes = b"", length=64) -> (bytes, bytes):
    """
    HKDF-based key derivation. Length bytes are derived from the key material.
    :param key_mat: input keying material (secret)
    :param info: context string
    :param length: total number of bytes to pull from HKDF
    :return: a tuple (part1, part2) each half of the length
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info
    )
    key = hkdf.derive(key_mat)
    half = length // 2
    return key[:half], key[half:]


class DoubleRatchet:

    def __init__(self):
        self.name = "DoubleRatchet"

    def encrypt(self, plaintext: bytes, key: bytes):
        """
        Encrypt plaintext using AES.
        :param plaintext:
        :param key:
        :return: (nonce, ciphertext, tag, enc_time)
        """
        cipher = AES.new(key, AES.MODE_GCM)
        start_time = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return cipher.nonce, ciphertext, tag, enc_time

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes):
        """
        Decrypt ciphertext using AES.
        :param nonce:
        :param ciphertext:
        :param tag:
        :param key:
        :return:
        """
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        return plaintext, dec_time

    def initial_key_agreement(self):
        """
        Initial key exchange to set up a root key.
        :return: state of both users (Alice's state, Bob's state)
        """
        # Alice's ephemeral
        alice_priv = x25519.X25519PrivateKey.generate()
        alice_pub = alice_priv.public_key()

        # Bob's ephemeral
        bob_priv = x25519.X25519PrivateKey.generate()
        bob_pub = bob_priv.public_key()

        # ECDH to get shared key
        shared_alice = alice_priv.exchange(bob_pub)
        shared_bob = bob_priv.exchange(alice_pub)

        assert shared_alice == shared_bob

        # Derive root key
        root_key, extra = derive_key(shared_alice, b"root_key_init")

        # Split extra part into two 32-bit extra parts
        ck0, ck1 = derive_key(extra, b"chain_keys_init")

        # Create states
        alice_state = DoubleRatchetState(root_key, alice_priv, bob_pub,
                                         send_chain_key=ck0, recv_chain_key=ck1)
        bob_state = DoubleRatchetState(root_key, bob_priv, alice_pub,
                                       send_chain_key=ck1, recv_chain_key=ck0)

        return alice_state, bob_state


class DoubleRatchetState:
    """
    Stores the state for each pair of users
    Each user has:
    - root_key
    - send_chain_key
    - recv_chain_key
    - our current DH key pair
    - their current public DH key
    """

    def __init__(self, root_key: bytes,
                 our_dh_private: x25519.X25519PrivateKey,
                 their_dh_public: x25519.X25519PublicKey,
                 *,
                 send_chain_key: bytes | None = None,
                 recv_chain_key: bytes | None = None):
        self.name = "DoubleRatchet"
        self.root_key = root_key
        self.send_chain_key = send_chain_key
        self.recv_chain_key = recv_chain_key

        # Our ephemeral DH pair
        self.our_dh_private = our_dh_private
        # Their ephemeral DH public key
        self.their_dh_public = their_dh_public

        # Counters for testing
        self.send_counter = 0
        self.recv_counter = 0

    def ratchet_send(self):
        """
        Move forward on sending chain:
        - Derive next message key from send_chain_key
        - Update send_chain_key
        :return: message_key
        """
        if self.send_chain_key is None:
            # If there is no chain key yet, do an initial KDF from root_key
            self.send_chain_key, _ = derive_key(self.root_key, b"first_send_chain")

        # Derive message_key, next_send_chain_key from send_chain_key
        msg_key, next_chain_key = derive_key(self.send_chain_key, MSG_LABEL)
        self.send_chain_key = next_chain_key
        self.send_counter += 1
        return msg_key

    def ratchet_recv(self):
        """
        Move forward on receiving chain:
        - Derive next message key from recv_chain_key
        - Update recv_chain_key
        :return: message_key
        """
        if self.recv_chain_key is None:
            # If no receiving chain key yet, do an initial KDF from root_key
            _, self.recv_chain_key = derive_key(self.root_key, b"first_receive_chain")

        msg_key, next_chain_key = derive_key(self.recv_chain_key, MSG_LABEL)
        self.recv_chain_key = next_chain_key
        self.recv_counter += 1
        return msg_key

    def dh_ratchet(self, their_new_public: x25519.X25519PublicKey):
        """
        If the other side has a new ephemeral public key:
        - root_key, chain_keys = KDF(root_key, DH(our_dh_private, their_new_public))
        - our_dh_private = generate new ephemeral key
        - store their new public DH key
        :param their_new_public:
        """
        dh_shared = self.our_dh_private.exchange(their_new_public)
        # Combine old root key + new shared DH
        new_root_key, ratchet_mat = derive_key(self.root_key + dh_shared, b"dh_ratchet")
        self.root_key = new_root_key

        # Derive two chain keys from material
        ck0, ck1 = derive_key(ratchet_mat, b"chain_keys")

        # Derive new send_chain_key and recv_chain_key
        self.recv_chain_key = ck0
        self.send_chain_key = ck1

        # New ephemeral key pair for our side
        self.our_dh_private = x25519.X25519PrivateKey.generate()

        # Update knowledge of their public key
        self.their_dh_public = their_new_public

        # Reset counters
        self.send_counter = 0
        self.recv_counter = 0


def send_and_receive(author: str,
                     sender_state: DoubleRatchetState,
                     receiver_state: DoubleRatchetState,
                     plaintext: str,
                     crypto: DoubleRatchet):
    # Sender side
    msg_key = sender_state.ratchet_send()
    nonce, ct, tag, enc = crypto.encrypt(plaintext.encode(), msg_key)

    # Receiver side
    sender_pub = sender_state.our_dh_private.public_key()
    # If sender has new DH key, receiver must DH-ratchet
    if sender_pub.public_bytes(Encoding.Raw, PublicFormat.Raw) != \
            receiver_state.their_dh_public.public_bytes(Encoding.Raw, PublicFormat.Raw):
        receiver_state.dh_ratchet(sender_pub)

    recv_key = receiver_state.ratchet_recv()
    recovered, dec_ms = crypto.decrypt(nonce, ct, tag, recv_key)

    print(f"{author:<5} -> {'Bob' if author == 'Alice' else 'Alice'}:"
          f"{recovered.decode()} ({enc:.2f} ms enc / {dec_ms:.2f} ms dec)")


## DEMO
if __name__ == "__main__":
    dr = DoubleRatchet()
    alice_state, bob_state = dr.initial_key_agreement()

    dialogue = [
        ("Alice", "Hi, i am Alice."),
        ("Bob", "Hi Alice, I am Bob."),
        ("Alice", "Rotating my DH key."),
        ("Bob", "I acknowledged your key rotation")
    ]

    for speaker, text in dialogue:
        if speaker == "Alice":
            send_and_receive("Alice", alice_state, bob_state, text, dr)
        else:
            send_and_receive("Bob", bob_state, alice_state, text, dr)
