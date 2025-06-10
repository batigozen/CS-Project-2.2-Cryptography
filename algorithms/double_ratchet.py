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
        self.sessions = {}


    def encrypt(self, plaintext: bytes, sender_id: int, receiver_id: int):
        """
        Encrypt plaintext using AES.
        :param plaintext:
        :param key:
        :return: (nonce, ciphertext, tag, enc_time)
        """
        sender_state = self.sessions[(sender_id, receiver_id)]
        msg_key = sender_state.ratchet_send()
        cipher = AES.new(msg_key, AES.MODE_GCM)

        start_time = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        enc_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return cipher.nonce, ciphertext, tag, enc_time

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes, receiver_id: int, sender_id: int):
        """
        Decrypt ciphertext using AES.
        :param receiver_id: id of the user receiving the message
        :param nonce:
        :param ciphertext: encrypted plaintext
        :param tag:
        :param key:
        :return:
        """
        receiver_state = self.sessions[(receiver_id, sender_id)]
        msg_key = receiver_state.ratchet_recv()
        cipher = AES.new(msg_key, AES.MODE_GCM, nonce=nonce)

        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return plaintext, dec_time
    
    def remove_user(self, user_id):
        to_delete = [pair for pair in self.sessions if user_id in pair]
        for pair in to_delete:
            del self.sessions[pair]

    def update_group(self, old_size, new_size):
        existing_users = list(range(old_size))
        new_user = new_size - 1

        # Generate keys for the new user
        new_priv = x25519.X25519PrivateKey.generate()
        new_pub = new_priv.public_key()

        # Store new user's keys
        for user in existing_users:
            # Get or regenerate existing user's private/public key
            user_priv = x25519.X25519PrivateKey.generate()
            user_pub = user_priv.public_key()

            # Generate shared secrets (user <-> new_user)
            shared_secret1 = user_priv.exchange(new_pub)
            shared_secret2 = new_priv.exchange(user_pub)

            # Derive keys (each direction)
            root_key1, extra1 = derive_key(shared_secret1, b"root_key_init")
            ck_send1, ck_recv1 = derive_key(extra1, b"chain_keys_init")

            root_key2, extra2 = derive_key(shared_secret2, b"root_key_init")
            ck_send2, ck_recv2 = derive_key(extra2, b"chain_keys_init")

            # Set up sessions (both directions)
            self.sessions[(user, new_user)] = DoubleRatchetState(
                root_key=root_key1,
                our_dh_private=user_priv,
                their_dh_public=new_pub,
                send_chain_key=ck_send1,
                recv_chain_key=ck_recv1
            )

            self.sessions[(new_user, user)] = DoubleRatchetState(
                root_key=root_key2,
                our_dh_private=new_priv,
                their_dh_public=user_pub,
                send_chain_key=ck_send2,
                recv_chain_key=ck_recv2
            )


    def initial_key_agreement(self, users):
            """
            Initial key exchange to set up a root key.
            :return: state of both users (Alice's state, Bob's state)
            """
            priv_keys = {}
            pub_keys = {}

            for user in users:
                priv_keys[user] = x25519.X25519PrivateKey.generate()
                pub_keys[user] = priv_keys[user].public_key()

            for sender in users:
                for receiver in users:
                    if sender != receiver:
                        shared_secret = priv_keys[sender].exchange(pub_keys[receiver])
                        root_key, extra = derive_key(shared_secret, b"root_key_init")
                        ck_send, ck_recv = derive_key(extra, b"chain_keys_init")

                        self.sessions[(sender, receiver)] = DoubleRatchetState(
                            root_key=root_key,
                            our_dh_private=priv_keys[sender],
                            their_dh_public=pub_keys[receiver],
                            send_chain_key=ck_send,
                            recv_chain_key=ck_recv
                        )

                        self.sessions[(receiver, sender)] = DoubleRatchetState(
                            root_key=root_key,
                            our_dh_private=priv_keys[receiver],
                            their_dh_public=pub_keys[sender],
                            send_chain_key=ck_recv,
                            recv_chain_key=ck_send
                        )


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

    def __init__(self, root_key, our_dh_private, their_dh_public, send_chain_key, recv_chain_key):
        self.root_key = root_key
        self.our_dh_private = our_dh_private
        self.their_dh_public = their_dh_public
        self.send_chain_key = send_chain_key
        self.recv_chain_key = recv_chain_key

    def ratchet_send(self):
        """
        Move forward on sending chain:
        - Derive next message key from send_chain_key
        - Update send_chain_key
        :return: message_key
        """
        # Derive message_key, next_send_chain_key from send_chain_key
        msg_key, next_chain_key = derive_key(self.send_chain_key, MSG_LABEL)
        self.send_chain_key = next_chain_key
        return msg_key

    def ratchet_recv(self):
        """
        Move forward on receiving chain:
        - Derive next message key from recv_chain_key
        - Update recv_chain_key
        :return: message_key
        """
        msg_key, next_chain_key = derive_key(self.recv_chain_key, MSG_LABEL)
        self.recv_chain_key = next_chain_key
        return msg_key







    
