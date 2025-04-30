# algorithms/hybrid.py
import time

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


class HybridEncryption:
    """
    Very lightweight TreeKEM-like “hybrid” demo:
    * one shared AES session key for the whole group
    * each user stores an RSA-2048 key-pair
    * the session key is wrapped for every user with PKCS-OAEP
    Only what runner.py / dashboard need is implemented.
    """

    def __init__(self, group_size: int = 2, rsa_bits: int = 2048):
        self.name = "Hybrid"
        self.rsa_bits = rsa_bits
        self.users: dict[str, dict[str, RSA.RsaKey]] = {}        # user_id → {pub, priv}
        self.enc_sess_keys: dict[str, bytes] = {}                # user_id → wrapped key
        self.session_key: bytes = self._new_session_key()

        # create the initial group (user_0, user_1, …)
        for idx in range(group_size):
            self.add_user(f"user_{idx}")

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _new_session_key(size: int = 16) -> bytes:
        return get_random_bytes(size)

    def _wrap_for_user(self, user_id: str) -> None:
        pub = self.users[user_id]["pub"]
        self.enc_sess_keys[user_id] = PKCS1_OAEP.new(pub).encrypt(self.session_key)

    # ------------------------------------------------------------------ public API
    def add_user(self, user_id: str) -> None:
        """Generate RSA key-pair for a *new* user and wrap the current session key."""
        if user_id in self.users:
            return
        key = RSA.generate(self.rsa_bits)
        self.users[user_id] = {"pub": key.publickey(), "priv": key}
        self._wrap_for_user(user_id)

    # ------------------------------------------------ encryption / decryption ----
    def encrypt(self, plaintext: bytes, user_id: str):
        """
        AES-CBC with shared session key.
        The dashboard passes user_N – if it does not exist yet we create it on-the-fly.
        Returns (ciphertext, iv, wrapped_key_for_user, enc_time_ms)
        """
        if user_id not in self.users:          #  <-- automatic “lazy” join
            self.add_user(user_id)

        cipher = AES.new(self.session_key, AES.MODE_CBC)
        t0 = time.perf_counter()
        ct = cipher.encrypt(pad(plaintext, AES.block_size))
        enc_ms = (time.perf_counter() - t0) * 1000

        return ct, cipher.iv, self.enc_sess_keys[user_id], enc_ms

    def decrypt(self, wrapped_key: bytes, iv: bytes, ciphertext: bytes, user_id: str):
        """
        Unwrap the session key with *user_id*’s private RSA key then AES-CBC decrypt.
        Returns (plaintext, dec_time_ms)
        """
        if user_id not in self.users:
            raise ValueError(f"unknown user_id {user_id}")

        priv = self.users[user_id]["priv"]
        t0 = time.perf_counter()
        sess = PKCS1_OAEP.new(priv).decrypt(wrapped_key)
        dec = unpad(AES.new(sess, AES.MODE_CBC, iv).decrypt(ciphertext), AES.block_size)
        dec_ms = (time.perf_counter() - t0) * 1000
        return dec, dec_ms

    # ------------------------------------------------ group-size changes ----------
    def update_group(self, old_size: int, new_size: int):
        """
        runner.py only calls this for TreeKEM, but we keep a no-op stub
        so that Hybrid can be switched in without crashes.
        """
        return 0.0
