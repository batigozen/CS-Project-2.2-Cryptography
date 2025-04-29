import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


class HybridEncryption:
    """
    Hybrid = AES-CBC for payload + RSA-OAEP for the per-message AES key
    (one RSA encryption per user, so enc_time ∝ group size)
    """

    @staticmethod
    def _gen_session_key(n: int = 32) -> bytes:      
        return get_random_bytes(n)

    @staticmethod
    def _gen_rsa_pair():
        k = RSA.generate(2048)
        return k.publickey(), k                      


    def __init__(self, group_size: int = 5):
        self.name = "HybridEncryption"
        self.users = {}                               # user_id → {pub, priv}
        self.current_group_key = self._gen_session_key()
        self.encrypted_group_keys = {}                # user_id → RSA(blob)
        for i in range(group_size):
            self.add_user(f"user_{i}")

    def add_user(self, user_id: str):
        if user_id in self.users:
            return
        pub, priv = self._gen_rsa_pair()
        self.users[user_id] = {"public_key": pub, "private_key": priv}
        self._encrypt_group_key_for(user_id)

    def _encrypt_group_key_for(self, user_id: str):
        pub = self.users[user_id]["public_key"]
        self.encrypted_group_keys[user_id] = PKCS1_OAEP.new(pub).encrypt(
            self.current_group_key
        )
    @staticmethod
    def _encapsulate(pub, key_bytes: bytes):
        t0 = time.perf_counter()
        blob = PKCS1_OAEP.new(pub).encrypt(key_bytes)
        return blob, (time.perf_counter() - t0) * 1000  # ms

    @staticmethod
    def _decapsulate(priv, blob: bytes):
        t0 = time.perf_counter()
        key = PKCS1_OAEP.new(priv).decrypt(blob)
        return key, (time.perf_counter() - t0) * 1000

    def encrypt(self, plaintext: bytes):
        """
        Returns
        -------
        ciphertext : bytes
        iv         : bytes
        enc_keys   : list[bytes]  (order = sorted(self.users))
        enc_time   : float (ms)
        """
        t0 = time.perf_counter()

        # fresh per-message AES key
        msg_key = self._gen_session_key()

        cipher_aes = AES.new(msg_key, AES.MODE_CBC)
        ciphertext = cipher_aes.encrypt(pad(plaintext, AES.block_size))
        iv = cipher_aes.iv

        # RSA-encrypt that key once per user
        enc_keys = []
        for uid in sorted(self.users.keys()):
            pub = self.users[uid]["public_key"]
            enc_keys.append(PKCS1_OAEP.new(pub).encrypt(msg_key))

        enc_time = (time.perf_counter() - t0) * 1000
        return ciphertext, iv, enc_keys, enc_time

    def decrypt(self,
                encrypted_keys: list[bytes],
                iv: bytes,
                ciphertext: bytes,
                user_id: str):
        """
        Decrypt as *user_id*.
        Returns plaintext, total_dec_time_ms
        """
        if user_id not in self.users:
            raise ValueError("unknown user")

        idx = sorted(self.users.keys()).index(user_id)
        priv = self.users[user_id]["private_key"]

        # RSA → AES key
        msg_key, rsa_ms = self._decapsulate(priv, encrypted_keys[idx])

        # AES → plaintext
        t0 = time.perf_counter()
        plaintext = unpad(AES.new(msg_key, AES.MODE_CBC, iv).decrypt(ciphertext),
                          AES.block_size)
        aes_ms = (time.perf_counter() - t0) * 1000

        return plaintext, rsa_ms + aes_ms

    def update_group(self, old_size: int, new_size: int):
        """
        Grow or shrink to new_size, then generate a *fresh* group key
        and RSA-encrypt it for every remaining user.
        Returns rekey_time_ms
        """
        # grow
        for i in range(old_size, new_size):
            self.add_user(f"user_{i}")

        # shrink
        if new_size < old_size:
            for i in range(new_size, old_size):
                uid = f"user_{i}"
                self.users.pop(uid, None)
                self.encrypted_group_keys.pop(uid, None)

        # full re-key for everyone
        t0 = time.perf_counter()
        self.current_group_key = self._gen_session_key()
        for uid in self.users:
            self._encrypt_group_key_for(uid)
        return (time.perf_counter() - t0) * 1000

    def simulate_key_exchange(self):
        """
        Pick first user, encapsulate & decapsulate a fresh key
        Returns (encrypted_blob, decrypted_key, enc_time, dec_time)
        """
        uid = sorted(self.users.keys())[0]
        fresh_key = self._gen_session_key()

        blob, enc_ms = self._encapsulate(self.users[uid]["public_key"],
                                         fresh_key)
        key_out, dec_ms = self._decapsulate(self.users[uid]["private_key"],
                                            blob)
        assert key_out == fresh_key
        return blob, key_out, enc_ms, dec_ms

    def print_tree(self):
        print(f"HybridEncryption state")
        print(f"Users : {len(self.users)}")
        print(f"Group key : {len(self.current_group_key)*8} bits")
        for i, uid in enumerate(sorted(self.users)):
            bits = self.users[uid]["public_key"].size_in_bits()
            print(f"{i:02d}  {uid}  |  RSA-{bits}")
        print("-" * 60)

if __name__ == "__main__":
    hy = HybridEncryption(group_size=5)
    hy.print_tree()

    # message test
    msg = b"hello hybrid group"
    ct, iv, blobs, enc_ms = hy.encrypt(msg)
    print(f"encrypt → {enc_ms:.2f} ms  (5 users)")

    pt, dec_ms = hy.decrypt(blobs, iv, ct, user_id="user_3")
    print(f"decrypt @user_3 → {dec_ms:.2f} ms  |  {pt.decode()}")

    # membership changes
    print("join: rekey", hy.update_group(5, 8), "ms")
    print("leave: rekey", hy.update_group(8, 3), "ms")

    # key-exchange demo
    blob, key_out, ems, dms = hy.simulate_key_exchange()
    print(f"simulate_key_exchange → {ems:.2f}/{dms:.2f} ms")
