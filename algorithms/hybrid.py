import random
import time

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


class HybridEncryption:
    def __init__(self, group_size: int = 5, rsa_key_size: int = 2048):
        self.name = "Hybrid"
        self.group_size = group_size
        self.users = {}
        self.enc_keys = {}
        self.session_key = self._gen_session()
        for i in range(group_size):
            self._add_user(f"user_{i}", rsa_key_size)

    def _gen_session(self, size: int = 16):
        return get_random_bytes(size)

    def _pair(self, bits):
        k = RSA.generate(bits)
        return k.publickey(), k

    def _add_user(self, uid, bits):
        pub, priv = self._pair(bits)
        self.users[uid] = {"pub": pub, "priv": priv}
        cipher = PKCS1_OAEP.new(pub)
        self.enc_keys[uid] = cipher.encrypt(self.session_key)

    def encrypt(self, plaintext: bytes, recipient_pub=None):
      if recipient_pub is None:
        start = time.perf_counter()
        aes = AES.new(self.session_key, AES.MODE_CBC)
        ct = aes.encrypt(pad(plaintext, AES.block_size))
        enc_t = (time.perf_counter() - start) * 1000
        return ct, aes.iv, self.enc_keys.copy(), enc_t
      else:
        if not hasattr(self, "_session_keys_cache"):
            self._session_keys_cache = {}
        
        key_id = recipient_pub.export_key()
        if key_id in self._session_keys_cache:
            sk = self._session_keys_cache[key_id]
        else:
            sk = self._gen_session()
            self._session_keys_cache[key_id] = sk

        cipher_rsa = PKCS1_OAEP.new(recipient_pub)
        enc_sk = cipher_rsa.encrypt(sk)
        aes = AES.new(sk, AES.MODE_GCM)
        start = time.perf_counter()
        ct, tag = aes.encrypt_and_digest(plaintext)
        enc_t = (time.perf_counter() - start) * 1000
        return enc_sk, ct, tag, aes.nonce, enc_t


    def decrypt(self, *args):
        if isinstance(args[3], str) or isinstance(args[3], int):
            enc_map, iv, ct, rid = args
            uid = f"user_{rid}" if isinstance(rid, int) else rid
            priv = self.users[uid]["priv"]
            sk = PKCS1_OAEP.new(priv).decrypt(enc_map[uid])
            aes = AES.new(sk, AES.MODE_CBC, iv)
            start = time.perf_counter()
            pt = unpad(aes.decrypt(ct), AES.block_size)
            dec_t = (time.perf_counter() - start) * 1000
            return pt, dec_t
        else:
            enc_sk, ct, tag, nonce, priv = args
            sk = PKCS1_OAEP.new(priv).decrypt(enc_sk)
            aes = AES.new(sk, AES.MODE_GCM, nonce=nonce)
            start = time.perf_counter()
            pt = aes.decrypt_and_verify(ct, tag)
            dec_t = (time.perf_counter() - start) * 1000
            return pt, dec_t

    def update_group(self, old_size, new_size):
        """
        Securely updates the group by adding or removing users and
        establishing a new group session key.
        """
        # --- FIX for add_user ---
        # First, add or remove users from the user list.
        # We assume new users come with pre-generated keys for this model.
        if new_size > old_size:
            # For this simulation, we'll just generate a new key on the fly.
            # In a real system, you'd be given the public key of the new user.
            key_size_bits = self.users["user_0"]["priv"].n.bit_length()
            for i in range(old_size, new_size):
                pub, priv = self._pair(key_size_bits)
                self.users[f"user_{i}"] = {"pub": pub, "priv": priv}

        elif new_size < old_size:
            # Simply remove the user from the dictionary.
            for i in range(new_size, old_size):
                uid = f"user_{i}"
                if uid in self.users:
                    del self.users[uid]

        # --- FIX for remove_user & a secure add_user ---
        # 1. Generate a new session key for the new group composition.
        #    This ensures forward secrecy (removed users can't decrypt) and
        #    backward secrecy (new users can't decrypt old messages).
        self.session_key = self._gen_session()

        # 2. Re-encrypt this NEW session key for all CURRENT members.
        #    This is the main rekeying operation and has O(N) complexity.
        self.enc_keys = {}
        for uid, user_data in self.users.items():
            cipher = PKCS1_OAEP.new(user_data["pub"])
            self.enc_keys[uid] = cipher.encrypt(self.session_key)

        self.group_size = new_size