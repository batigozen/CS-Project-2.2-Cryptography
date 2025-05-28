import hashlib
import time
import os
from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256
from typing import Dict, Tuple, List, Optional

MSG_LABEL = b"msg"
HKDF_LEN = 64
CHECK_STRIDE = 32


def derive_key(ck: bytes) -> Tuple[bytes, bytes]:
    """
    One HMAC per step:
    mk = HMAC(ck, 0x01)
    ck' = HMAC(ck, 0x02)
    Same security as HKDF, 2x faster
    """
    mk = HMAC.new(ck, b"\x01", SHA256).digest()[:32]
    ck_next = HMAC.new(ck, b"\x02", SHA256).digest()
    return mk, ck_next


def _hash(left: bytes, right: bytes) -> bytes:
    h = hashlib.sha256()
    h.update(left)
    h.update(right)
    return h.digest()


class TreeNodeR:
    __slots__ = ("secret", "left", "right", "parent")

    def __init__(self, secret: bytes):
        self.secret = secret
        self.left: Optional[TreeNodeR] = None
        self.right: Optional[TreeNodeR] = None
        self.parent: Optional[TreeNodeR] = None


class Ratchet:

    def __init__(self):
        self.name = "RatchetTree"

        self._epoch: int = 0
        self._root: Optional[TreeNodeR] = None
        self._leaf: Dict[int, TreeNodeR] = {}

        # one send-chain per sender and epoch
        self._send: Dict[int, RatchetState] = {}
        # last index seen from every sender (adds replay-protection)
        self._last_seen: Dict[int, Dict[int, int]] = {}

    def encrypt(self, plaintext: bytes, sender_id: int, receiver_id: int):
        """
        Encrypt using the sender's symmetric chain
        """
        state = self._send[sender_id]
        msg_key = state.next_msg_key()

        cipher = AES.new(msg_key, AES.MODE_GCM)
        t0 = time.perf_counter()
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        enc_time = (time.perf_counter() - t0) * 1000
        header = self.pack_header(sender_id, state.index - 1)

        return header + cipher.nonce, ciphertext, tag, enc_time

    def decrypt(self, hdr_nonce: bytes, ciphertext: bytes, tag: bytes, receiver_id: int, sender_id: int):
        """
        Decrypt ciphertext using AES.
        """
        hdr, nonce = hdr_nonce[:12], hdr_nonce[12:]
        e, s, i = self.unpack_header(hdr)

        if e != self._epoch:
            raise ValueError("Old/Future epoch ")

        receiver_tbl = self._last_seen.setdefault(receiver_id, {})
        last = receiver_tbl.get(s, -1)
        if i <= last:
            raise ValueError("Replay")
        receiver_tbl[s] = i

        ck, base = self.load_ckpt(receiver_tbl, i, s)
        for _ in range(i - base + 1):
            mk, ck = derive_key(ck)
        self.store_ckpt(receiver_tbl, i, ck)

        cipher = AES.new(mk, AES.MODE_GCM, nonce=nonce)
        start_time = time.perf_counter()
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        dec_time = (time.perf_counter() - start_time) * 1000  # Convert to ms

        return plaintext, dec_time

    def update_path(self, node: TreeNodeR) -> None:
        """
        Re-hash parents up to root -- O(log N)
        :param node:
        :return:
        """
        while node.parent:
            p = node.parent
            left, right = p.left.secret, p.right.secret
            p.secret = _hash(left, right)
            node = p

    def add_user(self, new_id: int) -> None:
        """
        Add one new leaf as the right child of a parent hanging off
        the current root.
        :param new_id:
        :return:
        """
        leaf = TreeNodeR(os.urandom(32))
        old_root = self._root
        parent_secret = _hash(old_root.secret, leaf.secret)
        parent = TreeNodeR(parent_secret)
        parent.left, parent.right = old_root, leaf
        old_root.parent = leaf.parent = parent
        self._root = parent

        self._leaf[new_id] = leaf
        self.update_path(leaf)
        self.rekey_all()

    def remove_user(self, id: int) -> None:
        """
        Remove a leaf and collapse its parent (re-attach sibling)
        :param id:
        :return:
        """
        leaf = self._leaf.pop(id)
        parent = leaf.parent
        if parent is None:  # If only member
            self._root = None
            return
        sibling = parent.left if parent.right is leaf else parent.right
        grand = parent.parent
        if grand is None:
            self._root = sibling
            sibling.parent = None
        else:
            if grand.left is parent:
                grand.left = sibling
            else:
                grand.right = sibling
            sibling.parent = grand
            self.update_path(sibling)

        self.rekey_all()

    def update_group(self, old_size, new_size):
        """
        If new_size == old_size + 1 -> add user (id = old_size)
        If new_size == old_size - 1 -> remove the last users
        Else rebuild tree from scratch
        :param old_size:
        :param new_size:
        :return:
        """
        if new_size == old_size + 1:
            self.add_user(new_size - 1)
        elif new_size == old_size - 1:
            self.remove_user(old_size - 1)
        else:
            self.initial_key_agreement(list(range(new_size)))

    def initial_key_agreement(self, users):
        """
        Build a binary tree over the user ID and derive the first group
        root secret. Then give every participant a sender chain
        :param users:
        :return:
        """
        leaves: List[TreeNodeR] = []
        for id in users:
            leaf_secret = os.urandom(32)
            node = TreeNodeR(leaf_secret)
            self._leaf[id] = node
            leaves.append(node)

        while len(leaves) > 1:
            new_level: List[TreeNodeR] = []
            it = iter(leaves)
            for left in it:
                right = next(it, None)
                if right is None:
                    new_level.append(left)
                    continue
                parent_secret = _hash(left.secret, right.secret)
                parent = TreeNodeR(parent_secret)
                parent.left, parent.right = left, right
                left.parent = right.parent = parent
                new_level.append(parent)
            leaves = new_level

        self._root = leaves[0]

        self._epoch = 0
        self.rekey_all()

    def rekey_all(self):
        """
        Derive sender chains from the current root secret
        :return:
        """
        self._send.clear()
        self._last_seen = {rid: {} for rid in self._leaf.keys()}
        self._seed = {}
        for id in self._leaf.keys():
            ck0 = HMAC.new(self._root.secret, f"sender{id}".encode(), SHA256).digest()
            self._send[id] = RatchetState(ck0)
            self._seed[id] = ck0

    def pack_header(self, sender_id: int, index: int) -> bytes:
        return (self._epoch.to_bytes(4, 'big') +
                sender_id.to_bytes(4, 'big') +
                index.to_bytes(4, 'big'))

    def unpack_header(self, hdr: bytes):
        e = int.from_bytes(hdr[0:4], 'big')
        s = int.from_bytes(hdr[4:8], 'big')
        i = int.from_bytes(hdr[8:12], 'big')
        return e, s, i

    def store_ckpt(self, receiver_tbl, idx, ck):
        if idx % CHECK_STRIDE == CHECK_STRIDE - 1:
            receiver_tbl.setdefault('ckpt', {})[idx // CHECK_STRIDE] = ck

    def load_ckpt(self, receiver_tbl, idx, s):
        m = idx // CHECK_STRIDE
        return receiver_tbl.get('ckpt', {}).get(m, self._seed[s]), m * CHECK_STRIDE


class RatchetState:
    """
    Single symmetric sender-key chain per sender
    """
    __slots__ = ("ck", "index")

    def __init__(self, chain_key: bytes):
        self.ck = chain_key
        self.index = 0

    def next_msg_key(self) -> bytes:
        mk, self.ck = derive_key(self.ck)
        self.index += 1
        return mk
