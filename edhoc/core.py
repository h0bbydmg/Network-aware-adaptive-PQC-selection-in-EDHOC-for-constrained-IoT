"""EDHOC (RFC 9528) method 0 with the key exchange replaced by a KEM (Sec. 9.4)."""
import hashlib
import hmac
import io
import os
import random

import cbor2
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .kem import KEMContext, NAMES, NIST_CATEGORY

METHOD_SIG_SIG = 0
HASH_LEN = 32
KEY_LEN = 16
IV_LEN = 13
TAG_LEN = 8

EAD_PADDING = 0
EAD_NET_HINT = 1000
EAD_MULTIKEY = 1001

CBOR_TRUE = b"\xf5"


class EdhocError(Exception):
    def __init__(self, msg, err_code=1, suites_r=None):
        super().__init__(msg)
        self.err_code = err_code
        self.suites_r = suites_r

    def to_message(self) -> bytes:
        if self.err_code == 2:
            return enc(2, self.suites_r)
        return enc(1, str(self))


def enc(*items) -> bytes:
    return b"".join(cbor2.dumps(i) for i in items)


def dec_seq(data: bytes) -> list:
    fp = io.BytesIO(data)
    d = cbor2.CBORDecoder(fp)
    out = []
    while fp.tell() < len(data):
        out.append(d.decode())
    return out


def split_first_item(data: bytes):
    """Returns (first CBOR item, remaining bytes)."""
    fp = io.BytesIO(data)
    item = cbor2.CBORDecoder(fp).decode()
    return item, data[fp.tell():]


def H(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def edhoc_kdf(prk: bytes, label: int, context: bytes, length: int) -> bytes:
    info = enc(label, context, length)
    return HKDFExpand(hashes.SHA256(), length, info).derive(prk)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def random_conn_id(avoid=None) -> int:
    while True:
        c = random.SystemRandom().randint(-24, 23)
        if c != avoid:
            return c


def ead_items(pairs) -> bytes:
    out = b""
    for label, value in pairs:
        out += enc(label) if value is None else enc(label, value)
    return out


def parse_ead(items: list) -> dict:
    """Parses a flat list of ead_label[, ead_value] items into a dict."""
    out, i = {}, 0
    while i < len(items):
        label = items[i]
        if not isinstance(label, int):
            raise EdhocError("malformed EAD")
        value = None
        if i + 1 < len(items) and isinstance(items[i + 1], bytes):
            value = items[i + 1]
            i += 1
        out[label] = value
        i += 1
    return out


def padding_ead(n: int) -> bytes:
    return ead_items([(EAD_PADDING, b"\x00" * n)]) if n > 0 else b""


def net_hint(rtt_ms, loss) -> bytes:
    rtt10 = -1 if rtt_ms is None else int(round(rtt_ms * 10))
    return enc([rtt10, int(round(loss * 1000))])


def parse_net_hint(value: bytes):
    rtt10, permille = cbor2.loads(value)
    return (None if rtt10 < 0 else rtt10 / 10.0), permille / 1000.0


class Credential:
    """Fixed ES256 test credential (CCS-like map), identified by a 1-byte kid."""

    def __init__(self, name: str, kid_int: int):
        scalar = int.from_bytes(H(b"edhoc-testbed-" + name.encode()), "big")
        n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
        self.sk = ec.derive_private_key(scalar % (n - 1) + 1, ec.SECP256R1())
        self.pk = self.sk.public_key()
        nums = self.pk.public_numbers()
        self.kid_int = kid_int
        self.kid = cbor2.dumps(kid_int)
        self.id_cred = enc({4: self.kid})
        self.id_cred_pt = enc(kid_int)
        self.cred = enc({2: name, 8: {1: {1: 2, 2: self.kid, -1: 1,
                                          -2: nums.x.to_bytes(32, "big"),
                                          -3: nums.y.to_bytes(32, "big")}}})

    def matches(self, item) -> bool:
        if isinstance(item, int):
            return item == self.kid_int
        return isinstance(item, dict) and item == cbor2.loads(self.id_cred)

    def sign(self, protected: bytes, external_aad: bytes, payload: bytes) -> bytes:
        tbs = enc(["Signature1", protected, external_aad, payload])
        r, s = decode_dss_signature(self.sk.sign(tbs, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, sig: bytes, protected: bytes, external_aad: bytes, payload: bytes):
        tbs = enc(["Signature1", protected, external_aad, payload])
        if len(sig) != 64:
            raise EdhocError("bad signature length")
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                   int.from_bytes(sig[32:], "big"))
        try:
            self.pk.verify(der, tbs, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise EdhocError("signature verification failed")


CRED_I = Credential("initiator", -12)
CRED_R = Credential("responder", -19)
CREDS_BY_KID = {CRED_I.kid_int: CRED_I, CRED_R.kid_int: CRED_R}
DEFAULT_PEERS = (CRED_I, CRED_R)


def find_cred(item, peers):
    for c in peers:
        if c.matches(item):
            return c
    return None


def mac_context(c_r, cred, th, ead):
    """context_2 = << C_R, ID_CRED_R, TH_2, CRED_R, ? EAD_2 >> (C_R omitted for context_3)."""
    return (b"" if c_r is None else enc(c_r)) + cred.id_cred + enc(th) + cred.cred + ead


def suites_i_encode(suites):
    """SUITES_I: an int if one suite, else an array whose last element is selected."""
    return suites[0] if len(suites) == 1 else list(suites)


class InitiatorSession:
    """suites:      SUITES_I in preference order, the last one is selected."""

    def __init__(self, suites, multikey=False, hint=None, pad3=0, cred=CRED_I,
                 kem_factory=KEMContext, c_i=None, peers=DEFAULT_PEERS):
        self.kem_factory = kem_factory
        self.fixed_c_i = c_i
        self.peers = peers
        self.suites = list(suites)
        self.multikey = multikey
        self.hint = hint
        self.pad3 = pad3
        self.cred = cred
        self.keys = {}
        self.selected = None
        self.prk_out = None

    def build_msg1(self) -> bytes:
        if self.multikey:
            pk_map = {}
            for s in self.suites:
                pk, sk = self.kem_factory(s).generate_keypair()
                self.keys[s] = sk
                pk_map[s] = pk
            g_x = cbor2.dumps(pk_map)
        else:
            s = self.suites[-1]
            g_x, sk = self.kem_factory(s).generate_keypair()
            self.keys[s] = sk
        self.c_i = random_conn_id() if self.fixed_c_i is None else self.fixed_c_i
        ead = []
        if self.hint is not None:
            ead.append((EAD_NET_HINT, net_hint(*self.hint)))
        if self.multikey:
            ead.append((EAD_MULTIKEY, None))
        self.message_1 = enc(METHOD_SIG_SIG, suites_i_encode(self.suites), g_x,
                             self.c_i) + ead_items(ead)
        return self.message_1

    def process_msg2(self, message_2: bytes) -> bytes:
        """Verifies message_2 and returns message_3."""
        items = dec_seq(message_2)
        if self.multikey:
            if len(items) != 2:
                raise EdhocError("malformed message_2")
            selected, g_y_ct2 = items
            if selected not in self.keys:
                raise EdhocError("responder selected a suite that was not offered")
        else:
            if len(items) != 1 or not isinstance(items[0], bytes):
                raise EdhocError(f"malformed message_2: {items!r:.80}")
            selected, g_y_ct2 = self.suites[-1], items[0]
        self.selected = selected
        kem = self.kem_factory(selected)
        g_y, ct2 = g_y_ct2[:kem.ct_len], g_y_ct2[kem.ct_len:]
        g_xy = kem.decapsulate(self.keys[selected], g_y)

        th2_in = enc(g_y, H(self.message_1))
        if self.multikey:
            th2_in += enc(selected)
        th_2 = H(th2_in)
        prk_2e = hkdf_extract(th_2, g_xy)
        pt2 = xor(ct2, edhoc_kdf(prk_2e, 0, th_2, len(ct2)))
        try:
            p = dec_seq(pt2)
            c_r, id_cred_r, sig2 = p[0], p[1], p[2]
            ead2 = enc(*p[3:]) if len(p) > 3 else b""
            cred_r = find_cred(id_cred_r, self.peers)
            if not isinstance(sig2, bytes) or not isinstance(c_r, (int, bytes)):
                raise ValueError
        except Exception:
            raise EdhocError("PLAINTEXT_2 does not decode (wrong shared secret?)")
        if cred_r is None:
            raise EdhocError("unknown ID_CRED_R")
        prk_3e2m = prk_2e
        mac_2 = edhoc_kdf(prk_3e2m, 2, mac_context(c_r, cred_r, th_2, ead2), HASH_LEN)
        cred_r.verify(sig2, cred_r.id_cred, enc(th_2) + cred_r.cred + ead2, mac_2)
        self.c_r = c_r
        self.pt2 = pt2

        th_3 = H(enc(th_2) + pt2 + cred_r.cred)
        ead3 = padding_ead(self.pad3)
        prk_4e3m = prk_3e2m
        mac_3 = edhoc_kdf(prk_4e3m, 6, mac_context(None, self.cred, th_3, ead3), HASH_LEN)
        sig3 = self.cred.sign(self.cred.id_cred, enc(th_3) + self.cred.cred + ead3, mac_3)
        pt3 = self.cred.id_cred_pt + enc(sig3) + ead3
        self.pt3 = pt3
        k_3 = edhoc_kdf(prk_3e2m, 3, th_3, KEY_LEN)
        iv_3 = edhoc_kdf(prk_3e2m, 4, th_3, IV_LEN)
        ct3 = AESCCM(k_3, tag_length=TAG_LEN).encrypt(iv_3, pt3, enc(["Encrypt0", b"", th_3]))
        th_4 = H(enc(th_3) + pt3 + self.cred.cred)
        self.prk_out = edhoc_kdf(prk_4e3m, 7, th_4, HASH_LEN)
        self.message_3 = enc(ct3)
        return self.message_3


class Responder:
    """supported:  suites the responder accepts."""

    def __init__(self, supported, min_category=0, selector_factory=None, pad2=0,
                 cred=CRED_R, kem_factory=KEMContext, c_r=None, peers=DEFAULT_PEERS):
        self.kem_factory = kem_factory
        self.fixed_c_r = c_r
        self.peers = peers
        self.supported = list(supported)
        self.min_category = min_category
        self.selector_factory = selector_factory
        self.selectors = {}
        self.pad2 = pad2
        self.cred = cred
        self.sessions = {}
        self.last_choice = {}

    def _acceptable(self, s):
        return s in self.supported and NIST_CATEGORY.get(s, 0) >= self.min_category

    def handle_msg1(self, message_1: bytes, peer="peer"):
        items = dec_seq(message_1)
        if len(items) < 4:
            raise EdhocError("malformed message_1")
        method, suites_i, g_x, c_i = items[:4]
        ead = parse_ead(items[4:])
        if method != METHOD_SIG_SIG:
            raise EdhocError("unsupported method")
        offered = suites_i if isinstance(suites_i, list) else [suites_i]
        hint = parse_net_hint(ead[EAD_NET_HINT]) if EAD_NET_HINT in ead else None

        if EAD_MULTIKEY in ead:
            pk_map = cbor2.loads(g_x)
            choices = [s for s in offered if self._acceptable(s) and s in pk_map]
            if not choices:
                raise EdhocError("no acceptable suite offered", 2, self._suites_r())
            selected, target = choices[0], choices[0]
            if self.selector_factory is not None and hint is not None:
                sel = self.selectors.setdefault(peer, self.selector_factory(peer))
                selected, target = sel.step(hint[1], hint[0], allowed=choices)
            g_x_sel = pk_map[selected]
        else:
            selected = offered[-1]
            if not self._acceptable(selected) or any(self._acceptable(s) for s in offered[:-1]):
                raise EdhocError("wrong selected cipher suite", 2, self._suites_r())
            target = selected
            g_x_sel = g_x

        kem = self.kem_factory(selected)
        g_y, g_xy = kem.encapsulate(g_x_sel)
        th2_in = enc(g_y, H(message_1))
        if EAD_MULTIKEY in ead:
            th2_in += enc(selected)
        th_2 = H(th2_in)
        prk_2e = hkdf_extract(th_2, g_xy)
        if self.fixed_c_r is not None:
            c_r = self.fixed_c_r
        else:
            c_r = random_conn_id(avoid=c_i)
            while c_r in self.sessions:
                c_r = random_conn_id(avoid=c_i)
        ead2 = padding_ead(self.pad2)
        prk_3e2m = prk_2e
        mac_2 = edhoc_kdf(prk_3e2m, 2, mac_context(c_r, self.cred, th_2, ead2), HASH_LEN)
        sig2 = self.cred.sign(self.cred.id_cred, enc(th_2) + self.cred.cred + ead2, mac_2)
        pt2 = enc(c_r) + self.cred.id_cred_pt + enc(sig2) + ead2
        ct2 = xor(pt2, edhoc_kdf(prk_2e, 0, th_2, len(pt2)))
        message_2 = enc(g_y + ct2)
        if EAD_MULTIKEY in ead:
            message_2 = enc(selected) + message_2
        th_3 = H(enc(th_2) + pt2 + self.cred.cred)
        self.sessions[c_r] = {"prk_3e2m": prk_3e2m, "th_3": th_3, "selected": selected}
        self.last_choice[peer] = (selected, target, hint)
        return message_2, {"selected": selected, "target": target, "hint": hint, "c_r": c_r}

    def handle_msg3(self, c_r, message_3: bytes) -> bytes:
        sess = self.sessions.pop(c_r, None)
        if sess is None:
            raise EdhocError("unknown C_R")
        items = dec_seq(message_3)
        if len(items) != 1 or not isinstance(items[0], bytes):
            raise EdhocError("malformed message_3")
        th_3, prk_3e2m = sess["th_3"], sess["prk_3e2m"]
        k_3 = edhoc_kdf(prk_3e2m, 3, th_3, KEY_LEN)
        iv_3 = edhoc_kdf(prk_3e2m, 4, th_3, IV_LEN)
        try:
            pt3 = AESCCM(k_3, tag_length=TAG_LEN).decrypt(
                iv_3, items[0], enc(["Encrypt0", b"", th_3]))
        except InvalidTag:
            raise EdhocError("CIPHERTEXT_3 authentication failed")
        p = dec_seq(pt3)
        id_cred_i, sig3 = p[0], p[1]
        ead3 = enc(*p[2:]) if len(p) > 2 else b""
        cred_i = find_cred(id_cred_i, self.peers)
        if cred_i is None:
            raise EdhocError("unknown ID_CRED_I")
        mac_3 = edhoc_kdf(prk_3e2m, 6, mac_context(None, cred_i, th_3, ead3), HASH_LEN)
        cred_i.verify(sig3, cred_i.id_cred, enc(th_3) + cred_i.cred + ead3, mac_3)
        th_4 = H(enc(th_3) + pt3 + cred_i.cred)
        return edhoc_kdf(prk_3e2m, 7, th_4, HASH_LEN)

    def _suites_r(self):
        ok = [s for s in self.supported if NIST_CATEGORY.get(s, 0) >= self.min_category]
        return ok[0] if len(ok) == 1 else ok


BLOCK_SIZE = 1024


def n_blocks(payload_len: int, block=BLOCK_SIZE) -> int:
    return max(1, -(-payload_len // block))


def exchanges(m1_payload, m2_payload, m3_payload, block=BLOCK_SIZE) -> int:
    """CoAP request/response exchanges in a handshake."""
    return n_blocks(m1_payload, block) + n_blocks(m2_payload, block) - 1 + n_blocks(m3_payload, block)


def local_handshake(suites, multikey=False, hint=None, responder=None, pad2=0, pad3=0):
    """In-process handshake, used for sizes and the self-test."""
    r = responder or Responder(list(NAMES.keys()), pad2=pad2)
    i = InitiatorSession(suites, multikey=multikey, hint=hint, pad3=pad3)
    m1 = CBOR_TRUE + i.build_msg1()
    m2, info = r.handle_msg1(m1[1:])
    m3_body = i.process_msg2(m2)
    m3 = enc(i.c_r) + m3_body
    c_r, rest = split_first_item(m3)
    prk_r = r.handle_msg3(c_r, rest)
    assert prk_r == i.prk_out, "PRK_out mismatch"
    return {"selected": info["selected"], "multikey": multikey,
            "msg1": len(m1), "msg2": len(m2), "msg3": len(m3),
            "blocks1": n_blocks(len(m1)), "blocks2": n_blocks(len(m2)),
            "blocks3": n_blocks(len(m3)), "exchanges": exchanges(len(m1), len(m2), len(m3)),
            "prk_out": i.prk_out, "messages": (m1, m2, m3), "plaintexts": (i.pt2, i.pt3)}


class _ForcedSelector:
    def __init__(self, suite):
        self.suite = suite

    def step(self, loss, rtt, allowed=None):
        return self.suite, self.suite


def exchange_table(suites, multikey=False, pad2=0, pad3=0):
    """{suite: E_k}. Single-key: message_1 carries only that suite's key."""
    out = {}
    for s in suites:
        if multikey:
            r = Responder(list(NAMES), pad2=pad2,
                          selector_factory=lambda peer, s=s: _ForcedSelector(s))
            res = local_handshake(suites, multikey=True, hint=(50.0, 0.0), responder=r,
                                  pad3=pad3)
        else:
            res = local_handshake([s], responder=Responder(list(NAMES), pad2=pad2),
                                  hint=(50.0, 0.0), pad3=pad3)
        assert res["selected"] == s
        out[s] = res["exchanges"]
    return out
