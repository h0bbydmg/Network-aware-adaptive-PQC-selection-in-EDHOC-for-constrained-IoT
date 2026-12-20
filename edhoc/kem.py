"""Key-establishment mechanisms behind one interface."""
from cryptography.hazmat.primitives.asymmetric import ec

from .suites import *  # noqa: F401,F403
from .suites import CT_LEN, NAMES, PK_LEN, SUITE_MLKEM512, SUITE_MLKEM768, SUITE_MLKEM1024, SUITE_P256

_MLKEM = None


def _mlkem(suite):
    global _MLKEM
    if _MLKEM is None:
        from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
        _MLKEM = {SUITE_MLKEM512: ML_KEM_512, SUITE_MLKEM768: ML_KEM_768,
                  SUITE_MLKEM1024: ML_KEM_1024}
    return _MLKEM[suite]


def _x_only(pub: ec.EllipticCurvePublicKey) -> bytes:
    return pub.public_numbers().x.to_bytes(32, "big")


def _from_x(x: bytes) -> ec.EllipticCurvePublicKey:
    if len(x) != 32:
        raise ValueError("compact P-256 value must be 32 bytes")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x02" + x)


class KEMContext:
    def __init__(self, suite: int):
        if suite not in NAMES:
            raise ValueError(f"unknown suite {suite}")
        self.suite = suite
        self.name = NAMES[suite]
        self.pk_len = PK_LEN[suite]
        self.ct_len = CT_LEN[suite]

    def generate_keypair(self):
        """Returns (public bytes sent as G_X, secret object)."""
        if self.suite == SUITE_P256:
            sk = ec.generate_private_key(ec.SECP256R1())
            return _x_only(sk.public_key()), sk
        ek, dk = _mlkem(self.suite).keygen()
        return ek, dk

    def encapsulate(self, pk: bytes):
        """Responder side. Returns (G_Y bytes, shared secret G_XY)."""
        if len(pk) != self.pk_len:
            raise ValueError(f"{self.name}: bad public key length {len(pk)}")
        if self.suite == SUITE_P256:
            eph = ec.generate_private_key(ec.SECP256R1())
            ss = eph.exchange(ec.ECDH(), _from_x(pk))
            return _x_only(eph.public_key()), ss
        ss, ct = _mlkem(self.suite).encaps(pk)
        return ct, ss

    def decapsulate(self, sk, ct: bytes) -> bytes:
        if len(ct) != self.ct_len:
            raise ValueError(f"{self.name}: bad ciphertext length {len(ct)}")
        if self.suite == SUITE_P256:
            return sk.exchange(ec.ECDH(), _from_x(ct))
        return _mlkem(self.suite).decaps(sk, ct)
