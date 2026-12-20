"""Conformance check against the RFC 9529 trace of EDHOC method 0 (Section 2)."""
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cbor2  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import (  # noqa: E402
    X25519PrivateKey, X25519PublicKey)

from edhoc import core  # noqa: E402
from edhoc.core import (H, HASH_LEN, InitiatorSession, Responder, edhoc_kdf, enc,  # noqa: E402
                        hkdf_extract)

URL = "https://www.rfc-editor.org/rfc/rfc9529.txt"
HEADER = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((Raw Value|CBOR Data Item|CBOR Sequence)\)"
                    r"\s+\((\d+) bytes?\)\s*$")
HEXLINE = re.compile(r"^\s*[0-9a-f]{2}( [0-9a-f]{2})*\s*$")


def load_text(path):
    if path:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    with urllib.request.urlopen(URL, timeout=30) as r:
        return r.read().decode("utf-8", errors="replace")


def section2(text):
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if re.match(r"^2\.\s+Authentication", l))
    end = next(i for i in range(start + 1, len(lines)) if re.match(r"^3\.\s+\S", lines[i]))
    return lines[start:end]


def parse(lines):
    """{(name, kind): bytes}, first occurrence of each."""
    vals, i = {}, 0
    while i < len(lines):
        m = HEADER.match(lines[i])
        if not m:
            i += 1
            continue
        name, kind, n = m.group(1), m.group(2), int(m.group(3))
        out, j = [], i + 1
        while len(out) < n and j < len(lines):
            if HEADER.match(lines[j]):
                break
            if HEXLINE.match(lines[j]):
                out += lines[j].split()
            j += 1
        if len(out) == n:
            vals.setdefault((name, kind), bytes.fromhex("".join(out)))
        i = j
    return vals


def get(vals, name, *kinds):
    for k in kinds:
        if (name, k) in vals:
            return vals[(name, k)], k
    return None, None


def conn_id_item(raw):
    """RFC 9528 Sec. 3.3.2: a one-byte ID that is a CBOR int encoding is sent as that int."""
    if len(raw) == 1 and (raw[0] <= 0x17 or 0x20 <= raw[0] <= 0x37):
        return cbor2.loads(raw)
    return raw


class X25519Fixed:
    """Key establishment with the trace's fixed ephemeral keys."""
    ct_len = 32

    def __init__(self, x, y):
        self.x, self.y = x, y

    def generate_keypair(self):
        sk = X25519PrivateKey.from_private_bytes(self.x)
        return sk.public_key().public_bytes_raw(), sk

    def encapsulate(self, g_x):
        sk = X25519PrivateKey.from_private_bytes(self.y)
        return (sk.public_key().public_bytes_raw(),
                sk.exchange(X25519PublicKey.from_public_bytes(g_x)))

    def decapsulate(self, sk, g_y):
        return sk.exchange(X25519PublicKey.from_public_bytes(g_y))


class Ed25519Cred:
    def __init__(self, sk_raw, id_cred, cred):
        self.sk = Ed25519PrivateKey.from_private_bytes(sk_raw)
        self.pk = self.sk.public_key()
        self.id_cred = id_cred
        self.id_cred_pt = id_cred
        self.cred = cred

    def matches(self, item):
        return isinstance(item, dict) and item == cbor2.loads(self.id_cred)

    def sign(self, protected, external_aad, payload):
        return self.sk.sign(enc(["Signature1", protected, external_aad, payload]))

    def verify(self, sig, protected, external_aad, payload):
        try:
            self.pk.verify(sig, enc(["Signature1", protected, external_aad, payload]))
        except InvalidSignature:
            raise core.EdhocError("signature verification failed")


def legacy_mac_context(c_r, cred, th, ead):
    return (b"" if c_r is None else enc(c_r)) + enc(cred.id_cred) + enc(th) + cred.cred + ead


def main():
    if "--legacy-context" in sys.argv:
        core.mac_context = legacy_mac_context
        print("using the pre-fix MAC context encoding (expected to FAIL)")
    path = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else None
    vals = parse(section2(load_text(path)))
    print(f"parsed {len(vals)} labelled values from RFC 9529 Section 2")

    need = {}
    for name, kinds in (("X", ["Raw Value"]), ("Y", ["Raw Value"]), ("G_X", ["Raw Value"]),
                        ("G_Y", ["Raw Value"]), ("SK_I", ["Raw Value"]), ("SK_R", ["Raw Value"]),
                        ("C_R", ["Raw Value", "CBOR Data Item"]),
                        ("ID_CRED_I", ["CBOR Data Item"]), ("ID_CRED_R", ["CBOR Data Item"]),
                        ("CRED_I", ["CBOR Data Item", "Raw Value"]),
                        ("CRED_R", ["CBOR Data Item", "Raw Value"]),
                        ("message_1", ["CBOR Sequence"]), ("message_2", ["CBOR Sequence"]),
                        ("message_3", ["CBOR Sequence"]), ("PRK_out", ["Raw Value"])):
        v, k = get(vals, name, *kinds)
        if v is None:
            print(f"  missing in parsed trace: {name} {kinds}")
            print(f"  labels found: {sorted(vals)}")
            sys.exit(2)
        need[name] = (v, k)
    raw = {k: v for k, (v, _) in need.items()}

    m1_items = core.dec_seq(raw["message_1"])
    method, suites_i, _, c_i = m1_items[:4]
    suites = suites_i if isinstance(suites_i, list) else [suites_i]
    c_r = cbor2.loads(raw["C_R"]) if need["C_R"][1] == "CBOR Data Item" else conn_id_item(raw["C_R"])
    cred_i = raw["CRED_I"] if need["CRED_I"][1] == "CBOR Data Item" else enc(raw["CRED_I"])
    cred_r = raw["CRED_R"] if need["CRED_R"][1] == "CBOR Data Item" else enc(raw["CRED_R"])
    print(f"  method={method} SUITES_I={suites_i} C_I={c_i!r} C_R={c_r!r} "
          f"|CRED_I|={len(cred_i)} |CRED_R|={len(cred_r)}")

    ci = Ed25519Cred(raw["SK_I"], raw["ID_CRED_I"], cred_i)
    cr = Ed25519Cred(raw["SK_R"], raw["ID_CRED_R"], cred_r)
    kem = X25519Fixed(raw["X"], raw["Y"])
    peers = (ci, cr)
    ini = InitiatorSession(suites, cred=ci, kem_factory=lambda s: kem, c_i=c_i, peers=peers)
    res = Responder([suites[-1]], cred=cr, kem_factory=lambda s: kem, c_r=c_r, peers=peers)

    results = []

    def check(label, got, want):
        ok = got == want
        results.append(ok)
        print(f"  [{'PASS' if ok else 'FAIL'}] {label} ({len(got)} B)")
        if not ok:
            print(f"      got  {got.hex()}\n      want {want.hex()}")
        return ok

    print("\nInputs")
    check("G_X from X", kem.generate_keypair()[0], raw["G_X"])
    check("G_Y from Y", kem.encapsulate(raw["G_X"])[0], raw["G_Y"])

    print("\nHandshake run by the testbed's InitiatorSession / Responder")
    m1 = ini.build_msg1()
    check("message_1", m1, raw["message_1"])
    m2, _ = res.handle_msg1(raw["message_1"])
    check("message_2", m2, raw["message_2"])
    try:
        m3 = ini.process_msg2(raw["message_2"])
        check("message_3", m3, raw["message_3"])
        prk_r = res.handle_msg3(c_r, raw["message_3"])
    except core.EdhocError as e:
        print(f"  [FAIL] processing the trace's messages: {e}")
        results.append(False)
        prk_r = b""
    check("PRK_out (initiator)", ini.prk_out or b"", raw["PRK_out"])
    check("PRK_out (responder)", prk_r, raw["PRK_out"])

    print("\nIntermediate values (diagnostics)")
    g_xy = kem.decapsulate(X25519PrivateKey.from_private_bytes(raw["X"]), raw["G_Y"])
    th_2 = H(enc(raw["G_Y"], H(raw["message_1"])))
    prk_2e = hkdf_extract(th_2, g_xy)
    mine = {"TH_2": th_2, "PRK_2e": prk_2e,
            "MAC_2": edhoc_kdf(prk_2e, 2, core.mac_context(c_r, cr, th_2, b""), HASH_LEN),
            "PLAINTEXT_2": getattr(ini, "pt2", b""), "PLAINTEXT_3": getattr(ini, "pt3", b"")}
    th_3 = H(enc(th_2) + mine["PLAINTEXT_2"] + cred_r)
    mine.update({"TH_3": th_3, "K_3": edhoc_kdf(prk_2e, 3, th_3, 16),
                 "IV_3": edhoc_kdf(prk_2e, 4, th_3, 13),
                 "MAC_3": edhoc_kdf(prk_2e, 6, core.mac_context(None, ci, th_3, b""), HASH_LEN),
                 "TH_4": H(enc(th_3) + mine["PLAINTEXT_3"] + cred_i)})
    for name, got in mine.items():
        want, _ = get(vals, name, "Raw Value", "CBOR Sequence")
        if want is not None:
            check(name, got, want)

    print("\nRFC 9529 CONFORMANCE " + ("PASSED" if all(results) else "FAILED"))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
