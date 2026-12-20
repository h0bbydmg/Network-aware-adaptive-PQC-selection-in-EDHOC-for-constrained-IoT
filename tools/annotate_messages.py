"""Field-by-field encoding of the CoAP payloads of message_1, message_2 and message_3."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from edhoc.core import (CBOR_TRUE, EAD_NET_HINT, TAG_LEN, InitiatorSession, Responder,  # noqa: E402
                        enc, net_hint, split_first_item)
from edhoc.kem import NAMES, SUITE_MLKEM512, SUITE_MLKEM768  # noqa: E402

SHORT = 12


def items(data):
    """[(item bytes, decoded item)] of a CBOR sequence."""
    out = []
    while data:
        item, rest = split_first_item(data)
        out.append((data[:len(data) - len(rest)], item))
        data = rest
    return out


def show(b):
    return b.hex(" ") if len(b) <= SHORT else f"{b[:4].hex(' ')} ... ({len(b)} B)"


def bstr_split(raw):
    """(header, value) of an encoded byte string."""
    v = split_first_item(raw)[0]
    return raw[:len(raw) - len(v)], v


def annotate(suite, hint):
    i = InitiatorSession([suite], hint=hint)
    r = Responder(list(NAMES))
    m1 = i.build_msg1()
    m2, info = r.handle_msg1(m1)
    m3 = i.process_msg2(m2)
    c_r = info["c_r"]
    rows = []

    def add(msg, field, b, note=""):
        rows.append((msg, field, len(b), show(b), note))

    add("message_1", "CoAP prefix (CBOR true, App. A.2)", CBOR_TRUE)
    names = ["METHOD", "SUITES_I", "G_X", "C_I"]
    for k, (raw, val) in enumerate(items(m1)):
        if k < 4:
            if names[k] == "G_X":
                h, v = bstr_split(raw)
                add("message_1", "G_X: bstr header", h)
                add("message_1", "G_X: KEM encapsulation key" if suite != 2 else
                    "G_X: x-coordinate", v)
            else:
                add("message_1", names[k], raw, f"= {val}")
        elif val == EAD_NET_HINT:
            add("message_1", "EAD_1: ead_label (network hint)", raw, f"= {val}")
        else:
            h, v = bstr_split(raw)
            add("message_1", "EAD_1: ead_value bstr header", h)
            add("message_1", "EAD_1: ead_value = [RTT x10, loss permille]", v,
                f"= {hint and [round(hint[0] * 10), round(hint[1] * 1000)]}")
    add("message_1", "total CoAP payload", CBOR_TRUE + m1)

    h, v = bstr_split(m2)
    kem_ct = {2: 32, -24: 768, -23: 1088, -22: 1568}[suite]
    add("message_2", "G_Y_CIPHERTEXT_2: bstr header", h)
    add("message_2", "G_Y: KEM ciphertext" if suite != 2 else "G_Y: x-coordinate", v[:kem_ct])
    pt2 = items(i.pt2)
    add("message_2", "CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2", v[kem_ct:],
        "PLAINTEXT_2 below")
    for (raw, val), name in zip(pt2, ["  C_R", "  ID_CRED_R (compact kid)",
                                      "  Signature_or_MAC_2 (ES256, bstr)"]):
        add("message_2", name, raw, f"= {val}" if not isinstance(val, bytes) or len(val) < 4
            else "64 B signature + header")
    add("message_2", "total CoAP payload", m2)

    m3p = enc(c_r) + m3
    add("message_3", "C_R prefix (App. A.2)", enc(c_r), f"= {c_r}")
    h, v = bstr_split(m3)
    add("message_3", "CIPHERTEXT_3: bstr header", h)
    add("message_3", "CIPHERTEXT_3 (AES-CCM-16-64-128)", v, "PLAINTEXT_3 + 8-byte tag")
    for (raw, val), name in zip(items(i.pt3), ["  ID_CRED_I (compact kid)",
                                               "  Signature_or_MAC_3 (ES256, bstr)"]):
        add("message_3", name, raw, f"= {val}" if not isinstance(val, bytes) or len(val) < 4
            else "64 B signature + header")
    add("message_3", "  AEAD tag", v[-TAG_LEN:], f"{TAG_LEN} B")
    add("message_3", "total CoAP payload", m3p)
    return rows, (len(m1) + 1, len(m2), len(m3p))


def hint_sizes():
    out = []
    for rtt, loss in ((None, 0.0), (1.5, 0.0), (10.2, 0.02), (50.0, 0.1), (160.4, 0.3)):
        b = enc(EAD_NET_HINT, net_hint(rtt, loss))
        out.append((rtt, loss, len(b)))
    return out


def main():
    lines = ["# Message encodings (CoAP payloads, RFC 9528 Appendix A.2)", ""]
    cases = [(s, None, "Phase 1 / static arms (no EAD_1)") for s in NAMES] + \
            [(SUITE_MLKEM512, (50.3, 0.083), "Phase 2 adaptive arms, with EAD_1 network hint"),
             (SUITE_MLKEM768, (50.3, 0.083), "Phase 2 adaptive arms, with EAD_1 network hint")]
    for suite, hint, title in cases:
        rows, sizes = annotate(suite, hint)
        lines += [f"## {NAMES[suite]}: {title}", "",
                  f"message_1 / message_2 / message_3 = {sizes[0]} / {sizes[1]} / {sizes[2]} B",
                  "", "| Message | Field | Bytes | Encoding | Note |", "|---|---|---|---|---|"]
        lines += [f"| {m} | {f} | {n} | `{h}` | {note} |" for m, f, n, h, note in rows]
        lines.append("")
    lines += ["## Size of the EAD_1 network hint (label + value)", "",
              "| RTT estimate (ms) | Loss estimate | EAD_1 bytes |", "|---|---|---|"]
    lines += [f"| {r} | {l} | {n} |" for r, l, n in hint_sizes()]
    text = "\n".join(lines) + "\n"
    print(text)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            f.write(text)


if __name__ == "__main__":
    main()
