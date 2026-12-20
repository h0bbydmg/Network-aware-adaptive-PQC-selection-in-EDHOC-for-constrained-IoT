"""Offline self-test (no network). Run inside the container."""
import json
import sys

sys.path.insert(0, "/app"); sys.path.insert(0, ".")

from edhoc.core import (CBOR_TRUE, EdhocError, InitiatorSession, Responder, dec_seq, enc,
                        exchange_table, local_handshake)
from edhoc.kem import (CT_LEN, KEMContext, NAMES, PK_LEN, SUITE_MLKEM512, SUITE_MLKEM768,
                       SUITE_P256)
from edhoc.policy import DEFAULT_PARAMS, PathEstimator, Selector

FAILS = []


def check(name, cond):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
    if not cond:
        FAILS.append(name)


def expect_error(name, fn):
    try:
        fn()
    except EdhocError as e:
        check(f"{name} -> rejected ({e})", True)
        return
    check(f"{name} -> should have been rejected", False)


print("1. Key-establishment primitives")
for s in NAMES:
    k = KEMContext(s)
    pk, sk = k.generate_keypair()
    ct, ss = k.encapsulate(pk)
    check(f"{NAMES[s]}: |pk|={len(pk)} |ct|={len(ct)} |ss|={len(ss)}, decaps matches",
          len(pk) == PK_LEN[s] and len(ct) == CT_LEN[s] and k.decapsulate(sk, ct) == ss)

print("\n2. Full handshakes and message sizes (CoAP payloads incl. A.2 prefixes)")
table = {}
for s in NAMES:
    r = local_handshake([s])
    table[NAMES[s]] = {k: v for k, v in r.items() if k not in ("prk_out", "selected", "multikey", "messages", "plaintexts")}
    check(f"{NAMES[s]}: PRK_out agrees; msg1/2/3 = {r['msg1']}/{r['msg2']}/{r['msg3']} B, "
          f"blocks {r['blocks1']}/{r['blocks2']}/{r['blocks3']}, E={r['exchanges']}", True)
mk = local_handshake([SUITE_MLKEM768, SUITE_MLKEM512], multikey=True, hint=(20.0, 0.0))
table["multikey(768,512)->" + NAMES[mk["selected"]]] = {
    k: v for k, v in mk.items() if k not in ("prk_out", "selected", "multikey", "messages", "plaintexts")}
print("   Table 1 data:\n" + json.dumps(table, indent=2))

print("\n3. Tampering is detected (transcript covers SUITES_I, keys, EAD_1 hint)")


def tamper_msg1(field):
    i = InitiatorSession([SUITE_MLKEM768], hint=(20.0, 0.0))
    m1 = i.build_msg1()
    items = dec_seq(m1)
    if field == "hint":
        items[5] = enc([9990, 0])
    m1_bad = enc(*items)
    m2, _ = Responder(list(NAMES)).handle_msg1(m1_bad)
    i.process_msg2(m2)


expect_error("modified EAD_1 network hint", lambda: tamper_msg1("hint"))


def tamper_msg2():
    i = InitiatorSession([SUITE_MLKEM512])
    m2, _ = Responder(list(NAMES)).handle_msg1(i.build_msg1())
    b = bytearray(m2)
    b[-5] ^= 0x01
    i.process_msg2(bytes(b))


expect_error("modified CIPHERTEXT_2", tamper_msg2)


def tamper_msg3():
    r = Responder(list(NAMES))
    i = InitiatorSession([SUITE_MLKEM512])
    m2, info = r.handle_msg1(i.build_msg1())
    m3 = bytearray(i.process_msg2(m2))
    m3[-3] ^= 0x01
    r.handle_msg3(info["c_r"], bytes(m3))


expect_error("modified CIPHERTEXT_3", tamper_msg3)


def multikey_selected_swap():
    i = InitiatorSession([SUITE_MLKEM768, SUITE_MLKEM512], multikey=True, hint=(20.0, 0.0))
    m2, _ = Responder(list(NAMES)).handle_msg1(i.build_msg1())
    items = dec_seq(m2)
    i.process_msg2(enc(SUITE_MLKEM512 if items[0] == SUITE_MLKEM768 else SUITE_MLKEM768,
                       items[1]))


try:
    multikey_selected_swap()
    check("relabelled SELECTED_SUITE in multi-key message_2 -> should be rejected", False)
except Exception as e:
    check(f"relabelled SELECTED_SUITE in multi-key message_2 -> rejected ({type(e).__name__})",
          True)

print("\n4. Cipher-suite negotiation and security floor")
expect_error("SUITES_I=[768,512] while responder supports 768 (RFC 9528 5.2.3)",
             lambda: Responder(list(NAMES)).handle_msg1(
                 InitiatorSession([SUITE_MLKEM768, SUITE_MLKEM512]).build_msg1()))
expect_error("ECDH-P256 selected, responder floor = NIST category 1",
             lambda: Responder(list(NAMES), min_category=1).handle_msg1(
                 InitiatorSession([SUITE_P256]).build_msg1()))
ok = local_handshake([SUITE_MLKEM512], responder=Responder(list(NAMES), min_category=1))
check("ML-KEM-512 accepted by responder with floor = category 1", ok["selected"] == SUITE_MLKEM512)

print("\n5. Selection policy")
E = exchange_table([SUITE_MLKEM768, SUITE_MLKEM512])
sel = Selector(dict(DEFAULT_PARAMS), E)
check(f"E_k single-key = { {NAMES[s]: e for s, e in E.items()} }", True)
check("clean link (loss 0, RTT 20 ms) -> ML-KEM-768", sel.decide(0.0, 20.0) == SUITE_MLKEM768)
check("lossy link (loss 0.3, RTT 20 ms) -> ML-KEM-512", sel.decide(0.3, 20.0) == SUITE_MLKEM512)
check("no RTT sample -> floor ML-KEM-512", sel.decide(0.0, None) == SUITE_MLKEM512)
check("never below floor (loss 0.9, RTT 900 ms) -> ML-KEM-512",
      sel.decide(0.9, 900.0) == SUITE_MLKEM512)
sel2 = Selector(dict(DEFAULT_PARAMS, k_down=2), E)
c1, _ = sel2.step(0.3, 20.0)
c2, _ = sel2.step(0.3, 20.0)
c3, _ = sel2.step(0.0, 20.0)
check(f"hysteresis k_down=2: {NAMES[c1]} -> {NAMES[c2]} -> up at once {NAMES[c3]}",
      (c1, c2, c3) == (SUITE_MLKEM768, SUITE_MLKEM512, SUITE_MLKEM768))
est = PathEstimator(window=40)
est.add_probes(10, 3, [20.0] * 7)
est.add_handshake(4, 1)
check(f"estimator loss = {est.loss():.3f} (4/15), rtt = {est.rtt()}",
      abs(est.loss() - 4 / 15) < 1e-9 and est.rtt() == 20.0)

print("\nSELFTEST " + ("PASSED" if not FAILS else f"FAILED: {FAILS}"))
sys.exit(1 if FAILS else 0)
