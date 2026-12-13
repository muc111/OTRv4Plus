# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""SMP (wire 0x04) written from docs/SPEC.md §6 alone, run against the engine.

Review of 2026-12-03 found the spec's account of SMP wrong in ways no test
could see, because every test ran the engine against itself: §6.7 gave the
binding key's domain as the 12-byte "OTRv4+SMP-PQ" and keyed the transcript
with SHA3-512(ssid), §6.4 never said what session_id or the "fingerprints"
are, and §6.3 left out the subgroup check. An implementation written from
the document would not have interoperated.

This module is that implementation, from the corrected text: the classical
maths and every proof (§6.5, §6.6), the secret (§6.4: session_id = ssid and
24 zero bytes, the raw Ed448 identity keys, Argon2id, the HMAC binding), the
transcript and binding key (§6.7, §6.10) and the signed input. Only the FIPS
203/204 primitives come from otrv4_core. It runs both roles against
RustSMP: the same passphrase verifies on both sides, a different one fails on
both. If the spec and the engine part company again, this fails.
"""
import hashlib
import hmac
import secrets

import pytest

argon2_low = pytest.importorskip("argon2.low_level")
core = pytest.importorskip("otrv4_core")
if getattr(core, "RustSMP", None) is None or not hasattr(core, "mldsa87_sign"):
    pytest.skip("needs the test build of otrv4_core (raw-key-test-api)",
                allow_module_level=True)
hash_secret_raw, Type = argon2_low.hash_secret_raw, argon2_low.Type

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 2
VERSION = 0x04
EK, DK_UNUSED, CT, PK, SIG = 1568, 3168, 1568, 2592, 4627


def fe(x):            # §6.1: 384-byte big-endian
    return x.to_bytes(384, "big")


def enc(fields):      # §6.2
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def dec(data, n):
    out, off = [], 0
    for _ in range(n):
        ln = int.from_bytes(data[off:off + 4], "big")
        out.append(data[off + 4:off + 4 + ln])
        off += 4 + ln
    return out, off


def minimal(x):       # what the engine sends for scalars
    return x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")


def check_elem(b):    # §6.3
    v = int.from_bytes(b, "big")
    assert b and 2 <= v <= P - 2 and pow(v, Q, P) == 1, "element check"
    return v


def check_scalar(b):  # §6.6.3 last paragraph
    v = int.from_bytes(b, "big")
    assert len(b) <= 384 and v < Q, "scalar range"
    return v


def rand_exp():
    return 2 + secrets.randbelow(Q - 2)


def H(version, *parts):
    h = hashlib.sha3_512(bytes([version]))
    for p in parts:
        h.update(p)
    return int.from_bytes(h.digest(), "big") % Q


def kdf1(usage, value, n):   # §2
    return hashlib.shake_256(b"OTRv4" + bytes([usage]) + value).digest(n)


# §6.4
def secret_scalar(raw, session_id, our_fp, peer_fp):
    first, second = (our_fp, peer_fp) if our_fp <= peer_fp else (peer_fp, our_fp)
    h = hashlib.sha3_512(b"OTRv4+SMP-ARGON2-SALT-v3\x00")
    for f in (session_id, first, second):
        h.update(len(f).to_bytes(8, "big") + f)
    salt = h.digest()[:32]
    state = hash_secret_raw(raw, salt, time_cost=3, memory_cost=65536, parallelism=4,
                            hash_len=64, type=Type.ID, version=19)
    binding = hmac.new(hashlib.sha3_512(session_id).digest(), first + second + state,
                       hashlib.sha3_512).digest()
    x = int.from_bytes(binding, "big") % Q
    return x or 1


# §6.6 one-base
def zkp_prove(version, x, value):
    r = rand_exp()
    c = H(version, fe(pow(G, r, P)), fe(value))
    return c, (r - c * x) % Q


def zkp_verify(version, c, d, value_bytes):
    commit = pow(G, d, P) * pow(int.from_bytes(value_bytes, "big"), c, P) % P
    assert H(version, fe(commit), value_bytes) == c, "ZKP %d" % version


# §6.6.2
def pq_prove(version, r, x, Pv, Qv, g2, g3):
    r5, r6 = rand_exp(), rand_exp()
    t1, t2 = pow(g3, r5, P), pow(G, r5, P) * pow(g2, r6, P) % P
    c = H(version, fe(t1), fe(t2), fe(Pv), fe(Qv))
    return c, (r5 - c * r) % Q, (r6 - c * x) % Q


def pq_verify(version, c, d5, d6, Pv, Qv, g2, g3):
    t1 = pow(g3, d5, P) * pow(Pv, c, P) % P
    t2 = pow(G, d5, P) * pow(g2, d6, P) * pow(Qv, c, P) % P
    assert H(version, fe(t1), fe(t2), fe(Pv), fe(Qv)) == c, "proof %d" % version


# §6.6.3
def eq_prove(version, x, Gx, B, R):
    r7 = rand_exp()
    t1, t2 = pow(G, r7, P), pow(B, r7, P)
    c = H(version, fe(t1), fe(t2), fe(Gx), fe(B), fe(R))
    return c, (r7 - c * x) % Q


def eq_verify(version, c, d, Gx, B, R):
    t1 = pow(G, d, P) * pow(Gx, c, P) % P
    t2 = pow(B, d, P) * pow(R, c, P) % P
    assert H(version, fe(t1), fe(t2), fe(Gx), fe(B), fe(R)) == c, "proof %d" % version


# §6.7 / §6.10
DOMAIN = b"OTRv4+SMP-PQ-BIND-v1\x00"


def transcript_tag(session_id, smp1):
    key = session_id.ljust(64, b"\x00")[:64]
    return hmac.new(key, smp1, hashlib.sha3_512).digest()


def binding_key(kem_ss, tag):
    assert len(DOMAIN) + len(kem_ss) + len(tag) == 117
    return kdf1(0x20, DOMAIN + kem_ss + tag, 32)


def sign(sk, bk, wire):
    return bytes(core.mldsa87_sign(bytes(sk), len(bk).to_bytes(4, "big") + bk + wire))


def verify(pk, bk, wire, sig):
    assert core.mldsa87_verify(pk, len(bk).to_bytes(4, "big") + bk + wire, sig), "ML-DSA"


class Initiator:
    def __init__(self, raw, sid, ours, theirs):
        self.sid, self.x = sid, secret_scalar(raw, sid, ours, theirs)

    def smp1(self):
        self.a2, self.a3 = rand_exp(), rand_exp()
        g2a, g3a = pow(G, self.a2, P), pow(G, self.a3, P)
        c2, d2 = zkp_prove(1, self.a2, g2a)
        c3, d3 = zkp_prove(2, self.a3, g3a)
        self.g3a = g3a
        self.ek, self.dk = core.mlkem1024_keygen()
        self.pk, self.sk = core.mldsa87_keygen()
        wire = bytes([VERSION]) + enc([fe(g2a), minimal(c2), minimal(d2),
                                       fe(g3a), minimal(c3), minimal(d3)]) + bytes(self.ek) + bytes(self.pk)
        self.m1 = wire
        return wire

    def smp3(self, m2, bad_proof=False):
        assert m2[0] == VERSION
        f, end = dec(m2[1:], 11)
        g2b, g3b, Pb, Qb = (check_elem(f[i]) for i in (0, 3, 6, 7))
        c2b, d2b, c3b, d3b, cp, d5, d6 = (check_scalar(f[i]) for i in (1, 2, 4, 5, 8, 9, 10))
        zkp_verify(3, c2b, d2b, f[0])
        zkp_verify(4, c3b, d3b, f[3])
        at = 1 + end
        ct, peer_pk, sig = m2[at:at + CT], m2[at + CT:at + CT + PK], m2[at + CT + PK:at + CT + PK + SIG]
        kem_ss = bytes(core.mlkem1024_decaps(ct, bytes(self.dk)))
        self.bk = binding_key(kem_ss, transcript_tag(self.sid, self.m1))
        verify(peer_pk, self.bk, m2[:at + CT + PK], sig)
        self.peer_pk = peer_pk
        g2, g3 = pow(g2b, self.a2, P), pow(g3b, self.a3, P)
        pq_verify(5, cp, d5, d6, Pb, Qb, g2, g3)
        r4 = rand_exp()
        Pa, Qa = pow(g3, r4, P), pow(G, r4, P) * pow(g2, self.x, P) % P
        cpa, d5a, d6a = pq_prove(6, r4, self.x, Pa, Qa, g2, g3)
        B = Qa * pow(Qb, P - 2, P) % P
        Ra = pow(B, self.a3, P)
        cr, d7 = eq_prove(7, self.a3, self.g3a, B, Ra)
        if bad_proof:                    # a wrong proof, which is then signed
            d7 = (d7 + 1) % Q
        self.Pa, self.Pb, self.B, self.g3b = Pa, Pb, B, g3b
        wire = bytes([VERSION]) + enc([fe(Pa), fe(Qa), minimal(cpa), minimal(d5a), minimal(d6a),
                                       fe(Ra), minimal(cr), minimal(d7)])
        return wire + sign(self.sk, self.bk, wire)

    def finish(self, m4):
        f, end = dec(m4[1:], 3)
        Rb = check_elem(f[0])
        verify(self.peer_pk, self.bk, m4[:1 + end], m4[1 + end:1 + end + SIG])
        eq_verify(8, check_scalar(f[1]), check_scalar(f[2]), self.g3b, self.B, Rb)
        return self.Pa * pow(self.Pb, P - 2, P) % P == pow(Rb, self.a3, P)


class Responder:
    def __init__(self, raw, sid, ours, theirs):
        self.sid, self.y = sid, secret_scalar(raw, sid, ours, theirs)

    def smp2(self, m1, bad_proof=False):
        assert m1[0] == VERSION
        f, end = dec(m1[1:], 6)
        g2a, g3a = check_elem(f[0]), check_elem(f[3])
        zkp_verify(1, check_scalar(f[1]), check_scalar(f[2]), f[0])
        zkp_verify(2, check_scalar(f[4]), check_scalar(f[5]), f[3])
        at = 1 + end
        ek, self.peer_pk = m1[at:at + EK], m1[at + EK:at + EK + PK]
        b2, self.b3 = rand_exp(), rand_exp()
        g2b, g3b = pow(G, b2, P), pow(G, self.b3, P)
        c2b, d2b = zkp_prove(3, b2, g2b)
        if bad_proof:                    # a wrong proof, which is then signed
            d2b = (d2b + 1) % Q
        c3b, d3b = zkp_prove(4, self.b3, g3b)
        self.g2, self.g3 = pow(g2a, b2, P), pow(g3a, self.b3, P)
        r4 = rand_exp()
        self.Pb = pow(self.g3, r4, P)
        self.Qb = pow(G, r4, P) * pow(self.g2, self.y, P) % P
        cp, d5, d6 = pq_prove(5, r4, self.y, self.Pb, self.Qb, self.g2, self.g3)
        ct, kem_ss = core.mlkem1024_encaps(bytes(ek))
        self.bk = binding_key(bytes(kem_ss), transcript_tag(self.sid, m1))
        pk, self.sk = core.mldsa87_keygen()
        self.g3a, self.g3b = g3a, g3b
        wire = bytes([VERSION]) + enc([fe(g2b), minimal(c2b), minimal(d2b), fe(g3b), minimal(c3b),
                                       minimal(d3b), fe(self.Pb), fe(self.Qb), minimal(cp),
                                       minimal(d5), minimal(d6)]) + bytes(ct) + bytes(pk)
        return wire + sign(self.sk, self.bk, wire)

    def smp4(self, m3):
        f, end = dec(m3[1:], 8)
        Pa, Qa, Ra = check_elem(f[0]), check_elem(f[1]), check_elem(f[5])
        verify(self.peer_pk, self.bk, m3[:1 + end], m3[1 + end:1 + end + SIG])
        pq_verify(6, *(check_scalar(f[i]) for i in (2, 3, 4)), Pa, Qa, self.g2, self.g3)
        B = Qa * pow(self.Qb, P - 2, P) % P
        eq_verify(7, check_scalar(f[6]), check_scalar(f[7]), self.g3a, B, Ra)
        Rb = pow(B, self.b3, P)
        cr, d8 = eq_prove(8, self.b3, self.g3b, B, Rb)
        self.verified = Pa * pow(self.Pb, P - 2, P) % P == pow(Ra, self.b3, P)
        wire = bytes([VERSION]) + enc([fe(Rb), minimal(cr), minimal(d8)])
        return wire + sign(self.sk, self.bk, wire)



def _run(python_is_initiator, same):
    sid = secrets.token_bytes(8) + bytes(24)                      # §6.4: ssid || 0^24
    fp_a, fp_b = secrets.token_bytes(57), secrets.token_bytes(57)  # raw Ed448 keys
    sa, sb = b"correct horse", (b"correct horse" if same else b"wrong horse")
    if python_is_initiator:
        me, rust = Initiator(sa, sid, fp_a, fp_b), core.RustSMP(False)
        rust.set_secret(sb, sid, fp_b, fp_a)
        m2 = bytes(rust.process_smp1_generate_smp2(me.smp1()))
        m4 = bytes(rust.process_smp3_generate_smp4(me.smp3(m2)))
        return me.finish(m4), bool(rust.is_verified())
    rust, me = core.RustSMP(True), Responder(sb, sid, fp_b, fp_a)
    rust.set_secret(sa, sid, fp_a, fp_b)
    m2 = me.smp2(bytes(rust.generate_smp1(None)))
    m3 = bytes(rust.process_smp2_generate_smp3(m2))
    m4 = me.smp4(m3)
    return bool(rust.process_smp4(m4)), me.verified


@pytest.mark.parametrize("python_is_initiator", [True, False],
                         ids=["spec-initiator", "spec-responder"])
@pytest.mark.parametrize("same", [True, False], ids=["same-passphrase", "different"])
def test_the_spec_and_the_engine_agree(python_is_initiator, same):
    spec_side, engine_side = _run(python_is_initiator, same)
    assert spec_side == same and engine_side == same


@pytest.mark.parametrize("layer", ["classical", "pq"], ids=["bad-proof-good-signature",
                                                           "good-proof-bad-signature"])
@pytest.mark.parametrize("engine_is_initiator", [True, False],
                         ids=["engine-initiator", "engine-responder"])
def test_each_layer_is_required_on_its_own(engine_is_initiator, layer):
    """Both layers must succeed, on the PQ wire (0x04), in both roles.
    A message whose ML-DSA-87 signature is good but whose zero-knowledge
    proof is not (it was signed after the proof was spoiled), and one whose
    proof is good but whose signature is not, are each refused, and nothing
    is verified. Added 2026-12-03: the hostile tests in smp.rs exercise each
    classical check on the classical wire; nothing tested the two layers
    against each other on the wire the apps speak."""
    sid = secrets.token_bytes(8) + bytes(24)
    fp_a, fp_b = secrets.token_bytes(57), secrets.token_bytes(57)
    bad_proof = layer == "classical"

    def spoil_signature(m):              # the last byte lies inside the signature
        return m[:-1] + bytes([m[-1] ^ 0x01])

    if engine_is_initiator:
        rust, me = core.RustSMP(True), Responder(b"same", sid, fp_b, fp_a)
        rust.set_secret(b"same", sid, fp_a, fp_b)
        m2 = me.smp2(bytes(rust.generate_smp1(None)), bad_proof=bad_proof)
        if not bad_proof:
            m2 = spoil_signature(m2)
        with pytest.raises(Exception) as refused:
            rust.process_smp2_generate_smp3(m2)
    else:
        me, rust = Initiator(b"same", sid, fp_a, fp_b), core.RustSMP(False)
        rust.set_secret(b"same", sid, fp_b, fp_a)
        m2 = bytes(rust.process_smp1_generate_smp2(me.smp1()))
        m3 = me.smp3(m2, bad_proof=bad_proof)
        if not bad_proof:
            m3 = spoil_signature(m3)
        with pytest.raises(Exception) as refused:
            rust.process_smp3_generate_smp4(m3)
    why = str(refused.value).lower()
    assert ("zkp" in why) if bad_proof else ("signature" in why), why
    assert not rust.is_verified()
