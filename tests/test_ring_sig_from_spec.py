# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Ed448 (RFC 8032) and the DAKE3 ring signature (docs/SPEC.md §4.5), written
here from the two texts alone and checked against the core from outside.

Review of 2026-12-03 (the maths recheck). The core's own tests run the core
against itself and a golden vector from an earlier build of the same code;
nothing checked it against the RFC, or the ring signature against the spec,
with an implementation that shares none of its code. This module is that
implementation: curve arithmetic, RFC 8032 key derivation and signatures, and
the 1-of-2 Schnorr ring signature, in plain Python integers.

  * RFC 8032 §7.4's Ed448 vectors: reproduced here, and verified by the core;
    S + L (a second encoding of the same signature) is refused by the core.
  * Pure Ed448 signatures made by the core verify here.
  * Ring signatures: the core's verify here; ours verify in the core, whether
    the initiator's clause is the real one or the responder's (the
    deniability: either member of the ring can make one); a changed message
    is refused; a ring whose second key is the identity point -- a
    "signature" anyone can make, which satisfies the equation -- is refused.
"""
import hashlib
import secrets

import pytest

core = pytest.importorskip("otrv4_core")
if not hasattr(core, "py_ring_sign") or not hasattr(core, "verify_ed448_sig"):
    pytest.skip("needs the test build of otrv4_core (raw-key-test-api)",
                allow_module_level=True)

p = 2**448 - 2**224 - 1
d = (-39081) % p
L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
B = (224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
     298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660,
     1)
IDENTITY = (0, 1, 1)


def add(P, Q):                       # RFC 8032 §5.2.4, projective
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    A = Z1 * Z2 % p
    Bb = A * A % p
    C = X1 * X2 % p
    D = Y1 * Y2 % p
    E = d * C * D % p
    F, G = (Bb - E) % p, (Bb + E) % p
    H = (X1 + Y1) * (X2 + Y2) % p
    return (A * F * (H - C - D) % p, A * G * (D - C) % p, F * G % p)


def mul(k, P):
    R = IDENTITY
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


def same(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def encode(P):
    zi = pow(P[2], p - 2, p)
    x, y = P[0] * zi % p, P[1] * zi % p
    return (y | ((x & 1) << 455)).to_bytes(57, "little")


def decode(b):                       # RFC 8032 §5.2.3
    n = int.from_bytes(b, "little")
    x0, y = n >> 455, n & ((1 << 455) - 1)
    if len(b) != 57 or y >= p:
        return None
    u, v = (y * y - 1) % p, (d * y * y - 1) % p
    x = pow(u, 3, p) * v * pow(pow(u, 5, p) * pow(v, 3, p) % p, (p - 3) // 4, p) % p
    if v * x * x % p != u or (x == 0 and x0 == 1):
        return None
    return (p - x if x & 1 != x0 else x, y, 1)


def shake(data, n):
    return hashlib.shake_256(data).digest(n)


DOM4 = b"SigEd448\x00\x00"           # pure Ed448, empty context


def scalar(seed):                    # RFC 8032 §5.2.5
    h = bytearray(shake(seed, 114))
    h[0] &= 0xFC
    h[55] |= 0x80
    h[56] = 0
    return int.from_bytes(h[:57], "little"), bytes(h[57:])


def public(seed):
    return encode(mul(scalar(seed)[0], B))


def ed_sign(seed, msg):
    s, prefix = scalar(seed)
    r = int.from_bytes(shake(DOM4 + prefix + msg, 114), "little") % L
    R = encode(mul(r, B))
    k = int.from_bytes(shake(DOM4 + R + public(seed) + msg, 114), "little") % L
    return R + ((r + k * s) % L).to_bytes(57, "little")


def ed_verify(pub, msg, sig):
    A, R, S = decode(pub), decode(sig[:57]), int.from_bytes(sig[57:], "little")
    if A is None or R is None or S >= L:
        return False
    k = int.from_bytes(shake(DOM4 + sig[:57] + pub + msg, 114), "little") % L
    return same(mul(4 * S, B), add(mul(4, R), mul(4 * k, A)))


def challenge(m, A1, A2, T1, T2):    # SPEC §4.5
    return int.from_bytes(shake(b"\x1c" + m + A1 + A2 + T1 + T2, 57), "little") % L


def ring_verify(A1, A2, m, sig):
    P1, P2 = decode(A1), decode(A2)
    c1, r1, c2, r2 = (int.from_bytes(sig[i * 57:(i + 1) * 57], "little") for i in range(4))
    if A1 == A2 or None in (P1, P2) or max(c1, r1, c2, r2) >= L:
        return False
    T1 = encode(add(mul(r1, B), mul(c1, P1)))
    T2 = encode(add(mul(r2, B), mul(c2, P2)))
    return challenge(m, A1, A2, T1, T2) == (c1 + c2) % L


def ring_sign(seed, A1, A2, m, signer):
    """A signature on the ring (A1, A2) by member `signer` (1 or 2)."""
    a = scalar(seed)[0] % L
    t, c_other, r_other = (secrets.randbelow(L) for _ in range(3))
    other = decode(A2 if signer == 1 else A1)
    T_real = encode(mul(t, B))
    T_sim = encode(add(mul(r_other, B), mul(c_other, other)))
    T1, T2 = (T_real, T_sim) if signer == 1 else (T_sim, T_real)
    c_real = (challenge(m, A1, A2, T1, T2) - c_other) % L
    r_real = (t - c_real * a) % L
    parts = (c_real, r_real, c_other, r_other) if signer == 1 else (c_other, r_other, c_real, r_real)
    return b"".join(v.to_bytes(57, "little") for v in parts)


RFC8032_ED448 = [  # §7.4: "-----blank" and "-----1 octet"
    ("6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
     "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
     "",
     "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600"),
    ("c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
     "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
     "03",
     "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00"),
]


@pytest.mark.parametrize("vector", RFC8032_ED448, ids=["blank", "1-octet"])
def test_rfc8032_vectors_here_and_in_the_core(vector):
    seed, pub, msg, sig = (bytes.fromhex(v) for v in vector)
    assert public(seed) == pub and ed_sign(seed, msg) == sig and ed_verify(pub, msg, sig)
    assert core.verify_ed448_sig(pub, msg, sig) is True
    S = int.from_bytes(sig[57:], "little")
    assert core.verify_ed448_sig(pub, msg, sig[:57] + (S + L).to_bytes(57, "little")) is False


def test_the_cores_ed448_signatures_verify_here():
    handle = core.generate_ed448_keypair()
    msg = secrets.token_bytes(48)
    assert ed_verify(bytes(handle.public_bytes()), msg, bytes(handle.sign(msg)))


def test_ring_signatures_between_the_spec_and_the_core():
    seed_i, seed_r = secrets.token_bytes(57), secrets.token_bytes(57)
    A1, A2 = public(seed_i), public(seed_r)       # role order: initiator, responder
    m = shake(b"transcript", 64)
    made_by_core = bytes(core.py_ring_sign(seed_i, A1, A2, m))
    assert ring_verify(A1, A2, m, made_by_core)
    assert not ring_verify(A1, A2, m + b"!", made_by_core)
    for signer, seed in ((1, seed_i), (2, seed_r)):
        sig = ring_sign(seed, A1, A2, m, signer)
        assert ring_verify(A1, A2, m, sig)
        assert core.py_ring_verify(A1, A2, m, sig) is True, "member %d" % signer
        assert core.py_ring_verify(A1, A2, m + b"!", sig) is False


def test_a_ring_with_the_identity_point_is_refused_though_anyone_can_satisfy_it():
    A1, m = public(secrets.token_bytes(57)), shake(b"m", 64)
    degenerate = encode(IDENTITY)                 # discrete log 0: everyone "knows" it
    c1, r1, t2 = (secrets.randbelow(L) for _ in range(3))
    T1 = encode(add(mul(r1, B), mul(c1, decode(A1))))
    T2 = encode(mul(t2, B))                       # = t2*B + c2*IDENTITY for any c2
    c2 = (challenge(m, A1, degenerate, T1, T2) - c1) % L
    forged = b"".join(v.to_bytes(57, "little") for v in (c1, r1, c2, t2))
    T1v = encode(add(mul(r1, B), mul(c1, decode(A1))))
    T2v = encode(add(mul(t2, B), mul(c2, IDENTITY)))
    assert challenge(m, A1, degenerate, T1v, T2v) == (c1 + c2) % L   # the equation holds
    assert core.py_ring_verify(A1, degenerate, m, forged) is False
