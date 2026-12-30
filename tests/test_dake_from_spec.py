# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The v3 handshake and the first messages, written from docs/SPEC.md §2-§5
alone, run as the initiator against the Rust responder.

Maths review of 2026-12-03. The spec's account of the key schedule had not
been checked against the code from outside, and where that was tried it
failed: §5.4 said the AEAD's associated data was the 8-byte ssid, which no
build has ever used (it is the constant "OTRv4-DATA"), and §4.4 gave only the
responder's DH formulas, which read literally from the initiator's side swap
dh2 and dh3. This module is an initiator built from the corrected text, with
its own X448, Ed448 (the `cryptography` package) and ring signature
(test_ring_sig_from_spec); only ML-KEM-1024 is borrowed from the core:

  * DAKE1 and the ClientProfile (§3, §4.1), signed here;
  * the responder's DAKE2 parsed, the key agreement (§4.4), its ssid and its
    MAC (§4.2.1) recomputed: over DAKE1 || DAKE2 since the K1 fix
    (2026-12-30), and not over DAKE2 alone as before it;
  * DAKE3, the ring signature over KDF_1(0x05, DAKE1 || DAKE2) (§4.5), which
    the responder must accept;
  * the session keys (§4.4) and the first message each way under them
    (§5.3, §5.4): AES-256-GCM, the header, the associated data, the per
    message MAC key and the outer MAC, in ratchet v1 and v2 framing.
"""
import hashlib
import hmac
import os
import struct
import time

import pytest

core = pytest.importorskip("otrv4_core")
if not hasattr(core, "RustDAKE") or not hasattr(core, "mlkem1024_keygen"):
    pytest.skip("needs the test build of otrv4_core (raw-key-test-api)",
                allow_module_level=True)
x448 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.x448")
ed448 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed448")
aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")
serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

import test_ring_sig_from_spec as ring  # noqa: E402

RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
VERSIONS = bytes([0x04, 0x50, 0x52, 0x53])   # §3: v1, v2 ratchet, v3, K1's MAC
AD = b"OTRv4-DATA"                       # §5.4, the fixed `ad`


def kdf1(usage, value, n):               # §2.1
    return hashlib.shake_256(b"OTRv4" + bytes([usage]) + value).digest(n)


def x448_pub(priv):
    return priv.public_key().public_bytes(*RAW)


def raw_priv(priv):
    return priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())


class Party:
    """An identity seed, its Ed448 key and an X448 prekey, and the signed
    ClientProfile (§3) that names them."""

    def __init__(self):
        self.seed = os.urandom(57)
        sk = ed448.Ed448PrivateKey.from_private_bytes(self.seed)
        self.identity = sk.public_key().public_bytes(*RAW)
        self.prekey = x448.X448PrivateKey.generate()
        body = (bytes([0x04, len(VERSIONS)]) + VERSIONS + self.identity
                + x448_pub(self.prekey) + struct.pack(">Q", int(time.time()) + 3600))
        self.profile = body + sk.sign(body)
        assert len(self.profile) == 241


def handshake():
    """Initiator (here) against the Rust responder. Returns what both sides
    hold once the responder has accepted DAKE3."""
    me, peer = Party(), Party()
    responder = core.RustDAKE(False, peer.profile, peer.seed, raw_priv(peer.prekey))

    eph = x448.X448PrivateKey.generate()
    ek, dk = core.mlkem1024_keygen()
    dake1 = b"\x35" + x448_pub(eph) + bytes(ek) + me.profile          # §4.1
    assert len(dake1) == 1866
    assert responder.process_dake1(dake1).success

    out = responder.generate_dake2_output()
    dake2 = bytes(out.dake2_bytes)                                     # §4.2
    assert dake2[0] == 0x36 and len(dake2) == 1 + 56 + 1568 + 241 + 64
    r_eph, ct = dake2[1:57], dake2[57:1625]
    r_profile, mac = dake2[1625:1866], dake2[1866:]
    assert r_profile == peer.profile
    r_prekey = r_profile[2 + 4 + 57:2 + 4 + 57 + 56]

    # §4.4, the initiator's three agreements
    R_eph, R_pre = (x448.X448PublicKey.from_public_bytes(k) for k in (r_eph, r_prekey))
    dh1 = eph.exchange(R_eph)
    dh2 = me.prekey.exchange(R_eph)
    dh3 = eph.exchange(R_pre)
    mlkem_ss = bytes(core.mlkem1024_decaps(ct, bytes(dk)))
    mixed = kdf1(0x03, dh1 + dh2 + dh3 + mlkem_ss, 64)
    assert kdf1(0x01, mixed, 8) == bytes(out.ssid), "ssid (§4.4)"
    mac_key = kdf1(0x15, mixed, 64)                                    # §4.2.1
    # §4.2.1 (K1): the MAC covers the DAKE1 answered, then DAKE2 up to it.
    assert hmac.compare_digest(
        hmac.new(mac_key, dake1 + dake2[:-64], hashlib.sha3_512).digest(), mac)
    assert not hmac.compare_digest(
        hmac.new(mac_key, dake2[:-64], hashlib.sha3_512).digest(), mac), "DAKE2 alone"

    # §4.5: DAKE3, ring (A1, A2) = (initiator, responder)
    m = kdf1(0x05, dake1 + dake2, 64)
    dake3 = b"\x37" + ring.ring_sign(me.seed, me.identity, peer.identity, m, 1)
    responder.process_dake3(dake3)
    assert responder.is_established()

    seed = kdf1(0x11, mixed, 96)                                       # §4.4 session keys
    keys = {"root": seed[:32], "send": seed[32:64], "recv": seed[64:96],
            "brace": kdf1(0x02, bytes(32) + mlkem_ss, 32),
            "extra": kdf1(0x1F, mixed, 32)}
    return out, keys


def aad(header, v2):                     # §5.4; v2: the "no item" binding
    return header + AD + (b"\x00" if v2 else b"")


@pytest.mark.parametrize("v2", [False, True], ids=["ratchet-v1", "ratchet-v2"])
def test_the_spec_initiator_and_the_engine_share_a_session(v2):
    out, keys = handshake()
    rust = out.consume_into_ratchet(AD, x448_pub(x448.X448PrivateKey.generate()), False)
    if v2:
        rust.enable_pq_ratchet()

    # Initiator -> responder, message 0 of the initiator's sending chain.
    mk = kdf1(0x13, keys["send"], 32)                                  # §5.3
    header = x448_pub(x448.X448PrivateKey.generate()) + struct.pack(">II", 0, 0)
    nonce = os.urandom(12)
    sealed = aead.AESGCM(mk).encrypt(nonce, b"from the spec", aad(header, v2))
    got = rust.decrypt_same_dh(header, sealed[:-16], nonce, sealed[-16:])
    assert bytes(got["plaintext"]) == b"from the spec"
    mkmac = kdf1(0x14, mk, 64)
    region = os.urandom(40)
    assert bytes(got["mac_key"].seal(region)) == hashlib.sha3_512(mkmac + region).digest()

    # Responder -> initiator: the engine sends on the other chain.
    sent = rust.encrypt(b"from the engine")
    header = bytes(sent["header"])
    assert struct.unpack(">II", header[56:64]) == (0, 0)
    mk = kdf1(0x13, keys["recv"], 32)
    pt = aead.AESGCM(mk).decrypt(bytes(sent["nonce"]),
                                 bytes(sent["ciphertext"]) + bytes(sent["tag"]), aad(header, v2))
    assert pt == b"from the engine"
    assert bytes(sent["mac_key"].seal(region)) == hashlib.sha3_512(
        kdf1(0x14, mk, 64) + region).digest()


def test_the_ssid_is_not_the_associated_data():
    """What §5.4 said from v10.10.4 to 2026-12-03: ad = ssid. A message
    sealed that way does not open."""
    out, keys = handshake()
    rust = out.consume_into_ratchet(AD, x448_pub(x448.X448PrivateKey.generate()), False)
    mk = kdf1(0x13, keys["send"], 32)
    header = x448_pub(x448.X448PrivateKey.generate()) + struct.pack(">II", 0, 0)
    nonce = os.urandom(12)
    sealed = aead.AESGCM(mk).encrypt(nonce, b"x", header + bytes(out.ssid))
    with pytest.raises(ValueError):
        rust.decrypt_same_dh(header, sealed[:-16], nonce, sealed[-16:])
