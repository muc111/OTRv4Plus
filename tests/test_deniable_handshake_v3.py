# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Protocol v3: a handshake with no long-term signature (rc.214).

Owner, 2026-11-29: "Should we remove the MLDSA signature so we can have full
deniability?" ... "go ahead, clean break is fine". v2 signed DAKE2 and DAKE3
with each side's long-term ML-DSA-87 key, so a transcript proved to anyone
that the two identities had talked. v3 drops those signatures:

  * DAKE1-3 carry no ML-DSA key or signature; DAKE3 is the Ed448 ring
    signature alone, which the responder could equally have made (Rust:
    `ring_sig::deniability`, `dake::deniable_handshake_tests`);
  * ML-KEM-1024 still keys the session, so recorded traffic stays protected
    against a future quantum computer;
  * the profile lists DENIABLE_VERSION (0x52) in place of v2's 0x51, and a
    peer without it -- every earlier build -- is refused (`old_protocol`):
    a clean break, never a fallback to the signed handshake;
  * no long-term ML-DSA key is made, loaded or pinned any more.
"""
import os
import shutil
import tempfile

import pytest

import test_smp_end_to_end as E

otr = E.otr
A, B = "alice@example.test", "bob@example.test"


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


def _handshake(a, b):
    a.end_session(B)
    b.end_session(A)
    first, _ = a.handle_outgoing_message(B, "")
    E._relay(first, a, b, A, B)
    return a.has_encrypted_session(B) and b.has_encrypted_session(A)


def test_two_v3_peers_talk_and_pin_only_the_fingerprint():
    a, b = E._manager(), E._manager()
    for _ in range(2):
        assert _handshake(a, b)
    for manager, peer in ((a, B), (b, A)):
        entry = manager.trust_db._db.get(peer) or {}
        assert "pq" not in entry, "nothing ML-DSA is pinned"


def test_the_profile_lists_v3_and_not_v2_authentication():
    p = otr.ClientProfile()
    assert otr.OTRConstants.DENIABLE_VERSION == 0x52
    assert p.versions == [otr.OTRConstants.PROTOCOL_VERSION,
                          otr.OTRConstants.PQ_RATCHET_VERSION,
                          otr.OTRConstants.DENIABLE_VERSION,
                          otr.OTRConstants.BOUND_MAC_VERSION]   # K1, 2026-12-30
    assert 0x51 not in p.versions
    assert not hasattr(otr.OTRConstants, "PQ_AUTH_VERSION")
    assert not hasattr(p, "mldsa_identity")


@pytest.mark.parametrize("old", [[4], [4, 0x50], [4, 0x50, 0x51], [4, 0x50, 0x52]],
                         ids=["v1", "rc158", "v2", "v3-before-K1"])
@pytest.mark.parametrize("who", ["initiator", "responder"])
def test_a_peer_on_an_earlier_protocol_is_refused(old, who):
    a, b = E._manager(), E._manager()
    (a if who == "initiator" else b).client_profile.versions = list(old)
    assert not _handshake(a, b), "no fallback to the signed handshake"
    refuser, peer = (b, A) if who == "initiator" else (a, B)
    assert refuser.take_refusal(peer) == "old_protocol"


def test_with_the_policy_off_an_older_profile_still_talks():
    """Interop tests only: `require_current_protocol` off."""
    a, b = E._manager(), E._manager()
    a.config.require_current_protocol = b.config.require_current_protocol = False
    b.client_profile.versions = [otr.OTRConstants.PROTOCOL_VERSION]
    assert _handshake(a, b)


def test_the_engine_has_no_ml_dsa_identity_or_pin_any_more():
    assert not hasattr(otr, "MLDSA87Auth")
    assert not hasattr(otr.TrustDatabase, "check_or_pin_pq")
    assert not hasattr(otr.TrustDatabase, "PqIdentityRefused")
    import otrv4plus_identity
    assert not hasattr(otrv4plus_identity, "load_or_create_mldsa")


@pytest.fixture
def store():
    d = tempfile.mkdtemp()
    yield os.path.join(d, "identity.bin"), os.path.join(d, "identity.dek")
    shutil.rmtree(d, ignore_errors=True)


def test_a_persistent_identity_makes_no_ml_dsa_record(store):
    def manager():
        config = otr.OTRConfig(test_mode=True)
        config.persist_identity = True
        config.identity_path, config.identity_dek_path = store
        config.trust_db_path = store[0] + ".trust.json"
        return otr.EnhancedSessionManager(config=config)
    first, second = manager(), manager()
    assert first.client_profile.get_fingerprint() == second.client_profile.get_fingerprint()
    assert not os.path.exists(store[0] + ".mldsa")


def test_a_v2_ml_dsa_record_is_left_where_it_is(store):
    """Not read, and not removed: removal stays Wipe & Exit's."""
    with open(store[0] + ".mldsa", "wb") as fh:
        fh.write(b"sealed by a v2 build")
    config = otr.OTRConfig(test_mode=True)
    config.persist_identity = True
    config.identity_path, config.identity_dek_path = store
    config.trust_db_path = store[0] + ".trust.json"
    otr.EnhancedSessionManager(config=config)
    with open(store[0] + ".mldsa", "rb") as fh:
        assert fh.read() == b"sealed by a v2 build"


def test_the_app_is_told_why_with_a_registered_code():
    import types
    from android_bridge import codes
    from android_bridge.app import OtrApp
    app = OtrApp.__new__(OtrApp)
    seen = []
    app._emit = seen.append
    app._engine = types.SimpleNamespace(take_refusal=lambda peer: "old_protocol")
    app._report_refusal(B)
    assert [(e.peer, e.code) for e in seen] == [(B, "old_protocol")]
    assert "old_protocol" in codes.CODES
    for gone in ("pq_downgrade", "pq_key_changed", "pq_v2_required"):
        assert gone not in codes.CODES


def test_the_android_app_has_a_sentence_for_it():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "android", "app", "src", "main", "java", "org", "otrv4plus",
                        "android", "chat", "FailureText.kt")
    src = open(path, encoding="utf-8").read()
    assert '"old_protocol" to "Encryption with this contact was refused: their app runs ' \
           'an older version of the protocol.' in src
    for gone in ("pq_downgrade", "pq_key_changed", "pq_v2_required"):
        assert '"%s"' % gone not in src


# -- a real v2 build's DAKE1 is refused by its length; the app is still told --

def _v2_shaped(dake1_wire, versions_byte=0x51):
    """[dake1_wire] as a v2 build would send it: its profile listing 0x51 in
    place of 0x52, and a declared ML-DSA-87 key after the profile."""
    import base64
    raw = bytearray(otr._safe_b64decode(dake1_wire[7:].strip()))
    off = 1 + 56 + 1568
    versions = raw[off + 2:off + 2 + raw[off + 1]]
    raw[off + 2 + versions.index(0x52)] = versions_byte
    raw += b"\x01" + bytes(2592)
    return "?OTRv4 " + base64.urlsafe_b64encode(bytes(raw)).decode("ascii").rstrip("=")


def _dake1(a):
    first, _ = a.handle_outgoing_message(B, "")
    return first.decode() if isinstance(first, (bytes, bytearray)) else first


def test_a_v2_dake1_is_refused_and_named_as_an_older_protocol():
    a, b = E._manager(), E._manager()
    assert b.handle_incoming_message(A, _v2_shaped(_dake1(a))) is None
    assert not b.has_encrypted_session(A)
    assert b.take_refusal(A) == "old_protocol"


def test_a_malformed_v3_dake1_is_refused_without_a_reason_given():
    """Advisory only: junk after a v3 profile is not called an old app."""
    a, b = E._manager(), E._manager()
    assert b.handle_incoming_message(A, _v2_shaped(_dake1(a), versions_byte=0x52)) is None
    assert b.take_refusal(A) is None


def test_the_old_protocol_hint_never_raises_on_hostile_bytes():
    """It reads an unauthenticated message after Rust refused it: any input
    gives True or False, nothing else."""
    import base64
    import random
    rnd = random.Random(7)
    a = E._manager()
    genuine = otr._safe_b64decode(_dake1(a)[7:].strip())
    for n in range(3000):
        if n % 3 == 0:
            raw = rnd.randbytes(rnd.choice([0, 1, 2, 57, 1625, 1626, 1627, 1700, 5000]))
        else:
            raw = bytearray(genuine[:rnd.randrange(len(genuine) + 1)])
            for _ in range(rnd.choice([1, 4, 16])):
                if raw:
                    raw[rnd.randrange(len(raw))] = rnd.randrange(256)
            raw = bytes(raw)
        wire = "?OTRv4 " + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        for msg in (wire, wire + "!", "?OTRv4 ", "?OTRv4 " + "=" * 5, raw[:20].hex()):
            assert otr._note_old_protocol_shape(a, B, msg) in (True, False)
