# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""K1, fixed 2026-12-30: the DAKE2 MAC covers the DAKE1 it answers.

Maths review of 2026-12-03 (docs/SECURITY_ISSUES.md K1): the DAKE2 MAC
covered DAKE2 alone. Someone who can rewrite the traffic (a malicious
server) and holds an identity of its own signs a profile naming that
identity around the initiator's PUBLIC prekey, swaps it into the
initiator's DAKE1, and answers the responder's DAKE2 with a DAKE3 it signs
itself. The key material is the initiator's, so the initiator's MAC check
passed: the initiator held a session with the responder, the responder one
with the attacker, under the same keys, and the responder credited the
initiator's messages to the attacker.

The owner chose the fix on 2026-12-30 ("Fix"): the MAC now covers DAKE1 ||
DAKE2 (SPEC §4.2.1), each side over the DAKE1 it holds, so a responder that
was shown another DAKE1 is refused by the initiator. Profiles list
BOUND_MAC_VERSION (0x53); a build without it never computes the same MAC
and is refused as `old_protocol`, with no fallback (the clean break, as
v3's). The Rust regression gates are
dake::deniable_handshake_tests::k1_a_dake1_swapped_in_transit_is_refused_by_the_initiator
and ::the_dake2_mac_covers_the_dake1_it_answers; this module runs the
attack through the engine both apps and both terminal clients use.
"""
import base64
import os
import random

import pytest

import test_smp_end_to_end as E

otr = E.otr
A, B, M = "alice@example.test", "bob@example.test", "mallory@example.test"
PROFILE_AT = 1 + 56 + 1568          # DAKE1 and DAKE2: type, X448, ML-KEM


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


def _raw(wire):
    text = wire.decode() if isinstance(wire, (bytes, bytearray)) else wire
    assert text.startswith("?OTRv4 ")
    return bytearray(otr._safe_b64decode(text[7:].strip()))


def _wire(raw):
    return "?OTRv4 " + base64.urlsafe_b64encode(bytes(raw)).decode("ascii").rstrip("=")


def _dake1(a, to=B):
    first, _ = a.handle_outgoing_message(to, "")
    return first.decode() if isinstance(first, (bytes, bytearray)) else first


def _broken_mac(dake2_wire):
    raw = _raw(dake2_wire)
    raw[-1] ^= 0x01
    return _wire(raw)


def test_the_capability_byte_is_0x53_in_the_engine_and_the_core():
    assert otr.OTRConstants.BOUND_MAC_VERSION == 0x53
    assert otr.OTRConstants.BOUND_MAC_VERSION in otr.ClientProfile().versions
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "Rust", "src", "dake.rs"), encoding="utf-8") as f:
        assert "pub const BOUND_MAC_VERSION: u8 = 0x53;" in f.read()


def test_a_dake1_swapped_in_transit_is_refused_by_the_initiator():
    """The attack, as a server would mount it: Alice's DAKE1 reaches Bob from
    Mallory's address carrying Mallory's profile around Alice's prekey; Bob
    answers it; his DAKE2 goes on to Alice as Bob's. Alice must refuse it,
    keep no session, and not blame an old app for it."""
    a, b = E._manager(), E._manager()
    mallory = otr.ClientProfile()
    mallory.prekey_pub_bytes = a.client_profile.prekey_pub_bytes   # public
    forged = mallory.encode()
    assert len(forged) == len(a.client_profile.encode())

    raw = _raw(_dake1(a))
    raw[PROFILE_AT:] = forged
    dake2 = b.handle_incoming_message(M, _wire(raw))
    assert dake2, "Bob answers: Mallory's profile is a valid profile"

    assert a.handle_incoming_message(B, dake2.decode()) is None
    assert not a.has_encrypted_session(B), "the initiator holds no session"
    assert a.take_refusal(B) is None, "an attack is not called an old app"


def test_the_honest_handshake_still_completes():
    a, b = E._manager(), E._manager()
    assert E._relay(_dake1(a), a, b, A, B) >= 3
    assert a.has_encrypted_session(B) and b.has_encrypted_session(A)


def test_a_dake2_from_a_build_before_the_fix_is_refused_and_named():
    """A v3 responder from before the fix lists 0x52 without 0x53 and MACs
    DAKE2 over DAKE2 alone, which fails the check; simulated by its profile
    and a MAC that does not verify. The reason is advisory (the profile in a
    refused DAKE2 is unauthenticated), so it only names `old_protocol`."""
    a, b = E._manager(), E._manager()
    b.client_profile.versions = [4, 0x50, 0x52]
    dake2 = b.handle_incoming_message(A, _dake1(a))
    assert dake2
    assert a.handle_incoming_message(B, _broken_mac(dake2)) is None
    assert not a.has_encrypted_session(B)
    assert a.take_refusal(B) == "old_protocol"


def test_a_broken_dake2_from_a_current_build_is_given_no_reason():
    a, b = E._manager(), E._manager()
    dake2 = b.handle_incoming_message(A, _dake1(a))
    assert a.handle_incoming_message(B, _broken_mac(dake2)) is None
    assert not a.has_encrypted_session(B)
    assert a.take_refusal(B) is None


def test_the_hint_reads_hostile_dake2s_without_raising():
    """The advisory reads an unauthenticated DAKE2 that Rust refused: any
    input gives True or False, nothing else."""
    rnd = random.Random(11)
    a, b = E._manager(), E._manager()
    genuine = bytes(_raw(b.handle_incoming_message(A, _dake1(a))))
    for n in range(2000):
        raw = bytearray(genuine[:rnd.randrange(len(genuine) + 1)])
        for _ in range(rnd.choice([1, 4, 16])):
            if raw:
                raw[rnd.randrange(len(raw))] = rnd.randrange(256)
        if n % 5 == 0 and len(raw) > PROFILE_AT + 6:
            raw[PROFILE_AT + 1] = rnd.choice([0, 1, 3, 4, 8, 9, 255])
        assert a._note_old_protocol_shape(B, _wire(raw)) in (True, False)
