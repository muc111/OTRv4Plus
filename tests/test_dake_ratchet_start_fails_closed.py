# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A handshake whose ratchet will not start leaves no session ENCRYPTED.

`_establish_session` used to mark the session ENCRYPTED first and start the
double ratchet second, tracing and passing over a failure. The padlock then
showed on a session that could not encrypt, every send failed, and an
initiator still sent its DAKE3, so the peer had a session we did not. Now the
ratchet comes first and its failure fails the handshake: no DAKE3, nothing
ENCRYPTED, a live session left as it was, and the next message starts a new
handshake. Review of 2026-11-30 (rc.216).

The failure is injected into `_initialize_ratchet` for one side only; the
handshake itself is the real one, both sides.
"""
import pytest

import test_smp_end_to_end as E

otr = E.otr
SL = otr.UIConstants.SecurityLevel
A, B = "alice@example.test", "bob@example.test"


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


class _Breaker:
    """Makes `_initialize_ratchet` raise for the sessions `which` picks."""

    def __init__(self, monkeypatch, which):
        self.on = True
        real = otr.EnhancedOTRSession._initialize_ratchet
        breaker = self

        def init(session):
            if breaker.on and which(session):
                raise RuntimeError("injected: the ratchet will not start")
            return real(session)

        monkeypatch.setattr(otr.EnhancedOTRSession, "_initialize_ratchet", init)


def _text(out):
    return out.decode() if isinstance(out, (bytes, bytearray)) else out


def test_an_initiator_whose_ratchet_fails_sends_no_dake3(monkeypatch):
    a, b = E._manager(), E._manager()
    breaker = _Breaker(monkeypatch, lambda s: s.peer == B)      # Alice's side
    dake1, _ = a.handle_outgoing_message(B, "")
    dake2 = _text(b.handle_incoming_message(A, dake1))
    assert dake2 and dake2.startswith("?OTRv4 "), "Bob did not answer"

    dake3 = a.handle_incoming_message(B, dake2)
    assert not dake3, "a DAKE3 went out for a session we could not start"
    assert not a.has_encrypted_session(B)
    assert a.get_security_level(B) != SL.ENCRYPTED
    assert B not in a.dake_engines, "the finished engine was kept"
    assert not b.has_encrypted_session(A), "Bob has a session Alice does not"

    # The next message starts a new handshake, which completes.
    breaker.on = False
    first, should_send = a.handle_outgoing_message(B, "")
    assert should_send and first.startswith("?OTRv4 ")
    E._relay(first, a, b, A, B)
    assert a.has_encrypted_session(B) and b.has_encrypted_session(A)
    wire, _ = a.handle_outgoing_message(B, "after the retry")
    assert b.handle_incoming_message(A, wire) == b"after the retry"


def test_a_responder_whose_ratchet_fails_establishes_nothing(monkeypatch):
    a, b = E._manager(), E._manager()
    _Breaker(monkeypatch, lambda s: s.peer == A)                # Bob's side
    dake1, _ = a.handle_outgoing_message(B, "")
    dake2 = _text(b.handle_incoming_message(A, dake1))
    dake3 = _text(a.handle_incoming_message(B, dake2))
    assert dake3 and dake3.startswith("?OTRv4 ")
    assert b.handle_incoming_message(A, dake3) is None
    assert not b.has_encrypted_session(A)
    assert b.get_security_level(A) != SL.ENCRYPTED
    assert A not in b.dake_engines


def test_a_failed_new_handshake_leaves_the_live_session_alone(monkeypatch):
    """Bob is ENCRYPTED with Alice; Alice starts over. Bob answers with a
    pending session, whose ratchet will not start: the live one stays."""
    a, b = E._manager(), E._manager()
    first, _ = a.handle_outgoing_message(B, "")
    E._relay(first, a, b, A, B)
    live = b.get_session(A)
    assert live is not None and b.has_encrypted_session(A)

    _Breaker(monkeypatch, lambda s: s.peer == A and s is not live)
    a.end_session(B)
    dake1, _ = a.handle_outgoing_message(B, "")
    dake2 = _text(b.handle_incoming_message(A, dake1))
    assert A in b._pending_sessions, "Bob did not answer with a pending session"
    dake3 = _text(a.handle_incoming_message(B, dake2))
    assert b.handle_incoming_message(A, dake3) is None

    assert b.get_session(A) is live, "the live session was replaced"
    assert b.has_encrypted_session(A) and live.ratchet is not None
    assert A not in b._pending_sessions
    assert A not in b.dake_engines


def test_the_engine_keeps_no_copy_of_a_line_it_could_not_send():
    """The engine's queue only ever logged a line and dropped it when the
    handshake completed; every app holds its own. Removed in rc.216."""
    a = E._manager()
    first, should_send = a.handle_outgoing_message(B, "a line typed early")
    assert should_send and first.startswith("?OTRv4 ")
    session = a.get_session(B)
    assert not any("a line typed early" in repr(v) for v in vars(session).values())
    assert a.handle_outgoing_message(B, "another") == (None, False)
    assert not hasattr(session, "queue_outgoing_message")
