# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Once SMP has verified a session, that session's verification is final.

Calls, files and group membership are offered on SMP_VERIFIED. A second run
in the same session could only weaken or confuse that: neither side starts
one (`start_smp` refuses), and an SMP1 that arrives anyway -- from a peer
that ignores the rule -- is answered with an abort and changes nothing.
A new verification needs a new session (a new DAKE), which starts
unverified. Review of 2026-11-30 (rc.216): this was the code's behaviour but
no test held it.
"""
import pytest

import test_smp_end_to_end as E

otr = E.otr
SL = otr.UIConstants.SecurityLevel
A, B = "alice@example.test", "bob@example.test"
SECRET = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


@pytest.fixture
def verified():
    a, b = E._manager(), E._manager()
    first, _ = a.handle_outgoing_message(B, "")
    E._relay(first, a, b, A, B)
    b.set_smp_secret(A, SECRET)
    E._relay(a.start_smp(B, SECRET), a, b, A, B)
    assert (a.get_security_level(B), b.get_security_level(A)) == (SL.SMP_VERIFIED,
                                                                  SL.SMP_VERIFIED)
    return a, b


def test_neither_side_starts_a_second_run(verified):
    a, b = verified
    for mgr, peer in ((a, B), (b, A)):
        with pytest.raises(RuntimeError, match="already verified"):
            mgr.start_smp(peer, "anything at all")
        assert mgr.get_security_level(peer) == SL.SMP_VERIFIED


def test_an_smp1_sent_anyway_is_refused_and_changes_nothing(verified):
    """Bob's app is modified to forget its verified engine and start a
    fresh run, with a wrong secret, in the same session."""
    a, b = verified
    rogue = b.sessions[A]
    rogue.rust_smp = None                    # what the modified app does
    rogue.initialize_smp()
    wire = rogue.start_smp("a wrong secret")
    assert wire and wire.startswith("?OTRv4"), "Bob's SMP1 was not produced"
    a.handle_incoming_message(B, wire)
    assert a.get_security_level(B) == SL.SMP_VERIFIED
    assert a.get_smp_status(B)["verified"]
    assert a.sessions[B].rust_smp.get_phase() == "VERIFIED"


def test_a_new_session_starts_unverified(verified):
    a, b = verified
    a.end_session(B)
    b.end_session(A)
    first, _ = a.handle_outgoing_message(B, "")
    E._relay(first, a, b, A, B)
    assert a.has_encrypted_session(B)
    assert a.get_security_level(B) == SL.ENCRYPTED
    assert not a.get_smp_status(B)["verified"]


def test_nothing_but_a_rust_result_marks_a_session_verified():
    """The session SMP mixin had `transition_smp(SUCCEEDED)`, which set
    SMP_VERIFIED with no Rust result behind it. Nothing called it; it is
    removed, so nothing can."""
    import otrv4plus_session_smp as mod
    assert not any(hasattr(c, "transition_smp") for c in vars(mod).values()
                   if isinstance(c, type))
