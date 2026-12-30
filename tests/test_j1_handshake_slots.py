# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J1 (2026-12-30): strangers cannot lock the user out of new handshakes.

Every DAKE1 that passes the per-peer rate limit leaves a session behind, and
`_handle_dake1` refused any new peer once MAX_SESSIONS (50) sessions existed
-- counting every session, established, ended or abandoned, and nothing in
production ever removed one. So fifty throwaway handshakes from fifty
addresses (one each, well inside the per-peer limit) filled the table for
good, and from then on a real contact's DAKE1 was dropped: the contact saw
nothing, and the user could only reach them by starting the chat
themselves. Ordinary use did the same after fifty contacts in one run.
"""
import time

import pytest

import test_smp_end_to_end as E

otr = E.otr
VICTIM = "victim@example.test"


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


def _dake1(sender, to=VICTIM):
    first, _ = sender.handle_outgoing_message(to, "")
    return first.decode() if isinstance(first, (bytes, bytearray)) else first


def _flood(victim, n):
    for i in range(n):
        victim.handle_incoming_message("stranger%d@evil.example" % i, _dake1(E._manager()))


def test_abandoned_handshakes_do_not_lock_out_a_contact():
    victim = E._manager()
    _flood(victim, 60)
    alice = E._manager()
    reply = victim.handle_incoming_message("alice@example.test", _dake1(alice))
    assert reply, "a real contact's DAKE1 must still be answered"


def test_established_sessions_do_not_count_against_new_handshakes():
    victim = E._manager()
    peers = []
    for i in range(55):
        peer = E._manager()
        jid = "friend%d@example.test" % i
        assert E._relay(_dake1(peer), peer, victim, jid, VICTIM) >= 3
        assert victim.has_encrypted_session(jid), jid
        peers.append(peer)
    newcomer = E._manager()
    assert victim.handle_incoming_message("newcomer@example.test", _dake1(newcomer)), (
        "fifty-five established sessions must not stop a fifty-sixth handshake")


def test_pending_handshakes_from_strangers_stay_bounded():
    victim = E._manager()
    cap = otr.EnhancedSessionManager.MAX_PENDING_HANDSHAKES
    _flood(victim, cap + 40)
    # Waiting = answered and not finished (the responder stays PLAINTEXT).
    assert len(victim._pending_handshakes()) == cap
    assert len(victim._answering_dake1) == cap
    strangers = [p for p in victim.sessions if p.startswith("stranger")]
    assert len(strangers) == cap, "the ones that made way left no session behind"
    assert "stranger%d@evil.example" % (cap + 39) in victim._answering_dake1, "the newest waits"
    assert "stranger0@evil.example" not in victim._answering_dake1, "the oldest made way"


def test_an_abandoned_handshake_is_forgotten_after_the_timeout(monkeypatch):
    victim = E._manager()
    _flood(victim, 10)
    assert len(victim._answered_at) == 10
    later = time.time() + otr.EnhancedSessionManager.PENDING_HANDSHAKE_SECONDS + 1
    monkeypatch.setattr(otr.time, "time", lambda: later)
    alice = E._manager()
    assert victim.handle_incoming_message("alice@example.test", _dake1(alice))
    assert list(victim._answered_at) == ["alice@example.test"], "the stale ten are gone"
    assert not any(p.startswith("stranger") for p in victim.sessions), (
        "an abandoned handshake's session is not kept either")


def test_a_genuine_handshake_completes_and_leaves_nothing_waiting():
    victim, alice = E._manager(), E._manager()
    assert E._relay(_dake1(alice), alice, victim, "alice@example.test", VICTIM) >= 3
    assert victim.has_encrypted_session("alice@example.test")
    assert victim._pending_handshakes() == []
    assert victim._answered_at == {}
