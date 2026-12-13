# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""An auto-answered SMP is a guess for whoever asked (audit 2026-11-29, F2).

Each SMP run tells the side that started it whether its passphrase matched.
With a passphrase stored for auto-respond, the terminal clients answer every
run themselves, and each new session brings a new SMP engine whose attempt
limit starts again. Someone holding a session under the contact's address
with a key of their own -- the server, or an impostor at first contact or
after a key change -- could open session after session and have every guess
answered, until one matched and the client marked them verified.

The store now counts the runs it answered. After three "no match" results in
a row it stops answering for that contact; the next SMP waits for the user.
Storing the passphrase again turns it back on; a match resets the count.
Since rc.215 the count is sealed in the store with the passphrase, so a
restart of the client does not hand out three more guesses.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

otr = pytest.importorskip("otrv4_")

from test_smp_end_to_end import _manager, _relay  # noqa: E402

SECRET = "correct horse battery staple"
ALICE, BOB = "alice@example.test", "bob@example.test"


def _session(attacker, bob_mgr):
    """A fresh session between the two, as a new DAKE makes it."""
    for mgr, peer in ((attacker, BOB), (bob_mgr, ALICE)):
        try:
            mgr.end_session(peer)
        except Exception:
            pass
    dake1, _send = attacker.handle_outgoing_message(BOB, "")
    _relay(dake1, attacker, bob_mgr, ALICE, BOB)
    assert bob_mgr.has_encrypted_session(ALICE)


def _guess(attacker, bob_mgr, guess):
    """One SMP run started by the attacker with `guess`; Bob auto-answers."""
    _session(attacker, bob_mgr)
    smp1 = attacker.start_smp(BOB, guess)
    assert smp1
    _relay(smp1, attacker, bob_mgr, ALICE, BOB)


@pytest.fixture(autouse=True)
def _fresh_handshake_limit(monkeypatch):
    """Five handshakes a minute per sender is the app's own limit (the
    attacker's pace: up to 15 auto-answered guesses a minute before F2).
    Each test starts with its own allowance."""
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


@pytest.fixture
def bob_mgr():
    mgr = _manager()
    mgr.set_smp_secret(ALICE, SECRET)        # Bob stored it for auto-respond
    return mgr


def test_three_wrong_guesses_pause_auto_respond(bob_mgr):
    attacker = _manager()
    store = bob_mgr.smp_storage
    for n in range(1, store.AUTO_RESPOND_FAILURE_LIMIT + 1):
        assert not store.is_paused(ALICE)
        _guess(attacker, bob_mgr, "wrong guess number %d" % n)
    assert store.is_paused(ALICE), "every guess is still being answered"
    # The next session does not get the passphrase bound...
    _session(attacker, bob_mgr)
    assert not bob_mgr.bind_stored_smp_secret(ALICE)
    session = bob_mgr.sessions[ALICE]
    assert session.rust_smp is None or not session.rust_smp.check_secret_set()
    # ...and the right passphrase does not get through on its own either.
    _guess(attacker, bob_mgr, SECRET)
    assert not bob_mgr.sessions[ALICE].rust_smp.is_verified()


def test_storing_the_passphrase_again_turns_it_back_on(bob_mgr):
    attacker = _manager()
    store = bob_mgr.smp_storage
    for n in range(store.AUTO_RESPOND_FAILURE_LIMIT):
        _guess(attacker, bob_mgr, "wrong guess %d" % n)
    assert store.is_paused(ALICE)
    bob_mgr.set_smp_secret(ALICE, SECRET)    # the user's own act
    assert not store.is_paused(ALICE)
    _guess(attacker, bob_mgr, SECRET)
    assert bob_mgr.sessions[ALICE].rust_smp.is_verified()


def test_a_match_resets_the_count(bob_mgr):
    attacker = _manager()
    store = bob_mgr.smp_storage
    _guess(attacker, bob_mgr, "wrong once")
    _guess(attacker, bob_mgr, "wrong twice")
    _guess(attacker, bob_mgr, SECRET)
    assert bob_mgr.sessions[ALICE].rust_smp.is_verified()
    for n in range(store.AUTO_RESPOND_FAILURE_LIMIT - 1):
        _guess(attacker, bob_mgr, "wrong again %d" % n)
    assert not store.is_paused(ALICE), "the earlier misses were counted again"


def test_a_passphrase_the_user_typed_is_not_counted():
    """Only runs the store answered count; a typed answer is the user's."""
    store = otr.SMPAutoRespondStorage(memory_only=True)

    class _Session:
        _smp_store_result = None

        def set_smp_secret_from_store(self, _store, _peer):
            return True

    store.set_secret(ALICE, SECRET)
    sess = _Session()
    assert store.bind_into(ALICE, sess)
    assert sess._smp_store_result is not None
    # The session clears the reporter when the user binds a secret by hand.
    import otrv4plus_session_smp as S
    src = open(S.__file__, encoding="utf-8").read()
    start = src.index("    def set_smp_secret(self, secret: str):")
    body = src[start:src.index("    def set_smp_secret_from_store", start)]
    assert "self._smp_store_result = None" in body


def test_a_restart_keeps_auto_respond_paused(bob_mgr):
    """Audit 2026-11-29, not-fixed item 2: the count was kept in memory, so
    each restart gave the asker three more guesses."""
    attacker = _manager()
    store = bob_mgr.smp_storage
    assert store.secrets_path, "the fixture's store is persistent"
    for n in range(store.AUTO_RESPOND_FAILURE_LIMIT):
        _guess(attacker, bob_mgr, "wrong guess %d" % n)
    assert store.is_paused(ALICE)
    reopened = otr.SMPAutoRespondStorage(store.secrets_path)
    assert reopened.has_secret(ALICE)
    assert reopened.is_paused(ALICE), "a restart handed out more guesses"
    reopened.set_secret(ALICE, SECRET)        # the user's own act
    assert not otr.SMPAutoRespondStorage(store.secrets_path).is_paused(ALICE)


def test_a_count_below_the_limit_survives_a_restart_too(bob_mgr):
    attacker = _manager()
    store = bob_mgr.smp_storage
    _guess(attacker, bob_mgr, "wrong once")
    _guess(attacker, bob_mgr, "wrong twice")
    reopened = otr.SMPAutoRespondStorage(store.secrets_path)
    assert not reopened.is_paused(ALICE)
    assert reopened.note_result(ALICE, False), "the third miss pauses it"
    assert otr.SMPAutoRespondStorage(store.secrets_path).is_paused(ALICE)


def test_the_count_is_sealed_not_written_beside_the_store(bob_mgr):
    attacker = _manager()
    store = bob_mgr.smp_storage
    _guess(attacker, bob_mgr, "wrong once")
    directory = os.path.dirname(store.secrets_path)
    for name in os.listdir(directory):
        with open(os.path.join(directory, name), "rb") as fh:
            data = fh.read()
        assert ALICE.encode() not in data, "%s names the contact" % name
