# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""P3 (docs/SECURITY_ISSUES.md): two forced key changes crossing in flight.

CI, 2026-12-10: test_ratchet_torture's random-seed run failed with
"DECRYPT FAILED at op 20004". At its rekey boundary each side forced a DH
step toward the other's current key. When both did so before receiving the
other's new key, each built its next root from a key the other had just
replaced. Both receive steps then failed AES-GCM, and so did every later
message, both ways, with no recovery (fail-closed, but the session was dead).
Only the first step of a session could cross: after it every step answers
the peer's new key (P2).

The fix is a tie-break by role. Only the DAKE initiator forces a step. The
responder steps only in answer to a new key, so two steps cannot cross. The
responder's boundary still counts: once its chain has run past the
interval, the initiator's next message carries the step. Strictly past, so
the trigger can never fire against an older responder: those force at the
boundary themselves and never go past it.
The Rust core, the ratchet's maths and the wire format are unchanged.
"""
from __future__ import annotations

import collections
import os
import random

import pytest

import test_ratchet_torture as RT
import test_smp_end_to_end as E

otr = RT.otr
pytest.importorskip("otrv4_core")
A, B = "alice@example.test", "bob@example.test"


def send(sender, receiver, text: bytes):
    """Encrypt and deliver one message; returns the receiver's MAC key after
    checking the sender derived the same one (both ends hold the same
    message key: the same ratchet state)."""
    ct, header, nonce, tag = sender.encrypt_message(text)[:4]
    pt, mac_key = receiver.decrypt_message(header, ct, nonce, tag)
    assert pt == text
    assert sender.knows_revealed_mac_key(mac_key), "the two ends derived different keys"
    return mac_key


def deliver(receiver, item):
    ct, header, nonce, tag = item[:4]
    return receiver.decrypt_message(header, ct, nonce, tag)[0]


def talk(a, b, rounds=6):
    """Messages both ways after a key change: every one decrypts, and each
    receiver's view of the sender's current ratchet key is the sender's."""
    for i in range(rounds):
        send(a, b, b"a after %d" % i)
        assert b.dh_ratchet_remote_pub == a.dh_ratchet_local_pub
        send(b, a, b"b after %d" % i)
        assert a.dh_ratchet_remote_pub == b.dh_ratchet_local_pub


def at_the_boundary(n):
    """A pair that has exchanged `n` messages each way, in turn: both
    counters at the interval, no DH step yet."""
    a, b = RT._make_pair(rekey_interval=n)
    assert a.is_initiator and not b.is_initiator
    for i in range(n):
        send(a, b, b"a%d" % i)
        send(b, a, b"b%d" % i)
    assert a.message_counter_send == b.message_counter_send == n
    assert a._dh_epoch == b._dh_epoch == 0
    return a, b


class TestBothChangeKeysInTheSameTick:

    @pytest.mark.parametrize("n", [1, 5, 100])
    def test_crossing_converges_and_decrypts_after(self, n):
        a, b = at_the_boundary(n)
        # The same logical tick: both are at the boundary and both send
        # before either hears the other.
        xa = a.encrypt_message(b"alice at the boundary")
        xb = b.encrypt_message(b"bob at the boundary")
        assert deliver(b, xa) == b"alice at the boundary"
        assert deliver(a, xb) == b"bob at the boundary"
        # One key change happened, the initiator's, and the responder
        # answered it: both stepped, and they agree.
        assert a._dh_epoch == 1 and b._dh_epoch == 1
        assert b.dh_ratchet_remote_pub == a.dh_ratchet_local_pub
        talk(a, b)
        assert a._dh_epoch > 1 and b._dh_epoch > 1, "the ratchet kept stepping"

    def test_crossing_with_messages_in_flight_both_ways(self):
        """Several messages each way on the old chains, all in flight across
        the boundary, delivered after both have moved on."""
        a, b = at_the_boundary(5)
        texts_a = [b"a-burst %d" % i for i in range(4)]
        texts_b = [b"b-burst %d" % i for i in range(4)]
        flight_a = [a.encrypt_message(t) for t in texts_a]
        flight_b = [b.encrypt_message(t) for t in texts_b]
        for item, text in zip(flight_b, texts_b):
            assert deliver(a, item) == text
        for item, text in zip(flight_a, texts_a):
            assert deliver(b, item) == text
        talk(a, b)

    def test_the_old_rule_breaks_here(self, monkeypatch):
        """The same tick with the responder forcing as well (the rule before
        the fix): neither side can decrypt the other. Pins that the tests
        above reach the case that broke."""
        a, b = at_the_boundary(5)
        monkeypatch.setattr(b, "is_initiator", True)        # forces too
        xa = a.encrypt_message(b"alice")
        xb = b.encrypt_message(b"bob")
        with pytest.raises(otr.EncryptionError):
            deliver(b, xa)
        with pytest.raises(otr.EncryptionError):
            deliver(a, xb)


class TestOneAfterTheOther:
    """The non-crossing case still works."""

    @pytest.mark.parametrize("n", [1, 5, 100])
    def test_the_key_change_arrives_before_the_reply(self, n):
        a, b = at_the_boundary(n)
        send(a, b, b"alice steps")                 # her key change, heard first
        assert a._dh_epoch == 1 and b._dh_epoch == 1
        send(b, a, b"bob answers on his new key")
        assert a._dh_epoch == 2
        talk(a, b)

    def test_the_responders_message_arrives_first(self):
        a, b = at_the_boundary(5)
        send(b, a, b"bob, still on his first chain")
        assert b._dh_epoch == 0, "the responder took no step of its own"
        send(a, b, b"alice steps")
        talk(a, b)


class TestWhoStepsWhen:

    def test_the_responder_never_forces_a_step(self, monkeypatch):
        a, b = RT._make_pair(rekey_interval=5)
        send(a, b, b"hello")
        steps = []
        orig = type(b)._ratchet

        def spy(self, remote):
            steps.append(self.is_initiator)
            return orig(self, remote)
        monkeypatch.setattr(type(b), "_ratchet", spy)
        for i in range(60):                        # twelve boundaries, one way
            send(b, a, b"b%d" % i)
        assert steps == [] and b._dh_epoch == 0

    def test_a_talkative_responder_still_gets_its_key_change(self):
        """The responder's boundary still counts: once its chain has run
        past the interval, the initiator's next message changes keys, and
        the responder's answer starts a new chain of its own."""
        a, b = RT._make_pair(rekey_interval=5)
        send(a, b, b"hello")
        for i in range(6):                         # msg_num 0..5: past 5
            send(b, a, b"b%d" % i)
        send(a, b, b"alice steps for both")
        assert a._dh_epoch == 1 and b._dh_epoch == 1
        send(b, a, b"bob on his new chain")
        talk(a, b)

    def test_at_the_boundary_exactly_it_waits(self):
        """Exactly `interval` messages from the responder is not past it:
        an older responder forces right there, so ours must not."""
        a, b = RT._make_pair(rekey_interval=5)
        send(a, b, b"hello")
        for i in range(5):                         # msg_num 0..4
            send(b, a, b"b%d" % i)
        send(a, b, b"no step yet")
        assert a._dh_epoch == 0

    def test_an_older_responders_own_step_does_not_cross_ours(self):
        """A responder on an older build forces at its boundary itself (its
        101st message, the first of a new chain). Our side must not force
        across it in that window. Strictly past is what guarantees it."""
        a, b = RT._make_pair(rekey_interval=5)
        send(a, b, b"hello")
        for i in range(5):
            send(b, a, b"b%d" % i)                 # at its boundary
        xa = a.encrypt_message(b"alice, meanwhile")
        b._ratchet(b.dh_ratchet_remote_pub)        # what the older build does
        xb = b.encrypt_message(b"bob, older build, new chain")
        assert deliver(a, xb) == b"bob, older build, new chain"
        assert deliver(b, xa) == b"alice, meanwhile"
        talk(a, b)

    def test_one_forced_step_per_remote_key_still_holds(self, monkeypatch):
        """P2 is unchanged: the initiator does not force twice toward the
        same key, whatever triggered the step."""
        a, b = RT._make_pair(rekey_interval=3)
        send(a, b, b"hello")
        send(b, a, b"hi")
        steps = []
        orig = type(a)._ratchet

        def spy(self, remote):
            steps.append(remote)
            return orig(self, remote)
        monkeypatch.setattr(type(a), "_ratchet", spy)
        for i in range(20):                        # one way, many boundaries
            send(a, b, b"a%d" % i)
        assert len(steps) == 1


def random_traffic(seed, interval=6, ops=1500):
    """Random senders, each direction a queue delivered in order but late,
    so key changes cross in flight as often as the traffic allows. Returns
    the messages that failed to decrypt."""
    rng = random.Random(seed)
    a, b = RT._make_pair(rekey_interval=interval)
    queues = {"ab": collections.deque(), "ba": collections.deque()}
    failed = []
    for _ in range(ops):
        if rng.random() < 0.55:
            way = rng.choice(("ab", "ba"))
            sender = a if way == "ab" else b
            text = os.urandom(12)
            queues[way].append((sender.encrypt_message(text), text))
        else:
            way = rng.choice(("ab", "ba"))
            if queues[way]:
                item, text = queues[way].popleft()
                receiver = b if way == "ab" else a
                try:
                    if deliver(receiver, item) != text:
                        failed.append(text)
                except otr.EncryptionError:
                    failed.append(text)
    for way, queue in queues.items():
        receiver = b if way == "ab" else a
        for item, text in queue:
            try:
                if deliver(receiver, item) != text:
                    failed.append(text)
            except otr.EncryptionError:
                failed.append(text)
    return failed, a, b


@pytest.mark.parametrize("seed", range(12))
def test_random_crossings_lose_nothing(seed):
    failed, a, b = random_traffic(seed)
    assert failed == []
    assert a._dh_epoch > 3 and b._dh_epoch > 3, "the ratchet did step"


class TestTheEngines:
    """The same tick through the whole engine (DAKE, sessions, wire)."""

    @pytest.fixture(autouse=True)
    def _own_rate_limiter(self, monkeypatch):
        monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())

    def _pair(self, monkeypatch, rekey):
        monkeypatch.setattr(otr.OTRConstants, "REKEY_INTERVAL", rekey)
        a, b = E._manager(), E._manager()
        first, _ = a.handle_outgoing_message(B, "")
        E._relay(first, a, b, A, B)
        assert a.has_encrypted_session(B) and b.has_encrypted_session(A)
        return a, b

    def test_both_at_the_boundary_in_the_same_tick(self, monkeypatch):
        a, b = self._pair(monkeypatch, rekey=4)
        assert a.get_session(B).ratchet.is_initiator
        assert not b.get_session(A).ratchet.is_initiator
        for i in range(4):
            wire, _ = a.handle_outgoing_message(B, "a%d" % i)
            assert b.handle_incoming_message(A, wire) == b"a%d" % i
            wire, _ = b.handle_outgoing_message(A, "b%d" % i)
            assert a.handle_incoming_message(B, wire) == b"b%d" % i
        wire_a, _ = a.handle_outgoing_message(B, "alice at the boundary")
        wire_b, _ = b.handle_outgoing_message(A, "bob at the boundary")
        assert b.handle_incoming_message(A, wire_a) == b"alice at the boundary"
        assert a.handle_incoming_message(B, wire_b) == b"bob at the boundary"
        for i in range(8):
            wire, _ = a.handle_outgoing_message(B, "a after %d" % i)
            assert b.handle_incoming_message(A, wire) == b"a after %d" % i
            wire, _ = b.handle_outgoing_message(A, "b after %d" % i)
            assert a.handle_incoming_message(B, wire) == b"b after %d" % i
        assert a.get_session(B).ratchet._dh_epoch > 2
