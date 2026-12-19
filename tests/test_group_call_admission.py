# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""MLS+ group calls: who may be in one, and how a call ends (2026-12-03).

Two reports from the owner, the same day:

1. An existing, verified group; two new accounts invited into it, still
   unverified; the administrator could call them anyway.
2. A new group, three devices: the first call was refused on every side
   (join_refused_unverified); one phone stayed "joined" with peers=0 and its
   microphone capturing, never ended, ignored the next call, and showed
   participants added and then media peers=0 with nothing sent or heard.

What these tests pin, with the real Rust MLS, the real SMP and the simulated
room of test_secure_groups (identities here are test fixtures):

  * A device joins a call -- derives its media keys, opens the microphone,
    announces its destination -- only when it holds a verified binding for
    the caller (engine-side; the screens follow). A ring from someone it has
    not verified is not offered. Every remote is still admitted only if
    verified, and a crafted join changes nothing.
  * Admitted participants are checked again on every commit and every tick:
    a member removed, or whose key was replaced by a new leaf (a re-invite, a
    new device), leaves the call; they are not kept from an earlier check.
  * A call ends by itself once nobody is admitted for ALONE_SECONDS, and is
    superseded when the members it had moved to a newer call; late messages
    of an ended call change nothing in the next one.
  * Group verification is not undone by a key arriving over an unverified
    1:1 session, and an SMP that finishes after the member's leaf was
    replaced does not verify the new leaf.
"""
from __future__ import annotations

import json

import pytest

core = pytest.importorskip("otrv4_core")
if not hasattr(core, "RustMlsClient") or not hasattr(core, "RustGroupVoice"):
    pytest.skip("this core has no mls / group voice", allow_module_level=True)

from android_bridge.events import GroupChanged, SecurityState            # noqa: E402
from android_bridge.group_call import CALL_PREFIX, GroupCalls            # noqa: E402
from android_bridge.group_verify import GroupVerify                      # noqa: E402

import test_secure_groups as T                                           # noqa: E402
from test_secure_groups import ROOM                                      # noqa: E402

RIGHT = b"correct horse battery"
NAMES = ["alice@x.i2p", "bob@x.i2p", "carol@x.i2p", "dave@x.i2p", "erin@x.i2p"]
ALONE = getattr(GroupCalls, "ALONE_SECONDS", 90.0)


@pytest.fixture(autouse=True)
def _rooms_settle_at_once(monkeypatch):
    """The simulated room replays its history at once: no settling time
    after a reconnect (as in test_secure_groups)."""
    from android_bridge.groups import SecureGroups
    monkeypatch.setattr(SecureGroups, "SYNC_SETTLE_SECONDS", 0.0)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class Mesh:
    """The I2P datagram network: destination -> that device's GroupCalls.
    Records who sent to whom, so a test can say nothing reached someone."""

    def __init__(self):
        self.calls = {}
        self.sent = []

    def send(self, frm, dest, packet):
        self.sent.append((frm, dest))
        target = self.calls.get(dest)
        if target is not None:
            target.on_datagram(packet)


class Phones:
    """Members of one world with their call managers on one clock and mesh."""

    def __init__(self, world):
        self.w = world
        self.clock = Clock()
        self.mesh = Mesh()
        self.heard = {}
        self.ver = {}

    def equip(self):
        for m in self.w.members.values():
            if getattr(m, "calls", None) is None:
                dest = "dest-" + m.jid
                m.calls = GroupCalls(
                    m.groups,
                    send_datagram=lambda d, p, frm=m.jid: self.mesh.send(frm, d, p),
                    local_destination=lambda dest=dest: dest,
                    on_audio=lambda room, who, frame, jid=m.jid: self.heard.setdefault(
                        jid, []).append((who, bytes(frame))),
                    emit=m.events.append, clock=self.clock)
                self.mesh.calls[dest] = m.calls
            if m.jid not in self.ver:
                self.ver[m.jid] = GroupVerify(m.groups, emit=m.events.append)
        return self

    def verify(self, coordinator, *members, secret=RIGHT):
        """The group passphrase run, as devices do it: the creator starts,
        each member types the passphrase."""
        self.ver[coordinator.jid].start(ROOM, bytearray(RIGHT))
        for m in members:
            self.ver[m.jid].start(ROOM, bytearray(secret))

    def tick(self, *members):
        for m in members:
            m.calls.tick()


def _world(n):
    w = T.World()
    for name in NAMES[:n]:
        w.add(name)
    return w, [w.members[name] for name in NAMES[:n]]


def _found(w, creator, invitees, level=SecurityState.ENCRYPTED):
    """`creator` makes the group and invites each; their 1:1 sessions are
    encrypted, not SMP-verified, unless `level` says otherwise -- so trust can
    only come from the group's own verification."""
    creator.join_room()
    creator.groups.create(ROOM)
    for m in invitees:
        _invite(w, creator, m, level)


def _invite(w, inviter, invitee, level=SecurityState.ENCRYPTED):
    w.pair(inviter.jid, invitee.jid, level)
    T._invite(w, inviter.jid, invitee.jid)


def _verified(m, who):
    return {x["jid"]: x["verified"] for x in m.groups.members(ROOM)}[who.jid]


def _remote(m):
    return sorted(m.calls.participants(ROOM))


def _others(m, *members):
    return sorted(x.jid for x in members if x is not m)


def _changes(m):
    return [e.change for e in m.events if isinstance(e, GroupChanged)]


def _send_control(m, msg):
    m.groups.send_control(ROOM, CALL_PREFIX + json.dumps(msg, separators=(",", ":")))


def _verified_three():
    w, (a, b, c) = _world(3)
    _found(w, a, [b, c])
    p = Phones(w).equip()
    p.verify(a, b, c)
    for m in (a, b, c):
        assert all(_verified(m, o) for o in (a, b, c) if o is not m)
    return w, p, (a, b, c)


# -- 1. the existing-group report ------------------------------------------------

class TestNewcomersToAVerifiedGroup:

    def _group(self):
        """Alice and Bob verified with each other; Carol and Dave, two new
        accounts, invited by Alice afterwards and not verified."""
        w, (a, b, c, d) = _world(4)
        _found(w, a, [b])
        p = Phones(w).equip()
        p.verify(a, b)
        assert _verified(a, b) and _verified(b, a)
        for x in (c, d):
            _invite(w, a, x)
        p.equip()
        for x in (c, d):
            for o in (a, b):
                assert not _verified(o, x) and not _verified(x, o)
        return w, p, (a, b, c, d)

    def test_the_administrators_call_is_not_answerable_by_unverified_invitees(self):
        w, p, (a, b, c, d) = self._group()
        a.calls.start(ROOM)                       # Bob is verified: the call may start
        b.calls.join(ROOM)
        assert _remote(a) == [b.jid] and _remote(b) == [a.jid]
        for x in (c, d):
            assert x.calls.ringing() == [], "a ring from an unverified caller is offered"
            with pytest.raises(ValueError, match="caller_not_verified"):
                x.calls.join(ROOM)
            assert x.calls.active() is None
            held = x.calls._calls.get(ROOM)
            assert held is None or held.voice is None, "keys derived for a refused join"
        assert a.calls.send_audio(b"\x01\x00" * 4) == 1
        assert b.calls.send_audio(b"\x02\x00" * 4) == 1
        assert not any(dest in ("dest-" + c.jid, "dest-" + d.jid) for _f, dest in p.mesh.sent)
        assert c.jid not in p.heard and d.jid not in p.heard

    def test_a_crafted_join_is_refused_by_every_verified_member(self):
        w, p, (a, b, c, d) = self._group()
        call_id = a.calls.start(ROOM)
        b.calls.join(ROOM)
        for x in (c, d):                          # sent straight into the group
            _send_control(x, {"t": "join", "call": call_id, "dest": "dest-" + x.jid})
            _send_control(x, {"t": "here", "call": call_id, "dest": "dest-" + x.jid})
        p.tick(a, b)
        assert _remote(a) == [b.jid] and _remote(b) == [a.jid]
        assert "call_refused_unverified" in _changes(a)
        a.calls.send_audio(b"\x03\x00" * 4)
        assert not any(dest == "dest-" + c.jid for _f, dest in p.mesh.sent)
        # Any MLS member can compute a call's keys from the epoch; what keeps
        # an unverified one out is that its frames are refused and nothing
        # is sent to it.
        voice = c.groups.group_voice(ROOM, bytes.fromhex(call_id))
        assert a.calls.on_datagram(bytes(voice.seal(b"\x04\x00" * 4))) is False
        assert b.calls.on_datagram(bytes(voice.seal(b"\x05\x00" * 4))) is False

    def test_once_the_newcomers_are_verified_the_next_call_holds_everyone(self):
        w, p, (a, b, c, d) = self._group()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        p.verify(a, c, d)                         # the creator's next run
        for m in (a, b, c, d):
            for o in (a, b, c, d):
                if o is not m:
                    assert _verified(m, o), (m.jid, o.jid)
        p.tick(a, b)
        a.calls.hangup(ROOM)
        b.calls.hangup(ROOM)
        a.calls.start(ROOM)                       # no restart anywhere
        for x in (b, c, d):
            x.calls.join(ROOM)
        p.tick(a, b, c, d)
        for m in (a, b, c, d):
            assert _remote(m) == _others(m, a, b, c, d), (m.jid, _remote(m))
        assert a.calls.send_audio(b"\x06\x00" * 4) == 3

    def test_an_invitation_during_a_call_admits_nobody_new(self):
        w, (a, b, c) = _world(3)
        _found(w, a, [b])
        p = Phones(w).equip()
        p.verify(a, b)
        call_id = a.calls.start(ROOM)
        b.calls.join(ROOM)
        _invite(w, a, c)                          # mid-call, unverified
        p.equip()
        p.tick(a, b)
        assert _remote(a) == [b.jid] and _remote(b) == [a.jid]
        # Carol joined the group after the ring: she has no call to join.
        with pytest.raises(ValueError):
            c.calls.join(ROOM)
        _send_control(c, {"t": "join", "call": call_id, "dest": "dest-" + c.jid})
        p.tick(a, b)
        assert _remote(a) == [b.jid]
        assert a.calls.send_audio(b"\x07\x00" * 4) == 1

    def test_an_invitation_by_another_member_admits_nobody_new(self):
        """Two members who can invite: Bob (not the creator) invites Dave."""
        w, (a, b, c, d) = _world(4)
        _found(w, a, [b, c])
        p = Phones(w).equip()
        p.verify(a, b, c)
        _invite(w, b, d)
        p.equip()
        call_id = a.calls.start(ROOM)
        for x in (b, c):
            x.calls.join(ROOM)
        with pytest.raises(ValueError, match="caller_not_verified"):
            d.calls.join(ROOM)
        _send_control(d, {"t": "join", "call": call_id, "dest": "dest-" + d.jid})
        p.tick(a, b, c)
        for m in (a, b, c):
            assert d.jid not in _remote(m)


# -- 2. membership changes reach the call ------------------------------------------

class TestMembershipChangesReachTheCall:

    def test_a_removed_member_leaves_the_call_and_cannot_reuse_it(self):
        w, p, (a, b, c) = _verified_three()
        call_id = a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        p.tick(a, b, c)
        old_voice = c.calls._calls[ROOM].voice
        # A frame Carol sealed while still a member, kept to be replayed.
        kept = bytes(old_voice.seal(b"\x08\x00" * 4))
        a.groups.remove(ROOM, c.jid)
        for m in (a, b):
            assert c.jid not in _remote(m)
        # Her own app ends the call and destroys its keys at once.
        assert c.calls.active() is None and old_voice.zeroized
        # She is not a member: her old signalling cannot even be sent.
        assert c.groups.is_secure(ROOM) is False
        with pytest.raises(Exception):
            _send_control(c, {"t": "join", "call": call_id, "dest": "dest-" + c.jid})
        # What she sealed before is refused (no such participant any more).
        assert a.calls.on_datagram(kept) is False and b.calls.on_datagram(kept) is False
        sent_before = len(p.mesh.sent)
        a.calls.send_audio(b"\x09\x00" * 4)
        assert all(dest != "dest-" + c.jid for _f, dest in p.mesh.sent[sent_before:])

    def test_a_member_whose_key_is_replaced_leaves_the_call(self):
        """A re-invite (or a new device) gives a member a NEW leaf under the
        same name. The new key is not the one anybody verified: the call
        stops sending to them and refuses their frames, at the commit."""
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        p.tick(a, b, c)
        assert _remote(a) == [b.jid, c.jid]
        a.groups.invite(ROOM, c.jid)              # Carol's copy is replaced
        c.groups.accept(ROOM)
        for m in (a, b):
            assert not _verified(m, c)
            assert c.jid not in _remote(m), (m.jid, _remote(m))
        sent_before = len(p.mesh.sent)
        a.calls.send_audio(b"\x0a\x00" * 4)
        assert all(dest != "dest-" + c.jid for _f, dest in p.mesh.sent[sent_before:])
        assert any(e.change == "call_participant_left" and e.detail == c.jid
                   for e in a.events if isinstance(e, GroupChanged))

    def test_the_administrator_reconnecting_keeps_verification_and_calls(self):
        """Out of the room and back (a dropped connection), no restart: what
        was verified stays verified, and the next call holds everyone."""
        w, p, (a, b, c) = _verified_three()
        a.groups.mark_syncing(ROOM)
        a.groups.on_room_rejoined(ROOM)
        for o in (b, c):
            assert _verified(a, o)
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        p.tick(a, b, c)
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c)

    def test_status_and_admission_agree_through_every_change(self):
        """What the screen counts as verified (members()) is what admission
        uses, after invites, verification, removal and a re-add."""
        w, (a, b, c) = _world(3)
        _found(w, a, [b, c])
        p = Phones(w).equip()

        def check():
            call_id = a.calls.start(ROOM)
            for x in (b, c):
                try:
                    x.calls.join(ROOM)
                except ValueError:
                    pass
            p.tick(a, b, c)
            for m in (a, b, c):
                if not m.groups.is_secure(ROOM):
                    continue
                listed = {x["jid"]: x["verified"] for x in m.groups.members(ROOM)
                          if not x["me"]}
                in_call = set(_remote(m))
                for jid, ok in listed.items():
                    if m.calls.active() == ROOM and jid in in_call:
                        assert ok, ("admitted but not verified", m.jid, jid)
            for m in (a, b, c):
                if m.calls.active():
                    m.calls.hangup(ROOM)
            return call_id

        with pytest.raises(ValueError, match="no_verified_member"):
            a.calls.start(ROOM)                  # nobody verified yet
        p.verify(a, b, c)
        check()
        a.groups.remove(ROOM, c.jid)
        check()
        _invite(w, a, c)
        p.equip()
        check()


# -- 3. the three-device report --------------------------------------------------

class TestThreeDevices:

    def test_the_reported_first_call_leaves_nobody_half_joined(self):
        """The state at the first call: the creator holds one member as
        verified; the phones hold nobody. The phones cannot join, so none
        keeps a call, keys or a microphone; the creator's lonely call ends."""
        w, (a, b, c) = _world(3)
        _found(w, a, [b, c])
        p = Phones(w).equip()
        a.groups._bound[ROOM][b.jid] = (b.groups.own_fingerprint(ROOM), True)
        a.calls.start(ROOM)
        for x in (b, c):
            assert x.calls.ringing() == []
            with pytest.raises(ValueError, match="caller_not_verified"):
                x.calls.join(ROOM)
            assert x.calls.active() is None
        voice = a.calls._calls[ROOM].voice
        p.clock.advance(ALONE + 1)
        a.calls.tick()
        assert a.calls.active() is None and voice.zeroized
        assert "call_ended" in _changes(a)

    def test_a_device_left_alone_hangs_up_by_itself(self):
        """Everyone else hung up: the call ends by itself once its ring can no
        longer be answered, ALL_LEFT_SECONDS after the last leave -- not
        ALONE_SECONDS later (2026-12-10: test_group_call_quiet)."""
        from android_bridge.group_call import RING_SECONDS
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)
        b.calls.hangup(ROOM)
        assert _remote(c) == []
        voice = c.calls._calls[ROOM].voice
        p.clock.advance(RING_SECONDS - 1)
        c.calls.tick()
        assert c.calls.active() == ROOM            # its ring may still be answered
        p.clock.advance(2)
        c.calls.tick()
        assert c.calls.active() is None, "a device stayed in a call nobody was in"
        assert voice.zeroized
        assert "call_ended" in _changes(c)

    def test_an_unanswered_call_ends_for_its_starter(self):
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        p.clock.advance(ALONE + 1)
        a.calls.tick()
        assert a.calls.active() is None

    def test_the_third_device_follows_the_group_to_a_fresh_call(self):
        """The report: two devices moved on to a new call, the third kept the
        old one. Here their "leave" never reaches anyone (lost in the room);
        the new ring and joins show they left; the old call, now empty, ends,
        and the new one rings."""
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        p.tick(a, b, c)
        old_voice = c.calls._calls[ROOM].voice
        for m in (a, b):
            w.room.drop_next = 1                   # this member's "leave"
            m.calls.hangup(ROOM)
        assert _remote(c) == [a.jid, b.jid]        # stale: nobody told it
        second = a.calls.start(ROOM)
        b.calls.join(ROOM)
        assert [r["call"] for r in c.calls.ringing()] == [second], (
            "the third device ignored the new call")
        assert c.calls.active() is None and old_voice.zeroized
        c.calls.join(ROOM)
        p.tick(a, b, c)
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c), (m.jid, _remote(m))
        for m in (a, b, c):
            assert m.calls.send_audio(b"\x0b\x00" * 4) == 2
        for m in (a, b, c):
            assert {who for who, _f in p.heard[m.jid][-2:]} == set(_others(m, a, b, c))

    def test_two_calls_rung_at_once_become_one(self):
        """Glare: Alice and Bob press Call before either ring arrives. Every
        device settles on the call with the lower id; nobody is left alone."""
        w, p, (a, b, c) = _verified_three()
        held, real = [], w.room._deliver
        holding = [True]

        def deliver(frm, body):
            if holding[0] and frm == a.jid:
                held.append((frm, body))
            else:
                real(frm, body)
        w.room._deliver = deliver
        x = a.calls.start(ROOM)                    # Alice's ring is in flight...
        y = b.calls.start(ROOM)                    # ...when Bob presses Call
        holding[0] = False
        for frm, body in held:
            real(frm, body)
        w.room._deliver = real
        winner = min(x, y)
        for m in (a, b, c):
            if m.calls.active() != ROOM:
                assert [r["call"] for r in m.calls.ringing()] == [winner], m.jid
                m.calls.join(ROOM)
        p.tick(a, b, c)
        for m in (a, b, c):
            assert m.calls._calls[ROOM].call_id == winner, m.jid
            assert _remote(m) == _others(m, a, b, c), (m.jid, _remote(m))

    def test_a_call_cannot_be_started_over_one_that_is_ringing(self):
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        with pytest.raises(ValueError, match="call_ringing"):
            b.calls.start(ROOM)
        b.calls.join(ROOM)
        assert _remote(a) == [b.jid]

    def test_late_messages_of_an_ended_call_change_nothing_in_the_next(self):
        w, p, (a, b, c) = _verified_three()
        first = a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        for m in (a, b, c):
            m.calls.hangup(ROOM)
        second = a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        p.tick(a, b, c)
        before = {m.jid: _remote(m) for m in (a, b, c)}
        # Call one's signalling, arriving late: leave, join, here, and its ring.
        _send_control(b, {"t": "leave", "call": first})
        _send_control(b, {"t": "join", "call": first, "dest": "dest-stale"})
        _send_control(b, {"t": "here", "call": first, "dest": "dest-stale"})
        _send_control(b, {"t": "ring", "call": first})
        p.tick(a, b, c)
        assert {m.jid: _remote(m) for m in (a, b, c)} == before
        assert all(m.calls.active() == ROOM for m in (a, b, c))
        assert c.calls._calls[ROOM].call_id == second
        assert a.calls.send_audio(b"\x0c\x00" * 4) == 2
        assert not any(dest == "dest-stale" for _f, dest in p.mesh.sent)

    def test_duplicates_are_harmless(self):
        w, p, (a, b, c) = _verified_three()
        call_id = a.calls.start(ROOM)
        b.calls.join(ROOM)
        b.calls.join(ROOM)                         # twice
        c.calls.join(ROOM)
        for _ in range(2):
            _send_control(b, {"t": "join", "call": call_id, "dest": "dest-" + b.jid})
            _send_control(b, {"t": "ring", "call": call_id})
        p.tick(a, b, c)
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c)
        c.calls.hangup(ROOM)
        c.calls.hangup(ROOM)                       # twice
        _send_control(b, {"t": "leave", "call": call_id})
        _send_control(b, {"t": "leave", "call": call_id})
        assert _remote(a) == [] and a.calls.active() == ROOM

    def test_retry_after_a_refused_call_works_without_a_restart(self):
        w, (a, b, c) = _world(3)
        _found(w, a, [b, c])
        p = Phones(w).equip()
        a.groups._bound[ROOM][b.jid] = (b.groups.own_fingerprint(ROOM), True)
        a.calls.start(ROOM)
        for x in (b, c):
            with pytest.raises(ValueError):
                x.calls.join(ROOM)
        a.calls.hangup(ROOM)
        p.verify(a, b, c)
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        p.tick(a, b, c)
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c)

    def test_commits_during_a_call_keep_everyone_in_it(self):
        """Delayed key delivery and epoch changes mid-call: rekeys by each
        member (signed by their old key, so verification carries over) and
        the starter's 120 s rekey. Nobody falls out; audio still flows."""
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        for m in (b, c, a):
            m.groups.rekey(ROOM)
            p.tick(a, b, c)
        p.clock.advance(GroupCalls.REKEY_SECONDS + 1)
        p.tick(a, b, c)
        epochs = {m.calls._calls[ROOM].voice.epoch for m in (a, b, c)}
        assert len(epochs) == 1
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c), (m.jid, _remote(m))
            assert m.calls.send_audio(b"\x0d\x00" * 4) == 2

    def test_repeated_calls_leave_nothing_behind(self):
        w, p, (a, b, c) = _verified_three()
        voices = []
        for i in range(12):
            starter = (a, b, c)[i % 3]
            starter.calls.start(ROOM)
            for m in (a, b, c):
                if m is not starter:
                    m.calls.join(ROOM)
            p.tick(a, b, c)
            for m in (a, b, c):
                assert _remote(m) == _others(m, a, b, c)
                voices.append(m.calls._calls[ROOM].voice)
            for m in (b, c, a):
                m.calls.hangup(ROOM)
            for m in (a, b, c):
                assert m.calls.active() is None and m.calls._calls == {}
        assert all(v.zeroized for v in voices)

    def test_five_members_the_limit(self):
        w, members = _world(5)
        a = members[0]
        _found(w, a, members[1:])
        p = Phones(w).equip()
        p.verify(a, *members[1:])
        a.calls.start(ROOM)
        for m in members[1:]:
            m.calls.join(ROOM)
        p.tick(*members)
        for m in members:
            assert _remote(m) == _others(m, *members)


# -- 4. verification is not undone or forged by the side paths ---------------------

class TestVerificationSidePaths:

    def test_a_key_sent_over_an_unverified_session_does_not_unverify(self):
        """"Verify members (for calls)" sends our group key over each 1:1
        session. A member who had verified us with the group passphrase, over
        a 1:1 session that is only encrypted, kept the key but lost the
        verification -- and refused our joins after."""
        w, p, (a, b, c) = _verified_three()
        assert _verified(c, a) and _verified(a, c)
        a.groups.share_fingerprint(c.jid)         # over an encrypted, unverified session
        c.groups.share_fingerprint(a.jid)
        assert _verified(c, a) and _verified(a, c), "group verification was undone"
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        p.tick(a, c)
        assert c.jid in _remote(a) and a.jid in _remote(c)

    def test_an_smp_finishing_after_the_leaf_was_replaced_does_not_verify_it(self):
        """Late completion of a verification begun on an earlier membership:
        Carol's SMP with the creator is under way when her leaf is replaced
        (a re-invite). Its result is about the old key and must not verify
        the new one."""
        w, (a, b, c) = _world(3)
        _found(w, a, [b, c])
        p = Phones(w).equip()
        p.verify(a, b)
        held = []
        real = p.ver[c.jid]._send
        # Carol's last SMP message (step 2 or 4) is held back...
        p.ver[c.jid]._send = lambda room, msg: (held.append((room, dict(msg)))
                                                if msg.get("t") == "smp" and msg.get("step") == 4
                                                else real(room, msg))
        p.ver[c.jid].start(ROOM, bytearray(RIGHT))
        assert held, "precondition: the SMP is under way"
        # ...while her leaf is replaced by a re-invite (a new key).
        a.groups.invite(ROOM, c.jid)
        c.groups.accept(ROOM)
        p.ver[c.jid]._send = real
        for room, msg in held:
            real(room, msg)
        assert not _verified(a, c), "an old SMP verified the replacement key"

    def test_a_new_group_in_the_same_room_inherits_nothing(self):
        """The group is deleted mid-call and a new one made in the same room:
        no call, participant, key or verification carries over."""
        w, p, (a, b, c) = _verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        for m in (a, b, c):
            assert m.groups.on_room_destroyed(ROOM) is True
        p.tick(a, b, c)
        for m in (a, b, c):
            assert m.calls.active() is None and m.calls.ringing() == []
        a.groups.create(ROOM)
        for x in (b, c):
            w.pair(a.jid, x.jid, SecurityState.ENCRYPTED)
            T._invite(w, a.jid, x.jid)
        for m in (a, b, c):
            for o in (a, b, c):
                if o is not m:
                    assert not _verified(m, o), (m.jid, o.jid)
            assert m.calls.active() is None and m.calls._calls.get(ROOM) is None
        with pytest.raises(ValueError, match="no_verified_member"):
            a.calls.start(ROOM)


# -- 5. the app's media: microphone, speaker and I2P session ------------------------

class FakeMedia:
    """Stands in for otrv4plus_groupcall.GroupCallMedia: an I2P session and
    the device's microphone and speaker. Datagrams go through the Mesh."""

    def __init__(self, mesh, jid, made, fail_audio=False):
        self.mesh, self.jid = mesh, jid
        self.destination = "dest-" + jid
        self.stats = {"tx": 0, "rx": 0, "captured": 0}
        self.fail_audio = fail_audio
        self._running = False
        self.closed = False
        self.calls = None
        made.append(self)

    @property
    def audio_running(self):
        return self._running

    def start_audio(self, calls):
        if self.fail_audio:
            raise RuntimeError("no microphone")
        self.calls = calls
        self._running = True

    def close(self):
        self._running = False
        self.closed = True
        self.calls = None

    def describe(self):
        return dict(self.stats)

    def send_datagram(self, dest, packet):
        self.stats["tx"] += 1
        self.mesh.send(self.jid, dest, packet)

    def on_audio(self, room, who, frame):
        self.stats["rx"] += 1

    def mic_silent_seconds(self):
        return 0.0

    def last_heard(self, who):
        return 0.0


class Apps:
    """Each member as the app runs it: GroupCallBridge over its groups, with
    FakeMedia in place of I2P and the audio devices."""

    def __init__(self, world, verify=True):
        from android_bridge.group_call_bridge import GroupCallBridge
        self.w = world
        self.clock = Clock()
        self.mesh = Mesh()
        self.bridges = {}
        self.ver = {}
        self.fail_audio = set()
        self.made = []
        for m in world.members.values():
            app = type("App", (), {"groups": m.groups})()
            br = GroupCallBridge(app, sam=lambda: ("127.0.0.1", 7656),
                                 emit=m.events.append, clock=self.clock)
            br._media_factory = (lambda jid=m.jid: FakeMedia(
                self.mesh, jid, self.made, fail_audio=jid in self.fail_audio))
            # No session built on a ring in the background: each test says
            # when media is made (GroupCallBridge._prewarm is its own path).
            br._prewarm = lambda: None
            m.calls = br.calls
            self.mesh.calls["dest-" + m.jid] = br.calls
            self.bridges[m.jid] = br
            self.ver[m.jid] = GroupVerify(m.groups, emit=m.events.append)

    def verify(self, coordinator, *members):
        self.ver[coordinator.jid].start(ROOM, bytearray(RIGHT))
        for m in members:
            self.ver[m.jid].start(ROOM, bytearray(RIGHT))

    def settle(self, *members):
        """Wait for media released off-thread (GroupCallBridge._closer)."""
        for m in members:
            closer = self.bridges[m.jid]._closer
            if closer is not None:
                closer.join(5)

    def media(self, m):
        return self.bridges[m.jid]._media


def _apps(n=3, verified=True):
    w, members = _world(n)
    _found(w, members[0], members[1:])
    apps = Apps(w)
    if verified:
        apps.verify(members[0], *members[1:])
    return w, apps, members


class TestTheMicrophoneIsReleased:

    def test_hanging_up_releases_it(self):
        w, apps, (a, b, c) = _apps()
        assert apps.bridges[a.jid].start(ROOM) == "ok"
        assert apps.bridges[b.jid].join(ROOM) == "ok"
        media = apps.media(b)
        assert media.audio_running
        apps.bridges[b.jid].hangup()
        apps.settle(b)
        assert media.closed and not media.audio_running
        assert apps.media(b) is None and b.calls.active() is None

    def test_a_call_left_alone_releases_it(self):
        """The 25028RN03Y report: everyone else gone, the phone kept capturing."""
        w, apps, (a, b, c) = _apps()
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[c.jid].join(ROOM)
        media = apps.media(c)
        apps.bridges[a.jid].hangup()
        apps.clock.advance(ALONE + 1)
        c.calls.tick()
        apps.settle(c)
        assert c.calls.active() is None
        assert media.closed and not media.audio_running, "the microphone outlived the call"
        assert apps.media(c) is None

    def test_a_superseded_call_releases_it_and_the_new_call_gets_fresh_media(self):
        w, apps, (a, b, c) = _apps()
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[b.jid].join(ROOM)
        apps.bridges[c.jid].join(ROOM)
        old = apps.media(c)
        for m in (a, b):
            w.room.drop_next = 1                   # their "leave" is lost
            apps.bridges[m.jid].hangup()
        apps.settle(a, b)
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[b.jid].join(ROOM)
        apps.settle(c)
        assert old.closed and not old.audio_running
        assert c.calls.ringing()                   # the new call is offered
        assert apps.bridges[c.jid].join(ROOM) == "ok"
        new = apps.media(c)
        assert new is not old and new.audio_running
        for m in (a, b, c):
            m.calls.tick()
            assert _remote(m) == _others(m, a, b, c)

    def test_a_group_gone_mid_call_releases_it(self):
        w, apps, (a, b, c) = _apps()
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[b.jid].join(ROOM)
        media = apps.media(b)
        b.groups.on_room_destroyed(ROOM)
        b.calls.tick()
        apps.settle(b)
        assert b.calls.active() is None and media.closed

    def test_a_refused_join_opens_nothing(self):
        w, members = _world(3)
        a, b, c = members
        _found(w, a, [b, c])
        apps = Apps(w)
        apps.verify(a, b)                           # Carol verified nobody
        apps.bridges[a.jid].start(ROOM)
        assert apps.bridges[c.jid].join(ROOM) == "caller_not_verified"
        apps.settle(c)
        assert c.calls.active() is None
        assert apps.media(c) is None
        assert apps.made and all(m.closed for m in apps.made if m.jid == c.jid)

    def test_no_audio_means_not_in_the_call(self):
        w, apps, (a, b, c) = _apps()
        apps.fail_audio.add(b.jid)
        apps.bridges[a.jid].start(ROOM)
        assert apps.bridges[b.jid].join(ROOM) == "call_audio_unavailable"
        apps.settle(b)
        assert b.calls.active() is None and apps.media(b) is None
        a.calls.tick()
        assert b.jid not in _remote(a), "a member with no audio stayed a participant"

    def test_hanging_up_while_the_tunnel_is_built_cancels_the_join(self):
        import threading
        w, apps, (a, b, c) = _apps()
        apps.bridges[a.jid].start(ROOM)
        gate, entered = threading.Event(), threading.Event()
        made = apps.bridges[b.jid]._media_factory

        def slow():
            entered.set()
            gate.wait(5)
            return made()
        apps.bridges[b.jid]._media_factory = slow
        out = []
        t = threading.Thread(target=lambda: out.append(apps.bridges[b.jid].join(ROOM)))
        t.start()
        assert entered.wait(5)
        apps.bridges[b.jid].hangup()               # pressed while it builds
        gate.set()
        t.join(5)
        apps.settle(b)
        assert out == ["cancelled"]
        assert b.calls.active() is None and apps.media(b) is None

    def test_many_calls_leave_no_media_and_no_threads_behind(self):
        import threading
        w, apps, (a, b, c) = _apps()
        threads = threading.active_count()
        for i in range(10):
            starter = (a, b, c)[i % 3]
            assert apps.bridges[starter.jid].start(ROOM) == "ok"
            for m in (a, b, c):
                if m is not starter:
                    assert apps.bridges[m.jid].join(ROOM) == "ok"
            for m in (a, b, c):
                m.calls.tick()
                assert _remote(m) == _others(m, a, b, c)
            for m in (a, b, c):
                apps.bridges[m.jid].hangup()
            apps.settle(a, b, c)
        assert len(apps.made) == 30 and all(not m.audio_running for m in apps.made)
        assert all(apps.media(m) is None for m in (a, b, c))
        assert threading.active_count() <= threads + 1

    def test_the_media_line_counts_the_call_it_belongs_to(self):
        """The report's media line read peers=0 seconds after two participants
        were added: it counted the active call, and the phone was in none
        (the call it showed participants for was a ring it had not joined).
        It now says which (`in_call`), and its peers are that call's."""
        from android_bridge.trace import TRACE
        TRACE.clear()
        w, apps, (a, b, c) = _apps()
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[b.jid].join(ROOM)
        apps.bridges[c.jid].join(ROOM)
        for m in (a, b, c):
            m.calls.tick()
        apps.bridges[c.jid]._trace_media(apps.media(c), force=True)
        line = [e["fields"] for e in TRACE.events()
                if e["component"] == "group_call" and e["event"] == "media"][-1]
        assert str(line["peers"]) == "2" and str(line["in_call"]).lower() == "true"
        apps.bridges[c.jid].hangup()
        apps.settle(c)
        closed = [e["fields"] for e in TRACE.events()
                  if e["component"] == "group_call" and e["event"] == "media_closed"]
        assert closed and str(closed[-1]["in_call"]).lower() == "false"
        TRACE.clear()

    def test_the_report_says_why_and_names_nobody(self):
        from android_bridge.trace import TRACE
        TRACE.clear()
        w, apps, (a, b, c) = _apps()
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[b.jid].join(ROOM)
        apps.bridges[c.jid].join(ROOM)
        apps.bridges[a.jid].hangup()
        apps.bridges[b.jid].hangup()
        apps.clock.advance(ALONE + 1)
        c.calls.tick()
        apps.settle(a, b, c)
        events = [(e["event"], e["fields"].get("reason", "")) for e in TRACE.events()
                  if e["component"] == "group_call"]
        assert ("call_closed", "hung_up") in events
        assert ("call_closed", "alone") in events
        assert ("participant_removed", "left") in events
        assert ("media_closed", "call_ended") in events
        text = TRACE.render()
        assert "@x.i2p" not in text and "dest-" not in text
        TRACE.clear()


# -- 6. a group gone under a call, and calls in two groups (2026-12-07) -------------
#
# The two phones' reports of 2026-12-03 (docs/GROUP_CALL_ADMISSION_2026-12-03.md):
# the old group was deleted and neither phone was told; one stayed in that
# group's call, microphone on, and could not join the next call, rung in a new
# group. What is pinned here: a call ends the moment its group is known gone;
# a call nobody reaches finds out (a probe the deleted room bounces); and a call
# nobody is in no longer keeps a device out of a call in another group.

import collections                                                       # noqa: E402

from android_bridge.groups import SecureGroups                           # noqa: E402
from android_bridge.trace import TRACE                                   # noqa: E402

ROOM2 = "second@conference.example.i2p"
SILENT = getattr(GroupCalls, "ORPHAN_SILENT", 20.0)
PROBE_GAP = getattr(GroupCalls, "PROBE_GAP", 30.0)


class NamedRoom(T.Room):
    """A room under its own name. Once `gone` (destroyed on the server and
    nobody told), whatever is sent to it comes back <gone/> to the sender --
    as the Pixel's leave did on 2026-12-03 -- and reaches nobody."""

    def __init__(self, world, name):
        super().__init__()
        self.world, self.name = world, name
        self.gone = False
        self.bounced = []

    def post(self, sender_jid, body):
        if self.gone:
            self.bounced.append(sender_jid)
            self.world.members[sender_jid].groups.on_room_rejected(self.name, "gone")
            return
        super().post(sender_jid, body)

    def _deliver(self, sender_jid, body):
        self._queue = getattr(self, "_queue", collections.deque())
        self._queue.append((sender_jid, body))
        if getattr(self, "_busy", False):
            return
        self._busy = True
        try:
            while self._queue:
                frm, item = self._queue.popleft()
                nick = frm.split("@")[0]
                for jid, m in list(self.occupants.items()):
                    m.groups.on_room_body(self.name, nick, item, 0.0, own=(jid == frm))
        finally:
            self._busy = False


class Member2(T.Member):
    """A member whose groups post to the room each one belongs to."""

    def __init__(self, world, jid, state_dir=None):
        self.world, self.jid = world, jid
        self.events = []
        self.groups = SecureGroups(
            send_room=lambda room, body: world.rooms[room].post(jid, body),
            send_private=lambda peer, body: world.private(jid, peer, body),
            emit=self.events.append,
            peer_security=lambda peer: world.otr.get(frozenset((jid, peer)),
                                                     SecurityState.PLAINTEXT),
            state_dir=state_dir)
        self.groups.open(jid)

    def enter(self, room):
        self.world.rooms[room].occupants[self.jid] = self


class Rooms(T.World):
    """Two groups' rooms, for members who are in both."""

    def __init__(self):
        super().__init__()
        self.rooms = {ROOM: NamedRoom(self, ROOM), ROOM2: NamedRoom(self, ROOM2)}
        self.room = self.rooms[ROOM]

    def add(self, jid, state_dir=None):
        m = Member2(self, jid, state_dir)
        self.members[jid] = m
        return m


def _two_groups(n=3, apps=False):
    """The same members in two groups, verified in both (the reported setup:
    the old group, then a new one)."""
    w = Rooms()
    members = [w.add(name) for name in NAMES[:n]]
    a = members[0]
    for room in (ROOM, ROOM2):
        a.enter(room)
        a.groups.create(room)
        for m in members[1:]:
            w.pair(a.jid, m.jid, SecurityState.ENCRYPTED)
            m.enter(room)
            a.groups.invite(room, m.jid)
            m.groups.accept(room)
    rig = Apps(w) if apps else Phones(w).equip()
    for room in (ROOM, ROOM2):
        rig.ver[a.jid].start(room, bytearray(RIGHT))
        for m in members[1:]:
            rig.ver[m.jid].start(room, bytearray(RIGHT))
    for room in (ROOM, ROOM2):
        for m in members:
            assert all(x["verified"] for x in m.groups.members(room) if not x["me"])
    return w, rig, members


def _talk(p, *members):
    """One frame from each: everyone hears everyone (constant-rate audio)."""
    for m in members:
        m.calls.send_audio(b"\x01\x02" * 80)


def _closed(reason):
    return [e for e in TRACE.events() if e["component"] == "group_call"
            and e["event"] == "call_closed" and e["fields"].get("reason") == reason]


class TestAGroupGoneEndsItsCallAtOnce:

    def test_a_deleted_group_ends_its_call_without_waiting_for_a_tick(self):
        """Deleted by its creator, its room destroyed, or the 1:1 notice: each
        ends the group (`on_room_destroyed`), and the call goes with it then
        -- not at the next tick, never after ALONE_SECONDS."""
        TRACE.clear()
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        c.groups.on_room_destroyed(ROOM)
        assert c.calls.active() is None
        assert "call_ended" in _changes(c)
        assert _closed("group_gone")
        assert not [e for e in TRACE.events() if e["event"] == "leave_not_sent"], (
            "no leave is tried into a room that is gone")
        TRACE.clear()

    def test_a_message_bounced_by_the_deleted_room_ends_the_call_at_once(self):
        """The Pixel's path on 2026-12-03: its message to the deleted room came
        back <gone/>, which ended the group there (`room_gone`)."""
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        c.groups.on_room_rejected(ROOM, "gone")
        assert c.calls.active() is None and "call_ended" in _changes(c)

    def test_a_ring_from_a_group_that_went_is_dropped_at_once(self):
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        assert c.calls.ringing()
        c.groups.on_room_destroyed(ROOM)
        assert c.calls.ringing() == [] and ROOM not in c.calls._calls


class TestACallNobodyReachesFindsOut:

    def _deleted_under(self, w, *told):
        """The room is destroyed; only [told] hear of it (their calls end, and
        their leave can no longer reach anyone)."""
        w.rooms[ROOM].gone = True
        for m in told:
            m.groups.on_room_destroyed(ROOM)

    def test_participants_whose_leave_bounced_no_longer_keep_the_call_up(self):
        """Task 2, the variant the reports point to: everyone else's leave
        bounced off the deleted room, so this device still holds them as
        participants and its 90 s end never starts. Their audio stops; after
        ORPHAN_SILENT the room is probed, the probe bounces, and the group and
        the call end here -- microphone released (`call_ended`)."""
        TRACE.clear()
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        _talk(p, a, b, c)
        p.tick(a, b, c)
        assert _remote(c) == _others(c, a, b, c)
        self._deleted_under(w, a, b)
        assert _remote(c) == _others(c, a, b, c), "nothing reached the third phone"
        ended_at = None
        for second in range(1, 600):
            p.clock.advance(1)
            c.calls.tick()
            if c.calls.active() is None:
                ended_at = second
                break
        assert ended_at is not None, "the call outlived its deleted group"
        assert ended_at <= SILENT + 2, ended_at
        assert c.jid in w.rooms[ROOM].bounced and not c.groups.is_secure(ROOM)
        assert _closed("group_gone") and "call_ended" in _changes(c)
        TRACE.clear()

    def test_alone_in_a_deleted_room_ends_long_before_the_alone_timeout(self):
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)                      # Carol is alone in it now
        self._deleted_under(w, a, b)
        for second in range(1, int(ALONE) + 5):
            p.clock.advance(1)
            c.calls.tick()
            if c.calls.active() is None:
                break
        assert c.calls.active() is None
        assert second <= SILENT + 2 < ALONE, second

    def test_in_a_live_room_the_probe_is_rare_and_harmless(self):
        """Nobody admitted, the room alive: a few "here" messages over the
        ALONE_SECONDS, nobody is added or removed by them, and the call ends
        as before (alone)."""
        TRACE.clear()
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)
        for _ in range(int(ALONE) + 2):
            p.clock.advance(1)
            c.calls.tick()
        probes = [e for e in TRACE.events() if e["event"] == "call_probe"]
        assert 1 <= len(probes) <= int(ALONE // PROBE_GAP) + 1, len(probes)
        assert c.calls.active() is None and _closed("alone")
        assert c.groups.is_secure(ROOM) and w.rooms[ROOM].bounced == []
        TRACE.clear()

    def test_a_call_that_is_heard_is_never_probed(self):
        TRACE.clear()
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        for _ in range(int(SILENT) * 4):
            _talk(p, a, c)
            p.clock.advance(1)
            p.tick(a, c)
        assert not [e for e in TRACE.events() if e["event"] == "call_probe"]
        assert a.calls.active() == ROOM and c.calls.active() == ROOM
        TRACE.clear()

    def test_everyone_paused_is_a_quiet_call_not_a_dead_one(self):
        TRACE.clear()
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        _talk(p, a, c)
        a.calls.pause(True)
        for _ in range(int(SILENT) * 3):
            p.clock.advance(1)
            c.calls.tick()
        assert not [e for e in TRACE.events() if e["event"] == "call_probe"
                    and e["fields"].get("peers") not in (0, "0")]
        assert c.calls.yields_to(ROOM2) is False
        TRACE.clear()


class TestCallsInTwoGroups:

    def test_a_ring_in_another_group_is_answered_from_an_empty_call(self):
        """The reported phone: alone in the old group's call when the next
        call rang in the new group. It is offered, and joining it ends the
        empty one (`answered_elsewhere`) instead of call_in_progress."""
        TRACE.clear()
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)                      # Carol is alone in ROOM
        b.calls.start(ROOM2)
        assert [r["room"] for r in c.calls.ringing()] == [ROOM2]
        assert c.calls.yields_to(ROOM2)
        c.calls.join(ROOM2)
        assert c.calls.active() == ROOM2
        assert _closed("answered_elsewhere")
        p.tick(b, c)
        assert c.calls.participants(ROOM2) == [b.jid]
        assert c.jid in b.calls.participants(ROOM2)
        TRACE.clear()

    def test_a_call_with_someone_in_it_is_not_dropped_for_another_group(self):
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        _talk(p, a, c)
        b.calls.start(ROOM2)
        assert not c.calls.yields_to(ROOM2)
        with pytest.raises(ValueError, match="call_in_progress"):
            c.calls.join(ROOM2)
        assert c.calls.active() == ROOM and _remote(c) == [a.jid]
        # Starting there instead: the ring up there is to be joined, and the
        # call here is not ended for a start that cannot happen.
        with pytest.raises(ValueError, match="call_ringing"):
            c.calls.start(ROOM2)
        assert c.calls.active() == ROOM
        b.calls.hangup(ROOM2)
        with pytest.raises(ValueError, match="call_in_progress"):
            c.calls.start(ROOM2)
        assert c.calls.active() == ROOM and _remote(c) == [a.jid]

    def test_a_call_whose_participants_went_silent_gives_way(self):
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        _talk(p, a, c)
        p.tick(a, c)
        b.calls.start(ROOM2)
        p.clock.advance(SILENT + 1)               # Alice's audio stopped
        assert c.calls.yields_to(ROOM2)
        c.calls.join(ROOM2)
        assert c.calls.active() == ROOM2

    def test_starting_in_another_group_ends_an_empty_call_too(self):
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)
        c.calls.start(ROOM2)
        assert c.calls.active() == ROOM2 and _closed("answered_elsewhere")

    def test_a_refused_join_elsewhere_leaves_the_call_here_alone(self):
        """Nothing is ended for a join that cannot happen: no ring in the
        other group, or its caller not verified here."""
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)
        with pytest.raises(ValueError, match="no_call"):
            c.calls.join(ROOM2)
        assert c.calls.active() == ROOM

    def test_our_own_call_still_ringing_out_is_not_abandoned(self):
        """Empty, but waiting for answers: a call this device just rang is
        not given up for a ring from another group (the app's auto-join must
        not drop it). Once its ring is over with nobody in it, it gives way."""
        from android_bridge.group_call import RING_SECONDS
        w, p, (a, b, c) = _two_groups()
        c.calls.start(ROOM)
        b.calls.start(ROOM2)
        assert not c.calls.yields_to(ROOM2)
        with pytest.raises(ValueError, match="call_in_progress"):
            c.calls.join(ROOM2)
        assert c.calls.active() == ROOM
        p.clock.advance(RING_SECONDS + 1)
        b.calls._calls[ROOM2].rang_at = p.clock()      # a fresh ring there
        c.calls._calls[ROOM2].rang_at = p.clock()
        assert c.calls.yields_to(ROOM2)
        c.calls.join(ROOM2)
        assert c.calls.active() == ROOM2

    def test_one_call_per_group_still_holds(self):
        """Within one group nothing changed: in a call there, a second start
        is call_in_progress and a newer call is taken up only as before."""
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)
        with pytest.raises(ValueError, match="call_in_progress"):
            c.calls.start(ROOM)
        assert not c.calls.yields_to(ROOM)


class TestTheAppFollows:

    def test_the_media_line_names_its_call_and_group(self):
        """Task 3: `call` is the call's label, the same on every device in
        it; `room` is its group, aliased in the report. The closing line still
        names the call it closed."""
        TRACE.clear()
        w, apps, (a, b, c) = _two_groups(apps=True)
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[c.jid].join(ROOM)
        tag = c.calls.call_tag(ROOM)
        assert tag and tag == a.calls.call_tag(ROOM)
        apps.bridges[c.jid]._trace_media(apps.media(c), force=True)
        apps.bridges[a.jid]._trace_media(apps.media(a), force=True)
        lines = [e["fields"] for e in TRACE.events()
                 if e["component"] == "group_call" and e["event"] == "media"]
        assert [line["call"] for line in lines[-2:]] == [tag, tag]
        assert all(line["room"].startswith("room-") for line in lines[-2:])
        apps.bridges[c.jid].hangup()
        apps.settle(c)
        # Closed by the hang-up or by the release the call's end starts,
        # whichever takes the media first: once, naming the call.
        closing = [e["fields"] for e in TRACE.events()
                   if e["component"] == "group_call"
                   and e["event"] in ("call_ended", "media_closed")]
        assert len(closing) == 1 and closing[0]["call"] == tag
        text = TRACE.render()
        assert ROOM not in text and "@x.i2p" not in text and "dest-" not in text
        TRACE.clear()

    def test_joining_another_groups_call_from_an_empty_one_gets_fresh_media(self):
        w, apps, (a, b, c) = _two_groups(apps=True)
        assert apps.bridges[a.jid].start(ROOM) == "ok"
        assert apps.bridges[c.jid].join(ROOM) == "ok"
        old = apps.media(c)
        apps.bridges[a.jid].hangup()
        apps.settle(a)
        assert apps.bridges[b.jid].start(ROOM2) == "ok"
        assert apps.bridges[c.jid]._free_for(ROOM2)
        assert apps.bridges[c.jid].join(ROOM2) == "ok"
        apps.settle(c)
        assert c.calls.active() == ROOM2
        assert old.closed and apps.media(c) is not old and apps.media(c).audio_running

    def test_a_live_call_keeps_the_device_and_its_media(self):
        w, apps, (a, b, c) = _two_groups(apps=True)
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[c.jid].join(ROOM)
        media = apps.media(c)
        a.calls.send_audio(b"\x01\x02" * 80)
        apps.bridges[b.jid].start(ROOM2)
        assert not apps.bridges[c.jid]._free_for(ROOM2)
        assert apps.bridges[c.jid].join(ROOM2) == "call_in_progress"
        apps.settle(c)
        assert c.calls.active() == ROOM and apps.media(c) is media and not media.closed

    def test_auto_join_takes_a_ring_from_another_group_when_the_call_here_is_empty(self):
        import time as _time
        w, apps, (a, b, c) = _two_groups(apps=True)
        apps.bridges[a.jid].start(ROOM)
        apps.bridges[c.jid].join(ROOM)
        apps.bridges[a.jid].hangup()
        apps.settle(a)
        apps.bridges[c.jid].auto_join = True
        apps.bridges[b.jid].start(ROOM2)
        deadline = _time.monotonic() + 5
        while c.calls.active() != ROOM2 and _time.monotonic() < deadline:
            _time.sleep(0.01)
        assert c.calls.active() == ROOM2

    def test_the_ticks_release_never_ends_or_cancels_a_call_joined_elsewhere(self):
        """The race the old tick had: it saw the call end under it and hung up
        from a thread -- by when the user's Join of a call in another group was
        building its tunnel, and was cancelled (or, once joined, ended). The
        tick now only releases media, after any join in progress, and only
        while no call is up."""
        import asyncio
        import threading
        w, apps, (a, b, c) = _two_groups(apps=True)
        br = apps.bridges[c.jid]
        apps.bridges[a.jid].start(ROOM)
        br.join(ROOM)
        apps.bridges[a.jid].hangup()
        apps.settle(a)
        apps.bridges[b.jid].start(ROOM2)
        loop = asyncio.new_event_loop()
        runner = threading.Thread(target=loop.run_forever, daemon=True)
        runner.start()
        try:
            gate, building = threading.Event(), threading.Event()
            made = br._media_factory

            def slow():
                building.set()
                gate.wait(5)
                return made()
            out = []
            real_tick = br.calls.tick
            switched = []

            def tick_while_switching():
                # The user's Join of ROOM2 lands during this tick: the call
                # here ends (`make_room_for`), and the new one is still
                # building its tunnel when the tick looks again. Once.
                if switched:
                    return real_tick()
                switched.append(True)
                br._media_factory = slow
                threading.Thread(target=lambda: out.append(br.join(ROOM2)),
                                 daemon=True).start()
                assert building.wait(5)
                real_tick()
            br.calls.tick = tick_while_switching
            br._loop = loop
            br._schedule_tick()
            deadline = __import__("time").monotonic() + 5
            while not out and __import__("time").monotonic() < deadline:
                if building.is_set():
                    gate.set()
                __import__("time").sleep(0.01)
            br.calls.tick = real_tick
            apps.settle(c)
            assert out == ["ok"], out
            assert c.calls.active() == ROOM2
            assert apps.media(c) is not None and apps.media(c).audio_running
        finally:
            loop.call_soon_threadsafe(loop.stop)
            runner.join(5)
            loop.close()


class TestTheTerminalFollows:

    def test_joining_another_groups_call_closes_the_old_media_first(self, monkeypatch):
        """The terminal client shares the engine: joining a call in another
        group from an empty one ends it (`make_room_for`) and closes its media
        first. Starting audio again on the old session opened a second
        microphone; its destination had been announced in the other group."""
        import asyncio
        import otrv4plus_groupcall
        import otrv4plus_groups as OG

        class TermMedia:
            made = []

            def __init__(self, **kw):
                self.started = 0
                self.closed = False
                self.destination = "dest-term-%d" % len(TermMedia.made)
                TermMedia.made.append(self)

            async def open(self):
                return None

            @property
            def audio_running(self):
                return self.started > 0 and not self.closed

            def start_audio(self, calls):
                self.started += 1

            def close(self):
                self.closed = True

        monkeypatch.setattr(otrv4plus_groupcall, "GroupCallMedia", TermMedia)
        w, p, (a, b, c) = _two_groups()
        a.calls.start(ROOM)
        c.calls.join(ROOM)
        a.calls.hangup(ROOM)                    # Carol alone in ROOM
        b.calls.start(ROOM2)

        g = OG.TermuxGroups.__new__(OG.TermuxGroups)
        g._calls = c.calls
        g._group_calls = lambda: g._calls
        old = TermMedia()
        old.start_audio(c.calls)
        g._media = old
        g._call_tick = None
        printed = []
        g._print = printed.append
        g.host = type("Host", (), {"loop": type("Loop", (), {
            "call_later": staticmethod(lambda delay, fn: type("H", (), {
                "cancel": lambda self: None})())})()})()
        asyncio.run(g._call(ROOM2, start=False))
        assert c.calls.active() == ROOM2, printed
        assert old.closed and old.started == 1
        assert g._media is not old and g._media.started == 1


# -- 7. our own connection drops mid-call (device report, 2026-12-10) ---------------
#
# The 25028RN03Y lost its Wi-Fi during a three-device call. Its stream to the
# server went quiet, audio stopped arriving, the server closed the stream two
# minutes later -- and the call stayed up, saying nothing, until it was hung
# up; its leave never went. Now the call says it is reconnecting, sends
# nothing into a room it is not in, joins again when the room is back (each
# participant answers with its destination), rebuilds its media if nobody is
# heard, and ends -- connection_lost -- after RECONNECT_GRACE with nobody
# heard. A leave made while away goes once the room is back.

GRACE = getattr(GroupCalls, "RECONNECT_GRACE", 120.0)


def _drop(w, m, tell=None):
    """[m]'s stream to the server goes: it is out of the room (hears nothing
    there), what it posts reaches nobody (kept in w.lost), and the app says so
    (OtrApp.forget_rooms; the terminal's disconnect handler)."""
    room = w.room
    room.occupants.pop(m.jid, None)
    if not hasattr(w, "offline"):
        w.offline, w.lost = set(), []
        real = room.post

        def post(sender_jid, body):
            if sender_jid in w.offline:
                w.lost.append(sender_jid)
                return
            real(sender_jid, body)
        room.post = post
    w.offline.add(m.jid)
    w.away_from = getattr(w, "away_from", {})
    w.away_from[m.jid] = len(room.log)
    (tell or m.calls.connection_lost)()


def _back(w, m, replay=False):
    """[m] reconnected and joined the room again, as the app's rejoin does:
    syncing, in the room, [replay] of what was posted meanwhile (a room whose
    history did not keep it gives none), then on_room_rejoined."""
    w.offline.discard(m.jid)
    m.groups.mark_syncing(ROOM)
    m.join_room()
    if replay:
        for frm, body in w.room.log[w.away_from[m.jid]:]:
            m.groups.on_room_body(ROOM, frm.split("@")[0], body, 0.0, own=(frm == m.jid))
    m.groups.on_room_rejoined(ROOM)


def _in_call(p, *members):
    a = members[0]
    a.calls.start(ROOM)
    for m in members[1:]:
        m.calls.join(ROOM)
    p.tick(*members)
    for m in members:
        assert _remote(m) == _others(m, *members)


class TestOurConnectionDropsMidCall:

    def test_away_the_call_says_so_and_sends_nothing_into_the_room(self):
        """While away: "call_reconnecting", offline() for the screens, and
        nothing tried in the room -- no probe while nobody is heard, not even
        the starter's forced rekey. Audio between the members does not pass
        through the server: a call still carrying it stays up past the grace,
        and ends once it stops."""
        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        _drop(w, a)                         # the starter: it would rekey
        assert a.calls.offline(ROOM) and not b.calls.offline(ROOM)
        assert _changes(a).count("call_reconnecting") == 1
        a.calls.connection_lost()           # said once
        assert _changes(a).count("call_reconnecting") == 1
        for _ in range(6):                  # nobody heard: probes were due
            p.clock.advance(10)
            p.tick(a)
        assert a.calls.active() == ROOM and w.lost == []
        for _ in range(int((GRACE + GroupCalls.REKEY_SECONDS) // 10) + 2):
            p.clock.advance(10)
            _talk(p, b, c)
            p.tick(a)
        assert a.calls.active() == ROOM and a.calls.offline(ROOM)
        assert w.lost == []
        for _ in range(int(SILENT // 10) + 1):
            p.clock.advance(10)
            p.tick(a)
        assert a.calls.active() is None
        assert "call_connection_lost" in _changes(a)
        assert w.lost == []

    def test_back_in_the_room_the_call_goes_on_and_destinations_are_renewed(self):
        """Bob rebuilt his media while Carol was away; his new destination was
        announced in the room, and Carol's room history did not keep it. Her
        join on coming back makes everyone answer with theirs: her audio
        reaches Bob's new session."""
        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        _drop(w, c)
        p.mesh.calls["dest-b2"] = b.calls
        b.calls._local_destination = lambda: "dest-b2"
        b.calls.announce(ROOM)
        sent = len(p.mesh.sent)
        c.calls.send_audio(b"\x01\x02" * 80)
        assert (c.jid, "dest-b2") not in p.mesh.sent[sent:]
        _back(w, c)
        assert not c.calls.offline(ROOM)
        assert "call_reconnected" in _changes(c)
        sent = len(p.mesh.sent)
        c.calls.send_audio(b"\x01\x02" * 80)
        assert (c.jid, "dest-b2") in p.mesh.sent[sent:]
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c)
        assert w.lost == []

    def test_a_replayed_history_and_the_rejoin_agree(self):
        """With the room's history replayed on the way back, nothing is
        doubled: one call, everyone in it, Carol a participant once."""
        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        _drop(w, c)
        p.mesh.calls["dest-b2"] = b.calls
        b.calls._local_destination = lambda: "dest-b2"
        b.calls.announce(ROOM)
        _back(w, c, replay=True)
        sent = len(p.mesh.sent)
        c.calls.send_audio(b"\x01\x02" * 80)
        assert sorted(d for f, d in p.mesh.sent[sent:]) == ["dest-alice@x.i2p", "dest-b2"]
        for m in (a, b, c):
            assert _remote(m) == _others(m, a, b, c)

    def test_a_move_learned_on_the_way_back_is_not_kept(self):
        """A member that moved is sent to at the destination it moved from
        as well, for KEEP_OLD_SECONDS (device test, 2026-12-16 evening) --
        but not one we learn of while away or catching up just after (the
        room's replay, the answers to our join): such a move is of unknown
        age, and its old session may be long closed. One made once we are
        settled again is kept as usual. The report says which
        (`participant_moved`)."""
        from android_bridge.trace import TRACE
        TRACE.clear()
        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        _drop(w, c)
        p.mesh.calls["dest-b2"] = b.calls
        b.calls._local_destination = lambda: "dest-b2"
        b.calls.announce(ROOM)
        _back(w, c)
        call = c.calls._calls[ROOM]
        assert call.peers[b.jid] == "dest-b2" and call.kept == {}
        kept = [e["fields"]["kept"] for e in TRACE.events()
                if e["event"] == "participant_moved"]
        assert sorted(kept) == ["false", "true"], "kept by a; not by c, away"
        TRACE.clear()
        p.clock.advance(GroupCalls.LINE_STALE)
        p.mesh.calls["dest-b3"] = b.calls
        b.calls._local_destination = lambda: "dest-b3"
        b.calls.announce(ROOM)
        assert call.peers[b.jid] == "dest-b3" and call.kept[b.jid][0] == "dest-b2"

    def test_a_leave_while_away_reaches_the_others_once_back(self):
        """Hung up while away: the call ends here at once, its leave waits
        (posting it would only fail) and goes when the room is back -- the
        others stop sending to us then."""
        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        _drop(w, c)
        c.calls.hangup(ROOM)
        assert c.calls.active() is None
        assert w.lost == []
        assert c.jid in _remote(a) and c.jid in _remote(b)
        _back(w, c)
        assert c.jid not in _remote(a) and c.jid not in _remote(b)
        assert c.calls.active() is None and w.lost == []

    def test_away_with_nobody_heard_the_call_ends_after_the_grace(self):
        """Nobody heard and the connection not back after RECONNECT_GRACE: the
        call ends (connection_lost, said on screen), and its leave goes when
        the room is back. Not a moment before the grace."""
        TRACE.clear()
        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        _drop(w, c)
        for _ in range(int(GRACE // 10) - 1):
            p.clock.advance(10)
            p.tick(c)
        assert c.calls.active() == ROOM
        p.clock.advance(11)
        p.tick(c)
        assert c.calls.active() is None
        assert "call_connection_lost" in _changes(c)
        assert _closed("connection_lost")
        assert w.lost == []
        _back(w, c)
        assert c.jid not in _remote(a) and c.jid not in _remote(b)
        TRACE.clear()

    def test_a_dropped_connection_outside_a_call_changes_nothing(self):
        w, p, (a, b, c) = _verified_three()
        _drop(w, c)
        assert c.calls.active() is None and not c.calls.offline(ROOM)
        assert "call_reconnecting" not in _changes(c)
        _back(w, c)
        assert "call_reconnected" not in _changes(c)
        _in_call(p, a, b, c)                # and the next call is whole


class TestTheAppFollowsTheConnection:

    def _loop(self):
        import asyncio
        import threading
        loop = asyncio.new_event_loop()
        runner = threading.Thread(target=loop.run_forever, daemon=True)
        runner.start()
        return loop, runner

    def _stop(self, loop, runner):
        loop.call_soon_threadsafe(loop.stop)
        runner.join(5)
        loop.close()

    def _rig(self, heard_ago):
        """Carol in a three-device call through the app, her media's reopen
        recorded; [heard_ago] seconds since she last heard anyone."""
        import time as _time
        w, apps, (a, b, c) = _apps()
        assert apps.bridges[a.jid].start(ROOM) == "ok"
        assert apps.bridges[b.jid].join(ROOM) == "ok"
        assert apps.bridges[c.jid].join(ROOM) == "ok"
        br, media = apps.bridges[c.jid], apps.media(c)
        media.reopened = []

        async def reopen():
            media.reopened.append(True)
            media.destination = "dest-carol-2"
            apps.mesh.calls["dest-carol-2"] = c.calls
            return media.destination
        media.reopen = reopen
        media.last_heard = lambda who: _time.monotonic() - heard_ago
        return w, apps, (a, b, c), br, media

    def _wait(self, cond):
        import time as _time
        deadline = _time.monotonic() + 5
        while not cond() and _time.monotonic() < deadline:
            _time.sleep(0.01)
        return cond()

    def test_the_screen_says_reconnecting_and_the_watchdog_waits_for_the_room(self):
        """While away the watchdog spends nothing -- the silence is ours, and a
        new destination could not be announced. Back in the room with nobody
        heard, the media session is rebuilt at once and announced (not counted
        against the watchdog's rebuilds), and the screen stops saying it."""
        import time as _time
        from android_bridge.group_call_bridge import RX_SILENT
        w, apps, (a, b, c), br, media = self._rig(heard_ago=10 * RX_SILENT)
        loop, runner = self._loop()
        br._loop = loop
        try:
            assert br.status(ROOM)["reconnecting"] is False
            _drop(w, c, tell=br.connection_lost)
            assert br.status(ROOM)["reconnecting"] is True
            assert br.status(ROOM)["in_call"] is True
            br._seen = {who: _time.monotonic() - 10 * RX_SILENT
                        for who in c.calls.participants(ROOM)}
            br._watch(media)
            assert media.reopened == [] and br._reopens == 0
            _back(w, c)
            assert br.status(ROOM)["reconnecting"] is False
            assert self._wait(lambda: media.reopened == [True])
            assert self._wait(lambda: not br._reopening)
            assert br._reopens == 0
            sent = len(apps.mesh.sent)
            a.calls.send_audio(b"\x01\x02" * 80)
            assert (a.jid, "dest-carol-2") in apps.mesh.sent[sent:]
        finally:
            self._stop(loop, runner)

    def test_back_while_audio_still_arrives_keeps_the_media_session(self):
        w, apps, (a, b, c), br, media = self._rig(heard_ago=1.0)
        loop, runner = self._loop()
        br._loop = loop
        try:
            _drop(w, c, tell=br.connection_lost)
            _back(w, c)
            assert not self._wait(lambda: media.reopened)
            assert c.calls.active() == ROOM and apps.media(c) is media
        finally:
            self._stop(loop, runner)

    def test_the_watchdog_still_works_once_back(self):
        """The outage spent no rebuild: once back, a path that dies is
        rebuilt by the watchdog as before."""
        import time as _time
        from android_bridge.group_call_bridge import RX_SILENT
        w, apps, (a, b, c), br, media = self._rig(heard_ago=1.0)
        loop, runner = self._loop()
        br._loop = loop
        try:
            _drop(w, c, tell=br.connection_lost)
            _back(w, c)
            media.last_heard = lambda who: _time.monotonic() - 10 * RX_SILENT
            br._seen = {who: _time.monotonic() - 10 * RX_SILENT
                        for who in c.calls.participants(ROOM)}
            br._watch(media)
            assert self._wait(lambda: media.reopened == [True])
            assert br._reopens == 1
        finally:
            self._stop(loop, runner)

    def test_forget_rooms_tells_the_group_call(self):
        """The app's drop handler (every transport drop goes through
        forget_rooms) is what says it."""
        from android_bridge.app_rooms import RoomChatMixin

        told = []

        class App(RoomChatMixin):
            pass
        app = object.__new__(App)
        app._rooms, app._handshake_seen = {"x"}, {"y"}
        app._group_calls = type("Calls", (), {
            "connection_lost": lambda self: told.append(True)})()
        app.forget_rooms()
        assert told == [True] and not app._rooms
        app._group_calls = None
        app.forget_rooms()                  # no group calls: nothing to tell


class TestTheTerminalFollowsTheConnection:

    def test_a_disconnect_tells_the_call_and_the_lines_say_it(self):
        import otrv4plus_groups as OG
        import otrv4plus_xmpp_connection as XC

        w, p, (a, b, c) = _verified_three()
        _in_call(p, a, b, c)
        g = OG.TermuxGroups.__new__(OG.TermuxGroups)
        g._calls = c.calls
        printed = []
        g._print = printed.append
        g._sound = lambda *a, **k: None

        class Client:
            _keepalive_task = None
            _groups = g
            _clear_trades = staticmethod(lambda why: None)
            _clear_peer_gone = staticmethod(lambda why: None)
            _schedule_reconnect = staticmethod(lambda why: None)
        w.room.occupants.pop(c.jid, None)
        XC.ConnectionMixin._on_disconnected(Client(), None)
        assert c.calls.offline(ROOM)
        for ev in c.events:
            if isinstance(ev, GroupChanged) and ev.change.startswith("call_reconnect"):
                g._on_event(ev)
        assert any("reconnecting" in line for line in printed), printed


def test_every_app_shows_it():
    """The screens read `reconnecting` and say it (the Android and desktop
    UIs are not run here; the terminal's lines are, above)."""
    import os
    from kotlin_parts import with_parts
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def src(*parts):
        return with_parts(os.path.join(root, *parts))
    kt = "android/app/src/main/java/org/otrv4plus/android".split("/")
    desk = "desktop/src/main/kotlin/org/otrv4plus/desktop".split("/")
    assert "val reconnecting: Boolean = false" in src(*kt, "bridge", "OtrCore.kt")
    assert "CALL_RECONNECTING_TEXT" in src(*kt, "bridge", "OtrCore.kt")
    assert 'flag(value, "reconnecting")' in src(*kt, "bridge", "ChaquopyOtrCore.kt")
    assert "callState.reconnecting" in src(*kt, "ui", "ConversationGroupUi.kt")
    assert 'v["reconnecting"].flag()' in src(*desk, "engine", "DesktopCore.kt")
    assert "call.reconnecting" in src(*desk, "ui", "GroupPane.kt")
    assert '"call_connection_lost" ->' in src(*kt, "chat", "GroupText.kt")
