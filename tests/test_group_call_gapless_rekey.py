# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A routine key change costs a group call no audio (android_bridge/group_call.py,
ROTATION).

Device test of 2026-12-13, three-way call (two phones and the desktop): the
starter's 120 s self-update reached the members through the room about
10 s apart, as messages over I2P do. Each moved to the new epoch's keys as
it processed the commit and kept the old ones only GRACE_SECONDS (2 s), so
for about 10 s every member refused the others' frames (rx_bad 150-340 on
each) and heard nothing; the desktop's watchdog then took everyone's
silence for a dead path and rebuilt its media session, which cost more.

Now a routine change -- the same members, each changed key its owner's own
signed update -- is received at once, sent under SEND_DELAY_SECONDS later,
and its old epoch kept ROUTINE_KEEP_SECONDS. A change that adds, removes or
replaces a member stays strict. Each epoch's keys are made once per call,
so no key's frame counter ever starts over (AES-GCM nonce = epoch ||
counter). And the watchdog restarts its silence clock when the keys change.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

core = pytest.importorskip("otrv4_core")
if not hasattr(core, "RustGroupVoice"):
    pytest.skip("this core has no group voice", allow_module_level=True)

from android_bridge.group_call import GroupCalls  # noqa: E402
from android_bridge import group_call_bridge as GCB  # noqa: E402
from android_bridge.group_call_bridge import GroupCallBridge, RX_ALL_QUIET  # noqa: E402

import test_group_calls as G  # noqa: E402
import test_group_call_quiet as Q  # noqa: E402

ROOM = G.ROOM
SKEW = 10.0        # how far apart the device test's members took the change


def _hold_from(w, member):
    """Take [member] out of the room: what is posted meanwhile misses it."""
    del w.room.occupants[member.jid]
    return len(w.room.log)


def _deliver_late(w, member, since):
    """What the room carried while [member] was out, to it now, in order."""
    w.room.occupants[member.jid] = member
    for frm, body in w.room.log[since:]:
        member.groups.on_room_body(ROOM, frm.split("@")[0], body, 0.0,
                                   own=(frm == member.jid))


def _three_in_a_call():
    w, (a, b, c), net, now, heard = G._calling(3)
    G._pair_all(w, [a, b, c])
    a.calls.start(ROOM)
    b.calls.join(ROOM)
    c.calls.join(ROOM)
    return w, (a, b, c), now, heard


def _tick(now, seconds, *members):
    now[0] += seconds
    for m in members:
        m.calls.tick()


class TestAMemberThatTakesTheChangeLate:

    def test_hears_and_is_heard_all_the_way_through(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        epoch = a.calls._calls[ROOM].voice.epoch
        since = _hold_from(w, c)
        b.groups.rekey(ROOM)                    # Bob's 120 s self-update
        assert a.groups.epoch(ROOM) == epoch + 1 == b.groups.epoch(ROOM)
        assert c.groups.epoch(ROOM) == epoch    # Carol has not seen it yet

        # Carol is SKEW seconds behind. Alice still sends under the old
        # epoch, and still opens Carol's frames under it.
        _tick(now, SKEW, a, c)
        a.calls.send_audio(b"\x01\x00")
        assert heard["carol@x.i2p"][-1] == ("alice@x.i2p", b"\x01\x00")
        c.calls.send_audio(b"\x02\x00")
        assert heard["alice@x.i2p"][-1] == ("carol@x.i2p", b"\x02\x00")

        _deliver_late(w, c, since)              # Carol takes the change
        assert c.groups.epoch(ROOM) == epoch + 1

        # Alice has moved her frames to the new epoch; Carol opens them, and
        # Alice still opens Carol's, which follow later.
        _tick(now, GroupCalls.SEND_DELAY_SECONDS - SKEW + 1, a, c)
        assert a.calls._calls[ROOM].voice.epoch == epoch + 1
        a.calls.send_audio(b"\x03\x00")
        assert heard["carol@x.i2p"][-1] == ("alice@x.i2p", b"\x03\x00")
        c.calls.send_audio(b"\x04\x00")
        assert heard["alice@x.i2p"][-1] == ("carol@x.i2p", b"\x04\x00")

        _tick(now, SKEW, a, c)                  # Carol moves hers too
        assert c.calls._calls[ROOM].voice.epoch == epoch + 1
        c.calls.send_audio(b"\x05\x00")
        assert heard["alice@x.i2p"][-1] == ("carol@x.i2p", b"\x05\x00")
        assert heard["bob@x.i2p"][-1] == ("carol@x.i2p", b"\x05\x00")


class TestAMemberThatJoinsJustAfterIt:

    def test_hears_us_at_once(self):
        """Whoever joins after the change holds the new epoch alone: a join
        moves our frames to it at once, not SEND_DELAY_SECONDS later."""
        w, (a, b, c, d), net, now, heard = G._calling(4)
        G._pair_all(w, [a, b, c, d])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        epoch = a.calls._calls[ROOM].voice.epoch
        b.groups.rekey(ROOM)                    # routine: Alice's frames wait
        d.calls.join(ROOM)                      # Dave's keys: the new epoch
        call = a.calls._calls[ROOM]
        assert d.calls._calls[ROOM].voice.epoch == epoch + 1
        assert call.voice.epoch == epoch + 1 and call.newer is None
        assert call.older.epoch == epoch        # still taken from Bob
        a.calls.send_audio(b"\x06\x00")
        assert heard["dave@x.i2p"][-1] == ("alice@x.i2p", b"\x06\x00")
        assert heard["bob@x.i2p"][-1] == ("alice@x.i2p", b"\x06\x00")


class TestWhatIsRoutine:

    class _Groups:
        def __init__(self, rotations):
            self.rotations = rotations

        def rotated(self, room, who, old, new):
            return (who, old, new) in self.rotations

    def test_only_the_same_members_with_their_own_updates(self):
        calls = GroupCalls.__new__(GroupCalls)
        calls._groups = self._Groups({("bob", "k2", "k3")})
        routine = calls._routine
        assert routine(ROOM, {"a": "k1", "bob": "k2"}, {"a": "k1", "bob": "k3"})
        assert routine(ROOM, {"a": "k1", "bob": "k2"}, {"a": "k1", "bob": "k2"})
        # A new leaf under an old name: a key that is not Bob's own update.
        assert not routine(ROOM, {"a": "k1", "bob": "k2"}, {"a": "k1", "bob": "k9"})
        assert not routine(ROOM, {"a": "k1"}, {"a": "k1", "bob": "k2"})       # added
        assert not routine(ROOM, {"a": "k1", "bob": "k2"}, {"a": "k1"})       # removed
        assert not routine(ROOM, {}, {"a": "k1"})                             # unknown
        assert not routine(ROOM, {"a": "k1"}, {})
        assert not routine(ROOM, {}, {})                                      # nothing known

    def test_the_group_records_only_a_members_own_update(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        key = {m["jid"]: m["fingerprint"] for m in a.groups.members(ROOM)}
        b.groups.rekey(ROOM)                    # Bob's own update
        new = {m["jid"]: m["fingerprint"] for m in a.groups.members(ROOM)}["bob@x.i2p"]
        assert new != key["bob@x.i2p"]
        assert a.groups.rotated(ROOM, "bob@x.i2p", key["bob@x.i2p"], new)
        assert not a.groups.rotated(ROOM, "bob@x.i2p", key["bob@x.i2p"], key["carol@x.i2p"])
        assert not a.groups.rotated(ROOM, "carol@x.i2p", key["bob@x.i2p"], new)
        assert not a.groups.rotated(ROOM, "carol@x.i2p", key["carol@x.i2p"], new)

    class _Moving:
        """A group that takes a commit while its members are being read."""
        def __init__(self, *epochs):
            self.epochs = list(epochs)

        def epoch(self, room):
            return self.epochs.pop(0) if len(self.epochs) > 1 else self.epochs[0]

        def members(self, room):
            return [{"jid": "a", "fingerprint": "k1"}]

    def test_members_are_read_within_the_epoch_they_judge(self):
        calls = GroupCalls.__new__(GroupCalls)
        calls._groups = self._Moving(5)
        assert calls._member_keys(ROOM, 5) == {"a": "k1"}
        assert calls._member_keys(ROOM, 4) == {}          # moved on before
        calls._groups = self._Moving(5, 6)
        assert calls._member_keys(ROOM, 5) == {}          # moved on during
        assert calls._member_keys(ROOM, None) == {}

    def test_a_removal_after_a_routine_change_is_strict(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        call = a.calls._calls[ROOM]
        first, epoch = call.voice, call.voice.epoch
        b.groups.rekey(ROOM)                    # routine: still pending
        pending = call.newer
        a.groups.remove(ROOM, "carol@x.i2p")    # strict, right after
        assert call.voice.epoch == epoch + 2 and call.newer is None
        assert call.older is pending            # only the last epoch kept
        assert first.zeroized                   # the one Carol was last sent under
        _tick(now, GroupCalls.GRACE_SECONDS + 1, a)
        assert call.older is None and pending.zeroized


class TestKeysAreMadeOnceAndDestroyed:

    def test_an_epoch_is_made_once_and_its_counter_runs_on(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        b.groups.rekey(ROOM)
        call = a.calls._calls[ROOM]
        newer, changes = call.newer, call.key_changes
        a.calls._on_epoch(ROOM)                 # the same epoch, told again
        assert ROOM in a.calls._calls, "told twice is no reason to hang up"
        assert call.newer is newer and call.key_changes == changes
        before = call.voice.send_counter
        a.calls.send_audio(b"\x01\x00")
        assert call.voice.send_counter == before + 1, "the old epoch's counter runs on"
        assert newer.send_counter == 0

    def test_the_epoch_two_changes_back_goes_at_the_switch(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        call = a.calls._calls[ROOM]
        first = call.voice
        b.groups.rekey(ROOM)
        _tick(now, GroupCalls.SEND_DELAY_SECONDS + 1, a)    # first kept as older
        assert call.older is first and not first.zeroized
        c.groups.rekey(ROOM)                                 # Carol's own update
        _tick(now, GroupCalls.SEND_DELAY_SECONDS + 1, a)    # switched again
        assert first.zeroized and call.older is not first

    def test_hanging_up_destroys_every_epochs_keys(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        b.groups.rekey(ROOM)
        _tick(now, GroupCalls.SEND_DELAY_SECONDS + 1, a)    # switched: an older one
        b.groups.rekey(ROOM)                                 # and a newer one
        call = a.calls._calls[ROOM]
        held = [k for k in (call.voice, call.newer, call.older) if k is not None]
        assert len(held) == 3
        a.calls.hangup(ROOM)
        assert all(k.zeroized for k in held)


class TestTheWatchdog:
    """GroupCallBridge restarts its silence clock when the call's keys change
    (device test of 2026-12-13: the desktop's watchdog took the gap at the
    first rekey for a dead path and rebuilt its media session, "at_once")."""

    class _Calls(Q._Calls):
        changes = 0

        def key_changes(self, room):
            return self.changes

    def test_a_key_change_spends_no_rebuild(self, monkeypatch):
        clock = [Q.T0]
        monkeypatch.setattr(GCB.time, "monotonic", lambda: clock[0])
        calls, m = self._Calls(["bob", "carol"]), Q._Media()
        b = Q._bridge(calls, m)
        b._watch(m)
        m.heard.update(bob=Q.T0 + 1.0, carol=Q.T0 + 1.5)   # quiet at once...
        clock[0] = Q.T0 + 1.5 + RX_ALL_QUIET - 1
        calls.changes = 1                                   # ...as the keys change
        b._watch(m)
        clock[0] += 2                                       # "at_once", but for the change
        b._watch(m)
        assert b._reopens == 0, "a rebuild was spent on a key change"
        clock[0] += RX_ALL_QUIET                            # a full window after it
        b._watch(m)
        assert b._reopens == 1

    def test_no_change_restarts_nothing(self):
        br = GroupCallBridge.__new__(GroupCallBridge)
        br.calls = self._Calls(["bob", "carol"])
        br._reset_watch()
        br._seen = {"bob": 1.0, "carol": 1.0}
        br._key_change_restarts_silence(ROOM, 1000.0)
        assert br._seen == {"bob": 1.0, "carol": 1.0}


class TestTheReportSaysWhen:
    """Device test of 2026-12-16: the key changes cost nothing, but the
    report could not show that one happened, or when. Now one line per
    change, routine or strict, and one when our frames move -- with no epoch
    and no key in either."""

    @staticmethod
    def _lines(event):
        from android_bridge.trace import TRACE
        return [e["fields"] for e in TRACE.events()
                if e["component"] == "group_call" and e["event"] == event]

    @staticmethod
    def _clear():
        from android_bridge.trace import TRACE
        TRACE.clear()

    def _only_counts(self, lines):
        for fields in lines:
            assert set(fields) <= {"call", "kind", "changes", "why"}, fields

    def test_a_routine_change_and_the_move_fifteen_seconds_on(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        self._clear()
        b.groups.rekey(ROOM)
        changed = self._lines("call_keys_changed")
        assert [f["kind"] for f in changed] == ["routine"] * 3     # each member
        assert [f["changes"] for f in changed] == ["1"] * 3
        assert not self._lines("call_sending_moved"), "routine: not yet"
        _tick(now, GroupCalls.SEND_DELAY_SECONDS + 1, a, b, c)
        moved = self._lines("call_sending_moved")
        assert [f["why"] for f in moved] == ["on_time"] * 3
        self._only_counts(changed + moved)
        self._clear()

    def test_a_strict_change_moves_at_once_in_one_line(self):
        w, (a, b, c), now, heard = _three_in_a_call()
        self._clear()
        a.groups.remove(ROOM, "carol@x.i2p")
        changed = self._lines("call_keys_changed")
        assert changed and {f["kind"] for f in changed} == {"strict"}
        assert not self._lines("call_sending_moved")
        self._only_counts(changed)
        self._clear()

    def test_a_joiner_or_a_second_change_moves_ours_early_and_says_why(self):
        w, (a, b, c, d), net, now, heard = G._calling(4)
        G._pair_all(w, [a, b, c, d])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        self._clear()
        b.groups.rekey(ROOM)
        b.groups.rekey(ROOM)                    # a second before the move
        assert {f["why"] for f in self._lines("call_sending_moved")} == {"next_change"}
        self._clear()
        b.groups.rekey(ROOM)
        d.calls.join(ROOM)                      # Dave holds the newest alone
        assert "joiner" in {f["why"] for f in self._lines("call_sending_moved")}
        self._clear()
