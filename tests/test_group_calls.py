# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group voice calls in a secure group (docs/MLS_SECURITY_HARDENING.md §5, M5).

Members are in-process; the room and the I2P datagram network are
simulated. What is checked: keys come from the group's epoch and follow
every commit; only SMP-verified members are in a call; an outsider or a
removed member cannot read a frame; control messages are never shown as
chat; the starter forces a rekey every 120 s.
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

from android_bridge.events import GroupChanged, RoomMessageReceived, SecurityState  # noqa: E402
from android_bridge.group_call import CALL_PREFIX, GroupCalls, mix  # noqa: E402

import test_secure_groups as T  # noqa: E402

ROOM = T.ROOM


class Net:
    """The I2P datagram mesh: destination -> member."""

    def __init__(self):
        self.calls = {}
        self.sent = []
        self.drop = set()

    def send(self, frm, dest, packet):
        self.sent.append((frm, dest, len(packet)))
        if dest in self.drop:
            return
        target = self.calls.get(dest)
        if target is not None:
            target.on_datagram(packet)


def _calling(n=3, levels=None):
    w, members = T._group(n, levels=levels)
    net = Net()
    now = [1000.0]
    heard = {m.jid: [] for m in members}
    for m in members:
        dest = "dest-" + m.jid
        m.calls = GroupCalls(
            m.groups,
            send_datagram=lambda d, p, frm=m.jid: net.send(frm, d, p),
            local_destination=lambda dest=dest: dest,
            on_audio=lambda room, who, frame, jid=m.jid: heard[jid].append((who, frame)),
            emit=m.events.append, clock=lambda: now[0])
        net.calls[dest] = m.calls
    return w, members, net, now, heard


def _pair_all(w, members, level=SecurityState.SMP_VERIFIED):
    """Bindings between every pair (as if each had verified the others)."""
    for a in members:
        for b in members:
            if a is not b:
                fp = b.groups.own_fingerprint(ROOM)
                a.groups._bound.setdefault(ROOM, {})[b.jid] = (
                    fp, level == SecurityState.SMP_VERIFIED)


class TestACall:

    def test_three_verified_members_hear_each_other(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        call_id = a.calls.start(ROOM)
        assert any(r["call"] == call_id for r in b.calls.ringing())
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        assert sorted(a.calls.participants(ROOM)) == ["bob@x.i2p", "carol@x.i2p"]
        assert sorted(b.calls.participants(ROOM)) == ["alice@x.i2p", "carol@x.i2p"]
        assert a.calls.send_audio(b"\x01\x00" * 4) == 2
        c.calls.send_audio(b"\x02\x00" * 4)
        assert heard["bob@x.i2p"] == [("alice@x.i2p", b"\x01\x00" * 4),
                                      ("carol@x.i2p", b"\x02\x00" * 4)]
        assert ("alice@x.i2p", b"\x01\x00" * 4) in heard["carol@x.i2p"]

    def test_control_messages_are_never_shown_as_chat(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        for m in (a, b, c):
            assert not any(isinstance(e, RoomMessageReceived) and CALL_PREFIX in e.body
                           for e in m.events)
            assert not any(isinstance(e, RoomMessageReceived) for e in m.events)
        # ... and travelled as MLS ciphertext, not as text in the room.
        # (The control message's own form; a bare "ring" also turns up by
        # chance in tens of kilobytes of base64 ciphertext -- a flaky test.)
        assert not any('"t":"ring"' in body or CALL_PREFIX in body for _s, body in w.room.log)

    def test_an_unverified_member_is_not_in_the_call(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b])
        for m in (a, b):                       # nobody verified Carol
            m.groups._bound[ROOM]["carol@x.i2p"] = ("00" * 64, False)
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        assert a.calls.participants(ROOM) == ["bob@x.i2p"]
        assert "call_refused_unverified" in [e.change for e in a.events
                                             if isinstance(e, GroupChanged)]
        a.calls.send_audio(b"\x05\x00")
        assert heard["carol@x.i2p"] == []
        assert not any(d == "dest-carol@x.i2p" for f, d, n in net.sent if f == "alice@x.i2p")
        # Carol's frames, sent to Alice anyway, are dropped.
        c.calls._calls[ROOM].peers["alice@x.i2p"] = "dest-alice@x.i2p"
        c.calls.send_audio(b"\x07\x00")
        assert all(who != "carol@x.i2p" for who, _f in heard["alice@x.i2p"])

    def test_nobody_verified_means_no_call(self):
        w, (a, b), net, now, heard = _calling(2)
        a.groups._bound[ROOM]["bob@x.i2p"] = (b.groups.own_fingerprint(ROOM), False)
        with pytest.raises(ValueError):
            a.calls.start(ROOM)


class TestLargeGroupsAreTextOnly:
    """Owner (2026-10-16): a hard limit -- a group with more members than a
    call may have shows no call button and stays text only. The engine holds
    the line too: no start, no join, and a ring from such a group is ignored."""

    @staticmethod
    def _grow(m, extra):
        real = m.groups.member_identities
        m.groups.member_identities = lambda room: list(real(room)) + extra

    def test_the_limit_is_five(self):
        assert GroupCalls.MAX_PARTICIPANTS == 5

    def test_a_group_over_the_limit_cannot_start_or_join(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        a.calls.start(ROOM)                     # three members: fine
        a.calls.hangup(ROOM)
        extra = ["m%d@x.i2p" % i for i in range(3)]       # six members
        for m in (a, b, c):
            self._grow(m, extra)
        assert a.calls.too_large(ROOM)
        with pytest.raises(ValueError, match="group_too_large"):
            a.calls.start(ROOM)
        with pytest.raises(ValueError, match="group_too_large"):
            b.calls.join(ROOM)

    def test_a_ring_from_a_group_over_the_limit_is_ignored(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        self._grow(b, ["m%d@x.i2p" % i for i in range(3)])
        a.calls.start(ROOM)                     # an older client would
        assert b.calls.ringing() == []
        assert "call_ringing" not in [e.change for e in b.events
                                      if isinstance(e, GroupChanged)]
        assert c.calls.ringing() != []

    def test_exactly_the_limit_may_call(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        self._grow(a, ["m1@x.i2p", "m2@x.i2p"])  # five
        assert not a.calls.too_large(ROOM)
        a.calls.start(ROOM)


class TestKeysFollowTheGroup:

    def test_a_commit_moves_the_call_to_new_keys(self):
        """A routine change (Bob's own update): the new epoch is received at
        once, our frames follow it after SEND_DELAY_SECONDS, and the old
        epoch goes ROUTINE_KEEP_SECONDS after the change (ROTATION; device
        test of 2026-12-13, where members took the change ~10 s apart)."""
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        epoch = a.calls._calls[ROOM].voice.epoch
        b.groups.rekey(ROOM)                    # any commit
        _pair_all(w, [a, b, c])
        call = a.calls._calls[ROOM]
        assert call.newer.epoch == epoch + 1 and call.voice.epoch == epoch
        assert b.calls._calls[ROOM].newer.epoch == epoch + 1
        a.calls.send_audio(b"\x09\x00")
        assert heard["bob@x.i2p"][-1] == ("alice@x.i2p", b"\x09\x00")
        now[0] += GroupCalls.SEND_DELAY_SECONDS + 1
        a.calls.tick()
        assert call.voice.epoch == epoch + 1 and call.newer is None
        assert call.older.epoch == epoch
        a.calls.send_audio(b"\x0c\x00")
        assert heard["bob@x.i2p"][-1] == ("alice@x.i2p", b"\x0c\x00")
        # The old epoch goes ROUTINE_KEEP_SECONDS after the change.
        now[0] += GroupCalls.ROUTINE_KEEP_SECONDS - GroupCalls.SEND_DELAY_SECONDS
        a.calls.tick()
        assert call.older is None

    def test_a_membership_change_moves_at_once(self):
        """Strict: whoever a commit removed holds the old epoch, so our frames
        go under the new one at once and the old is kept GRACE_SECONDS."""
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        epoch = a.calls._calls[ROOM].voice.epoch
        a.groups.remove(ROOM, "carol@x.i2p")
        call = a.calls._calls[ROOM]
        assert call.voice.epoch == epoch + 1 and call.newer is None
        assert call.older.epoch == epoch
        now[0] += GroupCalls.GRACE_SECONDS + 1
        a.calls.tick()
        assert call.older is None

    def test_the_starter_rekeys_every_120_seconds(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        epoch = a.groups.epoch(ROOM)
        now[0] += 60
        a.calls.tick()
        b.calls.tick()
        assert a.groups.epoch(ROOM) == epoch
        now[0] += 61
        b.calls.tick()                          # not the starter
        assert a.groups.epoch(ROOM) == epoch
        a.calls.tick()
        assert a.groups.epoch(ROOM) == epoch + 1 == b.groups.epoch(ROOM)
        # Routine (ROTATION): received at once, sent under a little later.
        assert b.calls._calls[ROOM].newer.epoch == epoch + 1

    def test_a_removed_member_cannot_hear_after_the_commit(self):
        w, (a, b, c), net, now, heard = _calling(3)
        _pair_all(w, [a, b, c])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        c.calls.join(ROOM)
        a.groups.remove(ROOM, "carol@x.i2p")
        assert "carol@x.i2p" not in a.calls.participants(ROOM)
        # Even if a frame reaches Carol, her keys are the old epoch's.
        packet = bytes(a.calls._calls[ROOM].voice.seal(b"\x0a\x00"))
        assert c.calls.on_datagram(packet) is False

    def test_an_outsider_with_the_call_id_hears_nothing(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        call_id = a.calls.start(ROOM)
        packet = bytes(a.calls._calls[ROOM].voice.seal(b"\x0b\x00"))
        mallory = core.RustMlsClient(b"mallory@x.i2p")
        mallory.create_group(ROOM.encode())
        v = mallory.group_voice(ROOM.encode(), bytes.fromhex(call_id))
        with pytest.raises(ValueError):
            v.open(packet)


class TestRingingAgain:

    def test_a_second_ring_is_heard_after_an_unanswered_one(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        first = a.calls.start(ROOM)
        a.calls.hangup(ROOM)                    # nobody answered
        assert b.calls.ringing() == []          # the caller left: no ring
        second = a.calls.start(ROOM)
        assert first != second
        assert [r["call"] for r in b.calls.ringing()] == [second]
        b.calls.join(ROOM)
        assert a.calls.participants(ROOM) == ["bob@x.i2p"]

    def test_an_old_ring_never_answered_does_not_block_a_new_one(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        a.calls._calls.pop(ROOM)                # Alice's app restarted: no leave
        a.calls._active = None
        second = a.calls.start(ROOM)
        assert [r["call"] for r in b.calls.ringing()] == [second]


class TestHangUp:

    def test_hangup_destroys_the_keys_and_tells_the_others(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        voice = b.calls._calls[ROOM].voice
        b.calls.hangup(ROOM)
        assert voice.zeroized
        assert "bob@x.i2p" not in a.calls.participants(ROOM)
        assert a.calls.send_audio(b"\x00\x00") == 0

    def test_a_call_ends_when_its_group_is_deleted(self):
        """Device report: a group deleted by a server admin mid-call left the
        call up -- peers=0 while the microphone kept capturing, and every later
        call refused as call_in_progress. The next tick ends it and destroys
        its keys, whatever took the group away."""
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        voice = b.calls._calls[ROOM].voice
        assert b.groups.on_room_destroyed(ROOM) is True      # the room is gone
        b.calls.tick()
        assert b.calls.active() is None
        assert voice.zeroized, "the dead call's keys were left in memory"
        assert "call_ended" in [e.change for e in b.events
                                if isinstance(e, GroupChanged)]
        assert b.calls.send_audio(b"\x00\x00") == 0

    def test_a_live_group_keeps_its_call(self):
        """The other direction: tick must not end a call whose group is fine,
        nor one whose liveness check merely failed."""
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        b.calls.tick()
        assert b.calls.active() == ROOM
        broken = b.calls._groups

        class Flaky:
            def __getattr__(self, name):
                return getattr(broken, name)

            def is_secure(self, room):
                raise RuntimeError("transient")

        b.calls._groups = Flaky()
        b.calls.tick()
        assert b.calls.active() == ROOM, "a failed check ended a live call"

    def test_a_ring_from_a_deleted_group_is_not_offered(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        assert b.calls.ringing()
        b.groups.on_room_destroyed(ROOM)
        assert b.calls.ringing() == []

    def test_the_bridge_closes_media_when_the_call_ends_under_it(self):
        """Android/desktop: GroupCallBridge's tick must close the microphone
        and speaker when the call ended underneath it, not only on a hang-up
        the user pressed."""
        import inspect
        from android_bridge.group_call_bridge import GroupCallBridge
        body = inspect.getsource(GroupCallBridge._schedule_tick)
        assert "was is not None and self.calls.active() is None" in body
        # Released, not hung up (2026-12-07): a hang-up started from the tick
        # could end -- or cancel -- a call being joined in another group by
        # then. The release closes media only while no call is up, after any
        # start/join in progress (test_group_call_admission, the tick race).
        assert "self._release_media_soon(" in body
        assert "target=self.hangup" not in body

    def test_the_terminal_hangup_ends_a_call_whose_group_is_gone(self):
        """Terminal: /hangup walked groups.rooms(), which no longer holds a
        deleted group, so its call was never ended."""
        import inspect
        import otrv4plus_groups as tg
        hangup = inspect.getsource(tg.TermuxGroups._hangup)
        assert "calls.active()" in hangup and "rooms.add(active)" in hangup
        tick = inspect.getsource(tg.TermuxGroups._tick_calls)
        assert "self._hangup()" in tick, (
            "the terminal leaves mic and speaker open when a call ends under it")

    def test_mixing_clips(self):
        loud = (30000).to_bytes(2, "little", signed=True)
        assert mix([loud, loud]) == (32767).to_bytes(2, "little", signed=True)
        assert mix([b"\x01\x00", b"\x01\x00\x02\x00"]) == b"\x02\x00\x02\x00"
        assert mix([]) == b""


class TestTermuxMedia:
    """The terminal client's media side, without a router or a microphone."""

    def test_playout_mixes_one_frame_per_sender(self):
        """Per member: their own jitter buffer and decoder (rc.62), mixed."""
        import otrv4plus_groupcall as gc

        class Dec:
            def __init__(self, value):
                self.value = value

            def decode(self, data, n, decode_fec=False):
                return self.value.to_bytes(2, "little", signed=True) * 2

        values = iter([1, 2])
        p = gc.Playout(4, lambda: Dec(next(values)))
        assert p.next_frame() == b"\x00" * 4             # silence when idle
        for n in range(4):
            p.push("bob", b"opus", n)
            p.push("carol", b"opus", n)
        heard = [p.next_frame() for _ in range(4)]
        assert b"\x03\x00\x03\x00" in heard                # 1 + 2, mixed

    def test_datagrams_go_through_the_sam_udp_header(self):
        import otrv4plus_groupcall as gc
        import otrv4plus_voice as voice
        media = gc.GroupCallMedia(loop=None, sam_host="127.0.0.1", sam_port=7656)
        sent = []
        media._transport = type("T", (), {"sendto": lambda self, d, a: sent.append((d, a))})()
        media._session_id = "sid"
        media.send_datagram("DEST", b"packet")
        assert sent == [(b"3.0 sid DEST\npacket", ("127.0.0.1", voice.sam_udp_port()))]
        # Inbound: the header is split off, the payload goes to GroupCalls.
        got = []
        media._calls = type("C", (), {"on_datagram": lambda self, p: got.append(p) or True})()
        media._on_datagram(b"A" * 516 + b"\npayload")
        assert got == [b"payload"] and media.stats["rx"] == 1

    # A rebuild keeps the old session a while (device test, 2026-12-16
    # evening: the rebuild closed it at once, and a line that had worked
    # through it carried nothing for 30 s while the new one was found).

    @staticmethod
    def _rebuilt_media():
        """A media session on "old", with `reopen` making "new" -- no router."""
        import otrv4plus_groupcall as gc

        class Transport:
            def __init__(self):
                self.sent, self.closed = [], False

            def sendto(self, data, addr):
                self.sent.append(data)

            def close(self):
                self.closed = True

        class Handle:
            cancelled = False

            def cancel(self):
                self.cancelled = True

        class Loop:
            def __init__(self):
                self.later = []

            def call_later(self, delay, callback):
                handle = Handle()
                self.later.append((delay, callback, handle))
                return handle

        loop = Loop()
        media = gc.GroupCallMedia(loop=loop, sam_host="127.0.0.1", sam_port=7656)
        old = (Transport(), Transport())
        new = (Transport(), Transport())
        media._transport, media._control, media._session_id = old[0], old[1], "old"

        async def create():
            return None, new[0], new[1], "new", "NEWDEST"

        media._create = create
        return gc, media, loop, old, new

    def test_a_rebuild_keeps_the_old_session_for_a_while(self):
        import asyncio
        from android_bridge import group_call as GC
        gc, media, loop, old, new = self._rebuilt_media()
        assert asyncio.run(media.reopen()) == "NEWDEST"
        assert not old[0].closed and not old[1].closed
        [(delay, close_kept, _handle)] = loop.later
        assert delay == gc.KEEP_OLD_SECONDS == GC.KEEP_OLD_SECONDS
        media.send_datagram("DEST", b"packet")
        assert new[0].sent == [b"3.0 new DEST\npacket"]
        assert old[0].sent == [b"3.0 old DEST\npacket"], "the same datagram on both"
        assert media.stats["tx"] == 1 and media.stats["tx_kept"] == 1
        close_kept()
        assert old[0].closed and old[1].closed
        media.send_datagram("DEST", b"packet2")
        assert len(old[0].sent) == 1 and len(new[0].sent) == 2

    def test_a_datagram_that_came_both_ways_is_played_once(self):
        _gc, media, _loop, _old, _new = self._rebuilt_media()
        played = []
        media._calls = type("C", (), {"on_datagram": lambda self, p: played.append(p) or True})()
        media._session_id = "new"
        media._on_datagram(b"A" * 516 + b"\nframe-1", "old")    # by the kept session first
        media._on_datagram(b"B" * 516 + b"\nframe-1", "new")    # its copy
        media._on_datagram(b"A" * 516 + b"\nframe-2", "new")
        assert played == [b"frame-1", b"frame-2"]
        assert media.stats["rx"] == 2 and media.stats["rx_kept"] == 1
        assert media.stats["rx_dup"] == 1 and media.stats["rx_bad"] == 0

    def test_a_refused_datagram_is_not_taken_for_a_copy(self):
        """Only datagrams played are remembered: one refused (its keys not
        there yet, say) is tried again when it comes again."""
        _gc, media, _loop, _old, _new = self._rebuilt_media()
        answers = iter([False, True])
        media._calls = type("C", (), {"on_datagram": lambda self, p: next(answers)})()
        media._on_datagram(b"A" * 516 + b"\nframe")
        media._on_datagram(b"A" * 516 + b"\nframe")
        assert (media.stats["rx_bad"], media.stats["rx"], media.stats["rx_dup"]) == (1, 1, 0)

    def test_the_datagrams_remembered_are_bounded(self):
        gc, media, _loop, _old, _new = self._rebuilt_media()
        media._calls = type("C", (), {"on_datagram": lambda self, p: True})()
        for n in range(gc.RECENT_PACKETS + 10):
            media._on_datagram(b"A" * 516 + b"\n" + str(n).encode())
        assert len(media._recent) == gc.RECENT_PACKETS

    def test_one_session_is_kept_at_a_time_and_none_after_hanging_up(self):
        import asyncio
        _gc, media, loop, old, new = self._rebuilt_media()
        asyncio.run(media.reopen())
        newer = (type(new[0])(), type(new[1])())

        async def create():
            return None, newer[0], newer[1], "newer", "NEWERDEST"

        media._create = create
        asyncio.run(media.reopen())
        assert old[0].closed and old[1].closed, "the session kept from the first"
        assert loop.later[0][2].cancelled
        assert media._kept[2] == "new" and not new[0].closed
        media.close()
        assert new[0].closed and new[1].closed and newer[0].closed
        assert loop.later[1][2].cancelled and media._kept is None

    def test_each_session_says_which_it_is(self, monkeypatch):
        """What reaches a session is counted against it (rx_kept): the
        session a path built before the call becomes says its own id."""
        import asyncio
        import socket
        import otrv4plus_groupcall as gc
        import otrv4plus_warmpath as warm
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        spare = type("Spare", (), {"sock": sock, "control": None,
                                   "session_id": "warm-sid", "dest": "WARMDEST"})()
        monkeypatch.setattr(warm.WARM, "take", lambda endpoint=None: spare)

        async def go():
            loop = asyncio.get_running_loop()
            media = gc.GroupCallMedia(loop=loop, sam_host="127.0.0.1", sam_port=7656)
            arrived = loop.create_future()
            media._on_datagram = lambda data, sid=None: arrived.done() or arrived.set_result(
                (data, sid))
            made = await media._create()
            out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                out.sendto(b"hello", sock.getsockname())
                return await asyncio.wait_for(arrived, 5.0)
            finally:
                out.close()
                made[1].close()

        assert asyncio.run(go()) == (b"hello", "warm-sid")


def test_pause_stops_our_audio_but_keeps_us_in_the_call():
    w, (a, b), net, now, heard = _calling(2)
    _pair_all(w, [a, b])
    a.calls.start(ROOM)
    b.calls.join(ROOM)
    assert a.calls.pause() is True
    assert a.calls.send_audio(b"\x01\x00") == 0
    b.calls.send_audio(b"\x02\x00")                 # we still hear them
    assert heard["alice@x.i2p"][-1] == ("bob@x.i2p", b"\x02\x00")
    assert a.calls.pause() is False
    assert a.calls.send_audio(b"\x03\x00") == 1
    assert "call_paused" in [e.change for e in a.events if isinstance(e, GroupChanged)]


def test_the_app_joins_a_verified_ring_only_with_the_microphone_allowed():
    """Owner design (2026-10-10): verified members join a group call by
    themselves. In the app that opens the microphone, so only when the user
    has granted it (`auto_join`, set from the permission)."""
    import threading as _threading
    from android_bridge.group_call_bridge import GroupCallBridge
    w, (a, b) = T._group(2)
    _pair_all(w, [a, b])
    joined = []
    bridges = {}
    for m in (a, b):
        app = type("App", (), {"groups": m.groups})()
        br = GroupCallBridge(app, sam=lambda: ("127.0.0.1", 7656),
                             emit=m.events.append)
        br.join = lambda room, jid=m.jid: joined.append((jid, room))
        bridges[m.jid] = br

    class Inline:
        def __init__(self, target=None, args=(), **_kw):
            self.target, self.args = target, args

        def start(self):
            self.target(*self.args)

    import android_bridge.group_call_bridge as gcb
    orig = gcb.threading.Thread
    gcb.threading.Thread = Inline
    try:
        ring = GroupChanged(peer=ROOM, change="call_ringing", detail=a.jid)
        bridges[b.jid]._emit(ring)                       # microphone not allowed
        assert joined == []
        bridges[b.jid].auto_join = True
        bridges[b.jid]._emit(ring)
        assert joined == [(b.jid, ROOM)]
        # Not from someone we have not verified.
        b.groups._bound[ROOM][a.jid] = ("00" * 64, False)
        bridges[b.jid]._emit(ring)
        assert joined == [(b.jid, ROOM)]
    finally:
        gcb.threading.Thread = orig
    assert any(isinstance(e, GroupChanged) and e.change == "call_ringing"
               for e in b.events)                       # still shown


class TestOneWayAudioRecovers:
    """Device report 2026-10-15: one phone stopped receiving 10 s into a group
    call and nothing noticed. A pause is now announced (so silence on purpose
    is not taken for a dead path), and a rebuilt destination is announced so
    every participant sends to it."""

    def test_a_pause_is_told_to_the_others(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        assert b.calls.pause(True)
        assert a.calls.paused_peers(ROOM) == ["bob@x.i2p"]
        assert not b.calls.pause(False)
        assert a.calls.paused_peers(ROOM) == []

    def test_a_new_destination_is_used_once_announced(self):
        w, (a, b), net, now, heard = _calling(2)
        _pair_all(w, [a, b])
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        # Bob's old destination stops delivering; he rebuilds and announces.
        net.drop.add("dest-bob@x.i2p")
        a.calls.send_audio(b"\x01\x00")
        assert heard["bob@x.i2p"] == []
        net.calls["dest-bob-2"] = b.calls
        b.calls._local_destination = lambda: "dest-bob-2"
        b.calls.announce(ROOM)
        a.calls.send_audio(b"\x02\x00")
        assert heard["bob@x.i2p"] == [("alice@x.i2p", b"\x02\x00")]
