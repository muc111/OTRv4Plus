# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group calls: everyone quiet at once, or just one (device reports,
2026-12-10).

1. The desktop's call ran on for ~95 s after both phones had hung up: media
   on, a "here" probe into the room every 30 s, then `call_closed
   reason=alone`. Everyone who was in a call having left it, the call now
   ends ALL_LEFT_SECONDS after the last of them (once its ring can no longer
   be answered), not ALONE_SECONDS later.
2. The receive watchdog rebuilt the media session when ONE participant of two
   went silent -- the phone that had lost its network -- which could not help
   and spent one of the two rebuilds. Both rebuilds that helped came when
   every participant went silent at once. Now: everyone quiet at once ->
   rebuilt sooner (RX_ALL_QUIET); one quiet while another is heard -> no
   rebuild and nothing spent; everyone quiet one after another -> rebuilt
   once the last has been silent RX_SILENT.
"""
from __future__ import annotations

import os
import sys

import pytest

core = pytest.importorskip("otrv4_core")
if not hasattr(core, "RustMlsClient") or not hasattr(core, "RustGroupVoice"):
    pytest.skip("this core has no mls / group voice", allow_module_level=True)

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from android_bridge import group_call as GC                              # noqa: E402
from android_bridge import group_call_bridge as G                        # noqa: E402
from android_bridge.group_call import GroupCalls                         # noqa: E402
from android_bridge.trace import TRACE                                   # noqa: E402

import test_group_call_admission as A                                    # noqa: E402
from test_group_call_admission import ROOM                               # noqa: E402

ALL_LEFT = GroupCalls.ALL_LEFT_SECONDS
ALONE = GroupCalls.ALONE_SECONDS
RING = GC.RING_SECONDS


def _in_call(p, *members):
    a = members[0]
    a.calls.start(ROOM)
    for m in members[1:]:
        m.calls.join(ROOM)
    p.tick(*members)
    for m in members:
        assert A._remote(m) == A._others(m, *members)


def _seconds_until_ended(p, m, limit, *talking):
    """Tick [m] once a second (the others in [talking] sending audio) until
    its call ends; how many seconds that took, or None within [limit]."""
    for second in range(1, int(limit) + 1):
        p.clock.advance(1)
        A._talk(p, *talking)
        m.calls.tick()
        if m.calls.active() is None:
            return second
    return None


def _probes():
    return [e for e in TRACE.events() if e["component"] == "group_call"
            and e["event"] == "call_probe"]


# -- 1. everyone left -------------------------------------------------------------

class TestEveryoneLeft:

    def test_everyone_leaving_at_once_ends_the_call_within_seconds(self):
        """The desktop's tail, as reported: both others hang up a few
        seconds apart; the call ends ALL_LEFT_SECONDS after the last, with no
        probe and no 90 s of dead air."""
        TRACE.clear()
        w, p, (a, b, c) = A._verified_three()
        _in_call(p, a, b, c)
        p.clock.advance(RING + 120)                # the call has run a while
        b.calls.hangup(ROOM)
        p.clock.advance(3)
        c.calls.hangup(ROOM)
        assert A._remote(a) == [] and a.calls.active() == ROOM
        took = _seconds_until_ended(p, a, ALONE)
        assert took is not None and took <= ALL_LEFT + 1, took
        assert A._closed("alone"), "it ends as a call left alone"
        assert _probes() == [], "nobody was left to probe for"
        TRACE.clear()

    def test_one_leaving_while_another_stays_keeps_the_call(self):
        w, p, (a, b, c) = A._verified_three()
        _in_call(p, a, b, c)
        p.clock.advance(RING + 1)
        b.calls.hangup(ROOM)
        assert A._remote(a) == [c.jid]
        assert _seconds_until_ended(p, a, ALONE + 10, c) is None
        assert a.calls.active() == ROOM and A._remote(a) == [c.jid]

    def test_leaves_one_after_another_end_it_only_when_the_last_goes(self):
        w, p, (a, b, c) = A._verified_three()
        _in_call(p, a, b, c)
        p.clock.advance(RING + 1)
        b.calls.hangup(ROOM)
        assert _seconds_until_ended(p, a, 2 * ALONE, c) is None   # c still in it
        c.calls.hangup(ROOM)
        took = _seconds_until_ended(p, a, ALONE)
        assert took is not None and took <= ALL_LEFT + 1, took

    def test_while_its_ring_can_still_be_answered_the_call_waits_for_it(self):
        """Bob answers and leaves at once; Carol may still answer the ring
        (RING_SECONDS): the call waits for her, then ends -- not before the
        ring is over, and well before ALONE_SECONDS."""
        w, p, (a, b, c) = A._verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        p.tick(a, b)
        b.calls.hangup(ROOM)
        took = _seconds_until_ended(p, a, ALONE)
        assert took is not None and RING - 1 <= took <= RING + ALL_LEFT + 1, took

    def test_someone_announcing_themselves_across_the_last_leave_keeps_it(self):
        """A "here" (or a join) crossing the last leave in the room, within
        ALL_LEFT_SECONDS, is admitted, and the call goes on."""
        w, p, (a, b, c) = A._verified_three()
        a.calls.start(ROOM)
        b.calls.join(ROOM)
        p.tick(a, b)
        p.clock.advance(RING + 1)
        b.calls.hangup(ROOM)
        p.clock.advance(2)
        a.calls.tick()
        assert a.calls.active() == ROOM
        A._send_control(c, {"t": "here", "call": a.calls._calls[ROOM].call_id,
                            "dest": "dest-" + c.jid})
        assert A._remote(a) == [c.jid]
        assert _seconds_until_ended(p, a, ALONE + 10) is None

    def test_everyone_moving_on_to_a_newer_call_is_everyone_leaving(self):
        """Both others went to a newer call in the group -- its ring too old to
        take up by the time the last of them went: ours ends within seconds,
        not ALONE_SECONDS later."""
        import os as _os
        w, p, (a, b, c) = A._verified_three()
        _in_call(p, a, b, c)
        p.clock.advance(RING + 1)
        newer = _os.urandom(16).hex()
        A._send_control(b, {"t": "ring", "call": newer})
        assert A._remote(a) == [c.jid]
        p.clock.advance(RING + 1)                    # its ring is over
        A._send_control(c, {"t": "join", "call": newer, "dest": "dest-" + c.jid})
        assert A._remote(a) == []
        took = _seconds_until_ended(p, a, ALONE)
        assert took is not None and took <= ALL_LEFT + 1, took

    def test_nobody_ever_admitted_still_waits_alone_seconds(self):
        """An unanswered call is not "everyone left": the caller waits for
        answers as before."""
        w, p, (a, b, c) = A._verified_three()
        a.calls.start(ROOM)
        took = _seconds_until_ended(p, a, ALONE + 5)
        assert took is not None and took >= ALONE, took

    def test_the_app_releases_media_when_everyone_left(self):
        w, apps, (a, b, c) = A._apps()
        assert apps.bridges[a.jid].start(ROOM) == "ok"
        assert apps.bridges[b.jid].join(ROOM) == "ok"
        assert apps.bridges[c.jid].join(ROOM) == "ok"
        media = apps.media(a)
        apps.clock.advance(RING + 1)
        apps.bridges[b.jid].hangup()
        apps.bridges[c.jid].hangup()
        apps.clock.advance(ALL_LEFT + 1)
        a.calls.tick()
        apps.settle(a, b, c)
        assert a.calls.active() is None
        assert media.closed and not media.audio_running


# -- 2. whose silence: the receive watchdog ---------------------------------------

class _Calls:
    #: Whether WE paused (GroupCalls.paused): not here.
    paused = False

    def __init__(self, peers, paused=()):
        self.peers, self.paused_list = list(peers), list(paused)
        self.announced = 0

    def participants(self, room):
        return list(self.peers)

    def paused_peers(self, room):
        return list(self.paused_list)

    def active(self):
        return "r"

    def announce(self, room):
        self.announced += 1


class _Media:
    def __init__(self):
        self.heard = {}
        self.reopened = 0

    def last_heard(self, who):
        return self.heard.get(who, 0.0)

    def mic_silent_seconds(self):
        return 0.0

    async def reopen(self):
        self.reopened += 1
        return "dest-new"


def _bridge(calls, media):
    b = G.GroupCallBridge.__new__(G.GroupCallBridge)
    b.calls, b._media, b._loop = calls, media, None
    import threading
    b._lock = threading.RLock()
    b._reset_watch()
    return b


T0 = 1000.0


def _rig(peers, paused=()):
    m = _Media()
    return _bridge(_Calls(peers, paused), m), m


class TestWhoseSilence:

    def test_everyone_quiet_at_once_is_rebuilt_sooner(self):
        b, m = _rig(["bob", "carol"])
        b.rebuild_due("r", m, T0)
        m.heard.update(bob=T0 + 10.0, carol=T0 + 11.5)     # both stop together
        last = T0 + 11.5
        assert b.rebuild_due("r", m, last + G.RX_ALL_QUIET - 1) == (0, "")
        assert b.rebuild_due("r", m, last + G.RX_ALL_QUIET + 1) == (2, "at_once")
        assert G.RX_ALL_QUIET < G.RX_SILENT

    def test_one_quiet_while_another_is_heard_is_not_ours(self):
        b, m = _rig(["bob", "carol"])
        b.rebuild_due("r", m, T0)
        m.heard["bob"] = T0 + 5.0                            # bob gone quiet
        for t in range(10, 400, 10):
            m.heard["carol"] = T0 + t                        # carol heard
            assert b.rebuild_due("r", m, T0 + t + 0.5) == (0, ""), t

    def test_one_after_another_waits_for_the_last_for_rx_silent(self):
        b, m = _rig(["bob", "carol"])
        b.rebuild_due("r", m, T0)
        m.heard.update(bob=T0 + 5.0, carol=T0 + 60.0)        # 55 s apart
        last = T0 + 60.0
        assert b.rebuild_due("r", m, last + G.RX_ALL_QUIET + 1) == (0, "")
        assert b.rebuild_due("r", m, last + G.RX_SILENT - 1) == (0, "")
        assert b.rebuild_due("r", m, last + G.RX_SILENT + 1) == (2, "all_silent")

    def test_a_call_with_one_other_keeps_rx_silent(self):
        """One participant says nothing about whose side failed: the old
        RX_SILENT, no "at once" fast path."""
        b, m = _rig(["bob"])
        b.rebuild_due("r", m, T0)
        m.heard["bob"] = T0 + 5.0
        assert b.rebuild_due("r", m, T0 + 5.0 + G.RX_ALL_QUIET + 1) == (0, "")
        assert b.rebuild_due("r", m, T0 + 5.0 + G.RX_SILENT + 1) == (1, "all_silent")

    def test_a_paused_participant_is_not_counted(self):
        b, m = _rig(["bob", "carol"], paused=["carol"])
        b.rebuild_due("r", m, T0)
        m.heard.update(bob=T0 + 5.0)
        assert b.rebuild_due("r", m, T0 + 5.0 + G.RX_SILENT + 1) == (1, "all_silent")
        b2, m2 = _rig(["bob"], paused=["bob"])
        assert b2.rebuild_due("r", m2, T0 + 10_000) == (0, "")

    def test_the_budget_is_spent_only_when_it_is_ours(self, monkeypatch):
        """Through the watchdog itself: one quiet of two spends nothing, for
        as long as it lasts; everyone quiet at once spends one rebuild."""
        clock = [T0]
        monkeypatch.setattr(G.time, "monotonic", lambda: clock[0])
        calls, m = _Calls(["bob", "carol"]), _Media()
        b = _bridge(calls, m)
        b._watch(m)
        m.heard["bob"] = T0 + 1.0
        for t in range(2, 300):
            clock[0] = T0 + t
            m.heard["carol"] = T0 + t
            b._watch(m)
        assert b._reopens == 0, "a rebuild was spent on one participant"
        m.heard["carol"] = m.heard["bob"] = clock[0]
        clock[0] += G.RX_ALL_QUIET + 1
        b._watch(m)
        assert b._reopens == 1

    def test_the_report_says_why(self, monkeypatch):
        TRACE.clear()
        clock = [T0]
        monkeypatch.setattr(G.time, "monotonic", lambda: clock[0])
        calls, m = _Calls(["bob", "carol"]), _Media()
        b = _bridge(calls, m)
        b._watch(m)
        m.heard.update(bob=T0 + 1.0, carol=T0 + 1.5)
        clock[0] = T0 + 1.5 + G.RX_ALL_QUIET + 1
        b._watch(m)
        stalled = [e["fields"] for e in TRACE.events() if e["event"] == "receive_stalled"]
        assert stalled and stalled[-1]["why"] == "at_once" and stalled[-1]["silent"] == "2"
        TRACE.clear()


# -- 3. a repair held back by the budget is said (device test, 2026-12-16) --------

class _LineCalls(_Calls):
    """With line reports (GroupCalls.line_state): every other hears
    [heard]% of us; we hear them well."""

    def __init__(self, peers, heard=10):
        super().__init__(peers)
        self.heard = heard

    def line_state(self, room):
        n = G.LINE_POOR_WINDOWS
        return {"heard_me": {w: [self.heard] * n for w in self.peers},
                "hear_them": {w: [95] * n for w in self.peers},
                "reporting": list(self.peers), "awaited": [], "lost": [],
                "me": "alice"}


class TestAHeldRepairIsSaid:
    """A repair due while the budget (MAX_REOPENS in REOPEN_WINDOW,
    REOPEN_GAP apart) was spent left no line at all, so a report could not
    tell it from none being due (evening test, 2026-12-16). One line now
    says so, with why and the seconds until a rebuild may start -- once
    while it lasts."""

    @staticmethod
    def _lines(event):
        return [e["fields"] for e in TRACE.events() if e["event"] == event]

    def test_a_silence_held_back_is_said_once_with_the_wait(self, monkeypatch):
        TRACE.clear()
        clock = [T0]
        monkeypatch.setattr(G.time, "monotonic", lambda: clock[0])
        calls, m = _Calls(["bob", "carol"]), _Media()
        b = _bridge(calls, m)
        b._reopen_times = [T0 - 200.0, T0 - 100.0]          # both spent
        b._reopened_at = T0 - 100.0
        b._watch(m)
        m.heard.update(bob=T0 + 1.0, carol=T0 + 1.5)          # quiet at once
        for t in range(13, 100):
            clock[0] = T0 + t
            b._watch(m)
        # Due from T0+13; the older rebuild leaves the window at T0+100.
        assert self._lines("receive_stalled_held") == [
            {"silent": "2", "poor": "-", "why": "at_once", "wait_s": "87"}]
        assert b._reopens == 0 and not self._lines("line_poor_held")
        clock[0] = T0 + 100
        b._watch(m)
        assert b._reopens == 1
        assert self._lines("receive_stalled")[-1]["why"] == "at_once"
        clock[0] = T0 + 101                                   # held again: said again
        b._watch(m)
        held = self._lines("receive_stalled_held")
        assert len(held) == 2 and held[-1]["wait_s"] == "99"
        TRACE.clear()

    def test_a_bad_line_held_back_is_said_and_again_after_it_mended(self, monkeypatch):
        TRACE.clear()
        clock = [T0]
        monkeypatch.setattr(G.time, "monotonic", lambda: clock[0])
        calls, m = _LineCalls(["bob", "carol"]), _Media()
        b = _bridge(calls, m)
        b._reopen_times = [T0 - 20.0]                          # one, 20 s ago
        b._reopened_at = T0 - 20.0
        for t in range(10):
            clock[0] = T0 + t
            b._watch(m)
        assert self._lines("line_poor_held") == [
            {"silent": "-", "poor": "2", "why": "not_heard", "wait_s": "40"}]
        calls.heard = 95                                       # they hear us again
        clock[0] = T0 + 10
        b._watch(m)
        calls.heard = 10                                       # and then not
        clock[0] = T0 + 11
        b._watch(m)
        held = self._lines("line_poor_held")
        assert len(held) == 2 and held[-1]["wait_s"] == "29"
        assert b._reopens == 0 and not self._lines("receive_stalled_held")
        TRACE.clear()

    def test_nothing_is_said_when_the_repair_may_start(self, monkeypatch):
        TRACE.clear()
        monkeypatch.setattr(G.time, "monotonic", lambda: T0)
        calls, m = _LineCalls(["bob", "carol"]), _Media()
        b = _bridge(calls, m)
        b._watch(m)
        assert b._reopens == 1
        assert self._lines("line_poor")[-1]["why"] == "not_heard"
        assert not self._lines("line_poor_held")
        TRACE.clear()
