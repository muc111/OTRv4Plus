# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group calls: a bad line is found and the side that failed repairs it
(device report, 2026-12-12).

Two phones in an MLS+ group call. One phone's I2P router was failing. The
other phone heard it not at all for 3.5 minutes, then about one frame in
eight; it heard the healthy phone one frame in five, then nothing. Each
phone saw only what reached it: the watchdog reacted to total silence only,
never to a line that delivered a fifth of the audio, and in a call of two a
phone cannot tell whose side failed, so the healthy phone spent both its
rebuilds on the other's problem.

Now every LINE_GAP each participant reports, inside the group, how many
frames of each other participant reached it (GroupCalls, "line"), and the
bridge repairs the side that failed (GroupCallBridge.line_due). These run on
the real MLS groups and call keys (test_group_call_admission's world), with
frames one second long so a window holds ten.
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
from android_bridge.trace import TRACE                                   # noqa: E402

import test_group_call_admission as A                                    # noqa: E402
from test_group_call_admission import ROOM                               # noqa: E402

WINDOW = int(GC.LINE_GAP)


@pytest.fixture(autouse=True)
def _one_second_frames(monkeypatch):
    """Frames one second long: a window of LINE_GAP holds LINE_GAP frames."""
    monkeypatch.setattr(GC, "FRAME_MS", 1000)
    monkeypatch.setattr(GC, "LINE_FRAME_MS", GC.LINE_FRAME_MS + (1000,))


class Lossy:
    """The mesh, with a share of one direction's frames lost on the way."""

    def __init__(self, p):
        self.p, self.keep = p, {}
        self.count = {}
        self.owner = {"dest-" + m.jid: m.jid for m in p.w.members.values()}
        send = p.mesh.send

        def lossy(frm, dest, packet):
            key = (frm, self.owner.get(dest))
            keep = self.keep.get(key, 1.0)
            n = self.count[key] = self.count.get(key, 0) + 1
            # Deterministic: keep frame n when it crosses the next keep step.
            if int(n * keep) == int((n - 1) * keep):
                return
            send(frm, dest, packet)

        p.mesh.send = lossy

    def set(self, frm, to, keep):
        self.keep[(frm.jid, to.jid)] = keep


def _two():
    w, (a, b) = A._world(2)
    A._found(w, a, [b])
    p = A.Phones(w).equip()
    p.verify(a, b)
    for m in (a, b):
        m.calls._frame_ms = 1000
    a.calls.start(ROOM)
    b.calls.join(ROOM)
    p.tick(a, b)
    assert A._remote(a) == [b.jid] and A._remote(b) == [a.jid]
    return w, p, a, b


def _run(p, seconds, talking, ticking=None):
    """[seconds] of call: each in [talking] sends one frame a second, each in
    [ticking] (default: talking) ticks."""
    for _ in range(seconds):
        p.clock.advance(1)
        for m in talking:
            m.calls.send_audio(b"\x01\x02" * 80)
        for m in (ticking if ticking is not None else talking):
            m.calls.tick()


def _bridge(m):
    """The repair logic of [m]'s app, on [m]'s real GroupCalls."""
    b = G.GroupCallBridge.__new__(G.GroupCallBridge)
    b.calls = m.calls
    b._reset_watch()
    return b


# -- the reports ------------------------------------------------------------------

def test_a_good_line_is_reported_good_both_ways():
    _w, p, a, b = _two()
    _run(p, 3 * WINDOW + 1, (a, b))
    for me, other in ((a, b), (b, a)):
        state = me.calls.line_state(ROOM)
        assert state["hear_them"][other.jid][-1] >= GC.GOOD_PCT
        assert state["heard_me"][other.jid][-1] >= GC.GOOD_PCT
        assert state["reporting"] == [other.jid] and state["lost"] == []
        assert _bridge(me).line_due(ROOM) == (0, "")


def test_a_fifth_of_the_frames_is_a_poor_line_not_a_silent_one():
    """The first 40 s of the device report: one frame in five arrived. The
    silence watchdog never saw it; the line reports do."""
    _w, p, a, b = _two()
    Lossy(p).set(a, b, 0.2)
    _run(p, 3 * WINDOW + 1, (a, b))
    assert b.calls.line_state(ROOM)["hear_them"][a.jid][-1] <= 25
    # a learns it from b's reports: it is not heard.
    assert a.calls.line_state(ROOM)["heard_me"][b.jid][-1] <= 25
    assert _bridge(a).line_due(ROOM) == (1, "not_heard")


def test_the_side_that_is_not_heard_repairs_first():
    """b hears nothing of a; a hears b well. a's sending side (or b's
    receiving side) failed: a is told by b's reports and repairs at once; b
    waits, giving a's repair its chance, then repairs its own side."""
    _w, p, a, b = _two()
    Lossy(p).set(a, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b))
    assert _bridge(a).line_due(ROOM) == (1, "not_heard")
    assert _bridge(b).line_due(ROOM) == (0, "")          # b holds: a hears b well
    _run(p, 2 * WINDOW, (a, b))
    assert _bridge(b).line_due(ROOM) == (1, "poor_rx")   # a's turn did not help


def test_both_ways_poor_repairs_without_waiting():
    _w, p, a, b = _two()
    lossy = Lossy(p)
    lossy.set(a, b, 0.2)
    lossy.set(b, a, 0.2)
    _run(p, 2 * WINDOW + 1, (a, b))
    for me in (a, b):
        assert _bridge(me).line_due(ROOM)[0] == 1


def test_a_participant_off_the_server_is_theirs_and_spends_nothing():
    """The device report's healthy phone: the other one's stream was dead
    (no reports) and its audio stopped. That is lost, not ours to rebuild."""
    w, p, a, b = _two()
    _run(p, 2 * WINDOW + 1, (a, b))
    # b loses its connection: nothing of b reaches the room or the mesh.
    post = w.room.post
    w.room.post = lambda sender, body: None if sender == b.jid else post(sender, body)
    Lossy(p).set(b, a, 0.0)
    _run(p, int(GC.LINE_STALE) + WINDOW, (a, b))
    assert a.calls.line_state(ROOM)["lost"] == [b.jid]
    bridge = _bridge(a)

    class _Silent:
        def last_heard(self, who):
            return 1.0          # long ago

    # The watchdog first gives everyone its start grace, then would count a
    # silent participant: a lost one is not counted at all.
    assert bridge.rebuild_due(ROOM, _Silent(), 10_000.0) == (0, "")
    later = 10_000.0 + G.RX_START_GRACE + 1
    assert bridge.rebuild_due(ROOM, _Silent(), later) == (0, "")
    assert bridge.line_due(ROOM) == (0, "")
    # The same silence from a participant who is not lost is still ours.
    a.calls._calls[ROOM].line_at.clear()                 # as if b never reported
    assert bridge.rebuild_due(ROOM, _Silent(), later + 1) == (1, "all_silent")


def test_a_participant_that_never_reports_is_treated_as_before():
    """An older client sends no line reports: not 'lost', and our own
    reception alone decides, without the wait for the other side."""
    _w, p, a, b = _two()
    b.calls._send_line = lambda *_a, **_k: None          # b reports nothing
    Lossy(p).set(b, a, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b))
    state = a.calls.line_state(ROOM)
    assert state["reporting"] == [] and state["lost"] == []
    assert _bridge(a).line_due(ROOM) == (1, "poor_rx")


# -- a participant whose app stopped (device test, 2026-12-16) --------------------

GONE = int(GC.LINE_STALE + GC.RECONNECT_GRACE)


def _three():
    w, (a, b, c) = A._world(3)
    A._found(w, a, [b, c])
    p = A.Phones(w).equip()
    p.verify(a, b, c)
    for m in (a, b, c):
        m.calls._frame_ms = 1000
    a.calls.start(ROOM)
    b.calls.join(ROOM)
    c.calls.join(ROOM)
    p.tick(a, b, c)
    _run(p, 2 * WINDOW + 1, (a, b, c))          # everyone has reported
    for m in (a, b, c):
        assert A._remote(m) == A._others(m, a, b, c)
    return w, p, a, b, c


def _gone_lines():
    return [e["fields"] for e in TRACE.events() if e["event"] == "participant_removed"
            and e["fields"].get("reason") == "gone"]


def test_the_last_one_left_is_not_kept_in_the_call_by_one_whose_app_stopped():
    """The first call of 2026-12-16: the desktop's app stopped mid-call with
    no "leave", the Pixel hung up, and the other phone stayed in the call --
    microphone on, the desktop listed -- until its own connection dropped
    4.5 minutes later. Now the one whose app stopped is taken out once it has
    been lost for RECONNECT_GRACE, and the call ends as when everyone left."""
    TRACE.clear()
    _w, p, a, b, c = _three()                  # c: the desktop
    _run(p, 5, (a, b))                          # c's app has stopped
    b.calls.hangup(ROOM)                        # the Pixel hangs up
    _run(p, GONE - 10, (a,))
    assert A._remote(a) == [c.jid], "still within the grace"
    assert a.calls.line_state(ROOM)["lost"] == [c.jid]
    _run(p, 6, (a,))
    assert A._remote(a) == []
    assert "call_participant_left" in A._changes(a)
    assert len(_gone_lines()) == 1
    _run(p, int(GC.ALL_LEFT_SECONDS) + 1, (a,))
    assert a.calls.active() is None, "the last one stayed in the call"
    assert "call_ended" in A._changes(a)
    TRACE.clear()


def test_one_who_comes_back_is_admitted_again():
    """Taken out, then back (the app had stalled): nobody sends to them any
    more, so they hear nobody, say "here" (PROBE) and are admitted again."""
    _w, p, a, b, c = _three()
    _run(p, GONE + 2, (a, b))                   # c stalls
    assert A._remote(a) == [b.jid] and A._remote(b) == [a.jid]
    _run(p, int(GC.ORPHAN_SILENT + GC.PROBE_GAP) + 2, (a, b, c))
    assert A._remote(a) == [b.jid, c.jid] and A._remote(b) == [a.jid, c.jid]


def test_one_off_the_server_whose_audio_still_arrives_stays():
    """No reports (their stream to the server is down) but their frames
    arrive: they are in the call, as before."""
    w, p, a, b, c = _three()
    post = w.room.post
    w.room.post = lambda sender, body: None if sender == c.jid else post(sender, body)
    _run(p, 2 * GONE, (a, b, c))
    assert A._remote(a) == [b.jid, c.jid]


def test_one_who_never_reports_is_never_taken_out():
    """An older client sends no line reports: silence alone does not take
    them out (the probe and the rebuild handle it, as before)."""
    _w, p, a, b = _two()
    b.calls._send_line = lambda *_a, **_k: None
    _run(p, 2 * GONE, (a,), ticking=(a, b))
    assert A._remote(a) == [b.jid]


def test_our_own_absence_takes_nobody_out():
    """Reports cannot reach us while we are away. b is paused (silent on
    purpose, so the call is not dead), we are away longer than the grace,
    and come back: b is not taken out for the reports we could not get."""
    w, p, a, b = _two()
    b.calls.pause(True)
    _run(p, WINDOW + 1, (a,), ticking=(a, b))
    A._drop(w, a)
    _run(p, GONE + 30, (a,), ticking=(a, b))
    assert A._remote(a) == [b.jid], "taken out while we were away"
    A._back(w, a)
    _run(p, 3, (a,), ticking=(a, b))
    assert A._remote(a) == [b.jid], "taken out for reports we could not get"
    _run(p, GONE, (a,), ticking=(a, b))
    assert A._remote(a) == [b.jid]


# -- what is not judged ------------------------------------------------------------

def test_a_paused_participant_is_not_judged():
    _w, p, a, b = _two()
    b.calls.pause(True)
    _run(p, 2 * WINDOW + 1, (a,), ticking=(a, b))
    assert b.jid not in a.calls.line_state(ROOM)["hear_them"]
    assert _bridge(a).line_due(ROOM) == (0, "")


def test_our_own_pause_is_not_a_line_nobody_hears():
    _w, p, a, b = _two()
    a.calls.pause(True)
    _run(p, 2 * WINDOW + 1, (b,), ticking=(a, b))
    assert a.jid not in [w for w in a.calls.line_state(ROOM)["heard_me"]] or \
        not a.calls.line_state(ROOM)["heard_me"]
    assert _bridge(a).line_due(ROOM) == (0, "")


def test_a_rebuilt_path_is_measured_afresh():
    _w, p, a, b = _two()
    Lossy(p).set(a, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b))
    assert _bridge(a).line_due(ROOM) == (1, "not_heard")
    a.calls.announce(ROOM)            # a rebuilt its destination
    assert a.calls.line_state(ROOM)["heard_me"] == {}
    assert _bridge(a).line_due(ROOM) == (0, "")
    # b's next report covers a window that began before the move: not counted.
    _run(p, WINDOW, (a, b))
    assert a.calls.line_state(ROOM)["heard_me"] == {}


def test_their_new_path_is_measured_afresh_too():
    _w, p, a, b = _two()
    Lossy(p).set(b, a, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b))
    assert a.calls.line_state(ROOM)["hear_them"][b.jid][-1] == 0
    # b rebuilt and says where it is now: a's view of b's line starts again.
    call = a.calls._calls[ROOM]
    a.calls._on_control(ROOM, b.jid, True, GC.json.dumps(
        {"t": "here", "call": call.call_id, "dest": "dest-new-" + b.jid}))
    state = a.calls.line_state(ROOM)
    assert b.jid not in state["hear_them"] and b.jid not in state["heard_me"]


# -- reports that are out of shape ------------------------------------------------

@pytest.mark.parametrize("bad", [
    {"got": "x", "w": 10, "f": 1000},
    {"got": {}, "w": 0, "f": 1000},
    {"got": {}, "w": 1000, "f": 1000},
    {"got": {}, "w": True, "f": 1000},
    {"got": {}, "w": 10, "f": 7},
    {"got": {}, "w": 10, "f": True},
    {"got": {"x": -1}, "w": 10, "f": 1000},
    {"got": {"x": True}, "w": 10, "f": 1000},
    {"got": {"x": 10 ** 9}, "w": 10, "f": 1000},
    {"got": {"x" * 600: 1}, "w": 10, "f": 1000},
    {"got": {str(i): 1 for i in range(GC.MAX_PARTICIPANTS + 1)}, "w": 10, "f": 1000},
])
def test_a_report_out_of_shape_is_refused_whole(bad):
    _w, p, a, b = _two()
    call = a.calls._calls[ROOM]
    msg = dict(bad, t="line", call=call.call_id)
    a.calls._on_control(ROOM, b.jid, True, GC.json.dumps(msg))
    assert b.jid not in call.line_at


def test_a_report_from_someone_not_verified_is_ignored():
    _w, p, a, b = _two()
    call = a.calls._calls[ROOM]
    msg = {"t": "line", "call": call.call_id, "w": 10, "f": 1000, "got": {a.jid: 0}}
    a.calls._on_control(ROOM, b.jid, False, GC.json.dumps(msg))
    assert b.jid not in call.line_at and not call.heard_me


def test_a_report_too_long_to_send_is_not_sent():
    _w, p, a, b = _two()
    sent = []
    a.calls._control = lambda room, msg: sent.append(msg)
    a.calls._send_line(ROOM, {"t": "line", "call": "0" * 32, "w": 10, "f": 1000,
                              "got": {"x" * 3000: 1}}, "tag")
    assert sent == []


# -- the budget and the report -----------------------------------------------------

def test_rebuilds_are_spread_over_the_call_not_spent_at_its_start():
    bridge = G.GroupCallBridge.__new__(G.GroupCallBridge)
    bridge._reset_watch()
    t = 1000.0
    used = []
    for second in range(0, 1200, 5):
        now = t + second
        if bridge._budget(now):
            used.append(second)
            bridge._reopened_at = now
            bridge._reopen_times.append(now)
    # Never more than MAX_REOPENS in any REOPEN_WINDOW, never closer than
    # REOPEN_GAP -- and not over after the first two either.
    for i, s in enumerate(used):
        assert len([u for u in used if s <= u < s + G.REOPEN_WINDOW]) <= G.MAX_REOPENS
        if i:
            assert s - used[i - 1] >= G.REOPEN_GAP
    assert len(used) > G.MAX_REOPENS


def test_the_diagnostics_name_no_one():
    TRACE.clear()
    _w, p, a, b = _two()
    Lossy(p).set(a, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b))
    summary = a.calls.line_summary(ROOM)
    assert summary["line_tx"] == 0 and summary["line_rx"] >= GC.GOOD_PCT
    assert set(summary) == {"line_rx", "line_tx", "line_lost"}
    for e in TRACE.events():
        if e.get("component") == "group_call":
            for value in (e.get("fields") or {}).values():
                assert a.jid not in str(value) and b.jid not in str(value)


# -- the screens (C4: say who cannot hear whom, and that it is repaired) -------------

def _status(m):
    bridge = _bridge(m)
    bridge._media = None
    return bridge, bridge.status(ROOM)


def test_the_status_says_who_cannot_hear_whom():
    _w, p, a, b = _two()
    Lossy(p).set(a, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b))
    _bridge_a, sa = _status(a)
    _bridge_b, sb = _status(b)
    assert sa["not_heard_by"] == [b.jid] and sa["hard_to_hear"] == []
    assert sb["hard_to_hear"] == [a.jid] and sb["not_heard_by"] == []
    assert sa["connection_lost"] == [] and sa["repairing"] is False


def test_the_status_says_a_repair_is_under_way():
    _w, p, a, b = _two()
    bridge, _s = _status(a)
    bridge._reopening = True
    assert bridge.status(ROOM)["repairing"] is True


def test_the_status_of_a_good_line_or_no_call_is_quiet():
    _w, p, a, b = _two()
    _run(p, 2 * WINDOW + 1, (a, b))
    _bridge_a, s = _status(a)
    assert (s["not_heard_by"], s["hard_to_hear"], s["connection_lost"], s["repairing"]) == \
        ([], [], [], False)
    a.calls.hangup(ROOM)
    _bridge_a, s = _status(a)
    assert (s["not_heard_by"], s["hard_to_hear"], s["connection_lost"]) == ([], [], [])


def test_both_apps_read_the_line_and_show_it():
    root = os.path.dirname(HERE)

    def read(*parts):
        with open(os.path.join(root, *parts), encoding="utf-8") as f:
            return f.read()

    kt = ("android", "app", "src", "main", "java", "org", "otrv4plus", "android")
    desk = ("desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop")
    for source in (read(*kt, "bridge", "ChaquopyGroups.kt"),
                   read(*desk, "engine", "DesktopCore.kt")):
        for key in ("not_heard_by", "hard_to_hear", "connection_lost", "repairing"):
            assert '"%s"' % key in source, key
    for screen in (read(*kt, "ui", "ConversationGroupUi.kt"), read(*desk, "ui", "GroupPane.kt")):
        assert "callLineText(" in screen


# -- a broken pair (device test, 2026-12-16) ----------------------------------------

def _moved(p, m):
    """[m]'s media session was rebuilt: a new destination, announced."""
    dest = "dest-new-" + m.jid
    p.mesh.calls[dest] = m.calls
    m.calls._local_destination = lambda: dest
    m.calls.announce(ROOM)


def test_two_who_cannot_hear_each_other_are_repaired_one_side_first():
    """The second call of 2026-12-16: the Pixel heard none of the desktop,
    the desktop little and then none of the Pixel, for 100 s; both heard the
    other phone well, and it them. Neither old rule fired (not everyone
    hears us poorly; we do not hear everyone poorly). Now the side whose
    identity sorts first repairs; the other waits."""
    _w, p, a, b, c = _three()                   # alice < bob < carol
    lossy = Lossy(p)
    lossy.set(b, c, 0.0)
    lossy.set(c, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b, c))
    assert _bridge(b).line_due(ROOM) == (1, "poor_pair")
    assert _bridge(c).line_due(ROOM) == (0, ""), "both sides at once"
    assert _bridge(a).line_due(ROOM) == (0, ""), "a's lines are fine"


def test_the_other_side_repairs_if_the_first_ones_repair_did_not_help():
    _w, p, a, b, c = _three()
    lossy = Lossy(p)
    lossy.set(b, c, 0.0)
    lossy.set(c, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b, c))
    _moved(p, b)                                # b repairs: no better
    lossy.owner["dest-new-" + b.jid] = b.jid    # the new path fails the same way
    _run(p, 3 * WINDOW, (a, b, c))
    assert _bridge(c).line_due(ROOM) == (0, ""), "c gives b's repair its chance"
    _run(p, 2 * WINDOW, (a, b, c))
    assert _bridge(c).line_due(ROOM) == (1, "poor_pair")


def test_nobody_else_repairs_once_the_first_repair_mended_the_pair():
    _w, p, a, b, c = _three()
    lossy = Lossy(p)
    lossy.set(b, c, 0.0)
    lossy.set(c, b, 0.0)
    _run(p, 2 * WINDOW + 1, (a, b, c))
    _moved(p, b)
    lossy.set(b, c, 1.0)                        # the new path carries both ways
    lossy.set(c, b, 1.0)
    _run(p, 6 * WINDOW, (a, b, c))
    for m in (a, b, c):
        assert _bridge(m).line_due(ROOM) == (0, "")
    assert c.calls.line_state(ROOM)["hear_them"][b.jid][-1] >= GC.GOOD_PCT


def test_a_pair_poor_one_way_only_is_left_as_before():
    _w, p, a, b, c = _three()
    Lossy(p).set(b, c, 0.0)                     # c does not hear b; b hears c
    _run(p, 4 * WINDOW + 1, (a, b, c))
    for m in (a, b, c):
        assert _bridge(m).line_due(ROOM) == (0, "")


def test_a_pair_repair_is_reported_as_a_poor_line():
    import threading
    TRACE.clear()
    _w, p, a, b, c = _three()
    br = _bridge(b)
    br._lock, br._loop, br._media = threading.Lock(), None, None
    br._rebuild(object(), ROOM, stalled=1, why="poor_pair")
    lines = [e["fields"] for e in TRACE.events() if e["event"] == "line_poor"]
    assert lines and lines[-1]["why"] == "poor_pair" and lines[-1]["poor"] == "1"
    assert br._reopens == 1, "one of the same MAX_REOPENS"
    TRACE.clear()


# -- one bad line, one rebuild (device test, 2026-12-16 evening) --------------------

def _late_third(*losses):
    """a starts, b joins, and each line in [losses] ((from, to, keep), by
    letter) loses frames from the start; c joins 15 s in. At 20 s a and b
    hold two reports of each other, and c has made none yet."""
    w, (a, b, c) = A._world(3)
    A._found(w, a, [b, c])
    p = A.Phones(w).equip()
    p.verify(a, b, c)
    for m in (a, b, c):
        m.calls._frame_ms = 1000
    who = {"a": a, "b": b, "c": c}
    lossy = Lossy(p)
    for frm, to, keep in losses:
        lossy.set(who[frm], who[to], keep)
    a.calls.start(ROOM)
    b.calls.join(ROOM)
    p.tick(a, b)
    _run(p, 2 * WINDOW - 5, (a, b))
    c.calls.join(ROOM)
    p.tick(a, b, c)
    _run(p, 5, (a, b, c))
    return w, p, a, b, c


def test_one_bad_line_at_the_start_is_rebuilt_from_one_end_only():
    """The evening call of 2026-12-16: from the start the desktop and the
    Android 15 phone could not hear each other. The Pixel had joined 10 s
    before, and no report of its counted yet, so each end's only reporter
    was the other end: both rebuilt ("not_heard"), and the second rebuild
    cut its good line to the Pixel for about 30 s. Now one report is one
    line, a broken pair: the end whose identity sorts first goes first."""
    _w, _p, a, b, c = _late_third(("a", "b", 0.2), ("b", "a", 0.0))
    for me in (a, b):
        state = me.calls.line_state(ROOM)
        assert state["awaited"] == [c.jid] and c.jid not in state["reporting"]
    assert _bridge(a).line_due(ROOM) == (1, "poor_pair")
    assert _bridge(b).line_due(ROOM) == (0, ""), "both ends at once"
    assert _bridge(c).line_due(ROOM) == (0, "")


def test_not_heard_by_both_others_waits_for_the_second_report():
    """Our sending side failed: neither b nor c hears a. One report says so
    first; a rebuilds once c's reports say so too."""
    _w, p, a, b, c = _late_third(("a", "b", 0.0), ("a", "c", 0.0))
    assert _bridge(a).line_due(ROOM) == (0, "")
    _run(p, 2 * WINDOW, (a, b, c))
    assert _bridge(a).line_due(ROOM) == (2, "not_heard")


def test_one_who_never_reports_does_not_hold_the_rule_back():
    """An older client in the call sends no reports: once its first could
    have come (LINE_STALE), the one report there is decides, as before."""
    w, (a, b, c) = A._world(3)
    A._found(w, a, [b, c])
    p = A.Phones(w).equip()
    p.verify(a, b, c)
    for m in (a, b, c):
        m.calls._frame_ms = 1000
    c.calls._send_line = lambda *_a, **_k: None          # c reports nothing
    Lossy(p).set(a, b, 0.0)
    a.calls.start(ROOM)
    b.calls.join(ROOM)
    c.calls.join(ROOM)
    p.tick(a, b, c)
    _run(p, 2 * WINDOW + 1, (a, b, c))
    assert a.calls.line_state(ROOM)["awaited"] == [c.jid]
    assert _bridge(a).line_due(ROOM) == (0, "")
    _run(p, int(GC.LINE_STALE), (a, b, c))
    state = a.calls.line_state(ROOM)
    assert state["awaited"] == [] and state["reporting"] == [b.jid]
    assert _bridge(a).line_due(ROOM) == (1, "not_heard")


# -- a rebuild keeps the old path a while (device test, 2026-12-16 evening) ------

def _sent(p):
    """Every (sender, destination, packet) the mesh is asked to carry, from
    now on."""
    log = []
    send = p.mesh.send

    def logged(frm, dest, packet):
        log.append((frm, dest, bytes(packet)))
        send(frm, dest, packet)

    p.mesh.send = logged
    return log


def test_one_who_moved_is_sent_to_at_both_destinations_for_a_while():
    """b rebuilt. b keeps the session it moved from KEEP_OLD_SECONDS
    (otrv4plus_groupcall), so a sends each frame there as well as to the
    new one -- the same sealed packet -- and then to the new one only."""
    _w, p, a, b, c = _three()
    _moved(p, b)
    old, new = "dest-" + b.jid, "dest-new-" + b.jid
    assert a.calls._calls[ROOM].peers[b.jid] == new
    log = _sent(p)
    assert a.calls.send_audio(b"\x01\x02" * 80) == 2, "two participants"
    mine = {dest: packet for frm, dest, packet in log if frm == a.jid}
    assert sorted(mine) == sorted([old, new, "dest-" + c.jid])
    assert mine[old] == mine[new], "sealed once"
    p.clock.advance(GC.KEEP_OLD_SECONDS)
    del log[:]
    a.calls.send_audio(b"\x01\x02" * 80)
    assert sorted(d for f, d, _p in log if f == a.jid) == sorted([new, "dest-" + c.jid])


def test_a_line_that_worked_keeps_working_while_the_new_destination_is_not_reached():
    """The evening call: after the Android 15 phone rebuilt, the Pixel had
    its new destination within 8 s but reached it only about 30 s later,
    and heard nothing of it, nor it of the Pixel, all that time. The old
    path still worked: now it carries the line until the new one does."""
    _w, p, a, b, c = _three()
    _moved(p, b)
    new = "dest-new-" + b.jid
    found = []
    send = p.mesh.send
    p.mesh.send = lambda frm, dest, packet: (
        None if dest == new and frm == a.jid and not found else send(frm, dest, packet))
    _run(p, 3 * WINDOW + 1, (a, b, c))          # 31 s: a reaches b by the old path only
    assert b.calls.line_state(ROOM)["hear_them"][a.jid][-1] >= GC.GOOD_PCT
    assert a.calls.line_state(ROOM)["heard_me"][b.jid][-1] >= GC.GOOD_PCT
    for m in (a, b, c):
        assert _bridge(m).line_due(ROOM) == (0, "")
    found.append(True)                          # the new destination is reached
    del p.mesh.calls["dest-" + b.jid]           # and b closes the old session
    _run(p, 3 * WINDOW, (a, b, c))
    assert b.calls.line_state(ROOM)["hear_them"][a.jid][-1] >= GC.GOOD_PCT


def test_a_frame_that_comes_both_ways_counts_once():
    """Both of b's paths work: b takes a's frame once (the second copy is
    refused by the call's replay window), so its report on a stays true."""
    _w, p, a, b, c = _three()
    _moved(p, b)
    call = b.calls._calls[ROOM]
    before = call.got.get(a.jid, 0)
    a.calls.send_audio(b"\x01\x02" * 80)
    assert call.got.get(a.jid, 0) == before + 1


def test_nothing_goes_to_the_old_destination_of_one_who_left():
    _w, p, a, b, c = _three()
    _moved(p, b)
    b.calls.hangup(ROOM)
    log = _sent(p)
    a.calls.send_audio(b"\x01\x02" * 80)
    assert [d for f, d, _p in log if f == a.jid] == ["dest-" + c.jid]
    assert a.calls._calls[ROOM].kept == {}


# -- the report says who moved (device test, 2026-12-16 evening) --------------------

def test_a_member_who_moved_is_reported_by_alias_and_never_the_destination():
    """The evening report could show that the Pixel had the other phone's new
    destination only by its line view starting again. Now one line says it:
    the member (an alias), the call, and whether the old destination is
    kept. Being admitted is not a move."""
    TRACE.clear()
    _w, p, a, b, c = _three()
    assert not [e for e in TRACE.events() if e["event"] == "participant_moved"]
    _moved(p, b)
    moved = [e["fields"] for e in TRACE.events() if e["event"] == "participant_moved"]
    assert len(moved) == 2, "a and c each saw b move, once"
    for fields in moved:
        assert set(fields) == {"jid", "kept", "call"} and fields["kept"] == "true"
        assert b.jid not in fields["jid"]
    b.calls.announce(ROOM)                      # the same destination again
    assert len([e for e in TRACE.events() if e["event"] == "participant_moved"]) == 2
    TRACE.clear()
