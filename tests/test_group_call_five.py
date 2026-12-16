# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group calls of five, the most a call takes (MAX_PARTICIPANTS).

Five-person calls have not been tried on devices (README). These run five
members on the real MLS groups and call keys (test_group_call_admission's
world): every frame is encrypted and opened under the call's real keys,
and every control message travels inside the group. The I2P mesh and the
room are simulated, and frames are one second long (test_group_call_line).

What they check, with five: everyone hears everyone through the 2-minute
key changes; a member removed from the group leaves four who hear each
other at once; and the repairs built after the device test of 2026-12-16
(a member whose app stopped, a pair who cannot hear each other) work as
they do with three.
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
from android_bridge.trace import TRACE                                   # noqa: E402

import test_group_call_admission as A                                    # noqa: E402
import test_group_call_line as L                                         # noqa: E402
from test_group_call_admission import ROOM                               # noqa: E402

WINDOW = int(GC.LINE_GAP)


@pytest.fixture(autouse=True)
def _one_second_frames(monkeypatch):
    """Frames one second long: a window of LINE_GAP holds LINE_GAP frames."""
    monkeypatch.setattr(GC, "FRAME_MS", 1000)
    monkeypatch.setattr(GC, "LINE_FRAME_MS", GC.LINE_FRAME_MS + (1000,))


def _five():
    w, members = A._world(5)
    assert len(members) == GC.MAX_PARTICIPANTS == 5
    a = members[0]
    A._found(w, a, members[1:])
    p = A.Phones(w).equip()
    p.verify(a, *members[1:])
    for m in members:
        m.calls._frame_ms = 1000
    a.calls.start(ROOM)
    for m in members[1:]:
        m.calls.join(ROOM)
    p.tick(*members)
    for m in members:
        assert A._remote(m) == A._others(m, *members)
    return w, p, members


def _counts(p, members):
    """(receiver, sender) -> frames of sender's heard by receiver so far."""
    got = {}
    for r in members:
        for who, _frame in p.heard.get(r.jid, []):
            got[(r.jid, who)] = got.get((r.jid, who), 0) + 1
    return got


def _all_heard(p, members, before, seconds):
    """Each of [members] heard every other one's [seconds] frames, all."""
    after = _counts(p, members)
    for r in members:
        for s in members:
            if r is not s:
                key = (r.jid, s.jid)
                assert after.get(key, 0) - before.get(key, 0) == seconds, key


def _lines(event):
    return [e["fields"] for e in TRACE.events()
            if e["component"] == "group_call" and e["event"] == event]


def test_five_hear_each_other_through_two_key_changes():
    """Twenty one-way paths, every frame of four and a half minutes, through
    the starter's two 120 s self-updates: none refused, none lost."""
    TRACE.clear()
    _w, p, ms = _five()
    before = _counts(p, ms)
    seconds = 2 * int(GC.GroupCalls.REKEY_SECONDS) + 30
    L._run(p, seconds, ms)
    _all_heard(p, ms, before, seconds)
    assert [f["kind"] for f in _lines("call_keys_changed")] == ["routine"] * 10
    assert [f["why"] for f in _lines("call_sending_moved")] == ["on_time"] * 10
    TRACE.clear()


def test_a_member_removed_from_the_group_leaves_four_who_hear_each_other():
    """A removal is a strict key change: the four left move to the new keys
    at once and go on hearing each other; the one removed hears nothing."""
    TRACE.clear()
    _w, p, ms = _five()
    a, erin = ms[0], ms[4]
    four = ms[:4]
    L._run(p, 5, ms)
    a.groups.remove(ROOM, erin.jid)
    for m in four:
        assert A._remote(m) == A._others(m, *four)
    assert {f["kind"] for f in _lines("call_keys_changed")} == {"strict"}
    before = _counts(p, ms)
    L._run(p, 10, ms)
    _all_heard(p, four, before, 10)
    after = _counts(p, ms)
    for m in four:
        key = (erin.jid, m.jid)
        assert after.get(key, 0) == before.get(key, 0), "the removed member heard the call"
    TRACE.clear()


def test_one_of_five_whose_app_stops_is_taken_out_and_four_go_on():
    """The first call of 2026-12-16, with five: one app stops without a
    "leave". The four take it out once it has been lost for
    RECONNECT_GRACE, and their call goes on."""
    TRACE.clear()
    _w, p, ms = _five()
    L._run(p, 2 * WINDOW + 1, ms)              # everyone has reported
    four = ms[:4]
    L._run(p, L.GONE + 2, four)                 # the fifth app has stopped
    for m in four:
        assert m.calls.active() == ROOM
        assert A._remote(m) == A._others(m, *four)
    assert len([f for f in _lines("participant_removed")
                if f.get("reason") == "gone"]) == 4
    before = _counts(p, four)
    L._run(p, 2 * WINDOW, four)
    _all_heard(p, four, before, 2 * WINDOW)
    TRACE.clear()


def test_a_broken_pair_among_five_is_repaired_by_one_side_first():
    """The second call of 2026-12-16, with five: two who cannot hear each
    other while everyone else is fine. One of the two repairs; nobody else
    spends a rebuild."""
    _w, p, ms = _five()
    a, b, c, d, e = ms                          # alice < bob < ... < erin
    lossy = L.Lossy(p)
    lossy.set(b, d, 0.0)
    lossy.set(d, b, 0.0)
    L._run(p, 2 * WINDOW + 1, ms)
    assert L._bridge(b).line_due(ROOM) == (1, "poor_pair")
    for m in (a, c, d, e):
        assert L._bridge(m).line_due(ROOM) == (0, ""), m.jid
