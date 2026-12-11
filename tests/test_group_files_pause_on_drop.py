# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group files wait while the connection is down (2026-12-11).

Phone log, 2026-12-10: a group file was going out when the stream dropped,
and for the next 20 s the log showed `group_send_failed` every 2.2 s. Each
second the file offered its next piece (SecureGroups.send_bulk); the room
pacer took it, tried the dead stream at its slow rate, failed, emptied its
queue and reported the room. The transfer had already counted the piece as
sent, so each one was also lost to the receivers until they asked again.

Now a dropped stream marks the secure groups as syncing (OtrApp.forget_rooms;
the rejoin after a reconnect already did): `send_bulk` answers "not now" and
the file waits on the same piece, and a typed message is held. When the room
is joined again and its history applied, both carry on.

The suite's rooms send at once (pacing off); here the sender's pacer is
paced, with its timers run by hand, because the failure only exists when a
piece is accepted now and sent later.
"""
import hashlib
import os
import pathlib
import shutil
import sys
import tempfile
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

core = pytest.importorskip("otrv4_core")
if not hasattr(core, "RustMlsClient"):
    pytest.skip("this core has no MLS", allow_module_level=True)

from android_bridge import group_files as G  # noqa: E402
from android_bridge.app_rooms import RoomChatMixin  # noqa: E402
from android_bridge.events import ErrorOccurred  # noqa: E402
from android_bridge.groups import RoomPacer, SecureGroups  # noqa: E402

import test_secure_groups as T  # noqa: E402

ROOM = T.ROOM


@pytest.fixture
def tmp_path():
    d = tempfile.mkdtemp()
    yield pathlib.Path(d)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture(autouse=True)
def _private_dirs(tmp_path, monkeypatch):
    monkeypatch.setenv("OTRV4PLUS_FILE_DIR", str(tmp_path / "received"))
    monkeypatch.setattr(SecureGroups, "SYNC_SETTLE_SECONDS", 0.0)
    yield


class Timers:
    """The pacer's timers, run by hand against the test's clock."""

    def __init__(self, now):
        self.now, self.due = now, []

    def schedule(self, delay, fn):
        self.due.append((self.now[0] + delay, fn))

    def run(self):
        while True:
            ready = [t for t in self.due if t[0] <= self.now[0]]
            if not ready:
                return
            for t in ready:
                self.due.remove(t)
                t[1]()


class Link:
    """The sender's stream: delivers to the room while up; raises like the
    transport once it is gone."""

    def __init__(self, world, jid):
        self.world, self.jid, self.up = world, jid, True
        self.into_the_dead_stream = 0

    def send(self, room, body):
        if not self.up:
            self.into_the_dead_stream += 1
            raise ConnectionError("the stream is gone")
        self.world.room.post(self.jid, body)


def sharing(tmp_path, chunks=8):
    """Alice sends Bob a file over a paced room; Bob has accepted it."""
    w, (a, b) = T._group(2)
    now = [1000.0]
    timers = Timers(now)
    for m in (a, b):
        m.files = G.GroupFiles(m.groups, emit=m.events.append,
                               clock=lambda: now[0], schedule=lambda d, f: None)
    for x in (a, b):
        for y in (a, b):
            if x is not y:
                x.groups._bound.setdefault(ROOM, {})[y.jid] = (
                    y.groups.own_fingerprint(ROOM), True)
    link = Link(w, a.jid)
    a.groups._pacer = RoomPacer(
        link.send, send_volatile=link.send, burst=3, interval=0.5,
        slow_burst=3, slow_interval=2.2,
        on_error=lambda room: a.events.append(
            ErrorOccurred(peer=room, code="group_send_failed")),
        clock=lambda: now[0], schedule=timers.schedule)
    path = tmp_path / "photo.bin"
    path.write_bytes(os.urandom(chunks * G.CHUNK))
    assert a.files.send(ROOM, str(path)) == "started"
    timers.run()
    offer = [e for e in b.events if getattr(e, "state", "") == "offered"][-1]
    tid = offer.transfer_id
    assert b.files.accept(tid)
    out = a.files._out[tid]

    def step(n=1, seconds=1.0):
        for _ in range(n):
            now[0] += seconds
            timers.run()
            a.files.tick()
            b.files.tick()
            timers.run()
    return a, b, link, out, tid, step, now, path


def send_failures(member):
    return [e for e in member.events
            if isinstance(e, ErrorOccurred) and e.code == "group_send_failed"]


def drop(member):
    """What the controller does when the stream ends (OtrApp.forget_rooms),
    on the parts of the app it touches."""
    app = types.SimpleNamespace(_rooms=set(), _handshake_seen=set(),
                                groups=member.groups, _group_calls=None)
    RoomChatMixin.forget_rooms(app)


def rejoin(member):
    """What the reconnect does for each secure room (ConnectionRooms)."""
    member.groups.mark_syncing()
    member.groups.on_room_rejoined(ROOM)


def received(member, tid):
    return [r for r in member.files.transfers() if r["id"] == tid][0]


class TestTheFileWaitsWhileTheStreamIsDown:

    def test_no_piece_goes_into_the_dead_stream_and_none_is_lost(self, tmp_path):
        a, b, link, out, tid, step, now, path = sharing(tmp_path)
        step(2)
        assert 0 < out.next_index < out.chunks, "the drop is mid-file"
        link.up = False
        drop(a)
        at_drop, failed_before = out.next_index, len(send_failures(a))
        step(30)
        # What the pacer still held when it dropped fails once, and that
        # is all: the file offers nothing more until the room is back.
        assert len(send_failures(a)) - failed_before <= 1
        assert link.into_the_dead_stream <= 1
        assert out.next_index == at_drop, "no piece counted as sent while down"
        assert a.groups.is_syncing(ROOM)

    def test_it_carries_on_when_the_room_is_back(self, tmp_path):
        a, b, link, out, tid, step, now, path = sharing(tmp_path)
        step(2)
        link.up = False
        drop(a)
        step(30)
        link.up = True
        rejoin(a)
        step(60)
        now[0] += G.STALL_SECONDS + 1              # what died with the stream
        step(60)
        row = received(b, tid)
        assert row["state"] == "received"
        assert hashlib.sha256(pathlib.Path(row["path"]).read_bytes()).digest() == \
            hashlib.sha256(path.read_bytes()).digest()
        assert not a.groups.is_syncing(ROOM)

    def test_a_message_typed_meanwhile_is_held_then_sent(self, tmp_path):
        a, b, link, out, tid, step, now, path = sharing(tmp_path)
        link.up = False
        drop(a)
        failed_before = len(send_failures(a))
        assert a.groups.send(ROOM, "typed while offline") == "held"
        step(5)
        assert len(send_failures(a)) - failed_before <= 1
        link.up = True
        rejoin(a)
        step(5)
        assert ("alice@x.i2p", "typed while offline", True) in b.texts()

    def test_without_the_mark_the_dead_stream_is_fed(self, tmp_path):
        """The 2026-12-10 behaviour, kept as the reason for the mark: the
        drop without it, and the file keeps feeding the dead stream, every
        piece failing and every piece lost."""
        a, b, link, out, tid, step, now, path = sharing(tmp_path)
        step(2)
        link.up = False
        at_drop, failed_before = out.next_index, len(send_failures(a))
        step(30)
        assert len(send_failures(a)) - failed_before >= 5
        assert out.next_index > at_drop
