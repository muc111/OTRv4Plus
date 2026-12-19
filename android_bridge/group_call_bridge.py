# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group voice calls in the app: `GroupCalls` (keys, who is in) plus the
media side the terminal client uses (`otrv4plus_groupcall.GroupCallMedia`:
one I2P datagram session, AAudio, the core's Opus), bound the same way the
app's 1:1 calls bind it (`voice.CallBridge`: SAM helpers, Android codec,
AAudio only).

Owner design (2026-10-10): once a group is verified, pressing Call rings it
and every verified member's app joins by itself; each can pause (stop
sending, keep hearing) or hang up. Joining by itself opens the microphone,
so it happens only when the user has granted the microphone to the app
(`auto_join` is set by the app from the permission); otherwise the ring is
shown with a Join button that asks for it first.

`GroupCalls` is built when the groups open (not on first use), so a ring that
arrives before anyone pressed anything is not lost.
"""
from __future__ import annotations

import asyncio
import logging
import math
import threading
import time
from typing import Any, Callable, Dict, Tuple

from .events import ErrorOccurred, GroupChanged
from .trace import TRACE as _TRACE

__all__ = ["GroupCallBridge"]

_log = logging.getLogger(__name__)

#: How long building the I2P datagram session may take (a cold tunnel).
OPEN_TIMEOUT = 240.0

# -- the receive watchdog ------------------------------------------------------
#
# Device report (2026-10-15, rc.73): a two-phone group call carried audio one
# way only. The phone that joined sent 1088 frames; it received 3, in the
# first ten seconds, and none after -- none refused (rx_bad=0), so nothing was
# arriving at all, for the rest of the call. Its sending leg worked; its
# receiving leg died and nothing noticed. 1:1 calls have had a watchdog and
# endpoint recovery for this since September (otrv4plus_voice, VOICE_RX_*);
# group calls had neither.
#
# Every participant sends continuously (constant-rate Opus) unless paused, and
# a pause is now announced, so a member we have not heard from is evidence of
# a dead path. Our side of that path is our destination: its inbound tunnels,
# or the route the peer's router cached to them. A NEW destination replaces
# both; it is announced inside MLS ("here") and the peer sends to it. Bounded,
# like 1:1 (VOICE_RECOVER_ATTEMPTS), because a tunnel build costs 30-120 s and
# an unbounded retry is a build storm.
#
#: A newly seen participant gets this long for their first frame (their
#: router still has to find our destination; 1:1 allows 120 s, but a group
#: call's destination is published before anyone sends to it).
RX_START_GRACE = 60.0
#: Silence from an unpaused participant we HAVE heard: the path died.
RX_SILENT = 20.0
#: Rebuilds in any REOPEN_WINDOW, and the least time between two. A rolling
#: budget, not one per call (owner, 2026-12-12: spread the attempts across
#: the call rather than spend them in its first two minutes), and still a
#: bound: a tunnel build costs 30-120 s, and an unbounded retry is a storm.
#: A repair due while the budget is spent is said once, `line_poor_held` or
#: `receive_stalled_held`, with the seconds until one may start (device
#: test, 2026-12-16 evening: a held repair left no line at all).
MAX_REOPENS = 2
REOPEN_WINDOW = 300.0
REOPEN_GAP = 60.0
#
# A BAD LINE, NOT ONLY A DEAD ONE (device report, 2026-12-12). A line that
# delivered one frame in five never went silent, so the watchdog above never
# saw it. The line reports (GroupCalls, LINE GAP) say how much of each
# direction arrives, and `line_due` repairs the side that failed:
#   * not heard -- everyone who reports hears too little of us, in their
#     last LINE_POOR_WINDOWS reports: our sending side; we rebuild. With
#     two or more others who report (or whose first report may still come:
#     `line_state` "awaited"), two of them at least: one report is one line
#     (device test, 2026-12-16 evening: the third member had just joined,
#     so each end of one bad line had only the other's report, both
#     rebuilt, and the second rebuild cut its good line to the third). One
#     report alone, poor both ways, is a broken pair (below);
#   * hard to hear -- we receive too little from everyone for
#     LINE_POOR_WINDOWS windows: our receiving side; we rebuild. Except when
#     they all say they hear US well: then their sending side is the likelier
#     fault, and they rebuild first (their reports of us tell them so); we
#     wait LINE_HOLD_WINDOWS before rebuilding ours;
#   * lost -- a participant whose reports stopped as well as their audio is
#     off the server: theirs to repair, and no rebuild is spent on them;
#   * a broken pair -- one participant (or more) we hear too little of AND
#     who hears too little of us, for LINE_POOR_WINDOWS, while the rest of
#     the call is fine (device test, 2026-12-16: the Pixel and the desktop
#     heard each other not at all for 100 s; both heard the other phone, and
#     it them, so neither rule above applied). The path between the two
#     failed, and either side's rebuild may mend it; each costs the rest of
#     the call some of that side's audio, so one goes first: the side whose
#     identity sorts first, after LINE_POOR_WINDOWS; the other only if the
#     pair is still poor LINE_HOLD_WINDOWS after that (its view of the first
#     side's line starts again when the first side's new destination comes).
#: Consecutive poor windows before a line is repaired.
LINE_POOR_WINDOWS = 2
#: ...when the others hear us well, and so repair first.
LINE_HOLD_WINDOWS = 4
#: `line_due`'s reasons: its repairs are traced `line_poor`, those of the
#: silence rules (`rebuild_due`) `receive_stalled`.
LINE_WHYS = ("not_heard", "poor_rx", "poor_pair")
#
# WHOSE SILENCE (device reports, 2026-12-10). A rebuild replaces OUR side of
# the path; it can only help when our side is what failed. The two rebuilds
# that helped came when every participant went silent at once (the Pixel at
# 18:02:14, the desktop at 18:04:41); the two that could not came when one
# participant of two went silent while the other was heard -- the phone that
# had lost its network (desktop and Pixel, 18:03:40-41). So:
#   * everyone went quiet AT ONCE -- two or more unpaused participants, last
#     heard within QUIET_WINDOW of each other -- is our side: rebuilt after
#     RX_ALL_QUIET, sooner than RX_SILENT;
#   * one going quiet while another is heard is theirs: no rebuild, and none
#     of MAX_REOPENS spent;
#   * everyone quiet, one after another: rebuilt once the last of them has
#     been silent for RX_SILENT (RX_START_GRACE for one never heard).
#: Two or more participants last heard within this many seconds of each
#: other went quiet "at once".
QUIET_WINDOW = 5.0
#: ...and are rebuilt for after this long.
RX_ALL_QUIET = 10.0
#: A session opened when a ring arrives is closed again if nobody joins.
PREWARM_HOLD = 90.0


def _frame_ms() -> int:
    """Our Opus frame length (otrv4plus_audio.FRAME_MS), for the line
    reports; the default where the audio module is not available."""
    try:
        import otrv4plus_audio
        return int(otrv4plus_audio.FRAME_MS)
    except Exception:
        from .group_call import FRAME_MS
        return FRAME_MS


class GroupCallBridge:
    """Group calls for one `OtrApp`."""

    def __init__(self, app: Any, *, sam: Callable[[], Tuple[str, int]],
                 emit: Callable[[Any], None], clock: Callable[[], float] = time.time):
        self._app = app
        self._sam = sam
        self._emit_out = emit
        self._lock = threading.RLock()
        self._media = None
        self._tick = None
        self._loop = None
        self._traced_at = 0.0
        self._open_lock = threading.Lock()
        #: One start/join at a time, and media is released only between them
        #: (`_release_media`): a release must never close the session a new
        #: call is opening.
        self._go_lock = threading.Lock()
        #: Bumped by every hang-up: a start/join still building its tunnel
        #: when the user hung up does not go on to join (`_go`).
        self._gen = 0
        #: The last thread that released media (`_release_media_soon`).
        self._closer = None
        #: Tests: a callable returning an opened media object, in place of the
        #: I2P datagram session and the device's audio.
        self._media_factory = None
        #: (room, call label) the current media was last used for: what its
        #: lines in the diagnostics name, up to and including its closing one.
        self._media_call: Tuple[Any, Any] = (None, None)
        #: Watchdog state for the current call (see RX_* above).
        self._seen: Dict[str, float] = {}
        self._reopens = 0
        self._reopened_at = 0.0
        self._reopening = False
        #: Set by the app from the microphone permission.
        self.auto_join = False
        from .group_call import GroupCalls
        self.calls = GroupCalls(
            app.groups,
            send_datagram=lambda dest, packet: (
                self._media.send_datagram(dest, packet) if self._media else None),
            local_destination=lambda: self._media.destination if self._media else "",
            on_audio=lambda room, who, frame: (
                self._media.on_audio(room, who, frame) if self._media else None),
            emit=self._emit, clock=clock, frame_ms=_frame_ms())

    # -- what the user does ---------------------------------------------------

    def start(self, room: str) -> str:
        """Ring the group and join. Returns "ok" or a reason code."""
        return self._go(room, start=True)

    def join(self, room: str) -> str:
        return self._go(room, start=False)

    def pause(self) -> bool:
        return self.calls.pause()

    def connection_lost(self) -> None:
        """Our stream to the server dropped (OtrApp.forget_rooms): the call
        says it is reconnecting and waits for its room (GroupCalls). The
        watchdog spends no rebuild meanwhile: a new destination could not be
        announced, and a dead network is not a dead path."""
        self.calls.connection_lost()

    def hangup(self) -> None:
        with self._lock:
            self._gen += 1
        room = self.calls.active()
        if room is not None:
            self.calls.hangup(room)
        with self._lock:
            media, self._media = self._media, None
            tick, self._tick = self._tick, None
            self._reset_watch()
        if tick is not None:
            try:
                tick.cancel()
            except Exception:
                pass
        if media is not None:
            self._trace_media(media, "call_ended", force=True)
            self._media_call = (None, None)
            try:
                media.close()
            except Exception:
                pass

    def _trace_media(self, media, event: str = "media", force: bool = False,
                     reason: str = "") -> None:
        """Every 10 s while in a call, and at its end: which leg is silent.
        Counters and device names only -- no destination, no identity.
        `peers` is the participants admitted to the call we are in now (0 when
        we are in none); `reason` says why media is being closed. `call` is
        the call's label (the same on every device in it) and `room` its group
        (aliased in the report): device report, 2026-12-03, where one phone's
        lines for a call in a deleted group read as the next call's."""
        now = time.monotonic()
        if not force and now - self._traced_at < 10.0:
            return
        self._traced_at = now
        try:
            info = media.describe()
            room = self.calls.active()
            info["peers"] = len(self.calls.participants(room)) if room else 0
            info["in_call"] = room is not None
            info["paused"] = bool(self.calls.paused)
            if room is not None:
                tag = getattr(self.calls, "call_tag", None)
                self._media_call = (room, tag(room) if tag is not None else None)
                summary = getattr(self.calls, "line_summary", None)
                if summary is not None:
                    info.update(summary(room))
            info["room"], info["call"] = self._media_call
            if reason:
                info["reason"] = reason
            _TRACE.record("group_call", event, "info", **info)
        except Exception:
            pass

    def status(self, room: str) -> Dict[str, Any]:
        active = self.calls.active()
        ringing = [r for r in self.calls.ringing() if r["room"] == room]
        rings = getattr(self.calls, "unverified_rings", None)
        unverified = [r for r in rings() if r["room"] == room] if rings else []
        return {
            "in_call": active == room,
            "paused": bool(self.calls.paused) if active == room else False,
            "participants": self.calls.participants(room),
            "ringing_from": ringing[0]["from"] if ringing else "",
            # A ring this device may not answer: its caller is not verified
            # here (GroupCalls.join). Said so a screen can tell the user why.
            "ringing_unverified": unverified[0]["from"] if unverified and not ringing else "",
            "mic_silent": active == room and self._mic_silent(),
            # Our connection to the server is gone and the call waits for it
            # (GroupCalls.connection_lost): the screens say so.
            "reconnecting": active == room and self._offline(room),
            # The line, from the line reports (owner, 2026-12-12: say who
            # cannot hear whom, and that it is being repaired).
            **self._line_status(room if active == room else None),
        }

    def _line_status(self, room) -> Dict[str, Any]:
        """For the screens: who hears too little of us (not_heard_by), whom
        we hear too little of (hard_to_hear), whose connection is down
        (connection_lost), and whether our side is being rebuilt
        (repairing). Empty lists and False outside a call."""
        out = {"not_heard_by": [], "hard_to_hear": [], "connection_lost": [],
               "repairing": False}
        if room is None:
            return out
        from .group_call import POOR_PCT
        # A rebuild is shown whatever started it: silence needs no reports.
        out["repairing"] = bool(self._reopening)
        state = self._line(room)
        if not state:
            return out
        paused = set(self.calls.paused_peers(room))
        lost = set(state.get("lost", ()))
        out["connection_lost"] = sorted(lost)
        out["not_heard_by"] = sorted(
            w for w, h in state.get("heard_me", {}).items()
            if w not in lost and h and h[-1] < POOR_PCT and not self.calls.paused)
        out["hard_to_hear"] = sorted(
            w for w, h in state.get("hear_them", {}).items()
            if w not in lost and w not in paused and h and h[-1] < POOR_PCT)
        return out

    def _offline(self, room: str) -> bool:
        offline = getattr(self.calls, "offline", None)
        try:
            return bool(offline(room)) if offline is not None else False
        except Exception:
            return False

    def _mic_silent(self) -> bool:
        """Our microphone is sending only silence (muted outside the app?)
        while we are not paused: the screens say so (MIC_SILENT_WARN)."""
        media = self._media
        if media is None or self.calls.paused:
            return False
        try:
            import otrv4plus_groupcall as _gc
            return media.mic_silent_seconds() >= _gc.MIC_SILENT_WARN
        except Exception:
            return False

    def shutdown(self) -> None:
        self.hangup()

    # -- inside -------------------------------------------------------------

    def _emit(self, ev: Any) -> None:
        self._emit_out(ev)
        if isinstance(ev, GroupChanged) and ev.change == "call_ended":
            # However the call ended -- hung up, nobody left, superseded by a
            # newer call, its group gone, its keys unable to follow the group
            # -- the microphone, the speaker and the I2P session go with it.
            # They used to close only on a hang-up pressed here, or when the
            # tick happened to see the call go: a phone kept capturing with
            # no call at all (device report, 2026-12-03).
            self._release_media_soon("call_ended")
        if isinstance(ev, GroupChanged) and ev.change == "call_reconnected":
            self._after_reconnect(ev.peer)
        if (isinstance(ev, GroupChanged) and ev.change == "call_ringing"
                and self._free_for(ev.peer)
                and self._verified(ev.peer, ev.detail or "")):
            if self.auto_join:
                # Joined in the background: the open can take a minute on I2P.
                threading.Thread(target=self.join, args=(ev.peer,),
                                 name="group-call-join", daemon=True).start()
            else:
                # Not joining by ourselves: build the I2P session NOW anyway,
                # while the user decides, so Join does not then wait a minute
                # for tunnels ("it took a long time for calls to establish").
                # A transient destination, announced to nobody until we join;
                # closed again if nobody does.
                threading.Thread(target=self._prewarm, name="group-call-prewarm",
                                 daemon=True).start()

    def _free_for(self, room: str) -> bool:
        """Whether a call in [room] can be joined now: none is up, or the one
        up is in another group with nobody reaching it (GroupCalls.yields_to;
        it ends when this one is joined)."""
        yields = getattr(self.calls, "yields_to", None)
        return yields(room) if yields is not None else self.calls.active() is None

    def _prewarm(self) -> None:
        try:
            self._ensure_media()
        except Exception:
            return
        _TRACE.record("group_call", "prewarmed", "info")
        timer = threading.Timer(PREWARM_HOLD, self._drop_prewarm)
        timer.daemon = True
        timer.start()

    def _drop_prewarm(self) -> None:
        # After any start/join in progress: one that is about to use this
        # session must not have it closed under it.
        with self._go_lock:
            self._drop_prewarm_locked()

    def _drop_prewarm_locked(self) -> None:
        if self.calls.active() is not None:
            return
        with self._lock:
            media, self._media = self._media, None
        if media is not None:
            try:
                media.close()
            except Exception:
                pass

    # -- the receive watchdog -------------------------------------------------

    def _reset_watch(self) -> None:
        self._mic_traced = False
        self._seen = {}
        self._key_changes_seen = 0
        self._reopens = 0
        self._reopened_at = 0.0
        self._reopen_times = []
        self._reopening = False
        #: A due repair held back by the budget is traced (`_watch`).
        self._held = False

    def _key_change_restarts_silence(self, room: str, now: float) -> None:
        """A change of the call's keys restarts every participant's silence
        clock. Members take a key change seconds apart over I2P, and the gap
        that can leave was taken for a dead path: device test of 2026-12-13,
        the desktop rebuilt its media session for everyone's silence at the
        first 120 s rekey ("at_once"), which cost more audio, not less.
        Refused frames are not counted as heard instead: one that does not
        open proves nothing, and anyone can send one."""
        changes = getattr(self.calls, "key_changes", None)
        try:
            count = int(changes(room)) if changes is not None else 0
        except Exception:
            return
        if count != getattr(self, "_key_changes_seen", 0):
            self._key_changes_seen = count
            for who in list(self._seen):
                self._seen[who] = now

    def _budget(self, now: float) -> bool:
        """Whether a rebuild may start now: fewer than MAX_REOPENS in the
        last REOPEN_WINDOW, and REOPEN_GAP since the last."""
        times = [t for t in getattr(self, "_reopen_times", []) if now - t < REOPEN_WINDOW]
        self._reopen_times = times
        if len(times) >= MAX_REOPENS:
            return False
        return not (self._reopened_at and now - self._reopened_at < REOPEN_GAP)

    def _budget_wait(self, now: float) -> int:
        """Whole seconds until `_budget` lets a rebuild start, for the
        report: the oldest of the last MAX_REOPENS must leave REOPEN_WINDOW,
        and REOPEN_GAP must pass since the last."""
        times = sorted(t for t in getattr(self, "_reopen_times", []) if now - t < REOPEN_WINDOW)
        wait = 0.0
        if len(times) >= MAX_REOPENS:
            wait = times[len(times) - MAX_REOPENS] + REOPEN_WINDOW - now
        if self._reopened_at:
            wait = max(wait, REOPEN_GAP - (now - self._reopened_at))
        return max(0, math.ceil(wait))

    def _line(self, room: str) -> Dict[str, Any]:
        state = getattr(self.calls, "line_state", None)
        try:
            return state(room) if state is not None else {}
        except Exception:
            return {}

    def line_due(self, room: str) -> Tuple[int, str]:
        """(participants, why) when the line reports say our side should be
        rebuilt, else (0, ""): "not_heard", "poor_rx" or "poor_pair" (A BAD
        LINE, above)."""
        from .group_call import GOOD_PCT, POOR_PCT
        state = self._line(room)
        if not state:
            return 0, ""
        paused = set(self.calls.paused_peers(room))
        lost = set(state.get("lost", ()))
        live = [w for w in self.calls.participants(room) if w not in paused and w not in lost]
        if not live:
            return 0, ""
        heard_me = state.get("heard_me", {})
        hear = state.get("hear_them", {})
        n = LINE_POOR_WINDOWS

        def poor(history, windows):
            return len(history) >= windows and max(history[-windows:]) < POOR_PCT

        reporters = [w for w in live if heard_me.get(w)]
        # With two or more others who report, or whose first report may
        # still come, one report is one line: "not heard" takes two.
        able = [w for w in live if w in state.get("reporting", ())
                or w in state.get("awaited", ())]
        if (reporters and len(reporters) >= min(2, len(able))
                and all(poor(heard_me[w], n) for w in reporters)):
            return len(reporters), "not_heard"
        if all(poor(hear.get(w, []), n) for w in live):
            they_hear_us = (len(reporters) == len(live)
                            and all(heard_me[w][-1] >= GOOD_PCT for w in live))
            if not they_hear_us or all(poor(hear[w], LINE_HOLD_WINDOWS) for w in live):
                return len(live), "poor_rx"
        pair = [w for w in reporters if poor(heard_me[w], n) and poor(hear.get(w, []), n)]
        if pair:
            me = state.get("me") or ""
            if me and all(me < w for w in pair):
                return len(pair), "poor_pair"
            held = [w for w in pair if poor(heard_me[w], LINE_HOLD_WINDOWS)
                    and poor(hear[w], LINE_HOLD_WINDOWS)]
            if held:
                return len(held), "poor_pair"
        return 0, ""

    def silent_participants(self, room: str, media: Any, now: float) -> list:
        """Unpaused participants whose audio is not arriving (RX_* above)."""
        peers = self.calls.participants(room)
        for who in peers:
            self._seen.setdefault(who, now)
        for who in [w for w in self._seen if w not in peers]:
            del self._seen[who]
        paused = set(self.calls.paused_peers(room))
        silent = []
        for who in peers:
            if who in paused:
                continue
            heard = media.last_heard(who)
            since = max(heard, self._seen[who])
            limit = RX_SILENT if heard else RX_START_GRACE
            if now - since > limit:
                silent.append(who)
        return silent

    def rebuild_due(self, room: str, media: Any, now: float) -> Tuple[int, str]:
        """(participants lost, why) when our session should be rebuilt, else
        (0, ""): "at_once" when every unpaused participant (two or more) went
        quiet within QUIET_WINDOW of the others and has been silent
        RX_ALL_QUIET; "all_silent" when every one of them is silent by
        `silent_participants`. One going quiet while another is heard is
        theirs, not ours: nothing (WHOSE SILENCE, above)."""
        silent = self.silent_participants(room, media, now)
        paused = set(self.calls.paused_peers(room))
        # A participant whose line reports stopped as well as their audio is
        # off the server: theirs to repair, and no rebuild of ours is spent
        # on them (device report, 2026-12-12: the phone that kept its network
        # spent both its rebuilds on the one that had lost it).
        lost = set(self._line(room).get("lost", ()))
        live = [w for w in self.calls.participants(room) if w not in paused and w not in lost]
        if not live:
            return 0, ""
        heard = {w: media.last_heard(w) for w in live}
        if len(live) >= 2 and all(heard.values()):
            since = max(max(heard[w], self._seen.get(w, 0.0)) for w in live)
            if (max(heard.values()) - min(heard.values()) <= QUIET_WINDOW
                    and now - since >= RX_ALL_QUIET):
                return len(live), "at_once"
        if len([w for w in silent if w in heard]) == len(live):
            return len(live), "all_silent"
        return 0, ""

    def _watch(self, media: Any) -> None:
        room = self.calls.active()
        if room is None:
            return
        if not getattr(self, "_mic_traced", False) and self._mic_silent():
            # Once a call: the report then says why the others heard nothing.
            self._mic_traced = True
            _TRACE.record("group_call", "mic_silent", "warning")
        if self._reopening:
            return
        if self._offline(room):
            # Our connection is gone: the silence is ours, not the path's,
            # and a new destination could not be announced. Nothing is
            # spent until the room is back (`_after_reconnect`).
            return
        now = time.monotonic()
        self._key_change_restarts_silence(room, now)
        lost, why = self.rebuild_due(room, media, now)
        if not lost:
            lost, why = self.line_due(room)
        if not lost:
            self._held = False
            return
        if not self._budget(now):
            # Said once while it lasts: until nothing is due, or a rebuild starts.
            if not getattr(self, "_held", False):
                self._held = True
                line = why in LINE_WHYS
                _TRACE.record("group_call", "line_poor_held" if line else "receive_stalled_held",
                              "warning", silent=None if line else lost,
                              poor=lost if line else None, why=why or None,
                              wait_s=self._budget_wait(now))
            return
        self._held = False
        self._rebuild(media, room, stalled=lost, why=why)

    def _rebuild(self, media: Any, room: str, stalled: int = 0, why: str = "") -> None:
        """A new datagram session (new tunnels, new destination) in place of
        [media]'s, announced to the call once up. One at a time. [stalled]:
        how many participants the watchdog found silent -- such a rebuild is
        one of its MAX_REOPENS; 0 for one after a reconnect."""
        with self._lock:
            if self._reopening:
                return
            self._reopening = True
            if stalled:
                self._reopens += 1
                self._reopened_at = time.monotonic()
                self._reopen_times = getattr(self, "_reopen_times", []) + [self._reopened_at]
        if stalled:
            line = why in LINE_WHYS
            _TRACE.record("group_call", "line_poor" if line else "receive_stalled", "warning",
                          silent=None if line else stalled, poor=stalled if line else None,
                          attempt=self._reopens, why=why or None)
        loop = self._loop

        async def rebuild():
            try:
                await media.reopen()
            except Exception as exc:
                _TRACE.record("group_call", "reopen_failed", "warning",
                              error=type(exc).__name__)
            else:
                if self._media is media and self.calls.active() == room:
                    try:
                        self.calls.announce(room)
                    except Exception:
                        pass
                    # Everyone gets the start grace again on the new path.
                    t = time.monotonic()
                    for who in list(self._seen):
                        self._seen[who] = t
                    _TRACE.record("group_call", "reopened", "info",
                                  attempt=self._reopens)
            finally:
                self._reopening = False

        if loop is not None:
            asyncio.run_coroutine_threadsafe(rebuild(), loop)
        else:
            self._reopening = False

    def _after_reconnect(self, room: str) -> None:
        """Back in [room] after our stream dropped (GroupCalls.room_back has
        joined the call again). The outage spent none of the watchdog's
        rebuilds, and everyone's silence is counted afresh. If nobody's audio
        is arriving, the media session is rebuilt now rather than RX_SILENT
        from now: after a network change the others' routers still hold
        routes to our old tunnels, and a new destination replaces them (the
        watchdog's reasoning, above). Not counted against MAX_REOPENS."""
        media = self._media
        if media is None or self.calls.active() != room:
            return
        now = time.monotonic()
        with self._lock:
            self._reopens = 0
            self._reopened_at = 0.0
            self._reopen_times = []
            for who in list(self._seen):
                self._seen[who] = now
        paused = set(self.calls.paused_peers(room))
        live = [w for w in self.calls.participants(room) if w not in paused]
        try:
            silent = bool(live) and all(now - media.last_heard(w) >= RX_SILENT
                                        for w in live)
        except Exception:
            silent = False
        _TRACE.record("group_call", "back_in_call", "info", peers=len(live),
                      rebuild=silent)
        if silent:
            self._rebuild(media, room)

    def _verified(self, room: str, who: str) -> bool:
        try:
            return any(m["jid"] == who and m["verified"]
                       for m in self._app.groups.members(room))
        except Exception:
            return False

    def _go(self, room: str, *, start: bool) -> str:
        # Before any tunnel is built: a group over the limit is text only.
        if self.calls.too_large(room):
            self._emit_out(ErrorOccurred(peer=room, code="group_too_large"))
            return "group_too_large"
        with self._go_lock:
            other = self.calls.active()
            make_room = getattr(self.calls, "make_room_for", None)
            if other is not None and other != room and make_room is not None:
                try:
                    # In a call in another group that nobody reaches: it ends
                    # first, and its media with it -- a session announced in
                    # one group is never carried into another group's call.
                    make_room(room, start=start)
                except ValueError:
                    pass                # someone is in it: the start/join says so
                else:
                    self._release_media("answered_elsewhere")
            with self._lock:
                gen = self._gen
            try:
                self._ensure_media()
            except Exception as exc:
                _log.warning("group call media unavailable")
                self._emit_out(ErrorOccurred(peer=room, code="call_audio_unavailable",
                                             detail=type(exc).__name__))
                return "call_audio_unavailable"
            with self._lock:
                cancelled = gen != self._gen
            if cancelled:
                # Hung up while the tunnel was being built: no join after it.
                self._release_media("cancelled")
                return "cancelled"
            try:
                if start:
                    self.calls.start(room)
                else:
                    self.calls.join(room)
            except ValueError as exc:
                # Refused (the caller is not verified here, a call is already
                # up, nobody is calling): nothing of the attempt stays open.
                self._release_media("not_joined")
                return str(exc)
            media = self._media
            try:
                media.start_audio(self.calls)
            except Exception as exc:
                # In the call but deaf and mute helps nobody, and keeps a
                # place others send to: the call is left, cleanly.
                _TRACE.record("group_call", "audio_failed", "warning",
                              error=type(exc).__name__)
                self.calls.hangup(room, reason="audio_failed")
                self._release_media("audio_failed")
                self._emit_out(ErrorOccurred(peer=room, code="call_audio_unavailable",
                                             detail=type(exc).__name__))
                return "call_audio_unavailable"
            self._trace_media(media, "joined" if not start else "started", force=True)
        self._schedule_tick()
        return "ok"

    def _release_media(self, reason: str) -> None:
        """Close the microphone, the speaker and the I2P session -- unless a
        call is up (its media is not ours to close). Idempotent."""
        with self._lock:
            if self.calls.active() is not None:
                return
            media, self._media = self._media, None
            tick, self._tick = self._tick, None
            self._reset_watch()
        if tick is not None:
            try:
                tick.cancel()
            except Exception:
                pass
        if media is not None:
            self._trace_media(media, "media_closed", force=True, reason=reason)
            self._media_call = (None, None)
            try:
                media.close()
            except Exception as exc:
                _TRACE.record("group_call", "media_close_failed", "warning",
                              error=type(exc).__name__)

    def _release_media_soon(self, reason: str) -> None:
        """`_release_media`, off the caller's thread (closing joins the audio
        threads; the end of a call is often announced on the network or audio
        loop) and after any start/join in progress."""
        def release():
            with self._go_lock:
                self._release_media(reason)
        t = threading.Thread(target=release, name="group-call-release", daemon=True)
        self._closer = t
        t.start()

    def _ensure_media(self) -> None:
        # One builder at a time: a ring's prewarm and a Join pressed during
        # it must end with one session, not two.
        with self._open_lock:
            self._ensure_media_locked()

    def _ensure_media_locked(self) -> None:
        with self._lock:
            media = self._media
            stale = (media is not None and getattr(media, "audio_running", False)
                     and self.calls.active() is None)
            if stale:
                # Audio still running for a call that has ended: never
                # carried into the next one (its counters, its threads).
                self._media = None
            elif media is not None:
                return
        if stale:
            self._trace_media(media, "media_closed", force=True, reason="stale")
            try:
                media.close()
            except Exception as exc:
                _TRACE.record("group_call", "media_close_failed", "warning",
                              error=type(exc).__name__)
        if self._media_factory is not None:
            made = self._media_factory()
            with self._lock:
                self._media = made
            return
        # The app's 1:1 call machinery binds the SAM helpers, the Android
        # codec and AAudio into otrv4plus_voice, and owns a loop thread.
        bridge = self._app.calls
        if bridge._ensure_manager() is None:
            raise RuntimeError("voice unavailable")
        with bridge._lock:
            loop = bridge._ensure_loop()
        import otrv4plus_groupcall
        host, port = self._sam()
        media = otrv4plus_groupcall.GroupCallMedia(
            loop=loop, sam_host=host, sam_port=port,
            printer=lambda *a, **k: None)
        future = asyncio.run_coroutine_threadsafe(media.open(), loop)
        future.result(timeout=OPEN_TIMEOUT)
        with self._lock:
            self._media, self._loop = media, loop

    def _schedule_tick(self) -> None:
        loop = self._loop
        if loop is None:
            return

        def tick():
            with self._lock:
                self._tick = None
            was = self.calls.active()
            try:
                self.calls.tick()
            except Exception:
                pass
            if was is not None and self.calls.active() is None:
                # The call ended underneath us (its group is gone from this
                # device: GroupCalls.tick). Close the microphone and speaker
                # too -- off this loop, because closing joins the audio
                # threads. Never a hang-up here: by the time it ran, a call
                # joined in another group could be the active one.
                self._release_media_soon("call_ended")
                return
            media = self._media
            if media is not None:
                self._trace_media(media)
                try:
                    self._watch(media)
                except Exception:
                    pass
            if self.calls.active() is not None:
                with self._lock:
                    self._tick = loop.call_later(1.0, tick)

        with self._lock:
            if self._tick is None:
                self._tick = loop.call_soon_threadsafe(tick)
