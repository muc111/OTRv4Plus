# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group voice calls in a secure (MLS) group: docs/MLS_SECURITY_HARDENING.md §5, M5.

What this module decides, and where each guarantee comes from:

  * KEYS: from the group's MLS exporter, per epoch, per sender, inside Rust
    (`RustGroupVoice`, `Rust/mls/src/group_voice.rs`). AES-256-GCM frames,
    nonce = epoch || counter, a ratchet every 500 frames -- as 1:1 voice.
    Python never holds a media key.
  * ROTATION: every commit moves the call to the new epoch's keys; the
    member that started the call also forces a self-update every
    REKEY_SECONDS (120 s, as 1:1 voice) while the call is up. The commit
    landing in the room is the confirmation: every member that processed it
    is in the same epoch -- but over I2P the members process it seconds
    apart. A ROUTINE change (the same members, each changed key their own
    signed rotation) is therefore gapless: the new epoch is received at
    once, our frames go under the old one for SEND_DELAY_SECONDS so that
    members still to process the commit can open them, and the old epoch
    is kept for receiving ROUTINE_KEEP_SECONDS. Any other change (a member
    added, removed or replaced) is STRICT: we send under the new epoch at
    once and keep the old only GRACE_SECONDS, since whoever it removed
    holds the old epoch. Each epoch gets its own RustGroupVoice, created
    once per call, so a key's frame counter never starts over. The report
    says when: `call_keys_changed` (routine or strict, with the call's
    count of changes) and `call_sending_moved` -- never an epoch or a key.
  * WHO IS IN THE CALL: only members we hold an SMP-verified binding for
    (the same rule as "verified" in the group). Control messages travel as
    MLS application messages, so they are encrypted, authenticated to a
    group member, and never shown as chat. A join from an unverified member
    is refused and reported; their frames are dropped, and nothing is sent
    to them.

    "Verified" is SecureGroups.members(): a binding this device holds for
    the member's CURRENT group key (MLS leaf signature key), from the group
    passphrase SMP, the creator's vouch, or the key arriving over an
    SMP-verified 1:1 session. It belongs to one member's one key in one
    group: a newcomer has none, a new leaf under an old name (a re-invite, a
    new device) has none, and only a member's own update, signed by the key
    that was verified, carries it over. It is the same test the screens
    count ("n/m users verified").

    BOTH DIRECTIONS (device reports, 2026-12-03). Admission used to be
    checked one way only: a member refused unverified joiners, but any
    member could ANSWER any ring -- derive the call's keys, open its
    microphone, announce its destination -- so a newly invited, unverified
    account answered the administrator's call, and a phone that verified
    nobody sat in a call with peers=0 and its microphone live. Now a device
    joins only a call whose caller it holds verified (`join`), a ring from
    anyone else is not offered (`ringing`), and admitted participants are
    checked again on every commit and every tick (`_revalidate`): removed,
    re-keyed by a new leaf, or no longer verified, they leave the call.

    THE LIMIT OF THIS. Any MLS member can compute a call's keys from the
    epoch's exporter; that is MLS. What keeps an unverified member out is
    that no verified member sends it a frame (I2P delivers a datagram only to
    the destination it is addressed to) and every verified member drops its
    frames. Its own honest client also refuses to join.

  * HOW A CALL ENDS: hung up here; its group gone (at once: the groups say
    so, `_on_group_gone`); its keys unable to follow the group's epoch;
    superseded (everyone it had moved to a newer call in the same group,
    whose ring is taken up instead); answered elsewhere (nobody reached it,
    and a call in another group was started or joined: `make_room_for`);
    nobody admitted for ALONE_SECONDS (ALL_LEFT_SECONDS once everyone who
    was in it has left -- or is gone: their app stopped, `_gone`); or our
    own connection to the server
    gone for RECONNECT_GRACE with nobody's audio arriving (`connection_lost`;
    until then the call says it is reconnecting, and is joined again when
    its room is: `room_back`). A call nobody reaches is also probed
    (PROBE_GAP): a room deleted without this device being told answers with
    <gone/>, and the group and the call end then. Each says why in the
    diagnostics (`call_closed`). Messages of a call that ended change nothing
    in the next: every one carries its call id. One call per group and one
    active call per device: a newer call is never merged into an older one.
  * TRANSPORT: I2P datagrams, a full mesh (each sends to each), so at most
    MAX_PARTICIPANTS. The transport is supplied by the caller
    (`send_datagram(destination, packet)`); this module never opens a
    socket, and never uses anything but the destinations members announced
    inside the group. A member that moved (rebuilt its media session) is
    sent to at the destination it moved from as well, for KEEP_OLD_SECONDS,
    while it keeps that session.

THE SAME STRUCTURE AS A 1:1 CALL (owner requirement, 2026-10-10):

  |                     | 1:1 call (voice.rs)        | group call (group_voice.rs) |
  |---------------------|----------------------------|-----------------------------|
  | frame cipher        | AES-256-GCM                | AES-256-GCM                 |
  | nonce               | epoch || counter, derived  | epoch || counter, derived   |
  | in-call ratchet     | every 500 frames (30 s)    | every 500 frames (30 s)     |
  | replay window       | 256 frames                 | 256 frames                  |
  | frame size          | padded to one fixed slot   | the same padding (pad_opus) |
  | fresh keys          | X448 + ML-KEM-1024 rekey,  | a new MLS epoch (its keys   |
  |                     | every 120 s                | reach each member by X448 + |
  |                     |                            | ML-KEM-1024 HPKE), forced   |
  |                     |                            | every 120 s by the caller   |
  | who may be in it    | an SMP-verified peer       | members SMP-verified in the |
  |                     |                            | group (group passphrase or  |
  |                     |                            | 1:1 SMP), nobody else       |
  | transport           | I2P datagrams              | I2P datagrams, full mesh    |

The only difference is where a fresh key comes from: a 1:1 call runs its own
hybrid exchange; a group call takes it from the group's epoch, which every
commit renews with the same hybrid KEM. Keys never leave Rust in either.

Not done here: audio capture, Opus, mixing (`mix` is a helper) and the call
screen -- those belong to each client.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import otrv4plus_actions as _actions

from .events import ErrorOccurred, GroupChanged
from .trace import TRACE as _TRACE

__all__ = ["CALL_PREFIX", "GroupCalls", "mix"]

#: Prefix of a call control message inside the MLS plaintext. Starts with a
#: NUL so nothing a person types can collide with it.
CALL_PREFIX = "\x00OTRv4GC1:"
#: A HARD limit, on the group's size and not only on who joins: owner
#: (2026-10-16), "if the group members is over this limit the call button
#: should not be displayed, large groups will have to stay text only". Each
#: phone sends its audio to every other one over I2P, so the cost grows with
#: the group; a group larger than this can neither start nor join a call, and
#: a ring from one (an older client) is ignored.
MAX_PARTICIPANTS = 5
REKEY_SECONDS = 120.0
GRACE_SECONDS = 2.0
#: A ROUTINE key change (ROTATION, above): how long our frames stay under the
#: old epoch, so members that process the commit later can still open them,
#: and how long the old epoch's keys are kept for receiving. Device test of
#: 2026-12-13: the members processed the 120 s self-update about 10 s apart,
#: and with GRACE_SECONDS alone all three refused 150-340 frames (rx_bad)
#: and heard nothing for that long.
SEND_DELAY_SECONDS = 15.0
ROUTINE_KEEP_SECONDS = 45.0
#: An unanswered ring is forgotten after this long.
RING_SECONDS = 60.0
#: A call this device is in, with nobody admitted for this long, ends by
#: itself. Device report (2026-12-03): a phone kept a call -- and its
#: microphone -- after everyone else had hung up, and so ignored the next
#: ring for good. Longer than a ring, so a caller waits for answers.
ALONE_SECONDS = 90.0
#: Everyone who was in the call has left it, each saying so ("leave", or
#: moving to a newer call): it ends this long after the last of them -- and
#: once nobody can still be answering its ring (RING_SECONDS) -- rather than
#: ALONE_SECONDS later. Device report (2026-12-10): the desktop sat in its
#: call for ~95 s after both phones had hung up, microphone and media on,
#: probing its room every 30 s. Short, not zero: a join crossing the last
#: leave in the room keeps the call.
ALL_LEFT_SECONDS = 5.0
#: A call nobody reaches for this long is DEAD (`_dead`): no participant
#: admitted, or none of those who have not paused sending (each sends
#: continuously unless paused). A dead call is probed (PROBE_GAP) and gives way
#: to a call started or joined in another group (`make_room_for`).
ORPHAN_SILENT = 20.0
#: While a call is dead, one control message goes into its room this often. A
#: room deleted without this device being told answers it with <gone/>, which
#: ends the group here and so the call (device report, 2026-12-03: a phone sat
#: in a deleted group's call, microphone on, for over ten minutes).
PROBE_GAP = 30.0
#: Our own stream to the server dropped mid-call (device report, 2026-12-10:
#: a phone lost its Wi-Fi and sat in a dead call, saying nothing, until it
#: was hung up). The call says it is reconnecting (`connection_lost`) and is
#: joined again when its room is (`room_back`). It ends -- connection_lost --
#: once we have been away this long AND nobody's audio has arrived for
#: ORPHAN_SILENT: the audio does not pass through the server, so a server
#: that drops us does not by itself end a call that still carries it. 120 s
#: is the media path's budget elsewhere (1:1 call setup).
RECONNECT_GRACE = 120.0
#: A member's destination moved (their media session was rebuilt: "here").
#: Their old session is kept this long (otrv4plus_groupcall.KEEP_OLD_SECONDS),
#: and we send to it as well as to the new one, so a line that worked keeps
#: working while the new destination is found (device test, 2026-12-16
#: evening: from one phone the new one was not reached for about 30 s, and
#: that line, fine until the rebuild, carried nothing for all of it). Only
#: while they are in the call, only a destination they announced here, and
#: not for a move we learn of while away or just back (`_place`).
KEEP_OLD_SECONDS = 45.0
# LINE REPORTS (device report, 2026-12-12). Two phones in a call each heard
# the other in fragments or not at all, and each could see only what reached
# it: in a call of two a phone cannot tell its own side's failure from the
# other's, so both rebuilt their side, the healthy one too, and a line that
# delivered one frame in five was not noticed at all. Every LINE_GAP each
# participant now says, inside the group, how many frames of each other
# participant reached it ("line"). Everyone then knows how well they are
# heard, not only what they hear, and the side whose path failed is the one
# that repairs it (GroupCallBridge.line_due). An older client ignores the
# unknown "t" and sends none; it is treated as before.
#: How often a participant reports, and the window it reports on.
LINE_GAP = 10.0
#: A participant whose last report is older than this, and who is not heard
#: either, is not reaching the room at all: their connection to the server is
#: down, theirs to repair, not ours (`line_state` "lost"). Lost for
#: RECONNECT_GRACE more -- as long as one whose connection dropped has to come
#: back -- they are taken out of the call as if they had left (`_gone`).
LINE_STALE = 25.0
#: Below this share of frames arriving, a line is poor (gaps you hear); at or
#: above GOOD_PCT it is good.
POOR_PCT = 60
GOOD_PCT = 85
#: Windows kept per direction.
LINE_HISTORY = 4
#: A frame's length when a sender's report does not say (otrv4plus_audio,
#: OTRV4PLUS_OPUS_FRAME_MS); each report carries its sender's own.
FRAME_MS = 60
LINE_FRAME_MS = (10, 20, 40, 60)
MAX_ID_LEN = 512
MAX_DEST_LEN = 1024
MAX_CONTROL_LEN = 2048


def _tag(call_id: str) -> str:
    """A call's label in the diagnostics: the same on every device in the
    call, so reports can be laid side by side, and not the call id itself."""
    try:
        raw = bytes.fromhex(call_id)
    except ValueError:
        return "?"
    return hashlib.sha256(b"OTRv4+/trace/group-call\x00" + raw).hexdigest()[:8]


@dataclass
class _Call:
    room: str
    call_id: str                       # 32 hex characters
    starter: str                       # identity of who rang
    joined: bool = False
    rang_at: float = 0.0
    voice: Any = None                  # RustGroupVoice once joined: we send under it
    #: identity -> I2P destination, verified participants only.
    peers: Dict[str, str] = field(default_factory=dict)
    last_rekey: float = 0.0
    #: A routine change (ROTATION): the next epoch's keys, received under at
    #: once and sent under from `switch_at`; `keep_until` is when the epoch
    #: we send under now is dropped, once that switch has happened.
    newer: Any = None
    switch_at: float = 0.0
    keep_until: float = 0.0
    #: An earlier epoch's keys, for receiving only, until `drop_older_at`.
    older: Any = None
    drop_older_at: float = 0.0
    #: identity -> key fingerprint of every group member at the epoch we
    #: last moved to: tells a routine change from a membership change.
    member_keys: Dict[str, str] = field(default_factory=dict, repr=False)
    #: How many times this call's keys changed (the watchdog restarts its
    #: silence clock on each: GroupCallBridge).
    key_changes: int = 0
    #: Participants who said they paused: silent on purpose, not lost.
    paused_peers: set = field(default_factory=set)
    #: identity -> destination of members whose join/here arrived before
    #: this device held a verified binding for them. Not in the call, and
    #: sent nothing; admitted by `_admit_pending` once verified here.
    pending: Dict[str, str] = field(default_factory=dict)
    #: When we joined, and since when nobody has been admitted (0: someone
    #: is). See ALONE_SECONDS.
    joined_at: float = 0.0
    alone_since: float = 0.0
    #: Nobody is admitted because everyone who was left, each saying so
    #: (ALL_LEFT_SECONDS); False once anyone is admitted again.
    emptied: bool = False
    #: The call's label in the diagnostics (`_tag`).
    tag: str = ""
    #: identity -> when their last frame came, or when `_dead` first saw them
    #: admitted (ORPHAN_SILENT).
    heard: Dict[str, float] = field(default_factory=dict)
    #: When the room was last probed for this call (PROBE_GAP).
    probed_at: float = 0.0
    #: When our stream to the server dropped during this call, 0 while
    #: connected (RECONNECT_GRACE).
    offline_since: float = 0.0
    #: When it last came back (`room_back`): reports that could not reach us
    #: while we were away are not counted against anyone (`_gone`).
    back_at: float = 0.0
    #: LINE REPORTS (LINE_GAP): frames accepted from each participant since
    #: `line_since` (0 until the first window opens).
    got: Dict[str, int] = field(default_factory=dict)
    line_since: float = 0.0
    #: identity -> share (%) of THEIR frames that reached us, oldest first.
    hear_them: Dict[str, List[int]] = field(default_factory=dict)
    #: identity -> share (%) of OUR frames that reached them, from their
    #: reports, oldest first.
    heard_me: Dict[str, List[int]] = field(default_factory=dict)
    #: identity -> when their last report came, and the frame length it gave.
    line_at: Dict[str, float] = field(default_factory=dict)
    line_frame: Dict[str, int] = field(default_factory=dict)
    #: identity -> when they were admitted, or moved to a new destination: a
    #: window they were not in from its start is not judged.
    placed_at: Dict[str, float] = field(default_factory=dict)
    #: When our own destination last moved (`announce`): their reports on a
    #: window that began before it are about our old path.
    moved_at: float = 0.0
    #: identity -> (the destination they moved from, until when it is sent
    #: to as well): KEEP_OLD_SECONDS.
    kept: Dict[str, Tuple[str, float]] = field(default_factory=dict)


def mix(frames: List[bytes]) -> bytes:
    """Sum 16-bit little-endian PCM frames, clipped. Shorter frames are
    padded with silence."""
    if not frames:
        return b""
    import array
    n = max(len(f) for f in frames) // 2
    out = array.array("i", [0]) * n
    for f in frames:
        pcm = array.array("h")
        pcm.frombytes(f[: (len(f) // 2) * 2])
        for i, v in enumerate(pcm):
            out[i] += v
    clipped = array.array("h", (max(-32768, min(32767, v)) for v in out))
    return clipped.tobytes()


class GroupCalls:
    """Calls in this account's secure groups. One active call at a time.

    `groups` is the account's SecureGroups. `send_datagram(dest, packet)`
    sends one media packet over I2P. `local_destination()` is our datagram
    destination (public part). `on_audio(room, identity, frame)` receives
    decrypted frames. `emit` takes GroupChanged / ErrorOccurred events.
    """

    MAX_PARTICIPANTS = MAX_PARTICIPANTS
    REKEY_SECONDS = REKEY_SECONDS
    GRACE_SECONDS = GRACE_SECONDS
    SEND_DELAY_SECONDS = SEND_DELAY_SECONDS
    ROUTINE_KEEP_SECONDS = ROUTINE_KEEP_SECONDS
    ALONE_SECONDS = ALONE_SECONDS
    ALL_LEFT_SECONDS = ALL_LEFT_SECONDS
    ORPHAN_SILENT = ORPHAN_SILENT
    PROBE_GAP = PROBE_GAP
    RECONNECT_GRACE = RECONNECT_GRACE
    LINE_GAP = LINE_GAP
    LINE_STALE = LINE_STALE
    KEEP_OLD_SECONDS = KEEP_OLD_SECONDS

    def __init__(self, groups: Any, *,
                 send_datagram: Callable[[str, bytes], None],
                 local_destination: Callable[[], str],
                 on_audio: Callable[[str, str, bytes], None],
                 emit: Callable[[Any], None],
                 clock: Callable[[], float] = time.time,
                 frame_ms: int = FRAME_MS):
        self._groups = groups
        #: Our frames' length (ms): what our line reports say, so the others
        #: judge how much of our audio reached them (LINE_GAP).
        self._frame_ms = frame_ms if frame_ms in LINE_FRAME_MS else FRAME_MS
        #: When we last resumed sending after a pause: a report on a window
        #: that began while we were paused is no measure of our line.
        self._resumed_at = 0.0
        self._send_datagram = send_datagram
        self._local_destination = local_destination
        self._on_audio = on_audio
        self._emit = emit
        self._clock = clock
        self._lock = threading.RLock()
        self._calls: Dict[str, _Call] = {}      # room -> call
        self._active: Optional[str] = None      # room of the joined call
        #: Paused: we stay in the call and hear it, but send no audio.
        self._paused = False
        #: room -> a newer call rung in a group whose call we are in:
        #: {"call", "starter", "rang_at", "peers"}. Taken up once ours has
        #: nobody left (`_settle_alone`); never merged into ours.
        self._newer: Dict[str, Dict[str, Any]] = {}
        #: room -> ids of calls that ended on this device (bounded). Their
        #: late messages change nothing: not the next call's participants,
        #: and no ring is offered for them again.
        self._ended: Dict[str, "collections.OrderedDict[str, bool]"] = {}
        #: room -> id of a call we left while our connection was gone: its
        #: "leave" goes once the room is joined again (`room_back`).
        self._unsent_leave: Dict[str, str] = {}
        groups.set_call_handler(self._on_control)
        groups.set_epoch_listener(self._on_epoch)
        # Told the moment a group goes from this device (`_on_group_gone`).
        gone = getattr(groups, "set_gone_listener", None)
        if gone is not None:
            gone(self._on_group_gone)
        # Told each time a room is joined again after our stream dropped.
        back = getattr(groups, "set_rejoined_listener", None)
        if back is not None:
            back(self.room_back)

    # -- what the user does ---------------------------------------------------

    def too_large(self, room: str) -> bool:
        """Whether [room] has more members than a call may have."""
        try:
            return len(self._groups.member_identities(room)) > self.MAX_PARTICIPANTS
        except Exception:
            return False

    def start(self, room: str) -> str:
        """Ring the group. Returns the call id. We join at once. Refused while
        a call this device may answer is ringing in the group: one call per
        group, joined rather than doubled."""
        if self.too_large(room):
            raise ValueError("group_too_large")
        verified = self._verified_ids(room)
        with self._lock:
            if self._active == room:
                raise ValueError("call_in_progress")
            if not verified:
                raise ValueError("no_verified_member")
            held = self._calls.get(room)
            if (held is not None and not held.joined and held.starter in verified
                    and self._clock() - held.rang_at < RING_SECONDS):
                raise ValueError("call_ringing")
        # A call this device is in in another group ends first if nobody is
        # in it; one with someone in it is call_in_progress.
        self.make_room_for(room, start=True)
        with self._lock:
            if self._active is not None:
                raise ValueError("call_in_progress")
            held = self._calls.get(room)
            if (held is not None and not held.joined and held.starter in verified
                    and self._clock() - held.rang_at < RING_SECONDS):
                raise ValueError("call_ringing")
            call_id = os.urandom(16).hex()
            call = _Call(room=room, call_id=call_id, starter=self._me(),
                         rang_at=self._clock(), tag=_tag(call_id))
            self._calls[room] = call
            self._newer.pop(room, None)
        _TRACE.record("group_call", "call_rung", "info", call=call.tag,
                      verified=len(verified))
        self._control(room, {"t": "ring", "call": call_id})
        self.join(room)
        return call_id

    def join(self, room: str) -> None:
        """Join the call rung in [room]. Refused -- no keys derived, nothing
        announced, no state kept -- unless this device holds a verified
        binding for the caller (or for a participant already admitted)."""
        if self.too_large(room):
            raise ValueError("group_too_large")
        standing = self._standing(room)
        verified = standing[1] if standing is not None else set()
        me = self._me()
        # A call this device is in in another group ends first if nobody is
        # in it; one with someone in it is call_in_progress.
        self.make_room_for(room)
        refused = keys_error = ""
        with self._lock:
            call = self._calls.get(room)
            if call is None:
                raise ValueError("no_call")
            if self._active not in (None, room):
                raise ValueError("call_in_progress")
            if not call.joined:
                if call.starter != me and self._clock() - call.rang_at >= RING_SECONDS:
                    # Nobody is waiting on a ring this old any more.
                    self._calls.pop(room, None)
                    self._ended_now(room, call.call_id)
                    raise ValueError("no_call")
                if (call.starter != me and call.starter not in verified
                        and not set(call.peers) & verified):
                    refused = "caller_not_verified"
                else:
                    try:
                        call.voice = self._groups.group_voice(
                            room, bytes.fromhex(call.call_id))
                    except Exception as exc:
                        refused, keys_error = "call_keys_unavailable", type(exc).__name__
                    else:
                        now = self._clock()
                        call.joined = True
                        call.joined_at = call.last_rekey = now
                        call.member_keys = self._member_keys(room, call.voice.epoch)
                        self._active = room
                        # Who announced themselves before we joined was
                        # verified then; checked again now.
                        for who in [p for p in call.peers if p not in verified]:
                            call.pending[who] = call.peers.pop(who)
                        call.alone_since = 0.0 if call.peers else now
            call_id, tag, starter, peers = call.call_id, call.tag, call.starter, len(call.peers)
        if refused:
            _TRACE.record("group_call", "join_refused", "warning", reason=refused,
                          call=tag, jid=starter, error=keys_error or None)
            raise ValueError(refused)
        _TRACE.record("group_call", "call_entered", "info", call=tag, peers=peers,
                      starter=starter == me)
        self._control(room, {"t": "join", "call": call_id,
                             "dest": self._local_destination()})
        self._emit(GroupChanged(peer=room, change="call_joined", detail=call_id[:8]))

    def hangup(self, room: str, reason: str = "hung_up") -> None:
        """End our part in [room]'s call: the others are told, its keys are
        destroyed. Idempotent. `reason` is for the diagnostics."""
        with self._lock:
            call = self._calls.pop(room, None)
            if self._active == room:
                self._active = None
                self._paused = False
            if call is not None:
                self._ended_now(room, call.call_id)
        if call is None:
            return
        # A group gone from this device has no room left to say it in. With
        # our connection gone, nothing can be said in it until the room is
        # joined again: the leave waits for that (`room_back`).
        if call.joined and reason != "group_gone" and call.offline_since:
            with self._lock:
                self._unsent_leave[room] = call.call_id
            _TRACE.record("group_call", "leave_waits", "info", call=call.tag)
        elif call.joined and reason != "group_gone":
            try:
                self._control(room, {"t": "leave", "call": call.call_id})
            except Exception as exc:
                # The call ends here whatever the room does. A leave that
                # never arrives is covered on the other side: a call with
                # nobody admitted ends, and a newer ring supersedes it.
                _TRACE.record("group_call", "leave_not_sent", "warning",
                              call=call.tag, error=type(exc).__name__)
        for keys in (call.voice, call.newer, call.older):
            if keys is not None:
                keys.zeroize()
        _TRACE.record("group_call", "call_closed", "info", reason=reason, call=call.tag,
                      joined=call.joined, peers=len(call.peers))
        self._emit(GroupChanged(peer=room, change="call_ended", detail=call.call_id[:8]))
        # A newer call rung in this group while we were in this one: offered
        # now (the group moved on; see `_for_another_call`).
        self._offer_newer(room)

    def active(self) -> Optional[str]:
        """The room of the call we are in, if any."""
        with self._lock:
            return self._active

    def call_tag(self, room: str) -> str:
        """[room]'s call as the diagnostics name it (`_tag`); "" if none."""
        with self._lock:
            call = self._calls.get(room)
            return call.tag if call is not None else ""

    def yields_to(self, room: str) -> bool:
        """Whether a call in [room] can be started or joined without the user
        hanging up first: no call is up, or the one up is in another group
        and nobody reaches it there (`_dead`; it ends first,
        `make_room_for`). False while in a call in [room] itself."""
        with self._lock:
            other = self._active
            if other is None:
                return True
            if other == room:
                return False
            call = self._calls.get(other)
            return call is None or self._gives_way(call, self._clock())

    def make_room_for(self, room: str, start: bool = False) -> None:
        """Before a call in [room] is started ([start]) or joined. A call this
        device is in in ANOTHER group ends first if nobody reaches it there
        (`_gives_way`), so it no longer keeps the device out of the next call
        (device report, 2026-12-03: an empty call in one group, the next call
        in another). Nothing is ended for a call that could not happen here
        (`_could_take`). A call with someone in it stays:
        ValueError("call_in_progress")."""
        with self._lock:
            if self._active in (None, room):
                return
        if not self._could_take(room, start):
            return
        with self._lock:
            other = self._active
            if other is None or other == room:
                return
            call = self._calls.get(other)
            dead = call is None or self._gives_way(call, self._clock())
        if not dead:
            raise ValueError("call_in_progress")
        self.hangup(other, reason="answered_elsewhere")

    def pause(self, on: Optional[bool] = None) -> bool:
        """Stop (or resume) sending our audio; we stay in the call and keep
        hearing it. `on` None toggles. Returns whether we are paused now."""
        with self._lock:
            room = self._active
            if room is None:
                raise ValueError("no_call")
            self._paused = (not self._paused) if on is None else bool(on)
            paused = self._paused
            if not paused:
                self._resumed_at = self._clock()
            call = self._calls.get(room)
        # Said to the others, so their watchdog does not take our silence
        # for a dead path (an older client ignores an unknown "t").
        if call is not None:
            try:
                self._control(room, {"t": "pause", "call": call.call_id, "on": paused})
            except Exception:
                pass
        self._emit(GroupChanged(peer=room, change="call_paused" if paused else "call_resumed"))
        return paused

    @property
    def paused(self) -> bool:
        return self._paused

    def paused_peers(self, room: str) -> List[str]:
        with self._lock:
            call = self._calls.get(room)
            return sorted(call.paused_peers) if call else []

    def announce(self, room: str) -> None:
        """Tell the call our (new) destination: after the media session was
        rebuilt, every participant must send to the new one."""
        with self._lock:
            call = self._calls.get(room)
            if call is None or not call.joined:
                return
            call_id = call.call_id
            # Our path is new both ways: what reaches us, and what of ours
            # reaches them, is measured afresh (LINE REPORTS).
            now = self._clock()
            call.moved_at = now
            call.hear_them.clear()
            call.heard_me.clear()
            call.got.clear()
            call.line_since = now
        self._control(room, {"t": "here", "call": call_id,
                             "dest": self._local_destination()})

    def line_state(self, room: str) -> Dict[str, Any]:
        """How the lines of [room]'s call are (LINE REPORTS), for the repair
        (GroupCallBridge.line_due) and the screens. Identities as in
        `participants`:
          hear_them  identity -> share (%) of their frames reaching us,
                     oldest first;
          heard_me   identity -> share (%) of ours reaching them, from their
                     reports no older than LINE_STALE;
          reporting  who has sent a line report in this call (an older
                     client never does);
          awaited    who has not, but was admitted (or moved) within
                     LINE_STALE: their first report may still come;
          lost       who reports, but whose last report and last frame are
                     both older than LINE_STALE: their connection is down
                     (taken out of the call RECONNECT_GRACE later: `_gone`);
          me         our own identity: which side of a broken pair repairs
                     first (GroupCallBridge.line_due).
        Empty when we are in no call there."""
        with self._lock:
            call = self._calls.get(room)
            if call is None or not call.joined:
                return {"hear_them": {}, "heard_me": {}, "reporting": [], "awaited": [],
                        "lost": []}
            now = self._clock()
            fresh = {w for w, at in call.line_at.items() if now - at <= self.LINE_STALE}
            return {
                "hear_them": {w: list(h) for w, h in call.hear_them.items()
                              if w in call.peers and h},
                "heard_me": {w: list(h) for w, h in call.heard_me.items()
                             if w in call.peers and w in fresh and h},
                "reporting": sorted(w for w in call.line_at if w in call.peers),
                "awaited": sorted(w for w in call.peers if w not in call.line_at
                                  and now - call.placed_at.get(w, 0.0) <= self.LINE_STALE),
                "lost": sorted(w for w, at in call.line_at.items()
                               if w in call.peers and now - at > self.LINE_STALE
                               and now - call.heard.get(w, 0.0) > self.LINE_STALE),
                "me": self._me(),
            }

    def line_summary(self, room: str) -> Dict[str, Any]:
        """The worst of each direction now, for the diagnostics: the share
        of the worst-heard participant's frames reaching us (line_rx), of
        ours reaching the participant who hears us worst (line_tx), and how
        many have lost their connection (line_lost). No identities."""
        state = self.line_state(room)
        rx = [h[-1] for h in state["hear_them"].values()]
        tx = [h[-1] for h in state["heard_me"].values()]
        return {"line_rx": min(rx) if rx else None,
                "line_tx": min(tx) if tx else None,
                "line_lost": len(state["lost"])}

    def connection_lost(self) -> None:
        """Our stream to the server dropped (the front-end says so; every room
        membership went with it). The call we are in stays -- its audio does
        not pass through the server -- but nothing can be said in its room
        until the room is joined again (`room_back`): no probe, no rekey, and
        a leave waits. The screens say it is reconnecting (`offline`). It ends
        after RECONNECT_GRACE if nobody's audio arrives either (`tick`).
        Idempotent."""
        with self._lock:
            room = self._active
            call = self._calls.get(room) if room else None
            if call is None or not call.joined or call.offline_since:
                return
            call.offline_since = self._clock()
            tag, peers = call.tag, len(call.peers)
        _TRACE.record("group_call", "call_connection_lost", "warning", call=tag, peers=peers)
        self._emit(GroupChanged(peer=room, change="call_reconnecting"))

    def offline(self, room: str) -> bool:
        """Whether [room]'s call is waiting for our connection to come back."""
        with self._lock:
            call = self._calls.get(room)
            return bool(call is not None and call.offline_since)

    def room_back(self, room: str) -> None:
        """We are in [room] again after our stream dropped (SecureGroups, on
        every rejoin). A leave that waited goes now. A call that was waiting
        goes on: we join it again -- a "join" for the call we are in, so each
        participant takes our destination again and answers with theirs (one
        that rebuilt its media while we were away is reached again) -- and
        "call_reconnected" says so (the app then rebuilds its media session
        if nobody's audio arrives)."""
        with self._lock:
            leave = self._unsent_leave.pop(room, None)
            call = self._calls.get(room)
            back = (call is not None and call.joined and self._active == room
                    and bool(call.offline_since))
            if back:
                away = self._clock() - call.offline_since
                call.offline_since = 0.0
                call.back_at = self._clock()
                call_id, tag = call.call_id, call.tag
        if leave is not None:
            try:
                self._control(room, {"t": "leave", "call": leave})
            except Exception as exc:
                _TRACE.record("group_call", "leave_not_sent", "warning",
                              call=_tag(leave), error=type(exc).__name__)
        if not back:
            return
        _TRACE.record("group_call", "call_reconnected", "info", call=tag,
                      away_s=int(away))
        self._emit(GroupChanged(peer=room, change="call_reconnected"))
        try:
            self._control(room, {"t": "join", "call": call_id,
                                 "dest": self._local_destination()})
        except Exception as exc:
            _TRACE.record("group_call", "rejoin_not_sent", "warning", call=tag,
                          error=type(exc).__name__)

    def participants(self, room: str) -> List[str]:
        with self._lock:
            call = self._calls.get(room)
            return sorted(call.peers) if call else []

    def ringing(self) -> List[Dict[str, str]]:
        """Rings this device may answer: fresh, from a group still here, and
        from a caller it holds verified (see `join`)."""
        return [r for r, ok in self._rings() if ok]

    def unverified_rings(self) -> List[Dict[str, str]]:
        """Fresh rings from a caller this device has not verified: not
        answerable, but said, so a screen can tell the user why."""
        return [r for r, ok in self._rings() if not ok]

    def _rings(self) -> List[Tuple[Dict[str, str], bool]]:
        with self._lock:
            now = self._clock()
            fresh = [(c, set(c.peers)) for c in self._calls.values()
                     if not c.joined and now - c.rang_at < RING_SECONDS]
        # A ring from a group that is no longer on this device (deleted while
        # it rang) is not offered -- answering it could only fail. Checked
        # outside our lock: the group's own lock is taken by is_secure, and the
        # groups call into us (set_call_handler) while holding theirs.
        gone = [c for c, _p in fresh if not self._group_alive(c.room)]
        if gone:
            with self._lock:
                for c in gone:
                    if self._calls.get(c.room) is c and not c.joined:
                        self._calls.pop(c.room, None)
                        self._ended_now(c.room, c.call_id)
        out = []
        for c, peers in fresh:
            if c in gone:
                continue
            verified = self._verified_ids(c.room)
            ok = c.starter in verified or bool(peers & verified)
            out.append(({"room": c.room, "from": c.starter, "call": c.call_id}, ok))
        return out

    def _group_alive(self, room: str) -> bool:
        """Whether [room] is still a secure group on this device. A check that
        fails counts as alive: a transient error must not end a live call."""
        try:
            return bool(self._groups.is_secure(room))
        except Exception:
            return True

    # -- media ------------------------------------------------------------------

    def send_audio(self, frame: bytes) -> int:
        """Seal one frame and send it to every participant -- and, for
        KEEP_OLD_SECONDS after one moved, to the destination they moved
        from: the same sealed packet, so no nonce is used twice. Returns how
        many participants."""
        with self._lock:
            room = self._active
            call = self._calls.get(room) if room else None
            if call is None or call.voice is None or self._paused:
                return 0
            packet = bytes(call.voice.seal(frame))
            dests = list(call.peers.values())
            count = len(dests)
            now = self._clock()
            for who, (old, until) in list(call.kept.items()):
                if now >= until or who not in call.peers:
                    del call.kept[who]
                elif old != call.peers[who]:
                    dests.append(old)
        for dest in dests:
            try:
                self._send_datagram(dest, packet)
            except Exception:
                pass
        return count

    def on_datagram(self, packet: bytes) -> bool:
        """One media packet from the network. True if it was played."""
        with self._lock:
            room = self._active
            call = self._calls.get(room) if room else None
            if call is None or call.voice is None:
                return False
            # Every epoch the call holds keys for (ROTATION): a key for
            # another epoch refuses before it decrypts or records anything.
            opened = None
            for keys in (call.newer, call.voice, call.older):
                if keys is None:
                    continue
                try:
                    opened = keys.open(packet)
                    break
                except ValueError:
                    continue
            if opened is None:
                return False
            sender, frame = opened
            try:
                who = self._groups.member_identity(room, int(sender))
            except Exception:
                return False
            if who not in call.peers:
                return False                 # not a verified participant
            call.heard[who] = self._clock()
            call.got[who] = call.got.get(who, 0) + 1
        self._on_audio(room, who, bytes(frame))
        return True

    # -- time -------------------------------------------------------------------

    def tick(self) -> None:
        """Call about once a second: ends a call whose group is gone, checks
        every participant again, admits who was verified since, ends a call
        nobody is left in, drops a previous epoch after the grace period, has
        the starter force a rekey every REKEY_SECONDS, takes out a participant
        whose app stopped (`_gone`), and ends a call our connection has been
        gone from for RECONNECT_GRACE with nobody's audio arriving
        (`connection_lost`)."""
        with self._lock:
            room = self._active
        # The group is no longer on this device -- deleted (by its owner or a
        # server admin), left, removed, or the app wiped. Its call cannot go
        # on: the keys it derives from are gone, and a call left up kept the
        # microphone live with nobody listening (device report: peers=0 while
        # capture ran on) and refused every later call as call_in_progress.
        # The front-ends close the microphone and speaker when active() goes
        # to None under them.
        if room is not None and not self._group_alive(room):
            self.hangup(room, reason="group_gone")
            return
        if room is not None:
            self._revalidate(room)
            self._admit_pending(room)
            if self._settle_alone(room):
                return
        with self._lock:
            room = self._active
            call = self._calls.get(room) if room else None
            if call is None or call.voice is None:
                return
            now = self._clock()
            if call.newer is not None and now >= call.switch_at:
                self._switch(call)
            if call.older is not None and now >= call.drop_older_at:
                call.older.zeroize()
                call.older, call.drop_older_at = None, 0.0
            # Away from the server (`connection_lost`): nothing can be said
            # in the room, so no rekey and no probe; the call ends once we
            # have been away RECONNECT_GRACE and nobody's audio arrives.
            away = bool(call.offline_since)
            lost = (away and now - call.offline_since >= self.RECONNECT_GRACE
                    and self._dead(call, now))
            due = (not away and call.starter == self._me()
                   and now - call.last_rekey >= self.REKEY_SECONDS)
            if due:
                call.last_rekey = now
            probe = (not away and self._dead(call, now)
                     and (bool(call.peers) or (bool(call.alone_since) and
                                               now - call.alone_since >= self.ORPHAN_SILENT))
                     and now - call.probed_at >= self.PROBE_GAP)
            if probe:
                call.probed_at = now
            gone = [] if away else self._gone(call, now)
            for who in gone:
                call.peers.pop(who, None)
                call.pending.pop(who, None)
                call.paused_peers.discard(who)
                self._forget_line(call, who)
            if gone and not call.peers:
                call.alone_since = call.alone_since or now
                call.emptied = True             # the last one went, as if they left
            # Away, nothing can be said in the room: no report, and the
            # window starts again when we are back.
            line = None if away else self._close_line_window(call, now)
            if away:
                call.line_since, call.got = 0.0, {}
            call_id, tag, peers = call.call_id, call.tag, len(call.peers)
        if lost:
            self._emit(GroupChanged(peer=room, change="call_connection_lost"))
            self.hangup(room, reason="connection_lost")
            return
        for who in gone:
            _TRACE.record("group_call", "participant_removed", "warning", jid=who,
                          reason="gone", peers=peers, call=tag)
            self._emit(GroupChanged(peer=room, change="call_participant_left",
                                    detail=who[:200]))
        if gone and self._settle_alone(room):
            return
        if due:
            try:
                self._groups.rekey(room)
            except Exception:
                self._emit(ErrorOccurred(peer=room, code="call_rekey_failed"))
        with self._lock:
            probe = probe and self._calls.get(room) is call and call.joined
        if probe:
            # Nobody reaches us. A room deleted without this device being told
            # answers this with <gone/>: the group ends here
            # (SecureGroups.on_room_rejected) and the call with it, at once
            # (`_on_group_gone`). A live room only hears our destination again.
            _TRACE.record("group_call", "call_probe", "info", call=tag, peers=peers)
            try:
                self._control(room, {"t": "here", "call": call_id,
                                     "dest": self._local_destination()})
            except Exception as exc:
                _TRACE.record("group_call", "call_probe_not_sent", "warning",
                              call=tag, error=type(exc).__name__)
        if line is not None:
            self._send_line(room, line, tag)

    # -- line reports (LINE_GAP) ------------------------------------------------

    def _close_line_window(self, call: "_Call", now: float) -> Optional[Dict[str, Any]]:
        """Lock held. Every LINE_GAP while in a call with anyone: what reached
        us from each participant in the window now closing -- kept
        (`hear_them`) and returned as our report. None until a window is
        full. A participant paused, or placed after the window began, is
        reported but not judged."""
        if not call.joined or not call.peers:
            call.line_since, call.got = 0.0, {}
            return None
        if not call.line_since:
            call.line_since, call.got = now, {}
            return None
        window = now - call.line_since
        if window < self.LINE_GAP:
            return None
        got = {who: call.got.get(who, 0) for who in call.peers}
        for who in call.peers:
            if who in call.paused_peers or call.placed_at.get(who, 0.0) > call.line_since:
                continue
            frames = window * 1000.0 / call.line_frame.get(who, FRAME_MS)
            pct = min(100, int(round(100.0 * got[who] / frames)))
            hist = call.hear_them.setdefault(who, [])
            hist.append(pct)
            del hist[:-LINE_HISTORY]
        call.line_since, call.got = now, {}
        return {"t": "line", "call": call.call_id, "w": round(window, 1),
                "f": self._frame_ms, "got": got}

    def _send_line(self, room: str, msg: Dict[str, Any], tag: str) -> None:
        body = json.dumps(msg, separators=(",", ":"))
        if len(CALL_PREFIX) + len(body) > MAX_CONTROL_LEN:
            # Identities too long to say in one message: none is sent, and
            # the others treat us as a client that does not report.
            return
        try:
            self._control(room, msg)
        except Exception as exc:
            _TRACE.record("group_call", "line_not_sent", "warning", call=tag,
                          error=type(exc).__name__)

    def _take_line(self, room: str, call: "_Call", sender: str, msg: Dict[str, Any]) -> None:
        """A participant's line report: how many frames of each participant
        reached them in their last window. Kept for the repair and the
        screens; refused whole if any part is out of shape."""
        got, window, frame = msg.get("got"), msg.get("w"), msg.get("f", FRAME_MS)
        if not isinstance(got, dict) or len(got) > MAX_PARTICIPANTS:
            return
        if (isinstance(window, bool) or not isinstance(window, (int, float))
                or not 1.0 <= float(window) <= 120.0):
            return
        if isinstance(frame, bool) or not isinstance(frame, int) or frame not in LINE_FRAME_MS:
            return
        for who, n in got.items():
            if (not isinstance(who, str) or not who or len(who) > MAX_ID_LEN
                    or isinstance(n, bool) or not isinstance(n, int)
                    or not 0 <= n <= 100_000):
                return
        mine = got.get(self._me())
        now = self._clock()
        with self._lock:
            if self._calls.get(room) is not call or sender not in call.peers:
                return
            call.line_at[sender] = now
            call.line_frame[sender] = frame
            began = now - float(window)
            # Nothing to judge about our line: we sent nothing on purpose
            # (paused), or a path changed after the window began (we resumed,
            # we moved, or they did).
            if (mine is None or self._paused or began < self._resumed_at
                    or began < call.moved_at or began < call.placed_at.get(sender, 0.0)):
                return
            frames = float(window) * 1000.0 / self._frame_ms
            pct = min(100, int(round(100.0 * mine / frames)))
            hist = call.heard_me.setdefault(sender, [])
            hist.append(pct)
            del hist[:-LINE_HISTORY]

    def _place(self, call: "_Call", who: str, dest: str) -> None:
        """Lock held. [who] is admitted at [dest]: newly, or moved there (a
        rebuilt destination). A new path is measured afresh, and the one
        they moved from is sent to as well for KEEP_OLD_SECONDS -- unless we
        learn of the move while away, or catching up within LINE_STALE of
        coming back (the room's replay, the answers to our join): such a
        move is of unknown age, and its old session may be long closed.
        A move is traced, `participant_moved`: the member (an alias in the
        report) and whether the old destination is kept -- never either
        destination."""
        old = call.peers.get(who)
        call.peers[who] = dest
        if old != dest:
            now = self._clock()
            call.placed_at[who] = now
            call.hear_them.pop(who, None)
            call.heard_me.pop(who, None)
            live = not call.offline_since and now - call.back_at >= self.LINE_STALE
            if old is not None and live:
                call.kept[who] = (old, now + self.KEEP_OLD_SECONDS)
            else:
                call.kept.pop(who, None)
            if old is not None:
                _TRACE.record("group_call", "participant_moved", "info", jid=who,
                              kept=who in call.kept, call=call.tag)

    @staticmethod
    def _forget_line(call: "_Call", who: str) -> None:
        """Lock held. [who] left the call: their line goes with them."""
        for table in (call.got, call.hear_them, call.heard_me, call.line_at,
                      call.line_frame, call.placed_at):
            table.pop(who, None)

    # -- from the group ---------------------------------------------------------

    def _on_group_gone(self, room: str) -> None:
        """[room]'s group is gone from this device: deleted by its creator,
        its room destroyed, or found gone by a message sent to it (a probe, a
        leave: `on_room_rejected`). Its call ends now -- and with it the
        microphone and media (`call_ended`) -- not at the next tick and never
        after ALONE_SECONDS; a ring or a newer call noted for it is dropped."""
        with self._lock:
            self._newer.pop(room, None)
            held = room in self._calls
        if held:
            self.hangup(room, reason="group_gone")

    def _on_epoch(self, room: str) -> None:
        """A commit landed: the call moves to the new epoch's keys, and every
        participant is checked against the new epoch's members -- in one
        step, so no frame is taken from someone the commit took out."""
        standing = self._standing(room)
        with self._lock:
            call = self._calls.get(room)
            if call is None or call.voice is None:
                return
            try:
                moved = self._move_keys(room, call)
            except Exception:
                failed = True
            else:
                failed = False
                if moved:
                    call.last_rekey = self._clock()
                removed = self._apply_standing(call, standing)
        if failed:
            # The call cannot follow the group: it does not go on with keys a
            # member this commit removed still holds.
            self._emit(ErrorOccurred(peer=room, code="call_rekey_failed"))
            self.hangup(room, reason="rekey_failed")
            return
        self._said_removed(room, call, removed)

    def _move_keys(self, room: str, call: _Call) -> bool:
        """Lock held. The group is in a new epoch: a RustGroupVoice for it,
        taken in routinely or strictly (ROTATION). False when the call holds
        this epoch already -- an epoch's keys are made once per call (and
        Rust refuses them twice), so no key's frame counter ever starts
        over."""
        newest = call.newer if call.newer is not None else call.voice
        held = newest.epoch
        if held is None or self._groups.epoch(room) <= held:
            return False
        fresh = self._groups.group_voice(room, bytes.fromhex(call.call_id))
        keys = self._member_keys(room, fresh.epoch)
        now = self._clock()
        routine = self._routine(room, call.member_keys, keys)
        call.member_keys = keys
        call.key_changes += 1
        if routine:
            if call.newer is not None:
                self._switch(call, "next_change")   # the change before: ours from now
            call.newer = fresh
            call.switch_at = now + self.SEND_DELAY_SECONDS
            call.keep_until = now + self.ROUTINE_KEEP_SECONDS
            _TRACE.record("group_call", "call_keys_changed", "info",
                          call=call.tag, kind="routine", changes=call.key_changes)
            return True
        # Strict: whoever this commit removed holds every older epoch, so we
        # send under the new one at once and keep the last one only for
        # frames already in flight.
        keep = call.newer if call.newer is not None else call.voice
        for old in (call.voice, call.newer, call.older):
            if old is not None and old is not keep:
                old.zeroize()
        call.voice, call.newer, call.older = fresh, None, keep
        call.switch_at = 0.0
        call.drop_older_at = now + self.GRACE_SECONDS
        _TRACE.record("group_call", "call_keys_changed", "info",
                      call=call.tag, kind="strict", changes=call.key_changes)
        return True

    def _switch(self, call: _Call, why: str = "on_time") -> None:
        """Lock held. Our frames go under the newer epoch from now; the one
        we sent under is kept for receiving until `keep_until`. Traced with
        why now: `on_time` (SEND_DELAY_SECONDS after the change), `joiner`
        (someone joined in the newer epoch) or `next_change` (another change
        came first). A strict change moves our frames at once, so its
        `call_keys_changed` line is the move too."""
        if call.older is not None:
            call.older.zeroize()
        call.older, call.voice, call.newer = call.voice, call.newer, None
        call.drop_older_at, call.switch_at = call.keep_until, 0.0
        _TRACE.record("group_call", "call_sending_moved", "info",
                      call=call.tag, why=why)

    def _routine(self, room: str, before: Dict[str, str], after: Dict[str, str]) -> bool:
        """Lock held. Whether a commit left the group's members as they were:
        the same people, and every key that changed changed by its owner's
        own update, signed by the old key (SecureGroups.rotated). A member
        added, removed or replaced -- a new leaf under an old name -- or a
        group that cannot be read, is not routine."""
        if not before or not after or set(before) != set(after):
            return False
        rotated = getattr(self._groups, "rotated", None)
        for who, key in after.items():
            if key != before[who] and (rotated is None
                                       or not rotated(room, who, before[who], key)):
                return False
        return True

    def _member_keys(self, room: str, epoch: Optional[int]) -> Dict[str, str]:
        """identity -> key fingerprint of every member, us included, in
        [epoch]. Empty -- and the next key change strict -- when the group
        cannot be read or is no longer in [epoch]: a commit taken meanwhile
        must not be judged by the members of the one before."""
        try:
            if epoch is None or self._groups.epoch(room) != epoch:
                return {}
            keys = {m["jid"]: m["fingerprint"] for m in self._groups.members(room)}
            return keys if self._groups.epoch(room) == epoch else {}
        except Exception:
            return {}

    def key_changes(self, room: str) -> int:
        """How many times the keys of the call in [room] have changed, 0 with
        no call (GroupCallBridge restarts its silence clock on each)."""
        with self._lock:
            call = self._calls.get(room)
            return call.key_changes if call is not None else 0

    def _on_control(self, room: str, sender: str, verified: bool, payload: str) -> None:
        if len(payload) > MAX_CONTROL_LEN:
            return
        try:
            msg = _actions.loads_bounded(payload)    # J14: depth bounded
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        kind, call_id = msg.get("t"), msg.get("call")
        if not isinstance(call_id, str) or len(call_id) != 32 or not all(
                c in "0123456789abcdef" for c in call_id):
            return
        if sender == self._me():
            return
        if kind == "ring" and self.too_large(room):
            return                              # text only: see MAX_PARTICIPANTS
        other = None                            # our call, when this is for another
        with self._lock:
            ended = call_id in self._ended.get(room, ())
        if ended:
            # A call that ended here: its late messages change nothing.
            _TRACE.record("group_call", "control_for_ended_call", "info",
                          kind=str(kind)[:16], call=_tag(call_id))
            return
        trusted = self._verified_ids(room) if kind == "ring" else set()
        with self._lock:
            call = self._calls.get(room)
            if kind == "ring":
                if call is None:
                    replace = True
                elif call.call_id == call_id:
                    replace = False             # the same ring again
                elif call.joined:
                    replace = False             # we are in another call here
                else:
                    # A new call replaces one we never joined: the record of
                    # an unanswered (or ended) ring used to stay forever, and
                    # every later ring in that room was ignored. Except two
                    # rings at once from two callers we may answer: the lower
                    # id wins on every device (`_take_up`).
                    replace = (call.starter == sender
                               or self._clock() - call.rang_at >= RING_SECONDS
                               or call.starter not in trusted
                               or call_id < call.call_id)
                if replace:
                    if call is not None:
                        self._ended_now(room, call.call_id)
                    self._calls[room] = _Call(room=room, call_id=call_id, starter=sender,
                                              rang_at=self._clock(), tag=_tag(call_id))
                    ring = "new"
                elif call.joined and call.call_id != call_id:
                    ring = "newer"
                    other = call
                else:
                    ring = ""
                    if call.call_id != call_id:
                        _TRACE.record("group_call", "ring_not_taken", "info",
                                      reason="lower_call_rings", call=_tag(call_id),
                                      ours=call.tag)
            elif call is None:
                return
            elif call.call_id != call_id:
                if not call.joined:
                    return                      # another call's; we answer ours
                other = call
                ring = ""
            else:
                ring = ""
        if other is not None:
            self._for_another_call(room, other, kind, call_id, sender, verified, msg)
            return
        if kind == "ring":
            if ring == "new":
                if verified:
                    self._emit(GroupChanged(peer=room, change="call_ringing",
                                            detail=sender[:200]))
                else:
                    # Not answerable here (see `join`); said, not offered.
                    _TRACE.record("group_call", "ring_not_offered", "warning",
                                  reason="caller_unverified", jid=sender,
                                  call=_tag(call_id))
                    self._emit(GroupChanged(peer=room, change="call_ringing_unverified",
                                            detail=sender[:200]))
            return
        if kind == "join":
            dest = msg.get("dest")
            if not isinstance(dest, str) or not dest or len(dest) > MAX_DEST_LEN:
                return
            if not verified:
                # Not admitted -- and REMEMBERED. Members verify each other
                # through the creator's vouch, which can reach us after the
                # join it vouches for (the joiner's SMP finishes on its side
                # first). A refusal used to be final: the joiner was never
                # looked at again and the call stayed one short (device test,
                # 2026-11-06). `_admit_pending` lets them in once verified.
                self._hold_pending(room, call, sender, dest)
                return
            with self._lock:
                if sender not in call.peers and len(call.peers) + 1 >= self.MAX_PARTICIPANTS:
                    full = True
                else:
                    self._place(call, sender, dest)
                    call.pending.pop(sender, None)
                    call.alone_since = 0.0
                    full = False
                    if call.newer is not None:
                        # Read in the newer epoch, so said from it: whoever
                        # joins now holds that one alone (ROTATION). Ours go
                        # under it at once rather than SEND_DELAY_SECONDS on.
                        self._switch(call, "joiner")
                joined = call.joined
            if full:
                _TRACE.record("group_call", "call_full", "warning",
                              peers=len(call.peers))
                self._emit(ErrorOccurred(peer=room, code="call_full"))
                return
            _TRACE.record("group_call", "participant_added", "info",
                          jid=sender, via="join", peers=len(call.peers), call=call.tag)
            self._emit(GroupChanged(peer=room, change="call_participant", detail=sender[:200]))
            if joined:
                # They may have missed our join: say it again, once per joiner.
                self._control(room, {"t": "here", "call": call_id,
                                     "dest": self._local_destination()})
        elif kind == "here":
            dest = msg.get("dest")
            if not (isinstance(dest, str) and 0 < len(dest) <= MAX_DEST_LEN):
                return
            if not verified:
                self._hold_pending(room, call, sender, dest)
                return
            with self._lock:
                added = sender not in call.peers and len(call.peers) + 1 < self.MAX_PARTICIPANTS
                if sender in call.peers or added:
                    self._place(call, sender, dest)
                    call.pending.pop(sender, None)
                    call.alone_since = 0.0
            if added:
                _TRACE.record("group_call", "participant_added", "info",
                              jid=sender, via="here", peers=len(call.peers), call=call.tag)
        elif kind == "line":
            if verified:
                self._take_line(room, call, sender, msg)
        elif kind == "pause":
            if verified:
                with self._lock:
                    if msg.get("on") is True:
                        call.paused_peers.add(sender)
                    else:
                        call.paused_peers.discard(sender)
        elif kind == "leave":
            with self._lock:
                was = sender in call.peers
                call.peers.pop(sender, None)
                call.pending.pop(sender, None)
                call.paused_peers.discard(sender)
                self._forget_line(call, sender)
                # The caller hung up before we answered: stop ringing.
                if not call.joined and sender == call.starter:
                    if self._calls.get(room) is call:
                        self._calls.pop(room, None)
                    self._ended_now(room, call.call_id)
                elif call.joined and not call.peers and not call.alone_since:
                    call.alone_since = self._clock()
                if call.joined and was and not call.peers:
                    call.emptied = True             # the last one left
                joined, peers = call.joined, len(call.peers)
            if was:
                _TRACE.record("group_call", "participant_removed", "info", jid=sender,
                              reason="left", peers=peers, call=call.tag)
            self._emit(GroupChanged(peer=room, change="call_participant_left",
                                    detail=sender[:200]))
            if joined:
                self._settle_alone(room)

    def _for_another_call(self, room: str, ours: "_Call", kind: str, call_id: str,
                          sender: str, verified: bool, msg: Dict[str, Any]) -> None:
        """A control message for a call other than the one this device holds
        for [room]. Never applied to ours. A member is in at most one call:
        ringing or joining another one shows they left ours (their "leave"
        may have been lost to a commit in the room), and a newer call is
        remembered, to be taken up once ours has nobody left."""
        if kind not in ("ring", "join", "here"):
            _TRACE.record("group_call", "control_for_other_call", "info", kind=kind,
                          call=_tag(call_id), ours=ours.tag)
            return
        with self._lock:
            if self._calls.get(room) is not ours:
                return
            was = sender in ours.peers
            ours.peers.pop(sender, None)
            ours.pending.pop(sender, None)
            ours.paused_peers.discard(sender)
            if ours.joined and not ours.peers and not ours.alone_since:
                ours.alone_since = self._clock()
            if ours.joined and was and not ours.peers:
                ours.emptied = True                 # the last one moved on
            newer = self._newer.get(room)
            if kind == "ring" and verified:
                if newer is None or newer["call"] != call_id:
                    newer = {"call": call_id, "starter": sender,
                             "rang_at": self._clock(), "peers": {}}
                    self._newer[room] = newer
            if (newer is not None and newer["call"] == call_id and verified
                    and kind in ("join", "here")):
                dest = msg.get("dest")
                if isinstance(dest, str) and 0 < len(dest) <= MAX_DEST_LEN:
                    newer["peers"][sender] = dest
            peers = len(ours.peers)
        if was:
            _TRACE.record("group_call", "participant_removed", "info", jid=sender,
                          reason="moved_to_newer_call", peers=peers, call=ours.tag)
            self._emit(GroupChanged(peer=room, change="call_participant_left",
                                    detail=sender[:200]))
        if kind == "ring":
            _TRACE.record("group_call", "ring_while_in_call", "info",
                          call=_tag(call_id), ours=ours.tag, verified=verified)
        if ours.joined:
            self._settle_alone(room)

    # -- who is in the call ----------------------------------------------------

    def _standing(self, room: str) -> Optional[Tuple[Set[str], Set[str]]]:
        """(members, verified): who else is in the group now, and whom this
        device holds a verified binding for (their current key). None if the
        group cannot be read."""
        try:
            listed = self._groups.members(room)
        except Exception:
            return None
        return ({m["jid"] for m in listed if not m["me"]},
                {m["jid"] for m in listed if m["verified"] and not m["me"]})

    def _verified_ids(self, room: str) -> Set[str]:
        """Fails closed: nobody is verified when the group cannot be read."""
        standing = self._standing(room)
        return standing[1] if standing is not None else set()

    def _apply_standing(self, call: "_Call",
                        standing: Optional[Tuple[Set[str], Set[str]]]) -> List[Tuple[str, str]]:
        """Lock held. Drop every admitted participant who is not a verified
        member now: back to pending if still a member (re-admitted once
        verified again), gone if not. Unreadable standing admits nobody.
        Returns [(identity, reason)]."""
        members, verified = standing if standing is not None else (set(), set())
        removed = []
        for who in list(call.peers):
            if who in verified:
                continue
            dest = call.peers.pop(who)
            call.paused_peers.discard(who)
            self._forget_line(call, who)
            if standing is None:
                call.pending[who] = dest        # re-admitted once readable again
                removed.append((who, "unreadable"))
            elif who in members:
                call.pending[who] = dest
                removed.append((who, "unverified"))
            else:
                call.pending.pop(who, None)
                removed.append((who, "not_member"))
        if standing is not None:
            for who in [p for p in call.pending if p not in members]:
                call.pending.pop(who, None)
        if removed and call.joined and not call.peers and not call.alone_since:
            call.alone_since = self._clock()
        return removed

    def _revalidate(self, room: str) -> None:
        """Every admitted participant must be a verified member NOW, not only
        when they joined: a removal, a new leaf under their name or a lost
        verification takes them out of the call (`_apply_standing`)."""
        standing = self._standing(room)
        with self._lock:
            call = self._calls.get(room)
            if call is None:
                return
            removed = self._apply_standing(call, standing)
        self._said_removed(room, call, removed)

    def _said_removed(self, room: str, call: "_Call", removed: List[Tuple[str, str]]) -> None:
        for who, why in removed:
            _TRACE.record("group_call", "participant_removed", "warning", jid=who,
                          reason=why, peers=len(call.peers), call=call.tag)
            self._emit(GroupChanged(peer=room, change="call_participant_left",
                                    detail=who[:200]))

    def _dead(self, call: "_Call", now: float) -> bool:
        """Lock held. Nobody in [call] reaches us: no participant admitted, or
        every one who has not paused silent for ORPHAN_SILENT (participants
        send continuously unless paused; everyone paused is a quiet call, not
        a dead one). Silence counts from a participant's last frame
        (`on_datagram`), or from when this first saw them admitted."""
        for who in [w for w in call.heard if w not in call.peers]:
            del call.heard[who]                 # left: coming back starts afresh
        if not call.peers:
            return True
        live = [w for w in call.peers if w not in call.paused_peers]
        for who in live:
            call.heard.setdefault(who, now)
        return bool(live) and all(now - call.heard[w] >= self.ORPHAN_SILENT for w in live)

    def _gone(self, call: "_Call", now: float) -> List[str]:
        """Lock held. Participants whose app stopped mid-call without a
        "leave" (device test, 2026-12-16: the desktop's app stopped, the
        Pixel hung up, and the other phone stayed in the call with the
        desktop listed in it, microphone on, until its own connection dropped
        4.5 minutes later). Gone: they have sent line reports in this call,
        and for LINE_STALE + RECONNECT_GRACE no report, no frame and no new
        destination of theirs has reached us while we could hear the room --
        `lost` in `line_state` for as long as a participant whose connection
        dropped has to come back. Taken out as one who said "leave", their
        "join" or "here" admits them again. One who never reports (an older
        client) is never gone, as before; nor is anyone while we are away."""
        if not call.joined or call.offline_since:
            return []
        quiet = self.LINE_STALE + self.RECONNECT_GRACE
        since = max(call.joined_at, call.back_at)
        gone = []
        for who in call.peers:
            at = call.line_at.get(who)
            if at is None:
                continue
            last = max(at, call.heard.get(who, 0.0), call.placed_at.get(who, 0.0), since)
            if now - last > quiet:
                gone.append(who)
        return sorted(gone)

    def _could_take(self, room: str, start: bool) -> bool:
        """Whether starting ([start]) or joining [room]'s call could go ahead
        once nothing else is up -- the checks `start` and `join` make: to
        start, someone here verified and no ring to answer instead; to join,
        a fresh ring from a caller (or with a participant) held verified."""
        verified = self._verified_ids(room)
        with self._lock:
            ring = self._calls.get(room)
            fresh = (ring is not None and not ring.joined
                     and self._clock() - ring.rang_at < RING_SECONDS)
            if start:
                return bool(verified) and not (fresh and ring.starter in verified)
            return fresh and (ring.starter in verified or bool(set(ring.peers) & verified))

    def _gives_way(self, call: "_Call", now: float) -> bool:
        """Lock held. Whether [call] ends for a call in another group: nobody
        reaches it (`_dead`) -- unless it is our own call still ringing out,
        which is waiting for answers, not dead."""
        if (call.starter == self._me() and not call.peers
                and now - call.rang_at < RING_SECONDS):
            return False
        return self._dead(call, now)

    def _settle_alone(self, room: str) -> bool:
        """Our call has nobody admitted: take up a newer call rung in the
        group by a member we hold verified, or end once ALONE_SECONDS have
        passed -- ALL_LEFT_SECONDS when everyone who was in it left, once its
        ring can no longer be answered. True if our call ended."""
        with self._lock:
            call = self._calls.get(room)
            if call is None or not call.joined:
                return False
            if call.peers:
                call.alone_since = 0.0
                call.emptied = False
                return False
            now = self._clock()
            if not call.alone_since:
                call.alone_since = now
            newer = self._newer.get(room)
            if call.emptied and not call.pending:
                due = max(call.alone_since + self.ALL_LEFT_SECONDS,
                          call.rang_at + RING_SECONDS)
            else:
                due = call.alone_since + self.ALONE_SECONDS
            expired = now >= due
        if newer is not None and self._take_up(room, call, newer):
            return True
        if expired:
            self.hangup(room, reason="alone")
            return True
        return False

    def _take_up(self, room: str, ours: "_Call", newer: Dict[str, Any]) -> bool:
        """End our empty call for the newer one rung in the group (`hangup`
        offers it, as if its ring had just arrived). Only from a member we
        hold verified, while fresh.

        Two calls rung at once (each caller pressed Call before the other's
        ring arrived): each would take up the other's and both end up alone.
        While our own ring is still fresh, the call with the LOWER id wins,
        on every device, as group verification settles two runs."""
        now = self._clock()
        if (now - newer["rang_at"] >= RING_SECONDS
                or newer["starter"] not in self._verified_ids(room)):
            with self._lock:
                if self._newer.get(room) is newer:
                    self._newer.pop(room, None)
            return False
        if (ours.starter == self._me() and now - ours.rang_at < RING_SECONDS
                and newer["call"] > ours.call_id):
            return False                    # ours wins; theirs comes to us
        self.hangup(room, reason="superseded")
        return True

    def _offer_newer(self, room: str) -> bool:
        """Ring the newer call noted for [room], if there is no call here
        now, it is fresh, and its caller is verified here."""
        with self._lock:
            newer = self._newer.pop(room, None)
            if newer is None or room in self._calls:
                return False
            fresh = self._clock() - newer["rang_at"] < RING_SECONDS
        if not fresh or newer["starter"] not in self._verified_ids(room):
            return False
        with self._lock:
            if room in self._calls or newer["call"] in self._ended.get(room, ()):
                return False
            call = _Call(room=room, call_id=newer["call"], starter=newer["starter"],
                         rang_at=newer["rang_at"], tag=_tag(newer["call"]))
            call.peers.update(newer["peers"])
            self._calls[room] = call
        _TRACE.record("group_call", "ring_taken_up", "info", call=call.tag,
                      peers=len(call.peers))
        self._emit(GroupChanged(peer=room, change="call_ringing",
                                detail=call.starter[:200]))
        return True

    # -- members who joined before we verified them ------------------------------

    def _hold_pending(self, room: str, call: "_Call", sender: str, dest: str) -> None:
        """Keep an unverified joiner's announcement for `_admit_pending`.
        Bounded by the call's size; said (and traced) once per joiner."""
        with self._lock:
            first = sender not in call.pending
            if first and len(call.pending) >= self.MAX_PARTICIPANTS:
                return
            call.pending[sender] = dest
        if first:
            _TRACE.record("group_call", "join_refused_unverified", "warning",
                          jid=sender, peers=len(call.peers), call=call.tag)
            self._emit(GroupChanged(peer=room, change="call_refused_unverified",
                                    detail=sender[:200]))

    def _admit_pending(self, room: str) -> None:
        """Admit pending joiners this device has since verified, and say our
        destination again so they admit us. Verification is read the same way
        the control messages are judged (`members()`: the binding's key is
        the member's current key, and it is verified). Asked outside our lock:
        the groups take their own, and call into us while holding it."""
        with self._lock:
            call = self._calls.get(room)
            if call is None or not call.joined or not call.pending:
                return
            waiting = list(call.pending)
        verified = self._verified_ids(room)
        if not verified:
            return
        admitted = []
        with self._lock:
            if self._calls.get(room) is not call:
                return
            for who in waiting:
                if who not in verified or who not in call.pending:
                    continue
                if who not in call.peers and len(call.peers) + 1 >= self.MAX_PARTICIPANTS:
                    break
                self._place(call, who, call.pending.pop(who))
                admitted.append(who)
            if admitted:
                call.alone_since = 0.0
            call_id, peers = call.call_id, len(call.peers)
        for who in admitted:
            _TRACE.record("group_call", "participant_added", "info",
                          jid=who, via="verified_later", peers=peers, call=call.tag)
            self._emit(GroupChanged(peer=room, change="call_participant", detail=who[:200]))
        if admitted:
            self._control(room, {"t": "here", "call": call_id,
                                 "dest": self._local_destination()})

    # -- inside -------------------------------------------------------------------

    #: Ended call ids remembered per group.
    MAX_ENDED = 64

    def _ended_now(self, room: str, call_id: str) -> None:
        """Lock held. Remember that [call_id] ended on this device."""
        ended = self._ended.setdefault(room, collections.OrderedDict())
        ended[call_id] = True
        while len(ended) > self.MAX_ENDED:
            ended.popitem(last=False)

    def _me(self) -> str:
        return self._groups.account

    def _verified_members(self, room: str) -> List[str]:
        return sorted(self._verified_ids(room))

    def _control(self, room: str, msg: Dict[str, Any]) -> None:
        self._groups.send_control(room, CALL_PREFIX + json.dumps(msg, separators=(",", ":")))
