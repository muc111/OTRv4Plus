# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""OTRv4Plus secure groups (MLS) for the terminal XMPP client.

WHAT THIS IS
============
The terminal client's half of the SAME secure groups the Android app has, so
Termux users and Android users can sit in one MLS group:

    Termux A --+                                       +-- Android C
               +-- XMPP room: ?OTRv4MLS1:<base64> -----+
    Termux B --+    setup over OTRv4+: ?OTRv4-MLS:...  +

NOTHING HERE IS CRYPTOGRAPHY, AND NOTHING HERE IS A SECOND WIRE FORMAT.
Every group operation goes through `android_bridge.groups.SecureGroups` --
the class the Android app uses, unchanged -- which in turn calls the Rust
core's `RustMlsClient` (OpenMLS). Keys, epochs, membership, encryption,
authentication, replay and epoch checks, and the sealed state at rest are all
in Rust. `SecureGroups` owns the room framing, fragmentation, the OTRv4+ setup
signals, the SMP binding and the fail-closed rules. This module only:

  * joins, creates and leaves the XMPP room (XEP-0045) the way the Android
    transport does -- an instant room, our nick = our JID's localpart;
  * hands every room body to `SecureGroups.on_room_body`, our own reflection
    included (a commit learns it won the epoch by coming back);
  * carries the setup signals inside the terminal client's OTRv4+ sessions,
    exactly as `OtrApp._send_group_signal` does -- never in the clear, never a
    handshake started on their behalf;
  * prints what `SecureGroups` reports.

FAIL CLOSED
===========
A secure room has no plaintext. `send` raises rather than posting text; an
inbound plaintext body in a secure room is refused and reported; a frame that
does not decrypt is dropped and counted, and after a few the user is told
their group state may be behind and how to recover (remove and re-invite --
MLS has no resynchronisation here, and none is invented).

PERSISTENCE (terminal only)
===========================
The sealed group state lives in `~/.otrv4plus/xmpp/groups/` and is sealed by
Rust under a device key file beside it, exactly as on Android. An ordinary
/quit KEEPS it (`close`: sealed, then zeroized in memory); /wipe destroys it
with everything else (`wipe`). Android's Wipe & Exit is untouched.
"""
from __future__ import annotations

import otrv4plus_repo  # noqa: F401  (android_bridge importable from client/)
import asyncio
import otrv4plus_tasks as _tasks
import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import otrv4plus_muc as _muc
from otrv4plus_sanitise import sanitise as _sanitise_text
from android_bridge.events import (ErrorOccurred, FileTransferChanged,
                                   GroupChanged, GroupInvite, KeysPublished,
                                   RoomMessageReceived, SecurityState,
                                   security_state_from_level)
from android_bridge.groups import (ROOM_PREFIX, SIGNAL_PREFIX, GroupError,
                                   SecureGroups, is_group_signal)

__all__ = ["TermuxGroups", "HELP", "is_group_signal", "ROOM_PREFIX",
           "SIGNAL_PREFIX"]

#: Frames for a room we have accepted an invitation to, but whose Welcome has
#: not arrived yet (it travels over OTRv4+, which over I2P can be slower than
#: the room). Bounded, and dropped if the Welcome does not come.
PREJOIN_MAX = 64
PREJOIN_TTL = 600.0
#: After this many undecryptable frames in a row, say what it means.
STALE_WARN_AFTER = 3
#: How long a room join may take (a cold I2P tunnel is slow).
JOIN_TIMEOUT = 120
#: The `/group` verbs; any other first word is read as a room name.
VERBS = frozenset(("help", "?", "create", "invite", "invites", "accept", "decline",
                   "say", "members", "verify", "smp", "sendkeys", "remove", "removefailed", "rekey",
                   "leave", "delete", "call", "answer", "hangup", "pause", "calls",
                   "list", "sendfile", "files"))

HELP = """\
  Secure groups (MLS; the room sees ciphertext only). <room> can be just its
  name (mls3), <jid> just the user name (bob): your server is filled in.
  /group create <room>                  new room + MLS group, you its only member
  /group invite <room> <jid>            invite over your OTRv4+ session with them
  /group invites                        invitations waiting for you
  /group accept <room>                  join the room and answer the invitation
  /group decline <room>
  /group say <room> <text>              send an encrypted message to the group
  /group <room> [text]                  switch to the group (and send text)
  /to <room or user>                    talk to a group or a contact: then just type
  /group members <room>                 members, fingerprints, verified or not
  /group verify <room>                  verify every member with the group
                                        passphrase (also /smp in a group); only
                                        verified members are in group calls
  /group sendkeys <room>                send your group key to each member (verified
                                        once you have done 1:1 /smp with them)
  /group remove <room> <jid>            remove a member (new epoch; the creator)
  /group removefailed <room>            remove everyone whose verification failed
                                        (one attempt each; the creator)
  /group rekey <room>                   fresh key for you (post-compromise)
  /group leave <room>                   forget the group's keys here and leave
  /group delete <room>                  delete the group for everyone (its creator)
  /group list                           your secure groups
  /group call <room>                    start a group voice call (verified members)
  /group answer <room>                  join a call you were rung for
  /group hangup  (or /hangup)           leave the call (its keys are destroyed)
  /group pause   (or /pause)            stop/resume sending your audio, stay in it
  /group calls                          calls ringing, and who is in yours
  /group sendfile <room> [path]         send a file to the group (every member
                                        verified); asks y/n to remove hidden
                                        information (location, camera) first.
                                        Also /sendfile while talking to a group
  /group files                          group files: offered, moving, received
                                        (accept with y/n, or /transfer accept <id>)
  /wipe                                 destroy ALL local state (groups too) and exit"""


def _room_was_created(join_result: Any) -> bool:
    """Whether `join_muc_wait`'s answer says the join created the room
    (XEP-0045 status 201)."""
    try:
        own = join_result[0] if isinstance(join_result, tuple) else join_result
        return 201 in {int(c) for c in own["muc"]["status_codes"]}
    except Exception:
        return False


_FILE_END_WORDS = {
    ("declined", ""): "declined",
    ("cancelled", "by_us"): "cancelled",
    ("cancelled", "by_peer"): "the sender cancelled it",
    ("cancelled", "expired"): "no longer offered (offers last 30 minutes)",
    ("cancelled", "unverified_member"): "stopped: an unverified member joined the group",
    ("failed", "lost_chunk"): "failed: pieces went missing; ask for it again",
    ("failed", "verify_failed"): "failed: it did not match its checksum and was thrown away",
    ("failed", "transport"): "failed: it could not be written to storage",
}


def _file_end_words(state: str, reason: str) -> str:
    """How a group file ended, in words (codes from the engine)."""
    return _FILE_END_WORDS.get((state, reason or ""),
                               "%s%s" % (state, (" (%s)" % reason) if reason else ""))


def _human(size: int) -> str:
    for unit in ("B", "KB", "MB"):
        if size < 1024 or unit == "MB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (size, unit)
        size /= 1024.0
    return "%d B" % size


def _canon(jid: str) -> str:
    """A bare JID, lower case -- the same key `SecureGroups` and the OTR engine
    use for a peer."""
    return str(jid or "").strip().split("/", 1)[0].lower()


class TermuxGroups:
    """Secure groups for one terminal client (`host`: an OTRv4PlusXMPP).

    The host provides: `otr` (the EnhancedSessionManager), `send_message`
    (slixmpp), `send_otr_fragmented`, and slixmpp's plugin lookup. `printer`
    is the terminal's `print` (whose session log redacts message bodies).
    """

    #: The longest line printed (a room message's own bound, MAX_ROOM_MESSAGE).
    MAX_PRINTED = 1 << 20

    def __init__(self, host: Any, state_dir: Optional[str],
                 printer: Callable[..., None] = print, *, core: Any = None,
                 clock: Callable[[], float] = time.time):
        self.host = host
        # Every line printed here can carry others' text -- a member's
        # message, an occupant's, a nickname, an invitation's room name --
        # and none of ours has a line break or a colour of its own. So each
        # goes out sanitised whole, as the 1:1 path sanitises a peer's text:
        # a line break in a message must not start a line of its own (a fake
        # "[group ...]" line under the "NOT end-to-end encrypted" one), nor
        # a control character reach the terminal.
        self._print = lambda *parts, **kw: printer(
            *(_sanitise_text(p, self.MAX_PRINTED) for p in parts), **kw)
        self._clock = clock
        self.groups = SecureGroups(send_room=self._send_room,
                                   send_room_volatile=self._send_room_volatile,
                                   send_private=self._send_private,
                                   emit=self._on_event,
                                   peer_security=self._peer_security,
                                   state_dir=state_dir, core=core, clock=clock)
        #: Files to the whole group, over MLS (android_bridge.group_files):
        #: the same protocol as the app, so a file crosses between them.
        from android_bridge.group_files import GroupFiles
        self.files = GroupFiles(self.groups, emit=self._on_event, clock=clock)
        #: The incoming group file a bare y/n answers (with _prompt "file").
        self._prompt_file = ""
        self._nicks: Dict[str, str] = {}               # room -> our nick in it
        self._prejoin: Dict[str, List[Tuple[float, str, str, float, bool]]] = {}
        self._stale_run: Dict[str, int] = {}
        #: Group voice (android_bridge.group_call + otrv4plus_groupcall),
        #: made on first use so a client that never calls opens nothing.
        self._invite_after_otr: Dict[str, List[str]] = {}
        #: peer -> rooms whose invitation we accepted while no OTRv4+ session
        #: with the inviter was up (it had ended, or was being replaced): the
        #: answer goes when one is.
        self._accept_after_otr: Dict[str, List[str]] = {}
        self._calls = None
        self._media = None
        self._call_tick = None
        self._rejected_said: Dict[str, float] = {}     # room -> when we said so
        #: What a bare y/n answers: (kind, room, when asked); kind is
        #: "invite" or "verify".
        self._prompt: Optional[Tuple[str, str, float]] = None
        #: Group verification with the group's passphrase (group calls).
        from android_bridge.group_verify import GroupVerify
        self.verify = GroupVerify(self.groups, emit=self._on_event,
                                  core=core, clock=clock)
        #: Calls from a verified member are joined without asking (owner
        #: design, 2026-10-10); /pause and /hangup are the way out.
        self.auto_join_calls = True
        self._opened = False

    # -- lifecycle ----------------------------------------------------------

    @property
    def available(self) -> bool:
        try:
            return self.groups.available
        except Exception:
            return False

    def open(self, account: str) -> bool:
        """Open (or reopen, after a restart) this account's groups."""
        try:
            self.groups.open(_canon(account))
        except GroupError as exc:
            if exc.code == "groups_unavailable":
                self._print("[group] this build of the Rust core has no group "
                            "encryption (rebuild with: maturin develop "
                            "--release --features mls)")
            elif exc.code == "state_in_use":
                self._print("[group] another otrv4plus client for this account "
                            "is still running and holds its secure groups. Quit "
                            "it (or: pkill -f otrv4plus_xmpp) and start again.")
            else:
                self._print("[group] could not open group state (%s)" % exc.code)
            return False
        self._opened = True
        # Listen for calls now, not on this client's first /group call: the
        # call handler is what hears a ring, and until rc.48 it was only set
        # up by a call command -- so a Termux client that had not made one
        # dropped every ring (an app's call showed "in call" with nobody
        # joining). Same as the app (group_call_bridge).
        self._group_calls()
        rooms = self.groups.rooms()
        if rooms:
            self._print("[group] %d secure group(s) restored: %s"
                        % (len(rooms), ", ".join(rooms)))
            if len(rooms) == 1:
                self._activate(rooms[0], only_if_idle=True)
            else:
                self._print("[group] /to <name> to talk in one of them")
        return True

    def close(self) -> None:
        """/quit: seal to disk, zeroize in memory, keep the files."""
        self._hangup()
        self.files.close()
        try:
            self.groups.close()
        except Exception:
            pass

    def wipe(self) -> None:
        """/wipe: every group secret destroyed and the state files removed."""
        self._hangup()
        self.files.close()
        try:
            self.groups.wipe()
        except Exception:
            pass
        self._prejoin.clear()
        self._nicks.clear()

    # -- what SecureGroups needs from this client ---------------------------

    def _peer_security(self, peer: str) -> SecurityState:
        """The engine's level for this peer, the same mapping the Android
        bridge uses. Anything unreadable is PLAINTEXT (fail safe)."""
        try:
            return security_state_from_level(
                self.host.otr.get_security_level(_canon(peer)))
        except Exception:
            return SecurityState.PLAINTEXT

    def _send_private(self, peer: str, text: str) -> None:
        """Inside an encrypted OTRv4+ session or not at all -- the rule
        `OtrApp._send_group_signal` enforces on Android."""
        peer = _canon(peer)
        engine = self.host.otr
        has = getattr(engine, "has_encrypted_session", None)
        if has is None or not has(peer):
            raise GroupError("otr_required")
        frame, should_send = engine.handle_outgoing_message(peer, text)
        if not (should_send and frame):
            raise GroupError("otr_required")
        self.host.send_otr_fragmented(
            peer, frame if isinstance(frame, str) else frame.decode("utf-8"))

    def _send_room_volatile(self, room: str, body: str) -> None:
        """A group file's piece: with the no-store hint (XEP-0334), so the
        room keeps it out of the history a returning member catches up from."""
        self._send_room(room, body, volatile=True)

    def _send_room(self, room: str, body: str, volatile: bool = False) -> None:
        # Paced fragments (RoomPacer) are sent from a timer thread, and
        # slixmpp's send queue is not thread-safe: hand those to the loop.
        loop = getattr(self.host, "loop", None)

        def send():
            if not volatile:
                self.host.send_message(mto=room, mbody=body, mtype="groupchat")
                return
            msg = self.host.make_message(mto=room, mbody=body, mtype="groupchat")
            msg.append(_muc.no_store_hint())
            msg.send()
        if loop is not None and loop.is_running():
            try:
                running = asyncio.get_running_loop()
            except RuntimeError:
                running = None
            if running is not loop:
                loop.call_soon_threadsafe(send)
                return
        send()

    # -- inbound --------------------------------------------------------------

    def on_signal(self, peer: str, text: str) -> None:
        """A `?OTRv4-MLS:` body that arrived INSIDE an OTRv4+ session (the
        caller decrypted it). Never shown as chat."""
        if not self._opened:
            self._print("[group] group setup message from %s ignored: groups "
                        "are not open" % _canon(peer)[:64])
            return
        try:
            self.groups.on_signal(_canon(peer), text)
        except GroupError as exc:
            self._print("[group] setup message from %s refused (%s)"
                        % (_canon(peer)[:64], exc.code))

    def on_groupchat(self, stanza: Any) -> None:
        """slixmpp's `groupchat_message`, read the way the Android transport
        reads it (`XmppTransport._on_groupchat`)."""
        try:
            sender = stanza["from"]
            room = _canon(str(sender.bare))
            nick = str(sender.resource or "")
            body = stanza["body"] or ""
        except Exception:
            return
        if not body or not nick:
            return
        own = nick == self._nicks.get(room)
        # Our own reflection is dropped -- except MLS frames and fragments,
        # which a commit needs to learn it won the epoch.
        if own and not body.startswith((ROOM_PREFIX, "?OTRv4F|")):
            return
        stamp = 0.0
        try:
            delay = stanza["delay"]["stamp"]
            if delay:
                stamp = delay.timestamp()
        except Exception:
            stamp = 0.0
        # A delayed message is the room's history, replayed on joining.
        self.on_room_body(room, nick, body, stamp or self._clock(), own=own,
                          history=bool(stamp))

    def on_room_body(self, room: str, nick: str, body: str, timestamp: float,
                     own: bool = False, history: bool = False) -> None:
        room = _canon(room)
        if not self._opened:
            return
        before = self.groups.stats.undecryptable
        shown_before = self.groups.stats.shown
        try:
            handled = self.groups.on_room_body(room, nick, body, timestamp, own=own)
        except GroupError:
            return
        if handled:
            if self.groups.stats.undecryptable > before:
                # History from before we joined (or already processed) can
                # never decrypt: expected, not a sign the state is behind.
                if not history:
                    self._note_undecryptable(room)
            elif self.groups.stats.shown > shown_before:
                self._stale_run.pop(room, None)
            return
        # NOT a secure group here (yet).
        if body.startswith((ROOM_PREFIX, "?OTRv4F|")):
            if self.groups.awaiting_welcome(room):
                self._hold_prejoin(room, nick, body, timestamp, own)
            # An MLS frame in a room we are not in the group of: never shown.
            return
        if own:
            return
        # An ordinary room message. Never treated as MLS; labelled as what it
        # is. (Termux joins rooms only for secure groups, so this is a room
        # whose group we have not joined yet.)
        self._print("[room %s] (NOT end-to-end encrypted) %s: %s"
                    % (room[:64], nick[:48], body[:1024]))

    def _hold_prejoin(self, room, nick, body, timestamp, own) -> None:
        now = self._clock()
        held = [h for h in self._prejoin.get(room, []) if now - h[0] < PREJOIN_TTL]
        if len(held) < PREJOIN_MAX:
            held.append((now, nick, body, timestamp, own))
        self._prejoin[room] = held

    def _flush_prejoin(self, room: str) -> None:
        held = self._prejoin.pop(room, [])
        now = self._clock()
        for at, nick, body, timestamp, own in held:
            if now - at < PREJOIN_TTL:
                # Held before our Welcome: from before we joined.
                self.on_room_body(room, nick, body, timestamp, own=own, history=True)

    def _note_undecryptable(self, room: str) -> None:
        n = self._stale_run.get(room, 0) + 1
        self._stale_run[room] = n
        if n == STALE_WARN_AFTER:
            self._print(
                "[group %s] %d messages in a row could not be decrypted. They "
                "may be from before you joined, or your group state is behind "
                "(missed changes while offline). Nothing undecryptable is "
                "shown. If it continues, ask a member to remove you and "
                "invite you again." % (room[:64], n))

    # -- events from SecureGroups ------------------------------------------

    def _on_event(self, ev: Any) -> None:
        p = self._print
        if isinstance(ev, RoomMessageReceived):
            mark = "verified" if ev.verified else "unverified"
            p("[group %s] %s (%s, %s): %s"
              % (ev.peer[:64], ev.sender[:48], (ev.sender_identity or "")[:96],
                 mark, ev.body))
            self._activate(ev.peer, only_if_idle=True)
            self._sound("message")
        elif isinstance(ev, KeysPublished):
            # Publish Group Keys was pressed in an app before rc.214 and the
            # keys are out: the apps remove the group's earlier messages. The
            # terminal keeps none.
            p("[group %s] %s published %s group keys; earlier messages are "
              "removed in the apps (this terminal keeps none)"
              % (ev.peer[:64], ev.by or "you", "their" if ev.by else "your"))
        elif isinstance(ev, GroupInvite):
            # Answered with a bare y or n (owner request, 2026-10-10): the
            # same kind of question as an SMP request, and only an exact
            # y/yes/n/no answers it -- anything else is typed as usual.
            self._ask("invite", ev.room)
            p("[group] %s invites you to the secure group %s (%s). "
              "Join? [y/n]   (or later: /group accept %s)"
              % (ev.peer, ev.room, "SMP-verified" if ev.verified else
                 "NOT SMP-verified", ev.room.split("@", 1)[0]))
        elif isinstance(ev, GroupChanged):
            change = ev.change
            detail = (" " + ev.detail) if getattr(ev, "detail", "") else ""
            epoch = (" (epoch %s)" % ev.epoch) if getattr(ev, "epoch", None) is not None else ""
            if change not in ("syncing", "synced", "held", "reinvited", "deleted",
                              "member_verified", "member_bound", "held_change",
                              "verify_started", "verify_running", "verify_progress",
                              "verify_finished", "member_verify_failed",
                              "group_verified", "call_paused", "call_resumed",
                              "replaced", "call_ringing_unverified", "verify_stale",
                              "call_reconnecting", "call_reconnected",
                              "call_connection_lost"):
                p("[group %s] %s%s%s" % (ev.peer[:64], change, detail, epoch))
            if change == "joined":
                self._flush_prejoin(ev.peer)
                self._activate(ev.peer)
            elif change == "syncing":
                p("[group %s] syncing with the group..." % ev.peer[:64])
            elif change == "deleted":
                p("[group %s] the group was deleted (its room is gone); its "
                  "keys are gone from this device" % ev.peer[:64])
                self._nicks.pop(ev.peer, None)
            elif change == "reinvited":
                p("[group %s] %s invites you again, but this device is already "
                  "in the group. If the group stopped working here, "
                  "/group accept %s replaces this device's copy with the "
                  "current one; otherwise ignore it."
                  % (ev.peer[:64], (ev.detail or "")[:96], ev.peer[:64]))
            elif change == "member_verified":
                p("[group %s] %s is verified in this group (group calls with "
                  "them are possible)" % (ev.peer[:64], (ev.detail or "")[:96]))
            elif change == "member_bound":
                p("[group %s] %s's group key received over OTRv4+, not yet "
                  "SMP-verified: /smp with them to verify"
                  % (ev.peer[:64], (ev.detail or "")[:96]))
            elif change == "held_change":
                p("[group %s] a group change is landing: what you type waits "
                  "and goes encrypted right after" % ev.peer[:64])
            elif change == "held":
                p("[group %s] the group is still syncing: what you type waits "
                  "and goes encrypted once it is in sync (a few seconds)"
                  % ev.peer[:64])
            elif change == "synced":
                p("[group %s] in sync%s" % (
                    ev.peer[:64], (": %s waiting message(s) sent" % ev.detail)
                    if ev.detail else ""))
            elif change == "call_ringing":
                caller = (ev.detail or "")[:96]
                if self.auto_join_calls and self._is_verified(ev.peer, caller):
                    p("[group call %s] %s is calling: joining (you are both "
                      "verified). /pause to mute yourself, /hangup to leave."
                      % (ev.peer[:64], caller))
                    _tasks.spawn(self._call(ev.peer, start=False))
                else:
                    # A bare y/n answers it (owner, 2026-10-14: "less typing").
                    self._ask("call", ev.peer)
                    p("[group call %s] %s is calling. Join? [y/n]   "
                      "(or /group answer %s while it rings)"
                      % (ev.peer[:64], caller, ev.peer[:64]))
                self._sound("ring_once")
            elif change == "call_paused":
                p("[group call %s] paused: you hear the call, nobody hears you. "
                  "/pause again to talk" % ev.peer[:64])
            elif change == "call_resumed":
                p("[group call %s] talking again" % ev.peer[:64])
            elif change == "call_reconnecting":
                p("[group call %s] connection to the server lost: reconnecting. "
                  "The call stays up; it ends if nothing comes back within %d s."
                  % (ev.peer[:64], int(getattr(self._calls, "RECONNECT_GRACE", 120))))
            elif change == "call_reconnected":
                p("[group call %s] reconnected: back in the call" % ev.peer[:64])
            elif change == "call_connection_lost":
                p("[group call %s] the connection did not come back and nobody "
                  "could be heard: the call ended" % ev.peer[:64])
            elif change == "verify_started":
                if (ev.detail or "") != self.groups.account:
                    self._ask("verify", ev.peer)
                    p("[group %s] %s started verifying the group with its "
                      "passphrase. Join? [y/n]  (or /group verify %s)"
                      % (ev.peer[:64], (ev.detail or "")[:96],
                         ev.peer.split("@", 1)[0]))
            elif change == "verify_running":
                p("[group %s] checking the passphrase with %s..."
                  % (ev.peer[:64], (ev.detail or "")[:96]))
                self._print_verify_bar(ev.peer)
                self._arm_verify_ticker()
            elif change == "verify_progress":
                self._print_verify_bar(ev.peer)
            elif change == "verify_finished":
                pr = self.verify.progress(ev.peer)
                def names(jids):
                    # A hundred names is not a line: counts past ten.
                    return ", ".join(jids) if len(jids) <= 10 else "%d members" % len(jids)
                p("[group %s] verification finished. Verified: %s.%s%s"
                  % (ev.peer[:64], names(pr["verified"]) or "nobody",
                     (" Failed -- the passphrase did not match, one attempt each, "
                      "not in files or calls: %s (the creator: /group removefailed %s)."
                      % (names(pr["excluded"]), ev.peer.split("@", 1)[0]))
                     if pr["excluded"] else "",
                     (" /group call %s -- the verified join automatically."
                      % ev.peer.split("@", 1)[0]) if pr["verified"] else ""))
            elif change == "member_verify_failed":
                p("[group %s] %s: the passphrases did not match -- not verified, "
                  "and not in group calls" % (ev.peer[:64], (ev.detail or "")[:96]))
            elif change == "group_verified":
                p("[group %s] every member is verified. /group call %s -- everyone "
                  "verified joins automatically" % (ev.peer[:64],
                                                    ev.peer.split("@", 1)[0]))
            elif change == "call_refused_unverified":
                p("[group call %s] %s tried to join but is not SMP-verified by "
                  "you: not in your call" % (ev.peer[:64], (ev.detail or "")[:96]))
            elif change == "call_ringing_unverified":
                p("[group call %s] %s is calling, but is not verified by you: you "
                  "cannot join until the group is verified (/group verify)"
                  % (ev.peer[:64], (ev.detail or "")[:96]))
            elif change == "verify_stale":
                p("[group %s] %s's key changed (invited again or a new device) "
                  "while being verified: not verified -- verify again"
                  % (ev.peer[:64], (ev.detail or "")[:96]))
            elif change == "idle_removed":
                p("[group %s] removed after 72 hours without a key update "
                  "(device away): %s. Re-invite them over OTRv4+ "
                  "(/group invite) to bring them back."
                  % (ev.peer[:64], (ev.detail or "")[:200]))
            elif change == "removed_us":
                p("[group %s] you were removed: new messages in this group can "
                  "no longer be read here." % ev.peer[:64])
            elif change == "replaced":
                p("[group %s] your old copy of the group was replaced, because "
                  "you accepted %s's new invitation -- nobody removed you. "
                  "The new copy arrives with the Welcome."
                  % (ev.peer[:64], (ev.detail or "the inviter")[:96]))
        elif isinstance(ev, FileTransferChanged):
            self._on_file(ev)
        elif isinstance(ev, ErrorOccurred):
            if ev.code == "group_file_unverified":
                p("[group %s] a member who is not verified offered a file: refused. "
                  "Verify the group (/group verify) to share files"
                  % ev.peer[:64])
                return
            if ev.code == "groups_state_unreadable":
                p("[group] a saved group state on this device did not open for "
                  "this account and was kept aside (%s). Groups held in it "
                  "need a new invitation." % (getattr(ev, "detail", "") or "no detail")[:300])
                return
            p("[group] warning: %s%s" % (ev.code, (" (%s)" % ev.peer[:64]) if ev.peer else ""))

    # -- files to the group ---------------------------------------------------

    #: What `GroupFiles.send` refusals mean, for the terminal.
    FILE_REFUSALS = {
        "unverified": "every other member must be verified first "
                      "(/group verify, or /smp with each of them)",
        "no_members": "nobody else is in the group yet",
        "bad_file": "that file could not be read, is empty, or is over the "
                    "16 MB group limit",
        "cannot_scrub": "this kind of file cannot be checked for hidden "
                        "information, so nothing was sent (answer n to send "
                        "the original)",
        "not_a_group": "not a secure group of yours",
        "unavailable": "it could not be offered (the group is not ready)",
    }

    def send_file(self, room: str, path: str, strip_metadata: bool) -> str:
        """Offer a file to the group, having asked about its metadata."""
        outcome = self.files.send(room, path, strip_metadata)
        if outcome == "started":
            self._print("[group %s] offered %s to the group%s -- it goes to "
                        "each member that accepts"
                        % (room[:64], os.path.basename(path)[:120],
                           " (hidden information removed)" if strip_metadata else ""))
        else:
            self._print("[group %s] file not sent: %s"
                        % (room[:64], self.FILE_REFUSALS.get(outcome, outcome)))
        return outcome

    def print_files(self) -> None:
        rows = self.files.transfers()
        if not rows:
            self._print("[group] no group files")
            return
        for r in rows:
            self._print("[group %s] %s  %s  %s  %s%s  %s%s"
                        % (r["peer"][:64], r["id"][:8],
                           "out" if r["outgoing"] else "in ",
                           r["filename"], _human(r["size"]),
                           "" if r["outgoing"] else "  from " + r["from"],
                           r["state"],
                           ("  %d%%" % int(100 * r["progress"]))
                           if r["state"] == "accepted" else ""))

    def _on_file(self, ev: FileTransferChanged) -> None:
        """One line per thing that happened, in plain words. The engine
        reports a sender's transfer again for each member who accepts or
        confirms; that is said as a count, never as the same line again."""
        p = self._print
        room, name, state = ev.peer[:64], ev.filename, ev.state
        row = next((r for r in self.files.transfers()
                    if r["id"] == ev.transfer_id), {})
        seen = getattr(self, "_file_said", None)
        if seen is None:
            seen = self._file_said = {}
        said = (state, row.get("accepted_by", 0), row.get("delivered_to", 0))
        if seen.get(ev.transfer_id) == said:
            return
        before = seen.get(ev.transfer_id)
        seen[ev.transfer_id] = said
        while len(seen) > 64:
            seen.pop(next(iter(seen)))
        if not ev.outgoing and state == "offered":
            self._ask("file", ev.peer)
            self._prompt_file = ev.transfer_id
            self._sound("message")
            p("[group %s] %s offers %s (%s). Accept? [y/n]   (or later: "
              "/transfer accept %s)" % (room, row.get("from", "a member"),
                                        name, _human(ev.size), ev.transfer_id[:8]))
        elif ev.outgoing and state in ("accepted", "sent") and before is not None \
                and before[0] in ("accepted", "sent") and said[2] > before[2]:
            p("[group %s] %s: %d member(s) have it, checked" % (room, name, said[2]))
        elif ev.outgoing and state in ("accepted", "sent") and before is not None \
                and before[0] in ("accepted", "sent") and said[1] > before[1]:
            p("[group %s] %s: %d member(s) accepted" % (room, name, said[1]))
        elif state == "accepted" and ev.outgoing:
            p("[group %s] sending %s to the group" % (room, name))
        elif state == "accepted":
            p("[group %s] receiving %s..." % (room, name))
        elif state == "sent":
            p("[group %s] %s is out; kept for 30 minutes for members who "
              "accept late (/transfer cancel %s stops it)"
              % (room, name, ev.transfer_id[:8]))
        elif state == "received":
            p("[group %s] received %s from %s -- size and SHA-256 verified: %s"
              % (room, name, row.get("from", "a member"), row.get("path", "")))
        elif state == "delivered":
            p("[group %s] %s: done, %d member(s) received it" %
              (room, name, row.get("delivered_to", 0)))
        elif state in ("failed", "cancelled", "declined"):
            p("[group %s] %s: %s" % (room, name, _file_end_words(state, ev.reason)))

    # -- invitations: OTRv4+ first, by itself ------------------------------------

    def _invite(self, room: str, peer: str) -> None:
        """Invite over OTRv4+; with no session yet, start one and invite
        when it is up (no separate /otr needed)."""
        try:
            self.groups.invite(room, peer)
            self._print("[group %s] invitation sent to %s over OTRv4+" % (room[:64], peer))
            return
        except GroupError as exc:
            if exc.code != "otr_required":
                raise
        self._invite_after_otr.setdefault(peer, [])
        if room not in self._invite_after_otr[peer]:
            self._invite_after_otr[peer].append(room)
        self._print("[group %s] no OTRv4+ session with %s yet: starting one; the "
                    "invitation goes when it is ready (usually 1-2 min over I2P)"
                    % (room[:64], peer))
        start = getattr(self.host, "start_otr", None)
        if start is not None:
            start(peer)

    def _inviter(self, room: str) -> str:
        for inv in self.groups.pending_invites():
            if inv["room"] == room:
                return _canon(inv["peer"])
        return ""

    def on_otr_ready(self, peer: str) -> None:
        """OTRv4+ with `peer` is up: send the invitations and the answers to
        invitations that waited."""
        for room in self._accept_after_otr.pop(_canon(peer), []):
            try:
                self.groups.accept(room)
                self._print("[group %s] invitation accepted; setting up end-to-end "
                            "encryption (waiting for the group's keys)" % room[:64])
            except GroupError as exc:
                self._print("[group %s] accepting the invitation failed: %s"
                            % (room[:64], exc.code))
        for room in self._invite_after_otr.pop(_canon(peer), []):
            try:
                self.groups.invite(room, _canon(peer))
                self._print("[group %s] invitation sent to %s over OTRv4+"
                            % (room[:64], _canon(peer)))
            except GroupError as exc:
                self._print("[group %s] invitation to %s failed: %s"
                            % (room[:64], _canon(peer), exc.code))

    # -- group voice calls ----------------------------------------------------

    def _group_calls(self):
        if self._calls is None:
            from android_bridge.group_call import GroupCalls
            self._calls = GroupCalls(
                self.groups,
                send_datagram=lambda dest, packet: (
                    self._media.send_datagram(dest, packet) if self._media else None),
                local_destination=lambda: self._media.destination if self._media else "",
                on_audio=lambda room, who, frame: (
                    self._media.on_audio(room, who, frame) if self._media else None),
                emit=self._on_event, clock=self._clock)
        return self._calls

    def connection_lost(self) -> None:
        """Our stream to the server dropped: a group call says it is
        reconnecting and is joined again when its room is
        (GroupCalls.connection_lost, room_back)."""
        if self._calls is not None:
            self._calls.connection_lost()

    async def _call(self, room: str, *, start: bool) -> None:
        # Terminal-only (microphone, speaker, its own SAM session); loaded by
        # name so the APK, which ships this module but has no terminal
        # command line, does not have to carry it.
        import importlib
        _gc = importlib.import_module("otrv4plus_groupcall")
        calls = self._group_calls()
        if calls.too_large(room):
            self._print("[group call] this group has more than %d members: "
                        "large groups are text only" % calls.MAX_PARTICIPANTS)
            return
        active = calls.active()
        if active is not None and active != room:
            try:
                # A call up in another group that nobody reaches ends first,
                # and its media with it: a session announced in one group is
                # never carried into another's call, nor its audio started
                # twice (GroupCalls.make_room_for).
                calls.make_room_for(room, start=start)
            except ValueError:
                pass                # someone is in it: the start/join says so
            if calls.active() is None:
                self._close_media()
        if self._media is None:
            self._print("[group call] building an I2P datagram tunnel "
                        "(this can take a minute)...")
            media = _gc.GroupCallMedia(
                loop=self.host.loop,
                sam_host=getattr(self.host, "_voice_sam_host", "127.0.0.1"),
                sam_port=getattr(self.host, "_voice_sam_port", 7656),
                printer=self._print)
            try:
                await media.open()
            except Exception as exc:
                media.close()
                self._print("[group call] could not open an I2P datagram "
                            "session: %s" % str(exc)[:120])
                return
            self._media = media
        try:
            if start:
                calls.start(room)
            else:
                calls.join(room)
        except ValueError as exc:
            self._print("[group call] %s" % {
                "no_verified_member": "nobody in this group is SMP-verified by "
                                      "you; verify members over OTRv4+ first",
                "call_in_progress": "you are already in a call (/group hangup)",
                "no_call": "nobody is calling in that group",
                "group_too_large": "large groups are text only (calls take at "
                                   "most %d members)" % calls.MAX_PARTICIPANTS,
                "call_ringing": "a call is already ringing in this group: "
                                "/group answer it instead",
                "caller_not_verified": "the caller is not SMP-verified by you: "
                                       "verify the group first (/group verify)",
                "call_keys_unavailable": "the call's keys could not be made for "
                                         "this epoch; call again",
            }.get(str(exc), str(exc)))
            return
        try:
            self._media.start_audio(calls)
        except Exception as exc:
            # In the call, but deaf and mute: say so, and how to fix it.
            why = str(exc)[:120]
            self._print("[group call] NO AUDIO in this call: %s. You stay in it "
                        "but cannot hear or be heard." % why)
            if "opuslib" in why:
                # Rust/build.sh, not a bare pip install: opuslib is an sdist,
                # and pip would build it with whatever setuptools PyPI holds
                # that day (M7); build.sh installs it by hash, with the
                # locked build tools.
                self._print("[group call] fix: sudo apt install libopus0 "
                            "pulseaudio-utils (Termux: pkg install libopus), "
                            "then run Rust/build.sh again, which installs "
                            "opuslib by hash and checks it. "
                            "/hangup, then call again.")
            elif "capture" in why or "playback" in why or "backend" in why:
                self._print("[group call] fix: sudo apt install pulseaudio-utils "
                            "(parec/pacat; PipeWire works too), then /audiotest")
        if self._call_tick is None:
            self._call_tick = self.host.loop.call_later(1.0, self._tick_calls)

    def _tick_calls(self) -> None:
        self._call_tick = None
        if self._calls is None:
            return
        was = self._calls.active()
        try:
            self._calls.tick()
        except Exception:
            pass
        if self._calls.active() is None and (
                was is not None or getattr(self._media, "audio_running", False)):
            # Ended underneath us -- in this tick or between two: its group
            # no longer on this device, nobody left in it, or a newer call in
            # the group took its place (GroupCalls). Microphone and speaker go
            # with it. A newer call's ring stays, to be answered.
            room = was or ""
            newer = [r for r in self._calls.ringing() if not room or r["room"] == room]
            if newer:
                self._print("[group call] the call ended; a newer call in the group "
                            "is ringing: /group answer %s" % newer[0]["room"].split("@", 1)[0])
                self._close_media()
            else:
                self._print("[group call] the call ended (its group is gone, "
                            "nobody else is in it, or the connection was lost).")
                self._hangup()
            return
        self._warn_mic_silent()
        if self._media is not None:
            self._call_tick = self.host.loop.call_later(1.0, self._tick_calls)

    def _warn_mic_silent(self) -> None:
        """Say once per call that our microphone sends only silence (muted
        outside the client), unless we paused it ourselves."""
        media = self._media
        if media is None or getattr(self._calls, "paused", False):
            return
        try:
            import otrv4plus_groupcall as _gc
            silent = media.mic_silent_seconds() >= _gc.MIC_SILENT_WARN
        except Exception:
            return
        if silent and not getattr(self, "_mic_warned", False):
            self._mic_warned = True
            self._print("[group call] your microphone is sending silence, so nobody "
                        "hears you. Is it muted? (pactl set-source-mute "
                        "@DEFAULT_SOURCE@ 0, or the laptop's mic key)")
        elif not silent:
            self._mic_warned = False

    # -- verification progress ------------------------------------------------

    VERIFY_TICK = 15.0

    @staticmethod
    def verify_bar(pr: Dict[str, Any], width: int = 20) -> str:
        """`[########------------] 2/5 · ~1m30s left · 2 verified, ...`"""
        total = pr["total"] or 1
        filled = int(width * pr["done"] / total)
        line = "[%s%s] %d/%d" % ("#" * filled, "-" * (width - filled),
                                 pr["done"], pr["total"])
        if pr["running"] or pr["waiting"]:
            eta = int(pr["eta"])
            line += " · ~%dm%02ds left" % (eta // 60, eta % 60)
        parts = ["%d verified" % len(pr["verified"])]
        if pr["excluded"]:
            parts.append("%d excluded (wrong passphrase)" % len(pr["excluded"]))
        if pr["running"]:
            parts.append("%d checking" % len(pr["running"]))
        if pr["waiting"]:
            parts.append("%d not joined yet" % len(pr["waiting"]))
        return line + " · " + ", ".join(parts)

    def _print_verify_bar(self, room: str) -> None:
        try:
            pr = self.verify.progress(room)
        except Exception:
            return
        if pr["total"]:
            self._print("[group %s] verify %s" % (room[:64], self.verify_bar(pr)))

    def _arm_verify_ticker(self) -> None:
        loop = getattr(self.host, "loop", None)
        if loop is None or getattr(self, "_verify_tick", None) is not None:
            return

        def tick():
            self._verify_tick = None
            busy = False
            for room in self.verify.active_rooms():
                pr = self.verify.progress(room)
                if pr["running"]:
                    busy = True
                    self._print_verify_bar(room)
            if busy:
                self._verify_tick = loop.call_later(self.VERIFY_TICK, tick)

        try:
            self._verify_tick = loop.call_later(self.VERIFY_TICK, tick)
        except Exception:
            self._verify_tick = None

    def _is_verified(self, room: str, who: str) -> bool:
        try:
            return any(m["jid"] == who and m["verified"]
                       for m in self.groups.members(room))
        except Exception:
            return False

    def in_call(self) -> bool:
        return self._calls is not None and self._calls.active() is not None

    def pause_call(self) -> None:
        if not self.in_call():
            self._print("[group call] you are not in a group call")
            return
        self._calls.pause()

    def _close_media(self) -> None:
        """The microphone, speaker and I2P session, without touching the
        calls (a ring may be waiting to be answered)."""
        if self._media is not None:
            self._media.close()
            self._media = None
        if self._call_tick is not None:
            self._call_tick.cancel()
            self._call_tick = None

    def _hangup(self) -> None:
        calls = self._calls
        if calls is not None:
            # The active call's room too: a group deleted mid-call is no
            # longer in rooms(), and leaving its call up kept its keys and
            # refused every later call as call_in_progress.
            try:
                rooms = set(self.groups.rooms())
            except Exception:
                rooms = set()
            active = calls.active()
            if active is not None:
                rooms.add(active)
            for room in rooms:
                calls.hangup(room)
        if self._media is not None:
            self._media.close()
            self._media = None
        if self._call_tick is not None:
            self._call_tick.cancel()
            self._call_tick = None

    # -- the room (XEP-0045) ------------------------------------------------

    def _nick(self) -> str:
        try:
            return str(self.host.boundjid.user) or "member"
        except Exception:
            return "member"

    async def _join(self, room: str, *, create: bool,
                    rejoin: bool = False, password: str = "") -> bool:
        """Enter `room`. True when this join CREATED it (XEP-0045 status 201).
        [password]: a password-protected group's room, as its inviter sent it."""
        muc = self.host.plugin["xep_0045"]
        nick = self._nick()
        if password:
            joined = await muc.join_muc_wait(room, nick, password=password,
                                             timeout=JOIN_TIMEOUT)
        else:
            joined = await muc.join_muc_wait(room, nick, timeout=JOIN_TIMEOUT)
        self._nicks[room] = nick
        created = _room_was_created(joined)
        if create or (created and not rejoin):
            # XEP-0045 §10.1.2: a room we created stays locked, and nobody
            # else can enter, until we configure it.
            await self._configure(room)
        return created

    async def _configure(self, room: str) -> None:
        """Persistent, so the room (and the commits in its history) outlives
        a moment when every member is offline. A service that refuses
        persistence still gets the defaults: never left locked."""
        muc = self.host.plugin["xep_0045"]
        forms = self.host.plugin["xep_0004"]
        form = forms.make_form(ftype="submit")
        form.add_field(var="FORM_TYPE", ftype="hidden",
                       value="http://jabber.org/protocol/muc#roomconfig")
        form.add_field(var="muc#roomconfig_persistentroom", ftype="boolean",
                       value=True)
        # Listed, and marked as an encrypted group, so it shows in a room
        # list (with a group icon in the app) rather than only by address.
        form.add_field(var="muc#roomconfig_publicroom", ftype="boolean",
                       value=True)
        form.add_field(var="muc#roomconfig_roomdesc", ftype="text-single",
                       value=_muc.SECURE_GROUP_DESC)
        try:
            await muc.set_room_config(room, form, timeout=JOIN_TIMEOUT)
        except Exception:
            await muc.set_room_config(room, forms.make_form(ftype="submit"),
                                      timeout=JOIN_TIMEOUT)
        # Read it back: a service that ignores or refuses the field accepts
        # the form all the same, and the room then vanishes -- with the group's
        # history -- the first time every member is offline at once.
        persistent = False
        try:
            info = await self.host.plugin["xep_0030"].get_info(
                jid=room, timeout=JOIN_TIMEOUT)
            persistent = "muc_persistent" in {
                str(f) for f in info["disco_info"]["features"]}
        except Exception:
            persistent = False
        if not persistent:
            self._print("[group %s] warning: the server would not keep this room "
                        "while everyone is offline -- when the last member leaves "
                        "it is deleted and the group must be made again. The "
                        "server's admin can allow it (Prosody: "
                        "muc_room_default_persistent = true)." % room[:64])

    def _leave_muc(self, room: str) -> None:
        nick = self._nicks.pop(room, None)
        if nick:
            try:
                self.host.plugin["xep_0045"].leave_muc(room, nick)
            except Exception:
                pass

    async def rejoin_all(self) -> None:
        """After (re)connecting: back into the room of every group we hold, so
        its traffic reaches us. Always a fresh join -- after a reconnect the
        server has dropped our old room presence even though we remember it.
        The room's history may carry changes made while we were away; they are
        processed in order, and anything that does not fit our state is
        refused, never shown."""
        # Held until each room is back and its history applied (see
        # SecureGroups.mark_syncing).
        self.groups.mark_syncing()
        for room in self.groups.rooms():
            await self._rejoin_one(room, attempt=0)

    #: Seconds before each further try at a room that did not rejoin (a join
    #: over I2P can time out on a slow tunnel or a long history replay).
    #: Until it is back the group holds what is typed, so it is not left at
    #: one try: found on a laptop, 2026-10-11, "could not rejoin the room
    #: (TimeoutError)" and the group stuck syncing until a restart.
    REJOIN_RETRY_SECONDS = (30, 60, 120, 240, 300, 300)

    async def _rejoin_one(self, room: str, attempt: int) -> None:
        if not self._opened or room not in self.groups.rooms():
            return
        try:
            created = await self._join(room, create=False, rejoin=True)
        except Exception as exc:
            if _muc.classify(exc)[0] == "room_gone":
                # Deleted while we were away; the service keeps its
                # tombstone and refuses the join with <gone/>. The group
                # ends here too, rather than failing at every reconnect.
                self.groups.on_room_destroyed(room)
                return
            if attempt < len(self.REJOIN_RETRY_SECONDS):
                delay = self.REJOIN_RETRY_SECONDS[attempt]
                self._print("[group %s] could not rejoin the room (%s); trying "
                            "again in %d s -- what you type waits until then"
                            % (room[:64], type(exc).__name__, delay))
                self._schedule_rejoin(room, attempt + 1, delay)
            else:
                self._print("[group %s] could not rejoin the room (%s) after %d "
                            "tries; reconnect (or restart) to try again"
                            % (room[:64], type(exc).__name__, attempt + 1))
            return
        if attempt:
            self._print("[group %s] back in the room" % room[:64])
        if created:
            # The room is gone: secure groups' rooms are persistent
            # (rc.33), so it was deleted -- by its owner while we were
            # away. Our join just made an empty one; it is taken down
            # again and the group ends here too.
            await self._destroy_quietly(room)
            self.groups.on_room_destroyed(room)
            return
        # A commit of ours lost with the old stream goes out again.
        self.groups.on_room_rejoined(room)

    def _schedule_rejoin(self, room: str, attempt: int, delay: float) -> None:
        loop = getattr(self.host, "loop", None)
        if loop is None:
            return
        loop.call_later(delay, lambda: _tasks.spawn(
            self._rejoin_one(room, attempt)))

    def on_room_rejected(self, room: str, condition: str = "") -> bool:
        """The server bounced our message to `room`. True when it is one of
        our secure groups (and the caller need say nothing more).

        A `gone`/`item-not-found` room was destroyed (its owner or an admin):
        the group ends here too, so a delete reaches every client. Anything
        else is a transient bounce (rate limit): said once a minute."""
        room = _canon(room)
        if not (self._opened and self.groups.is_secure(room)):
            return False
        if str(condition or "").strip().lower() in ("gone", "item-not-found"):
            self._print("[group %s] the room was deleted on the server; "
                        "leaving it here too." % room[:64])
        else:
            # A fast burst into a limited room bounces several pieces at once:
            # say it once a minute, not once per piece.
            now = self._clock()
            if now - self._rejected_said.get(room, -1e18) >= 60:
                self._rejected_said[room] = now
                self._print("[group %s] the server refused group messages (rate "
                            "limit); slowing down for this room and sending them "
                            "again. If this repeats, the room's server limits are "
                            "too low for MLS (Prosody: raise or remove muc_limits "
                            "on the conference component)." % room[:64])
        self.groups.on_room_rejected(room, condition)
        return True

    async def _destroy_quietly(self, room: str) -> None:
        try:
            await self.host.plugin["xep_0045"].destroy(
                room, reason="secure group deleted", timeout=JOIN_TIMEOUT)
        except Exception:
            self._leave_muc(room)
        self._nicks.pop(room, None)

    async def _delete(self, room: str) -> None:
        """Delete the group for everyone: the room is destroyed (only its
        owner -- the group's creator -- may), which tells every member in it;
        a member who was away finds it gone when they come back. Then our
        own copy goes."""
        if not self.groups.is_secure(room):
            self._print("[group] %s is not one of your secure groups" % room[:64])
            return
        try:
            await self.host.plugin["xep_0045"].destroy(
                room, reason="secure group deleted", timeout=JOIN_TIMEOUT)
        except Exception as exc:
            text = str(getattr(exc, "condition", "") or exc)
            if "forbidden" in text or "not-allowed" in text:
                self._print("[group %s] only the group's creator (the room's "
                            "owner) can delete it. /group leave %s leaves it "
                            "for you." % (room[:64], room[:64]))
            else:
                self._print("[group %s] the room was not deleted (%s)"
                            % (room[:64], type(exc).__name__))
            return
        self._nicks.pop(room, None)
        self.groups.on_room_destroyed(room)
        if getattr(self.host, "peer", None) == room:
            self.host.peer = None

    def owns_room(self, jid: str) -> bool:
        """Whether `jid` is a room this client joined (for a secure group)."""
        room = _canon(jid)
        return room in self._nicks or (self._opened and self.groups.is_secure(room))

    # -- names: "mls3" and "bob" are enough ------------------------------------

    def _domain(self) -> str:
        try:
            return str(self.host.boundjid.domain or "").lower()
        except Exception:
            return ""

    def contact(self, name: str) -> str:
        """`bob` -> `bob@<our server>`. A full address is kept as it is."""
        name = _canon(name)
        if not name or "@" in name:
            return name
        domain = self._domain()
        return "%s@%s" % (name, domain) if domain else name

    def known_rooms(self) -> List[str]:
        known = set(self._nicks)
        if self._opened:
            known.update(self.groups.rooms())
            try:
                known.update(i["room"] for i in self.groups.pending_invites())
            except Exception:
                pass
        return sorted(known)

    def room(self, name: str, *, new: bool = False) -> str:
        """`mls3` -> the one group (or invitation) of that name, or for a new
        room `mls3@<the conference service>`. A full address is kept."""
        name = _canon(name)
        if not name or "@" in name:
            return name
        known = self.known_rooms()
        if not new:
            for match in ([r for r in known if r.split("@", 1)[0] == name],
                          [r for r in known if r.split("@", 1)[0].startswith(name)]):
                if len(match) == 1:
                    return match[0]
                if len(match) > 1:
                    raise GroupError("ambiguous_room", ", ".join(match)[:300])
        services = [r.split("@", 1)[1] for r in known]
        if services:
            service = max(set(services), key=services.count)
        elif self._domain():
            service = "conference." + self._domain()
        else:
            raise GroupError("room_needs_full_address")
        return "%s@%s" % (name, service)

    def _activate(self, room: str, *, only_if_idle: bool = False) -> None:
        """Make the group the conversation what is typed goes to."""
        set_conv = getattr(self.host, "set_conversation", None)
        if set_conv is None:
            return
        current = getattr(self.host, "peer", None)
        if current and (only_if_idle or _canon(current) == _canon(room)):
            return
        set_conv(room)

    def say(self, room: str, text: str) -> None:
        """Typed text for a room: MLS-encrypted, or refused. Never plaintext."""
        room = _canon(room)
        if not text:
            return
        try:
            outcome = self.groups.send(room, text)
        except GroupError as exc:
            self._print("[group %s] not sent: %s -- nothing was sent in the "
                        "clear" % (room[:64], exc.code))
            return
        if outcome == "held":
            self._print("[group %s] me (waiting -- sent as soon as the group is "
                        "ready): %s" % (room[:64], text))
            return
        self._print("[group %s] me: %s" % (room[:64], text))

    # -- commands -----------------------------------------------------------

    async def command(self, rest: str) -> None:
        """`/group <verb> ...`. Every failure is reported, none falls back."""
        parts = rest.split(None, 2)
        verb = parts[0].lower() if parts else "help"
        p = self._print
        if verb in ("help", "?"):
            p(HELP)
            return
        if not self._opened:
            p("[group] groups are not open (not connected yet, or this build "
              "has no MLS)")
            return
        try:
            if verb not in VERBS:
                # "/group mls3" switches to it; "/group mls3 hello" says it.
                room = self.room(parts[0])
                if room not in self.known_rooms():
                    p("[group] no secure group called %s. /group list shows yours"
                      % parts[0][:64])
                    return
                text = rest.split(None, 1)[1] if len(parts) > 1 else ""
                if text:
                    self.say(room, text)
                else:
                    self._activate(room)
                return
            arg1 = (self.room(parts[1], new=(verb == "create"))
                    if len(parts) > 1 else "")
            arg2 = parts[2] if len(parts) > 2 else ""
            if verb == "create" and arg1:
                await self._create(arg1)
            elif verb == "invite" and arg1 and arg2:
                self._invite(arg1, self.contact(arg2))
            elif verb == "invites":
                inv = self.groups.pending_invites()
                p("[group] invitations: %s" % (", ".join(
                    "%s from %s%s" % (i["room"], i["peer"],
                                      " (accepted)" if i["accepted"] else "")
                    for i in inv) or "none"))
            elif verb == "accept" and arg1:
                await self._accept(arg1)
            elif verb == "decline" and arg1:
                self.groups.decline(arg1)
                p("[group %s] declined" % arg1)
            elif verb == "say" and arg1 and arg2:
                self.say(arg1, arg2)
            elif verb == "members" and arg1:
                for m in self.groups.members(arg1):
                    p("[group %s] %s%s  %s  %s"
                      % (arg1, m["jid"], " (you)" if m["me"] else "",
                         "verified" if m["verified"] else
                         "verification FAILED" if m.get("failed") else "unverified",
                         m["fingerprint"][:32]))
                suite = self.groups.suite(arg1)
                p("[group %s] epoch %d, suite %s" % (
                    arg1, self.groups.epoch(arg1),
                    "hybrid X448+ML-KEM-1024 / Ed448+ML-DSA-87" if suite == "hybrid"
                    else "PQ-only ML-KEM-1024 / ML-DSA-87 (made before rc.27: "
                         "re-create it to add members)"))
            elif verb in ("verify", "smp") and arg1:
                self.start_verify(arg1)
            elif verb == "sendkeys" and arg1:
                result = self.groups.verify_members(arg1)
                for jid, status in sorted(result.items()):
                    p("[group %s] %s: %s" % (arg1[:64], jid, {
                        "verified": "verified",
                        "sent": "key sent; verified once you and they have done "
                                "/smp (do it now if you have not)",
                        "no_session": "no OTRv4+ session: /otr %s, then /smp"
                                      % jid.split("@", 1)[0],
                    }[status]))
                if not result:
                    p("[group %s] nobody else is in the group" % arg1[:64])
            elif verb == "remove" and arg1 and arg2:
                self.groups.remove(arg1, self.contact(arg2))
                p("[group %s] removal of %s committed" % (arg1, self.contact(arg2)))
            elif verb == "removefailed" and arg1:
                gone = self.groups.remove_failed(arg1)
                p("[group %s] %s" % (arg1, "removed (verification failed): " + ", ".join(gone)
                                     if gone else "nobody failed verification"))
            elif verb == "rekey" and arg1:
                self.groups.rekey(arg1)
            elif verb == "leave" and arg1:
                self.groups.leave(arg1)
                self._leave_muc(arg1)
            elif verb == "delete" and arg1:
                await self._delete(arg1)
            elif verb == "call" and arg1:
                await self._call(arg1, start=True)
            elif verb == "answer" and arg1:
                await self._call(arg1, start=False)
            elif verb == "hangup":
                self._hangup()
            elif verb == "pause":
                self.pause_call()
            elif verb == "calls":
                calls = self._group_calls()
                for r in calls.ringing():
                    p("[group call] %s is calling in %s  (/group answer %s)"
                      % (r["from"], r["room"], r["room"]))
                for room in self.groups.rooms():
                    who = calls.participants(room)
                    if who:
                        p("[group call %s] with %s" % (room, ", ".join(who)))
            elif verb == "list":
                p("[group] secure groups: %s"
                  % (", ".join(self.groups.rooms()) or "none"))
            elif verb == "sendfile" and arg1:
                # The host asks the metadata question and runs the picker
                # when no path is given -- the same flow as a 1:1 /sendfile.
                send = getattr(self.host, "_cmd_sendfile", None)
                if send is None:
                    p("[group] file sending needs the XMPP client")
                else:
                    send(arg1, arg2)
            elif verb == "files":
                self.print_files()
            else:
                p(HELP)
        except GroupError as exc:
            p("[group] %s failed: %s%s" % (verb, exc.code,
                                          (" (%s)" % exc.detail) if exc.detail else ""))

    def _ask(self, kind: str, room: str) -> None:
        """Make this the question a bare y/n answers. The newest question
        wins, so the host's own (a 1:1 call or file, otrv4plus_alerts) is
        dropped; it keeps its /command."""
        self._prompt = (kind, room, self._clock())
        quick = getattr(self.host, "_quick_answer", None)
        if quick is not None:
            try:
                quick().clear()
            except Exception:
                pass

    def _sound(self, what: str) -> None:
        """The host's content-free sound (otrv4plus_alerts), if it has one."""
        alerts = getattr(self.host, "_alerts", None)
        if alerts is None:
            return
        try:
            a = alerts()
            a.ring_once() if what == "ring_once" else a.message()
        except Exception:
            pass

    #: How long a y/n stays the answer to an invitation.
    PROMPT_SECONDS = 600.0

    def pending_prompt(self) -> Optional[str]:
        """The room a bare y/n would answer now, if any."""
        if self._prompt is None or not self._opened:
            return None
        kind, room, at = self._prompt
        if self._clock() - at > self.PROMPT_SECONDS:
            self._prompt = None
            return None
        if kind == "invite" and not any(
                i["room"] == room and not i["accepted"]
                for i in self.groups.pending_invites()):
            self._prompt = None
            return None
        if kind == "verify" and self.verify.pending(room) is None:
            self._prompt = None
            return None
        if kind == "file" and not any(
                r["id"] == self._prompt_file and r["state"] == "offered"
                for r in self.files.transfers()):
            self._prompt = None
            return None
        if kind == "call" and (self.in_call() or not any(
                r["room"] == room for r in self._group_calls().ringing())):
            self._prompt = None
            return None
        return room

    def answer_prompt(self, answer: str) -> bool:
        """`y`/`yes`/`n`/`no` for what was asked. True if it was an answer."""
        room = self.pending_prompt()
        word = answer.strip().lower()
        if room is None or word not in ("y", "yes", "n", "no"):
            return False
        kind = self._prompt[0]
        self._prompt = None
        yes = word in ("y", "yes")
        if kind == "file":
            if yes:
                self.files.accept(self._prompt_file)
            else:
                self.files.decline(self._prompt_file)
        elif kind == "invite":
            _tasks.spawn(self.command(
                "%s %s" % ("accept" if yes else "decline", room)))
        elif kind == "call":
            if yes:
                _tasks.spawn(self._call(room, start=False))
            else:
                self._print("[group call %s] not joining; /group answer %s "
                            "while it still rings" % (room[:64], room[:64]))
        elif yes:
            self._ask_passphrase(room)       # armed by THIS user's "y"
        else:
            self._print("[group %s] not verifying now; /group verify %s later"
                        % (room[:64], room.split("@", 1)[0]))
        return True

    # -- the group passphrase (group verification, for calls) ---------------

    #: Marks the host's hidden one-line read as a group passphrase.
    PASSPHRASE_TAG = "\x00group-passphrase:"

    def _ask_passphrase(self, room: str, *, creating: bool = False) -> None:
        """Hide the next line and take it as the group passphrase for `room`.
        LOCAL ONLY: called from the user's own command or their own y."""
        host = self.host
        host._secret_request = self.PASSPHRASE_TAG + ("new:" if creating else "") + room
        host._secret_purpose = "group"
        hidden = False
        mask = getattr(host, "_mask_next_input", None)
        if mask is not None:
            try:
                hidden = bool(mask(True))
            except Exception:
                hidden = False
        if creating:
            self._print("[group %s] set the group passphrase now (8+ characters; "
                        "tell the members in person, never in a chat). Members "
                        "type it to verify; only verified members are in group "
                        "calls. Type it on the next line%s, or press Enter (or "
                        "type a command) to skip." % (room[:64],
                                                    " (hidden)" if hidden else ""))
        else:
            self._print("[group %s] type the group passphrase on the next line%s:"
                        % (room[:64], " (hidden)" if hidden else ""))

    def passphrase_entered(self, tag: str, line: str) -> None:
        """The hidden line the user typed after `_ask_passphrase`."""
        rest = tag[len(self.PASSPHRASE_TAG):]
        creating = rest.startswith("new:")
        room = rest[len("new:"):] if creating else rest
        secret = bytearray(line.rstrip("\r\n").encode("utf-8"))
        if not secret:
            self._print("[group %s] no passphrase set%s" % (
                room[:64], ("; /group verify %s sets one later"
                            % room.split("@", 1)[0]) if creating else ""))
            return
        try:
            if creating:
                self.verify.set_passphrase(room, secret)
                self._print("[group %s] passphrase set. When the members have "
                            "joined: /group verify %s (or /smp in the group)"
                            % (room[:64], room.split("@", 1)[0]))
                return
            self.verify.start(room, secret)
        except ValueError as exc:
            self._print("[group %s] %s" % (room[:64], {
                "passphrase_too_short": "the passphrase must be 8 characters or more",
                "passphrase_too_long": "the passphrase is too long",
                "only_the_creator_starts": "only the group's creator starts verifying it",
            }.get(str(exc), str(exc))))
            return
        finally:
            for i in range(len(secret)):
                secret[i] = 0
        self._print("[group %s] verifying with every member who joins, using "
                    "the passphrase..." % room[:64])

    def start_verify(self, room: str) -> None:
        """`/group verify <room>` or `/smp` in a group: with the passphrase
        set at creation, or asked for now."""
        if not self.groups.is_secure(room):
            self._print("[group] %s is not one of your secure groups" % room[:64])
            return
        if self.verify.pending(room) is None and not self.verify.may_start(room):
            self._print("[group %s] only the group's creator (%s) starts verifying it; "
                        "you are asked for the passphrase when they do"
                        % (room[:64], self.verify.coordinator(room)[:64]))
            return
        if self.verify.has_passphrase(room) and self.verify.pending(room) is None:
            try:
                self.verify.start(room)
                self._print("[group %s] verifying every member with the group "
                            "passphrase; they are asked to type it" % room[:64])
                return
            except ValueError:
                pass
        self._ask_passphrase(room)

    async def _create(self, room: str) -> None:
        """Room first, then the group -- and if the group step fails the room
        is left rather than kept as a plaintext room (as on Android)."""
        try:
            await self._join(room, create=True)
        except Exception as exc:
            self._leave_muc(room)
            self._print("[group] could not create the room %s (%s)"
                        % (room[:64], type(exc).__name__))
            return
        try:
            self.groups.create(room)
        except GroupError:
            self._leave_muc(room)
            raise
        self._activate(room)
        # No passphrase at creation (owner, 2026-10-25): the creator sets it
        # when they start verifying, once the members have joined.
        self._print("[group %s] created. Invite members, then /group verify %s "
                    "(or /smp in the group) to set the passphrase and verify them"
                    % (room[:64], room.split("@", 1)[0]))

    async def _accept(self, room: str) -> None:
        """Join the room, then answer the invitation over OTRv4+."""
        try:
            await self._join(room, create=False,
                             password=self.groups.invite_password(room))
        except Exception as exc:
            self._print("[group] could not join the room %s (%s)%s"
                        % (room[:64], type(exc).__name__,
                           "" if self.groups.invite_password(room) else
                           " -- if the room has a password, the inviter's app "
                           "must send it with the invitation"))
            return
        try:
            self.groups.accept(room)
        except GroupError as exc:
            inviter = self._inviter(room)
            if exc.code != "otr_required" or not inviter:
                self._leave_muc(room)
                raise
            # The session the invitation came over has ended (the inviter
            # published its keys, or is re-keying): start a new one, and
            # answer when it is up, as /group invite does.
            waiting = self._accept_after_otr.setdefault(inviter, [])
            if room not in waiting:
                waiting.append(room)
            self._print("[group %s] the OTRv4+ session with %s has ended: starting "
                        "a new one; the invitation is accepted when it is ready "
                        "(usually 1-2 min over I2P)" % (room[:64], inviter))
            start = getattr(self.host, "start_otr", None)
            if start is not None:
                start(inviter)
            return
        self._print("[group %s] invitation accepted; setting up end-to-end "
                    "encryption (waiting for the group's keys, can take a minute "
                    "over I2P). Nothing can be sent until it is ready." % room[:64])
