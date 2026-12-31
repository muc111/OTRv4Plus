"""Structured state and events for the Android bridge.

This module exists to kill one specific pattern.  The terminal client infers UI
state by substring-matching printed English: `otrv4plus_xmpp.py` shadows the
`print()` builtin, and `_latch_smp_from_trace` / `_tui_route_output` look for
strings like "SMP VERIFIED" flowing past.  Peer-influenced text can reach those
matchers, and the source itself warns that nothing security-relevant may depend
on them.

Android must never do that.  Everything here is an enum or a typed event, and
every mapping below is derived from a value the engine actually returns -- not
from a display string, and not from a parallel state model invented for the UI.

Provenance of each mapping:

  SecurityState  <- UIConstants.SecurityLevel (otrv4+.py), plus one extra member
                    for the fingerprint-change case, which the engine signals by
                    raising TrustDatabase.FingerprintMismatch rather than by
                    returning a level.
  SmpState       <- the `state` field of EnhancedOTRSession.get_smp_status(),
                    which is RustSMP.get_phase() verbatim.
  CallState      <- otrv4plus_voice.CallState string constants.
  ConnectionState is the one genuinely new enum: transport connectivity has no
                    single existing representation (slixmpp events and I2P SAM
                    state are separate), so the bridge defines it.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Any, Dict, Optional, Protocol

#: What nobody else's text takes to a screen: C0 controls but newline and
#: tab, DEL, and the bidirectional embeddings, overrides and isolates
#: (U+202A-202E, U+2066-2069), which make "gpj.exe" read "exe.jpg" and, left
#: open, run on past their bubble. A plain room's text loses them where it
#: arrives (transport_rooms._clean); 1:1 and secure-group text, which arrives
#: decrypted, and every correction lost nothing (J27). Joiners (U+200D) stay:
#: emoji are built from them.
_UNSHOWN = dict.fromkeys(
    [c for c in range(0x20) if c not in (0x09, 0x0A)] + [0x7F]
    + list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))


def _shown(text: Any) -> str:
    """*text* as it may reach a screen (see _UNSHOWN)."""
    return str(text or "").translate(_UNSHOWN)

__all__ = [
    "SecurityState", "SmpState", "ConnectionState", "CallState",
    "security_state_from_level", "smp_state_from_status", "call_state_from_engine",
    "Event", "ConnectionStateChanged", "SessionStateChanged", "MessageReceived",
    "RoomMessageReceived", "MessageDelivered", "QueuedSent", "SmpProgress", "SmpResult", "FingerprintChanged",
    "CallStateChanged", "ErrorOccurred", "SubscriptionRequested",
    "FileTransferChanged", "VoiceNoteReceived", "OtrCapabilityChanged", "EventSink",
    "GroupInvite", "GroupChanged", "GroupEntryRequested",
    "MessageSentElsewhere", "MessageDisplayed", "ChatStateChanged", "HistorySynced",
    "MessageChanged", "RoomMessageAcked", "KeysPublished", "MessageBlocked",
    "AccountRestricted", "HandshakeRequested",
]


class SecurityState(enum.IntEnum):
    """Per-peer security state.  Values match UIConstants.SecurityLevel."""

    PLAINTEXT = 0            # no encrypted session
    ENCRYPTED = 1            # DAKE done, identity unconfirmed
    FINGERPRINT = 2          # fingerprint pinned (TOFU), SMP not run
    SMP_VERIFIED = 3         # identity confirmed via SMP
    FINGERPRINT_MISMATCH = 4 # pinned fingerprint changed -- show a blocking warning


class SmpState(enum.Enum):
    """Coarse SMP state for UI.

    The engine exposes eight protocol phases; a user needs these five.  The
    exact phase stays available via `OtrApp.security_details()` for the advanced
    screen, so collapsing here loses nothing a user should see.

    SECRET_REQUIRED IS NOT A COLLAPSE, AND ADDING IT FIXED A REAL GAP
    ----------------------------------------------------------------
    `Rust/src/smp.rs` has had `SmpPhase::SecretRequired` since 0.10.27. It is
    the state a responder is in when a peer's SMP1 has ARRIVED and is being
    HELD by the core because no passphrase is set -- the core deliberately
    holds rather than aborts, "lets the responder supply it and answer the
    SMP1 that already arrived, so the run continues rather than restarting".

    It was not in this map. `SECRET_REQUIRED` fell through to the default and
    was reported as IDLE, so the one state that means "the other person is
    waiting on you right now" was indistinguishable from "nothing is
    happening". On the terminal that did not show, because the IRC and XMPP
    clients read `smp_secret_required(peer)` off the session manager directly
    and never went through this enum. On Android there was no other route.

    CANCELLED IS NOT FAILED, AND THE DIFFERENCE IS THE WHOLE POINT OF SMP
    --------------------------------------------------------------------
    FAILED means the proof ran and the secrets did not match -- which, on this
    protocol, is what an impersonation looks like. CANCELLED means nobody
    proved anything: an abort, a declined request, an expired prompt. Showing
    a cancel as a failure would tell a user their peer may be an impostor
    because they closed a dialog.
    """

    #: No verification has happened. The resting state, and the honest one:
    #: an OTR session is encrypted TO SOMEBODY, and until SMP passes nobody
    #: has checked who. Named NOT_VERIFIED rather than IDLE for that reason.
    NOT_VERIFIED = "not_verified"
    #: A peer's SMP1 is held by the core, waiting for this side's passphrase.
    SECRET_REQUIRED = "secret_required"
    IN_PROGRESS = "in_progress"
    VERIFIED = "verified"
    #: The proof ran and the secrets did not match.
    FAILED = "failed"
    #: Aborted or declined. Nothing was proved, and nothing failed.
    CANCELLED = "cancelled"


class ConnectionState(enum.Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    FAILED = "failed"


class CallState(enum.Enum):
    """Mirrors otrv4plus_voice.CallState, which is already a validated machine."""

    IDLE = "IDLE"
    INVITING = "INVITING"
    RINGING = "RINGING"
    CONNECTING = "CONNECTING"
    KEY_CONFIRMING = "KEY_CONFIRMING"
    MEDIA_CONNECTING = "MEDIA_CONNECTING"
    ACTIVE = "ACTIVE"
    ENDING = "ENDING"
    ENDED = "ENDED"


# ── Mappings from engine values ───────────────────────────────────────────────

def security_state_from_level(level: Any) -> SecurityState:
    """Map UIConstants.SecurityLevel (or its int value) to SecurityState.

    Unknown values fail safe to PLAINTEXT: an unrecognised level must never be
    shown to the user as more secure than it is.
    """
    try:
        return SecurityState(int(level))
    except (ValueError, TypeError):
        return SecurityState.PLAINTEXT


# RustSMP.get_phase() values, plus the sentinels the manager substitutes when
# there is no session or the lookup fails.
#: Every phase string `Rust/src/smp.rs::get_phase` can return, plus the
#: "there is no session" spellings Python adds, and nothing else. A phase that
#: is not here is a phase this map has not been taught -- which is exactly how
#: SECRET_REQUIRED was silently reported as IDLE for two releases -- so
#: `test_android_bridge` asserts the Rust source's arms are all covered.
_SMP_PHASE_MAP = {
    "IDLE": SmpState.NOT_VERIFIED,
    "NONE": SmpState.NOT_VERIFIED,
    "no_session": SmpState.NOT_VERIFIED,
    "unknown": SmpState.NOT_VERIFIED,
    "UNAVAILABLE": SmpState.NOT_VERIFIED,
    # A peer's SMP1 is parked in the core waiting for our passphrase.
    "SECRET_REQUIRED": SmpState.SECRET_REQUIRED,
    "AWAITING_MSG2": SmpState.IN_PROGRESS,
    "AWAITING_MSG3": SmpState.IN_PROGRESS,
    "AWAITING_MSG4": SmpState.IN_PROGRESS,
    "VERIFIED": SmpState.VERIFIED,
    "FAILED": SmpState.FAILED,
    # ABORTED is the core's terminal state for `destroy()` and for an explicit
    # abort. Nothing was proved, so it is not FAILED.
    "ABORTED": SmpState.CANCELLED,
}


def smp_state_from_status(status: Optional[Dict[str, Any]]) -> SmpState:
    """Map EnhancedOTRSession.get_smp_status() onto SmpState.

    The explicit `verified` / `failed` booleans win over the phase string: the
    session sets `verified` from `is_verified() or auto_smp_completed`, so a
    completed auto-SMP reports VERIFIED even when the phase has moved on or the
    Rust SMP object has already been destroyed.

    An UNKNOWN phase falls back to NOT_VERIFIED, and that is the safe
    direction: a state this map has not been taught must never be read as
    VERIFIED. It is also why the map above is asserted complete against the
    Rust source rather than trusted -- a fallback that is safe is still a
    fallback that hides a phase, which is what happened to SECRET_REQUIRED.
    """
    if not status:
        return SmpState.NOT_VERIFIED
    if status.get("verified"):
        return SmpState.VERIFIED
    if status.get("failed"):
        return SmpState.FAILED
    return _SMP_PHASE_MAP.get(str(status.get("state", "IDLE")),
                              SmpState.NOT_VERIFIED)


def call_state_from_engine(state: Any) -> CallState:
    try:
        return CallState(str(state))
    except ValueError:
        return CallState.IDLE


# ── Events ────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Event:
    """Base event.

    Subclasses carry only values safe to hand to a UI process: identifiers,
    enums, counters, public fingerprints.  No key material, no plaintext bodies,
    no SMP secrets.  `MessageReceived` is the one event that carries user text,
    and its payload is the already-decrypted message destined for the screen --
    it must never be logged (see android_bridge.app.redacting_logger).
    """

    peer: Optional[str] = None


@dataclass(frozen=True)
class ConnectionStateChanged(Event):
    state: ConnectionState = ConnectionState.DISCONNECTED
    retry_in_seconds: Optional[int] = None


@dataclass(frozen=True)
class SessionStateChanged(Event):
    security: SecurityState = SecurityState.PLAINTEXT


@dataclass(frozen=True)
class MessageReceived(Event):
    """`message_id` is the protocol's id for it (XEP-0359 origin-id, else
    the stanza id, else the server's archive id): the same on every copy,
    so the UI can show a message that arrives live, as a carbon and from
    the archive once. `source` is "live" (decrypted from OTR, now),
    "plain" (now, but it came unencrypted: J34), "carbon" (it went to
    another of our devices) or "archive" (sent while this device was
    away). Only "live" messages are ever encrypted; copies are plaintext
    by construction (otrv4plus_sync.classify), and so is "plain" -- the UI
    must not read the session's state for it, which a handshake completing
    a moment later would have made "encrypted"."""

    body: str = ""
    timestamp: float = 0.0
    message_id: Optional[str] = None
    source: str = "live"
    #: The id of the message this one replies to (XEP-0461, or inside the
    #: OTR payload for an encrypted conversation), or "".
    reply_to: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "body", _shown(self.body))       # J27


@dataclass(frozen=True)
class RoomMessageReceived(Event):
    """Group chat. `peer` is the ROOM; `sender` is the nickname the room gave
    the author, which the room controls and which is not an identity claim.

    `encrypted` is True only for an OTRv4Plus secure group, where the body was
    decrypted by MLS; `sender_identity` is then the MLS credential (a bare
    JID) that signed it -- still not proof of who that is, which is what
    `verified` answers: True only when that member's MLS key was received
    over an SMP-verified OTRv4+ session. Every other room is plaintext."""

    sender: str = ""
    body: str = ""
    timestamp: float = 0.0
    encrypted: bool = False
    sender_identity: str = ""
    verified: bool = False
    #: A plain room's reference for it (the room's stanza-id, else the
    #: sender's id): what replies, deletions and reactions name. "" if none.
    message_id: str = ""
    #: The reference this message replies to (XEP-0461), or "".
    reply_to: str = ""
    #: "live" or "archive" (the room's XEP-0313 history: no sound).
    source: str = "live"
    #: Written by us: our own message, found in the room's archive.
    own: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "body", _shown(self.body))       # J27


@dataclass(frozen=True)
class GroupInvite(Event):
    """`peer` invited us to the secure group `room`, over an encrypted OTRv4+
    session. Never accepted automatically."""

    room: str = ""
    verified: bool = False


@dataclass(frozen=True)
class GroupEntryRequested(Event):
    """Somebody asked, in the secure group `peer`'s room, to be invited.

    `requester` is the address they CLAIM: the request is a plaintext line
    anybody in the room could post. That is harmless by construction -- a
    member who taps Invite sends the ordinary invitation, over an OTRv4+
    session, to that address, and only its owner can accept it. `live` is
    False for a request replayed from the room's history."""

    requester: str = ""
    live: bool = True


@dataclass(frozen=True)
class KeysPublished(Event):
    """Someone pressed "End chat & publish keys" ([group] False) or "Publish
    Group Keys" ([group] True) and the keys are out: for a chat, our own
    closing messages for it are confirmed by our server; for a group, the
    publisher's keys went to the room. The app removes [peer]'s messages
    from before [before_ms] (wall-clock milliseconds, this device's clock)
    and shows one line. [by] is who pressed it: "" for us."""
    before_ms: int = 0
    group: bool = False
    by: str = ""


@dataclass(frozen=True)
class GroupChanged(Event):
    """A secure group moved. `peer` is the ROOM.

    `change` is one of: created, joined, member_added, member_removed,
    removed_us, left, commit_lost (our change lost the race and was dropped;
    retry), invite_sent, invite_declined, joining (we accepted and await
    the Welcome: no text until it arrives), join_expired (it never came),
    refused (a join or invite was refused; `detail` says which check),
    deleted (the group's room was destroyed: the group is gone), and
    room_deleted (a plain room was destroyed by its owner)."""

    change: str = ""
    epoch: int = 0
    detail: str = ""


@dataclass(frozen=True)
class MessageDelivered(Event):
    """The contact's device received our message `message_id` (XEP-0184)."""

    message_id: str = ""


@dataclass(frozen=True)
class MessageBlocked(Event):
    """The server refused our message `message_id` to `peer` because the
    server's administrator has restricted this account
    (android_bridge/restrictions.py). It is not sent and nothing retries it.

    `reason` is a restriction kind: "account_muted", "files_restricted" or
    "files_disabled_on_server". `message_id` is "" when the refused stanza
    was not one the person typed (a fragment, a handshake frame): the
    conversation is told, no bubble is marked."""

    message_id: str = ""
    reason: str = ""


@dataclass(frozen=True)
class AccountRestricted(Event):
    """What the server's administrator restricts on this account, as the
    server answered the restriction query at sign-in (restrictions.py).
    `text` is the app's sentence, "" when nothing is restricted. The until
    fields are unix times, 0 for "until lifted", -1 for "not restricted"."""

    text: str = ""
    muted_until: int = -1
    no_files_until: int = -1
    files_disabled: bool = False


@dataclass(frozen=True)
class MessageDisplayed(Event):
    """The contact has seen our messages up to `message_id` (XEP-0333)."""

    message_id: str = ""


@dataclass(frozen=True)
class MessageSentElsewhere(Event):
    """A message this ACCOUNT sent to `peer` from another device (a XEP-0280
    carbon or the XEP-0313 archive). Plaintext only, by construction: an
    encrypted message belongs to the device whose session sent it."""

    body: str = ""
    timestamp: float = 0.0
    message_id: str = ""
    source: str = "carbon"


@dataclass(frozen=True)
class MessageChanged(Event):
    """`peer`'s conversation: message `target_id` was corrected ("edit",
    new text in `body`), deleted for everyone ("retract"), or reacted to
    ("react", the reactor's whole set in `emojis`, empty to remove).
    `outgoing`: the action is ours, from another device. The UI applies an
    edit or a deletion only to a message by the same author (otrv4plus_actions)."""

    action: str = ""
    target_id: str = ""
    body: str = ""
    emojis: tuple = ()
    outgoing: bool = False
    source: str = "live"
    #: In a ROOM: the nickname that acted. The UI applies a correction or a
    #: deletion only to a message from the same nickname. "" in a 1:1 chat.
    sender: str = ""
    #: In a SECURE GROUP: the bare JID MLS authenticated as the actor (its
    #: leaf's credential, bound to the JID that delivered its KeyPackage).
    #: There the rule is by this, never by nickname.
    sender_identity: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "body", _shown(self.body))       # J27
        object.__setattr__(self, "emojis", tuple(_shown(e) for e in self.emojis))


@dataclass(frozen=True)
class RoomMessageAcked(Event):
    """The room `peer` reflected our message `message_id` back and gave it
    the id `stanza_id`, which other occupants' reactions and deletions will
    name. The UI keeps knowing the message by it."""

    message_id: str = ""
    stanza_id: str = ""


@dataclass(frozen=True)
class ChatStateChanged(Event):
    """XEP-0085: `state` is active, composing, paused, inactive or gone."""

    state: str = ""


@dataclass(frozen=True)
class HistorySynced(Event):
    """The archive catch-up on connect finished: `count` messages added."""

    count: int = 0


@dataclass(frozen=True)
class QueuedSent(Event):
    """`count` messages the user typed before the conversation was ready
    have now gone out -- encrypted, or (`encrypted` False) in the clear
    because the contact's app turned out not to support OTRv4+. No bodies."""
    count: int = 0
    encrypted: bool = True


@dataclass(frozen=True)
class SmpProgress(Event):
    step: int = 0
    total: int = 4
    state: SmpState = SmpState.NOT_VERIFIED


@dataclass(frozen=True)
class SmpResult(Event):
    state: SmpState = SmpState.NOT_VERIFIED


@dataclass(frozen=True)
class FingerprintChanged(Event):
    """The pinned fingerprint for this peer no longer matches.

    Both values are public keys' fingerprints, safe to display; the UI must treat
    this as blocking rather than informational.
    """

    stored_fingerprint: str = ""
    received_fingerprint: str = ""


@dataclass(frozen=True)
class SubscriptionRequested(Event):
    """Someone asked to see our presence.

    WHY THIS IS AN EVENT AND NOT A LOG LINE. It used to be the latter, with a
    comment explaining that a plain dict arrives in Kotlin as `{"type":
    "dict"}` because `EventQueue._describe` only walks dataclass fields -- true,
    and the reason it is a dataclass now.

    Presence is metadata. Approving tells that account when this device is
    online, from which resource, and how idle it is, for as long as they keep
    it. On an anonymity-oriented messenger the user is entitled to know that
    happened, and under ASK to be the one who decides.

    `policy` is carried because it changes what the UI is allowed to say. Under
    ASK nothing has been answered and the honest words are "allow or decline".
    Under ACCEPT slixmpp answered before this was raised, so a prompt offering
    to decline would be offering to undo something already done -- the honest
    words there are "they can now see you", with revoking as the remedy. One
    field, because a screen that got this wrong would be lying about whether
    the user still has a choice.

    No display name, no roster metadata: the JID is already the most
    identifying thing that can be here, and it is here because the user cannot
    answer a question that does not say who is asking.
    """

    policy: str = "accept"

    @property
    def is_question(self) -> bool:
        """Whether the user still has a decision to make."""
        return self.policy == "ask"


@dataclass(frozen=True)
class HandshakeRequested(Event):
    """J7 (docs/SECURITY_ISSUES.md): somebody who does not see our presence
    sent a DAKE1, and it was not answered -- an answer comes from this
    device's full address and would tell them we are online. The handshake
    starts when the user writes to them (the outbox starts ours). Emitted at
    most once per peer in ten minutes, for a few peers at a time."""


@dataclass(frozen=True)
class CallStateChanged(Event):
    state: CallState = CallState.IDLE
    duration_seconds: int = 0
    muted: bool = False


@dataclass(frozen=True)
class OtrCapabilityChanged(Event):
    """Whether this contact has a resource that speaks OTRv4Plus.

    `state` is one of `otrv4plus_caps.STATES`: unknown, offline, checking,
    available, unavailable. A CAPABILITY, not a security state: "available"
    means a resource has claimed the protocol, not that anything is
    encrypted, trusted or verified.
    """

    state: str = "unknown"


@dataclass(frozen=True)
class VoiceNoteReceived(Event):
    """A voice note arrived and is kept, sealed, at `path` (inside the
    received directory: a `.otrv` container only this device can open).

    Owner (2026-10-20): voice notes are their own thing, not a file to
    accept -- one from a verified contact (1:1) or a group member is taken
    without asking, and the UI shows it as a message that plays. `sender`
    is the group member who sent it ("" in a 1:1 chat, where `peer` is).
    """

    transfer_id: str = ""
    path: str = ""
    sender: str = ""


@dataclass(frozen=True)
class FileTransferChanged(Event):
    """A file transfer moved. `state` is an `otrv4plus_filetransfer.
    TransferState` code and `reason` a `TransferReason` code -- never engine
    text. `filename` has been through `sanitise_filename`: somebody else chose
    it and it is about to be rendered. No hash and no key. `path` is set only
    on RECEIVED, for a file this device received and verified: its sealed
    container in app-private storage, so the conversation can open it again.
    """

    transfer_id: str = ""
    filename: str = ""
    size: int = 0
    outgoing: bool = False
    state: str = ""
    reason: str = ""
    path: str = ""


@dataclass(frozen=True)
class ErrorOccurred(Event):
    """A failure the user may need to know about.

    `code` is a stable machine-readable identifier the UI switches on; `detail`
    is a short non-sensitive hint. Engine exception text is NOT propagated here,
    because it can embed peer-controlled data and occasionally state material.
    """

    code: str = "unknown"
    detail: str = ""

    def __post_init__(self) -> None:
        # Into the debug log as it happens, whether or not a screen is
        # attached to show it (android_bridge/codes.py).
        from . import codes
        codes.note(self.code, self.peer)


class EventSink(Protocol):
    """What the Kotlin host implements (via Chaquopy) to receive events."""

    def on_event(self, event: Event) -> None: ...
