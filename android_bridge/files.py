# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The Android half of a file transfer. None of the transfer logic lives here.

WHAT WAS ALREADY BUILT
======================
All of it. `otrv4plus_filetransfer` holds the FileKey, the AEAD, the chunk
format, the hashes, the offer/accept semantics, filename sanitising, the
temporary-file lifecycle and the atomic commit -- and the SMP gate, on BOTH
sides: `offer_file` refuses to send to an unverified peer and `on_offer`
refuses to receive from one. It is packaged into the APK.

What did not exist was any way for Android to reach it, and an inbound
defect that came with that. Measured through two real bridges with a live
OTR session, the peer sending one control message:

    file signalling returned as a displayable body: True
      returned: '?OTRv4-FILE:OFFER:deadbeef|secret.pdf|1024'

-- handed to the UI as a chat message. Worse for DATA: every chunk is
base64 of a sealed chunk, so a transfer would have rendered as hundreds of
walls of base64 in the conversation.

ONE GATE, ONE DEFINITION OF VERIFIED
====================================
`otrv4plus_xmpp_files._file_peer_verified` reads the VOICE manager's
`_smp_verified` and says why: "Reads the voice manager's `_smp_verified`,
which consults only the engine's published predicates -- not display state,
not a trust pin, not the blue OTRv4+ marker. One gate, one definition of
verified." This does the same, through `CallBridge`, so Android has one
verification predicate rather than a second one that could drift.

SAF, NOT THE TERMUX PICKER
==========================
`otrv4plus_filetransfer.pick_file` shells out to a Termux file picker. That
is the right answer on Termux and the wrong one in an APK, so it is never
called here: Android picks through the Storage Access Framework, in Kotlin,
and hands down a path it has already resolved. The engine takes a path and
does not care who chose it.
"""

from __future__ import annotations

import os
import tempfile
import threading
from typing import Any

from .events import (ErrorOccurred, FileTransferChanged, SecurityState,
                     VoiceNoteReceived)

__all__ = ["FileBridge", "FileOutcome", "is_file_signal"]


class FileOutcome:
    """What a transfer request did, as a stable code for Kotlin.

    Codes, never sentences, and never engine exception text -- the same rule
    the roster and call results follow.
    """

    #: Handed to the transfer engine. NOT "the file arrived".
    STARTED = "started"
    #: The peer's identity is not SMP-verified. The gate, reported honestly.
    UNVERIFIED = "unverified"
    #: No OTR session that can key a transfer. Run the handshake first.
    NO_SESSION = "no_session"
    #: The path is not a readable file, or is too large.
    BAD_FILE = "bad_file"
    #: Nothing to accept or decline under that id.
    NO_TRANSFER = "no_transfer"
    #: The transfer subsystem could not be loaded on this device.
    UNAVAILABLE = "unavailable"
    #: There is no transport, so nothing can leave the device.
    NOT_CONNECTED = "not_connected"
    #: The user asked for metadata to be removed and this file's format
    #: cannot be checked. Refused rather than sent as-is: sending it anyway
    #: would silently overrule the choice the user just made.
    CANNOT_SCRUB = "cannot_scrub"


#: Kept identical to `otrv4plus_filetransfer.FILE_PREFIX` and asserted equal
#: by `tests/test_android_files.py`, so the two cannot drift into disagreeing
#: about what file signalling looks like.
FILE_PREFIX_FALLBACK = "?OTRv4-FILE:"


def is_file_signal(body: Any) -> bool:
    """Whether a decrypted body is file signalling rather than a message.

    Reads the prefix from `otrv4plus_filetransfer` once it is imported and
    falls back to the constant before that, so this never becomes a second
    definition of the wire format.
    """
    if not isinstance(body, str):
        return False
    import sys
    module = sys.modules.get("otrv4plus_filetransfer")
    prefix = getattr(module, "FILE_PREFIX", None) if module else None
    return body.startswith(prefix or FILE_PREFIX_FALLBACK)


def is_voice_note(filename: str, size: int) -> bool:
    """Whether a transfer is one of our voice notes (`otrv4plus_voicenote`
    names them voice-note-*.ogg / .wav), and no bigger than one can be.

    The NAME is the sender's, so this only decides how the transfer is
    presented and that it is taken without asking: what is kept is sealed at
    rest like any received file, and it is only ever read as audio by the
    bounded decoder (`otrv4plus_voicenote.decode`), which refuses anything
    else."""
    try:
        import otrv4plus_voicenote as vn
        limit = int(vn.MAX_NOTE_BYTES)
    except Exception:
        limit = 16 * 1024 * 1024
    name = str(filename or "")
    return (name.startswith("voice-note-") and (name.endswith(".ogg") or name.endswith(".wav"))
            and 0 < int(size or 0) <= limit)


def keep_sent_note(path: str) -> str:
    """A sealed copy of a note we are about to send, in the received
    directory, so its sender can play it back like a received one. ""
    when it cannot be kept (the note is still sent)."""
    try:
        import otrv4plus_filetransfer as ft
        base = os.path.basename(path or "")
        if not base.startswith("voice-note-"):
            return ""
        dst = os.path.join(ft.state_dir(), "voice-note-sent-%s%s%s" % (
            os.urandom(6).hex(), os.path.splitext(base)[1], ft.CONTAINER_SUFFIX))
        ft._core.otrv_seal_file(ft.at_rest_dek(), path, dst)
        return dst
    except Exception:
        return ""


def _later(fn) -> None:
    """Run [fn] off the caller's thread: an offer arrives inside the
    inbound handler, which must not block on accepting it."""
    threading.Thread(target=fn, name="otrv4plus-voice-note", daemon=True).start()


class FileBridge:
    """One transfer manager for one `OtrApp`, built on first use."""

    def __init__(self, app):
        self._app = app
        self._lock = threading.RLock()
        self._manager = None
        self._pumps = []
        #: The last few transfers that ENDED, so a row can say how it ended
        #: after the engine has forgotten it. Bounded; in memory only.
        self._finished = {}
        #: peer -> monotonic time we last told the user an incoming file was
        #: blocked because their key changed, so a burst of offers (and the
        #: chunks that follow) does not stack identical warnings.
        self._blocked_warned = {}

    #: How many ended transfers `transfers()` keeps reporting.
    FINISHED_KEPT = 16

    # -- construction ---------------------------------------------------------

    def _ensure_manager(self):
        """The transfer manager, built on first use, or None.

        Returns None rather than raising: "this build cannot do file
        transfer" is an answer the UI renders, not an exception to surface as
        a crash.
        """
        with self._lock:
            if self._manager is not None:
                return self._manager
            try:
                # Inside the function, like the voice import and for the same
                # reason: `otrv4plus_filetransfer` pulls in the Rust core, and
                # a settings screen has no business loading it.
                import otrv4plus_filetransfer as ft
            except Exception:
                return None
            try:
                self._manager = ft.FileTransferManager(
                    transport=ft.OtrChunkTransport(self._send_signal),
                    notify=self._notify,
                    verified=self._verified,
                    spawn=self._spawn,
                    on_state=self._on_state,
                    # Received files rest as `.otrv` containers sealed by
                    # Rust; see `open_received` and `save_received`.
                    seal_at_rest=True,
                )
            except Exception:
                # The engine refuses to construct without `otrv4_core`, and
                # says so rather than offering a Python fallback. Honoured
                # here: no manager means no transfers, not a weaker one.
                return None
            return self._manager

    # -- what the engine needs from us ----------------------------------------

    def _send_signal(self, peer: str, verb: str, payload: str) -> bool:
        """One control message inside the OTR channel.

        The only thing tying the transfer engine to a transport. An offer or
        a chunk sent in the clear would tell the server who is sending what
        to whom and let an off-session party inject a transfer, so this
        refuses rather than downgrading: if the engine will not encrypt it,
        it does not go.

        Only into an ENCRYPTED session, checked first, as group setup does
        (app_rooms.py `_send_group_signal`): with no session
        `handle_outgoing_message` starts a handshake and returns its DAKE1,
        so a signal sent then was reported as sent while only a handshake
        went (audit 2026-12-01, finding 4). The real engine always has
        `has_encrypted_session`; a stand-in without it keeps the old path.
        """
        import otrv4plus_filetransfer as ft
        body = ft.FILE_PREFIX + verb + ((":" + payload) if payload else "")
        has = getattr(self._app._engine, "has_encrypted_session", None)
        if callable(has) and not has(peer):
            return False
        try:
            frame, should_send = self._app._engine.handle_outgoing_message(
                peer, body)
        except Exception:
            return False
        if not (should_send and frame):
            return False
        try:
            self._app._send_protocol(peer, frame)
        except Exception:
            return False
        return True

    def _verified(self, peer: str) -> bool:
        """The gate, read from the ONE place Android defines it.

        `otrv4plus_xmpp_files._file_peer_verified` reads the voice manager's
        `_smp_verified` for exactly this reason -- "One gate, one definition
        of verified" -- and this does the same through `CallBridge`. A second
        predicate here could drift from the one voice uses, and then a peer
        could be callable but not sendable, or worse the other way round.

        FAILS CLOSED. Anything that cannot be answered is not verified.

        P1: a contact whose key no longer matches its pin is refused here
        as calls refuse it (`fingerprint_changed`), even after an SMP run
        in that session, until the user resets trust.
        """
        try:
            if self._app.security_state(peer) is SecurityState.FINGERPRINT_MISMATCH:
                return False
            manager = self._app.calls._ensure_manager()
            if manager is None:
                return False
            return bool(manager._smp_verified(peer))
        except Exception:
            return False

    def _notify(self, text: str) -> None:
        """Where the engine's progress lines go.

        Swallowed rather than emitted as events, deliberately. These are
        sentences written for a terminal -- they name files and embed
        transfer ids -- and the Android UI renders structured state from
        `transfers()` instead. Routing them to a screen would be putting
        engine text in front of a user, which this bridge does not do.
        """
        return None

    def _on_state(self, transfer, outgoing: bool) -> None:
        """The engine's structured state, as an event for the UI.

        This is what the UI renders a transfer's end from -- not a timer and
        not the disappearance of a row. A transfer that finished and one that
        silently stalled used to look the same on Android (a row that stopped
        moving, or a row that vanished), because every line the engine wrote
        about it went to `_notify` and was dropped there on purpose.
        """
        try:
            import otrv4plus_filetransfer as ft
            offer = transfer.offer
            key = offer.transfer_id.hex()
            event = FileTransferChanged(
                peer=str(transfer.peer),
                transfer_id=key,
                filename=ft.sanitise_filename(getattr(offer, "filename", "")),
                size=int(getattr(offer, "plaintext_size", 0) or 0),
                outgoing=bool(outgoing),
                state=str(getattr(transfer, "state", "")),
                reason=str(getattr(transfer, "reason", "")),
                # Only a file we received and the engine verified has one:
                # its sealed container, so the conversation can open it again.
                path=(str(getattr(transfer, "final_path", "") or "")
                      if not outgoing and str(getattr(transfer, "state", ""))
                      == ft.TransferState.RECEIVED else ""),
            )
            if event.state in ft.TransferState.TERMINAL:
                with self._lock:
                    self._finished[key] = self._row(ft, key, transfer, outgoing)
                    while len(self._finished) > self.FINISHED_KEPT:
                        self._finished.pop(next(iter(self._finished)))
            self._app._emit(event)
            if not outgoing and is_voice_note(event.filename, event.size):
                # A voice note is not a file to accept (owner, 2026-10-20).
                # Only a verified contact's offer gets this far.
                if event.state == ft.TransferState.OFFERED:
                    _later(lambda: self.accept(key))
                elif event.state == ft.TransferState.RECEIVED:
                    path = str(getattr(transfer, "final_path", "") or "")
                    if path:
                        self._app._emit(VoiceNoteReceived(
                            peer=event.peer, transfer_id=key, path=path))
        except Exception:
            pass

    def _spawn(self, transfer) -> None:
        """Send the file on a thread of its own.

        NOT INLINE, and the engine's own docstring says why: `on_accept` is
        reached from inside the inbound message handler, so pumping 300 KB
        there blocks the loop -- "keepalives stop, the stream is declared
        dead, and the transfer takes the connection down with it. Found on a
        device, not by reading."
        """
        manager = self._manager
        if manager is None:
            return
        thread = threading.Thread(
            target=lambda: self._pump(manager, transfer),
            name="otrv4plus-file-send", daemon=True)
        with self._lock:
            self._pumps.append(thread)
        thread.start()

    @staticmethod
    def _pump(manager, transfer) -> None:
        try:
            manager._pump(transfer)
        except Exception:
            # The engine reports its own failures through `notify` and marks
            # the transfer. A raise here would only kill a daemon thread.
            pass

    # -- the actions ----------------------------------------------------------

    def send_file(self, peer: str, path: str, strip_metadata: bool = False) -> str:
        """Offer [path] to [peer]. Returns a `FileOutcome` code.

        Every refusal that matters is the ENGINE's: `offer_file` checks the
        SMP gate first, then that the path is a readable file within the size
        limit. The codes below distinguish them for the UI without deciding
        any of them here.

        [strip_metadata] is the USER's choice, made in a dialog after
        `inspect_file` said there was something to remove. When set, the
        engine seals a scrubbed copy instead of the original. A format that
        cannot be checked is REFUSED rather than sent as-is -- sending it
        anyway would quietly overrule what the user just asked for.

        The scrubbed copy is deleted as soon as the offer is made: the engine
        seals the whole file into memory in `offer_file` and never reads the
        path again, so leaving the copy on disk would only be leaving a
        second plaintext of the file behind.
        """
        manager = self._ensure_manager()
        if manager is None:
            return FileOutcome.UNAVAILABLE
        if self._app._transport is None:
            return FileOutcome.NOT_CONNECTED
        ratchet = self._ratchet(peer)
        if ratchet is None:
            return FileOutcome.NO_SESSION

        sent_path = path
        if strip_metadata:
            from . import metadata as _metadata
            if not _metadata.examine_file(path).can_scrub:
                return FileOutcome.CANNOT_SCRUB
            sent_path = _metadata.scrub_file(path)
        try:
            manager.offer_file(peer, sent_path, ratchet)
        except Exception as exc:
            return self._classify(peer, exc, path)
        finally:
            if sent_path != path:
                self._discard(sent_path)
        return FileOutcome.STARTED

    @staticmethod
    def _discard(path: str) -> None:
        """Remove a scrubbed copy and the private directory made for it."""
        try:
            os.unlink(path)
        except OSError:
            pass
        try:
            os.rmdir(os.path.dirname(path))
        except OSError:
            pass

    @staticmethod
    def inspect(path: str) -> dict:
        """What [path] carries, for the UI to decide whether to ask.

        Structured, never a sentence: the Kotlin side writes the words.
        """
        from . import metadata as _metadata
        return _metadata.examine_file(path).as_dict()

    def accept(self, transfer_id: str) -> str:
        """Accept an offered transfer, by the id the UI was given."""
        manager = self._ensure_manager()
        if manager is None:
            return FileOutcome.UNAVAILABLE
        transfer = self._incoming(transfer_id)
        if transfer is None:
            return FileOutcome.NO_TRANSFER
        ratchet = self._ratchet(transfer.peer)
        if ratchet is None:
            return FileOutcome.NO_SESSION
        try:
            manager.accept(transfer.offer.transfer_id, ratchet)
        except Exception as exc:
            return self._classify(transfer.peer, exc, "")
        return FileOutcome.STARTED

    def decline(self, transfer_id: str) -> str:
        """Decline an offered transfer."""
        manager = self._ensure_manager()
        if manager is None:
            return FileOutcome.UNAVAILABLE
        transfer = self._incoming(transfer_id)
        if transfer is None:
            return FileOutcome.NO_TRANSFER
        try:
            manager.decline(transfer.offer.transfer_id)
        except Exception:
            return FileOutcome.NO_TRANSFER
        return FileOutcome.STARTED

    def cancel(self, transfer_id: str) -> str:
        """Stop a transfer under way: one of ours, or one we accepted.

        Not `decline`, which is the answer to an OFFER and only exists for an
        incoming transfer nobody has accepted. Cancelling our own send used to
        go through `decline`, found no incoming transfer under that id, and
        did nothing -- so the Cancel on a sending row was a button with no
        effect. The engine sends CANCEL to the peer, zeroizes the key and,
        for an incoming transfer, closes and unlinks the partial file.
        """
        manager = self._ensure_manager()
        if manager is None:
            return FileOutcome.UNAVAILABLE
        key = str(transfer_id)
        known = (key in getattr(manager, "outgoing", {})
                 or key in getattr(manager, "incoming", {}))
        if not known:
            return FileOutcome.NO_TRANSFER
        try:
            manager.cancel(bytes.fromhex(key))
        except Exception:
            return FileOutcome.NO_TRANSFER
        return FileOutcome.STARTED

    # -- inbound --------------------------------------------------------------

    def handle_signal(self, peer: str, body: str) -> bool:
        """Route one decrypted file control message. True if it was one.

        Returning True is what keeps signalling OUT of the conversation.
        Before this existed a peer's `?OTRv4-FILE:OFFER:...` was handed to
        the UI as a chat message, and each DATA chunk would have been a wall
        of base64 from the user's contact.

        The engine validates everything, including refusing an offer from an
        unverified peer before a transfer exists.
        """
        if not is_file_signal(body):
            return False
        manager = self._ensure_manager()
        if manager is None:
            # Transfers cannot run here. Still not a message: displaying it
            # would put protocol text in the conversation.
            return True
        # P1: the engine refuses an OFFER from a contact whose key changed and
        # creates no transfer, so without this the receiver sees nothing -- the
        # "sent but never arrived" the sender is told nothing about either. Say
        # so once, so the user knows to verify them or reset trust. Voice notes
        # ride the same OFFER, so this covers them too.
        if (self._is_offer(body)
                and self._app.security_state(peer)
                is SecurityState.FINGERPRINT_MISMATCH):
            self._warn_key_changed_once(peer)
        try:
            manager.handle_control(peer, body)
        except Exception:
            self._app._emit(ErrorOccurred(peer=peer, code="file_signal_failed"))
        return True

    def _is_offer(self, body: str) -> bool:
        """Whether a file control message is the OFFER that starts a transfer
        (not a chunk, accept or done). Parsed the way the engine builds it:
        the prefix, then the verb up to the first colon."""
        try:
            import otrv4plus_filetransfer as ft
            prefix = getattr(ft, "FILE_PREFIX", FILE_PREFIX_FALLBACK)
        except Exception:
            prefix = FILE_PREFIX_FALLBACK
        if not body.startswith(prefix):
            return False
        return body[len(prefix):].split(":", 1)[0] == "OFFER"

    def _warn_key_changed_once(self, peer: str) -> None:
        """Tell the user an incoming file was blocked because this contact's
        key changed -- at most once per 30 s per contact, so a burst of offers
        does not stack identical warnings."""
        import time as _time
        now = _time.monotonic()
        if now - self._blocked_warned.get(peer, 0.0) < 30.0:
            return
        self._blocked_warned[peer] = now
        self._app._emit(ErrorOccurred(peer=peer, code="file_blocked_key_changed"))

    # -- what the UI reads ----------------------------------------------------

    def transfers(self) -> list:
        """Every live transfer, as plain dicts.

        STRUCTURED, never the engine's progress sentences: those are written
        for a terminal and embed transfer ids and filenames. The filename is
        passed through `sanitise_filename`, which is the engine's own rule
        for what a peer-chosen name may contain -- a name arrives from
        somebody else and is about to be rendered.
        """
        manager = self._manager
        if manager is None:
            return []
        import otrv4plus_filetransfer as ft
        rows = []
        for key, transfer in list(getattr(manager, "outgoing", {}).items()):
            rows.append(self._row(ft, key, transfer, outgoing=True))
        for key, transfer in list(getattr(manager, "incoming", {}).items()):
            rows.append(self._row(ft, key, transfer, outgoing=False))
        live = {row["id"] for row in rows}
        with self._lock:
            rows.extend(dict(r) for k, r in self._finished.items() if k not in live)
        return rows

    @staticmethod
    def _row(ft, key, transfer, outgoing: bool) -> dict:
        offer = transfer.offer
        return {
            "id": str(key),
            "peer": str(transfer.peer),
            "filename": ft.sanitise_filename(getattr(offer, "filename", "")),
            "size": int(getattr(offer, "plaintext_size", 0) or 0),
            "outgoing": bool(outgoing),
            "accepted": bool(getattr(transfer, "accepted", False)),
            "cancelled": bool(getattr(transfer, "cancelled", False)),
            "progress": float(getattr(transfer, "progress", 0.0) or 0.0),
            "state": str(getattr(transfer, "state", "")),
            "reason": str(getattr(transfer, "reason", "")),
            # Only for a file this device RECEIVED and the engine verified:
            # `final_path` is set after every hash check and the atomic
            # commit into the private directory, and never otherwise. Never
            # the partial file, never the sender's own path.
            "path": (str(getattr(transfer, "final_path", "") or "")
                     if not outgoing and
                     str(getattr(transfer, "state", "")) == "received"
                     else ""),
        }

    def received_dir(self) -> str:
        """Where a FINISHED file lands. The engine's own answer.

        `state_dir`, NOT `incoming_dir`. They are two directories and the
        engine keeps them apart on purpose: `incoming_dir` is "where partial
        work lives ... separate from the finished directory so a partial file
        can never be mistaken for a complete one". Pointing the user at it
        would be pointing them at exactly the files that are not theirs yet.

        The finished directory is application-private and 0700 -- a received
        file is the output of an authenticated private session and is not
        dropped into a shared Downloads folder.
        """
        try:
            import otrv4plus_filetransfer as ft
            return str(ft.state_dir())
        except Exception:
            return ""

    # -- opening, saving, exporting a received file ---------------------------

    #: The most `open_received` decrypts into memory. Larger files, and kinds
    #: the platform can only read from a file (PDF, video), go through
    #: `open_received_to` with a transient path the viewer deletes.
    MAX_OPEN_BYTES = 64 * 1024 * 1024

    def _container(self, path: str) -> str:
        """`path`, if it is a container inside the received directory.

        Resolved first, so neither `..` nor a link can point this at another
        file; the viewer's own check is repeated here because a path from
        Kotlin is input, not a fact."""
        import otrv4plus_filetransfer as ft
        real = os.path.realpath(path or "")
        home = os.path.realpath(self.received_dir() or "/nonexistent")
        if (os.path.dirname(real) != home or not real.endswith(ft.CONTAINER_SUFFIX)
                or not os.path.isfile(real)):
            raise ValueError("not a received file")
        return real

    def open_received(self, path: str) -> bytes:
        """Decrypt a received file into memory. No plaintext touches disk."""
        import otrv4plus_filetransfer as ft
        return bytes(ft._core.otrv_open_bytes(
            ft.at_rest_dek(), self._container(path), self.MAX_OPEN_BYTES))

    def open_received_to(self, path: str, directory: str) -> str:
        """Decrypt to a TRANSIENT file in `directory` (the app cache), for a
        viewer that can only read a file. The caller deletes it when the
        viewer closes; the cache is swept at start and by Wipe & Exit."""
        import otrv4plus_filetransfer as ft
        src = self._container(path)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        name = os.path.basename(src)[:-len(ft.CONTAINER_SUFFIX)] or "file"
        dst = os.path.join(directory, name)
        ft._core.otrv_open_file(ft.at_rest_dek(), src, dst)
        return dst

    def save_received(self, path: str, destination: str) -> int:
        """Explicit Save: write the plaintext to `destination`, REPLACING a
        file already there (no silent "name (1)"). Returns bytes written."""
        import otrv4plus_filetransfer as ft
        return int(ft._core.otrv_open_file(ft.at_rest_dek(), self._container(path),
                                           destination))

    def export_received(self, path: str, destination: str, passphrase: str) -> None:
        """A portable `.otrv` sealed under a passphrase: any OTRv4Plus build,
        Android or Termux, opens it with `import_container`."""
        import otrv4plus_filetransfer as ft
        with tempfile.TemporaryDirectory(dir=self.received_dir()) as tmp:
            plain = self.open_received_to(path, tmp)
            try:
                ft._core.otrv_export_file(passphrase.encode("utf-8"), plain, destination)
            finally:
                ft._shred(plain)

    @staticmethod
    def import_container(source: str, destination: str, passphrase: str) -> int:
        import otrv4plus_filetransfer as ft
        return int(ft._core.otrv_import_file(passphrase.encode("utf-8"), source,
                                             destination))

    # -- teardown -------------------------------------------------------------

    def shutdown(self) -> None:
        """Forget every transfer. Safe to call more than once.

        In-memory only: the engine writes a received file to a temporary
        path and commits it atomically, so an abandoned transfer leaves a
        temporary file the engine owns rather than a half-file in the user's
        storage. What goes here is the state belonging to the account that
        is signing out.
        """
        with self._lock:
            manager, self._manager = self._manager, None
            self._pumps = []
            self._finished = {}
        if manager is None:
            return
        # EXPLICIT DESTRUCTION, then forgetting. Clearing the dicts used to be
        # all this did, which left each transfer's FileKey inside a
        # RustFileSender / RustFileReceiver that zeroizes only when the last
        # Python reference goes -- so the wipe depended on the garbage
        # collector. Each is told to zeroize first; an incoming transfer's
        # partial file is closed and unlinked by the engine's own routine.
        # Local only: nothing is sent, because this runs as the session that
        # would carry a CANCEL is being torn down.
        for transfer in list(getattr(manager, "outgoing", {}).values()):
            try:
                transfer.cancelled = True
                transfer.sender.zeroize()
                transfer._sealed = []
            except Exception:
                pass
        destroy = getattr(manager, "_destroy_incoming", None)
        for transfer in list(getattr(manager, "incoming", {}).values()):
            try:
                if destroy is not None:
                    destroy(transfer)
                elif transfer.receiver is not None:
                    transfer.receiver.zeroize()
            except Exception:
                pass
        for attribute in ("outgoing", "incoming", "_abandoned"):
            try:
                getattr(manager, attribute).clear()
            except Exception:
                pass

    # -- internals ------------------------------------------------------------

    def _ratchet(self, peer: str):
        """The peer's live ratchet, or None.

        The transfer key is derived from it INSIDE Rust; Python passes the
        handle along and never sees anything derived from it. Copied in shape
        from `otrv4plus_xmpp_files._file_transfer_ratchet` because it is the same
        question with the same answer.
        """
        try:
            session = self._app._engine.get_session(peer)
            ratchet = getattr(session, "ratchet", None)
            rust = getattr(ratchet, "_rust", None)
            if rust is None or not rust.supports_file_transfer:
                return None
            return rust
        except Exception:
            return None

    def _incoming(self, transfer_id: str):
        manager = self._manager
        if manager is None:
            return None
        return getattr(manager, "incoming", {}).get(str(transfer_id))

    @staticmethod
    def _classify(peer: str, exc: Exception, path: str) -> str:
        """Turn the engine's refusal into a code, WITHOUT echoing its text.

        `TransferError` messages are written for a person and name the file,
        so they are read here and discarded -- what crosses to Kotlin is one
        of a fixed set of codes. The UI writes its own sentences.
        """
        text = str(exc)
        if "SMP verification is required" in text:
            return FileOutcome.UNVERIFIED
        if "no such file" in text or "larger than" in text:
            return FileOutcome.BAD_FILE
        if path and not os.path.isfile(os.path.expanduser(path)):
            return FileOutcome.BAD_FILE
        return FileOutcome.NO_TRANSFER
