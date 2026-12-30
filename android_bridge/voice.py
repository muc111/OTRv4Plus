# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The Android half of a voice call. None of the call logic lives here.

WHAT WAS ALREADY BUILT
======================
All of it, except the wiring:

  * `otrv4plus_voice.VoiceCallManager` -- the call state machine, the
    signalling, the key schedule, the rekeying and the SMP gate;
  * `otrv4plus_audio` -- an AAudio backend bound through ctypes against
    `libaaudio.so`, written to load inside an APK;
  * both packaged into the APK, with `minSdk` already at API 26 for AAudio.

What did not exist was any way for the Android application to reach them.
`android_bridge.app` exposed `note_call_state` and `call_state` -- two
mirrors of a state nothing could enter -- and no `start_call`, `answer_call`
or `end_call`. `ContactView.call_available` fed no action.

This module is that wiring and nothing else. Every policy question --
whether the peer is verified, whether a session exists, whether the rate
limit allows another invite, what a legal state transition is -- is answered
by `VoiceCallManager`, which already answers it for the terminal client. A
second copy of any of those would be a second thing to get wrong, and the
one that matters is the SMP gate.

WHY THE TERMINAL CLIENT IS IMPORTED, AND WHAT IS REPLACED AFTERWARDS
====================================================================
`otrv4plus_voice` reaches its platform through `_HOST`, a dict of injected
helpers. `otrv4plus_xmpp` binds all of them at module scope. Most are the same
on both platforms and are kept: SAM open/read/parse and release, which make up
the I2P datagram transport, and the sanitiser.

THREE ARE NOT THE SAME, and `android_audio.bind` replaces them right after the
import: the codec (`opus`, `load_opus`) and the availability answer. The
Termux ones are `opuslib` over Termux's libopus.so, and an APK has neither.
Leaving them bound is what put "Call unavailable — opuslib not installed (pip
install ...)" on a handset, and it would have failed every Android call at
`_build_codec`. Android uses the Rust Opus codec in `otrv4_core` and AAudio;
see `android_audio`.

It is imported INSIDE a function. `tests/test_android_transport.py` bans
`otrv4plus_xmpp` at module scope in `android_bridge.transport` and
`android_bridge.app` -- "importing it drags in the engine, argparse, getpass
and a terminal" -- and names the remedy: "the import has to move back inside
a function". Measured at 0.61 s here, paid once, on the first call-related
action, on a worker thread.

WHY THIS OWNS ITS OWN EVENT LOOP
================================
`start_call` awaits `session.create_session()`, which builds I2P tunnels.
That is 30-120 s and longer on a busy phone -- the manager says so itself.
Running it on the transport's loop would stall the XMPP stream for the
duration: no keepalive, no messages, no presence, for the length of a tunnel
build. So calls get their own loop thread, and the two cannot starve each
other.

Signalling still goes out through the transport, which marshals onto its own
loop, so nothing here touches slixmpp from the wrong thread.

NOTHING BLOCKS THE CALLER
=========================
`start_call` submits and returns; it does not wait for the tunnel. Kotlin
polls `state()` exactly as it polls everything else, and the coroutine's own
answer arrives as an event. A bridge method that blocked for two minutes
would be an ANR on the main thread and a frozen screen anywhere else.
"""

from __future__ import annotations

import asyncio
import threading
from time import monotonic as _monotonic
from typing import Any

from .events import (CallState, CallStateChanged, ErrorOccurred,
                     call_state_from_engine)

__all__ = ["CallBridge", "CallOutcome"]


#: Why VoiceCallManager.start_call refused (its `last_refusal`); each is
#: reported as the code `call_<reason>`, which CallUi turns into a sentence.
CALL_REFUSALS = frozenset({"unavailable", "in_call", "no_session", "unverified",
                           "rate_limited", "key_exchange", "tunnel"})


class CallOutcome:
    """What a call request did, as a stable code for Kotlin to branch on.

    Never a sentence and never engine exception text. The UI maps these; a
    string that could vary with the engine's wording would be a UI that
    decides what to show by matching substrings, which is the mistake the
    voice manager's own docs call out about its v2.
    """

    #: The request was handed to the call manager. NOT "the call connected".
    STARTED = "started"
    #: Nothing to act on: no call in that state for this peer.
    NO_CALL = "no_call"
    #: A call is already live with this peer.
    ALREADY = "already"
    #: The voice subsystem could not be loaded at all on this device.
    UNAVAILABLE = "unavailable"
    #: There is no transport, so signalling cannot leave the device.
    NOT_CONNECTED = "not_connected"


class _VoiceClient:
    """The four attributes `VoiceCallManager` actually uses from a client.

    Enumerated from the manager's own source rather than guessed -- it
    touches `client.otr`, `client.send_otr_fragmented`, `client._local_fp`
    and `client._remote_fp`, and nothing else. `_smp_query_fn` is left unset
    so the manager falls back to `_smp_query_default`, which reads the same
    engine predicate the terminal client reads.

    This is an ADAPTER, not a client. It answers questions; it makes no
    decisions.
    """

    def __init__(self, app):
        self._app = app

    @property
    def otr(self):
        return self._app._engine

    def send_otr_fragmented(self, peer: str, payload) -> None:
        """Put an already-encrypted call signal on the wire.

        `_send_protocol` is the bridge's existing path for exactly this --
        an engine frame going out, fragmented by the transport so it
        survives the I2P size cliff. Call signalling is ordinary OTR
        ciphertext and has no business having a second send path.
        """
        self._app._send_protocol(peer, payload)

    def _local_fp(self, peer=None) -> str:
        return self._app._safe(self._app._engine.get_fingerprint,
                               default="unavailable") or "unavailable"

    def _remote_fp(self, peer: str) -> str:
        return self._app._safe(
            lambda: self._app._engine.get_peer_fingerprint(peer),
            default="unavailable") or "unavailable"


class CallBridge:
    """One call manager for one `OtrApp`, built on first use.

    Lifecycle-safe by construction: the manager, its loop and its thread are
    created together and torn down together, and `shutdown` is idempotent
    because it is reached from Android lifecycle callbacks that can fire more
    than once.
    """

    #: How long to wait for a synchronous manager call. These are the SHORT
    #: ones -- answering and ending -- which do no tunnel work on the calling
    #: path. `start_call` is never waited for.
    CALL_TIMEOUT = 30.0

    #: How long to wait for a cancelled coroutine to actually stop. Short --
    #: a task that ignores cancellation for this long is not going to honour
    #: it, and teardown has to finish regardless.
    CANCEL_TIMEOUT = 5.0

    def __init__(self, app):
        self._app = app
        self._lock = threading.RLock()
        self._manager = None
        self._loop = None
        self._thread = None
        #: The last state announced per peer, so an event is emitted on a
        #: TRANSITION rather than on every poll. A UI that got an event per
        #: poll would redraw forever and could not tell movement from noise.
        self._announced = {}
        #: When each peer's call became ACTIVE. See `duration_seconds` for
        #: why this is not read off the session object.
        self._active_since = {}
        #: Coroutines handed to the loop and not yet finished. Held so
        #: `shutdown` can cancel them: a `start_call` that is still building
        #: tunnels is not in the manager's `_calls` yet, so ending the calls
        #: would not reach it and stopping the loop underneath it leaves a
        #: pending task and an unawaited coroutine.
        self._pending = set()

    # -- construction ---------------------------------------------------------

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        """The call loop, started if it is not running. Caller holds the lock."""
        if self._loop is not None:
            return self._loop
        ready = threading.Event()
        loop = asyncio.new_event_loop()

        def run():
            asyncio.set_event_loop(loop)
            loop.call_soon(ready.set)
            loop.run_forever()

        thread = threading.Thread(target=run, name="otrv4plus-voice",
                                  daemon=True)
        thread.start()
        ready.wait(timeout=10)
        self._loop, self._thread = loop, thread
        return loop

    def _ensure_manager(self):
        """The call manager, built on first use, or None if voice cannot run.

        Returns None rather than raising: "this device cannot do voice" is an
        answer the UI has to render, not an exception to surface as a crash.
        """
        with self._lock:
            if self._manager is not None:
                self._sync_sam(self._manager)
                return self._manager
            try:
                # Inside the function on purpose -- see the module docstring.
                # Importing the terminal client is what binds `_HOST`, so the
                # Android side gets the same SAM, pipe and opus helpers the
                # terminal client uses instead of a second set.
                import otrv4plus_xmpp                      # noqa: F401
                import otrv4plus_voice as voice
            except Exception:
                return None
            # AFTER that import, which binds the TERMUX codec and
            # availability hooks (opuslib). The APK has its own: see
            # android_bridge.android_audio.
            from . import android_audio
            # Not on the desktop, which keeps the Linux hooks that importing
            # otrv4plus_xmpp just bound (android_audio.HOST_ENV).
            if not android_audio.is_desktop():
                android_audio.bind(voice)
            # The call's progress into the diagnostic trace, as codes.
            current = voice._HOST.get("print", print)
            if not getattr(current, "_otrv4plus_traced", False):
                voice.bind_host(print=traced_call_print(current))
            loop = self._ensure_loop()
            try:
                self._manager = voice.VoiceCallManager(_VoiceClient(self._app),
                                                       loop)
            except Exception:
                return None
            self._sync_sam(self._manager)
            return self._manager

    def _sync_sam(self, manager) -> None:
        """Point the manager's call tunnels at the connection's SAM bridge.

        Device report, 2026-10-24 (`call_tunnel`, `peers=0`): the manager was
        built with its default, 127.0.0.1:7656, while the app's built-in
        router listens on a random port (`app.sam_endpoint`, set by the
        controller at each sign-in). Every call tunnel dialled a port with
        nothing behind it, and the ready-made call path -- built on the right
        port and looked up by address -- was never used. Calls only worked
        when an I2P app happened to listen on 7656. Synced on every entry,
        since the port changes between sign-ins.
        """
        try:
            host, port = self._app.sam_endpoint
            manager.sam_host, manager.sam_port = str(host), int(port)
        except Exception:
            pass

    # -- availability ---------------------------------------------------------

    def unavailable_reason(self) -> str:
        """Why voice cannot run here, or "" when it can.

        ANDROID'S answer: the APK's codec and AAudio
        (`android_audio.unavailable_reason`), which is also what `bind`
        installs as the hook `start_call` asks -- one answer, not two.

        NOT `otrv4plus_xmpp.voice_available`. That is the Termux client's
        question ("is opuslib installed?") with the Termux remedy, and asking
        it here is what put "opuslib not installed (pip install ...)" on an
        Android conversation screen.
        """
        from . import android_audio
        if android_audio.is_desktop():
            return android_audio.desktop_unavailable_reason()
        return android_audio.unavailable_reason()

    # -- the three actions ----------------------------------------------------

    def start_call(self, peer: str) -> str:
        """Place a call. Returns immediately; the tunnel build does not.

        DELIBERATELY NOT AWAITED. `start_call` builds I2P tunnels, which the
        manager itself describes as 30-120 s and longer on a busy phone.
        Waiting for it here would block a Kotlin worker thread for two
        minutes and the UI would have nothing to show in the meantime, which
        is the exact experience the connection screen's staged progress
        exists to avoid.

        Every refusal -- unverified peer, no session, rate limit, no audio
        backend -- stays inside `start_call`, which already decides all of
        them. Its answer comes back as an event.
        """
        manager = self._ensure_manager()
        if manager is None:
            return CallOutcome.UNAVAILABLE
        # The one refusal worth answering synchronously. `start_call` asks
        # the same host hook first thing and would refuse anyway -- but it
        # would do it two frames later, through an event, and "this device
        # cannot do voice" is a permanent fact the button should never have
        # offered. Asked of the hook rather than re-decided here.
        if self.unavailable_reason():
            return CallOutcome.UNAVAILABLE
        if self._app._transport is None:
            # Signalling rides the OTR channel over XMPP. Without a transport
            # the INVITE cannot leave, and a call that silently never rings
            # is worse than a refusal that says why.
            return CallOutcome.NOT_CONNECTED
        if self._live(peer):
            return CallOutcome.ALREADY
        self._submit(manager.start_call(peer), peer, "call_not_placed",
                     refused_by=manager)
        return CallOutcome.STARTED

    def answer_call(self, peer: str) -> str:
        """Answer a ringing call.

        Refused here only when there is nothing ringing -- the manager's own
        `answer_call` returns silently for a peer with no RINGING session,
        and the UI needs to know the difference between "answered" and
        "there was nothing to answer".
        """
        manager = self._ensure_manager()
        if manager is None:
            return CallOutcome.UNAVAILABLE
        if self.state(peer) is not CallState.RINGING:
            return CallOutcome.NO_CALL
        self._submit(manager.answer_call(peer), peer, "call_not_answered")
        return CallOutcome.STARTED

    def end_call(self, peer: str, notify_peer: bool = True) -> str:
        """End or reject a call. The same verb for both, as the manager has it.

        Rejecting a ringing call and hanging up an active one are one
        operation in the state machine; splitting them here would invent a
        distinction the protocol does not have.
        """
        manager = self._ensure_manager()
        if manager is None:
            return CallOutcome.UNAVAILABLE
        if not self._live(peer):
            return CallOutcome.NO_CALL
        self._submit(manager.end_call(peer, notify_peer), peer,
                     "call_not_ended")
        return CallOutcome.STARTED

    # -- inbound --------------------------------------------------------------

    def handle_signal(self, peer: str, body: str) -> bool:
        """Route one decrypted call control message. True if it was one.

        Called from the bridge's inbound path for any body carrying
        `CALL_PREFIX`. Returning True is what keeps signalling OUT of the
        conversation: before this existed, a peer's `?OTRv4-CALL:INVITE:...`
        was handed to the UI as a chat message and rendered as text.

        The manager validates everything. `parse_signal` is structural only,
        `handle_signal` rate-limits before any work, and `_on_invite` applies
        the SMP gate before a session exists -- so an unverified peer cannot
        make this device ring.
        """
        if not is_call_signal(body):
            return False
        manager = self._ensure_manager()
        if manager is None:
            # Voice cannot run here. Swallowed rather than displayed: the
            # peer's control message is still not a message, and showing it
            # would put protocol text in the conversation.
            return True
        self._submit(manager.handle_signal(peer, body), peer, "call_signal_failed")
        return True

    # -- state ----------------------------------------------------------------

    def state(self, peer: str) -> CallState:
        """This peer's call state, read from the live session.

        Read rather than cached. The manager mutates `session.state` through
        a validated transition table and publishes no callback, so a cache
        here would be a second copy of the truth that could only ever be
        staler than the first.
        """
        manager = self._manager
        if manager is None:
            return CallState.IDLE
        session = manager._calls.get(self._bare(peer))
        if session is None:
            return CallState.IDLE
        return call_state_from_engine(getattr(session, "state", "IDLE"))

    def any_active(self) -> bool:
        """Whether any 1:1 call is past ringing and not yet over, read from
        the live sessions as `state` is (OtrApp.call_up)."""
        manager = self._manager
        if manager is None:
            return False
        return any(self.state(peer) in (CallState.CONNECTING, CallState.KEY_CONFIRMING,
                                        CallState.MEDIA_CONNECTING, CallState.ACTIVE)
                   for peer in list(getattr(manager, "_calls", {}).keys()))

    def duration_seconds(self, peer: str) -> int:
        """How long this call has been ACTIVE, or 0.

        MEASURED FROM THE TRANSITION INTO ACTIVE, not from the session
        object. `VoiceCallSession._call_t0` is set in its constructor -- it
        is the frame-timestamp origin, and the manager's own call summary
        uses it for the WHOLE call's length, correctly. Using it for a live
        on-screen timer would be wrong in a way the user would see: the
        tunnel build is 30-120 s, so the moment a call connected the timer
        would already read a minute and a half of talking that never
        happened.

        Zero until the call is actually up, so dialling is never presented as
        talking. Recorded by [poll], which is already watching for exactly
        this transition.
        """
        started = self._active_since.get(self._bare(peer))
        if not started:
            return 0
        return max(0, int(_monotonic() - started))

    def poll(self) -> None:
        """Emit an event for any peer whose call state moved.

        The manager has no state callback, so movement is noticed by reading.
        Called from the bridge's existing drain, so there is one place the UI
        learns about anything and no second observer to leak.

        Emitted on a TRANSITION only. A peer whose state has not moved
        produces nothing, so a poll loop does not become an event flood.
        """
        manager = self._manager
        if manager is None:
            return
        seen = set()
        for peer in list(getattr(manager, "_calls", {}).keys()):
            seen.add(peer)
            state = self.state(peer)
            # The clock starts on the transition INTO active and stops on the
            # way out, so it measures conversation rather than tunnel build.
            if state is CallState.ACTIVE:
                self._active_since.setdefault(peer, _monotonic())
            else:
                self._active_since.pop(peer, None)
            if self._announced.get(peer) is state:
                continue
            self._announced[peer] = state
            _trace_state(state, self.duration_seconds(peer))
            self._app._emit(CallStateChanged(
                peer=peer, state=state,
                duration_seconds=self.duration_seconds(peer)))
        # A peer whose session has gone entirely is IDLE now, and the UI has
        # to be told once. Without this the last state announced for a
        # finished call stays on the screen.
        for peer in [p for p in self._announced if p not in seen]:
            self._active_since.pop(peer, None)
            if self._announced[peer] is not CallState.IDLE:
                self._announced[peer] = CallState.IDLE
                _trace_state(CallState.IDLE, 0)
                self._app._emit(CallStateChanged(peer=peer,
                                                 state=CallState.IDLE))

    # -- teardown -------------------------------------------------------------

    def destroy_keys(self) -> None:
        """Wipe & Exit stage B: force-close every call NOW, locally.

        Stops the audio streams and zeroizes each key schedule and key
        exchange (`cleanup_sync`, the terminal client's routine), without
        sending anything: this runs before the network teardown so that no
        timeout stands between the wipe and the keys. `shutdown` still runs
        afterwards to release SAM and the loop.
        """
        with self._lock:
            manager = self._manager
        if manager is not None:
            manager.cleanup_sync()

    def shutdown(self, graceful: bool = True) -> None:
        """End every call and give the loop back. Safe to call twice.

        `graceful=False` (Wipe & Exit, after `destroy_keys`) skips the
        encrypted END: the keys it would need are already gone.

        Reached from `OtrApp.shutdown`, which a logout drives, so a second
        call must be harmless. Ending the calls FIRST matters: the manager
        owns SAM sessions and audio devices, and dropping the loop from under
        it would leave an I2P lease and an open microphone belonging to an
        account that has signed out.
        """
        with self._lock:
            manager, self._manager = self._manager, None
            loop, self._loop = self._loop, None
            thread, self._thread = self._thread, None
            pending, self._pending = set(self._pending), set()
            self._announced.clear()
            self._active_since.clear()
        if graceful and manager is not None and loop is not None and not loop.is_closed():
            for peer in list(getattr(manager, "_calls", {}).keys()):
                try:
                    future = asyncio.run_coroutine_threadsafe(
                        manager.end_call(peer, notify_peer=True), loop)
                    future.result(timeout=self.CALL_TIMEOUT)
                except Exception:
                    # Teardown is best effort. A call that will not end
                    # cleanly must not stop the rest of the sign-out.
                    pass
        # THEN THE AUTHORITATIVE PASS. A graceful end can time out or raise,
        # and "best effort" is not good enough for the keys: whatever is still
        # in the table is force-closed synchronously, which stops the audio
        # streams and zeroizes the key schedule and any key exchange -- the
        # same routine the terminal client runs when its loop is already gone.
        if manager is not None:
            try:
                manager.cleanup_sync()
            except Exception:
                pass
        # Anything still in flight -- most likely a `start_call` part way
        # through a tunnel build -- is cancelled before the loop stops.
        # Stopping the loop with a task still pending leaves the coroutine
        # unawaited and the task destroyed mid-flight, which is a warning at
        # best and a leaked SAM session at worst.
        #
        # CANCELLED AND THEN WAITED FOR. `Future.cancel` only REQUESTS it:
        # the task learns at its next await point, and stopping the loop
        # before it gets there is the same abandonment cancelling was meant
        # to avoid. Bounded, because teardown must finish either way.
        if pending and loop is not None and not loop.is_closed():
            # ONE TURN OF THE LOOP FIRST. `run_coroutine_threadsafe` only
            # SCHEDULES; until the loop picks the callback up there is no
            # task, and cancelling then discards the coroutine without ever
            # awaiting it. Scheduling a trivial coroutine after the others
            # and waiting for it guarantees the loop has adopted them all,
            # so the cancellations below reach real tasks.
            try:
                asyncio.run_coroutine_threadsafe(
                    _noop(), loop).result(timeout=self.CANCEL_TIMEOUT)
            except Exception:
                pass
        for future in pending:
            future.cancel()
        # AND THEN WAIT FOR THE LOOP, not for the wrappers.
        #
        # `run_coroutine_threadsafe` hands back a `concurrent.futures.Future`
        # that becomes CANCELLED the moment `cancel()` is called, while the
        # asyncio task it stands for is still unwinding -- so waiting on the
        # wrapper returns immediately and the loop is stopped out from under
        # a task that is mid-cancellation. Draining the loop's own tasks is
        # what actually waits.
        if loop is not None and not loop.is_closed():
            try:
                asyncio.run_coroutine_threadsafe(
                    _drain(), loop).result(timeout=self.CANCEL_TIMEOUT)
            except Exception:
                # Bounded on purpose: a call that will not let go must not
                # hold up the sign-out.
                pass
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None:
            thread.join(timeout=5)
        # AND CLOSED. Stopping a loop does not release it: its selector and
        # self-pipe stay open until somebody calls `close`, and until this
        # line nobody did -- the loop was left for the garbage collector,
        # which reported it as "Exception ignored in BaseEventLoop.__del__".
        # One leaked pipe pair per sign-out. Only once the thread has
        # actually finished: closing a loop that is still running raises.
        if (loop is not None and not loop.is_closed()
                and (thread is None or not thread.is_alive())):
            try:
                loop.close()
            except Exception:
                pass

    # -- internals ------------------------------------------------------------

    @staticmethod
    def _bare(peer: str) -> str:
        """The manager keys its calls by bare JID and folds with `_bare`.

        `OtrApp.canonical_peer` folds harder -- it case-folds too, per INV-27
        -- so this deliberately matches the MANAGER's key rather than the
        bridge's, because this is a lookup into the manager's own dict.
        """
        return (peer or "").split("/", 1)[0]

    def _live(self, peer: str) -> bool:
        return self.state(peer) not in (CallState.IDLE, CallState.ENDED)

    def _submit(self, coro, peer: str, error_code: str, refused_by=None) -> None:
        """Run a manager coroutine on the call loop, reporting a failure once.

        When the coroutine answers False and `refused_by` (the manager) says
        why (`last_refusal`), the code is `call_<reason>` -- `call_tunnel`,
        `call_rate_limited` -- so the screen can say which step stopped it.

        Fire and forget with a done-callback, never a blocking wait: the
        coroutines here range from instant to a two-minute tunnel build, and
        the caller is a Kotlin worker thread that must come back.
        """
        loop = self._loop
        if loop is None or loop.is_closed():
            coro.close()
            self._app._emit(ErrorOccurred(peer=peer, code=error_code))
            return

        def done(future):
            try:
                result = future.result()
            except Exception:
                # The manager logs its own reason through the host print
                # hook. What reaches the UI is a CODE -- engine exception
                # text is not something this bridge puts on a screen.
                self._app._emit(ErrorOccurred(peer=peer, code=error_code))
                return
            # `start_call` answers False for every refusal it decides:
            # unverified peer, no session, rate limit, no audio backend.
            if result is False:
                reason = getattr(refused_by, "last_refusal", "") or ""
                code = ("call_" + reason) if reason in CALL_REFUSALS else error_code
                self._app._emit(ErrorOccurred(peer=peer, code=code))

        try:
            future = asyncio.run_coroutine_threadsafe(coro, loop)
        except Exception:
            coro.close()
            self._app._emit(ErrorOccurred(peer=peer, code=error_code))
            return
        self._pending.add(future)
        future.add_done_callback(self._pending.discard)
        future.add_done_callback(done)


async def _noop() -> None:
    """A turn of the loop, used only to flush scheduled work. See shutdown."""
    return None


async def _drain() -> None:
    """Wait for every other task on this loop to finish unwinding.

    Runs ON the loop, so `all_tasks` sees the real tasks rather than the
    thread-safe wrappers around them -- which is the whole point: a cancelled
    wrapper reports done while its task is still cancelling.
    """
    others = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    if not others:
        return
    await asyncio.wait(others, timeout=CallBridge.CANCEL_TIMEOUT)


def is_call_signal(body: Any) -> bool:
    """Whether a decrypted body is call signalling rather than a message.

    The prefix is read from `otrv4plus_voice` when it is already imported and
    matched against the constant otherwise, so this never becomes a second
    definition of the wire format that could drift from the first.
    """
    if not isinstance(body, str):
        return False
    import sys
    module = sys.modules.get("otrv4plus_voice")
    prefix = getattr(module, "CALL_PREFIX", None) if module else None
    return body.startswith(prefix or CALL_PREFIX_FALLBACK)


#: Used only before `otrv4plus_voice` has been imported. Kept identical to it
#: and asserted equal by `tests/test_android_calls.py`, so the two cannot
#: drift into disagreeing about what a call signal looks like.
CALL_PREFIX_FALLBACK = "?OTRv4-CALL:"


# -- calls in the diagnostic trace ---------------------------------------------
#
# Owner report (2026-10-20): a laptop-to-phone call rang, was answered, and
# went silent; the laptop's terminal showed every step and the phone's
# diagnostic report showed none. `otrv4plus_voice` reports its progress only
# by printing, and on the phone print goes to logcat, which no report
# includes. Each line now also becomes a trace event: a stage CODE chosen
# here, never the line itself (it names the peer), plus the reason after the
# last ": " for a failure, which the trace renders like any other field
# (identities become labels by shape).

#: (text in the line, code, severity). First match wins; order matters.
CALL_STAGES = (
    # Audio SETUP lines. Verbose-only (OTRV4PLUS_VOICE_VERBOSE, which the debug
    # APK turns on via OtrApp.set_debug_logging), printed once as a call goes
    # live. These are the lines a "high pitch / echo" report needs: a pitch
    # fault is a sample-rate mismatch between the device and the codec, and
    # echo is the playback routing -- both named here and nowhere else. Their
    # numbers are kept in the trace (see DETAIL_CODES) so a shared report
    # carries them, not only logcat. Needles chosen to match ONLY the setup
    # line and placed first so a broader needle below cannot shadow them.
    # What the call did about its losses (FEC repairs, hole lengths, pauses
    # shortened versus speech dropped, dry spells and overflow): counts
    # only. FIRST: its text says "burst", which is the playout needle.
    ("audio repair:", "call_audio_repair", "info"),
    ("codec: Opus", "audio_codec", "info"),
    ("audio: ", "audio_setup", "info"),
    ("burst", "audio_playout", "info"),
    ("declared as VOICE_COMMUNICATION", "audio_earpiece_route", "info"),
    # Whether the platform echo canceller was engaged (capture preset +
    # playback usage). Echo's first suspect, and invisible until named.
    ("echo control:", "audio_echo", "info"),
    # The per-call teardown tally (sent/received/dropped). A high drop count is
    # the signature of the jitter/loss that makes a call glitch, and it is the
    # one number a 1:1 call otherwise leaves nowhere a report can reach. ",
    # dropped" is unique to this line (the "call signal dropped" error carries
    # its own full phrase), so it cannot shadow or be shadowed.
    (", dropped", "call_stats", "info"),
    # Where the mouth-to-ear delay went (network / jitter buffer / playout),
    # printed under the hang-up summary. No identity in it.
    ("ms network (", "call_latency_budget", "info"),
    ("building I2P tunnel", "tunnels_building", "info"),
    ("waiting for an answer", "ringing_out", "info"),
    ("Answer? [y/n]", "ringing_in", "info"),
    ("Answer/Decline on the notification", "ringing_in", "info"),
    ("keys confirmed, establishing media", "keys_confirmed", "info"),
    ("call active with", "active", "info"),
    ("microphone live", "microphone_live", "info"),
    # Speaker/earpiece/Bluetooth/headset change mid-call: the stream was
    # reopened on the new route instead of ending the call.
    ("audio route changed", "audio_rerouted", "info"),
    ("inbound audio recovered", "audio_recovered", "info"),
    ("moved its media path", "peer_media_moved", "info"),
    ("re-announcing the media path", "media_reannounced", "warning"),
    ("rebuilding the media path", "media_rebuilding", "warning"),
    ("media datagrams are arriving from", "media_from_unexpected", "warning"),
    ("datagram transport unavailable", "datagram_unavailable", "error"),
    ("could not create SAM session", "sam_session_failed", "error"),
    ("media stream failed", "media_failed", "error"),
    ("media stream error", "media_error", "error"),
    ("media watchdog stopped", "media_watchdog_stopped", "warning"),
    ("audio failed to start", "audio_failed", "error"),
    ("could not reopen the microphone", "microphone_reopen_failed", "error"),
    ("microphone RELEASED", "microphone_released", "warning"),
    ("playout: the device buffer", "playout_underrun", "warning"),
    ("failed authentication", "frames_rejected", "warning"),
    ("could not disable VBR/DTX", "vbr_not_disabled", "warning"),
    ("media keys did not agree", "key_mismatch", "error"),
    ("caller's key confirmation did not", "key_mismatch", "error"),
    ("key agreement failed", "key_agreement_failed", "error"),
    ("key confirmation never completed", "key_confirm_timeout", "error"),
    ("caller never confirmed the keys", "key_confirm_timeout", "error"),
    ("could not start the key exchange", "key_exchange_failed", "error"),
    ("call signal could not be sent", "signal_send_failed", "error"),
    ("call signal dropped", "signal_dropped", "error"),
    ("could not encrypt call signal", "signal_encrypt_failed", "error"),
    ("no answer from", "no_answer", "warning"),
    ("declined", "declined", "info"),
    ("call rejected", "rejected", "info"),
    ("rejected call from", "rejected_incoming", "warning"),
    ("not SMP-verified", "unverified", "warning"),
    ("no usable encrypted OTR session", "no_session", "warning"),
    ("ended the call", "peer_ended", "info"),
    ("call ended", "ended", "info"),
    ("call with", "lost", "error"),            # "call with X lost: why"
    ("call failed", "failed", "error"),
    ("has been zeroized", "keys_zeroized", "info"),
    ("already in a call", "busy", "info"),
    ("slow down", "rate_limited", "warning"),
    ("unavailable:", "unavailable", "error"),
)


#: Codes whose numbers matter even though the line is "info": the audio
#: setup lines. For these the whole detail after "[voice] " is kept, so the
#: shared report carries the capture/playout rates and the routing -- the
#: facts a "high pitch / echo" report is about. The redactor still aliases
#: any identity by shape; these lines carry only rates, channels and names.
DETAIL_CODES = frozenset({"audio_codec", "audio_setup", "audio_playout",
                          "audio_earpiece_route", "audio_echo", "call_stats",
                          # The hang-up summary: duration, mouth-to-ear delay,
                          # frames played / concealed / missing / shed. The
                          # numbers a "how good was that call" report needs --
                          # recorded as a bare "ended" until now. No identity:
                          # the peer is named only by "ended the call", which
                          # is peer_ended and keeps no detail.
                          "ended", "call_latency_budget",
                          # What the call did about its losses, and how often
                          # the route changed. Counts only. Until rc.201 the
                          # event reached the report and its counts did not.
                          "call_audio_repair", "audio_rerouted"})

#: Longest detail kept. The repair line is the longest of them (~250 chars
#: with every part present), and a cut one loses its last parts first.
DETAIL_MAX = 320

#: Terminal colour codes, which a summary carries when printed to a tty.
_ANSI = __import__("re").compile(r"\x1b\[[0-9;]*m")


def call_stage(line: str):
    """(code, severity, reason) for one `[voice]` line, or None."""
    text = str(line or "")
    if "[voice]" not in text:
        return None
    for needle, code, severity in CALL_STAGES:
        if needle in text:
            reason = ""
            if code in DETAIL_CODES:
                reason = _ANSI.sub("", text.split("[voice]", 1)[1]).strip()[:DETAIL_MAX]
            elif severity != "info" and ": " in text:
                reason = text.rsplit(": ", 1)[1].strip()[:120]
            return code, severity, reason
    return "other", "info", ""


def _trace_state(state, seconds) -> None:
    """One call state TRANSITION into the diagnostics ring -- on BOTH ends,
    caller and callee, so setup can be timed from either report. Recorded
    where the transitions are actually seen (CallBridge.poll); the earlier
    hook in OtrApp.note_call_state was not on the live path, so a device
    report never had a single one. State name and whole seconds; no peer."""
    try:
        from .trace import TRACE
        TRACE.record("call", "state", "info",
                     state=getattr(state, "name", str(state)),
                     seconds=int(seconds or 0))
    except Exception:
        pass


def traced_call_print(original):
    """[original], which also records each call line in the trace."""
    def traced(*args, **kwargs):
        try:
            stage = call_stage(" ".join(str(a) for a in args))
            # "other" is a [voice] line no stage names: it carries no code and
            # no detail, and with the debug build's verbose voice log on it was
            # a dozen bare "call other" rows per call in a shared report. The
            # line itself goes on through `original` to stdout: logcat in a
            # debug build, nowhere in a release build on a phone, since it can
            # name the peer (app_calls._quiet_stdout, SECURITY_ISSUES I3).
            if stage is not None and stage[0] != "other":
                from .trace import TRACE
                code, severity, reason = stage
                fields = {"reason": reason} if reason else {}
                TRACE.record("call", code, severity, **fields)
        except Exception:
            pass
        return original(*args, **kwargs)
    traced._otrv4plus_traced = True
    return traced

