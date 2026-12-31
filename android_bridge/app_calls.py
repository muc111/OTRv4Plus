# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""OtrApp's voice calls: their state, starting, answering and ending them,
the gate a call must pass, and keeping the I2P call path warm.

A mixin of OtrApp (app.py). The call itself is voice.py (CallBridge) over
the engine's voice manager."""
from __future__ import annotations

from typing import Any, Dict

from .app_base import BridgeError
from .events import CallState, CallStateChanged, SecurityState, call_state_from_engine
from .trace import TRACE as _TRACE
from .voice import CallBridge, CallOutcome


class _Nowhere:
    """A stdout that keeps nothing: what `_quiet_stdout` puts in place."""

    encoding = "utf-8"

    def write(self, text) -> int:
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


#: The stdout `_quiet_stdout` replaced, so a debug toggle can put it back.
_ORIGINAL_STDOUT = None


def _quiet_stdout(on: bool) -> bool:
    """A release build on a phone: what the engine prints goes nowhere
    (2026-12-30, docs/SECURITY_ISSUES.md I3).

    Chaquopy sends Python's stdout to logcat, which `adb logcat` reads and so
    does any app holding READ_LOGS. The engine's terminal-client lines can name
    peers and carry key fingerprints: the voice engine's call lines do
    ("[voice-bind] ... x448=... mlkem=...", the peer in its debug lines), and
    `voice.traced_call_print` forwarded each to logcat after taking its code
    for the trace. What a report needs stays, as codes, in the diagnostic
    trace. stderr is left as it is: a crash's traceback is how a failure is
    found. A debug build ([on]) keeps stdout. Only on the phone: on the
    desktop, stdout is the engine host's channel to the app, and Termux's
    terminal clients print to their user.
    """
    import os
    import sys
    from . import android_audio
    global _ORIGINAL_STDOUT
    if (not hasattr(sys, "getandroidapilevel") or android_audio.is_desktop()
            or "TERMUX_VERSION" in os.environ):
        return False
    if on:
        if isinstance(sys.stdout, _Nowhere) and _ORIGINAL_STDOUT is not None:
            sys.stdout = _ORIGINAL_STDOUT
        return False
    if not isinstance(sys.stdout, _Nowhere):
        _ORIGINAL_STDOUT = sys.stdout
        sys.stdout = _Nowhere()
    return True


def _quiet_logging(on: bool) -> bool:
    """A release build on a phone: Python's logging writes each record's
    template only, never its data (`log_hygiene`, SECURITY_ISSUES I10).
    stderr reaches logcat, and slixmpp logs what the server sent ("Parse
    error: %r"), a timed-out request whole, an error's text. A debug build
    ([on]) logs as before. Only on the phone, as `_quiet_stdout`: the
    desktop's engine host installs it itself, and Termux's terminal clients
    log to their user."""
    import os
    import sys
    from . import android_audio, log_hygiene
    if (not hasattr(sys, "getandroidapilevel") or android_audio.is_desktop()
            or "TERMUX_VERSION" in os.environ):
        return False
    if on:
        log_hygiene.remove()
        return False
    log_hygiene.install()
    return True


class CallsMixin:
    """Voice calls. Mixed into OtrApp."""

    # -- calls -----------------------------------------------------------------

    def note_call_state(self, peer: str, engine_state: Any,
                        duration_seconds: int = 0, muted: bool = False) -> None:
        """Project the voice engine's CallState onto a UI event.

        The call state machine stays in otrv4plus_voice.py, which already
        validates every transition; the bridge only mirrors it.
        """
        peer = self.canonical_peer(peer)
        state = call_state_from_engine(engine_state)
        # The diagnostics ring records call transitions in CallBridge.poll,
        # where the live ones are seen; this mirror is not on that path.
        self._call_states[peer] = state
        self._emit(CallStateChanged(peer=peer, state=state,
                                    duration_seconds=duration_seconds, muted=muted))

    def call_state(self, peer: str) -> CallState:
        """This peer's call state.

        THE LIVE SESSION WINS. `_call_states` is fed by `note_call_state`,
        which was the only way a state could ever get in here -- a mirror of
        a machine nothing could enter, because no `start_call` existed. Now
        that calls can actually be placed, the manager's own session is the
        answer and the mirror is the fallback for anything that still reports
        through `note_call_state`.
        """
        peer = self.canonical_peer(peer)
        # Read only if a bridge exists. Asking must not be what CREATES one:
        # the conversation list polls this for every row, and a device that
        # has never placed a call has no business building a call manager to
        # be told there is no call.
        if self._calls_bridge is not None:
            live = self._calls_bridge.state(peer)
            if live is not CallState.IDLE:
                return live
        return self._call_states.get(peer, CallState.IDLE)

    # -- placing and answering -------------------------------------------------
    #
    # Thin on purpose. Every one of these delegates to `CallBridge`, which
    # delegates to `otrv4plus_voice.VoiceCallManager` -- the same state
    # machine, signalling and SMP gate the terminal client drives. Nothing
    # here decides whether a call may happen.

    @property
    def calls(self) -> "CallBridge":
        """The call bridge, built once per app. See android_bridge.voice."""
        if self._wiped:
            # Building one would build a VoiceCallManager: a wiped app must
            # not grow a new call stack because a late UI poll asked.
            raise BridgeError("wiped", "this app has been wiped")
        if self._calls_bridge is None:
            self._calls_bridge = CallBridge(self)
        return self._calls_bridge

    def start_call(self, peer: str) -> str:
        """Place a call. Returns a `CallOutcome` code, never a sentence.

        Returns as soon as the request is handed over: placing a call builds
        I2P tunnels, which takes 30-120 s, and a bridge method that waited
        for that would freeze whatever called it. The UI follows `call_state`
        and the events that follow.

        THE VERIFICATION GATE IS NOT HERE. `VoiceCallManager.start_call`
        refuses an unverified peer before anything else happens, reading the
        engine's own predicate. Restating that check at this layer would
        create a second gate that could disagree with the real one -- and the
        one that matters is the real one.
        """
        if self._wiped or self.is_room(peer):
            return CallOutcome.UNAVAILABLE
        return self.calls.start_call(self.canonical_peer(peer))

    def answer_call(self, peer: str) -> str:
        """Answer a ringing call. Returns a `CallOutcome` code."""
        if self._wiped:
            return CallOutcome.UNAVAILABLE
        return self.calls.answer_call(self.canonical_peer(peer))

    def end_call(self, peer: str, notify_peer: bool = True) -> str:
        """End an active call, or reject a ringing one. One verb for both,
        because the state machine has one."""
        if self._wiped:
            return CallOutcome.NO_CALL
        return self.calls.end_call(self.canonical_peer(peer), notify_peer)

    def call_duration_seconds(self, peer: str) -> int:
        """Seconds since this call became ACTIVE, or 0. Never counts the
        tunnel build: dialling is not talking."""
        if self._wiped:
            return 0
        return self.calls.duration_seconds(self.canonical_peer(peer))

    #: Why a call control is not offered. A FIXED SET, and the order in
    #: `call_gate` is the order they are checked in, so one state has one
    #: answer. Kotlin renders a sentence per code (`CallUi.Gate`).
    CALL_GATES = ("available", "wiped", "room", "not_connected",
                  "otrv4plus_unavailable", "no_session",
                  "fingerprint_changed", "not_verified", "voice_unavailable")

    def call_gate(self, peer: str) -> Dict[str, Any]:
        """Whether a call may be offered to [peer], and if not, why.

        The same checks `start_call` makes, asked of the engine rather than the
        last roster poll:

          * an encrypted OTR session exists and its fingerprint has not changed;
          * the peer is SMP-verified (`otrv4plus_voice._smp_query_default`, the
            definition calls and files share);
          * this device can run voice.

        Returns `{"gate": code, "reason": str}`; `reason` is set only for
        "voice_unavailable". No secrets.
        """
        def answer(gate: str, reason: str = "") -> Dict[str, Any]:
            return {"gate": gate, "reason": reason}

        if self._wiped:
            return answer("wiped")
        peer = self.canonical_peer(peer)
        if peer in self._rooms:
            return answer("room")
        transport = self._transport
        if transport is None or not bool(getattr(transport, "is_connected", True)):
            return answer("not_connected")
        try:
            encrypted = bool(self._engine.has_encrypted_session(peer))
        except Exception:
            encrypted = False
        if not encrypted and self._capability_enforced() and \
                self.otr_capability(peer) == "unavailable":
            # Nothing to establish: this contact's client does not speak
            # OTRv4Plus. Said as such, not as "start encryption".
            return answer("otrv4plus_unavailable")
        if not encrypted:
            return answer("no_session")
        security = self.security_state(peer)
        if security is SecurityState.FINGERPRINT_MISMATCH:
            return answer("fingerprint_changed")
        if security is SecurityState.PLAINTEXT:
            return answer("no_session")
        try:
            import otrv4plus_voice as _voice
            verified, _state = _voice._smp_query_default(self._engine, peer)
        except Exception:
            verified = False
        if not verified:
            return answer("not_verified")
        reason = self.voice_unavailable_reason()
        if reason:
            return answer("voice_unavailable", reason)
        return answer("available")

    def warm_call_path(self) -> Dict[str, Any]:
        """Build the next call's I2P path now, while a conversation that can
        call is open (otrv4plus_warmpath), and say how far it is:
        {"state": "cold" | "warming" | "ready", "seconds_left": n}. The phone
        icon is red, amber or green from it. Kept 10 minutes after the last
        ask; nothing is built where no call could be made."""
        cold = {"state": "cold", "seconds_left": 0}
        if self._wiped or self.voice_unavailable_reason():
            return cold
        try:
            if self.calls._ensure_manager() is None:      # binds the SAM helpers
                return cold
            import otrv4plus_warmpath
            host, port = self.sam_endpoint
            otrv4plus_warmpath.WARM.warm(host, int(port))
            return otrv4plus_warmpath.WARM.describe()
        except Exception:
            return cold

    def keep_call_path_ready(self) -> Dict[str, Any]:
        """From sign-in until disconnect: keep the next call's I2P path built
        and replace it when it dies or a call takes it
        (`otrv4plus_warmpath.WarmPath.hold`), so a call starts without a
        tunnel build. Nothing where voice cannot run."""
        cold = {"state": "cold", "seconds_left": 0}
        if self._wiped or self.voice_unavailable_reason():
            return cold
        try:
            if self.calls._ensure_manager() is None:
                return cold
            import otrv4plus_warmpath
            host, port = self.sam_endpoint
            otrv4plus_warmpath.WARM.hold(host, int(port))
            _TRACE.record("calls", "call_path_held", "info")
            return otrv4plus_warmpath.WARM.describe()
        except Exception:
            return cold

    def call_path_state(self) -> Dict[str, Any]:
        """The same answer as `warm_call_path`, without asking for a build."""
        try:
            import otrv4plus_warmpath
            return otrv4plus_warmpath.WARM.describe()
        except Exception:
            return {"state": "cold", "seconds_left": 0}

    def voice_unavailable_reason(self) -> str:
        """Why voice cannot run on this device, or "" when it can.

        Asked of `otrv4plus_voice`'s own host hook -- the same question
        `start_call` asks before doing anything -- so the screen cannot say
        something different from what the engine decides.
        """
        if self._wiped:
            return "wiped"
        return self.calls.unavailable_reason()

    def set_debug_logging(self, on: bool) -> bool:
        """Turn the voice engine's verbose setup log on or off.

        The debug APK calls this once at start-up with BuildConfig.DEBUG, so a
        bad call's capture/playout rates, codec rate and echo-route -- the
        facts a "high pitch / echo" report turns on -- reach both logcat and
        the shareable diagnostic report (android_bridge.voice.DETAIL_CODES).
        Release builds pass False: the verbose log stays off, and on the phone
        what Python prints no longer reaches logcat (`_quiet_stdout`, I3), nor
        the data in what it logs (`_quiet_logging`, I10).

        Deliberately does NOT import `otrv4plus_voice`: that would drag the
        terminal client in at start-up, which the lazy-import design exists to
        avoid. Instead it sets the env var the module reads when it IS first
        imported (on the first call), and flips the flag directly only if the
        module is already loaded. No peer, no content.
        """
        import os
        import sys
        on = bool(on)
        if on:
            os.environ["OTRV4PLUS_VOICE_VERBOSE"] = "1"
        else:
            os.environ.pop("OTRV4PLUS_VOICE_VERBOSE", None)
        module = sys.modules.get("otrv4plus_voice")
        if module is not None:
            try:
                module.set_voice_verbose(on)
            except Exception:
                pass
        quiet = _quiet_stdout(on)
        logging_quiet = _quiet_logging(on)
        _TRACE.record("diag", "debug_logging", "info", on=on, stdout_quiet=quiet,
                      logging_quiet=logging_quiet)
        return True

    def set_voice_mask(self, on: bool) -> Dict[str, Any]:
        """The "Mask my voice" switch for live calls, 1:1 and group, taking
        effect at once (otrv4plus_audio.LiveMasker, Rust live_mask.rs).
        Returns voice_mask_state(). Does not import otrv4plus_voice."""
        import otrv4plus_audio as _aud
        _aud.set_live_mask(bool(on))
        _TRACE.record("calls", "voice_mask", "info", on=bool(on))
        return self.voice_mask_state()

    def voice_mask_state(self) -> Dict[str, Any]:
        """{"on": the switch, "available": this build can mask}."""
        try:
            import otrv4plus_audio as _aud
            return {"on": _aud.live_mask_on(), "available": _aud.live_mask_available()}
        except Exception:
            return {"on": False, "available": False}

    def poll_calls(self) -> None:
        """Emit an event for any call whose state moved.

        The manager publishes no state callback, so movement is noticed by
        reading. Driven from the host's existing drain rather than a timer of
        its own, so there is one observer and nothing to leak.
        """
        if self._calls_bridge is not None and not self._wiped:
            self._calls_bridge.poll()
