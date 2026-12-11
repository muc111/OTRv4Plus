# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Bringing a dropped connection back by itself, for the desktop.

The phones have done this from the start (OtrConnectionService with
ReconnectPolicy.kt); the terminal client has its own loop
(otrv4plus_xmpp_connection._reconnect). The desktop had none: after ANY drop
-- the server restarting (`system-shutdown`), the server closing the stream
(`policy-violation`), the I2P stream ending, the keepalive declaring a silent
stream dead -- it showed "Not connected." until the user signed in again by
hand (device reports, 2026-12-10). All of those reach this the same way: the
controller's status says it is no longer connected.

The phones' rules (ReconnectPolicy.kt), the same numbers:

  * A connection that WORKED (up STABLE or longer) and dropped is tried again
    within seconds (DROP_RETRY, spread by JITTER). One that dropped sooner
    counts as a failure, so a server that lets us in and throws us out at
    once is not hammered.
  * After a failed attempt: FIRST_DELAY, doubling, capped at MAX_DELAY, each
    spread by JITTER -- a server restart drops everyone at the same moment,
    and spread they do not all come back in the same second. The bound is on
    the delay, never on the number of tries: a laptop off the network for an
    hour still reconnects when it is back.
  * A success starts the next drop from the beginning.
  * One attempt at a time, exactly one retry scheduled per drop, and nothing
    scheduled while connected.
  * Never after the user disconnected, and never for a refusal only the user
    can answer (NEEDS_THE_USER, the phones' ConnectProblem.NEEDS_YOU: a wrong
    password, a ban, signed in elsewhere, the server's identity changed).

THE PASSWORD. Signing in again needs it. The engine already holds it for the
whole of a connection (XmppTransport: "SASL needs it again on every
reconnect"); this holds the same string across the gap between a drop and the
reconnect -- in this process only: never in the GUI, never on disk, never in a
report, an event or a repr -- and lets go of it on Disconnect, Wipe, another
account, or a refusal that needs the user.
"""
from __future__ import annotations

import random as _random
import threading
import time
from typing import Any, Callable, Dict, Optional

from .trace import TRACE as _TRACE

__all__ = ["AutoReconnect", "ReconnectPolicy", "NEEDS_THE_USER",
           "DROP_RETRY", "STABLE", "FIRST_DELAY", "MAX_DELAY", "JITTER"]

#: The first wait after a connection that worked dropped (the phones'
#: ReconnectPolicy.DEFAULT_DROP_RETRY_MS).
DROP_RETRY = 5.0
#: Up this long, a connection "worked": its drop gets DROP_RETRY.
STABLE = 60.0
#: After a failed attempt: in the order of an I2P tunnel build, doubling...
FIRST_DELAY = 30.0
FACTOR = 2.0
#: ...to five minutes.
MAX_DELAY = 300.0
#: Each wait spread by up to this fraction either way.
JITTER = 0.25
#: How often the connection is looked at.
POLL = 2.0

#: Refusals a retry would only repeat: ConnectProblem.NEEDS_YOU (Kotlin),
#: kept equal by tests/test_reconnect_reliability.py.
NEEDS_THE_USER = frozenset({
    "auth_failed", "password_not_applied", "profile_incomplete",
    "i2p_destination_changed", "i2p_server_pins_unreadable", "i2p_name_invalid",
    "identity_unavailable", "trust_unavailable",
    "tls_required", "certificate_failure", "no_safe_auth_mechanism",
    "server_not_proven",
    "route_refused", "malformed_server", "bad_transport", "no_server",
    "signed_in_elsewhere", "account_banned", "account_removed",
    "signed_out_by_admin",
})


class ReconnectPolicy:
    """How long to wait before the next attempt (no clock, no thread)."""

    def __init__(self, *, first: float = FIRST_DELAY, maximum: float = MAX_DELAY,
                 factor: float = FACTOR, jitter: float = JITTER,
                 drop_retry: float = DROP_RETRY, stable: float = STABLE,
                 random: Callable[[], float] = _random.random):
        self.first, self.maximum, self.factor = first, maximum, factor
        self.jitter, self.drop_retry, self.stable = jitter, drop_retry, stable
        self._random = random
        #: Failed attempts since the last success.
        self.attempts = 0

    def _spread(self, base: float) -> float:
        if self.jitter > 0:
            base *= 1.0 + self.jitter * (2.0 * self._random() - 1.0)
        return max(0.001, base)

    def after_failure(self) -> float:
        """The wait after a failed attempt: FIRST_DELAY doubling to MAX_DELAY,
        spread after the cap (clients that all reached it still spread)."""
        step, self.attempts = self.attempts, self.attempts + 1
        return self._spread(min(self.first * self.factor ** step, self.maximum))

    def after_drop(self, up_for: float) -> float:
        """The wait after a connection that was up [up_for] seconds dropped:
        DROP_RETRY if it worked (not a failure: nothing failed yet), else as
        a failure."""
        if up_for >= self.stable:
            self.attempts = 0
            return self._spread(self.drop_retry)
        return self.after_failure()

    def connected(self) -> None:
        self.attempts = 0


class AutoReconnect:
    """Watches one connection and brings it back after a drop.

    `status()` and `connect(password)` are the controller's; `disconnect()`
    undoes an attempt that came back after the user said stop. Driven by
    `tick`, which `start` calls every POLL seconds on a thread; tests call it
    with their own clock."""

    def __init__(self, *, connect: Callable[[str], Dict[str, Any]],
                 status: Callable[[], Dict[str, Any]],
                 disconnect: Optional[Callable[[], Any]] = None,
                 policy: Optional[ReconnectPolicy] = None,
                 clock: Callable[[], float] = time.monotonic):
        self._connect = connect
        self._status = status
        self._disconnect = disconnect
        self._policy = policy or ReconnectPolicy()
        self._clock = clock
        self._lock = threading.Lock()
        #: Held only while armed (see the module docstring).
        self._password: Optional[str] = None
        #: When the connection last came up; 0 while it is not up.
        self._up_since = 0.0
        #: When the next attempt is due; None while none is scheduled.
        self._due: Optional[float] = None
        self._in_flight = False
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        #: Retries scheduled and attempts made (diagnostics, tests).
        self.scheduled = 0
        self.attempted = 0

    def __repr__(self) -> str:
        return "AutoReconnect(armed=%s, waiting=%s)" % (self.armed, self._due is not None)

    @property
    def armed(self) -> bool:
        return self._password is not None

    # -- what the user does -----------------------------------------------------

    def arm(self, password: str) -> None:
        """Signed in: from now on a drop is brought back, with [password]."""
        with self._lock:
            self._password = password
            self._up_since = self._clock()
            self._due = None
            self._policy.connected()

    def disarm(self, why: str) -> None:
        """No more attempts until the next sign-in (Disconnect, Wipe, another
        account, a refusal that needs the user). Lets go of the password."""
        with self._lock:
            was = self._password is not None
            self._password = None
            self._due = None
            self._up_since = 0.0
        if was:
            _TRACE.record("reconnect", "stopped", "info", reason=why)

    def password_changed(self, password: str) -> None:
        """The account's password was changed while signed in: the next
        attempt signs in with the new one (only while armed)."""
        with self._lock:
            if self._password is not None:
                self._password = password

    def retry_in(self) -> Optional[float]:
        """Seconds until the next attempt; None when none is scheduled."""
        with self._lock:
            if self._due is None:
                return None
            return max(0.0, self._due - self._clock())

    # -- the watch --------------------------------------------------------------

    def tick(self) -> None:
        """Look once: schedule a retry after a drop or a failure, or make the
        attempt that is due. Exactly one retry is scheduled per drop."""
        with self._lock:
            if self._password is None:
                return
        try:
            status = self._status() or {}
        except Exception as e:
            # Not answered this time; looked at again in POLL seconds. The
            # type only: an engine message can carry what it was handling.
            _TRACE.record("reconnect", "status_unreadable", "warning",
                          error=type(e).__name__)
            return
        now = self._clock()
        if status.get("connected"):
            with self._lock:
                if not self._up_since:
                    self._up_since = now
                self._due = None
            return
        # Why it is down: the controller's last outcome (status()["last"]),
        # where a drop the server's administrator caused carries its code
        # (connection._on_transport_state: banned, restricted, replaced). A
        # plain drop leaves the sign-in's "ok" there.
        last = status.get("last")
        code = str((last if isinstance(last, dict) else {}).get("code") or "")
        if code in NEEDS_THE_USER:
            self.disarm(code)
            return
        with self._lock:
            if self._password is None or self._in_flight:
                return
            if self._due is None:
                if self._up_since:
                    up_for, self._up_since = now - self._up_since, 0.0
                    wait, after = self._policy.after_drop(up_for), "dropped"
                else:
                    wait, after = self._policy.after_failure(), code or "failed"
                self._due = now + wait
                self.scheduled += 1
                attempts = self._policy.attempts
            elif now < self._due:
                return
            else:
                self._due = None
                self._in_flight = True
                password = self._password
                wait = None
        if wait is not None:
            _TRACE.record("reconnect", "retry_scheduled", "info",
                          in_ms=int(wait * 1000), after=after, failures=attempts)
            return
        self._attempt(password)

    def _attempt(self, password: str) -> None:
        self.attempted += 1
        try:
            result = self._connect(password) or {}
        except Exception as e:
            # `connect` returns a result and never raises; if it ever does,
            # this is a failed attempt like any other, and the next tick
            # schedules the next one.
            _TRACE.record("reconnect", "attempt_raised", "warning",
                          error=type(e).__name__)
            result = {"ok": False, "code": "unexpected_error"}
        ok = bool(result.get("ok"))
        code = str(result.get("code") or "")
        with self._lock:
            self._in_flight = False
            stopped = self._password is None
            if ok and not stopped:
                self._up_since = self._clock()
                self._policy.connected()
        if ok and stopped and self._disconnect is not None:
            # The user said stop while this attempt was on its way.
            try:
                self._disconnect()
            except Exception:
                pass
            return
        if ok:
            _TRACE.record("reconnect", "reconnected", "info")
        elif code in NEEDS_THE_USER:
            self.disarm(code)

    def start(self) -> None:
        """Watch on a thread until `stop`. Idempotent while watching.

        Each watch has its own stop flag: a `start` right after a `stop`
        (Disconnect, then Connect) begins a new watch even while the old
        thread is still finishing an attempt -- clearing one shared flag
        would let that old thread carry on, or leave no thread at all."""
        with self._lock:
            if (self._thread is not None and self._thread.is_alive()
                    and not self._stop.is_set()):
                return
            stop = self._stop = threading.Event()

            def run():
                while not stop.wait(POLL):
                    try:
                        self.tick()
                    except Exception as e:
                        # The watch must outlive one bad look: a dead watch
                        # thread is the "never reconnects" this exists to end.
                        _TRACE.record("reconnect", "tick_failed", "warning",
                                      error=type(e).__name__)
            self._thread = threading.Thread(target=run, name="otr-reconnect",
                                            daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """End the watch (the thread ends within POLL, or when an attempt in
        flight returns)."""
        self._stop.set()
