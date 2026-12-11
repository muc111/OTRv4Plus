# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Coming back by itself after a drop (2026-12-11).

Device reports, 2026-12-10: after the server restarted (`system-shutdown`)
and after it closed a phone's stream (`policy-violation`), the phones tried
again 24-31 s later and the desktop never did -- it said "Not connected."
until signed in by hand. The desktop host signed in once and had no
reconnect at all; the phones waited a full first backoff (30 s, a tunnel
build's worth) even after a connection that had worked for hours.

Pinned here through the code a real drop runs -- the transport's own
stream-error and keepalive handlers, the real ConnectionController, the
desktop Host -- with a clock driven by hand:

  a) every way a connection ends schedules exactly one retry, except the
     refusals only the user can answer (a ban, signed in elsewhere, ...);
  b) failed attempts back off, capped and spread; a success resets it;
  c) one retry scheduled at a time, one attempt at a time, none while
     connected, none after the user said stop;
  d) drop -> "reconnecting" -> connected, through the desktop host.

The Kotlin half (ReconnectPolicy.afterDropDelayMs, LinkPhase "reconnecting")
runs on the JVM in ReconnectPolicyTest and LinkPhaseTest; here, that both
halves use the same numbers and the same list of refusals.
"""
import asyncio
import io
import json
import os
import pathlib
import re
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from android_bridge import reconnect as R  # noqa: E402
from android_bridge import transport as T  # noqa: E402
from android_bridge.connection import ConnectionController, SamProbe  # noqa: E402
from android_bridge.settings import ConnectionProfile  # noqa: E402
from android_bridge.trace import TRACE  # noqa: E402
from desktop_bridge import host as H  # noqa: E402

JID = "alice@otrv4plus.i2p"
SERVER = "hq4t24b7vkllfbk55e5xfocqhfi7hxprwc47zyuilbg6wgzikidq.b32.i2p"
PASSWORD = "pw-correct-horse-77"
KOTLIN = pathlib.Path(ROOT, "android/app/src/main/java/org/otrv4plus/android")


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def steady():
    """The policy without the spread: exact numbers."""
    return R.ReconnectPolicy(random=lambda: 0.5)


class FakeApp:
    """What the controller wires itself to, and what the host starts."""

    def __init__(self):
        self._transport = None
        self.presence_lost = 0

    def set_event_sink(self, sink):
        pass

    def receive_message(self, peer, body):
        pass

    def note_presence(self, peer, online, show=""):
        pass

    def note_presence_lost(self):
        self.presence_lost += 1

    def local_fingerprint(self):
        return "AAAA BBBB"

    def shutdown(self):
        pass


class Link:
    """What the controller connects: a fake socket in front of a REAL
    XmppTransport's drop handling (bare, as in test_signed_in_elsewhere), so
    a drop here runs the same stream-error and keepalive code a phone's does."""

    def __init__(self, profile, password, *, on_state=None, **_kw):
        self.on_state = on_state
        self.is_connected = False
        self.tls_policy = "not yet decided"
        self.closed = 0
        real = T.XmppTransport.__new__(T.XmppTransport)
        real._profile = profile
        real._connected = threading.Event()
        real._caps, real._welcome, real._room_nicks = {}, set(), {}
        real._last_inbound = time.monotonic()
        real._on_state = self._ended

        async def _abandon():
            pass
        real._abandon = _abandon
        self.real = real

    def connect(self):
        self.is_connected = True
        self.real._connected.set()

    def _ended(self, state, server):
        self.is_connected = False
        self.on_state(state, server)

    @property
    def banned_text(self):
        return self.real.banned_text

    @property
    def closed_by_admin(self):
        return self.real.closed_by_admin

    def cancel(self):
        pass

    def close(self):
        self.closed += 1
        self.is_connected = False

    def disconnect(self):
        self.is_connected = False


def controller(links):
    def factory(profile, password, **rest):
        links.append(Link(profile, password, **rest))
        return links[-1]
    return ConnectionController(
        FakeApp(), ConnectionProfile(jid=JID, server=SERVER),
        transport_factory=factory,
        prober=lambda _p, **_kw: SamProbe(True, "ok", "fine", "3.1"))


# -- the ways a connection ends ------------------------------------------------

def stream_error(condition, text=""):
    def end(link):
        link.real._on_live_stream_error({"condition": condition, "text": text})
        link.real._on_disconnected(None)
    return end


def stream_ended(link):
    """The I2P stream (SAM socket) ended under the XMPP one: no stream
    error, slixmpp just reports the stream gone."""
    link.real._on_disconnected(None)


def went_silent(link):
    """The keepalive gave up on a stream that stopped answering (a laptop
    asleep, Wi-Fi gone without a FIN, a phone in Doze)."""
    asyncio.run(link.real._declare_stream_dead())


RETRIED = {
    "server restart (system-shutdown)": stream_error("system-shutdown"),
    "server closed the stream (policy-violation)": stream_error("policy-violation"),
    "too many connections (policy-violation)": stream_error(
        "policy-violation", "Too many active connections to this account"),
    "I2P stream ended (SAM read error)": stream_ended,
    "silent stream (keepalive)": went_silent,
    "maintenance": stream_error("not-authorized", "Server maintenance"),
}

NOT_RETRIED = {
    "banned": (stream_error("policy-violation", "You are banned (until=0)"),
               "account_banned"),
    "signed in elsewhere": (stream_error("conflict", "Replaced by a newer sign-in"),
                            "signed_in_elsewhere"),
    "signed out by the administrator": (
        stream_error("not-authorized", "Disconnected by server administration"),
        "signed_out_by_admin"),
    "account removed": (
        stream_error("not-authorized", "Account removed by server administration"),
        "account_removed"),
}


def signed_in(clock, links, up_for=120.0, policy=None):
    ctl = controller(links)
    assert ctl.connect(PASSWORD)["ok"]
    auto = R.AutoReconnect(connect=ctl.connect, status=ctl.status,
                           disconnect=ctl.disconnect,
                           policy=policy or steady(), clock=clock)
    auto.arm(PASSWORD)
    clock.now += up_for
    auto.tick()
    return ctl, auto


def reconnect_events():
    return [e for e in TRACE.events() if e["component"] == "reconnect"]


@pytest.fixture(autouse=True)
def _clean_trace():
    TRACE.clear()
    yield
    TRACE.clear()


class TestEveryDropIsRetriedOnce:
    """a) Each way a connection ends leads to exactly one scheduled retry."""

    @pytest.mark.parametrize("cause", list(RETRIED), ids=list(RETRIED))
    def test_exactly_one_retry_then_connected(self, cause):
        clock, links = Clock(), []
        ctl, auto = signed_in(clock, links)
        RETRIED[cause](links[-1])
        assert not ctl.status()["connected"]
        for _ in range(20):                       # looked at again and again
            auto.tick()
            clock.now += 0.2
        assert auto.scheduled == 1 and auto.attempted == 0
        scheduled = [e for e in reconnect_events() if e["event"] == "retry_scheduled"]
        assert len(scheduled) == 1
        assert scheduled[0]["fields"]["after"] == "dropped"
        clock.now += auto.retry_in()
        auto.tick()
        assert auto.attempted == 1
        assert ctl.status()["connected"]
        assert len(links) == 2 and links[0].closed >= 1    # the old one let go
        for _ in range(20):
            clock.now += 30
            auto.tick()
        assert auto.scheduled == 1 and auto.attempted == 1

    @pytest.mark.parametrize("cause", list(NOT_RETRIED), ids=list(NOT_RETRIED))
    def test_a_refusal_only_the_user_can_answer_is_not_retried(self, cause):
        end, code = NOT_RETRIED[cause]
        clock, links = Clock(), []
        ctl, auto = signed_in(clock, links)
        end(links[-1])
        assert ctl.status()["last"]["code"] == code
        for _ in range(10):
            auto.tick()
            clock.now += 400
        assert auto.scheduled == 0 and auto.attempted == 0
        assert not auto.armed, "the password is let go of"
        assert [e["fields"]["reason"] for e in reconnect_events()
                if e["event"] == "stopped"] == [code]

    def test_a_connection_that_worked_is_retried_within_seconds(self):
        clock, links = Clock(), []
        _ctl, auto = signed_in(clock, links, up_for=R.STABLE)
        stream_error("system-shutdown")(links[-1])
        auto.tick()
        assert auto.retry_in() == R.DROP_RETRY

    def test_one_thrown_out_at_once_waits_like_a_failure(self):
        clock, links = Clock(), []
        _ctl, auto = signed_in(clock, links, up_for=R.STABLE - 1)
        stream_error("policy-violation")(links[-1])
        auto.tick()
        assert auto.retry_in() == R.FIRST_DELAY


class Scripted:
    """A controller's two calls, answered from a script."""

    def __init__(self, answers=()):
        self.up = True
        self.code = "ok"
        self.answers = list(answers)
        self.passwords = []
        self.disconnects = 0
        self.during = None

    def status(self):
        return {"connected": self.up, "stage": "connected" if self.up else "disconnected",
                "last": {"ok": self.up, "code": self.code}}

    def connect(self, password):
        self.passwords.append(password)
        if self.during is not None:
            self.during()
        result = self.answers.pop(0) if self.answers else {"ok": True, "code": "ok"}
        self.up = bool(result.get("ok"))
        self.code = result.get("code", "")
        return result

    def disconnect(self):
        self.disconnects += 1
        self.up = False

    def drop(self):
        self.up = False


def watcher(server, clock, policy=None):
    auto = R.AutoReconnect(connect=server.connect, status=server.status,
                           disconnect=server.disconnect,
                           policy=policy or steady(), clock=clock)
    auto.arm(PASSWORD)
    return auto


def next_wait(auto, clock):
    """One scheduled retry and its attempt; returns the wait."""
    auto.tick()
    wait = auto.retry_in()
    assert wait is not None, "nothing was scheduled"
    clock.now += wait
    auto.tick()
    return wait


FAIL = {"ok": False, "code": "timeout"}


class TestBackoff:
    """b) Repeated failures back off, capped; a success resets it."""

    def test_failures_double_to_the_cap_and_stay_there(self):
        clock = Clock()
        server = Scripted([FAIL] * 9)
        auto = watcher(server, clock)
        clock.now += R.STABLE
        server.drop()
        waits = [next_wait(auto, clock) for _ in range(10)]
        assert waits == [5, 30, 60, 120, 240, 300, 300, 300, 300, 300]
        assert server.up and len(server.passwords) == 10

    def test_a_success_starts_the_next_drop_from_the_beginning(self):
        clock = Clock()
        server = Scripted([FAIL] * 4)
        auto = watcher(server, clock)
        clock.now += R.STABLE
        server.drop()
        assert [next_wait(auto, clock) for _ in range(5)] == [5, 30, 60, 120, 240]
        assert server.up
        clock.now += R.STABLE
        auto.tick()
        server.answers = [FAIL]
        server.drop()
        assert [next_wait(auto, clock) for _ in range(2)] == [5, 30]

    def test_a_success_resets_even_when_the_next_drop_is_quick(self):
        clock = Clock()
        server = Scripted([FAIL] * 3)
        auto = watcher(server, clock)
        server.drop()                       # thrown out at once: a failure
        assert [next_wait(auto, clock) for _ in range(4)] == [30, 60, 120, 240]
        assert server.up
        server.drop()                       # and again, right after
        assert next_wait(auto, clock) == R.FIRST_DELAY

    def test_signing_in_by_hand_resets_it(self):
        clock = Clock()
        server = Scripted([FAIL] * 3)
        auto = watcher(server, clock)
        server.drop()
        assert [next_wait(auto, clock) for _ in range(3)] == [30, 60, 120]
        server.up = True                    # the user's own Connect worked
        auto.arm(PASSWORD)
        server.answers = [FAIL]
        server.drop()
        assert next_wait(auto, clock) == R.FIRST_DELAY

    def test_the_spread_stays_within_a_quarter_either_way(self):
        for draw, low_or_high in ((0.0, 0.75), (0.999999, 1.25)):
            policy = R.ReconnectPolicy(random=lambda d=draw: d)
            first = policy.after_failure()
            assert first == pytest.approx(R.FIRST_DELAY * low_or_high, rel=1e-5)
            for _ in range(20):
                capped = policy.after_failure()
            assert capped == pytest.approx(R.MAX_DELAY * low_or_high, rel=1e-5)
            assert policy.after_drop(R.STABLE) == pytest.approx(
                R.DROP_RETRY * low_or_high, rel=1e-5)

    def test_no_wait_is_ever_zero_or_unbounded(self):
        import random
        policy = R.ReconnectPolicy(random=random.Random(7).random)
        for i in range(500):
            wait = (policy.after_drop(R.STABLE * (i % 3))
                    if i % 7 == 0 else policy.after_failure())
            assert R.DROP_RETRY * 0.75 <= wait <= R.MAX_DELAY * 1.25

    def test_there_is_no_limit_on_the_number_of_tries(self):
        """The bound is on the wait: a laptop off the network for a day
        still comes back."""
        clock = Clock()
        server = Scripted([FAIL] * 300)
        auto = watcher(server, clock)
        server.drop()
        for _ in range(301):
            next_wait(auto, clock)
        assert server.up and auto.armed


class TestOneAtATime:
    """c) No duplicate timers, no attempt while connected or after stop."""

    def test_nothing_is_scheduled_while_connected(self):
        clock = Clock()
        server = Scripted()
        auto = watcher(server, clock)
        for _ in range(100):
            clock.now += 60
            auto.tick()
        assert auto.retry_in() is None
        assert auto.scheduled == 0 and auto.attempted == 0
        assert server.passwords == []

    def test_looking_again_while_waiting_schedules_nothing_more(self):
        clock = Clock()
        server = Scripted([FAIL])
        auto = watcher(server, clock)
        server.drop()
        auto.tick()
        due = auto.retry_in()
        for _ in range(50):
            clock.now += due / 60
            auto.tick()
        assert auto.scheduled == 1 and auto.attempted == 0

    def test_a_connection_back_by_other_means_cancels_the_retry(self):
        clock = Clock()
        server = Scripted()
        auto = watcher(server, clock)
        server.drop()
        auto.tick()
        assert auto.retry_in() is not None
        server.up = True                        # the user's own Connect won
        auto.tick()
        assert auto.retry_in() is None
        clock.now += 1000
        auto.tick()
        assert auto.attempted == 0

    def test_one_attempt_at_a_time(self):
        """An attempt can take minutes (an I2P tunnel build); looking again
        meanwhile -- however long it takes -- neither schedules another
        retry nor starts a second attempt beside it."""
        clock = Clock()
        server = Scripted()
        auto = watcher(server, clock)
        server.drop()
        auto.tick()
        clock.now += auto.retry_in()

        def meanwhile():
            server.during = None
            for _ in range(3):
                clock.now += R.MAX_DELAY * 2
                auto.tick()
        server.during = meanwhile
        auto.tick()
        assert auto.attempted == 1 and len(server.passwords) == 1
        assert auto.scheduled == 1 and auto.retry_in() is None

    def test_the_user_stopping_ends_it(self):
        clock = Clock()
        server = Scripted()
        auto = watcher(server, clock)
        auto.disarm("user")
        server.drop()
        for _ in range(10):
            clock.now += 400
            auto.tick()
        assert auto.scheduled == 0 and server.passwords == []
        assert not auto.armed

    def test_an_attempt_that_lands_after_the_user_stopped_is_undone(self):
        clock = Clock()
        server = Scripted()
        auto = watcher(server, clock)
        server.drop()
        auto.tick()
        clock.now += auto.retry_in()
        server.during = lambda: auto.disarm("user")
        auto.tick()
        assert server.disconnects == 1 and not server.up
        clock.now += 1000
        auto.tick()
        assert len(server.passwords) == 1

    def test_a_wrong_password_on_a_retry_stops_it(self):
        clock = Clock()
        server = Scripted([{"ok": False, "code": "auth_failed"}])
        auto = watcher(server, clock)
        server.drop()
        next_wait(auto, clock)
        for _ in range(10):
            clock.now += 400
            auto.tick()
        assert len(server.passwords) == 1 and not auto.armed

    def test_start_twice_is_one_watch(self, monkeypatch):
        monkeypatch.setattr(R, "POLL", 0.01)
        auto = watcher(Scripted(), Clock())
        auto.start()
        first = auto._thread
        auto.start()
        assert auto._thread is first and first.is_alive()
        auto.stop()
        first.join(2)
        assert not first.is_alive()

    def test_stop_then_start_mid_attempt_is_one_new_watch(self, monkeypatch):
        """Disconnect, then Connect, while an attempt is still on its way:
        the old watch ends when the attempt returns, the new one runs."""
        monkeypatch.setattr(R, "POLL", 0.01)
        clock = Clock()
        server = Scripted()
        auto = watcher(server, clock)
        server.drop()
        auto.tick()
        clock.now += auto.retry_in()
        inside, release = threading.Event(), threading.Event()

        def slow():
            inside.set()
            release.wait(5)
        server.during = slow
        auto.start()
        assert inside.wait(5)
        old = auto._thread
        auto.stop()
        auto.start()
        new = auto._thread
        assert new is not old and new.is_alive()
        release.set()
        old.join(5)
        assert not old.is_alive()
        assert new.is_alive()
        auto.stop()
        new.join(2)
        assert server.passwords == [PASSWORD]

    def test_a_watch_survives_a_status_that_raises(self):
        clock = Clock()
        calls = {"n": 0}

        def status():
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("engine said something with a secret")
            return {"connected": False, "last": {"code": "ok"}}
        auto = R.AutoReconnect(connect=lambda pw: {"ok": True}, status=status,
                               policy=steady(), clock=clock)
        auto.arm(PASSWORD)
        auto.tick()
        auto.tick()
        assert auto.scheduled == 1
        failed = [e for e in reconnect_events() if e["event"] == "status_unreadable"]
        assert failed and failed[0]["fields"]["error"] == "RuntimeError"
        assert "secret" not in json.dumps(reconnect_events())


class TestTheDesktopHost:
    """d) Drop -> "reconnecting" -> connected, through the desktop host."""

    class HandDriven(R.AutoReconnect):
        def start(self):
            pass                                  # ticked by the test

    def _host(self, clock, links, made):
        def ctl_factory(_app, jid, server, sam_host, sam_port):
            made.append(controller(links))
            return made[-1]

        def auto_factory(**kw):
            return self.HandDriven(policy=steady(), clock=clock, **kw)
        host = H.Host(io.StringIO(), app_factory=FakeApp,
                      controller_factory=ctl_factory, reconnect_factory=auto_factory)
        host.start()
        host.call("prepare", {"jid": JID})
        return host

    def test_drop_then_reconnecting_then_connected(self):
        clock, links, made = Clock(), [], []
        host = self._host(clock, links, made)
        assert host.call("connect", {"password": PASSWORD})["connected"]
        auto = host._auto
        clock.now += 600
        auto.tick()
        stream_error("system-shutdown")(links[-1])
        auto.tick()
        status = host.call("status", {})
        assert status["connected"] is False
        assert status["stage"] == "reconnecting"
        assert status["retry_in_s"] == 5
        clock.now += 5
        auto.tick()
        status = host.call("status", {})
        assert status["connected"] is True and status["stage"] == "connected"
        assert "retry_in_s" not in status
        assert len(links) == 2 and len(made) == 1     # same account, new stream

    def test_disconnect_stops_it_and_lets_go_of_the_password(self):
        clock, links, made = Clock(), [], []
        host = self._host(clock, links, made)
        host.call("connect", {"password": PASSWORD})
        auto = host._auto
        host.call("disconnect", {})
        assert not auto.armed
        stream_error("system-shutdown")(links[-1])
        for _ in range(5):
            clock.now += 400
            auto.tick()
        assert auto.attempted == 0
        assert host.call("status", {})["stage"] != "reconnecting"

    def test_a_failed_sign_in_arms_nothing(self):
        clock, links, made = Clock(), [], []
        host = self._host(clock, links, made)
        made[-1]._refused = ("auth_failed", "Wrong password.")
        assert not host.call("connect", {"password": "wrong"})["connected"]
        assert host._auto is None

    def test_another_account_stops_the_old_watch(self):
        clock, links, made = Clock(), [], []
        host = self._host(clock, links, made)
        host.call("connect", {"password": PASSWORD})
        old = host._auto
        host.call("prepare", {"jid": "bob@otrv4plus.i2p"})
        assert not old.armed

    def test_the_password_is_never_in_what_the_host_says(self):
        clock, links, made = Clock(), [], []
        host = self._host(clock, links, made)
        args = {"password": PASSWORD}
        host._run(1, "connect", args)
        assert args == {}, "the request's arguments outlive the call"
        auto = host._auto
        stream_error("system-shutdown")(links[-1])
        auto.tick()
        said = (host._out.getvalue() + repr(auto) + str(auto)
                + json.dumps(host.call("status", {}))
                + json.dumps(TRACE.events()))
        assert PASSWORD not in said
        host.call("disconnect", {})
        assert PASSWORD not in repr(vars(auto))


class TestBothHalvesAgree:
    """The phones' policy (Kotlin) and the desktop's (Python): one rule."""

    def _kotlin_long(self, name):
        src = (KOTLIN / "connection" / "ReconnectPolicy.kt").read_text()
        return int(re.search(r"const val %s = ([\d_]+)L" % name, src)
                   .group(1).replace("_", "")) / 1000.0

    def test_the_numbers(self):
        assert self._kotlin_long("DEFAULT_FIRST_DELAY_MS") == R.FIRST_DELAY
        assert self._kotlin_long("DEFAULT_MAX_DELAY_MS") == R.MAX_DELAY
        assert self._kotlin_long("DEFAULT_DROP_RETRY_MS") == R.DROP_RETRY
        assert self._kotlin_long("DEFAULT_STABLE_MS") == R.STABLE
        svc = (KOTLIN / "connection" / "OtrConnectionService.kt").read_text()
        assert "const val RECONNECT_JITTER = %s" % R.JITTER in svc

    def test_the_refusals_that_wait_for_the_user(self):
        src = (KOTLIN / "connection" / "ConnectProblem.kt").read_text()
        block = src[src.index("val NEEDS_YOU"):src.index("val TRANSIENT")]
        named = dict(re.findall(r'const val ([A-Z_]+) = "([a-z_]+)"', src))
        found = set(re.findall(r'"([a-z_0-9]+)"', block))
        found |= {named[n] for n in re.findall(r"\b([A-Z][A-Z_]+)\b", block)
                  if n in named}
        assert found == set(R.NEEDS_THE_USER)

    def test_the_phones_use_the_quick_retry_after_a_drop(self):
        svc = (KOTLIN / "connection" / "OtrConnectionService.kt").read_text()
        loop = svc[svc.index("private suspend fun connectLoop"):]
        loop = loop[:loop.index("private var routerRestartedAt")]
        assert "reconnect.afterDropDelayMs(upMs)" in loop
        watched = loop.index("watchUntilDropped()")
        assert loop.index("SystemClock.elapsedRealtime()") < watched
        assert "upMs = " in loop[watched:]

    def test_the_desktop_names_the_wait(self):
        phase = (KOTLIN / "connection" / "LinkPhase.kt").read_text()
        assert 'RECONNECTING_STAGE = "reconnecting"' in phase
        assert "stage == RECONNECTING_STAGE -> RECONNECTING" in phase
        banner = (pathlib.Path(ROOT) / "desktop/src/main/kotlin/org/otrv4plus/"
                  "desktop/ui/MainScreen.kt").read_text()
        assert "LinkPhase.RECONNECTING ->" in banner
