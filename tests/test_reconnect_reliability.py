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
  d) drop -> "reconnecting" -> connected, through the desktop host;
  e) INV-02: the password the desktop keeps for this (the owner's
     conditions, 2026-12-11) is a buffer overwritten on every way out --
     Disconnect, Wipe, another account, shutdown, a refusal (before the
     refusal is shown), giving up after GIVE_UP_AFTER failures -- is never
     printed, serialised or copied, is not kept alive by an exception, and
     the engine asks for no core dumps.

The Kotlin half (ReconnectPolicy.afterDropDelayMs, LinkPhase "reconnecting")
runs on the JVM in ReconnectPolicyTest and LinkPhaseTest; here, that both
halves use the same numbers and the same list of refusals.
"""
import asyncio
import copy
import gc
import hashlib
import inspect
import io
import json
import os
import pathlib
import pickle
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types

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

    def test_it_gives_up_after_a_bounded_run_of_failures(self):
        """The owner's bound (2026-12-11): the password is kept between a
        drop and the reconnect, not for as long as the network is gone.
        After GIVE_UP_AFTER failed attempts in a row it is overwritten, the
        controller is disconnected (its transport's copy goes too), and the
        user signs in again."""
        clock = Clock()
        server = Scripted([FAIL] * 100)
        auto = watcher(server, clock)
        buf = auto._secret._buf
        server.drop()
        for _ in range(R.GIVE_UP_AFTER):
            next_wait(auto, clock)
        assert not auto.armed and server.disconnects == 1
        assert set(buf) <= {0}
        for _ in range(10):
            clock.now += R.MAX_DELAY * 2
            auto.tick()
        assert len(server.passwords) == R.GIVE_UP_AFTER
        assert [e["fields"]["reason"] for e in reconnect_events()
                if e["event"] == "stopped"] == ["gave_up"]

    def test_a_success_starts_the_count_again(self):
        clock = Clock()
        server = Scripted([FAIL] * (R.GIVE_UP_AFTER - 1))
        auto = watcher(server, clock)
        server.drop()
        for _ in range(R.GIVE_UP_AFTER):         # 11 failures, then back
            next_wait(auto, clock)
        assert server.up and auto.armed
        server.answers = [FAIL] * (R.GIVE_UP_AFTER - 1)
        server.drop()
        for _ in range(R.GIVE_UP_AFTER - 1):
            next_wait(auto, clock)
        assert auto.armed, "the count is of failures IN A ROW"

    def test_signing_in_again_starts_the_count_again(self):
        clock = Clock()
        server = Scripted([FAIL] * 100)
        auto = watcher(server, clock)
        server.drop()
        for _ in range(R.GIVE_UP_AFTER - 1):
            next_wait(auto, clock)
        server.up = True                         # the user signed in by hand
        auto.arm(PASSWORD)
        server.drop()
        for _ in range(R.GIVE_UP_AFTER - 1):
            next_wait(auto, clock)
        assert auto.armed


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
        buf = auto._secret._buf
        server.drop()
        next_wait(auto, clock)
        for _ in range(10):
            clock.now += 400
            auto.tick()
        assert len(server.passwords) == 1 and not auto.armed
        assert set(buf) <= {0}, "overwritten, not merely dropped"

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


# -- e) the password kept for the reconnect (INV-02) ----------------------------

def fresh_password():
    """Made at run time, not an interned literal: whether anything else
    still refers to THIS object can be asked of the garbage collector."""
    return "pw-" + secrets.token_hex(12)


def zeroed(buf):
    return len(buf) > 0 and set(buf) == {0}


def copies_kept(text):
    """Containers anywhere in the process that hold the password: the very
    object, or an equal copy of it. Frames are left out: the test's own
    frame holds the original. (No nested scope in here: a generator
    expression would put `text` in a cell, and the scan would find it.)"""
    found = []
    for obj in gc.get_objects():
        try:
            if isinstance(obj, dict):
                values = list(obj.values()) + list(obj.keys())
            elif isinstance(obj, (list, tuple, set, frozenset)):
                values = list(obj)
            elif isinstance(obj, types.CellType):
                values = [obj.cell_contents]
            else:
                continue
        except Exception:
            continue
        for value in values:
            if isinstance(value, str) and value == text:
                found.append(type(obj).__name__)
                break
    return found


class TestThePasswordHeldForReconnect:
    """The owner's conditions for keeping it (2026-12-11)."""

    class HandDriven(R.AutoReconnect):
        def start(self):
            pass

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

    def _signed_in(self, password):
        clock, links, made = Clock(), [], []
        host = self._host(clock, links, made)
        assert host.call("connect", {"password": password})["connected"]
        return host, links, made, clock

    def test_held_in_a_buffer_that_is_overwritten(self):
        pw = fresh_password()
        auto = R.AutoReconnect(connect=lambda p: {"ok": True},
                               status=lambda: {"connected": True})
        auto.arm(pw)
        buf = auto._secret._buf
        assert isinstance(buf, bytearray) and bytes(buf) == pw.encode()
        auto.disarm("user")
        assert zeroed(buf) and auto._secret is None

    def test_a_new_password_overwrites_the_old_one(self):
        auto = R.AutoReconnect(connect=lambda p: {"ok": True},
                               status=lambda: {"connected": True})
        auto.arm(fresh_password())
        first = auto._secret._buf
        auto.password_changed(fresh_password())
        assert zeroed(first)
        second = auto._secret._buf
        auto.arm(fresh_password())                 # signed in again
        assert zeroed(second) and auto.armed

    @pytest.mark.parametrize("trigger", [
        "disconnect", "wipe", "another_account", "shutdown", "refusal", "giving_up"])
    def test_overwritten_on_every_way_out(self, trigger):
        pw = fresh_password()
        host, links, made, clock = self._signed_in(pw)
        auto = host._auto
        buf = auto._secret._buf
        assert bytes(buf) == pw.encode()
        if trigger == "disconnect":
            host.call("disconnect", {})
        elif trigger == "wipe":
            made[-1].wipe = lambda delete_account=False: {"ok": True}
            host.call("wipe", {})
        elif trigger == "another_account":
            host.call("prepare", {"jid": "bob@otrv4plus.i2p"})
        elif trigger == "shutdown":
            host.serve(iter(()))
        elif trigger == "refusal":
            stream_error("conflict", "Replaced by a newer sign-in")(links[-1])
            host.call("status", {})
        else:
            auto._connect = lambda password: {"ok": False, "code": "timeout"}
            stream_error("system-shutdown")(links[-1])
            for _ in range(R.GIVE_UP_AFTER):
                next_wait(auto, clock)
            assert host.call("status", {})["connected"] is False
            assert made[-1].status()["stage"] == "idle", "disconnected"
        assert zeroed(buf), trigger
        assert not auto.armed

    def test_a_refusal_clears_it_before_the_screen_can_show_it(self):
        """The status that carries the refusal to the screen is computed
        after the buffer is overwritten -- even when the watch has not
        looked since -- so the prompt can never be answered from it."""
        host, links, made, clock = self._signed_in(fresh_password())
        auto = host._auto
        buf = auto._secret._buf
        seen = {}
        original = auto.disarm

        def disarm(why):
            original(why)
            seen.setdefault("zeroed_first", zeroed(buf))
        auto.disarm = disarm
        stream_error("policy-violation", "You are banned (until=0)")(links[-1])
        status = host.call("status", {})           # no tick in between
        assert status["last"]["code"] == "account_banned"
        assert seen == {"zeroed_first": True}
        assert zeroed(buf)

    def test_never_printed_serialised_or_copied(self):
        pw = fresh_password()
        auto = R.AutoReconnect(connect=lambda p: {"ok": True},
                               status=lambda: {"connected": True})
        auto.arm(pw)
        secret = auto._secret
        for shown in (repr(secret), str(secret), repr(auto), str(auto),
                      "%s %r" % (auto, auto)):
            assert pw not in shown
        for attempt in (lambda: pickle.dumps(secret), lambda: copy.copy(secret),
                        lambda: copy.deepcopy(secret), lambda: json.dumps(secret),
                        lambda: vars(secret)):
            with pytest.raises(TypeError):
                attempt()
        for attempt in (lambda: pickle.dumps(auto), lambda: copy.copy(auto),
                        lambda: copy.deepcopy(auto)):
            with pytest.raises(TypeError):
                attempt()

    def test_nothing_else_keeps_it(self):
        """No dict, list, tuple or closure anywhere holds the password,
        whether this object or an equal copy -- after signing in, and after
        attempts that fail -- apart from the test's own variable."""
        pw = fresh_password()
        digest = hashlib.sha256(pw.encode()).hexdigest()
        tried = []

        def connect(password):
            tried.append(hashlib.sha256(password.encode()).hexdigest())
            return {"ok": False, "code": "timeout"}
        up = {"connected": True}
        clock = Clock()
        auto = R.AutoReconnect(connect=connect, status=lambda: dict(up),
                               policy=steady(), clock=clock)
        auto.arm(pw)
        gc.collect()
        assert copies_kept(pw) == []
        up["connected"] = False
        for _ in range(3):
            next_wait(auto, clock)
        assert tried == [digest] * 3, "the attempts did use it"
        gc.collect()
        assert copies_kept(pw) == []
        auto.disarm("user")

    def test_an_attempt_that_raises_keeps_nothing(self):
        """The exception's frames hold the password: the exception must not
        be kept anywhere, and only its type is recorded."""
        class Boom(RuntimeError):
            pass
        pw = fresh_password()
        caught = []

        def connect(password):
            exc = Boom("the tunnel failed")
            caught.append(__import__("weakref").ref(exc))
            raise exc
        clock = Clock()
        up = {"connected": True}
        auto = R.AutoReconnect(connect=connect, status=lambda: dict(up),
                               policy=steady(), clock=clock)
        auto.arm(pw)
        up["connected"] = False
        next_wait(auto, clock)
        assert len(caught) == 1
        gc.collect()
        assert caught[0]() is None, "the exception was kept"
        assert copies_kept(pw) == []
        raised = [e for e in reconnect_events() if e["event"] == "attempt_raised"]
        assert [e["fields"]["error"] for e in raised] == ["Boom"]
        assert pw not in json.dumps(TRACE.events())
        auto.disarm("user")

    def test_never_in_a_status_event_trace_or_report(self):
        pw = fresh_password()
        host, links, made, clock = self._signed_in(pw)
        auto = host._auto
        stream_error("system-shutdown")(links[-1])
        auto.tick()
        clock.now += auto.retry_in()
        auto.tick()
        report = host.diagnostic_report("test")
        assert "could not be built" not in report
        said = "\n".join((host._out.getvalue(), json.dumps(host.call("status", {})),
                          json.dumps(TRACE.events()), report, repr(auto),
                          repr(vars(host))))
        assert pw not in said
        host.call("disconnect", {})


def engine_start(after, switch=None):
    """Run `_no_core_dumps` in a fresh process (it changes the process for
    good), then `after`; returns what it printed."""
    env = {k: v for k, v in os.environ.items() if k != H.NON_DUMPABLE_ENV}
    if switch is not None:
        env[H.NON_DUMPABLE_ENV] = switch
    code = ("import ctypes, os, resource, sys; sys.path.insert(0, %r); "
            "from desktop_bridge import host; " % ROOT) + after
    out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                         text=True, timeout=120, cwd=ROOT, env=env)
    assert out.returncode == 0, out.stderr[-500:]
    return out.stdout.strip()


GET_DUMPABLE = "ctypes.CDLL(None).prctl(3, 0, 0, 0, 0)"


class TestNoCoreDumps:
    """The engine asks that it is never written out in a crash dump."""

    def test_the_limit_is_set(self):
        said = engine_start("s = host._no_core_dumps(); "
                            "print(s['core_limit'], resource.getrlimit(resource.RLIMIT_CORE))")
        assert said == "on (0, 0)"

    def test_by_default_the_engine_stays_dumpable_and_says_so(self):
        """Until desktop audio has been checked with it (the owner's order,
        2026-12-11), the restriction is behind the test switch."""
        said = engine_start("s = host._no_core_dumps(); "
                            "print(s['dumpable_restriction'], '|', %s)" % GET_DUMPABLE)
        assert said == "off (test switch OTRV4PLUS_NON_DUMPABLE not set) | 1"

    def test_the_test_switch_makes_it_non_dumpable(self):
        said = engine_start("s = host._no_core_dumps(); "
                            "print(s['dumpable_restriction'], '|', %s)" % GET_DUMPABLE,
                            switch="1")
        assert said == "on | 0"

    @pytest.mark.parametrize("value", ["0", "", "yes", "true"])
    def test_only_1_turns_it_on(self, value):
        said = engine_start("print(host._no_core_dumps()['dumpable_restriction'])",
                            switch=value)
        assert said.startswith("off")

    def test_a_failure_is_reported_and_the_engine_starts(self):
        """Fail soft: the reason (an error NAME) is in the diagnostic report,
        and nothing stops."""
        said = engine_start(
            "host._prctl_non_dumpable = lambda libc=None: 'off (prctl failed: EPERM)'; "
            "s = host._no_core_dumps(); d = host.desktop_device_info('t'); "
            "print(s['dumpable_restriction'], '|', d['dumpable_restriction'], '|', "
            "d['core_limit'])", switch="1")
        assert said == "off (prctl failed: EPERM) | off (prctl failed: EPERM) | on"

    def test_prctl_failing_three_ways_never_raises(self):
        import ctypes
        import errno

        class Refusing:
            def prctl(self, *args):
                ctypes.set_errno(errno.EPERM)
                return -1

        class Missing:
            def prctl(self, *args):
                raise OSError("no prctl on this system")

        class NotTaking:
            def prctl(self, option, *args):
                return 0 if option == H.PR_SET_DUMPABLE else 1
        assert H._prctl_non_dumpable(Refusing()) == "off (prctl failed: EPERM)"
        assert H._prctl_non_dumpable(Missing()) == "off (prctl failed: OSError)"
        assert H._prctl_non_dumpable(NotTaking()) == "off (prctl did not take)"

    def test_the_report_states_it_either_way(self, monkeypatch):
        monkeypatch.setitem(H.DUMP_PROTECTION, "core_limit", "on")
        monkeypatch.setitem(H.DUMP_PROTECTION, "dumpable_restriction",
                            "off (prctl failed: EPERM)")
        info = H.desktop_device_info("t")
        assert info["core_limit"] == "on"
        assert info["dumpable_restriction"] == "off (prctl failed: EPERM)"

    def test_the_kernel_hands_no_core_of_a_non_dumpable_process(self):
        """Empirical, where this machine writes plain core files: the same
        crash leaves a core when dumpable and none when not. (The kernel
        checks before it picks a collector, so a pipe to apport or
        systemd-coredump gets nothing either; reproduced by hand with a pipe
        helper and fs.suid_dumpable=2, 2026-12-11.)"""
        pattern = pathlib.Path("/proc/sys/kernel/core_pattern").read_text().strip()
        if pattern.startswith("|") or "/" in pattern:
            pytest.skip("this machine's crash collector is not a plain core file")
        code = ("import os, resource, sys; sys.path.insert(0, %r); "
                "resource.setrlimit(resource.RLIMIT_CORE, "
                "(resource.RLIM_INFINITY, resource.RLIM_INFINITY)); "
                "from desktop_bridge import host; "
                "print(host._prctl_non_dumpable() if sys.argv[1] == 'on' else 'off', "
                "flush=True); os.abort()" % ROOT)
        left = {}
        for mode in ("off", "on"):
            where = tempfile.mkdtemp()
            try:
                out = subprocess.run([sys.executable, "-c", code, mode], cwd=where,
                                     capture_output=True, text=True, timeout=120)
                left[mode] = (out.stdout.strip(),
                              [n for n in os.listdir(where) if n.startswith("core")])
            finally:
                shutil.rmtree(where, ignore_errors=True)
        if not left["off"][1]:
            pytest.skip("this machine writes no core file even when dumpable")
        assert left["on"] == ("on", [])

    def test_main_sets_it_before_anything_else(self):
        src = inspect.getsource(H.main)
        body = src[src.index(":") + 1:]
        assert body.index("_no_core_dumps()") < body.index("Host(")
        assert body.index("_no_core_dumps()") < body.index("os.environ")
