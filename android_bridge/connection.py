"""Bringing a connection up, and saying precisely where it stopped.

The connection path has five places to fail and they need five different
sentences, because the thing a user should do about each is different:

    1. no SAM bridge reachable      -> start your router
    2. SAM reachable, not SAM       -> something else is on that port
    3. SAM ok, tunnel never built   -> wait, or the network is hostile
    4. tunnel ok, XMPP refused      -> the server is down or the address is wrong
    5. XMPP ok, login refused       -> the account or the password is wrong

Rolled into one "could not connect" they are indistinguishable, and the first
two are separated by seconds while the third takes up to four minutes. A
progress spinner that cannot tell them apart is how someone spends an evening
restarting an app that was never going to work.

So `probe_sam` exists: a SAMv3 HELLO, which is a local handshake answering in
milliseconds, run *before* the tunnel attempt. It converts "hangs for 240
seconds then fails" into "your router is not running", immediately.

The loopback question
---------------------
`docs/ANDROID_I2P_FEASIBILITY.md` §2 calls it "the single most important technical
finding in this report": that a SAM bridge belonging to another app is not
reachable at 127.0.0.1:7656 because "every app has its own UID and its own
loopback view".

That claim is doubtful. Standard Android has no per-app network namespace --
that is `isolatedProcess` and separate users/work profiles, not ordinary apps
on one device -- and the counter-example is routine: apps reach Orbot's SOCKS
proxy on 127.0.0.1:9050 by explicit configuration, which is exactly this
pattern. If the claim is wrong, bundling a router stops being a precondition
for a working app and becomes a convenience for users who do not want to run
one themselves.

It is not restated here as a fact in the other direction. `probe_sam` is how it
gets settled: run it on a handset with i2pd in Termux and the answer is a
result code rather than an argument.
"""

from __future__ import annotations

import logging
import os
import socket
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

_log = logging.getLogger("otrv4plus.bridge.connection")

import otrv4plus_address as _address
import otrv4plus_egress as _egress
import otrv4plus_muc as _muc
import otrv4plus_registration as _registration

from . import route as _route
from .settings import ConnectionProfile
from .trace import TRACE as _TRACE
from .connection_groups import GroupsControlMixin
from .connection_profile import ProfileControlMixin
from .connection_rooms import RoomsControlMixin


def _c2s_port() -> int:
    """The far-side XMPP port, read from the transport rather than repeated."""
    try:
        from .transport import DEFAULT_C2S_PORT
        return DEFAULT_C2S_PORT
    except Exception:
        return 5222

__all__ = [
    "probe_sam", "SamProbe",
    "SAM_HELLO", "SAM_PROBE_TIMEOUT",
]

#: SAMv3's opening line. MIN/MAX bracket the versions we can speak; i2pd
#: answers with the highest it supports. Sent verbatim by the engine's own SAM
#: code, and repeated here rather than imported because importing it would drag
#: the whole engine into a screen whose job is to say whether a port answers.
SAM_HELLO = b"HELLO VERSION MIN=3.0 MAX=3.1\n"

#: Seconds. A local handshake, so this is generous rather than tight -- but it
#: is emphatically NOT the tunnel timeout. SAM_CONNECT_TIMEOUT is 240s because
#: building a tunnel is slow; answering HELLO is not, and waiting minutes to
#: discover a port is closed is the failure this whole module exists to avoid.
SAM_PROBE_TIMEOUT = 5.0


def _drop_held_sam() -> None:
    """Close the session a failed sign-in left for the next attempt
    (otrv4plus_xmpp.HeldSamSession): Sign out, Stop and Wipe end it."""
    import sys
    mod = sys.modules.get("otrv4plus_xmpp")
    held = getattr(mod, "HELD_SAM", None)
    if held is not None:
        try:
            held.drop()
        except Exception:
            pass

class SamProbe:
    """What a probe found. A result, not an exception.

    An exception would be wrong here: "no router" is the expected state on a
    fresh install, not an error condition, and the screen wants to render it
    as guidance rather than catch it.
    """

    __slots__ = ("reachable", "code", "detail", "version")

    def __init__(self, reachable: bool, code: str, detail: str,
                 version: str = ""):
        self.reachable = reachable
        #: Stable, for the UI to branch on. One of: ok, refused, timeout,
        #: not_sam, unreachable.
        self.code = code
        #: A sentence for a person, naming what to do where that is knowable.
        self.detail = detail
        #: The SAM version the bridge agreed to, when it got that far.
        self.version = version

    def __repr__(self) -> str:
        return ("<SamProbe %s code=%s version=%r>"
                % ("reachable" if self.reachable else "unreachable",
                   self.code, self.version))

    def as_dict(self) -> Dict[str, Any]:
        """For the Kotlin side, which cannot read attributes off a PyObject
        as cheaply as it can read a map."""
        return {"reachable": self.reachable, "code": self.code,
                "detail": self.detail, "version": self.version}


def probe_sam(host: str, port: int, timeout: float = SAM_PROBE_TIMEOUT,
              opener: Optional[Callable[..., Any]] = None) -> SamProbe:
    """Ask whether a SAM bridge is listening, and answer in milliseconds.

    Deliberately does not create a session. `SESSION CREATE` makes i2pd build a
    complete set of tunnels before it replies -- minutes, on a phone -- and the
    question here is only whether there is a router to talk to at all.

    *opener* is injected by the tests; nothing else should pass it.
    """
    connect = opener or socket.create_connection
    try:
        sock = connect((host, port), timeout)
    except ConnectionRefusedError:
        return SamProbe(
            False, "refused",
            "Nothing is listening on %s:%d. Start your I2P router and make "
            "sure its SAM bridge is enabled (i2pd: sam.enabled=true in "
            "i2pd.conf). If the router app says it is running, Android may "
            "have stopped it in the background: open it, and set its battery "
            "use to Unrestricted." % (host, port))
    except socket.timeout:
        return SamProbe(
            False, "timeout",
            "%s:%d did not answer within %gs. A SAM bridge on this device "
            "should answer immediately; one that does not is usually a router "
            "app Android has frozen in the background. Open the router app, "
            "and set its battery use to Unrestricted." % (host, port, timeout))
    except OSError as exc:
        # Includes EHOSTUNREACH, ENETUNREACH, EACCES. The type, not the
        # message: an OSError's text carries paths and addresses.
        return SamProbe(
            False, "unreachable",
            "Could not reach %s:%d (%s)." % (host, port, type(exc).__name__))

    try:
        import otrv4plus_samguard as _samguard
    except ImportError:
        _samguard = None
    if _samguard is not None and opener is None:
        # X2: whose bridge this is, before a byte is sent.
        try:
            _samguard.check(sock, host)
        except _samguard.ForeignBridge as exc:
            try:
                sock.close()
            except OSError:
                pass
            return SamProbe(False, "foreign_bridge", str(exc))
    try:
        sock.settimeout(timeout)
        sock.sendall(SAM_HELLO)
        reply = _read_line(sock, timeout)
    except OSError as exc:
        return SamProbe(
            False, "not_sam",
            "%s:%d accepted a connection but the SAM handshake failed (%s). "
            "Something other than a SAM bridge may be on that port."
            % (host, port, type(exc).__name__))
    finally:
        try:
            sock.close()
        except Exception:
            pass

    text = reply.decode("ascii", "replace").strip()
    if "RESULT=OK" not in text:
        return SamProbe(
            False, "not_sam",
            "%s:%d answered, but not as a SAM bridge would (%r)."
            % (host, port, text[:120]))
    return SamProbe(
        True, "ok",
        "SAM bridge reachable at %s:%d." % (host, port),
        version=_version_from(text))


def _read_line(sock, timeout: float) -> bytes:
    """One newline-terminated line, bounded.

    Bounded because the far end is not necessarily a SAM bridge -- that is the
    thing being tested -- and reading until newline from an arbitrary service
    is how a probe becomes a hang.
    """
    buf = bytearray()
    while b"\n" not in buf and len(buf) < 512:
        chunk = sock.recv(256)
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def _version_from(reply: str) -> str:
    for token in reply.split():
        if token.startswith("VERSION="):
            return token.partition("=")[2]
    return ""


class ConnectionController(RoomsControlMixin, GroupsControlMixin, ProfileControlMixin):
    """Brings a connection up one stage at a time, and names the stage.

    The stages are the five failures in this module's docstring, in order.
    Each one reports before the next is attempted, so the UI can show
    "checking router" -> "building tunnels" -> "connecting" -> "authenticating"
    rather than a spinner that means all four.

    Holds the real `OtrApp` and the real `XmppTransport`. Nothing here
    simulates a connection or a security state: if the DAKE has not run, the
    security state is UNENCRYPTED because that is what the engine says, not
    because a placeholder was chosen.
    """

    #: In order, then the states a live connection can end up in. Reported as
    #: they are entered, so a stall is attributable.
    #:
    #: `disconnected` and `cancelled` are here because they were being entered
    #: without being declared: the transport emits "disconnected" when the
    #: server drops the stream, the lambda below passed it straight through,
    #: and the screen rendered a stage this tuple said did not exist. A stage
    #: vocabulary that the code can step outside of is not a vocabulary.
    STAGES = ("idle", "checking_router", "checking_tor", "building_tunnels",
              "connecting", "authenticating", "connected",
              # An account was created and NOBODY IS SIGNED IN. Its own stage
              # rather than "disconnected", because the two look identical on
              # screen and mean opposite things to somebody who has just
              # pressed Create account.
              "registered",
              "disconnected", "cancelled", "failed")

    def __init__(self, app: Any, profile: ConnectionProfile,
                 *, transport_factory: Optional[Callable[..., Any]] = None,
                 prober: Optional[Callable[..., SamProbe]] = None,
                 on_state: Optional[Callable[[str, str], None]] = None):
        self._app = app
        self._profile = profile
        self._transport_factory = transport_factory
        self._prober = prober or probe_profile
        self._on_state = on_state
        self._transport: Any = None
        self._stage = "idle"
        self._last: Dict[str, Any] = {}
        #: Whether a password was supplied, and nothing else about it. A bool,
        #: never the value: this object is rendered into a status map that
        #: crosses into Kotlin and ends up in an exported report.
        self._password_present = False
        #: Guards against two overlapping attempts. See `connect`.
        self._connect_lock = threading.Lock()
        self._connecting = False
        #: Set by `wipe`; a wiped controller never connects again.
        self._wiped = False
        #: (code, detail) when the account could not be bound before this
        #: controller was built (`controller_for`): the account's stored
        #: identity or contact pins would not open. Every attempt then answers
        #: that code and sends nothing; nothing about them is replaced.
        self._refused: Optional[Tuple[str, str]] = None
        #: A registration transport left live because the server asked for a
        #: CAPTCHA (XEP-0158): its stream holds the challenge, which is bound
        #: to that connection, until `submit_captcha` finishes or cancels it.
        #: None whenever no CAPTCHA is waiting.
        self._captcha_transport: Any = None
        #: The same transport while `submit_captcha` is blocked waiting for the
        #: server's verdict. Held here, NOT in `_transport`, so `cancel()` and
        #: `wipe()` can still reach it -- without this a stuck CAPTCHA submit
        #: could not be cancelled (the worker sits in a blocking call) and the
        #: screen spun until the timeout.
        self._captcha_submit_transport: Any = None

        # Installed here rather than at connect time: a DAKE frame can arrive
        # in the same breath as session_start, and an event emitted before the
        # sink exists is an event nobody ever sees.
        from .eventlog import EventQueue
        # `known` (J8): under pressure, what strangers caused goes before
        # anything from somebody the user chose.
        self._events = EventQueue(known=self._chose)
        try:
            self._app.set_event_sink(self._events)
        except Exception:
            # A facade that cannot take a sink still connects; the UI polls
            # the typed getters instead and loses live updates, not function.
            pass

    def _chose(self, peer: str) -> bool:
        """For the event queue (J8): whether [peer] is somebody the user
        chose, as the live transport knows it. With no transport, or one
        that cannot say, everybody counts as chosen: nothing is made
        cheaper by an error."""
        knows = getattr(self._transport, "knows", None)
        if not callable(knows):
            return True
        try:
            return bool(knows(peer))
        except Exception:
            return True

    @property
    def stage(self) -> str:
        return self._stage

    @property
    def profile(self) -> ConnectionProfile:
        return self._profile

    #: Transport state -> controller stage. Written out because the two
    #: vocabularies genuinely differ and the difference is not obvious: the
    #: transport's "connected" means the XMPP stream is up, which is the
    #: controller's "connecting" -- there is still a SASL exchange to go, and
    #: calling that connected is the one claim this whole module exists not to
    #: make. Anything not named here is passed through and validated.
    _TRANSPORT_STAGE = {
        "building_tunnels": "building_tunnels",
        "connected": "connecting",
        "disconnected": "disconnected",
        "failed": "failed",
    }

    def _on_subscription_request(self, jid: str, policy: str = "") -> None:
        """Someone asked to see our presence: tell the user.

        Emitted as `SubscriptionRequested` under every policy, with the one
        that applied to THIS request when the transport says (*policy*):

          * ASK -- the user decides, and `answer_subscription` replies.
          * ACCEPT -- already approved (by slixmpp under ACCEPT, or under ASK
            because the user had asked to see this contact), so the event
            tells the user that this account can now see when they are
            online; granting presence is never silent.

        The JID goes to the UI (a request has to say who is asking) and never to
        the log, where it would be a lasting record of who watches this device.
        """
        _log.info("a subscription request arrived")
        try:
            # Imported here rather than at module scope, like every other
            # sibling import in this file: `connection` is what Chaquopy loads
            # first on a cold start and each top-level import is startup cost
            # paid before a screen appears.
            from .events import SubscriptionRequested

            self._events.on_event(SubscriptionRequested(
                peer=jid, policy=policy or self.subscription_policy()))
        except Exception:
            # A sink that throws must not kill the transport's loop thread.
            _log.warning("a subscription request could not be queued")

    def subscription_policy(self) -> str:
        """The policy actually in force, as the transport applied it.

        A method rather than a property because the caller is Kotlin through
        `callAttr`, and every other value this controller exposes to it
        (`events_dropped`, `drain_events`) is one too.

        Read from the transport rather than from what was requested: an
        unrecognised policy falls back to ASK inside
        `SubscriptionPolicy.apply`, and a UI that rendered the requested value
        would promise the user a choice the client is not giving them. Before
        a transport exists, the default it would apply (ASK, P4).
        """
        from .transport import SubscriptionPolicy

        transport = self._transport
        if transport is None:
            return SubscriptionPolicy.ASK
        return getattr(transport, "subscription_policy",
                       SubscriptionPolicy.ASK)

    def retire(self) -> None:
        """Kotlin is replacing this controller with a new one (each connect
        attempt builds one). From now on nothing this controller's transport
        reports may touch the app: a late "disconnected" from the old stream must
        not clear the new connection's rooms and presence. A transport that is no
        longer connected is also closed here, so its I2P tunnel and client cannot
        linger beside the new one. A live one is left alone: retiring is not
        disconnecting.
        """
        self._retired = True
        transport = self._transport
        if transport is not None and not getattr(transport, "is_connected", False):
            self._release_transport(clear_app=False)

    def _on_transport_state(self, state: str, _server: str) -> None:
        """Translate a transport state into a stage, and never invent one."""
        if getattr(self, "_retired", False):
            _TRACE.record("controller", "stale_state_ignored", "info", state=state)
            return
        if state == "banned":
            # A server admin banned this account (transport.BANNED_CODE).
            # Never reconnected: it would only be refused again.
            from .transport import BANNED_CODE
            text = getattr(self._transport, "banned_text", "") or "This account is banned."
            try:
                self._app.note_presence_lost()
            except Exception:
                _log.warning("could not clear presence on a transport drop")
            forget = getattr(self._app, "forget_rooms", None)
            if forget is not None:
                forget()
            self._fail(BANNED_CODE, text)
            return
        if state == "restricted":
            # The administrator ended the stream: signed out, account
            # removed, or maintenance (restrictions.py). Reported with its
            # code; whether to try again is the code's (ConnectProblem):
            # maintenance is retried with the usual backoff, the others wait
            # for the person.
            closed = getattr(self._transport, "closed_by_admin", None) or ()
            code, text = (tuple(closed) + ("", ""))[:2]
            try:
                self._app.note_presence_lost()
            except Exception:
                _log.warning("could not clear presence on a transport drop")
            forget = getattr(self._app, "forget_rooms", None)
            if forget is not None:
                forget()
            self._fail(code or "server_closed_connection",
                       text or "The server's administrator ended the connection.")
            return
        if state == "replaced":
            # Another sign-in of this account took the server's only slot
            # (transport.REPLACED_TEXT). A failure the user must act on, not
            # a drop to reconnect from: reconnecting would push them out.
            from .transport import REPLACED_CODE, REPLACED_TEXT
            try:
                self._app.note_presence_lost()
            except Exception:
                _log.warning("could not clear presence on a transport drop")
            forget = getattr(self._app, "forget_rooms", None)
            if forget is not None:
                forget()
            self._fail(REPLACED_CODE, REPLACED_TEXT)
            return
        stage = self._TRANSPORT_STAGE.get(state, state)
        if stage not in self.STAGES:
            # A transport state this controller has no stage for. Dropping it
            # is right -- rendering an undeclared stage is what put the string
            # "disconnected" on a screen whose labels did not cover it -- but
            # it is worth a line, because it means the two have drifted.
            _log.info("ignoring an unmapped transport state")
            return
        # A drop after we were up is not a stage on the way to connecting, so
        # the connected flag has to go with it or `status` keeps saying yes.
        #
        # And everything we knew about who was AVAILABLE goes with it too.
        # That knowledge was learned over a stream the server is no longer
        # updating us on, so keeping it means showing a contact as online who
        # may have left an hour ago. `forget_all` returns every peer to
        # UNKNOWN, which is the honest answer until the next stanza.
        if stage in ("failed", "idle") or state == "disconnected":
            try:
                self._app.note_presence_lost()
            except Exception:
                _log.warning("could not clear presence on a transport drop")
            # Room membership is a property of the stream too: after a drop we
            # are in no room until we join again, and text typed into one
            # must not be routed as though we were.
            forget = getattr(self._app, "forget_rooms", None)
            if forget is not None:
                forget()
        self._enter(stage)

    def _enter(self, stage: str) -> None:
        # Recorded BEFORE the callback, and before anything can fail. The
        # sequence of stages is the single most useful thing in a diagnostic
        # export: "it reached authenticating and stopped" and "it never got
        # past building_tunnels" have completely different remedies.
        _TRACE.transition("controller", self._stage, stage,
                          server=self._profile.effective_server)
        self._stage = stage
        if self._on_state is None:
            return
        try:
            self._on_state(stage, self._profile.effective_server)
        except Exception:
            pass

    def _fail(self, code: str, detail: str) -> Dict[str, Any]:
        # `detail` is written by this controller for a person to read -- never
        # engine exception text -- so it is safe to record as-is. `code` is
        # the stable machine-readable half.
        _TRACE.record("controller", "connect_failed", "error",
                      code=code, detail=detail, failed_at=self._stage)
        failed_at, self._stage = self._stage, "failed"
        self._enter("failed")
        self._last = {"ok": False, "stage": failed_at,
                      "code": code, "detail": detail}
        return dict(self._last)

    def _gate_route(self) -> "Optional[SamProbe]":
        """Decide the transport, record it, and check what that route needs.

        Returns None to go on, or a SamProbe-shaped refusal. THE ORDER IS
        THE FIX for the 07f.de report: the route is decided from the server
        name first, and only an I2P route ever enters `checking_router`. A
        clearnet server goes straight to DNS/TCP/TLS; a Tor route checks for
        Tor's SOCKS port instead; nothing falls back to another route.
        """
        try:
            route = self._profile.route
        except _route.RouteError as exc:
            _TRACE.record("transport", "route_refused", "warning", code=exc.code)
            return SamProbe(False, exc.code, exc.detail)
        _TRACE.record("transport", "selected", "info", route=route.kind,
                      resolver=route.resolver,
                      certificate="checked" if route.verify_certificate
                      else "not used (address authenticates)")
        self._probe_version = ""
        # N1: the route's rules bind the whole process from here, before any
        # socket -- sign-in, account creation and the server test alike all
        # pass this gate first. On I2P and Tor only loopback and the
        # configured bridge are reachable, and nothing is resolved.
        if route.kind == _route.TOR:
            bridge = (getattr(self._profile, "socks_host", "127.0.0.1"),
                      int(getattr(self._profile, "socks_port", 9050)))
        else:
            bridge = (self._profile.sam_host, int(self._profile.sam_port))
        try:
            _egress.enter(route.kind, bridge=bridge)
        except _egress.EgressRefused as exc:
            _TRACE.record("transport", "bridge_refused", "warning")
            return SamProbe(False, "bridge_not_local",
                            "%s. Use 127.0.0.1, or the IP address of the "
                            "machine running the bridge." % exc)
        if route.kind == _route.CLEARNET_TLS:
            # No local component to check: DNS, TCP and TLS are the attempt.
            # The prober is NOT called (a test pins this).
            return None
        if route.kind == _route.I2P_SAM:
            self._enter("checking_router")
        else:
            self._enter("checking_tor")
        probe = self._traced_probe()
        self._probe_version = getattr(probe, "version", "")
        if not probe.reachable:
            return probe
        return None

    def connect(self, password: str) -> Dict[str, Any]:
        """Bring the connection up. Returns a result dict, never raises.

        A dict rather than an exception because every caller is Kotlin, and an
        exception crossing Chaquopy arrives as a PyException whose message is
        the only thing that survives -- which is exactly the failure mode that
        made the first handset report say nothing but "PyException".
        """
        # One attempt at a time. Two are easy to start by accident on Android
        # -- rotate the screen during a tunnel build and the recreated screen
        # presses Connect again -- and two would each build their own tunnel,
        # each set `app._transport`, and the loser would leave a live worker
        # thread and an I2P lease behind with nothing holding a reference.
        with self._connect_lock:
            if self._wiped:
                return {"ok": False, "stage": self._stage, "code": "wiped",
                        "detail": "This session was wiped. Restart the app."}
            if self._connecting:
                return {"ok": False, "stage": self._stage,
                        "code": "already_connecting",
                        "detail": "A connection attempt is already running."}
            if self._transport is not None and getattr(
                    self._transport, "is_connected", False):
                return {"ok": True, "stage": "connected", "code": "ok",
                        "detail": "Already connected."}
            self._connecting = True
        try:
            return self._connect(password)
        finally:
            with self._connect_lock:
                self._connecting = False

    def _connect(self, password: str) -> Dict[str, Any]:
        self._password_present = bool(password)
        if self._refused is not None:
            return self._fail(*self._refused)
        refused = self._gate_route()
        if refused is not None:
            return self._fail(refused.code, refused.detail)

        # THE PREVIOUS ONE GOES FIRST. `self._transport` was assigned over the
        # top of whatever was there, and the only thing that reaches this line
        # holding a transport is a RECONNECT -- `connect` short-circuits while
        # one is connected, so anything still here is a stream that has ended.
        # Dropping the reference is not enough: `close` is what joins the
        # worker thread, and `_release_transport` says so ("a
        # disconnected-but-open transport is exactly the shape that leaked a
        # loop thread per attempt"). It did. Measured across four
        # death-and-reconnect cycles, which on a handset is four walks out of
        # coverage:
        #
        #     after cycle 1: leaked transport worker threads = 1
        #     after cycle 2: leaked transport worker threads = 2
        #     after cycle 3: leaked transport worker threads = 3
        #     after cycle 4: leaked transport worker threads = 4
        #
        # Harmless when there is nothing to release, which is every first
        # connect.
        self._release_transport()
        try:
            factory = self._transport_factory or _default_transport_factory()
            self._transport = factory(
                self._profile, password,
                on_payload=self._app.receive_message,
                on_state=self._on_transport_state,
                # Presence was never wired, so `OtrApp._presence` stayed
                # empty and every contact rendered "offline" no matter what
                # the server said. The transport has always emitted these;
                # nobody was listening.
                on_presence=self._app.note_presence,
                on_subscription_request=self._on_subscription_request,
            )
        except Exception as exc:
            return self._fail("transport_failed", type(exc).__name__)
        try:
            # A secure group's room is made persistent (see the transport),
            # and its destruction by the owner ends the group here too.
            self._transport.persist_room = self._is_group_room
            self._transport.room_destroyed = self._on_room_destroyed
            self._transport.room_not_persistent = self._on_room_not_persistent
        except Exception:
            pass
        try:
            # Group calls open their own I2P datagram session on this bridge.
            self._app.sam_endpoint = (self._profile.sam_host, int(self._profile.sam_port))
        except Exception:
            pass

        # The transport is what OtrApp sends through. Set before connecting so
        # a stanza arriving during session_start has somewhere to go.
        self._app._transport = self._transport
        # Room messages by a setter rather than the factory call, so a
        # transport without rooms (and every test double) needs no change.
        bounced = getattr(self._transport, "set_room_rejected_handler", None)
        rejected = getattr(self._app, "note_room_rejected", None)
        if bounced is not None and rejected is not None:
            bounced(rejected)
        # Restrictions on this account (muted, no files) and announcements
        # from the server's administrator (android_bridge/restrictions.py).
        for setter, handler in (("set_restriction_handler", "note_restricted"),
                                ("set_announcement_handler", "note_announcement"),
                                ("set_account_restrictions_handler",
                                 "note_account_restrictions"),
                                # While a call is up the keepalive checks the
                                # stream sooner (transport.CALL_*).
                                ("set_in_call", "call_up")):
            attach_to = getattr(self._transport, setter, None)
            target = getattr(self._app, handler, None)
            if attach_to is not None and target is not None:
                attach_to(target)
        attach = getattr(self._transport, "set_room_handler", None)
        receive = getattr(self._app, "receive_room_message", None)
        if attach is not None and receive is not None:
            attach(receive)
        # OTRv4Plus capability, per resource: the transport learns it from
        # presence and disco#info and tells the app, which tells the UI.
        caps = getattr(self._transport, "set_capability_handler", None)
        note = getattr(self._app, "note_capability", None)
        if caps is not None and note is not None:
            caps(note)
        # Carbons, the archive, receipts, read markers and typing
        # (android_bridge.sync), and the user's choices about the last two,
        # which outlive any one transport.
        sync = getattr(self._transport, "set_sync_handler", None)
        on_sync = getattr(self._app, "on_sync", None)
        if sync is not None and on_sync is not None:
            def handle(kind, **fields):
                if kind == "account":
                    # Bookmarks are in: join the rooms they say to.
                    self._join_bookmarked_rooms()
                    return
                on_sync(kind, **fields)
            sync(handle)
        lost = getattr(self._transport, "set_room_lost_handler", None)
        if lost is not None:
            lost(self._on_room_lost)
        privacy = getattr(self._app, "privacy", None)
        apply = getattr(self._transport, "set_privacy", None)
        if privacy is not None and apply is not None:
            try:
                p = privacy()
                apply(p["chat_states"], p["read_markers"])
            except Exception:
                pass
        self._enter("connecting")
        try:
            self._transport.connect()
        except Exception as exc:
            code = getattr(exc, "code", "connect_failed")
            detail = getattr(exc, "detail", "") or type(exc).__name__
            # A failed attempt keeps nothing. The transport has already given
            # back its tunnel and stopped slixmpp retrying; dropping the
            # reference here means the next Connect builds a fresh one rather
            # than finding a half-dead object and believing it usable.
            self._release_transport()
            if code == "cancelled":
                # Not a failure. Somebody pressed Back, and reporting it in red
                # next to "could not connect" teaches people to ignore the red.
                self._enter("cancelled")
                self._last = {"ok": False, "stage": "cancelled",
                              "code": "cancelled",
                              "detail": "The connection attempt was stopped."}
                return dict(self._last)
            return self._fail(code, detail)

        self._enter("connected")
        # Secure groups for this account: the sealed MLS state reopened, or a
        # new identity for it. A build without group encryption says so.
        opener = getattr(self._app, "open_groups", None)
        if opener is not None:
            try:
                opener(self._profile.jid)
            except Exception:
                _TRACE.record("groups", "open_failed", "warning")
        # The OTRv4Plus Welcome room, joined in the background after every
        # successful sign-in (each connect builds a fresh transport, so a
        # reconnect rejoins). Discovery only: see android_bridge.welcome.
        hook = getattr(self._transport, "set_welcome_handler", None)
        joined = getattr(self._app, "note_room_joined", None)
        if hook is not None and joined is not None:
            hook(joined)
        # Every room, not only Welcome: the transport registers a room with
        # the app the moment its join succeeds, before delivering anything
        # the room sent on arrival (see XmppTransport._begin_join).
        any_room = getattr(self._transport, "set_room_joined_handler", None)
        if any_room is not None and joined is not None:
            any_room(joined)
        start = getattr(self._transport, "start_welcome", None)
        if start is not None:
            try:
                start(self._profile.jid.split("@", 1)[0])
            except Exception:
                _TRACE.record("welcome", "start_failed", "warning")
        self._rejoin_secure_rooms()
        # The call path, built now and kept while signed in (the phone turns
        # green without any chat being open). In the background: binding
        # voice and building a tunnel must not hold up the sign-in.
        keep = getattr(self._app, "keep_call_path_ready", None)
        if keep is not None:
            threading.Thread(target=keep, name="call-path-hold", daemon=True).start()
        # U1: authenticated now, and only now: the device's fingerprint may
        # be shown from this point until sign-out.
        signed_in = getattr(self._app, "note_signed_in", None)
        if signed_in is not None:
            signed_in(self._profile.jid.split("/", 1)[0])
        self._last = {"ok": True, "stage": "connected", "code": "ok",
                      "detail": "Connected to %s as %s"
                                % (self._profile.effective_server,
                                   self._profile.jid),
                      "sam_version": getattr(self, "_probe_version", ""),
                      "route": _route_summary(self._profile)}
        return dict(self._last)

    def register(self, password: str) -> Dict[str, Any]:
        """Create the account this controller is configured for.

        Returns the same shape `connect` does -- `ok`, `stage`, `code`,
        `detail` -- and never raises, for the same reason: every caller is
        Kotlin, and an exception crossing Chaquopy arrives as a PyException
        whose message is the only thing that survives.

        WHAT IT DOES NOT DO IS SIGN IN. Registration and authentication are
        two things and a user who has just created an account may well want to
        check what they typed before using it; more importantly, folding them
        together would mean a registration that succeeded and a login that
        failed had one outcome between them, and the user could not tell which
        half went wrong. The UI calls `connect` next.

        `code` is from `otrv4plus_registration`, not from the transport. The
        Register screen renders those, and the two vocabularies are kept apart
        deliberately -- see `XmppTransport.register_account`.
        """
        with self._connect_lock:
            if self._wiped:
                return {"ok": False, "stage": self._stage, "code": "wiped",
                        "detail": "This session was wiped. Restart the app."}
            if self._connecting:
                return {"ok": False, "stage": self._stage,
                        "code": "already_connecting",
                        "detail": "Something else is already running."}
            self._connecting = True
        try:
            return self._register(password)
        except Exception as exc:
            # Documented never to raise, and now it cannot: anything left
            # crossed into Kotlin as a bare "PyException", the whole of the
            # handset report. The type is traced; its text never leaves.
            _TRACE.record("registration", "raised", "error", error=type(exc).__name__)
            code, detail = _registration.classify(exc)
            self._enter("failed")
            self._last = {"ok": False, "stage": "failed", "code": code, "detail": detail}
            return dict(self._last)
        finally:
            with self._connect_lock:
                self._connecting = False

    def submit_captcha(self, answer: str) -> Dict[str, Any]:
        """Answer the CAPTCHA a previous `register` reported, on the stream it
        held open. Returns the same shape `register` does, and never raises.

        A protocol error if no CAPTCHA is waiting (nothing to answer, or it was
        already answered or cancelled). On success the account exists and the
        same stale-trust cleanup `register` does runs; either way the held
        stream is torn down before returning -- there is still no live session,
        and the UI calls `connect` next.
        """
        with self._connect_lock:
            if self._wiped:
                return {"ok": False, "stage": self._stage, "code": "wiped",
                        "detail": "This session was wiped. Restart the app."}
            transport = self._captcha_transport
            if transport is None:
                return {"ok": False, "stage": self._stage,
                        "code": "registration_protocol_error",
                        "detail": _registration.describe(
                            "registration_protocol_error")}
            if self._connecting:
                return {"ok": False, "stage": self._stage,
                        "code": "already_connecting",
                        "detail": "Something else is already running."}
            self._connecting = True
            self._captcha_transport = None
            # Reachable by cancel()/wipe() for the whole blocking submit.
            self._captcha_submit_transport = transport
        try:
            _TRACE.record("registration", "captcha_submitting", "info")
            try:
                code, detail = transport.submit_captcha_answer(answer)
            except Exception as exc:
                code, detail = _registration.classify(exc)
            finally:
                with self._connect_lock:
                    self._captcha_submit_transport = None
                try:
                    transport.close()
                except Exception:
                    _log.warning(
                        "the registration transport did not close cleanly")
            ok = code == _registration.OK
            notice = self._after_account_created() if ok else ""
            self._enter("registered" if ok else "failed")
            self._last = {"ok": ok,
                          "stage": "registered" if ok else "failed",
                          "code": code, "detail": detail}
            if notice:
                self._last["notice"] = notice
            _TRACE.record("registration", "captcha_finished",
                          "info" if ok else "warn", code=code)
            return dict(self._last)
        except Exception as exc:
            _TRACE.record("registration", "captcha_raised", "error",
                          error=type(exc).__name__)
            code, detail = _registration.classify(exc)
            self._enter("failed")
            self._last = {"ok": False, "stage": "failed",
                          "code": code, "detail": detail}
            return dict(self._last)
        finally:
            with self._connect_lock:
                self._connecting = False

    def _after_account_created(self) -> str:
        """After the server's yes to Create account, and only then: contact
        keys saved under this username belong to an earlier account (the
        name was free) and are discarded, so the sign-in that follows is not
        stopped by them. Returns the notice for the person, or ""."""
        jid = self._profile.jid
        discard = getattr(self._app, "discard_stale_account_trust", None)
        if discard is None or not jid:
            return ""
        try:
            if not discard(jid):
                return ""
        except Exception as exc:
            _TRACE.record("registration", "stale_trust_not_discarded", "warning",
                          error=type(exc).__name__)
            return ""
        if self._refused is not None and self._refused[0] == "trust_unavailable":
            bind = getattr(self._app, "bind_identity_account", None)
            try:
                if bind is not None:
                    bind(jid)
                self._refused = None
            except Exception as exc:
                code = getattr(exc, "code", None) or "identity_unavailable"
                self._refused = (code, _BIND_REFUSALS.get(code, self._refused[1]))
        return STALE_TRUST_NOTICE

    def _register(self, password: str) -> Dict[str, Any]:
        self._password_present = bool(password)
        _TRACE.record("registration", "started", "info")
        # A previous attempt that stopped at a CAPTCHA and was never answered
        # (the user went back and started over): drop its held stream before
        # opening another, so an abandoned challenge cannot leave a socket up.
        stale, self._captcha_transport = self._captcha_transport, None
        if stale is not None:
            try:
                stale.close()
            except Exception:
                _log.warning("a stale CAPTCHA transport did not close cleanly")
        if self._refused is not None:
            # NOT refused here (owner's handset, 2026-10-27: Create account
            # stopped by "saved contact keys would not open"). Registration
            # is a username and a password to the server: it sends nothing
            # signed or checked with the account's OTR identity or contact
            # pins. The refusal stands for sign-in (`_connect`), where they
            # are used, and is answered there.
            _TRACE.record("registration", "bind_refusal_not_needed", "info",
                          code=self._refused[0])
        refused = self._gate_route()
        if refused is not None:
            # The same first gate `connect` has: a route that cannot be used
            # is said in milliseconds, not after the registration timeout.
            self._enter("failed")
            # A route the name cannot take keeps its own code and sentence;
            # Tor missing keeps its own; any other probe failure is the
            # registration table's "network".
            if refused.code in _route.ROUTE_CODES:
                code, detail = refused.code, refused.detail
            elif refused.code == "tor_unavailable":
                code, detail = "tor_unavailable", _registration.describe(
                    "tor_unavailable")
            else:
                code, detail = "network", _registration.describe("network")
            self._last = {"ok": False, "stage": "failed", "code": code,
                          "detail": detail}
            return dict(self._last)

        transport = None
        try:
            factory = self._transport_factory or _default_transport_factory()
            # Built with no callbacks worth wiring: nothing arrives over a
            # registration stream, and handing it `receive_message` would give
            # a pre-authentication stanza a route into the engine.
            transport = factory(self._profile, password,
                                on_payload=lambda *a: None,
                                on_state=self._on_transport_state)
        except Exception:
            self._enter("failed")
            return {"ok": False, "stage": "failed", "code": "unknown",
                    "detail": _registration.describe("unknown")}

        self._enter("connecting")
        try:
            code, detail = transport.register_account()
        except Exception as exc:
            # `register_account` is documented not to raise. This is here
            # because "documented not to" is not the same as "cannot", and the
            # alternative on a handset is a PyException with a stanza in it.
            code, detail = _registration.classify(exc)
            try:
                transport.close()
            except Exception:
                _log.warning("the registration transport did not close cleanly")
            self._enter("failed")
            self._last = {"ok": False, "stage": "failed",
                          "code": code, "detail": detail}
            return dict(self._last)

        if code == "captcha_required":
            # The server wants a CAPTCHA the app can show. The stream stays up
            # (the challenge is bound to it); the transport is held, NOT closed,
            # until `submit_captcha` answers it. The result carries the inline
            # image for the Register screen -- never a URL to fetch.
            self._captcha_transport = transport
            self._enter("captcha")
            card = {}
            try:
                card = transport.pending_captcha() or {}
            except Exception:
                card = {}
            self._last = {"ok": False, "stage": "captcha",
                          "code": code, "detail": detail,
                          "captcha": card}
            _TRACE.record("registration", "captcha_prompt", "info")
            return dict(self._last)

        # Terminal already (success or failure): nothing to keep open.
        # NOT `_release_transport`: that one clears `self._transport` and
        # `app._transport`, and this object was never installed in either.
        # Calling it would tear down a live session belonging to somebody
        # who happened to be connected while this ran.
        try:
            transport.close()
        except Exception:
            _log.warning("the registration transport did not close cleanly")

        ok = code == _registration.OK
        notice = self._after_account_created() if ok else ""
        self._enter("registered" if ok else "failed")
        self._last = {"ok": ok,
                      "stage": "registered" if ok else "failed",
                      "code": code, "detail": detail}
        if notice:
            self._last["notice"] = notice
        _TRACE.record("registration", "finished", "info" if ok else "warn",
                      code=code)
        return dict(self._last)

    def destination_change(self) -> Dict[str, Any]:
        """X1: the refused destination change for this profile's server, for
        the warning -- {} when there is none. Public values only: the name
        and two .b32.i2p hashes."""
        try:
            route = self._profile.route
        except _route.RouteError:
            return {}
        if route.kind != _route.I2P_SAM or route.self_authenticating:
            return {}
        from . import server_pins as _pins
        store = _pins.default_store()
        reason = (None if _address.shipped_server_address(route.host)
                  else store.unreadable())
        if reason is not None:
            # The pins file will not open: the same warning, naming the file,
            # with nothing to approve -- approving would rewrite it.
            return {"server": route.host, "trusted": "", "seen": "",
                    "unreadable": store.path or "", "reason": reason}
        change = store.last_change(route.host)
        if not change:
            return {}
        return {"server": route.host, "trusted": change[0], "seen": change[1]}

    def approve_server_destination(self, b32: str) -> Dict[str, Any]:
        """X1: the user explicitly trusts `b32` as this I2P server's new
        destination, after being shown both. Only that exact destination is
        approved, only for this server name, and it becomes the pin only
        when the next attempt to it succeeds. Nothing connects here."""
        try:
            route = self._profile.route
        except _route.RouteError as exc:
            return {"ok": False, "code": exc.code, "detail": exc.detail}
        if route.kind != _route.I2P_SAM or route.self_authenticating:
            return {"ok": False, "code": "not_applicable",
                    "detail": "Only a human-readable .i2p server name is pinned."}
        from . import server_pins as _pins
        try:
            _pins.default_store().approve(route.host, b32)
        except ValueError as exc:
            return {"ok": False, "code": "bad_destination", "detail": str(exc)}
        _TRACE.record("i2p", "destination_approved_by_user", "warning")
        return {"ok": True, "code": "ok",
                "detail": "The new destination will be trusted if the next "
                          "connection to it succeeds."}

    def cancel(self) -> Dict[str, Any]:
        """Stop an attempt that is still running.

        Separate from `disconnect` because they mean different things to a
        user: one stops something that has not happened yet, the other ends
        something that has. Rolled together, a Cancel button would also have
        to be a Disconnect button, and pressing it during a tunnel build would
        be indistinguishable from pressing it while connected.

        Returns immediately. The blocked `connect` call on the other thread is
        what actually unwinds, and it reports `cancelled` when it does.

        Reaches a registration in progress too: a CAPTCHA whose answer is being
        submitted (`_captcha_submit_transport`) or one still waiting to be
        answered (`_captcha_transport`) lives apart from `_transport`, and
        without this a stuck CAPTCHA submit could not be stopped.
        """
        transport = (self._transport or self._captcha_submit_transport
                     or self._captcha_transport)
        if transport is None:
            return {"ok": True, "code": "not_connecting",
                    "detail": "Nothing to cancel."}
        # A waiting (un-submitted) CAPTCHA has no blocking caller to unwind;
        # drop the held stream so nothing is left open.
        if transport is self._captcha_transport:
            self._captcha_transport = None
        try:
            transport.cancel()
            if transport is not self._transport:
                try:
                    transport.close()
                except Exception:
                    pass
        except Exception as exc:
            return {"ok": False, "code": "cancel_failed",
                    "detail": type(exc).__name__}
        return {"ok": True, "code": "ok",
                "detail": "Stopping the connection attempt."}

    def wipe_crypto(self) -> Dict[str, Any]:
        """Wipe & Exit stage B: refuse further connects, then destroy every
        secret in Rust (`OtrApp.wipe_crypto`). Local and fast; `wipe` does
        the rest. Idempotent; never raises."""
        with self._connect_lock:
            self._wiped = True
        try:
            report = dict(self._app.wipe_crypto())
        except Exception as exc:
            report = {"errors": ["app:%s" % type(exc).__name__]}
        report["ok"] = not report.get("errors")
        return report

    def delete_server_account(self, timeout: Optional[float] = None) -> str:
        """See `OtrApp.delete_server_account` (Wipe & Exit, opt-in)."""
        try:
            return self._app.delete_server_account(timeout)
        except Exception:
            return "unconfirmed"

    def wipe(self, delete_account: bool = False) -> Dict[str, Any]:
        """Wipe & Exit: stop any attempt, destroy everything, never reconnect.

        DISTINCT FROM `disconnect`, which ends a connection and leaves the
        account, the sessions' long-term state and this controller usable.
        This refuses first (`_wiped`, checked by `connect` and `register`
        under the same lock that serialises them), stops an in-flight attempt
        so the teardown is not waiting behind a tunnel build, hands the
        transport to `OtrApp.wipe` -- which destroys every secret on the
        loop thread and then closes it -- and drops the event queue, so
        nothing buffered about the old sessions can be drained afterwards.

        Idempotent. Returns `OtrApp.wipe`'s report plus `ok`.
        """
        with self._connect_lock:
            self._wiped = True
        # A registration/CAPTCHA in progress lives apart from `_transport`;
        # stop and close it too, or Wipe & Exit would wait behind it.
        for held in (self._captcha_submit_transport, self._captcha_transport):
            if held is not None:
                try:
                    held.cancel()
                except Exception:
                    pass
                try:
                    held.close()
                except Exception:
                    pass
        self._captcha_submit_transport = None
        self._captcha_transport = None
        transport = self._transport
        if transport is not None:
            try:
                transport.cancel()
            except Exception:
                pass
        # The app closes it: it must run the engine wipe on this transport's
        # loop thread BEFORE the loop goes.
        self._transport = None
        try:
            report = dict(self._app.wipe(delete_account=bool(delete_account)))
        except Exception as exc:
            report = {"errors": ["app:%s" % type(exc).__name__]}
        if transport is not None:
            # Idempotent: already closed by the app if it held this one.
            try:
                transport.close()
            except Exception:
                pass
        try:
            self._events.drain(0)
        except Exception:
            pass
        self._password_present = False
        self._enter("idle")
        report["ok"] = not report.get("errors")
        return report

    def disconnect(self) -> Dict[str, Any]:
        """Tear down. Best effort, and always ends at a known state."""
        # U1: no authenticated session from here; the fingerprint is withheld
        # until the next login succeeds (note_signed_in).
        signed_out = getattr(self._app, "note_signed_out", None)
        if signed_out is not None:
            signed_out()
        self._release_transport()
        _drop_held_sam()
        self._enter("idle")
        self._last = {"ok": True, "stage": "idle", "code": "ok",
                      "detail": "Disconnected."}
        return dict(self._last)

    def _release_transport(self, clear_app: bool = True) -> None:
        """Close the transport and forget it. Never raises.

        `close` rather than `disconnect`: the worker thread and the SAM tunnel
        belong to the transport object, and a transport we are dropping the
        last reference to must not leave either behind. A disconnected-but-open
        transport is exactly the shape that leaked a loop thread per attempt.
        """
        transport, self._transport = self._transport, None
        # The call path goes with the connection it was built for -- unless
        # this is a retired controller's leftover: the new connection holds
        # the call path now (it is shared, one per process).
        if clear_app:
            try:
                import otrv4plus_warmpath
                otrv4plus_warmpath.WARM.close()
            except Exception:
                pass
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        if clear_app and getattr(self._app, "_transport", None) is transport:
            try:
                self._app._transport = None
            except Exception:
                pass

    def drain_events(self, limit: int = 0) -> List[Dict[str, Any]]:
        """Hand the UI everything that has happened since it last asked.

        Pull rather than push: these are emitted on the transport's loop
        thread, and a callback into Kotlin from there would put a
        thread-marshalling obligation on every screen that ever handles one.

        CALL STATE IS POLLED HERE, just before the drain, because
        `otrv4plus_voice.VoiceCallManager` publishes no state callback -- it
        moves a session through a validated transition table and tells
        nobody. Reading it on this tick means one observer, feeding the one
        queue the UI already drains; a timer of its own would be a second
        thing to start, stop and leak.

        Before the drain rather than after, so a transition noticed on this
        tick is delivered on this tick rather than waiting for the next.
        """
        try:
            self._app.poll_calls()
        except Exception:
            # A call-state read must not be able to cost the UI its messages.
            _TRACE.record("voice", "poll_failed", "warning")
        try:
            # Waiting invitations and lines: a lost handshake is started again.
            self._app.retry_stalled_handshakes()
        except Exception:
            _TRACE.record("otr", "retry_failed", "warning")
        try:
            # Closing messages (L1) the server has not confirmed: again.
            self._app.resend_unconfirmed_closings()
        except Exception:
            _TRACE.record("otr", "closing_retry_failed", "warning")
        return self._events.drain(limit)

    def add_contact(self, jid: str, name: str = "") -> Dict[str, Any]:
        """Roster operations, forwarded to the transport.

        On the controller rather than reached through it, so Kotlin keeps
        talking to one object. A result dict rather than an exception, for the
        same reason `connect` returns one: a PyException crossing Chaquopy
        arrives with its message as the only survivor.
        """
        return self._roster_call("add_contact", jid, name)

    def remove_contact(self, jid: str) -> Dict[str, Any]:
        """Remove the roster entry, and stop showing what it entitled us to.

        The forget happens HERE rather than in the UI so it cannot be
        forgotten by a screen: every route to a removal goes through this
        method. Only on a confirmed `ok` -- a refused removal has changed
        nothing, and discarding the peer's presence because the request failed
        would make the contact list wrong in the other direction.

        See `OtrApp.forget_peer_state` for what is deliberately kept: the
        session, the pinned fingerprint and the history, none of which came
        from the subscription.
        """
        result = self._roster_call("remove_contact", jid)
        if result.get("ok"):
            try:
                self._app.forget_peer_state(jid)
            except Exception:
                # Best effort. A roster entry that is gone stays gone; failing
                # to tidy the presence behind it must not turn a successful
                # removal into a reported failure.
                _TRACE.record("roster", "forget_peer_failed", "warning",
                              jid=jid)
        return result

    def answer_subscription(self, jid: str, approve: bool) -> Dict[str, Any]:
        return self._roster_call("answer_subscription", jid, approve)

    # -- discovery and rooms --------------------------------------------------

    def discover_services(self) -> Dict[str, Any]:
        """What the server hosts. The MUC service is what this is for.

        It is conventionally `conference.<domain>` and conventionally is not,
        and guessing wrong costs an I2P round trip to discover.
        """
        return self._muc_call("discover_services")


    # -- blocking (XEP-0191) and spam reports (XEP-0377) -----------------------

    def block_contact(self, jid: str, report: str = "") -> Dict[str, Any]:
        """Block [jid] on the server, on every device; [report] "spam" or
        "abuse" also tells the server's operator why."""
        return self._muc_call("block_contact", str(jid).strip().lower(),
                              report if report in ("spam", "abuse") else "")

    def unblock_contact(self, jid: str) -> Dict[str, Any]:
        return self._muc_call("unblock_contact", str(jid).strip().lower())

    def blocked_contacts(self) -> Dict[str, Any]:
        transport = self._transport
        listing = getattr(transport, "blocked_contacts", None)
        supported = getattr(transport, "blocking_supported", lambda: False)
        if listing is None:
            return {"ok": False, "code": "network", "value": [], "supported": False}
        return {"ok": True, "code": "ok", "value": list(listing()),
                "supported": bool(supported())}

    def room_occupants(self, room: str) -> Dict[str, Any]:
        """Who is in [room], as `{nick, role, affiliation}` rows."""
        return self._muc_call("room_occupants", room)


    def welcome_directory(self) -> Dict[str, Any]:
        """The Welcome room's state and discoverable people. Local state
        only: no network, so no `_muc_call`."""
        transport = self._transport
        view = getattr(transport, "welcome_view", None)
        if transport is None or view is None:
            return {"state": "not_connected", "room": "", "detail": "",
                    "anonymity": "unknown", "public": False,
                    "persistent": False, "people": [], "hidden": 0}
        try:
            return view()
        except Exception:
            return {"state": "failed", "room": "", "detail": "unexpected_error",
                    "anonymity": "unknown", "public": False,
                    "persistent": False, "people": [], "hidden": 0}

    def create_welcome_room(self) -> Dict[str, Any]:
        """Create the OTRv4Plus Welcome room. See XmppTransport.create_welcome."""
        nick = self._profile.jid.split("@", 1)[0]
        return self._muc_call("create_welcome", nick)

    def discover_online_users(self) -> Dict[str, Any]:
        """Server-wide online users, when Prosody lets this account ask.
        See `XmppTransport.discover_online_users`: never guessed."""
        return self._muc_call("discover_online_users")

    def archive_support(self, jid: str = "") -> Dict[str, Any]:
        """What the server says about archiving [jid]'s history. See
        `XmppTransport.archive_support`: reported, never acted on."""
        return self._muc_call("archive_support", jid)

    def _noting_room(self, result: Dict[str, Any], room: str,
                     joined: bool) -> Dict[str, Any]:
        """Tell the app about membership, but only when the server agreed."""
        if result.get("ok"):
            name = "note_room_joined" if joined else "note_room_left"
            note = getattr(self._app, name, None)
            if note is not None:
                note(room)
        return result

    def room_standing(self, room: str, nick: str) -> Dict[str, Any]:
        return self._muc_call("room_standing", room, nick)

    def joined_rooms(self) -> Dict[str, Any]:
        return self._muc_call("joined_rooms")

    def moderate(self, op: str, account: str = "", days: int = 0,
                 reason: str = "") -> Dict[str, Any]:
        """Server admins only, and the SERVER enforces it: "status", "ban"
        (permanent; days must be 0), "unban" or "rooms" (every room, hidden ones
        too). See transport.moderation."""
        if op not in ("status", "ban", "unban", "rooms"):
            return {"ok": False, "code": "bad_request", "detail": "unknown operation",
                    "value": None}
        if op != "rooms":
            account = str(account).strip().lower()
            if "@" not in account or "/" in account or len(account) > 320:
                return {"ok": False, "code": "bad_request",
                        "detail": "Enter an account address.", "value": None}
        try:
            days = int(days)
        except (TypeError, ValueError):
            days = -1
        # Permanent only (owner, 2026-10-25); the server refuses days too.
        if op == "ban" and days != 0:
            return {"ok": False, "code": "bad_request",
                    "detail": "Only permanent bans are supported.", "value": None}
        result = self._muc_call("moderation", op, account, days, str(reason or ""))
        value = result.get("value") or {}
        if result.get("ok") and value.get("refused"):
            return {"ok": False, "code": "moderation_refused",
                    "detail": value.get("message") or "The server refused.", "value": value}
        if result.get("ok") and not value.get("available", True):
            return {"ok": False, "code": "moderation_unavailable",
                    "detail": value.get("message", ""), "value": value}
        return result

    def server_admin(self) -> Dict[str, Any]:
        """Whether we administer the server: Delete is then offered on every
        room (see transport.server_admin)."""
        return self._muc_call("server_admin")

    def owned_rooms(self) -> Dict[str, Any]:
        """Rooms (plain or a secure group's) we may delete: see transport."""
        return self._muc_call("owned_rooms")

    def other_sessions(self) -> Dict[str, Any]:
        """Other sessions of our own account: the UI warns while any exist
        (see transport.other_sessions)."""
        return self._muc_call("other_sessions")

    def end_other_sessions(self) -> Dict[str, Any]:
        """Sign out our account's other sessions; server admins only."""
        return self._muc_call("end_other_sessions")

    def change_password(self, current_password: str,
                        new_password: str) -> Dict[str, Any]:
        """Change the account's password on the server (transport.
        change_password). Neither password is traced or kept here."""
        transport = self._transport
        if transport is None or not getattr(transport, "is_connected", False):
            return {"ok": False, "code": "network",
                    "detail": "Connect first: the password is changed on the "
                              "server.", "value": None}
        try:
            code, detail, _ = transport.change_password(current_password,
                                                        new_password)
        except Exception:
            code, detail = "unknown", "The password was not changed."
        return {"ok": code == "ok", "code": code, "detail": detail,
                "value": None}

    def _muc_call(self, name: str, *args) -> Dict[str, Any]:
        """Run a room operation on the transport and flatten what it says.

        The transport answers `(code, detail, value)` and never raises; this
        turns that into the dict shape every other controller method returns,
        because Kotlin reads one shape.

        NOTHING IDENTIFYING IS TRACED. A room address and a nickname are as
        identifying as a JID -- more so, because a room says who somebody
        talks to in a group. Only the operation and its code go in; the
        aliasing in `trace` would label them anyway, and not recording them is
        one fewer thing depending on that.
        """
        transport = self._transport
        quiet = name in self._QUIET_POLLS
        if transport is None or (
                quiet and not bool(getattr(transport, "is_connected", True))):
            # The UI polls these every 10 s whatever the connection is doing;
            # with no stream there is nothing to ask, and a warning per poll
            # filled device reports while a router was starting or tunnels
            # were building. Not asked, and recorded once per change.
            if quiet:
                self._quiet_record(name, "not_connected", "warning",
                                   result="not_connected")
            else:
                _TRACE.record("muc", name, "warning", result="not_connected")
            return {"ok": False, "code": "network",
                    "detail": "Connect before using rooms.", "value": None}
        try:
            code, detail, value = getattr(transport, name)(*args)
        except Exception as exc:
            # The transport is documented not to raise. This is here because
            # "documented not to" is not "cannot", and the alternative on a
            # handset is a PyException carrying the room and the nickname.
            code, detail = _muc.classify(exc)
            value = None
            _TRACE.record("muc", name, "error", code=code)
        else:
            if quiet and code == "ok":
                # Polled every 10 s by the UI: recorded only when the answer
                # changes, so the diagnostic log is not filled with it. The
                # admin answer itself is recorded -- a yes/no, nothing
                # identifying.
                summary = (bool(value) if name == "server_admin"
                           else len(value or ()))
                if name == "server_admin":
                    self._quiet_record(name, ("ok", summary), "info",
                                       code=code, admin=summary)
                else:
                    self._quiet_record(name, ("ok", summary), "info",
                                       code=code, count=summary)
            elif quiet:
                # A failing poll is as repetitive as a working one: once per
                # change of code, not once per 10 s.
                self._quiet_record(name, code, "warning", code=code)
            else:
                _TRACE.record("muc", name, "info" if code == "ok" else "warning",
                              code=code)
        return {"ok": code == "ok", "code": code, "detail": detail,
                "value": value}

    #: Room calls the UI polls; traced only when their answer changes.
    _QUIET_POLLS = frozenset({"owned_rooms", "server_admin", "other_sessions"})

    def _quiet_record(self, name: str, key: Any, severity: str, **fields) -> None:
        """Trace a polled answer only when it differs from the last one."""
        last = self.__dict__.setdefault("_quiet_last", {})
        if last.get(name) != key:
            last[name] = key
            _TRACE.record("muc", name, severity, **fields)

    def _roster_call(self, name: str, *args) -> Dict[str, Any]:
        # Every roster operation is traced, because "Add Contact did nothing"
        # was a real report and the answer was three layers down: the call was
        # refused with `not_connected` and nobody ever saw the refusal.
        target = args[0] if args else ""
        transport = self._transport
        if transport is None:
            _TRACE.record("roster", name, "warning", jid=target,
                          result="not_connected")
            return {"ok": False, "code": "not_connected",
                    "detail": "Connect before changing the contact list."}
        try:
            getattr(transport, name)(*args)
        except Exception as exc:
            _TRACE.record_exception("roster", name, exc, jid=target)
            return {"ok": False,
                    "code": getattr(exc, "code", "roster_failed"),
                    "detail": getattr(exc, "detail", "")
                              or type(exc).__name__}
        _TRACE.record("roster", name, "info", jid=target, result="ok")
        return {"ok": True, "code": "ok", "detail": ""}

    def events_dropped(self) -> int:
        """How many events the bound discarded. A gap is worth saying."""
        return self._events.dropped()

    # -- the shareable error log ---------------------------------------------

    def note(self, component: str, event: str, severity: str = "info",
             detail: str = "", at: float = 0.0) -> None:
        """Record something Kotlin observed.

        Service lifecycle, Activity bind/unbind and recreation, phase changes:
        facts only the Android half knows, which belong in the same timeline
        as the connection's own. One log, one ordering -- two would have to be
        merged by eye, and the whole value here is the sequence.

        `detail` goes through the same per-field redaction as everything else,
        so a caller cannot widen what a report may contain by passing a string.

        `at` is the moment the event HAPPENED, as a Unix timestamp. Kotlin
        supplies it because these are written from a worker thread -- a
        blocking Chaquopy call on Android's main thread is an ANR -- and a
        timeline whose entries are stamped with the flush time rather than the
        event time is not a timeline.
        """
        _TRACE.record_at(at or None, str(component), str(event),
                         str(severity), detail=detail)

    def diagnostic_report(self, device=None, limit: int = 0) -> str:
        """The whole error log, as text, ready to be written to a file.

        `device` is what only Kotlin can read -- model, Android release, app
        version. Python is told them rather than guessing.

        Never raises: this is pressed precisely when things are broken.
        """
        from . import report as _report
        try:
            status = self.status()
        except Exception:
            status = {}
        try:
            from .diagnostics import collect
            environment = collect(include_selftest=False)
        except Exception:
            environment = None
        return _report.build(status=status, device=_as_dict(device),
                             environment=environment, limit=limit)

    def diagnostic_summary(self, device=None) -> str:
        """A short version for the clipboard. The file stays authoritative."""
        from . import report as _report
        try:
            status = self.status()
        except Exception:
            status = {}
        return _report.summary(status=status, device=_as_dict(device))

    def probe(self) -> Dict[str, Any]:
        """Just the router check, as a plain dict.

        Exposed as a method so the Kotlin side never reaches into `_profile`.
        A private attribute read across a language boundary is a coupling that
        breaks without a compiler noticing.
        """
        return self._traced_probe().as_dict()

    def _traced_probe(self) -> SamProbe:
        """Run the router check and put its outcome in the diagnostic report.

        Without this a report from a phone whose router check failed said
        "(no events recorded)", which is the one case where the outcome is all
        that matters. Only the stable code and the SAM version are traced: the
        detail sentence names the local host and port, and those stay out.
        """
        probe = self._prober(self._profile)
        try:
            kind = self._profile.route.kind
        except Exception:
            kind = "invalid"
        _TRACE.record("router", "probe",
                      "info" if probe.reachable else "warning",
                      route=kind, code=probe.code,
                      version=getattr(probe, "version", "") or "")
        return probe

    def test_server(self) -> Dict[str, Any]:
        """Reach the server and stop: DNS (SRV first on clearnet), TCP, TLS
        with the certificate verified, the XMPP stream, and registration
        discovery -- no sign-in and no account creation, and no password is
        involved (the transport's probe carries an empty one). Returns the
        probe's plain dict; never raises.

        This is what separates "the server was not reached" from "reached,
        but registration is refused / needs a CAPTCHA / not offered"."""
        refused = self._gate_route()
        if refused is not None:
            return {"ok": False, "code": refused.code, "detail": refused.detail,
                    "reached": [], "route": _route_summary(self._profile)}
        transport = None
        try:
            factory = self._transport_factory or _default_transport_factory()
            transport = factory(self._profile, "", on_payload=lambda *a: None)
            result = transport.probe_server()
        except Exception as exc:
            result = {"ok": False, "code": "probe_failed",
                      "detail": type(exc).__name__, "reached": []}
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
        result = {k: v for k, v in dict(result).items()
                  if isinstance(v, (str, bool, int, type(None), list))}
        result["reached"] = ",".join(result.get("reached") or [])
        _TRACE.record("controller", "server_tested", "info",
                      code=result.get("code", ""), reached=result["reached"])
        return result

    def inputs(self, password: Optional[str] = None) -> Dict[str, Any]:
        """What actually arrived from Kotlin, minus the password itself.

        A value that crosses a language boundary and then fails is two
        questions -- did the call fail, or did it get the wrong arguments --
        and without this they are indistinguishable from a handset. Every
        field here is one the connection depends on and none of them is
        secret.

        The password is reported as present or absent and nothing else. Not
        its length: a length is a real clue to an attacker who gets the
        report, and it answers no question a boolean does not.
        """
        return {
            "jid": self._profile.jid,
            "jid_localpart_present": bool(
                self._profile.jid and self._profile.jid.partition("@")[0]),
            "jid_domain": _address.jid_domain(self._profile.jid),
            "password_present": (self._password_present if password is None
                                 else password != ""),
            "server_configured": self._profile.server,
            "tunnel_target": self._profile.effective_server,
            "is_default_server": self._profile.is_default_server,
            "sam_host": self._profile.sam_host,
            "sam_port": self._profile.sam_port,
            "c2s_port": _c2s_port(),
            "route": _route_summary(self._profile),
            # STARTTLS on a normal c2s port at the far end of the tunnel;
            # direct TLS would be wrong and is explicitly turned off. Whether
            # the certificate is checked depends on whether the ADDRESS
            # already authenticates the endpoint -- see
            # transport.endpoint_authenticated_by. Reported from the transport
            # once it exists, so this states what was decided rather than what
            # was intended; the two differed, and that difference was the bug.
            "tls_mode": self._tls_mode(),
            "profile_errors": self._profile.errors(),
        }

    def inputs_text(self) -> str:
        """The propagation snapshot as one pasteable block.

        Rendered here rather than in Kotlin, for the same reason
        `diagnostics.as_text` is: a second renderer is a second place deciding
        what a report may contain, and it is the one that forgets the rule
        when a field is added.
        """
        got = self.inputs()
        lines = ["what reached the transport:"]
        for key in sorted(got):
            value = got[key]
            if isinstance(value, list):
                value = "; ".join(str(v) for v in value) or "(none)"
            lines.append("  %-22s %s" % (key, value))
        lines.append("  %-22s %s" % ("worker_alive", self._worker_alive()))
        return "\n".join(lines)

    def status(self) -> Dict[str, Any]:
        """Everything the screen renders, in one crossing of the boundary."""
        return {
            "stage": self._stage,
            "connected": bool(self._transport is not None
                              and getattr(self._transport, "is_connected",
                                          False)),
            "jid": self._profile.jid,
            "server": self._profile.effective_server,
            "is_default_server": self._profile.is_default_server,
            "sam": "%s:%d" % (self._profile.sam_host, self._profile.sam_port),
            "last": dict(self._last),
            "inputs": self.inputs(),
            "worker_alive": self._worker_alive(),
            "router_wait": self._router_wait(),
        }

    @staticmethod
    def _router_wait() -> Dict[str, int]:
        """While an attempt waits for a router too new to find the server:
        how long so far and the most it will wait (the Connect screen's
        countdown). Empty otherwise -- status() is plain data, never None."""
        try:
            from .transport import ROUTER_WAIT
            return ROUTER_WAIT.state() or {}
        except Exception:
            return {}

    def _tls_mode(self) -> str:
        """What the transport actually settled on, or what it would settle on.

        Asks the live transport when there is one. Before that, it computes
        the same rule, so the screen can say what is about to happen without
        pretending a decision has been taken.
        """
        transport = self._transport
        policy = getattr(transport, "tls_policy", None) if transport else None
        if policy and policy != "not yet decided":
            return "starttls, %s" % policy
        try:
            from .transport import endpoint_authenticated_by
            by = endpoint_authenticated_by(self._profile)
        except Exception:
            return "starttls"
        return ("starttls, certificate required" if by is None
                else "starttls, certificate checks off (endpoint "
                     "authenticated by %s)" % by)

    def _worker_alive(self) -> bool:
        """Whether the transport's event loop thread is still running.

        The transport deliberately does its work off the calling thread, so
        "nothing happened" has two very different causes: the work failed, or
        the thread that was supposed to do it is gone. A dead loop with a
        connected-looking status is the shape of a lifecycle bug, and it is
        invisible unless something asks.
        """
        transport = self._transport
        if transport is None:
            return False
        thread = getattr(transport, "_thread", None)
        return bool(thread is not None and thread.is_alive())


def _default_transport_factory():
    from .transport import XmppTransport
    return XmppTransport


def controller_for(app: Any, jid: str = "",
                   server: str = "", sam_host: str = "",
                   sam_port: int = 0) -> ConnectionController:
    """Build a controller around the shipped default, with overrides.

    The entry point Kotlin calls. Keeping it a plain function of plain
    arguments means the language boundary carries strings and ints, not an
    object graph -- a PyObject held across the boundary is a lifetime question
    nobody wants to answer twice.

    An empty `server` means "the JID's own domain" (`effective_server`), which
    the router resolves by name -- never the default server, which would
    send an account on another server to the wrong place. Empty SAM host and
    port mean the SAM defaults.
    """
    profile = ConnectionProfile(
        jid=jid,
        server=server,
        **{k: v for k, v in (("sam_host", sam_host), ("sam_port", sam_port))
           if v}
    )
    _follow_sam_udp_port(int(profile.sam_port))
    # F2: this account's identity before any byte is sent as it. A stored
    # identity or contact pins that will not open refuse the account (F3,
    # P1) -- carried by the controller as a code, so Create account and Log
    # in say which, instead of raising into Kotlin as a bare PyException.
    refused = None
    bind = getattr(app, "bind_identity_account", None)
    if bind is not None and jid:
        try:
            bind(jid)
        except Exception as exc:
            code = getattr(exc, "code", None)
            if not isinstance(code, str) or not code:
                code = "identity_unavailable"
            _TRACE.record("identity", "bind_refused", "error", code=code)
            refused = (code, _BIND_REFUSALS.get(code) or str(getattr(exc, "detail", "") or "")
                       or "This account could not be opened on this device.")
    if refused is not None:
        return _refusing_controller(app, profile, refused)
    return ConnectionController(app, profile)


def _refusing_controller(app: Any, profile: ConnectionProfile,
                         refused: Tuple[str, str]) -> ConnectionController:
    """A controller whose every attempt answers [refused] and sends nothing."""
    controller = ConnectionController(app, profile)
    controller._refused = refused
    return controller


#: Shown once, not blocking, after Create account discarded an earlier
#: account's contact keys saved under the same username.
STALE_TRUST_NOTICE = "An old account's contact keys were found and cleared."


#: What the person is told when the account cannot be bound. Codes from
#: `bind_identity_account`; the sentences say what was kept.
_BIND_REFUSALS = {
    "identity_unavailable": "This account's stored identity on this device would not "
                            "open. It has not been replaced.",
    "trust_unavailable": "This account's saved contact keys on this device would not "
                         "open. They have not been replaced.",
}


def _follow_sam_udp_port(tcp_port: int) -> None:
    """Point calls at the SAM datagram port of the bridge in use.

    i2pd puts it one below the TCP port. On the default bridge (7656) that
    is voice's own default, 7655; the router built into the APK listens on
    a random port (say 23456), so its datagrams go to 23455. Calls read the port from the
    environment (`otrv4plus_voice.sam_udp_port`), so this sets or clears it.
    """
    if tcp_port > 1 and tcp_port != _address.DEFAULT_SAM_PORT:
        os.environ["OTRV4PLUS_SAM_UDP_PORT"] = str(tcp_port - 1)
    else:
        os.environ.pop("OTRV4PLUS_SAM_UDP_PORT", None)


def probe_profile(profile: ConnectionProfile, **kw) -> SamProbe:
    """`probe_sam` against a profile's configured bridge.

    Short-circuits for a clearnet profile: there is no SAM bridge in that path
    and reporting one as unreachable would be a false alarm about a component
    that is not in use.
    """
    try:
        route = profile.route
    except _route.RouteError as exc:
        return SamProbe(False, exc.code, exc.detail)
    if route.kind == _route.CLEARNET_TLS:
        return SamProbe(True, "ok", "Clearnet TLS: no SAM bridge needed "
                                    "(no I2P router or Tor is used).")
    if route.kind == _route.TOR:
        return probe_tor(getattr(profile, "socks_host", "127.0.0.1"),
                         getattr(profile, "socks_port", 9050), **kw)
    return probe_sam(profile.sam_host, profile.sam_port, **kw)


def probe_tor(host: str, port: int, timeout: float = SAM_PROBE_TIMEOUT,
              opener: Optional[Callable[..., Any]] = None) -> SamProbe:
    """Whether a Tor SOCKS5 port is listening (Orbot: 127.0.0.1:9050).

    Only the SOCKS5 greeting: no CONNECT, so no destination is named here.
    Unreachable means FAIL -- a Tor route never falls back to clearnet.
    """
    connect = opener or socket.create_connection
    try:
        sock = connect((host, port), timeout)
    except OSError as exc:
        return SamProbe(
            False, "tor_unavailable",
            "Tor is not reachable on %s:%d (%s). Start Orbot (or another Tor "
            "client with a SOCKS port) and try again. Nothing was sent "
            "anywhere else." % (host, port, type(exc).__name__))
    if opener is None:
        # X2: whose SOCKS port this is, before a byte is sent.
        try:
            import otrv4plus_samguard as _samguard
            _samguard.check(sock, host, service="tor")
        except ImportError:
            pass
        except _samguard.ForeignBridge as exc:
            try:
                sock.close()
            except OSError:
                pass
            return SamProbe(False, "foreign_bridge", str(exc))
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        reply = sock.recv(2)
    except OSError as exc:
        return SamProbe(False, "tor_unavailable",
                        "%s:%d did not complete a SOCKS5 greeting (%s)."
                        % (host, port, type(exc).__name__))
    finally:
        try:
            sock.close()
        except Exception:
            pass
    if reply != b"\x05\x00":
        return SamProbe(False, "tor_unavailable",
                        "%s:%d is not a SOCKS5 proxy without authentication."
                        % (host, port))
    return SamProbe(True, "ok", "Tor SOCKS5 reachable at %s:%d." % (host, port))


def _route_summary(profile) -> str:
    """The route kind, as plain data for the status snapshot ("" if none)."""
    try:
        return profile.route.kind
    except _route.RouteError:
        return ""


def _as_dict(value):
    """Kotlin hands over a java.util.Map or a dict; both must work.

    Chaquopy converts a Kotlin map to something dict-like but not always a
    `dict`, and `report` indexes it. Copying is cheap and removes the
    question.
    """
    if value is None:
        return None
    try:
        return {str(k): value[k] for k in value}
    except Exception:
        return None
