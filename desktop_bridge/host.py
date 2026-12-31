# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The engine, as a separate process the desktop GUI talks to.

    python3 -I -m desktop_bridge.host        (cwd / PYTHONPATH: the app dir)

On Android the Compose UI and the engine share one process: Chaquopy embeds
Python, and Kotlin calls `android_bridge` directly. On the desktop they do
not, deliberately:

  GUI (Kotlin/JVM, Compose)  --JSON lines-->  this process (Python)  -->  otrv4_core (Rust)
        no keys, no crypto        stdin/stdout      orchestration          every key, every
        shows what it is told                                              cipher, every proof

The JVM never holds a key, a ratchet or a session secret: it sends commands
("send this text to bob", "start SMP with this secret") and renders events.
The secrets it does touch are the ones a person types -- the account
password and an SMP secret -- and they pass straight through to here.

THE SAME ENGINE AS THE APP. Every operation below is a method of
`android_bridge.app.OtrApp` or `android_bridge.connection.ConnectionController`,
the objects the Android app drives through Chaquopy; the result shapes are
the ones `ChaquopyOtrCore.kt` reads. Nothing here decides anything about
security -- it forwards and serialises.

Protocol, one JSON object per line:

  -> {"id": 7, "op": "send_user_text", "args": {"peer": "bob@x", "body": "hi"}}
  <- {"id": 7, "ok": true, "result": "sent"}
  <- {"id": 8, "ok": false, "error": "not_connected"}
  <- {"event": {"type": "MessageReceived", "peer": ..., "body": ..., ...}}
  <- {"ready": {...}}                 once, at start (or {"fatal": code})

Only operations in the tables below exist; anything else is "unknown_op".
Errors carry a CODE, never an exception's message: a message can embed the
plaintext or the peer data it was handling (the Android bridge drops them for
the same reason).

stdout is the protocol channel and nothing else may write to it: the real
stdout is duplicated for the protocol and fd 1 is pointed at stderr before
the engine is imported, so a stray print() -- the engine has many -- cannot
corrupt a frame.
"""
from __future__ import annotations

import dataclasses
import enum
import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, Optional

#: Controller operations: name -> argument names, in call order.
CONTROLLER_OPS: Dict[str, tuple] = {
    "register": ("password",),
    "submit_captcha": ("answer",),
    "change_password": ("current_password", "new_password"),
    "cancel": (),
    "disconnect": (),
    "destination_change": (),
    "approve_server_destination": ("b32",),
    "add_contact": ("jid", "name"),
    "remove_contact": ("jid",),
    "answer_subscription": ("jid", "approve"),
    "subscription_policy": (),
    "discover_services": (),
    "discover_rooms": ("service",),
    "destroy_room": ("room", "reason"),
    "join_room": ("room", "nick", "password"),
    "request_group_entry": ("room",),
    "moderate": ("op", "account", "days", "reason"),
    "create_room": ("room", "nick"),
    "leave_room": ("room", "nick"),
    "block_contact": ("jid", "report"),
    "unblock_contact": ("jid",),
    "blocked_contacts": (),
    # "Delete chat": what the server says it keeps, so the app can say so
    # (ChatDeletion). A question; nothing is deleted on the server.
    "archive_support": ("jid",),
    "room_occupants": ("room",),
    "joined_rooms": (),
    "owned_rooms": (),
    "server_admin": (),
    "other_sessions": (),
    "end_other_sessions": (),
    "create_secure_group": ("room", "password"),
    "secure_groups": (),
    "group_members": ("room",),
    "group_invites": (),
    "invite_to_group": ("room", "peer"),
    "accept_group_invite": ("room", "password"),
    "decline_group_invite": ("room",),
    "leave_secure_group": ("room",),
    "start_group_verify": ("room", "passphrase"),
    "group_verify_state": ("room",),
    "start_group_call": ("room",),
    "join_group_call": ("room",),
    "pause_group_call": (),
    "hangup_group_call": (),
    "group_call_state": ("room",),
    "set_group_call_auto_join": ("allowed",),
    "verify_group_members": ("room",),
    "remove_group_member": ("room", "member"),
    "remove_failed_group_members": ("room",),
    "answer_entry_request": ("room", "requester", "accept"),
    "delete_secure_group": ("room",),
    # Avatars arrive as PIXELS (RGBA, base64 text) decoded by the bounded
    # decoder in android_bridge/avatar.py: no image decoder in the GUI reads
    # a peer's avatar (a received FILE is decoded only in the viewer, on an
    # explicit Open). Our own picture goes the other way as PNG
    # the GUI made from the user's own file, checked like anybody's.
    "avatar_index": (),
    "avatar_pixels": ("jid",),
    "set_avatar_b64": ("text",),
    "remove_avatar": (),
    "profile_fields": (),
    "profile_set_json": ("text",),
    "welcome_directory": (),
    "discover_online_users": (),
    "profile_get_json": ("jid",),
    "test_server": (),
    "probe": (),
}

#: OtrApp operations: name -> argument names.
APP_OPS: Dict[str, tuple] = {
    "contacts": (),
    "local_fingerprint": (),
    "security_state": ("peer",),
    "smp_state": ("peer",),
    "smp_progress": ("peer",),
    "smp_secret_required": ("peer",),
    "security_details": ("peer",),
    "trust_peer": ("peer", "fingerprint"),
    "otr_capability": ("peer",),
    "ensure_otr": ("peer",),
    "make_chat_deniable": ("peer",),
    "handshake_status": ("peer",),
    "start_session": ("peer",),
    "send_user_text": ("peer", "body", "message_id", "reply_to"),
    "send_action": ("peer", "action", "target_id", "body", "emojis", "message_id"),
    "mark_displayed": ("peer",),
    "set_chat_state": ("peer", "state"),
    "set_privacy": ("chat_states", "read_markers"),
    "set_client_active": ("active",),
    "sync_status": (),
    "smp_start": ("peer", "secret", "question"),
    "smp_respond": ("peer", "secret"),
    "smp_abort": ("peer",),
    "call_state": ("peer",),
    "call_gate": ("peer",),
    "warm_call_path": (),
    "call_path_state": (),
    "call_duration_seconds": ("peer",),
    "start_call": ("peer",),
    "answer_call": ("peer",),
    "end_call": ("peer",),
    "voice_unavailable_reason": (),
    "set_voice_mask": ("on",),
    "voice_mask_state": (),
    "send_file": ("peer", "path", "strip_metadata"),
    "inspect_file": ("path",),
    "voice_note_modes": (),
    "voice_note_start": (),
    "voice_note_status": (),
    "voice_note_stop": ("mode", "directory"),
    "voice_note_cancel": (),
    "send_voice_note": ("peer", "path"),
    "voice_note_play": ("path",),
    "voice_note_play_stop": (),
    "voice_note_play_status": (),
    "voice_note_waveform": ("path", "bars"),
    "voice_note_discard": ("path",),
    "accept_file": ("transfer_id",),
    "decline_file": ("transfer_id",),
    "cancel_file": ("transfer_id",),
    "transfers": (),
    "received_file_dir": (),
    "save_received": ("path", "destination"),
    "open_received_to": ("path", "directory"),
}

#: How often queued engine events are pushed to the GUI.
EVENT_INTERVAL = 0.25
#: Requests that block on I2P (minutes, for a cold tunnel) run in parallel.
WORKERS = 6
#: A request line longer than this is refused unread: no legitimate command
#: is near it, and the limit bounds what a confused GUI can make us allocate.
MAX_LINE = 1 << 20


def plain(value: Any, depth: int = 0) -> Any:
    """`value` as JSON: dataclasses and mappings to objects, IntEnum to its
    number (SecurityState is a level), other enums to their name. Bytes are
    never sent: nothing the GUI renders is binary, and key material is."""
    if depth > 12:
        return None
    if value is None or isinstance(value, (bool, int, float, str)):
        if isinstance(value, enum.IntEnum):
            return int(value)
        return value
    if isinstance(value, enum.Enum):
        return value.name
    if isinstance(value, (bytes, bytearray, memoryview)):
        return None
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: plain(getattr(value, f.name), depth + 1)
                for f in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(k): plain(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [plain(v, depth + 1) for v in value]
    return type(value).__name__


def error_code(exc: BaseException) -> str:
    """A stable code for a failure, never its message."""
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code and code.replace("_", "").isalnum():
        return code
    return type(exc).__name__ or "bridge_error"


class Host:
    """One engine, one GUI. Not thread-hostile: requests run on a pool, as
    Kotlin's Dispatchers.IO runs them on Android."""

    def __init__(self, out, app_factory: Optional[Callable[[], Any]] = None,
                 controller_factory: Optional[Callable[..., Any]] = None,
                 reconnect_factory: Optional[Callable[..., Any]] = None):
        self._out = out
        self._out_lock = threading.Lock()
        self._app_factory = app_factory or _real_app
        self._controller_factory = controller_factory or _real_controller
        #: Builds the AutoReconnect (tests: with their own clock).
        self._reconnect_factory = reconnect_factory
        self.app: Any = None
        self.controller: Any = None
        #: Brings a dropped connection back by itself (android_bridge.reconnect):
        #: armed by a successful sign-in, disarmed by Disconnect, Wipe, another
        #: account or a refusal that needs the user. The phones' equivalent is
        #: OtrConnectionService; the desktop had none (device reports,
        #: 2026-12-10: a drop left it "Not connected." until signed in by hand).
        self._auto: Any = None
        #: The controller `_auto` watches.
        self._auto_for: Any = None
        self._stop = threading.Event()
        self._pool = ThreadPoolExecutor(max_workers=WORKERS,
                                        thread_name_prefix="otr-host")

    # -- output ----------------------------------------------------------------

    def send(self, obj: Dict[str, Any]) -> None:
        line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        with self._out_lock:
            self._out.write(line + "\n")
            self._out.flush()

    # -- operations --------------------------------------------------------------

    def start(self) -> None:
        self.app = self._app_factory()
        self.send({"ready": {"fingerprint": self._safe(self.app.local_fingerprint),
                             "python": "%d.%d" % sys.version_info[:2]}})

    def _status(self, last: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        ctl = self.controller
        if ctl is None:
            return {"stage": "idle", "connected": False}
        status = plain(ctl.status())
        if last is not None:
            status["last"] = plain(last)
        auto = self._auto
        if auto is not None and not status.get("connected"):
            # A refusal only the user can answer clears the reconnect's
            # password BEFORE this status can put the question on screen, so
            # the answer can never come from a stale copy (the owner's
            # condition, 2026-12-11; android_bridge/reconnect.py).
            refused = str((status.get("last") or {}).get("code") or "")
            from android_bridge.reconnect import NEEDS_THE_USER
            if refused in NEEDS_THE_USER:
                auto.disarm(refused)
        retry = auto.retry_in() if auto is not None else None
        if retry is not None and not status.get("connected"):
            # Waiting to try again by itself: the screen says "reconnecting"
            # (LinkPhase), not "Not connected.".
            status["stage"] = "reconnecting"
            status["retry_in_s"] = int(retry + 0.999)
        try:
            status["inputs_text"] = str(ctl.inputs_text())
        except Exception:
            status["inputs_text"] = ""
        return status

    def call(self, op: str, args: Dict[str, Any]) -> Any:
        if op == "prepare":
            self._stop_reconnecting("new_account")
            self.controller = self._controller_factory(
                self.app, str(args.get("jid", "")), str(args.get("server", "")),
                str(args.get("sam_host", "")), int(args.get("sam_port", 0) or 0))
            return self._status()
        if op == "status":
            return self._status()
        if op == "connect":
            if self.controller is None:
                raise _Coded("not_prepared")
            password = str(args.get("password", ""))
            outcome = self.controller.connect(password)
            if isinstance(outcome, dict) and outcome.get("ok"):
                self._reconnect_with(password)
            return self._status(outcome)
        if op in ("wipe", "wipe_crypto"):
            self._stop_reconnecting("wipe")
            target = self.controller if self.controller is not None else self.app
            if op == "wipe":
                result = plain(target.wipe(delete_account=bool(args.get("delete_account"))))
            else:
                result = plain(target.wipe_crypto())
            if op == "wipe":
                self._stop.set()
            return result
        if op == "diagnostic_report":
            return self.diagnostic_report(str(args.get("app_version", "")))
        if op in CONTROLLER_OPS:
            if self.controller is None:
                raise _Coded("not_prepared")
            if op == "disconnect":
                self._stop_reconnecting("user")    # before: no attempt after it
            result = getattr(self.controller, op)(
                *[args[a] for a in CONTROLLER_OPS[op] if a in args])
            if (op == "change_password" and self._auto is not None
                    and isinstance(result, dict) and result.get("ok")):
                self._auto.password_changed(str(args.get("new_password", "")))
            return plain(result)
        if op in APP_OPS:
            return plain(getattr(self.app, op)(
                *[args[a] for a in APP_OPS[op] if a in args]))
        raise _Coded("unknown_op")

    def _reconnect_with(self, password: str) -> None:
        """Signed in: arm the automatic reconnect for this controller."""
        ctl = self.controller
        auto = self._auto
        if auto is None or self._auto_for is not ctl:
            self._stop_reconnecting("new_account")
            if self._reconnect_factory is not None:
                make = self._reconnect_factory
            else:
                from android_bridge.reconnect import AutoReconnect as make
            auto = make(connect=ctl.connect, status=ctl.status,
                        disconnect=getattr(ctl, "disconnect", None))
            self._auto, self._auto_for = auto, ctl
        auto.arm(password)
        auto.start()

    def _stop_reconnecting(self, why: str) -> None:
        auto = self._auto
        if auto is not None:
            auto.disarm(why)
            auto.stop()

    def diagnostic_report(self, app_version: str = "") -> str:
        """The same redacted report the phones save (android_bridge.report).

        Answered before sign-in too: a report is wanted most when connecting
        is what failed. The device facts are the OS and versions only -- not
        the host name, user name or any path. Never raises.
        """
        device = desktop_device_info(app_version)
        ctl = self.controller
        if ctl is not None:
            try:
                return str(ctl.diagnostic_report(device))
            except Exception as exc:          # noqa: BLE001
                return ("OTRv4+ diagnostic report\n\nThe report could not be "
                        "built (%s).\n" % type(exc).__name__)
        try:
            from android_bridge import report as _report
            from android_bridge.diagnostics import collect
            try:
                environment = collect(include_selftest=False)
            except Exception:                 # noqa: BLE001
                environment = None
            return _report.build(status={"stage": "idle", "connected": False},
                                 device=device, environment=environment)
        except Exception as exc:              # noqa: BLE001
            return ("OTRv4+ diagnostic report\n\nThe report could not be "
                    "built (%s).\n" % type(exc).__name__)

    def _run(self, rid: Any, op: str, args: Dict[str, Any]) -> None:
        try:
            result = self.call(op, args)
        except BaseException as exc:          # noqa: BLE001 -- reported as a code
            self.send({"id": rid, "ok": False, "error": error_code(exc)})
        else:
            self.send({"id": rid, "ok": True, "result": result})
        finally:
            args.clear()                       # the password, an SMP secret

    def handle_line(self, line: str) -> None:
        if len(line) > MAX_LINE:
            self.send({"id": None, "ok": False, "error": "line_too_long"})
            return
        try:
            req = json.loads(line)
            rid, op = req.get("id"), str(req["op"])
            args = req.get("args") or {}
            if not isinstance(args, dict):
                raise ValueError
        except Exception:
            self.send({"id": None, "ok": False, "error": "bad_request"})
            return
        if op == "shutdown":
            self._stop.set()
            self.send({"id": rid, "ok": True, "result": None})
            return
        self._pool.submit(self._run, rid, op, args)

    def pump_events(self) -> None:
        while not self._stop.wait(EVENT_INTERVAL):
            ctl = self.controller
            if ctl is None:
                continue
            try:
                events = ctl.drain_events(0)
            except Exception:
                continue
            for ev in events or ():
                self.send({"event": plain(ev)})

    def serve(self, stdin) -> None:
        pump = threading.Thread(target=self.pump_events, name="otr-events", daemon=True)
        pump.start()
        for line in stdin:
            if self._stop.is_set():
                break
            line = line.strip()
            if line:
                self.handle_line(line)
            if self._stop.is_set():
                break
        self._stop.set()
        # The GUI is gone: no sign-in after it, and the password goes too.
        self._stop_reconnecting("shutdown")
        self._pool.shutdown(wait=False, cancel_futures=True)
        try:
            if self.app is not None:
                self.app.shutdown()
        except Exception:
            pass

    @staticmethod
    def _safe(fn):
        try:
            return fn()
        except Exception:
            return ""


class _Coded(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def desktop_device_info(app_version: str = "") -> Dict[str, str]:
    """What a desktop report says about the machine: OS family and release,
    CPU architecture, Python and core versions. Deliberately no host name,
    user name or path -- those identify a person, not a bug."""
    import platform
    info = {"host": "desktop"}
    for key, read in (("os", platform.system), ("release", platform.release),
                      ("machine", platform.machine),
                      ("python", platform.python_version)):
        try:
            info[key] = str(read())[:80]
        except Exception:                     # noqa: BLE001
            info[key] = "?"
    try:
        import otrv4_core
        info["core_version"] = str(getattr(otrv4_core, "__version__", "?"))[:40]
    except Exception:                         # noqa: BLE001
        info["core_version"] = "unavailable"
    # The GUI's own version (its jar manifest): the first question asked of
    # a report is whether it came from the build that was meant to be tested.
    info["app_version"] = str(app_version or "unknown")[:40]
    # The commit the ENGINE runs from. app_version is the GUI jar's, and it
    # has said 0.15.0 since rc.194 whatever the checkout: device report
    # 2026-11-12 could not tell whether the laptop had pulled the fix it
    # was testing. The phones report the same field (BuildConfig.BUILD_ID).
    info["build_id"] = source_build_id()
    # Whether this engine can be written out in a crash dump
    # (`_no_core_dumps`): said either way, so "off" is never silent.
    info["core_limit"] = DUMP_PROTECTION.get("core_limit", "?")
    info["dumpable_restriction"] = DUMP_PROTECTION.get("dumpable_restriction", "?")
    return info


def source_build_id(root: Optional[str] = None) -> str:
    """The commit of the checkout this engine runs from, read from .git
    without running git; "unknown" when there is none (a packaged copy).
    A commit names code, not a person or a machine."""
    import re
    base = root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    git = os.path.join(base, ".git")
    sha = re.compile(r"^[0-9a-f]{40}$")
    try:
        if os.path.isfile(git):                      # a worktree: "gitdir: <path>"
            with open(git, encoding="utf-8") as fh:
                line = fh.read().strip()
            if not line.startswith("gitdir:"):
                return "unknown"
            git = os.path.join(base, line[len("gitdir:"):].strip())
        with open(os.path.join(git, "HEAD"), encoding="utf-8") as fh:
            head = fh.read().strip()
        if sha.match(head):
            return head
        if not head.startswith("ref: "):
            return "unknown"
        ref = head[5:].strip()
        common = git
        try:
            with open(os.path.join(git, "commondir"), encoding="utf-8") as fh:
                common = os.path.join(git, fh.read().strip())
        except OSError:
            pass
        for d in (git, common):
            try:
                with open(os.path.join(d, ref), encoding="utf-8") as fh:
                    value = fh.read().strip()
                if sha.match(value):
                    return value
            except OSError:
                continue
        with open(os.path.join(common, "packed-refs"), encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref and sha.match(parts[0]):
                    return parts[0]
    except Exception:                                 # noqa: BLE001
        pass
    return "unknown"


def _real_app():
    from android_bridge import bootstrap
    bootstrap.ensure_runtime()
    otr = bootstrap.load_orchestration()
    from android_bridge.app import OtrApp
    from android_bridge import key_custody
    # Before any key file is read: with a key store, every one is wrapped by
    # its key-wrapping key, which Wipe & Exit deletes (crypto-erase).
    key_custody.install()
    from android_bridge.account_identity import for_desktop
    from android_bridge import account_trust
    app = OtrApp(otr.EnhancedSessionManager(otr.OTRConfig()))
    app.use_identity_store(for_desktop())        # F3: one identity per account
    app.use_trust_store(account_trust.for_desktop())   # P1: its contact pins, kept
    return app


def _real_controller(app, jid, server, sam_host, sam_port):
    from android_bridge.connection import controller_for
    return controller_for(app, jid, server, sam_host, sam_port)


#: The TEST SWITCH for a non-dumpable engine (the owner, 2026-12-11): set
#: OTRV4PLUS_NON_DUMPABLE=1 where the desktop is started
#: (`OTRV4PLUS_NON_DUMPABLE=1 otrv4plus-desktop`); the GUI passes its
#: environment to the engine. Off by default until desktop calls and voice
#: notes have been checked with it on; then the default flips.
NON_DUMPABLE_ENV = "OTRV4PLUS_NON_DUMPABLE"
PR_GET_DUMPABLE, PR_SET_DUMPABLE = 3, 4

#: What `_no_core_dumps` achieved, for the diagnostic report
#: (`desktop_device_info`): stated whichever way it went, never silent.
DUMP_PROTECTION: Dict[str, str] = {"core_limit": "not set",
                                   "dumpable_restriction": "not set"}


def _prctl_non_dumpable(libc: Any = None) -> str:
    """prctl(PR_SET_DUMPABLE, 0). The kernel then hands this process's memory
    to no crash collector -- a core file, systemd-coredump or apport,
    whatever fs.suid_dumpable says (it checks before it picks one) -- and the
    user's other processes cannot ptrace it or read /proc/<pid>/mem.
    Returns "on", or "off (why)" with an error NAME only; never raises."""
    try:
        import ctypes
        import errno
        if libc is None:
            libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            return "off (prctl failed: %s)" % errno.errorcode.get(err, "errno %d" % err)
        if libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
            return "off (prctl did not take)"
        return "on"
    except (OSError, AttributeError, TypeError, ValueError) as exc:
        return "off (prctl failed: %s)" % type(exc).__name__


def _no_core_dumps(environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Ask that this process is never written out in a crash dump: it holds
    the keys, and the account password while it reconnects
    (android_bridge/reconnect.py). Fails soft: whatever does not take is
    reported (DUMP_PROTECTION, the diagnostic report) and the engine starts.

      * core_limit: RLIMIT_CORE 0. The kernel writes no core file and
        systemd-coredump keeps none. Ubuntu's apport ignores it.
      * dumpable_restriction: prctl(PR_SET_DUMPABLE, 0), behind the test
        switch NON_DUMPABLE_ENV. Stops apport too: the kernel hands it no
        core at all (docs/SECURITY_INVARIANTS.md INV-02, with what it does
        not stop)."""
    environ = os.environ if environ is None else environ
    state: Dict[str, str] = {}
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        state["core_limit"] = ("on" if resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
                               else "off (the limit did not take)")
    except (ImportError, ValueError, OSError) as exc:
        state["core_limit"] = "off (%s)" % type(exc).__name__
    if str(environ.get(NON_DUMPABLE_ENV, "")).strip() == "1":
        state["dumpable_restriction"] = _prctl_non_dumpable()
    else:
        state["dumpable_restriction"] = "off (test switch %s not set)" % NON_DUMPABLE_ENV
    DUMP_PROTECTION.update(state)
    return state


def main() -> int:
    # First, before any secret exists in this process.
    _no_core_dumps()
    # Before anything imports the bridge's audio: this is Linux, not Android
    # (android_bridge.android_audio.HOST_ENV).
    os.environ["OTRV4PLUS_HOST"] = "desktop"
    # The protocol gets its own copy of stdout; fd 1 becomes stderr, so
    # nothing native code writes can land in a frame.
    proto = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)
    # stderr is the system journal when the app is started from the menu,
    # kept on disk. What the engine's terminal-client modules print names
    # peers ("[voice] calling ...", "no answer from ..."), so Python's
    # stdout keeps nothing, as on a release phone (I3); and logging writes
    # each record's template, never its data (I10). The diagnostic trace
    # keeps what a report needs, as codes.
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
    from android_bridge import log_hygiene
    log_hygiene.install()
    host = Host(proto)
    try:
        host.start()
    except BaseException as exc:              # noqa: BLE001
        host.send({"fatal": error_code(exc)})
        return 1
    host.serve(sys.stdin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
