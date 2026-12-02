#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Start the APK's Python the way the app does, before the APK is published.

WHY: rc.217 (e9a5f345) was built, passed every check in android.yml, was
published, and did not start on a phone. `otrv4_.py` imports
otrv4plus_irc_fragment at module scope (line 5448), and syncPythonSources
had left that module out of the APK: its `otrv4plus_irc_*.py` exclude, written
for the IRC client's mixins, also matched the fragment module split out of
otrv4+.py later. No job ever ran the APK's Python, so nothing noticed until
the diagnostic screen said "engine initialized: false". This runs it.

    apk_import_smoke.py --apk APK --core DIR [--abi arm64-v8a]
    apk_import_smoke.py --app DIR --requirements DIR --core DIR

--apk     What the APK carries, read from the APK itself: the app's code
          (assets/chaquopy/app.imy, the .pyc files the phone runs) and its
          pure-Python requirements (requirements-common.imy). The standard
          library is the runner's CPython 3.12 MINUS every module the APK's
          own Python lacks, worked out from the APK (stdlib-common.imy,
          stdlib-<abi>.imy, bootstrap-native/<abi>/, bootstrap.imy, and the
          built-in modules of lib/<abi>/libpython3.12.so). Importing one of
          those fails here exactly as it would on the phone.
--app, --requirements
          The same from directories: the test suite's copy of what
          syncPythonSources produces (tests/test_apk_starts.py). The standard
          library is checked against CHAQUOPY_LACKS instead.
--core    otrv4_core built for the runner, installed in DIR. The APK's own
          is built for Android and cannot load here; this is the same crate
          with the APK's features (pyo3/extension-module,android-opus,mls).

The child interpreter runs with -I -S: no site-packages, no PYTHONPATH, no
current directory and no user site. Nothing the runner has installed, and
nothing in a developer's .venv, can make an import succeed here that would
fail on the phone.

What it runs, in this order, stopping at the first stage that fails:
  startup   ChaquopyOtrCore.initialize, step by step: bootstrap's
            ensure_runtime() and load_orchestration(), otrv4_'s
            EnhancedSessionManager(OTRConfig()), the diagnostic report the
            app shows (its "ok" must be true: rc.217's said FAILED), and
            android_bridge.app.OtrApp(engine).
  modules   Every module the app's code holds, imported: what calls, groups
            and file transfer import later, when they are first used.
  xmpp      The transport's slixmpp client, built as the app builds it (no
            connection), with every plugin the app registers. The app logs
            and carries on when a plugin fails to load (rooms or the
            keepalive would quietly stop working), so it is checked here.
  otr       Two apps over an in-memory wire: the DAKE, and a message each way.
  smp       "They match": SMP through the Rust core on that session.
  files     A file offered, accepted, delivered and read back.
  calls     The codec calls play: Opus through the core, encoded and decoded
            with the call path's own encoder settings.
  groups    An encrypted group (MLS): created, two members invited over
            their OTR sessions, a message sent and received by both.

Exits 0 when every stage passes; 1, after the traceback of what failed,
otherwise. Writes nothing outside a temporary directory.
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

#: Modules of the runner's standard library that Chaquopy's Python 3.12 does
#: not have: no curses, readline or Tk on Android, no dbm, crypt or NIS, no
#: POSIX shared memory. Worked out from the rc.217 APK (CHAQUOPY_TARGET
#: 3.12.15-0) by apk_stdlib() below; used only in --app mode, where there is
#: no APK to read it from. In --apk mode the APK's own list is used.
CHAQUOPY_LACKS = frozenset((
    "_crypt", "_curses", "_curses_panel", "_dbm", "_gdbm", "_posixshmem",
    "_tkinter", "_uuid", "curses", "ensurepip", "grp", "idlelib", "nis",
    "pydoc_data", "readline", "spwd", "tkinter", "turtle", "turtledemo",
))

#: Always in a CPython process: the core modules that are not files and
#: export no PyInit_ symbol.
_ALWAYS = frozenset(("sys", "builtins", "marshal", "_imp", "_warnings",
                     "_frozen_importlib", "_frozen_importlib_external"))

#: The slixmpp plugins the app's transport registers before it connects
#: (android_bridge.transport._default_client_factory, and
#: transport_registration._enable_registration for a new account).
#: tests/test_apk_starts.py checks this list against the source.
APP_XMPP_PLUGINS = ("xep_0004", "xep_0030", "xep_0045", "xep_0050",
                    "xep_0077", "xep_0084", "xep_0115", "xep_0199",
                    "xep_0352")


# -- the parent: put together what the phone would have ----------------------

def _top(name):
    """The top-level module an archive entry belongs to."""
    head = name.split("/", 1)[0]
    for suffix in (".pyc", ".py"):
        if head.endswith(suffix):
            return head[:-len(suffix)]
    return head


def _modules(names, suffix):
    """Importable module names from archive or directory entries."""
    out = []
    for name in names:
        if not name.endswith(suffix):
            continue
        parts = name[:-len(suffix)].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        dotted = ".".join(parts)
        # `otrv4+` is the same file as `otrv4_`, under a name Python cannot
        # import; the build copies it in again as otrv4_.py for that reason.
        if dotted and all(p.isidentifier() for p in parts):
            out.append(dotted)
    return sorted(set(out))


def apk_stdlib(apk, abi):
    """Every standard-library module the APK's Python has, for one ABI."""
    names = set(apk.namelist())
    have = set(_ALWAYS)

    def imy(name):
        return zipfile.ZipFile(io.BytesIO(apk.read("assets/chaquopy/" + name)))

    for archive in ("stdlib-common.imy", "bootstrap.imy"):
        have.update(_top(n) for n in imy(archive).namelist())
    native = imy("stdlib-%s.imy" % abi).namelist() + [
        n.rsplit("/", 1)[-1] for n in names
        if n.startswith("assets/chaquopy/bootstrap-native/%s/" % abi)]
    have.update(n.split(".", 1)[0] for n in native if n.endswith(".so"))
    libpython = [n for n in names if re.fullmatch(
        r"lib/%s/libpython3\.\d+\.so" % re.escape(abi), n)]
    if len(libpython) != 1:
        sys.exit("expected one lib/%s/libpython3.N.so in the APK, found %s"
                 % (abi, libpython))
    # The built-in modules: libpython exports PyInit_<name> for each.
    have.update(m.decode() for m in
                re.findall(rb"PyInit_(\w+)\x00", apk.read(libpython[0])))
    return have


def from_apk(apk_path, abi, work):
    """The search path and module list, out of the APK."""
    apk = zipfile.ZipFile(apk_path)
    names = set(apk.namelist())
    paths = {}
    for archive in ("app", "requirements-common"):
        entry = "assets/chaquopy/%s.imy" % archive
        if entry not in names:
            sys.exit("the APK has no %s" % entry)
        # Chaquopy's .imy files are zips; Python imports from a zip on
        # sys.path (zipimport), .pyc files included.
        target = os.path.join(work, archive + ".zip")
        with open(target, "wb") as fh:
            fh.write(apk.read(entry))
        paths[archive] = target
    # The ABI-specific requirements are built for Android and cannot load
    # here. Today that is the Rust core alone, which --core stands in for;
    # anything else native would need a stand-in too, so it stops the run.
    for entry in sorted(n for n in names if re.fullmatch(
            r"assets/chaquopy/requirements-[^/]+\.imy", n)):
        if entry.endswith("-common.imy"):
            continue
        z = zipfile.ZipFile(io.BytesIO(apk.read(entry)))
        others = sorted({_top(n) for n in z.namelist()} - {"otrv4_core"})
        if others:
            sys.exit("%s carries native requirements this check cannot load "
                     "on the runner: %s" % (entry, others))
    app = zipfile.ZipFile(paths["app"]).namelist()
    block = set(sys.stdlib_module_names) - apk_stdlib(apk, abi)
    return [paths["app"], paths["requirements-common"]], _modules(app, ".pyc"), block


def from_dirs(app, requirements):
    names = []
    for root, _dirs, files in os.walk(app):
        for f in files:
            names.append(os.path.relpath(os.path.join(root, f), app).replace(os.sep, "/"))
    return [app, requirements], _modules(names, ".py"), set(CHAQUOPY_LACKS)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--apk")
    ap.add_argument("--abi", default="arm64-v8a",
                    help="whose standard library to check against (default: "
                         "the phones', arm64-v8a)")
    ap.add_argument("--app")
    ap.add_argument("--requirements")
    ap.add_argument("--core", required=True)
    ap.add_argument("--child", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.child:
        code = child(json.loads(args.child))
        # Not a normal exit: interpreter shutdown waits for every non-daemon
        # thread, and one the app left running would hang a CI job for hours
        # instead of reporting. The result is already printed.
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
    if bool(args.apk) == bool(args.app and args.requirements):
        ap.error("give --apk, or --app with --requirements")

    work = tempfile.mkdtemp(prefix="apk-smoke-")
    try:
        if args.apk:
            paths, modules, block = from_apk(args.apk, args.abi, work)
            source = "%s (%s)" % (args.apk, args.abi)
        else:
            paths, modules, block = from_dirs(args.app, args.requirements)
            source = "%s + %s" % (args.app, args.requirements)
        # The app's code first, then the core built for this machine, then
        # the APK's own requirements: the APK's otrv4_core package is split
        # across requirements-common (its __init__) and the ABI archive (the
        # .so), so the host build has to come before both.
        paths = [paths[0], os.path.abspath(args.core)] + paths[1:]
        print("the APK's Python: %s" % source)
        print("  search path: %s" % ", ".join(os.path.basename(p) for p in paths))
        print("  %d modules; standard-library modules it lacks: %s"
              % (len(modules), ", ".join(sorted(block)) or "none"))
        home = os.path.join(work, "home")
        os.makedirs(home)
        env = {"HOME": home, "TMPDIR": home, "LANG": "C.UTF-8",
               "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        if os.environ.get("GITHUB_ACTIONS"):
            env["GITHUB_ACTIONS"] = "true"
        config = {"paths": paths, "modules": modules, "block": sorted(block),
                  "home": home}
        sys.stdout.flush()
        done = subprocess.run(
            [sys.executable, "-I", "-S", os.path.abspath(__file__),
             "--core", args.core, "--child", json.dumps(config)],
            cwd=home, env=env, check=False)
        return done.returncode
    finally:
        shutil.rmtree(work, ignore_errors=True)


# -- the child: what the phone does with it ----------------------------------

class _Failed(Exception):
    pass


def child(config):
    import importlib
    import importlib.abc
    import traceback

    class NotInTheApk(importlib.abc.MetaPathFinder):
        """A standard-library module the APK's Python does not have."""

        def __init__(self, names):
            self.names = frozenset(names)

        def find_spec(self, fullname, path=None, target=None):
            if fullname.partition(".")[0] in self.names:
                raise ModuleNotFoundError(
                    "No module named %r (the APK's Python does not have it)"
                    % fullname, name=fullname)
            return None

    sys.meta_path.insert(0, NotInTheApk(config["block"]))
    sys.path[:0] = config["paths"]
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    state = {}

    stages = [("startup", _startup), ("modules", _all_modules),
              ("xmpp", _xmpp_client), ("otr", _otr), ("smp", _smp),
              ("files", _files), ("calls", _calls), ("groups", _groups)]
    try:
        for name, stage in stages:
            try:
                detail = stage(config, state)
            except Exception as exc:
                traceback.print_exc(file=sys.stdout)
                print("  FAIL  %-8s %s: %s" % (name, type(exc).__name__, exc))
                if annotate:
                    print("::error title=The APK's Python does not start::stage %s: "
                          "%s: %s" % (name, type(exc).__name__,
                                      str(exc).replace("\n", " ")[:400]))
                print("\nthe APK would fail on a phone (stage %s)" % name)
                return 1
            print("  ok    %-8s %s" % (name, detail), flush=True)
    finally:
        for app in state.get("pair", ())[:2]:
            try:
                app.shutdown()
            except Exception:
                pass
    print("\nthe APK's Python starts, and OTR, SMP, files, the call codec "
          "and groups run on it")
    return 0


def _startup(config, state):
    """ChaquopyOtrCore.initialize, in its order."""
    import importlib
    bootstrap = importlib.import_module("android_bridge.bootstrap")
    bootstrap.ensure_runtime()
    try:
        bootstrap.load_orchestration()
    except Exception:
        # load_orchestration tries the import, and on any failure falls back
        # to looking for the file, so what it raises is "could not locate".
        # The import's own error is the one that names the missing module:
        # the one the phone's diagnostic report showed.
        importlib.import_module("otrv4_")
        raise
    otr = importlib.import_module("otrv4_")
    engine = otr.EnhancedSessionManager(otr.OTRConfig())
    diagnostics = importlib.import_module("android_bridge.diagnostics")
    report = diagnostics.collect(True, {"note": "apk_import_smoke on a CI runner"},
                                 engine)
    seen = {
        "ok": report.get("ok"),
        "python": report["python"].get("version"),
        "rust_core.loaded": report["rust_core"].get("loaded"),
        "rust_core.missing_symbols": report["rust_core"].get("missing_symbols"),
        "otrv4plus.imported": report["otrv4plus"].get("imported"),
        "otrv4plus.initialized": report["otrv4plus"].get("initialized"),
        "rust_selftest.all_passed": report.get("rust_selftest", {}).get("all_passed"),
        "transport_deps": report.get("transport_deps"),
    }
    if not report.get("ok"):
        raise _Failed("the diagnostic report says FAILED: %s" % json.dumps(seen))
    app = importlib.import_module("android_bridge.app").OtrApp(engine)
    state["otr"] = otr
    app.shutdown()
    return "diagnostics ok (Python %s, core %s); OtrApp up" % (
        seen["python"], report["rust_core"].get("version"))


def _all_modules(config, state):
    import importlib
    failed = []
    for name in config["modules"]:
        try:
            importlib.import_module(name)
        except Exception as exc:
            failed.append("%s: %s: %s" % (name, type(exc).__name__, exc))
    if failed:
        raise _Failed("%d of %d modules do not import:\n    %s"
                      % (len(failed), len(config["modules"]), "\n    ".join(failed)))
    return "%d imported" % len(config["modules"])


def _xmpp_client(config, state):
    import asyncio
    from android_bridge import transport, transport_registration

    async def build():
        client = transport._default_client_factory()("smoke@example.invalid", "x")
        transport_registration._enable_registration(client)
        return client

    client = asyncio.run(build())
    missing = [p for p in APP_XMPP_PLUGINS if client.plugin.get(p, None) is None]
    if missing:
        raise _Failed("slixmpp plugins the app registers did not load: %s" % missing)
    return "client built, %d plugins loaded" % len(APP_XMPP_PLUGINS)


class _Wire:
    """Carries text between two apps, decides nothing."""

    def __init__(self):
        self.peer_app = self.peer_id = None

    def send(self, peer, payload):
        text = (payload.decode("utf-8", errors="replace")
                if isinstance(payload, (bytes, bytearray)) else str(payload))
        self.peer_app.receive_message(self.peer_id, text)

    def connect(self):
        pass

    def disconnect(self):
        pass

    def roster(self):
        return []


class _Sink:
    def __init__(self):
        self.events = []

    def on_event(self, event):
        self.events.append(event)


def _manager(otr):
    directory = tempfile.mkdtemp()
    config = otr.OTRConfig(test_mode=True)
    for attribute, name in (("trust_db_path", "trust.json"),
                            ("smp_secrets_path", "smp.json"),
                            ("key_storage_path", "keys")):
        setattr(config, attribute, os.path.join(directory, name))
    return otr.EnhancedSessionManager(config=config)


def _otr(config, state):
    from android_bridge.app import OtrApp, Transport
    from android_bridge.events import MessageReceived, SecurityState
    otr = state["otr"]

    class Wire(_Wire, Transport):
        pass

    alice_jid, bob_jid = "alice@smoke.invalid", "bob@smoke.invalid"
    aw, bw = Wire(), Wire()
    alice = OtrApp(_manager(otr), aw, _Sink())
    bob = OtrApp(_manager(otr), bw, _Sink())
    aw.peer_app, aw.peer_id = bob, alice_jid
    bw.peer_app, bw.peer_id = alice, bob_jid
    alice.start_session(bob_jid)
    for app, peer in ((alice, bob_jid), (bob, alice_jid)):
        if app.security_state(peer) is SecurityState.PLAINTEXT:
            raise _Failed("the DAKE did not complete")
    for sender, to, receiver, text in ((alice, bob_jid, bob, "smoke: alice to bob"),
                                       (bob, alice_jid, alice, "smoke: bob to alice")):
        if sender.send_user_text(to, text) != OtrApp.SEND_ENCRYPTED:
            raise _Failed("a message was not sent encrypted")
        got = [e.body for e in receiver._sink.events if isinstance(e, MessageReceived)]
        if text not in got:
            raise _Failed("a message did not arrive")
    state["pair"] = (alice, bob, alice_jid, bob_jid)
    return "DAKE complete, a message each way"


def _smp(config, state):
    from android_bridge.events import SmpState
    alice, bob, alice_jid, bob_jid = state["pair"]
    secret = "a secret the smoke test shares"
    alice.smp_start(bob_jid, secret)
    bob.smp_respond(alice_jid, secret)
    if (alice.smp_state(bob_jid) is not SmpState.VERIFIED
            or bob.smp_state(alice_jid) is not SmpState.VERIFIED):
        raise _Failed("SMP did not verify")
    return "verified both ways"


def _files(config, state):
    import time
    from android_bridge.files import FileOutcome
    alice, bob, alice_jid, bob_jid = state["pair"]
    landing = tempfile.mkdtemp()
    os.environ["OTRV4PLUS_FILE_DIR"] = landing
    path = os.path.join(tempfile.mkdtemp(), "notes.txt")
    sent = b"the quick brown fox " * 200
    with open(path, "wb") as fh:
        fh.write(sent)
    if alice.send_file(bob_jid, path) != FileOutcome.STARTED:
        raise _Failed("the offer was not sent")
    rows = bob.transfers()
    if len(rows) != 1:
        raise _Failed("the offer did not reach the peer")
    if bob.accept_file(rows[0]["id"]) != FileOutcome.STARTED:
        raise _Failed("the offer could not be accepted")
    deadline = time.monotonic() + 30
    arrived = []
    while time.monotonic() < deadline:
        arrived = [os.path.join(landing, n) for n in sorted(os.listdir(landing))
                   if not n.startswith(".")]
        if arrived:
            break
        time.sleep(0.05)
    if not arrived:
        raise _Failed("the accepted file never landed")
    if bob.open_received(arrived[0]) != sent:
        raise _Failed("the delivered bytes are not the bytes that were sent")
    return "%d bytes delivered and read back" % len(sent)


def _calls(config, state):
    from android_bridge import android_audio
    from otrv4plus_voice_params import configure_encoder
    codec = android_audio.codec()
    if codec is None:
        raise _Failed("no Opus codec: the core lacks android-opus")
    rate, frame = 24_000, 24_000 * 60 // 1000      # the app's defaults
    encoder = codec.Encoder(rate, 1, codec.APPLICATION_VOIP)
    _applied, failed = configure_encoder(encoder, codec)
    if failed:
        raise _Failed("encoder settings not applied: %s" % failed)
    decoder = codec.Decoder(rate, 1)
    pcm = bytes(frame * 2)
    packet = bytes(encoder.encode(pcm, frame))
    out = decoder.decode(packet, frame)
    if not packet or len(out) not in (frame, frame * 2):
        raise _Failed("Opus round trip gave %d bytes for %d samples"
                      % (len(out), frame))
    return "Opus frame encoded (%d bytes) and decoded" % len(packet)


def _groups(config, state):
    import collections
    from android_bridge.events import (GroupInvite, RoomMessageReceived,
                                       SecurityState)
    from android_bridge.groups import SecureGroups
    room = "smoke@conference.smoke.invalid"
    # The test suite's settings for an in-memory room: no pacing between
    # room posts and no background timer. Group logic is unchanged.
    SecureGroups.ROOM_INTERVAL = 0.0
    SecureGroups.MAINTAIN_SECONDS = 0
    SecureGroups.SYNC_SETTLE_SECONDS = 0.0
    occupants, queue = {}, collections.deque()
    busy = []

    def post(sender, body):
        queue.append((sender, body))
        if busy:
            return
        busy.append(1)
        try:
            while queue:
                frm, item = queue.popleft()
                for jid, member in list(occupants.items()):
                    member.on_room_body(room, frm.split("@")[0], item, 0.0,
                                        own=(jid == frm))
        finally:
            busy.clear()

    members, events = {}, {}
    names = ("alice@smoke.invalid", "bob@smoke.invalid", "carol@smoke.invalid")

    def private(frm, to, body):
        members[to].on_signal(frm, body)

    for jid in names:
        events[jid] = []
        members[jid] = SecureGroups(
            send_room=lambda r, body, jid=jid: post(jid, body),
            send_private=lambda peer, body, jid=jid: private(jid, peer, body),
            emit=events[jid].append,
            peer_security=lambda peer: SecurityState.SMP_VERIFIED,
            state_dir=tempfile.mkdtemp())
        members[jid].open(jid)
    occupants[names[0]] = members[names[0]]
    members[names[0]].create(room)
    for jid in names[1:]:
        occupants[jid] = members[jid]
        members[names[0]].invite(room, jid)
        if not any(isinstance(e, GroupInvite) for e in events[jid]):
            raise _Failed("the invitation did not arrive")
        members[jid].accept(room)
    for jid in names:
        if not members[jid].is_secure(room) or len(members[jid].members(room)) != 3:
            raise _Failed("%s is not in a three-member group" % jid.split("@")[0])
    members[names[0]].send(room, "smoke: hello group")
    for jid in names[1:]:
        if not any(isinstance(e, RoomMessageReceived) and e.body == "smoke: hello group"
                   for e in events[jid]):
            raise _Failed("the group message did not arrive")
    return "MLS group of three, a message received by both others"


if __name__ == "__main__":
    sys.exit(main())
