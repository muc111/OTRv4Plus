# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I10: in the apps, Python's logging writes each record's template, never
its data, and on the desktop what the engine prints goes nowhere
(docs/SECURITY_ISSUES.md I10).

Nothing in the apps configured logging, so WARNING and worse went to stderr
through logging's last-resort handler: logcat on the phone, the system
journal on the desktop. slixmpp's records carry data ("Parse error: %r" the
server's raw bytes, a timed-out request whole, an error's text), and the
desktop's engine host pointed Python's stdout at stderr too, where the
voice engine's call lines name the peer. Here: the rewrite itself, the
installed handler on real log calls, the apps' real slixmpp stack fed
malformed XML, the phone's release switch, and the desktop host's start.
"""
import asyncio
import io
import logging
import os
import subprocess
import sys
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "client"))

from android_bridge import app_calls, log_hygiene  # noqa: E402

SECRET = "bob@example.i2p canary-c81d"
HEADER = (b"<?xml version='1.0'?><stream:stream xmlns='jabber:client' "
          b"xmlns:stream='http://etherx.jabber.org/streams' from='example.test' "
          b"id='s1' version='1.0'>")


@pytest.fixture
def clean():
    log_hygiene.remove()
    yield
    log_hygiene.remove()


def _record(name, msg, args=None, exc_info=None, level=logging.ERROR):
    return logging.LogRecord(name, level, __file__, 1, msg, args, exc_info)


def test_a_template_keeps_its_wording_and_loses_its_data():
    record = _record("slixmpp.xmlstream.xmlstream", "Parse error: %r", (SECRET.encode(),))
    out = log_hygiene.template_only(record)
    assert out.getMessage() == "Parse error: %r"
    assert record.args == (SECRET.encode(),), "the shared record is left alone"


def test_another_packages_message_without_arguments_is_withheld():
    # slixmpp's XEP-0050 plugin builds the data into the message itself.
    record = _record("slixmpp.plugins.xep_0050.adhoc",
                     "Error deleting adhoc command session: %s" % SECRET)
    assert log_hygiene.template_only(record).getMessage() == log_hygiene.WITHHELD
    # An object logged as the message: its str could carry anything.
    assert log_hygiene.template_only(_record("slixmpp", ValueError(SECRET))).getMessage() \
        == log_hygiene.WITHHELD


def test_this_projects_fixed_messages_stay():
    record = _record("android_bridge.app", "transport disconnect failed", level=logging.WARNING)
    assert log_hygiene.template_only(record).getMessage() == "transport disconnect failed"


def test_an_exception_is_named_by_its_type_alone():
    try:
        raise ValueError(SECRET)
    except ValueError:
        info = sys.exc_info()
    out = log_hygiene.template_only(_record("android_bridge.xmlguard",
                                            "could not close a refused stream", exc_info=info))
    assert out.getMessage() == "could not close a refused stream [ValueError]"
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.emit(out)
    assert SECRET not in stream.getvalue() and "Traceback" not in stream.getvalue()


def test_installed_logging_writes_no_data(clean, monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)
    previous = logging.lastResort
    assert log_hygiene.install()
    assert not log_hygiene.install(), "idempotent"
    logging.getLogger("slixmpp.xmlstream.xmlstream").error("Parse error: %r", SECRET.encode())
    logging.getLogger("slixmpp.basexmpp").error("%s: %s", "item-not-found", SECRET)
    try:
        raise KeyError(SECRET)
    except KeyError:
        logging.getLogger("slixmpp.xmlstream.stanzabase").exception(
            "Error handling {%s}%s stanza", "jabber:client", "message")
    lone = logging.getLogger("otrv4.i10.unconfigured")
    lone.propagate = False                    # no handler: logging's last resort
    lone.warning("peer %s", SECRET)
    text = stream.getvalue()
    assert SECRET not in text and "Traceback" not in text, text
    assert "Parse error: %r" in text and "[KeyError]" in text and "peer %s" in text
    assert log_hygiene.remove() and not log_hygiene.remove()
    assert logging.lastResort is previous


def test_the_apps_slixmpp_logs_no_server_bytes(clean, monkeypatch):
    """The apps' real stream, a server sending malformed XML: slixmpp's
    'Parse error: %r' would have carried the bytes."""
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)
    log_hygiene.install()
    from android_bridge.transport import _default_client_factory
    client = _default_client_factory()("a@example.test/p", "x")
    client.send = lambda *a, **k: None
    client.send_raw = lambda *a, **k: None
    client.abort = lambda: None
    client.disconnect = lambda *a, **k: None

    async def drive():
        client.loop = asyncio.get_running_loop()
        client.init_parser()
        client.data_received(HEADER)
        client.data_received(("<presence from='%s'><status>%s</status></presence><a></b>"
                              % (SECRET.split()[0], SECRET)).encode())

    asyncio.run(drive())
    text = stream.getvalue()
    assert "Parse error: %r" in text, text
    assert SECRET.split()[0] not in text and "canary" not in text, text


@pytest.fixture
def phone(monkeypatch):
    monkeypatch.setattr(sys, "getandroidapilevel", lambda: 34, raising=False)
    monkeypatch.delenv("TERMUX_VERSION", raising=False)
    monkeypatch.delenv("OTRV4PLUS_HOST", raising=False)
    monkeypatch.setattr(app_calls, "_ORIGINAL_STDOUT", None)
    saved = sys.stdout
    log_hygiene.remove()
    yield
    sys.stdout = saved
    log_hygiene.remove()


def test_a_release_phone_logs_templates_and_a_debug_one_does_not(phone):
    app_calls.CallsMixin.set_debug_logging(None, False)
    assert log_hygiene.installed()
    app_calls.CallsMixin.set_debug_logging(None, True)
    assert not log_hygiene.installed()


@pytest.mark.parametrize("env", [{"OTRV4PLUS_HOST": "desktop"}, {"TERMUX_VERSION": "0.118"}])
def test_off_the_phone_the_switch_leaves_logging_alone(phone, monkeypatch, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    app_calls.CallsMixin.set_debug_logging(None, False)
    assert not log_hygiene.installed()


def test_the_desktop_host_prints_nowhere_and_logs_templates():
    script = textwrap.dedent("""
        import os, sys, logging
        sys.path[:0] = [%r, %r]
        from desktop_bridge import host as H
        H.Host.start = lambda self: None
        H.Host.serve = lambda self, stdin: None
        H._no_core_dumps = lambda: None
        rc = H.main()
        from android_bridge import log_hygiene
        print("printed %s")
        logging.getLogger("slixmpp").error("Parse error: %%r", b"%s")
        sys.stderr.write("rc=%%d installed=%%s devnull=%%s\\n"
                         %% (rc, log_hygiene.installed(), sys.stdout.name == os.devnull))
    """) % (ROOT, os.path.join(ROOT, "client"), SECRET, SECRET)
    done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr[-600:]
    assert "rc=0 installed=True devnull=True" in done.stderr, done.stderr[-600:]
    assert "canary" not in done.stdout + done.stderr, (done.stdout, done.stderr[-600:])
    assert "Parse error: %r" in done.stderr
