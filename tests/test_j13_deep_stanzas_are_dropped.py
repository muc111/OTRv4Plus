# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J13 (docs/SECURITY_ISSUES.md): a stanza nested deeper than
MAX_STANZA_DEPTH is dropped by the stream guard, before slixmpp builds it.

slixmpp's reply() -- behind every answer to an IQ and every receipt --
deep-copies the stanza, and the copy recurses in C once per level. On a
thread with Android's 1 MiB stack a stranger's IQ at our full address, some
30,000 levels deep (200 KiB, under what servers relay), overflowed it and
killed the process: a segmentation fault no except clause can catch. Both
clients take the guard (the terminal client refuses to connect without it,
I6)."""
import os
import subprocess
import sys
import textwrap

from slixmpp.xmlstream import ET

import otrv4plus_xmpp as xmpp
from android_bridge import trace, xmlguard
from android_bridge.transport import _default_client_factory

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FULL = "alice@example.test/phone"


def _nest(depth):
    """An element [depth] levels deep, built without recursion."""
    root = el = ET.Element("{urn:x}a")
    for _ in range(depth - 1):
        el = ET.SubElement(el, "{urn:x}a")
    return root


def _iq(depth):
    """A stranger's disco#info query whose children nest so that the IQ is
    [depth] levels deep in all (iq is 1, query is 2)."""
    iq = ET.fromstring("<iq xmlns='jabber:client' from='zed@evil.example/bot' to='%s' id='q1' "
                       "type='get'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>" % FULL)
    if depth > 2:
        iq[0].append(_nest(depth - 2))
    return iq


def _client():
    client = _default_client_factory()(FULL, "not-a-password")
    received = []
    client.recv_stanza = received.append
    return client, received


def test_depth_is_measured_without_recursion():
    assert not xmlguard.nests_deeper_than(_nest(128), 128)
    assert xmlguard.nests_deeper_than(_nest(129), 128)
    # Far past any recursion limit, and wide: neither raises.
    assert xmlguard.nests_deeper_than(_nest(200_000), 128)
    wide = ET.Element("w")
    for _ in range(10_000):
        ET.SubElement(wide, "c")
    assert not xmlguard.nests_deeper_than(wide, 2)


def test_a_too_deep_stanza_never_reaches_slixmpp():
    client, received = _client()
    client._spawn_event(_iq(xmlguard.MAX_STANZA_DEPTH + 1))
    assert received == []
    assert client._stream_dropped_deep == 1
    # The stream is not refused: one stanza is dropped, the account stays on.
    assert getattr(client, "_stream_refused", None) is None


def test_a_stanza_at_the_limit_is_handled():
    client, received = _client()
    client._spawn_event(_iq(xmlguard.MAX_STANZA_DEPTH))
    assert len(received) == 1 and received[0]["id"] == "q1"
    assert getattr(client, "_stream_dropped_deep", 0) == 0


def test_real_stanzas_are_far_inside_the_limit():
    """A forwarded carbon and an archive result, the deepest stanzas the
    clients handle, nest well under the limit."""
    carbon = ET.fromstring(
        "<message xmlns='jabber:client'><received xmlns='urn:xmpp:carbons:2'>"
        "<forwarded xmlns='urn:xmpp:forward:0'><delay xmlns='urn:xmpp:delay'/>"
        "<message xmlns='jabber:client'><body>x</body><x xmlns='http://jabber.org/protocol/muc#user'>"
        "<item><actor/></item></x></message></forwarded></received></message>")
    assert not xmlguard.nests_deeper_than(carbon, 8)
    assert xmlguard.MAX_STANZA_DEPTH >= 64


def test_the_drop_is_traced_without_content():
    trace.TRACE.clear()
    client, _ = _client()
    client._spawn_event(_iq(xmlguard.MAX_STANZA_DEPTH + 5))
    rows = [e for e in trace.TRACE.events() if e.get("event") == "stanza_too_deep"]
    assert len(rows) == 1
    flat = repr(rows[0])
    assert "evil.example" not in flat and "alice" not in flat and "disco" not in flat


def test_the_terminal_client_takes_the_same_guard():
    assert xmpp._STREAM_GUARDED
    assert issubclass(xmpp.OTRv4PlusXMPP, xmlguard.GuardedStream)
    assert xmpp.OTRv4PlusXMPP._spawn_event is xmlguard.GuardedStream._spawn_event


def test_a_deep_iq_no_longer_kills_the_process():
    """The crash itself, in a child process: the apps' real client, a 1 MiB
    thread stack (Android's), a stranger's IQ 30,000 levels deep. Without the
    guard the child dies of SIGSEGV (exit -11)."""
    script = textwrap.dedent("""
        import asyncio, sys, threading
        sys.path[:0] = [%r, %r]
        from slixmpp.xmlstream import ET
        from android_bridge.transport import _default_client_factory
        IQ = ("<iq xmlns='jabber:client' from='z@evil.example/b' to='a@example.test/p' id='q' "
              "type='get'><x xmlns='urn:unknown'>" + "<a>" * 30000 + "</a>" * 30000 + "</x></iq>")
        def run():
            client = _default_client_factory()("a@example.test/p", "x")
            client.send = lambda data, use_filters=True: None
            async def go():
                client.loop = asyncio.get_running_loop()
                client._spawn_event(ET.fromstring(IQ))
            asyncio.run(go())
        threading.stack_size(1024 * 1024)
        t = threading.Thread(target=run)
        t.start()
        t.join()
        print("survived")
    """) % (ROOT, os.path.join(ROOT, "client"))
    done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                          text=True, timeout=120)
    assert done.returncode == 0 and "survived" in done.stdout, (done.returncode, done.stderr[-400:])
