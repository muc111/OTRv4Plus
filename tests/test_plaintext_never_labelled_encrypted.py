# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A message that came unencrypted is never shown as encrypted
(docs/SECURITY_ISSUES.md J34).

The apps label a live 1:1 message by the session's state when the chat stores
it (ChatState.receive: "What the ENGINE says about that peer, captured now").
The engine passes plaintext through only while no session is encrypted, but
the label is read a moment later, on the UI's side of the event queue: a
handshake completing in between -- the server, or the contact, can time
plaintext to arrive just before one -- labelled that plaintext "encrypted".
The bridge now says how each message came: "live" only when it was decrypted
from OTR, "plain" when it was not, and the chat labels every message that
is not "live" as plaintext, whatever the session is by then.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from android_bridge.app import OtrApp  # noqa: E402
from android_bridge.events import MessageReceived  # noqa: E402
from tests.test_android_bridge import FakeEngine, FakeTransport, RecordingSink  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _app():
    engine, sink = FakeEngine(), RecordingSink()
    return OtrApp(engine, FakeTransport(), sink), engine, sink


def test_a_message_that_came_unencrypted_is_plain():
    app, engine, sink = _app()
    engine.incoming = b"hello"
    app.receive_message("bob", "hello")
    assert [(e.body, e.source) for e in sink.of(MessageReceived)] == [("hello", "plain")]


def test_a_decrypted_message_is_live():
    app, engine, sink = _app()
    engine.incoming = b"hello"
    app.receive_message("bob", "?OTRv4 AAAA")
    assert [(e.body, e.source) for e in sink.of(MessageReceived)] == [("hello", "live")]


def test_the_chat_labels_anything_not_live_as_plaintext():
    """ChatState.receive reads the session's state for "live" alone."""
    path = os.path.join(ROOT, "android", "app", "src", "main", "java", "org",
                        "otrv4plus", "android", "chat", "ChatState.kt")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    assert 'val live = event.source == "live"' in src
    assert ("security = if (live) SecurityLabel.forInbound(securityOf(jid))\n"
            "                           else SecurityLabel.PLAINTEXT") in src
