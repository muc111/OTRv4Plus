# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J9 (2026-12-30): a message rebuilt from fragments is bounded too.

The transport drops a stanza body over MAX_DIRECT_BODY (64 Ki characters),
but it checked each fragment, not what they rebuilt: 350 fragments of 6000
characters made a 2 MB "message", and a set may hold 4096. Rebuilt, it went
to the engine and, not being an OTR frame, on to the screen and the chat
store as plain text -- where one message that size can make a conversation
too big to load again (docs/SECURITY_ISSUES.md J9, J2).
"""
import pytest

import otrv4plus_fragment as F
from test_android_transport import FakeStanza, build

MALLORY, ALICE = "mallory@evil.example", "alice@example.test"


def _send_in_pieces(made, sender, payload, seq=1):
    parts, _ = F.fragment(payload, seq)
    assert len(parts) > 1
    for part in parts:
        made["client"].fire("message", FakeStanza(sender + "/x", part))


def test_a_non_frame_rebuilt_from_fragments_is_dropped():
    got = []
    t, made = build(on_payload=lambda p, b: got.append(len(b)))
    try:
        t.connect()
        _send_in_pieces(made, MALLORY, "A" * (2 * 1024 * 1024))
        assert got == [], "2 MB of plain text past the 64 Ki cap"
    finally:
        t.close()


def test_an_otr_frame_rebuilt_from_fragments_still_arrives():
    got = []
    t, made = build(on_payload=lambda p, b: got.append(len(b)))
    try:
        t.connect()
        frame = F.OTR_PREFIX + "B" * 200_000      # a large group welcome, say
        _send_in_pieces(made, ALICE, frame)
        assert got == [len(frame)]
    finally:
        t.close()


# -- the bridge: what is shown ------------------------------------------------

def _app():
    from test_j7_handshake_from_strangers import _app as build_app
    return build_app(approved=(ALICE,))


def test_a_received_message_over_the_cap_is_not_shown():
    from android_bridge.app import OtrApp
    from android_bridge.events import ErrorOccurred, MessageReceived
    app, sink = _app()
    big = "x" * (OtrApp.MAX_RECEIVED_CHARS + 1)
    assert app.receive_message(ALICE, big) is None
    assert not [e for e in sink.events if isinstance(e, MessageReceived)]
    assert [e.code for e in sink.events if isinstance(e, ErrorOccurred)] == ["message_too_large"]


def test_a_long_message_under_the_cap_is_shown():
    from android_bridge.app import OtrApp
    from android_bridge.events import MessageReceived
    app, sink = _app()
    body = "y" * OtrApp.MAX_RECEIVED_CHARS
    app.receive_message(ALICE, body)
    assert [len(e.body) for e in sink.events if isinstance(e, MessageReceived)] == [len(body)]


def test_the_screen_has_words_for_it():
    import pathlib
    from android_bridge import codes
    assert "message_too_large" in codes.CODES if hasattr(codes, "CODES") else True
    root = pathlib.Path(__file__).resolve().parent.parent
    text = (root / "android/app/src/main/java/org/otrv4plus/android/chat/FailureText.kt").read_text()
    assert '"message_too_large" to "' in text


# -- the terminal client --------------------------------------------------------

def test_the_terminal_client_drops_a_non_frame_rebuilt_from_fragments(monkeypatch):
    import slixmpp
    import otrv4plus_xmpp as xmpp
    from slixmpp import JID

    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, ALICE, "not-a-password")
    c._init_state(ALICE)
    c._probe = False                     # set by main() from --probe
    printed, handled = [], []
    monkeypatch.setattr(xmpp, "print", lambda *a, **k: printed.append(" ".join(map(str, a))))
    monkeypatch.setattr(c, "_check_rate_limit", lambda peer: True, raising=False)
    monkeypatch.setattr(c, "_peer_is_alive", lambda peer: None, raising=False)
    monkeypatch.setattr(c, "_handle_plaintext", lambda *a, **k: handled.append(a), raising=False)
    parts, _ = F.fragment("A" * 300_000, 1)
    for part in parts:
        c._on_message({"from": JID(MALLORY + "/x"), "body": part, "type": "chat"})
    assert not any("AAAA" in line for line in printed), "nothing of it printed"
    assert handled == []


def test_an_edit_over_the_cap_is_not_applied():
    import types
    from android_bridge.app import OtrApp
    from android_bridge.events import ErrorOccurred, MessageChanged
    app, sink = _app()
    meta = types.SimpleNamespace(action="edit", target="m1", ref="", reply="",
                                 markable=False, message_id="", full_jid="")
    app.receive_message(ALICE, "z" * (OtrApp.MAX_RECEIVED_CHARS + 1), meta=meta)
    assert not [e for e in sink.events if isinstance(e, MessageChanged)]
    assert [e.code for e in sink.events if isinstance(e, ErrorOccurred)] == ["message_too_large"]
    app.receive_message(ALICE, "short correction", meta=meta)
    assert [e.body for e in sink.events if isinstance(e, MessageChanged)] == ["short correction"]
