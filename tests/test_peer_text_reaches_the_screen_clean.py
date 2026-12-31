# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Nobody else's text takes a bidirectional override or a control character to
the apps' screens (docs/SECURITY_ISSUES.md J27).

A plain room's text lost them where it arrived (transport_rooms._clean). A
1:1 message, which arrives decrypted from OTR, a secure group's, decrypted
from MLS, and every correction and reaction lost nothing: U+202E made
"pay 001" read "pay 100", "gpj.exe" read "exe.jpg", and an override left open
ran on past its bubble. The events every route ends in -- MessageReceived,
RoomMessageReceived, MessageChanged -- now drop C0 controls but newline and
tab, DEL, and U+202A-202E / U+2066-2069. Joiners stay: emoji are built from
them.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from android_bridge.events import (  # noqa: E402
    MessageChanged, MessageReceived, RoomMessageReceived,
)

RLO, PDF, LRI, PDI = "\u202e", "\u202c", "\u2066", "\u2069"
FAMILY = "\U0001F468\u200d\U0001F469\u200d\U0001F467"     # joined with U+200D


@pytest.mark.parametrize("ch", [chr(c) for c in range(0x202A, 0x202F)]
                         + [chr(c) for c in range(0x2066, 0x206A)])
def test_every_embedding_override_and_isolate_is_dropped(ch):
    assert MessageReceived(peer="bob@x", body="a%sb" % ch).body == "ab"


def test_a_1to1_message_cannot_reverse_what_it_says():
    m = MessageReceived(peer="bob@x", body="pay %s001%s now" % (RLO, PDF))
    assert m.body == "pay 001 now"


def test_a_secure_group_message_loses_them_too():
    m = RoomMessageReceived(peer="room@muc.x", sender="bob", encrypted=True,
                            body="invoice%sfdp.exe%s" % (LRI, PDI))
    assert m.body == "invoicefdp.exe"


def test_a_correction_and_a_reaction_lose_them_too():
    edit = MessageChanged(peer="bob@x", action="edit", target_id="1",
                          body="%sesrever" % RLO)
    react = MessageChanged(peer="bob@x", action="react", target_id="1",
                           emojis=("%s\U0001F44D" % RLO, "\u2764"))
    assert edit.body == "esrever"
    assert react.emojis == ("\U0001F44D", "\u2764")


def test_controls_go_but_lines_tabs_and_emoji_stay():
    m = MessageReceived(peer="bob@x",
                        body="one\r\ntwo\tthree\x00\x07\x1b[2J\x7f " + FAMILY)
    assert m.body == "one\ntwo\tthree[2J " + FAMILY


def test_right_to_left_text_itself_is_untouched():
    text = "\u05e9\u05dc\u05d5\u05dd \u0645\u0631\u062d\u0628\u0627 hello"
    assert MessageReceived(peer="bob@x", body=text).body == text


def test_the_engine_route_delivers_it_clean():
    from tests.test_android_bridge import FakeEngine, FakeTransport, RecordingSink
    from android_bridge.app import OtrApp
    engine, sink = FakeEngine(), RecordingSink()
    app = OtrApp(engine, FakeTransport(), sink)
    engine.incoming = ("pay %s001%s now" % (RLO, PDF)).encode()
    app.receive_message("bob", "?OTRv4 x")
    assert [e.body for e in sink.of(MessageReceived)] == ["pay 001 now"]
