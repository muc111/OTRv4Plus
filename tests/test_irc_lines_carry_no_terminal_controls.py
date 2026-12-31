# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""No line from an IRC server carries a terminal control (docs/SECURITY_ISSUES.md J19).

The IRC client's own handler showed a channel or private message, a topic
and some server replies without sanitising them: anyone in a channel could
send ESC sequences to the user's terminal -- OSC 52 writes the clipboard on
terminals that allow it, ESC [ 2 J clears the screen -- C1 controls, a bare
CR that overwrites the line, or bidirectional overrides. The receive loop
now removes them from every line, once, before anything reads it; CTCP's
\\x01, tab and IRC's formatting codes stay (the display strips those).
"""
import pytest

from test_irc_recv_utf8_across_reads import _Socket, _lines

irc = pytest.importorskip("otrv4plus_irc")

HOSTILE = ("hi\x1b]52;c;ZWNobyBwd25lZAo=\x07\x1b[2J\x9b31m\rfake\u202eevil"
           "\x00\x08\x0b\x0c\x0e\x7f")


def test_a_lines_terminal_controls_are_removed_and_its_text_kept():
    got = _lines([(":m!u@h PRIVMSG #otr :%s\r\n" % HOSTILE).encode("utf-8")])
    assert got == [":m!u@h PRIVMSG #otr :hi]52;c;ZWNobyBwd25lZAo=[2J31mfakeevil"]


def test_ctcp_tab_and_irc_formatting_codes_stay():
    line = ":m!u@h PRIVMSG #otr :\x01ACTION waves\x01 \x02b\x02 \x0304c\x03 \x1di\x1d\tx\x0f"
    assert _lines([(line + "\r\n").encode("utf-8")]) == [line]


def test_an_otr_frame_is_untouched():
    line = ":m!u@h PRIVMSG me :?OTRv4 AAAA+/=="
    assert _lines([(line + "\r\n").encode("utf-8")]) == [line]


def test_what_the_client_shows_from_a_channel_has_none(monkeypatch):
    shown = []

    import threading

    class Client(irc.EnhancedOTRv4IRCClient):
        def debug(self, *_a, **_k):
            pass
    c = Client.__new__(Client)
    c._running_event, c._connected_event, c._shutdown_event = (
        threading.Event(), threading.Event(), threading.Event())
    c.running = c.connected = True
    c.sock = _Socket(c, [(":m!u@h PRIVMSG #otr :%s\r\n" % HOSTILE).encode("utf-8"),
                         (":srv 332 me #otr :topic%s\r\n" % HOSTILE).encode("utf-8")])
    c.nick, c.ignored_users, c.auto_reply_config, c.channels = "me", set(), {}, {}
    c.add_message = lambda panel, text, *a, **k: shown.append(text)

    class _Log:
        def network_message(self, *a, **k):
            pass
    c.logger = _Log()
    c._recv_loop()
    assert len(shown) == 2
    for text in shown:
        for bad in ("\x1b]", "\x1b[2J", "\x9b", "\r", "\u202e", "\x07"):
            assert bad not in text, (bad, text)
