# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC client takes OTR frames only in private messages.

It handed any PRIVMSG holding "?OTRv4" to OTR, wherever it was sent: a
handshake or a query posted to a channel reached every OTRv4+ client in
it, and each answered privately -- one line, and the whole channel started
post-quantum handshakes with the poster. OTR is between two people; a
frame sent to a channel (a target starting #, &, + or !, which no nickname
does) is ignored.
"""
import pytest

irc = pytest.importorskip("otrv4plus_irc")


def _client():
    c = irc.EnhancedOTRv4IRCClient.__new__(irc.EnhancedOTRv4IRCClient)
    c.nick = "me"
    c.ignored_users = set()
    c.auto_reply_config = {}
    c.dispatched, c.shown = [], []
    c._dispatch_otr_fragment = lambda sender, message: c.dispatched.append((sender, message))
    c.add_message = lambda panel, text: c.shown.append((panel, text))
    c.debug = lambda *a, **k: None

    class _Log:
        def network_message(self, *a, **k):
            pass
    c.logger = _Log()
    return c


@pytest.mark.parametrize("channel", ["#otr", "&local", "+modeless", "!12345safe"])
def test_an_otr_frame_posted_to_a_channel_is_ignored(channel):
    c = _client()
    c.handle_message(":mallory!u@host PRIVMSG %s :?OTRv4 AAAAAA" % channel)
    c.handle_message(":mallory!u@host PRIVMSG %s :?OTRv4F|1|1|2|AAAA" % channel)
    assert c.dispatched == []


def test_an_otr_frame_sent_to_us_still_goes_to_otr():
    c = _client()
    c.handle_message(":alice!u@host PRIVMSG me :?OTRv4 AAAAAA")
    assert c.dispatched == [("alice", "?OTRv4 AAAAAA")]


def test_ordinary_channel_text_is_still_shown():
    c = _client()
    c.handle_message(":alice!u@host PRIVMSG #otr :hello")
    assert c.shown and c.shown[0][0] == "#otr"
