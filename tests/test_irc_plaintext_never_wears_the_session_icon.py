# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""In the IRC client a line that came unencrypted is marked so, whatever the
conversation's session is (docs/SECURITY_ISSUES.md J35).

`add_message` gives a private line the session's icon -- 🟡 encrypted, 🟢
fingerprint trusted, 🔵 SMP verified -- and `_display_plaintext` let it,
so a plaintext PRIVMSG "from" a verified contact showed 🔵. The prefix of a
PRIVMSG is the server's to write: the IRC server, any server linked to it,
or anyone on a link without TLS could put a plaintext line in a verified
conversation and have it look verified. A plaintext line now carries 🔴,
the conversation's state is left as it is, and a line in a conversation
with an encrypted session says it came outside it.
"""
import threading
import types

import pytest

irc = pytest.importorskip("otrv4plus_irc")
L = irc.UIConstants.SecurityLevel
RED = irc.UIConstants.SECURITY_ICONS[L.PLAINTEXT]
BLUE = irc.UIConstants.SECURITY_ICONS[L.SMP_VERIFIED]


def _client(level=None):
    c = irc.EnhancedOTRv4IRCClient.__new__(irc.EnhancedOTRv4IRCClient)
    c._running_event, c._connected_event, c._shutdown_event = (
        threading.Event(), threading.Event(), threading.Event())
    c.ignored_users = set()
    c.emitted, c.updates = [], []
    c._emit = lambda panel, text: c.emitted.append((panel, text))
    c.session_manager = types.SimpleNamespace(
        has_session=lambda peer: level is not None,
        get_security_level=lambda peer: level)
    c.panel_manager = types.SimpleNamespace(
        panels={}, active_panel="bob",
        update_panel_security=lambda peer, lvl: c.updates.append((peer, lvl)))
    return c


def test_a_plaintext_line_in_a_verified_conversation_is_red_not_blue():
    c = _client(L.SMP_VERIFIED)
    c._display_plaintext("bob", "me", "send me the code")
    line = c.emitted[0][1]
    assert line.startswith(RED) and BLUE not in line


def test_it_says_the_line_came_outside_the_session():
    c = _client(L.SMP_VERIFIED)
    c._display_plaintext("bob", "me", "send me the code")
    assert any("UNENCRYPTED" in text for _, text in c.emitted)


def test_the_conversation_stays_verified():
    c = _client(L.SMP_VERIFIED)
    c._display_plaintext("bob", "me", "hi")
    assert c.updates == []          # its panel's state is not touched


def test_a_plaintext_me_is_red_too():
    c = _client(L.ENCRYPTED)
    c._display_plaintext("bob", "me", "\x01ACTION waves\x01")
    assert c.emitted[0][1].startswith(RED)


def test_without_a_session_there_is_no_warning():
    c = _client(None)
    c._display_plaintext("bob", "me", "hi")
    assert c.emitted[0][1].startswith(RED)
    assert not any("UNENCRYPTED" in text for _, text in c.emitted)


def test_a_decrypted_line_still_wears_the_session_icon():
    c = _client(L.SMP_VERIFIED)
    c.add_message("bob", "bob: hi")
    assert c.emitted[0][1].startswith(BLUE)
