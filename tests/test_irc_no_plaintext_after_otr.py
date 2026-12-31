# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC client sends nothing in the clear to a conversation that asked for
OTR (docs/SECURITY_ISSUES.md J22).

Two leaks. When the peer QUIT, their session was torn down and the next line
typed in that conversation went out as a plaintext PRIVMSG -- to whoever then
held the nick. And /me in an encrypted conversation was always sent as a
plaintext CTCP ACTION. Now a conversation is marked as OTR when the user
runs /otr or the peer sends an OTR frame (otrv4plus_mode, as the XMPP client
uses it); until /endotr nothing typed to it goes in the clear (/msg is the
deliberate way), the mark follows a nick change, and /me there goes
encrypted.
"""
import threading
import types

import pytest

irc = pytest.importorskip("otrv4plus_irc")
from otrv4plus_mode import OtrMode  # noqa: E402

BOB = "bob"


class _Sessions:
    def __init__(self):
        self.live, self.encrypted = set(), []

    def has_session(self, peer):
        return peer in self.live

    def encrypt_message(self, peer, msg):
        self.encrypted.append((peer, msg))
        return "?OTRv4 ct"

    def get_security_level(self, peer):
        return irc.UIConstants.SecurityLevel.ENCRYPTED

    def terminate_session(self, peer, why):
        self.live.discard(peer)


def _client(active=BOB):
    c = irc.EnhancedOTRv4IRCClient.__new__(irc.EnhancedOTRv4IRCClient)
    c._running_event, c._connected_event, c._shutdown_event = (
        threading.Event(), threading.Event(), threading.Event())
    c.connected = True
    c.nick = "me"
    c._otr_mode = OtrMode()
    c.session_manager = _Sessions()
    c.sent, c.shown = [], []
    c.send = lambda line: c.sent.append(line) or True
    c.send_otr_message = lambda peer, enc: c.sent.append("OTR %s %s" % (peer, enc)) or True
    c.add_message = lambda panel, text, *a, **k: c.shown.append((panel, text))
    panel = types.SimpleNamespace(name=active, type="channel" if active[:1] == "#" else "private")
    c.panel_manager = types.SimpleNamespace(
        get_active_panel=lambda: panel, active_panel=active, panels={active: panel},
        update_panel_security=lambda *a, **k: None)
    c.debug = lambda *a, **k: None
    c._secret_request = None                   # no passphrase being read
    c._get_pending = lambda: None              # and no y/n question open
    return c


def test_after_the_peers_session_ends_a_typed_line_is_not_sent_in_the_clear():
    c = _client()
    c._otr_mode.request(BOB)                 # they had OTR; their session is gone
    c.handle_chat_message("the code is 1234")
    assert c.sent == []
    assert any("Not sent" in text for _, text in c.shown)


def test_a_conversation_that_never_asked_for_otr_is_plain_as_before():
    c = _client()
    c.handle_chat_message("hello")
    assert c.sent == ["PRIVMSG bob :hello"]


def test_endotr_makes_it_plain_again():
    c = _client()
    c._otr_mode.request(BOB)
    c.handle_command("endotr bob")
    c.handle_chat_message("hello")
    assert c.sent == ["PRIVMSG bob :hello"]


def test_the_peers_otr_frame_marks_the_conversation():
    c = _client()
    c.ignored_users, c.auto_reply_config = set(), {}
    c._dispatch_otr_fragment = lambda sender, message: None

    class _Log:
        def network_message(self, *a, **k):
            pass
    c.logger = _Log()
    c.handle_message(":bob!u@h PRIVMSG me :?OTRv4 AAAA")
    assert c._otr_mode.is_otr(BOB)


def test_me_in_an_encrypted_conversation_goes_encrypted():
    c = _client()
    c.session_manager.live.add(BOB)
    c.handle_command("me waves")
    assert c.session_manager.encrypted == [(BOB, "/me waves")]
    assert not any("\x01ACTION" in line for line in c.sent)


def test_me_after_the_session_ended_is_not_sent():
    c = _client()
    c._otr_mode.request(BOB)
    c.handle_command("me waves")
    assert c.sent == []


def test_me_in_a_channel_is_a_plain_action():
    c = _client("#otr")
    c.handle_command("me waves")
    assert c.sent == ["PRIVMSG #otr :\x01ACTION waves\x01"]


def test_a_nick_change_carries_the_mark():
    c = _client()
    c._otr_mode.request(BOB)
    c.channels = {}
    c._warn_nick_change_keeps_session = lambda *a, **k: None
    c._on_identity("NICK", BOB, "bob!u@h", [], "bob2", {})
    assert c._otr_mode.is_otr("bob2") and c._otr_mode.is_otr(BOB)



def test_the_users_own_otr_marks_the_conversation_before_anything_can_fail():
    c = _client()
    c.panel_manager.add_panel = lambda *a, **k: None
    c._switch_panel = lambda *a, **k: None

    def refuse(peer, text):
        raise RuntimeError("no handshake today")
    c.session_manager.handle_outgoing_message = refuse
    try:
        c.start_guided_otr_session(BOB)
    except RuntimeError:
        pass
    assert c._otr_mode.is_otr(BOB)
    c.handle_chat_message("still secret")
    assert not any(line.startswith("PRIVMSG bob :") for line in c.sent)


def test_me_is_never_taken_as_a_pending_passphrase():
    """/me goes through the sender itself, not the client's override, which
    would first offer the line to a passphrase read the user armed."""
    c = _client()
    c.session_manager.live.add(BOB)
    taken = []
    c._consume_secret_line = lambda line: taken.append(line) or True
    c.handle_command("me waves")
    assert taken == []
    assert c.session_manager.encrypted == [(BOB, "/me waves")]

