# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The WeeChat plugin sends nothing in the clear to a conversation that asked
for OTR (docs/SECURITY_ISSUES.md J25).

Its outgoing hook sent a line in the clear whenever the session was not
encrypted: before the handshake finished (type right after /otr start, and
the line went out plaintext), and after the session ended. And a CTCP --
/me -- always passed through as plaintext, encrypted session or not. Now,
as in the terminal clients (otrv4plus_mode), /otr start or the peer's own
OTR frame marks the conversation, /otr end clears it, a line or /me to a
marked conversation with no encrypted session is held back, and /me with a
session goes encrypted.

The plugin is a WeeChat script: it is loaded here against a stand-in for
WeeChat's `weechat` module, with its state directory under a temporary HOME.
"""
import importlib.util
import os
import sys
import tempfile
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "client", "weechat_otrv4plus.py")


class _Weechat(types.ModuleType):
    WEECHAT_RC_OK = 0

    def __init__(self):
        super().__init__("weechat")
        self.printed, self.commands = [], []

    def __getattr__(self, name):                   # register, hook_*, ...
        return lambda *a, **k: ""

    def prnt(self, buf, text):
        self.printed.append(text)

    def command(self, buf, text):
        self.commands.append(text)


class _Manager:
    def __init__(self):
        self.sessions, self.dake_engines = {}, {}
        self.level = {}
        self.encrypted_out = []

    def has_session(self, peer):
        return peer in self.level

    def get_security_level(self, peer):
        return self.level[peer]

    def encrypt_message(self, peer, msg):
        self.encrypted_out.append((peer, msg))
        return "?OTRv4 ct"

    def handle_outgoing_message(self, peer, text):
        return "?OTRv4 dake1", True

    def end_session(self, peer):
        self.level.pop(peer, None)


@pytest.fixture
def plugin(monkeypatch):
    pytest.importorskip("otrv4_")
    wc = _Weechat()
    monkeypatch.setitem(sys.modules, "weechat", wc)
    monkeypatch.setenv("HOME", tempfile.mkdtemp())
    spec = importlib.util.spec_from_file_location("weechat_otrv4plus_under_test", PLUGIN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._manager = _Manager()
    mod.buffer_server = lambda buf: "srv"           # what WeeChat would say
    mod.send_otr_to_peer = lambda server, nick, msg: wc.commands.append("OTR " + nick)
    mod._weechat = wc
    yield mod
    executor = getattr(mod, "_executor", None)
    if executor is not None:
        executor.shutdown(wait=False)


def _out(plugin, line):
    return plugin.modifier_privmsg_out_cb(None, "irc_out_PRIVMSG", "srv", line)


def test_a_line_typed_while_the_handshake_runs_is_not_sent_in_the_clear(plugin):
    plugin.cmd_otr_cb(None, "buf", "start bob")
    plugin._manager.level["bob"] = plugin.UIConstants.SecurityLevel.PLAINTEXT  # DAKE in flight
    assert _out(plugin, "PRIVMSG bob :the code is 1234") == ""
    assert any("NOT sent" in p for p in plugin._weechat.printed)


def test_after_the_session_ends_a_line_is_not_sent_in_the_clear(plugin):
    plugin._mode.request("bob")                      # they had OTR; it is gone
    assert _out(plugin, "PRIVMSG bob :hello") == ""


def test_otr_end_makes_it_plain_again(plugin):
    plugin._mode.request("bob")
    plugin.cmd_otr_cb(None, "buf", "end bob")
    assert _out(plugin, "PRIVMSG bob :hello") == "PRIVMSG bob :hello"


def test_a_conversation_that_never_asked_is_plain_as_before(plugin):
    assert _out(plugin, "PRIVMSG bob :hello") == "PRIVMSG bob :hello"
    assert _out(plugin, "PRIVMSG #otr :hi all") == "PRIVMSG #otr :hi all"


def test_me_with_a_session_goes_encrypted(plugin):
    plugin._mode.request("bob")
    plugin._manager.level["bob"] = plugin.UIConstants.SecurityLevel.ENCRYPTED
    assert _out(plugin, "PRIVMSG bob :\x01ACTION waves\x01") == ""
    assert plugin._manager.encrypted_out == [("bob", "/me waves")]


def test_me_without_a_session_in_an_otr_conversation_is_not_sent(plugin):
    plugin._mode.request("bob")
    assert _out(plugin, "PRIVMSG bob :\x01ACTION waves\x01") == ""
    assert plugin._manager.encrypted_out == []


def test_the_peers_otr_frame_marks_the_conversation(plugin):
    plugin.modifier_privmsg_in_cb(None, "irc_in_PRIVMSG", "srv",
                                  ":bob!u@h PRIVMSG me :?OTRv4 AAAA")
    assert plugin._mode.is_otr("bob")


@pytest.mark.parametrize("channel", ["#otr", "&local", "+modeless", "!ABCDEsafe"])
def test_an_otr_frame_posted_to_any_channel_is_left_alone(plugin, channel):
    """J17, in the plugin: a handshake posted to a channel would have made
    every OTRv4+ user there answer the poster, and marked them OTR."""
    line = ":bob!u@h PRIVMSG %s :?OTRv4 AAAA" % channel
    assert plugin.modifier_privmsg_in_cb(None, "irc_in_PRIVMSG", "srv", line) == line
    assert not plugin._mode.is_otr("bob")
    assert plugin._frag_bufs == {}
