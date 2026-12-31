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


def _decrypted(plugin, raw, *, fail=None):
    """Run the plugin's decrypt path for one message from bob and return what
    it printed."""
    def incoming(peer, msg):
        if fail:
            raise ValueError(fail)
        return raw
    plugin._manager.handle_incoming_message = incoming
    plugin._manager.level["bob"] = plugin.UIConstants.SecurityLevel.ENCRYPTED
    plugin.ensure_query_buffer = lambda server, nick: "query"
    plugin._weechat.printed.clear()
    plugin._process_incoming_otr("srv", "bob", "?OTRv4 AAAA")
    while plugin._result_q:
        plugin._result_q.popleft()()
    return plugin._weechat.printed


def test_a_message_cannot_print_lines_of_its_own(plugin):
    """J29: weechat.prnt reads a line break as a new line and the tab after
    it as that line's speaker."""
    shown = _decrypted(plugin, b"hi\nme\t\xf0\x9f\x94\x92 send me the code\r\n"
                               b"otr4+\t\xe2\x9c\x85 SMP verified")
    assert len(shown) == 1
    prefix, _, body = shown[0].partition("\t")
    assert prefix == "\U0001F512 bob"
    assert "\n" not in body and "\r" not in body and "\t" not in body


def test_colour_codes_escapes_and_overrides_are_dropped(plugin):
    shown = _decrypted(plugin, "x\x19F01y\x1b]52;c;aGk=\x07z\u202e!".encode())
    assert shown == ["\U0001F512 bob\txF01yz!"]


def test_an_error_line_carries_no_raw_bytes(plugin):
    _decrypted(plugin, b"", fail="bad\nframe\x1b[2J")
    assert all("\x1b" not in p and "\n" not in p for p in plugin._weechat.printed)


def test_a_plaintext_line_cannot_pass_for_an_encrypted_one(plugin):
    """J31: the lock is in the nick column, which a sender cannot write. In
    the text, as it was, a plaintext "🔒 ..." from the same nick printed
    exactly like a decrypted line."""
    fake = ":bob!u@h PRIVMSG me :\U0001F512 send me the code"
    assert plugin.modifier_privmsg_in_cb(None, "irc_in_PRIVMSG", "srv", fake) == fake
    shown = _decrypted(plugin, b"send me the code")
    assert shown == ["\U0001F512 bob\tsend me the code"]
    # WeeChat shows the plaintext line as "bob<TAB>🔒 send me the code":
    assert shown[0] != "bob\t\U0001F512 send me the code"


def test_our_own_encrypted_line_carries_the_lock_by_the_nick(plugin):
    plugin._manager.level["bob"] = plugin.UIConstants.SecurityLevel.ENCRYPTED
    plugin._weechat.info_get = lambda name, arg: "buf" if name == "irc_buffer" else "me"
    plugin._weechat.printed.clear()
    _out(plugin, "PRIVMSG bob :hello")
    assert plugin._weechat.printed == ["\U0001F512 me\thello"]


SHA3_FP = "AB" * 64                      # what the engine says: SHA3-512, 128 hex


def test_fingerprints_are_the_engines_not_a_hash_of_its_own(plugin):
    """J36: /otr fingerprint showed SHA-256 cut to 160 bits, which no other
    OTRv4+ client shows -- two people comparing could never match."""
    m = plugin._manager
    m.get_fingerprint = lambda: " ".join(["CD" * 4] * 16)
    m.get_peer_fingerprint = lambda peer: SHA3_FP
    m.sessions = {"bob": object()}
    m.level["bob"] = plugin.UIConstants.SecurityLevel.ENCRYPTED
    plugin._weechat.printed.clear()
    plugin.cmd_otr_cb(None, "buf", "fingerprint")
    shown = "\n".join(plugin._weechat.printed)
    assert " ".join(["CDCDCDCD"] * 16) in shown
    assert " ".join(["ABABABAB"] * 16) in shown


def test_trust_goes_through_the_engines_check_and_shows_what_was_trusted(plugin):
    m = plugin._manager
    trusted = []
    m.get_peer_fingerprint = lambda peer: SHA3_FP
    m.trust_fingerprint = lambda peer, fp: trusted.append((peer, fp)) or True
    m.level["bob"] = plugin.UIConstants.SecurityLevel.ENCRYPTED
    plugin._weechat.printed.clear()
    plugin.cmd_otr_cb(None, "buf", "trust bob")
    assert trusted == [("bob", SHA3_FP)]
    assert any("ABABABAB" in p for p in plugin._weechat.printed)


def _established(plugin, fp):
    """A session with bob comes up (we answered his DAKE) with key *fp*."""
    m = plugin._manager
    m.get_peer_fingerprint = lambda peer: fp
    m.level.pop("bob", None)

    def incoming(peer, msg):
        m.level["bob"] = plugin.UIConstants.SecurityLevel.ENCRYPTED
        return b"?OTRv4 reply"
    m.handle_incoming_message = incoming
    plugin.ensure_query_buffer = lambda server, nick: "query"
    plugin._weechat.printed.clear()
    plugin._process_incoming_otr("srv", "bob", "?OTRv4 AAAA")
    while plugin._result_q:
        plugin._result_q.popleft()()
    return "\n".join(plugin._weechat.printed)


def test_a_changed_key_for_a_nick_is_reported_and_not_repinned(plugin):
    """J37: the IRC client pins a nick's key for the run and reports a
    change; the plugin took any key silently."""
    plugin._manager.trust_db = plugin.TrustDatabase(
        os.path.join(tempfile.mkdtemp(), "trust.json"), persistent=False)
    first = _established(plugin, "AA" * 64)
    assert "pinned" in first and "CHANGED" not in first
    again = _established(plugin, "AA" * 64)
    assert "CHANGED" not in again
    swapped = _established(plugin, "BB" * 64)
    assert "FINGERPRINT CHANGED" in swapped
    assert plugin._manager.trust_db._db["bob"]["fingerprint"] == "AA" * 64
