# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC client sends a password only over an encrypted link
(docs/SECURITY_ISSUES.md J28).

On clearnet, TLS is on unless the user turns it off (--no-tls, or port 6667
without --tls). Then --sasl sent SASL PLAIN -- the password in base64 -- and
--login / --register sent NickServ IDENTIFY / REGISTER with the password in
the clear, to every network on the way. And an AUTHENTICATE + that nobody
asked for, which an attacker on such a link can add, was answered with the
password even when SASL had never started. Now a password goes out only
over TLS or a tunnel to an .onion or .i2p server, and only to the challenge
we asked for; otherwise it is dropped, unsent, with a line saying why.
"""
import base64
import threading
import types

import pytest

irc = pytest.importorskip("otrv4plus_irc")


def _client(private, **config):
    c = irc.EnhancedOTRv4IRCClient.__new__(irc.EnhancedOTRv4IRCClient)
    c._running_event, c._connected_event, c._shutdown_event = (
        threading.Event(), threading.Event(), threading.Event())
    c.nick = "me"
    c._link_private = private
    base = dict(sasl_user="me", sasl_pass=None, nickserv_login=False,
                nickserv_register=False, nickserv_pass=None)
    base.update(config)
    c.config = types.SimpleNamespace(**base)
    c.raw, c.said, c.shown = [], [], []
    c.send_raw = lambda line: c.raw.append(line) or True
    c.send = lambda line: c.said.append(line) or True
    c.add_message = lambda panel, text, *a, **k: c.shown.append(text)
    c.debug = lambda *a, **k: None
    c._cap_accepted = set()
    c._cap_negotiating = True
    c.auto_join_channel = lambda: None
    return c


def _ack_sasl(c):
    c._handle_cap(["*", "ACK"], "sasl")


def _welcome(c, monkeypatch):
    import otrv4plus_irc_protocol as proto
    monkeypatch.setattr(proto.threading, "Timer",           # no auto-join timer
                        lambda *a, **k: types.SimpleNamespace(start=lambda: None))
    c._rpl_auth(1, ["me"], "Welcome to the network me")


def _password_sent(c, secret):
    token = base64.b64encode(("\x00me\x00" + secret).encode()).decode()
    lines = c.raw + c.said
    return any(secret in line or token in line for line in lines)


class TestSasl:
    def test_over_tls_it_authenticates_as_before(self):
        c = _client(True, sasl_pass="hunter2")
        _ack_sasl(c)
        assert "AUTHENTICATE PLAIN" in c.raw
        c._handle_authenticate("+")
        assert _password_sent(c, "hunter2")

    def test_on_a_plain_link_it_is_not_sent(self):
        c = _client(False, sasl_pass="hunter2")
        _ack_sasl(c)
        assert "AUTHENTICATE PLAIN" not in c.raw
        assert "CAP END" in c.raw                       # registration goes on
        assert c.config.sasl_pass is None               # and the password is gone
        assert any("NOT sent" in s for s in c.shown)

    def test_an_unasked_challenge_gets_nothing_on_a_plain_link(self):
        c = _client(False, sasl_pass="hunter2")
        c._handle_authenticate("+")                     # injected; SASL never started
        assert not _password_sent(c, "hunter2")

    def test_an_unasked_challenge_gets_nothing_over_tls_either(self):
        c = _client(True, sasl_pass="hunter2")
        c._handle_authenticate("+")
        assert not _password_sent(c, "hunter2")


class TestNickServ:
    def test_identify_over_tls_as_before(self, monkeypatch):
        c = _client(True, nickserv_login=True, nickserv_pass="hunter2")
        _welcome(c, monkeypatch)
        assert _password_sent(c, "hunter2")

    def test_identify_on_a_plain_link_is_not_sent(self, monkeypatch):
        c = _client(False, nickserv_login=True, nickserv_pass="hunter2")
        _welcome(c, monkeypatch)
        assert not _password_sent(c, "hunter2")
        assert c.config.nickserv_pass is None
        assert any("NOT sent" in s for s in c.shown)

    def test_register_on_a_plain_link_is_not_sent(self, monkeypatch):
        c = _client(False, nickserv_register=True, nickserv_pass="hunter2")
        _welcome(c, monkeypatch)
        assert not _password_sent(c, "hunter2")


def test_the_link_is_private_only_with_tls_or_a_tunnel():
    src = open(irc.__file__.replace("otrv4plus_irc.py", "otrv4plus_irc_net.py"),
               encoding="utf-8").read()
    assert ("self._link_private = bool(use_tls) or net_type != "
            "NetworkConstants.NET_CLEARNET") in src
