# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC client says where a NickServ password goes before asking for it
(docs/SECURITY_ISSUES.md J20).

--login and --register send the password in a PRIVMSG to the nick
"NickServ". On a network whose services hold that nick that is NickServ;
while they are down, or where there are none, it is whoever took the nick.
SASL (--sasl) sends it to the server alone. The user is told so before the
password is asked for, and the help says it too.
"""
import getpass
import sys

import pytest

irc = pytest.importorskip("otrv4plus_irc")


@pytest.mark.parametrize("flag", ["--login", "--register"])
def test_the_warning_comes_before_the_password_prompt(flag, monkeypatch, capsys):
    seen = []

    def ask(prompt=""):
        seen.append(capsys.readouterr().out)        # what was printed before this prompt
        return "not-a-real-password"
    monkeypatch.setattr(sys, "argv", ["otrv4plus_irc", flag])
    monkeypatch.setattr("builtins.input", lambda prompt="": "somenick")
    monkeypatch.setattr(getpass, "getpass", ask)
    config = irc.parse_args()
    assert config.nickserv_pass == "not-a-real-password"
    assert seen and irc.NICKSERV_WARNING in seen[0]
    assert "--sasl" in irc.NICKSERV_WARNING


def test_sasl_has_no_such_warning(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["otrv4plus_irc", "--sasl"])
    monkeypatch.setattr("builtins.input", lambda prompt="": "somenick")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "not-a-real-password")
    irc.parse_args()
    assert irc.NICKSERV_WARNING not in capsys.readouterr().out


def test_the_help_says_it(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["otrv4plus_irc", "--help"])
    with pytest.raises(SystemExit):
        irc.parse_args()
    out = capsys.readouterr().out
    assert "whoever holds the nick" in out and "prefer --sasl" in out
