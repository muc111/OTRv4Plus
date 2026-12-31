# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The terminal client hands the OS a received file named by its content,
and only a picture, sound, video or PDF; text it shows itself
(docs/SECURITY_ISSUES.md J33).

/open and /play give a received file to xdg-open (Linux) or termux-open,
which pick the program by the file's NAME. The view copy kept the sender's
name, so a contact's "invoice.exe" went to Wine and "notes.jar" to Java on
a desktop that has them -- one /open, and the sender's program ran. Now the
copy is "<id>.<type>", the type read from its first bytes; text is shown
in the terminal, cleaned (a desktop that guesses by content could open
"text" that is a web page in a browser, which fetches from the network);
and anything else is not handed over at all: /export, to a path the user
chooses, is the way out for it.
"""
import os
import tempfile
import types

import pytest

pytest.importorskip("slixmpp")
X = pytest.importorskip("otrv4plus_xmpp")
from xmpp_double import bare_client  # noqa: E402


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("OTRV4PLUS_FILE_DIR", tempfile.mkdtemp())
    c = bare_client(X.OTRv4PlusXMPP)
    c.opened, c.said = [], []
    c._hand_to_os = lambda path, audio: (c.opened.append(path) or (True, "x"))
    return c


def _receive(c, name, content, tid="dd" * 16):
    d = tempfile.mkdtemp()
    path = os.path.join(d, name)
    with open(path, "wb") as fh:
        fh.write(content)
    c._on_file_state(types.SimpleNamespace(
        state=X._filetransfer.TransferState.RECEIVED, peer="bob@x.i2p",
        final_path=path,
        offer=types.SimpleNamespace(transfer_id=bytes.fromhex(tid),
                                    filename=name, plaintext_size=len(content))),
        False)
    return path


@pytest.mark.parametrize("name,content", [
    ("invoice.exe", b"MZ\x90\x00\x03\x00\x00\x00"),          # a Windows program
    ("notes.jar", b"PK\x03\x04\x14\x00\x08\x00"),             # a Java archive
    ("photo.jpg", b"\x7fELF\x02\x01\x01\x00"),                # a Linux program
])
def test_a_program_is_never_handed_to_the_os(client, name, content, capsys):
    _receive(client, name, content)
    client._cmd_open("")
    assert client.opened == []
    assert "was not opened" in capsys.readouterr().out
    views = os.path.join(X._filetransfer.state_dir(), ".views")
    assert not os.path.exists(views) or os.listdir(views) == []


def test_the_name_the_os_sees_is_the_content_not_the_senders(client):
    _receive(client, "holiday.exe", b"\x89PNG\r\n\x1a\n....")
    client._cmd_open("")
    assert len(client.opened) == 1
    assert client.opened[0].endswith("dddddddd.png")
    assert "holiday" not in os.path.basename(client.opened[0])


def test_text_is_shown_here_cleaned_never_handed_over(client, capsys):
    _receive(client, "cat.jpg", b"#!/bin/sh\n# a comment past the first 32 bytes\n"
                                b"rm -rf ~\n\x1b]52;c;aGk=\x07ok\n")
    client._cmd_open("")
    assert client.opened == []
    out = capsys.readouterr().out
    assert "| rm -rf ~" in out and "| ok" in out
    assert "]52;" not in out and "aGk=" not in out         # the peer's escape is gone


def test_a_voice_note_still_plays(client):
    _receive(client, "voice-note-1.ogg", b"OggS\x00\x02....")
    client._cmd_play("")
    assert client.opened and client.opened[0].endswith(".ogg")


def test_export_still_writes_what_open_refuses(client):
    _receive(client, "tool.exe", b"MZ\x90\x00", tid="ee" * 16)
    dest = os.path.join(tempfile.mkdtemp(), "tool.exe")
    client._cmd_export("eeeeeeee " + dest)
    with open(dest, "rb") as fh:
        assert fh.read() == b"MZ\x90\x00"
