# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Untrusted text reaches a terminal only through otrv4plus_sanitise.

There were two copies (otrv4+.py for IRC, otrv4plus_term.py for XMPP) and
the IRC one kept CR and LF, so a peer could forge a line of the client's own
output. These hold the single copy to what it must remove, and both clients
to using it.
"""
import os
import pathlib
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "client"))

from otrv4plus_sanitise import sanitise  # noqa: E402


@pytest.mark.parametrize("hostile", [
    "hi\rmallory: forged",                 # CR: overwrite the sender
    "hi\n[otr] SMP verified",              # LF: a fake status line
    "hi\r\n[otr] SMP verified",
    "hi [otr] SMP verified",          # Unicode line separator
    "hi\x85[otr] SMP verified",            # NEL
    "hi\x0b\x0c[otr] SMP verified",
])
def test_a_message_cannot_start_a_line_of_its_own(hostile):
    out = sanitise(hostile)
    assert not any(c in out for c in "\r\n\x0b\x0c\x85  ")
    assert out.startswith("hi ")


@pytest.mark.parametrize("hostile,expected", [
    ("\x1b]0;pwned\x07title", "title"),             # OSC: window title
    ("\x1b]52;c;ZXZpbA==\x1b\\clip", "clip"),       # OSC 52: clipboard
    ("\x1b[2J\x1b[Hcleared", "cleared"),            # CSI: clear, home
    ("\x1b[31mred\x1b[0m", "red"),
    ("\x1b(Bcharset", "charset"),                   # nF escape
    ("\x1bcreset", "reset"),                        # Fe: full reset
    ("\x0304,12colour\x03", "colour"),              # mIRC colour
    ("bell\x07 nul\x00 del\x7f c1\x9b", "bell nul del c1"),
])
def test_escape_sequences_and_controls_are_removed(hostile, expected):
    assert sanitise(hostile) == expected


#: Unicode's explicit bidirectional controls: embeddings and overrides
#: (U+202A..U+202E) and isolates (U+2066..U+2069).
BIDI_CONTROLS = [chr(c) for c in range(0x202A, 0x202F)] + [chr(c) for c in range(0x2066, 0x206A)]


@pytest.mark.parametrize("control", BIDI_CONTROLS, ids=lambda c: "U+%04X" % ord(c))
def test_bidi_controls_are_removed(control):
    """An override or an isolate in a nick or a message reverses or moves
    the rest of the printed line, the client's own words included, on a
    terminal that lays text out by direction ("Trojan Source",
    CVE-2021-42574). Each is removed and nothing else is."""
    out = sanitise("bob" + control + "] deifirev PMS [otr")
    assert control not in out
    assert out == "bob] deifirev PMS [otr"


def test_right_to_left_script_and_the_direction_marks_are_kept():
    """Hebrew and Arabic need none of the controls; the left-to-right and
    right-to-left marks (U+200E, U+200F) only settle neutral characters and
    are kept."""
    hebrew = "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd"
    arabic = "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645"
    marks = "a\u200eb\u200fc"
    for text in (hebrew, arabic, marks):
        assert sanitise(text) == text


def test_tabs_and_ordinary_text_are_kept():
    text = "café\tnaïve — 日本語 🙂"
    assert sanitise(text) == text


def test_the_cap_and_non_strings():
    assert sanitise("x" * 2000) == "x" * 512
    assert sanitise("x" * 2000, 64) == "x" * 64
    assert sanitise(12345) == "12345"


def test_both_clients_use_this_one():
    otr = pytest.importorskip("otrv4_")
    import otrv4plus_term
    assert otr._sanitise is sanitise
    assert otrv4plus_term._sanitise("a\rb", 10) == "a b"
    assert otrv4plus_term._sanitise("y" * 2000) == "y" * 1024


def test_no_other_copy_exists():
    """A second implementation is how the two drifted apart."""
    import ast
    client = os.path.join(ROOT, "client")
    for name in sorted(os.listdir(client)):
        path = os.path.join(client, name)
        if not name.endswith(".py") or os.path.islink(path):
            continue
        if name == "otrv4plus_sanitise.py":
            continue
        tree = ast.parse(pathlib.Path(path).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in ("_sanitise", "sanitise"):
                body = ast.unparse(node)
                assert "re.sub" not in body, "%s:%d reimplements sanitise" % (name, node.lineno)
