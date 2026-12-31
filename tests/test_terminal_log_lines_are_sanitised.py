# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The terminal XMPP client writes log lines through _sanitise, as it writes
messages: what a server or a contact put into a record -- an error's text,
a stanza under --debug -- cannot drive the terminal (escape sequences,
C0/C1 controls) or reorder a line (bidi marks). XML 1.0 admits no C0
control, but C1 controls and bidi marks it does."""
import logging
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "client"))

import otrv4plus_xmpp as xmpp  # noqa: E402

FORMAT = "%(levelname)-8s %(message)s"


def _format(msg, args=None, exc_info=None):
    record = logging.LogRecord("slixmpp", logging.ERROR, __file__, 1, msg, args, exc_info)
    return xmpp._TerminalSafeFormatter(FORMAT).format(record)


def test_escape_sequences_controls_and_bidi_marks_are_removed():
    out = _format("%s: %s", ("item-not-found",
                             "a\x1b]0;title\x07b \x1b[2Jc \u202ed\u2066e \u009b31mf"))
    for bad in ("\x1b", "\x07", "\u202e", "\u2066", "\u009b"):
        assert bad not in out, repr(bad)
    assert out.startswith("ERROR    item-not-found: ab c de")


def test_a_tracebacks_lines_stay_apart():
    try:
        raise ValueError("bad \x1b[31m")
    except ValueError:
        info = sys.exc_info()
    out = _format("oops", exc_info=info)
    assert "\nTraceback (most recent call last):\n" in out
    assert "\x1b" not in out


def test_the_client_logs_through_it():
    with open(os.path.join(ROOT, "client", "otrv4plus_xmpp.py"), encoding="utf-8") as fh:
        source = fh.read()
    main = source[source.index("def main("):]
    assert "_log_handler.setFormatter(_TerminalSafeFormatter(" in main
    assert "handlers=[_log_handler]" in main
