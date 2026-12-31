# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC client's debug line for a frame it could not process names the
exception's type, never its text: the text of an exception raised over a
peer's frame can carry a piece of it, and debug output also goes to the
log file (OTRLogger)."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_a_payload_error_is_logged_by_its_type_alone():
    with open(os.path.join(ROOT, "client", "otrv4plus_irc.py"), encoding="utf-8") as fh:
        source = fh.read()
    assert 'self.debug(f"otr payload error: {type(exc).__name__}")' in source
    assert "otr payload error: {exc" not in source
