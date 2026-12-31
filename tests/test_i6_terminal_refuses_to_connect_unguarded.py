# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I6 (2026-12-31): the terminal XMPP client does not connect without its
stream guards.

It takes both from android_bridge -- a DTD or an endless stanza refused
before the XML parser reads it, and SCRAM that insists on the server's proof
-- and when that package could not be imported it fell back, silently, to
neither. Every layout the docs describe ships android_bridge, so the client
now refuses to connect instead (docs/SECURITY_ISSUES.md I6).
"""
import sys

import pytest

xmpp = pytest.importorskip("otrv4plus_xmpp")


def test_in_this_layout_both_guards_are_in_place():
    from android_bridge.xmlguard import GuardedStream

    assert xmpp._STREAM_GUARDED is True
    assert GuardedStream in xmpp.OTRv4PlusXMPP.__mro__


def test_without_them_main_refuses_before_asking_for_the_password(monkeypatch):
    monkeypatch.setattr(xmpp, "_STREAM_GUARDED", False)
    monkeypatch.setattr(sys, "argv", ["otrv4plus_xmpp.py", "--jid", "alice@example.test",
                                      "--skip-setup"])

    def no_prompt(*_a, **_k):
        raise AssertionError("asked for the password without the guards")

    monkeypatch.setattr(xmpp.getpass, "getpass", no_prompt)
    with pytest.raises(SystemExit) as stopped:
        xmpp.main()
    assert "android_bridge is missing" in str(stopped.value.code)
