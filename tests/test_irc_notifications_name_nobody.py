# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC client's Termux notifications name nobody (docs/SECURITY_ISSUES.md
J30).

A notification is on the lock screen, in the shade and in Android's
notification history. The XMPP client and the apps post content-free ones --
"New message", never who or what (otrv4plus_alerts). The IRC client put the
nick or the channel in every one: "New encrypted message from alice",
"alice is requesting an encrypted session", "alice - SMP shared secret
confirmed". Now none of them names anyone; only the --id, which is never
shown, still keeps one notification per tab.
"""
import threading
import types

import pytest

irc = pytest.importorskip("otrv4plus_irc")

NICK, CHANNEL = "alice", "#secretplans"


def _client():
    c = irc.EnhancedOTRv4IRCClient.__new__(irc.EnhancedOTRv4IRCClient)
    c._running_event, c._connected_event, c._shutdown_event = (
        threading.Event(), threading.Event(), threading.Event())
    c.fired = []
    c._termux_fire = lambda args: c.fired.append(list(args))
    c.session_manager = types.SimpleNamespace(
        has_session=lambda peer: peer == NICK,
        get_security_level=lambda peer: irc.UIConstants.SecurityLevel.ENCRYPTED)
    c.panel_manager = types.SimpleNamespace(
        panels={}, update_panel_security=lambda *a, **k: None,
        update_smp_progress=lambda *a, **k: None)
    c.add_message = lambda *a, **k: None
    c._otr_panel = lambda peer: peer
    c._smp_verified_notified = {}
    return c


def _shown(args):
    """What the user sees: every value but the --id's."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--id":
            skip = True
            continue
        out.append(a)
    return " ".join(out)


def _assert_names_nobody(c):
    assert c.fired, "nothing was notified"
    for args in c.fired:
        shown = _shown(args)
        assert NICK not in shown and CHANNEL.lstrip("#") not in shown, shown


def test_a_private_message_names_nobody():
    c = _client()
    c._termux_notify_message(NICK, "hello")
    _assert_names_nobody(c)


def test_a_channel_message_names_no_channel():
    c = _client()
    c._termux_notify_message(CHANNEL, "hello")
    _assert_names_nobody(c)


@pytest.mark.parametrize("started", [True, False])
def test_a_session_starting_or_ending_names_nobody(started):
    c = _client()
    c._termux_notify_otr_event(NICK, started)
    _assert_names_nobody(c)


def test_a_verification_names_nobody():
    c = _client()
    c._on_smp_verified(NICK)
    _assert_names_nobody(c)


def test_a_handshake_request_names_nobody():
    import inspect
    src = inspect.getsource(irc.EnhancedOTRv4IRCClient._dispatch_otr_fragment)
    assert '"Someone is requesting an encrypted session"' in src
    assert "is requesting an encrypted session\"" not in src.replace(
        '"Someone is requesting an encrypted session"', "")
