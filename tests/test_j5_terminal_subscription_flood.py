# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J5 (2026-12-30): the terminal client's subscription requests are bounded.

Anybody can send a subscription request, from as many addresses as they
like. The terminal client kept every one and printed two lines for each, so
a flood grew its table without end and buried the terminal; the apps had
this limit since P5 (docs/SECURITY_ISSUES.md J5).
"""
import slixmpp
from slixmpp import JID

import otrv4plus_xmpp as xmpp
import otrv4plus_xmpp_presence as presence_mod
from android_bridge.transport import SUBSCRIPTION_REPORT_LIMIT

LIMIT = xmpp.OTRv4PlusXMPP.PENDING_SUBSCRIPTION_LIMIT


def _client(monkeypatch):
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, "alice@example.test", "not-a-password")
    c._pending_subscriptions = {}
    c._subscriptions_held_back = 0
    lines = []
    monkeypatch.setattr(presence_mod, "print", lambda *a, **k: lines.append(" ".join(map(str, a))))
    return c, lines


def _ask(c, jid):
    c._on_subscribe({"from": JID(jid + "/x")})


def test_the_same_limit_as_the_apps():
    assert LIMIT == SUBSCRIPTION_REPORT_LIMIT


def test_a_flood_is_held_to_the_limit(monkeypatch):
    c, lines = _client(monkeypatch)
    for i in range(1000):
        _ask(c, "spam%d@evil.example" % i)
    assert len(c._pending_subscriptions) == LIMIT
    assert len(lines) == 2 * LIMIT + 1, "two lines per held request, one for the rest"


def test_a_repeat_from_one_address_says_nothing_new(monkeypatch):
    c, lines = _client(monkeypatch)
    for _ in range(50):
        _ask(c, "bob@example.test")
    assert list(c._pending_subscriptions) == ["bob@example.test"]
    assert len(lines) == 2


def test_answering_one_makes_room_and_the_note_can_come_again(monkeypatch):
    c, lines = _client(monkeypatch)
    for i in range(LIMIT + 5):
        _ask(c, "spam%d@evil.example" % i)
    c._pending_subscriptions.pop("spam0@evil.example")      # as /deny does
    _ask(c, "bob@example.test")
    assert "bob@example.test" in c._pending_subscriptions
    del lines[:]
    _ask(c, "late@evil.example")
    _ask(c, "later@evil.example")
    assert len(lines) == 1, "full again: one line, once"
