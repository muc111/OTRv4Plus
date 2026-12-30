# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J11 (2026-12-30): the terminal client never answers a subscription by itself.

It set slixmpp's `auto_authorize = False`, meaning "never approve". In
slixmpp False means REFUSE AT ONCE: a stranger's subscription request was
answered "unsubscribed" and then a directed "unavailable" presence, which goes
from our FULL address. Anybody could learn, with one stanza, that the user was
online and which resource to probe -- what P4, J4, J7 and J10 keep from them.
(The apps use None, "hand it to the user", and were not affected.) The client
also answered an approval it never asked for with our presence.

Driven through slixmpp's own dispatch (`recv_stanza`), with everything the
client sends captured.
"""
import asyncio
import types

import pytest

slixmpp = pytest.importorskip("slixmpp")

from slixmpp.xmlstream import ET                                         # noqa: E402

import otrv4plus_xmpp as xmpp                                           # noqa: E402
import otrv4plus_xmpp_presence as presence_mod                          # noqa: E402

OWN = "alice@example.test"
ZED = "zed@evil.example"            # a stranger
BOB = "bob@example.test"            # somebody we asked to see


def _client(monkeypatch):
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, OWN + "/termux", "not-a-password")
    c._init_xmpp()
    c._pending_subscriptions, c._subscriptions_held_back = {}, 0
    seen = types.SimpleNamespace(sent=[], lines=[])
    c.send = lambda data, use_filters=True: seen.sent.append(data)
    monkeypatch.setattr(presence_mod, "print",
                        lambda *a, **k: seen.lines.append(" ".join(map(str, a))))
    return c, seen


def _receive(c, sender, ptype):
    xml = "<presence xmlns='jabber:client' from='%s' to='%s' type='%s'/>" % (sender, OWN, ptype)

    async def go():
        c.loop = asyncio.get_running_loop()
        c.recv_stanza(c._build_stanza(ET.fromstring(xml)))
        for _ in range(10):
            await asyncio.sleep(0)
    asyncio.run(go())


def _to(seen, jid):
    return [(s["type"] or "available") for s in seen.sent if s["to"].bare == jid]


def test_slixmpp_is_told_to_leave_requests_alone(monkeypatch):
    c, _ = _client(monkeypatch)
    assert c.auto_authorize is None, "False makes slixmpp refuse at once (J11)"
    assert c.auto_subscribe is False


def test_a_strangers_request_gets_no_answer_and_waits_for_the_user(monkeypatch):
    c, seen = _client(monkeypatch)
    _receive(c, ZED, "subscribe")
    assert _to(seen, ZED) == [], "the client answered a stranger by itself"
    assert ZED in c._pending_subscriptions
    assert any("/accept" in line and "/deny" in line for line in seen.lines)


def test_deny_sends_the_refusal_and_nothing_else(monkeypatch):
    c, seen = _client(monkeypatch)
    _receive(c, ZED, "subscribe")
    c.deny_subscription(ZED)
    assert _to(seen, ZED) == ["unsubscribed"]


def test_accept_still_approves_and_asks_back(monkeypatch):
    c, seen = _client(monkeypatch)
    _receive(c, BOB, "subscribe")
    c.accept_subscription(BOB)
    assert _to(seen, BOB) == ["subscribed", "subscribe", "available"]


def test_an_approval_we_never_asked_for_gets_no_presence(monkeypatch):
    c, seen = _client(monkeypatch)
    _receive(c, ZED, "subscribed")
    assert _to(seen, ZED) == []
    assert not any("approved" in line for line in seen.lines)


@pytest.mark.parametrize("push_first", [False, True])
def test_an_approval_of_our_own_request_gets_our_presence(monkeypatch, push_first):
    """The server may deliver the approval before or after its roster push."""
    c, seen = _client(monkeypatch)
    if push_first:
        c.client_roster.add(BOB, ato=True)
    else:
        c.client_roster.add(BOB, pending_out=True)
    _receive(c, BOB, "subscribed")
    assert _to(seen, BOB) == ["available"]
