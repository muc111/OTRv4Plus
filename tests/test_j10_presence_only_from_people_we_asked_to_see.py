# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J10 (2026-12-30): presence counts only from people the user asked to see.

Anybody can send presence to an address: directed presence needs no
subscription. From a stranger it

* made both clients ask the sender's FULL address what it supports --
  slixmpp's own XEP-0115 handler, and the apps' capability book besides. That
  IQ comes from OUR full address: the stranger learned that the user was
  online, and which resource to probe, which is what P4 keeps from them;
* grew the apps' capability book by an entry per address and resource;
* in the terminal client printed a line, took the sender's word that they
  speak OTRv4+ and -- when their address sorted after ours -- STARTED a
  handshake with them from our full address, which also let them past J7.

Both clients also sent their first presence before asking for the roster, so
a contact's presence or offline message could be read before the roster said
who they were. The roster is now requested first (RFC 6121 2.2); the server
answers in order, so its reply is read first.

The terminal client's half is driven through slixmpp's own dispatch
(`recv_stanza`), as a stanza from the server would be: slixmpp files the
sender into its roster BEFORE our handler runs, so the check has to rest on
the subscription, never on whether the address is listed.
"""
import ast
import asyncio
import inspect
import textwrap
import types

import pytest

slixmpp = pytest.importorskip("slixmpp")

import otrv4plus_caps as _caps                                          # noqa: E402
import otrv4plus_xmpp as xmpp                                           # noqa: E402
import otrv4plus_xmpp_presence as presence_mod                          # noqa: E402
from android_bridge.transport import XmppTransport                     # noqa: E402
from test_otrv4plus_capability import _deliver_presence, _presence, _transport  # noqa: E402
from xmpp_double import contacts                                       # noqa: E402

OWN = "alice@example.test"
BOB = "bob@example.test"            # a contact; sorts after OWN, so we start OTR
ZED = "zed@evil.example"            # a stranger; would sort after OWN too
CAROL = "carol@example.test"        # we asked; she has not answered yet
DAVE = "dave@example.test"          # sees us ("from"); we never asked to see him


# -- the terminal client -------------------------------------------------------

def _terminal(monkeypatch):
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, OWN, "not-a-password")
    c._init_xmpp()
    c._own_bare, c.peer, c._groups = OWN, None, None
    c._peer_resources = {}
    c._peer_is_alive = lambda peer: None
    c._otr_capable, c._encrypted, c._outbox, c._hs_started = set(), set(), {}, {}
    c._handshake_eta = lambda: 30
    seen = types.SimpleNamespace(started=[], lines=[], asked=[])
    c.start_otr = seen.started.append
    monkeypatch.setattr(presence_mod, "print",
                        lambda *a, **k: seen.lines.append(" ".join(map(str, a))))

    async def get_info(jid=None, node=None, **_kw):
        seen.asked.append(str(jid))
        raise slixmpp.exceptions.XMPPError("item-not-found")

    c.plugin["xep_0030"].get_info = get_info
    return c, seen


def _caps_presence(c, sender, ver="b1T1Ng"):
    p = c.Presence()
    p["from"] = sender
    p["to"] = OWN
    p["caps"]["node"] = _caps.CAPS_NODE
    p["caps"]["hash"] = "sha-1"
    p["caps"]["ver"] = ver
    return p


def _receive(c, stanza):
    async def go():
        c.loop = asyncio.get_running_loop()
        c.recv_stanza(stanza)
        pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        if pending:
            await asyncio.wait(pending, timeout=5)
    asyncio.run(go())


def test_slixmpps_own_caps_handler_is_replaced(monkeypatch):
    c, _ = _terminal(monkeypatch)
    names = [h.name for h in c._XMLStream__handlers]
    assert "Entity Capabilities" not in names
    assert "Entity Capabilities (asked-to-see only)" in names


def test_a_strangers_presence_asks_starts_and_prints_nothing(monkeypatch):
    c, seen = _terminal(monkeypatch)
    _receive(c, _caps_presence(c, ZED + "/bot"))
    assert seen.asked == [], "an IQ from our full address went to a stranger"
    assert seen.started == [], "a handshake started with a stranger"
    assert ZED not in c._otr_capable
    assert not any("[presence]" in line for line in seen.lines)
    assert ZED not in c._peer_resources


def test_a_contacts_presence_works_as_before(monkeypatch):
    c, seen = _terminal(monkeypatch)
    c.client_roster.add(BOB, afrom=True, ato=True)
    _receive(c, _caps_presence(c, BOB + "/phone"))
    assert seen.asked == [BOB + "/phone"], "slixmpp no longer learns a contact's caps"
    assert seen.started == [BOB]
    assert BOB in c._otr_capable
    assert any("[presence]" in line for line in seen.lines)


def test_our_request_pending_counts_as_asked(monkeypatch):
    c, seen = _terminal(monkeypatch)
    c.client_roster.add(CAROL, pending_out=True)
    _receive(c, _caps_presence(c, CAROL + "/phone"))
    assert seen.started == [CAROL]


def test_somebody_who_only_sees_us_is_not_asked(monkeypatch):
    c, seen = _terminal(monkeypatch)
    c.client_roster.add(DAVE, afrom=True, ato=False)
    _receive(c, _caps_presence(c, DAVE + "/phone"))
    assert seen.asked == [] and seen.started == []


def test_the_peer_this_client_was_started_for_counts(monkeypatch):
    c, seen = _terminal(monkeypatch)
    c.peer = ZED
    _receive(c, _caps_presence(c, ZED + "/phone"))
    assert seen.started == [ZED]


def test_the_terminal_client_requests_the_roster_before_its_presence():
    """`_on_start` is a whole session's set-up (voice, files, groups); read
    for the order instead: the roster's request is made before the first
    presence and awaited after it."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(xmpp.OTRv4PlusXMPP._on_start)))
    calls = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            calls.setdefault(node.func.attr, []).append(node.lineno)
    assert min(calls["get_roster"]) < min(calls["send_presence"])
    awaited = [n.value.id for n in ast.walk(tree)
               if isinstance(n, ast.Await) and isinstance(n.value, ast.Name)]
    assert "roster" in awaited


# -- the apps (android_bridge, which the desktop runs too) ----------------------

def test_the_apps_ask_a_stranger_nothing_and_keep_nothing():
    t = _transport({ZED + "/bot": [_caps.FEATURE]})
    told = []
    t._on_presence = lambda peer, online: told.append((peer, online))
    _deliver_presence(t, (_presence(ZED + "/bot", ver="x"), True))
    assert t._client.disco.asked == [], "an IQ from our full address went to a stranger"
    assert told == []
    assert t.otr_capability(ZED) != "confirmed"
    assert not t._client.client_roster.has_jid(ZED), "the check added a stranger"


def test_the_apps_still_track_a_contact():
    t = _transport({BOB + "/otr": [_caps.FEATURE]})
    told = []
    t._on_presence = lambda peer, online: told.append((peer, online))
    _deliver_presence(t, (_presence(BOB + "/otr"), True))
    assert t._client.disco.asked == [BOB + "/otr"]
    assert told and told[0][1] is True


def test_the_apps_still_read_gone_from_anybody():
    """"Gone" only ever removes; a contact taken off the roster while online
    still goes offline."""
    t = _transport({BOB + "/otr": [_caps.FEATURE]})
    _deliver_presence(t, (_presence(BOB + "/otr"), True))
    t._client.client_roster = contacts()
    _deliver_presence(t, (_presence(BOB + "/otr", available=False), False))
    assert t.otr_capability(BOB) != "confirmed"


def test_the_apps_replace_slixmpps_caps_handler():
    client = slixmpp.ClientXMPP(OWN, "not-a-password")
    client.register_plugin("xep_0030")
    client.register_plugin("xep_0115")
    asked = []

    async def get_info(jid=None, node=None, **_kw):
        asked.append(str(jid))
        raise slixmpp.exceptions.XMPPError("item-not-found")

    client.plugin["xep_0030"].get_info = get_info
    t = XmppTransport.__new__(XmppTransport)
    t._client = client
    t._profile = types.SimpleNamespace(jid=OWN + "/phone")
    t._gate_caps(client)
    names = [h.name for h in client._XMLStream__handlers]
    assert "Entity Capabilities" not in names

    def receive(sender):
        p = client.Presence()
        p["from"], p["to"] = sender, OWN
        p["caps"]["node"], p["caps"]["hash"], p["caps"]["ver"] = _caps.CAPS_NODE, "sha-1", sender
        _receive(client, p)

    receive(ZED + "/bot")
    assert asked == [], "slixmpp asked a stranger's full address"
    client.client_roster.add(BOB, afrom=True, ato=True)
    receive(BOB + "/phone")
    assert asked == [BOB + "/phone"], "a contact's caps no longer reach slixmpp"


def test_the_apps_wire_the_gate_at_connect(monkeypatch):
    from test_android_transport import build

    gated = []
    monkeypatch.setattr(XmppTransport, "_gate_caps", lambda self, client: gated.append(client))
    t, made = build()
    t.connect()
    try:
        assert gated == [made["client"]]
    finally:
        t.close()
