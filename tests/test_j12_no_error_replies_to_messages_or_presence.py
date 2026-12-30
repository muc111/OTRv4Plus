# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J12 (2026-12-30): neither client sends an error in answer to a message or
a presence.

When a handler raises, slixmpp answers the stanza by itself with an error
("got into trouble") -- from our full address, to whoever sent it. From a
stranger, one stanza that trips any bug in any handler would tell them that
the user is online and which resource to probe: what P4, J4, J7, J10 and J11
keep from them. Neither client sends a message or presence error on purpose,
so an outgoing filter now withholds them; IQ errors still go (an IQ must be
answered, and only reaches us at our full address).

Driven through slixmpp's own send path: the session marked started, its
`run_filters` loop running, and what reaches `send_raw` captured.
"""
import asyncio
import threading

import pytest

slixmpp = pytest.importorskip("slixmpp")

from slixmpp.xmlstream import ET                                         # noqa: E402

import otrv4plus_xmpp as xmpp                                           # noqa: E402
from android_bridge.settings import ConnectionProfile                  # noqa: E402
from android_bridge.transport import XmppTransport, _default_client_factory  # noqa: E402

OWN = "alice@example.test"
ZED = "zed@evil.example/bot"


def _terminal():
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, OWN + "/termux", "not-a-password")
    c._init_xmpp()
    return c


def _apps():
    client = _default_client_factory()(OWN + "/phone", "not-a-password")
    t = XmppTransport(ConnectionProfile(jid=OWN, server="example.test"), "pw",
                      on_payload=lambda *a: None, on_presence=lambda *a: None)
    t._client, t._loop, t._thread = client, None, threading.current_thread()
    t._wire(client)
    return client


CLIENTS = {"terminal": _terminal, "apps": _apps}


def _with_a_bug(client):
    """A handler that raises, as any bug would."""
    def boom(_stanza):
        raise RuntimeError("a bug in a handler")
    client.add_event_handler("message", boom)
    client.add_event_handler("presence_available", boom)
    return client


def _exchange(client, incoming=(), outgoing=()):
    """Deliver *incoming* as the server would, call each of *outgoing*, and
    return what reached the socket."""
    sent = []
    client.send_raw = lambda data: sent.append(str(data))

    async def go():
        client.loop = asyncio.get_running_loop()
        client._session_started = True
        runner = asyncio.ensure_future(client.run_filters())
        for xml in incoming:
            client.recv_stanza(client._build_stanza(ET.fromstring(xml)))
        for send in outgoing:
            send(client)
        for _ in range(30):
            await asyncio.sleep(0.01)
        runner.cancel()
    asyncio.run(go())
    return sent


def _message(to):
    return ("<message xmlns='jabber:client' from='%s' to='%s' type='chat' id='m1'>"
            "<body>hi</body></message>" % (ZED, to))


def _presence(to):
    return "<presence xmlns='jabber:client' from='%s' to='%s'/>" % (ZED, to)


def _unknown_iq(to):
    return ("<iq xmlns='jabber:client' from='%s' to='%s' type='get' id='q1'>"
            "<query xmlns='urn:example:nothing-here'/></iq>" % (ZED, to))


@pytest.mark.parametrize("name", sorted(CLIENTS))
def test_a_bug_in_a_handler_sends_the_stranger_nothing(name):
    client = _with_a_bug(CLIENTS[name]())
    to = str(client.boundjid)
    sent = _exchange(client, incoming=[_message(to), _presence(to)])
    leaks = [s for s in sent if "evil.example" in s and ("<message" in s or "<presence" in s)]
    assert leaks == [], "an error went back to a stranger: %s" % leaks


@pytest.mark.parametrize("name", sorted(CLIENTS))
def test_an_iq_is_still_answered(name):
    client = CLIENTS[name]()
    sent = _exchange(client, incoming=[_unknown_iq(str(client.boundjid))])
    assert any("<iq" in s and 'type="error"' in s and 'id="q1"' in s for s in sent)


@pytest.mark.parametrize("name", sorted(CLIENTS))
def test_what_the_client_sends_itself_still_goes(name):
    client = CLIENTS[name]()
    sent = _exchange(client, outgoing=[
        lambda c: c.send_message(mto="bob@example.test", mbody="hello", mtype="chat"),
        lambda c: c.send_presence(),
    ])
    assert any("<message" in s and "hello" in s for s in sent)
    assert any(s.startswith("<presence") for s in sent)
