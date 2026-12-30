# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J4 (2026-12-30): the terminal client answers a delivery receipt request
only from somebody who may see its presence.

It registered XEP-0184 with {"auto": True}, a key the plugin does not have,
so slixmpp's auto_ack stayed on and answered a receipt request from ANYONE.
The answer comes from the full JID while the client is online: a stranger
learned that the user was online, when, and from which resource -- the very
thing the client keeps from them by never approving a subscription itself
(docs/SECURITY_ISSUES.md J4). Driven here through the stream's own handler
table, as a stanza from the server would be.
"""
import slixmpp

import otrv4plus_xmpp as xmpp

OWN = "alice@example.test"
BOB, MALLORY = "bob@example.test", "mallory@evil.example"


def _client():
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, OWN, "not-a-password")
    c._init_xmpp()
    acked = []
    c.plugin["xep_0184"].ack = lambda msg: acked.append(str(msg["from"]))
    return c, acked


def _deliver(c, sender, mtype="chat", receipt=False):
    msg = c.Message()
    msg["from"] = sender
    msg["to"] = OWN
    msg["type"] = mtype
    msg["id"] = "m1"
    msg["request_receipt"] = True
    if receipt:
        msg["receipt"] = "earlier"
    for handler in list(c._XMLStream__handlers):
        if handler.match(msg):
            handler.prerun(msg)
            handler.run(msg)


def _on_roster(c, jid, afrom, ato):
    c.client_roster.add(jid, afrom=afrom, ato=ato)


def test_slixmpp_does_not_answer_by_itself():
    c, _ = _client()
    assert c.plugin["xep_0184"].auto_ack is False


def test_a_stranger_gets_no_receipt():
    c, acked = _client()
    _deliver(c, MALLORY + "/x")
    assert acked == []


def test_checking_does_not_put_the_stranger_on_the_roster():
    c, _ = _client()
    _deliver(c, MALLORY + "/x")
    assert not c.client_roster.has_jid(MALLORY)


def test_somebody_we_approved_gets_one_receipt():
    for afrom, ato in ((True, False), (True, True)):      # "from", "both"
        c, acked = _client()
        _on_roster(c, BOB, afrom, ato)
        _deliver(c, BOB + "/phone")
        assert acked == [BOB + "/phone"], (afrom, ato)


def test_somebody_we_see_but_never_approved_gets_none():
    c, acked = _client()
    _on_roster(c, BOB, False, True)                        # "to"
    _deliver(c, BOB + "/phone")
    assert acked == []


def test_a_room_and_a_receipt_are_never_answered():
    c, acked = _client()
    _on_roster(c, BOB, True, True)
    _deliver(c, BOB + "/phone", mtype="groupchat")
    _deliver(c, BOB + "/phone", receipt=True)
    _deliver(c, "room@rooms.example.test/bob")             # a room's private message
    assert acked == []
