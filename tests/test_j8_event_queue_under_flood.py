# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J8 (2026-12-30): a flood of cheap events cannot push a message out.

The bridge's event queue held 512 events and, when full, let the OLDEST go.
Anybody can send typing notices, receipts, read markers or messages, from
any number of addresses, as fast as their server allows, and in the
background the app drains every 2 s: a few hundred typing notices a second
from a stranger pushed a contact's message out before it was read -- and a
decrypted OTR message that is lost is lost for good
(docs/SECURITY_ISSUES.md J8). Now passing states go first, then what
strangers caused, and a contact's event last.
"""
from android_bridge.eventlog import EPHEMERAL, MAX_EPHEMERAL, EventQueue
from android_bridge.events import (ChatStateChanged, MessageDelivered,
                                   MessageDisplayed, MessageReceived)

ALICE = "alice@otrv4plus.i2p"


def _queue(capacity=512):
    return EventQueue(capacity, known=lambda peer: peer == ALICE)


def _bodies(items):
    return [i.get("body") for i in items if i["type"] == "MessageReceived"]


def test_typing_notices_never_push_a_message_out():
    q = _queue()
    q.on_event(MessageReceived(peer=ALICE, body="meet at six"))
    for i in range(10_000):
        q.on_event(ChatStateChanged(peer="spam%d@evil.example" % (i % 700),
                                    state="composing"))
    out = q.drain()
    assert _bodies(out) == ["meet at six"]
    assert sum(1 for i in out if i["type"] in EPHEMERAL) <= MAX_EPHEMERAL
    assert q.dropped() == 0, "a passing state let go is no gap"
    assert q.shed() > 0


def test_receipts_and_read_markers_are_passing_states_too():
    q = _queue(capacity=8)
    q.on_event(MessageReceived(peer=ALICE, body="hello"))
    for i in range(500):
        q.on_event(MessageDelivered(peer="x%d@evil.example" % i, message_id="m"))
        q.on_event(MessageDisplayed(peer="x%d@evil.example" % i, message_id="m"))
    assert _bodies(q.drain()) == ["hello"]


def test_a_strangers_messages_go_before_a_contacts():
    q = _queue()
    q.on_event(MessageReceived(peer=ALICE, body="from a contact"))
    for i in range(2_000):
        q.on_event(MessageReceived(peer="spam%d@evil.example" % i, body="buy"))
    out = q.drain()
    assert "from a contact" in _bodies(out)
    assert len(out) == 512
    assert q.dropped() == 2_000 + 1 - 512, "a stranger's lost message is still counted"


def test_a_strangers_event_is_refused_rather_than_a_contacts_evicted():
    q = _queue(capacity=4)
    for i in range(4):
        q.on_event(MessageReceived(peer=ALICE, body="c%d" % i))
    q.on_event(MessageReceived(peer="spam@evil.example", body="buy"))
    q.on_event(ChatStateChanged(peer="spam@evil.example", state="composing"))
    assert _bodies(q.drain()) == ["c0", "c1", "c2", "c3"]


def test_among_equals_the_oldest_still_goes():
    q = _queue(capacity=3)
    for i in range(5):
        q.on_event(MessageReceived(peer=ALICE, body="c%d" % i))
    assert _bodies(q.drain()) == ["c2", "c3", "c4"]
    assert q.dropped() == 2


def test_with_nobody_to_ask_it_is_the_old_queue():
    q = EventQueue(3)
    for i in range(5):
        q.on_event(MessageReceived(peer="anyone%d@x.example" % i, body="m%d" % i))
    assert _bodies(q.drain()) == ["m2", "m3", "m4"]


def test_a_failing_check_never_makes_an_event_cheaper():
    def broken(_peer):
        raise RuntimeError("roster unreadable")
    q = EventQueue(2, known=broken)
    q.on_event(MessageReceived(peer=ALICE, body="first"))
    q.on_event(MessageReceived(peer="spam@evil.example", body="second"))
    q.on_event(MessageReceived(peer="spam@evil.example", body="third"))
    assert _bodies(q.drain()) == ["second", "third"], "plain FIFO, as before"


def test_the_rank_never_crosses_to_kotlin():
    q = _queue()
    q.on_event(MessageReceived(peer=ALICE, body="x"))
    q.on_event(ChatStateChanged(peer=ALICE, state="composing"))
    for item in q.drain():
        assert isinstance(item, dict) and "type" in item and "seq" in item
        assert all(not k.startswith("_") for k in item)


def test_the_controller_asks_the_live_transport():
    from android_bridge.connection import ConnectionController
    c = ConnectionController.__new__(ConnectionController)
    c._transport = type("T", (), {"knows": staticmethod(lambda jid: jid == ALICE)})()
    assert c._chose(ALICE) is True
    assert c._chose("spam@evil.example") is False
    c._transport = None
    assert c._chose("spam@evil.example") is True, "no transport: nothing is made cheaper"


def test_the_transport_knows_whom_the_user_chose():
    from test_android_transport import build
    from test_p4_presence_is_asked import Roster
    t, made = build()
    try:
        t.connect()
        roster = Roster()
        for jid, sub, pending in (("to@x.example", "to", False),
                                  ("from@x.example", "from", False),
                                  ("both@x.example", "both", False),
                                  ("asked@x.example", "none", True),
                                  ("none@x.example", "none", False)):
            dict.__setitem__(roster, jid, {"subscription": sub, "pending_out": pending})
        made["client"].client_roster = roster
        t._room_nicks["room@conference.x.example"] = "me"
        own = str(t._profile.jid).split("/", 1)[0]
        for jid in ("to@x.example", "from@x.example", "both@x.example",
                    "asked@x.example", "room@conference.x.example", own, ""):
            assert t.knows(jid), jid
        assert t.knows("Both@X.example/phone")
        assert not t.knows("none@x.example")
        assert not t.knows("mallory@evil.example")
        assert not roster.has_jid("mallory@evil.example"), "asking adds nobody"
    finally:
        t.close()
