# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J15 (2026-12-31): a private message through a room is not a 1:1 message.

An occupant of a room can send a private message (type chat) through it:
it comes from `room@service/nick`, and the clients took its BARE address --
the room's -- as the peer. In the apps it then went into the room's own
conversation, as a line from nobody, from any occupant, past the stranger
limits (a room is no stranger); in a secure group that is plaintext in an
encrypted group's history. An OTR handshake in one was filed under the
room. Neither client sends private messages through rooms, so none is
taken: the apps' transport and the terminal client drop a message from a
joined room, the Welcome room, or one carrying the room service's
`<x xmlns='http://jabber.org/protocol/muc#user'/>` (which every service
adds to a private message); the apps' engine refuses a frame whose peer is
one of its rooms.
"""
import xml.etree.ElementTree as ET

from test_android_transport import FakeStanza, build

ROOM = "lounge@conference.example.test"
ALICE = "alice@example.test"
BOB = "bob@example.test"
MUC_USER = "http://jabber.org/protocol/muc#user"


class _Muc:
    def __init__(self, joined):
        self.joined = joined

    def get_joined_rooms(self):
        return set(self.joined)


class _RoomStanza(FakeStanza):
    """With the `<x muc#user/>` a room service adds to a private message."""

    def __init__(self, frm, body):
        super().__init__(frm, body)
        self.xml = ET.Element("{jabber:client}message")
        ET.SubElement(self.xml, "{%s}x" % MUC_USER)


def _transport(joined=()):
    got = []
    t, made = build(on_payload=lambda peer, body, **_k: got.append((peer, body)))
    t.connect()
    made["client"].plugin["xep_0045"] = _Muc(joined)
    return t, made, got


def test_a_private_message_through_a_joined_room_is_dropped():
    t, made, got = _transport(joined=(ROOM,))
    try:
        made["client"].fire("message", FakeStanza(ROOM + "/mallory", "the group's admin says: ..."))
        assert got == []
    finally:
        t.close()


def test_one_the_room_service_marked_is_dropped_whatever_room_it_is():
    t, made, got = _transport(joined=())
    try:
        made["client"].fire("message", _RoomStanza("old-room@conference.example.test/mallory", "hi"))
        assert got == []
    finally:
        t.close()


def test_a_contacts_message_still_arrives():
    t, made, got = _transport(joined=(ROOM,))
    try:
        made["client"].fire("message", FakeStanza(ALICE + "/phone", "hello"))
        assert got == [(ALICE, "hello")]
    finally:
        t.close()


def test_the_engine_refuses_a_frame_whose_peer_is_one_of_its_rooms():
    from test_j7_handshake_from_strangers import _app
    from android_bridge.events import MessageReceived
    app, sink = _app(approved=(ALICE, ROOM))
    app._rooms.add(ROOM)
    assert app.receive_message(ROOM + "/mallory", "plain words") is None
    assert not [e for e in sink.events if isinstance(e, MessageReceived)]
    assert app._transport.sent == []
    # A contact's plaintext is still shown.
    assert app.receive_message(ALICE, "plain words") == "plain words"


# -- the terminal client --------------------------------------------------------

class _TerminalMsg(dict):
    def __init__(self, frm, body, marked=False):
        from slixmpp import JID
        super().__init__({"from": JID(frm), "body": body, "type": "chat"})
        self.xml = ET.Element("{jabber:client}message")
        if marked:
            ET.SubElement(self.xml, "{%s}x" % MUC_USER)


def _terminal(monkeypatch, joined=()):
    import slixmpp

    import otrv4plus_xmpp as xmpp
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, ALICE, "not-a-password")
    c._init_state(ALICE)
    c._probe = False
    handled = []
    monkeypatch.setattr(xmpp, "print", lambda *a, **k: handled.append(" ".join(map(str, a))))
    monkeypatch.setattr(c, "_check_rate_limit", lambda peer: True, raising=False)
    monkeypatch.setattr(c, "_peer_is_alive", lambda peer: None, raising=False)
    c.register_plugin("xep_0045")
    monkeypatch.setattr(c.plugin["xep_0045"], "get_joined_rooms", lambda: set(joined))
    return c, handled


def test_the_terminal_client_drops_a_private_message_through_a_joined_room(monkeypatch):
    c, handled = _terminal(monkeypatch, joined=(ROOM,))
    c._on_message(_TerminalMsg(ROOM + "/mallory", "plain words"))
    assert not [line for line in handled if "plain words" in line]


def test_the_terminal_client_drops_one_the_room_service_marked(monkeypatch):
    c, handled = _terminal(monkeypatch, joined=())
    c._on_message(_TerminalMsg("old-room@conference.example.test/mallory", "plain words", marked=True))
    assert not [line for line in handled if "plain words" in line]


def test_the_terminal_client_still_takes_a_contacts_message(monkeypatch):
    c, handled = _terminal(monkeypatch, joined=(ROOM,))
    c._on_message(_TerminalMsg(BOB + "/phone", "plain words"))
    assert [line for line in handled if "[plain] %s: plain words" % BOB in line], handled


def test_the_room_is_recognised_however_its_address_is_spelled():
    t, made, got = _transport(joined=("Lounge@Conference.Example.Test",))
    try:
        made["client"].fire("message", FakeStanza(ROOM + "/mallory", "hi"))
        assert got == []
    finally:
        t.close()


def test_the_terminal_client_recognises_the_room_however_it_is_spelled(monkeypatch):
    c, handled = _terminal(monkeypatch, joined=("Lounge@Conference.Example.Test",))
    c._on_message(_TerminalMsg(ROOM + "/mallory", "plain words"))
    assert not [line for line in handled if "plain words" in line]


# -- the sync handler: receipts, read markers, typing, deletions ---------------------

_EXTRAS = ("<received xmlns='urn:xmpp:receipts' id='ID1'/>",
           "<displayed xmlns='urn:xmpp:chat-markers:0' id='ID1'/>",
           "<composing xmlns='http://jabber.org/protocol/chatstates'/>",
           "<retract xmlns='urn:xmpp:message-retract:1' id='ID1'/>")


def _sync_transport(joined=()):
    from test_android_sync import FakeStanza as SyncStanza, transport
    from android_bridge.welcome import WelcomeDirectory
    t, c, got = transport()
    t._welcome = WelcomeDirectory()
    c.plugin = {"xep_0045": _Muc(joined)}
    return t, c, got, SyncStanza


def test_receipts_markers_typing_and_deletions_through_a_room_are_dropped():
    """The sync handler is not the message handler: without its own check an
    occupant's private message ticked our room messages "delivered" or
    "read", or showed "typing", filed under the room."""
    t, c, got, SyncStanza = _sync_transport(joined=(ROOM,))
    for extra in _EXTRAS:
        t._on_any_message(SyncStanza(c, ET.fromstring(
            "<message xmlns='jabber:client' from='%s/mallory' type='chat'>%s</message>"
            % (ROOM.upper(), extra))))
        t._on_any_message(SyncStanza(c, ET.fromstring(
            "<message xmlns='jabber:client' from='old@conference.example.test/m' type='chat'>"
            "<x xmlns='%s'/>%s</message>" % (MUC_USER, extra))))
    assert got == []


def test_a_contacts_receipts_markers_and_typing_still_arrive():
    t, c, got, SyncStanza = _sync_transport(joined=(ROOM,))
    for extra in _EXTRAS[:3]:
        t._on_any_message(SyncStanza(c, ET.fromstring(
            "<message xmlns='jabber:client' from='%s/phone' type='chat'>%s</message>"
            % (ALICE, extra))))
    assert [k for k, _ in got] == ["receipt", "marker", "chat_state"]
