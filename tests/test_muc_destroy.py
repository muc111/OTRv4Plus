# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A room its owner destroyed leaves every member's phone (device report,
2026-10-24: "other clients remain stuck in the room").

The service tells each occupant with an unavailable presence carrying
muc#user <destroy/> (XEP-0045 10.9). The transport already noticed it, but
only a secure group was ended, and only its keys: the room stayed in the
app's list with its history, a plain room was not handled at all, and the
bridge kept the room as one it is in. Now every destroyed room is forgotten
by the bridge and the transport and the app is told (secure group:
"deleted", plain room: "room_deleted"); ChatState then drops the room, its
history, draft and invitation (SecureGroupStateTest).
"""
import types

import pytest

slixmpp = pytest.importorskip("slixmpp")
pytest.importorskip("otrv4_")
from slixmpp.stanza import Presence  # noqa: E402

from android_bridge.connection import ConnectionController  # noqa: E402
from android_bridge.events import GroupChanged  # noqa: E402
from android_bridge.transport import XmppTransport  # noqa: E402

ROOM = "team@conference.otrv4plus.i2p"
MUC_USER = "http://jabber.org/protocol/muc#user"


def _transport():
    client = slixmpp.ClientXMPP("bob@otrv4plus.i2p/phone", "pw")
    client.register_plugin("xep_0045")
    t = XmppTransport.__new__(XmppTransport)
    t._client = client
    t._room_nicks = {ROOM: "bob"}
    t._on_presence = None
    return t


def _destroy_presence(client, reason="the owner deleted it"):
    p = Presence(stream=client)
    p["from"] = ROOM + "/bob"
    p["to"] = "bob@otrv4plus.i2p/phone"
    p["type"] = "unavailable"
    xml = ('<x xmlns="%s"><item affiliation="none" role="none"/>'
           '<destroy><reason>%s</reason></destroy></x>' % (MUC_USER, reason))
    from slixmpp.xmlstream import ET
    p.append(ET.fromstring(xml))
    return p


def test_the_transport_reports_a_destroy_presence():
    t = _transport()
    seen = []
    t.room_destroyed = seen.append
    t._presence(_destroy_presence(t._client), False)
    assert seen == [ROOM]


def test_an_ordinary_leave_is_not_a_destroy():
    t = _transport()
    seen = []
    t.room_destroyed = seen.append
    p = Presence(stream=t._client)
    p["from"] = ROOM + "/carol"
    p["type"] = "unavailable"
    t._presence(p, False)
    assert seen == []


def _controller(transport, secure):
    events, rooms = [], {ROOM, "other@conference.x"}
    groups = types.SimpleNamespace(on_room_destroyed=lambda room: secure)
    app = types.SimpleNamespace(groups=groups, _rooms=rooms, _emit=events.append)
    c = ConnectionController.__new__(ConnectionController)
    c._app, c._transport = app, transport
    return c, app, events


@pytest.mark.parametrize("secure", [False, True], ids=["plain room", "secure group"])
def test_a_destroyed_room_is_forgotten_and_the_app_is_told(secure):
    t = _transport()
    c, app, events = _controller(t, secure)
    c._on_room_destroyed(ROOM.upper() + "/bob")      # any spelling, a full JID
    assert ROOM not in app._rooms, "the bridge no longer treats it as a room it is in"
    assert "other@conference.x" in app._rooms
    assert ROOM not in t._room_nicks, "nothing sends to it or rejoins it"
    if secure:
        assert events == [], "the group layer already said 'deleted'"
    else:
        assert [(e.peer, e.change) for e in events] == [(ROOM, "room_deleted")]
        assert isinstance(events[0], GroupChanged)


def test_end_to_end_a_destroy_presence_clears_the_room():
    t = _transport()
    c, app, events = _controller(t, secure=False)
    t.room_destroyed = c._on_room_destroyed
    t._presence(_destroy_presence(t._client), False)
    assert ROOM not in app._rooms and ROOM not in t._room_nicks
    assert [e.change for e in events] == ["room_deleted"]


# -- through slixmpp's own dispatch (2026-12-07) ------------------------------
#
# The tests above hand the presence to `_presence` directly. On a device it
# comes through slixmpp, whose MUC plugin marks a room it joined
# `ignore_updates` once the room's first presence is in. The core presence
# events, the only ones `_presence` listens on, then skip that room for good --
# its destroy included. Device reports, 2026-12-03: a group deleted on the
# desktop stayed on both phones; neither recorded `muc room_destroyed`.

DESTROY = ('<presence xmlns="jabber:client" from="%s/bob" to="bob@otrv4plus.i2p/phone" '
           'type="unavailable"><x xmlns="%s"><item affiliation="none" role="none"/>'
           '<status code="110"/><destroy><reason>secure group deleted</reason></destroy>'
           '</x></presence>' % (ROOM, MUC_USER))


def _occupant(nick, left=False):
    return ('<presence xmlns="jabber:client" from="%s/%s" to="bob@otrv4plus.i2p/phone"%s>'
            '<x xmlns="%s"><item affiliation="member" role="participant"/></x></presence>'
            % (ROOM, nick, ' type="unavailable"' if left else "", MUC_USER))


def _feed(client, xml):
    from slixmpp.xmlstream import ET
    client._spawn_event(ET.fromstring(xml))


def _wired_transport():
    """A transport over a real slixmpp client with the presence handlers
    `_wire` installs, ROOM joined through the MUC plugin as `join_muc_wait`
    leaves it."""
    from slixmpp import JID
    t = _transport()
    client = t._client
    client.add_event_handler("presence_available", lambda p: t._presence(p, True))
    client.add_event_handler("presence_unavailable", lambda p: t._presence(p, False))
    client.add_event_handler("groupchat_presence", t._on_groupchat_presence)
    client.plugin["xep_0045"].rooms[None][JID(ROOM)] = {}
    seen = []
    t.room_destroyed = seen.append
    return t, seen


def test_a_destroy_after_the_rooms_first_presence_reaches_the_transport():
    t, seen = _wired_transport()
    _feed(t._client, _occupant("alice"))
    assert t._client.roster[ROOM].ignore_updates, "the library behaviour this is about"
    _feed(t._client, DESTROY)
    assert seen == [ROOM]


def test_a_destroy_that_is_the_rooms_first_presence_is_reported_once():
    t, seen = _wired_transport()
    _feed(t._client, DESTROY)
    assert seen == [ROOM]


def test_an_occupant_leaving_is_not_a_destroy():
    t, seen = _wired_transport()
    _feed(t._client, _occupant("alice"))
    _feed(t._client, _occupant("alice", left=True))
    _feed(t._client, _occupant("carol"))
    assert seen == []


def test_the_transport_listens_where_a_joined_rooms_presences_arrive():
    import inspect
    body = inspect.getsource(XmppTransport._wire)
    assert '"groupchat_presence", self._on_groupchat_presence' in body


def test_the_terminal_client_hears_the_destroy_too():
    """The terminal client listens on the same core event (`presence_
    unavailable`); the same plugin hides a joined room's destroy from it."""
    import otrv4plus_xmpp
    import otrv4plus_xmpp_presence as presence
    from slixmpp import JID

    class Client(slixmpp.ClientXMPP, presence.PresenceMixin):
        pass

    c = Client("bob@otrv4plus.i2p/term", "pw")
    c.register_plugin("xep_0045")
    c._own_bare = "bob@otrv4plus.i2p"
    c._peer_resources = {}
    destroyed = []
    c._groups = types.SimpleNamespace(groups=types.SimpleNamespace(
        on_room_destroyed=destroyed.append, owns_room=lambda room: room == ROOM))
    c.add_event_handler("presence_unavailable", c._on_presence_unavailable)
    c.add_event_handler("groupchat_presence", c._on_groupchat_presence)
    c.plugin["xep_0045"].rooms[None][JID(ROOM)] = {}
    _feed(c, _occupant("alice"))
    _feed(c, DESTROY)
    assert destroyed == [ROOM]
    import inspect
    assert '"groupchat_presence", self._on_groupchat_presence' in inspect.getsource(
        otrv4plus_xmpp)


def test_the_destroy_ends_the_group_and_its_call_on_a_member():
    """End to end on the member's side: the destroy, through slixmpp, ends
    the group (`on_room_destroyed`, as ConnectionController wires it) and
    the call in it, microphone released (`call_ended`)."""
    core = pytest.importorskip("otrv4_core")
    if not hasattr(core, "RustMlsClient") or not hasattr(core, "RustGroupVoice"):
        pytest.skip("this core has no mls / group voice")
    import test_secure_groups as T
    from android_bridge.group_call import GroupCalls
    from android_bridge.group_verify import GroupVerify
    w, (a, b) = T._group(2)
    calls = {}
    for m in (a, b):
        calls[m.jid] = GroupCalls(m.groups, send_datagram=lambda d, p: None,
                                  local_destination=lambda: "dest",
                                  on_audio=lambda *x: None, emit=m.events.append)
        m.ver = GroupVerify(m.groups, emit=m.events.append)
    a.ver.start(T.ROOM, bytearray(b"correct horse battery"))
    b.ver.start(T.ROOM, bytearray(b"correct horse battery"))
    calls[a.jid].start(T.ROOM)
    calls[b.jid].join(T.ROOM)
    assert calls[b.jid].active() == T.ROOM
    t, _seen = _wired_transport()
    t.room_destroyed = b.groups.on_room_destroyed
    destroy = DESTROY.replace(ROOM, T.ROOM)
    from slixmpp import JID
    t._client.plugin["xep_0045"].rooms[None][JID(T.ROOM)] = {}
    _feed(t._client, _occupant("alice").replace(ROOM, T.ROOM))
    _feed(t._client, destroy)
    assert not b.groups.is_secure(T.ROOM)
    assert calls[b.jid].active() is None and "call_ended" in b.changes()


# -- which deletion notices went, and which came (diagnostics) ----------------

def test_a_delete_by_someone_other_than_the_creator_says_it_destroys_the_room_only():
    from android_bridge.trace import TRACE
    TRACE.clear()
    groups = types.SimpleNamespace(is_secure=lambda room: True,
                                   is_creator=lambda room: False)
    c = ConnectionController.__new__(ConnectionController)
    c._app = types.SimpleNamespace(groups=groups)
    assert c._remove_everyone_first(ROOM) is None
    events = [(e["event"], e["fields"].get("reason")) for e in TRACE.events()
              if e["component"] == "groups"]
    assert ("delete_room_only", "not_creator") in events
    TRACE.clear()
