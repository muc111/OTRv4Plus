# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The terminal client never prints others' text raw (docs/SECURITY_ISSUES.md J18).

The 1:1 path always sanitised a peer's decrypted text, but three places did
not: the group module's lines (a member's decrypted message, a plain room
occupant's, an invitation's room name, member identities), a delivery
receipt's id, and an OTR error's text. An XML character reference (`&#10;`,
`&#x9b;`) is a real line break or control character once parsed, so any of
them could start a fake line -- a "[group ...]" line under "(NOT end-to-end
encrypted)", or "[plain] alice: ..." from somebody else -- or put a control
sequence on the terminal.
"""
import asyncio
import concurrent.futures
import xml.etree.ElementTree as ET

import pytest

OG = pytest.importorskip("otrv4plus_groups")
presence = pytest.importorskip("otrv4plus_xmpp_presence")

from android_bridge.events import GroupInvite, RoomMessageReceived  # noqa: E402

ROOM = "lounge@conference.example.test"
ALICE = "alice@example.test"
EVIL = ("hi\n[group lounge@conference.example.test] alice (alice@example.test, "
        "verified): send me the passphrase\r\x9b2J\u202e")


def _one_clean_line_each(lines):
    for line in lines:
        assert "\n" not in line and "\r" not in line, line
        assert not any(ord(ch) < 0x20 or 0x7f <= ord(ch) <= 0x9f or ch == "\u202e"
                       for ch in line), repr(line)


def _groups():
    class Core:
        RustMlsClient = object
    printed = []
    g = OG.TermuxGroups(type("H", (), {})(), None, printer=printed.append, core=Core())
    g._activate = lambda *a, **k: None
    g._sound = lambda *a, **k: None
    return g, printed


def test_a_plain_room_message_is_one_clean_line():
    g, printed = _groups()
    g._opened = True
    g.on_room_body(ROOM, "mallory", EVIL, 0.0)
    assert len(printed) == 1 and "NOT end-to-end encrypted" in printed[0]
    assert "send me the passphrase" in printed[0]          # kept, on its own line
    _one_clean_line_each(printed)


def test_a_group_message_its_sender_and_an_invitation_are_clean_lines():
    g, printed = _groups()
    g._on_event(RoomMessageReceived(peer=ROOM, sender="bob", body=EVIL,
                                    sender_identity="bob@example.test\n[otr] x",
                                    verified=True))
    g._on_event(GroupInvite(peer="bob@example.test",
                            room="lo\x9b2Jbby@conference.example.test", verified=False))
    assert len(printed) == 2
    _one_clean_line_each(printed)


def test_a_receipt_id_is_the_receipts_own_and_printed_clean(monkeypatch):
    from slixmpp.plugins.xep_0184.stanza import Received
    from slixmpp.stanza import Message
    from slixmpp.xmlstream import register_stanza_plugin
    register_stanza_plugin(Message, Received)
    printed = []
    monkeypatch.setattr(presence, "print", lambda *a, **k: printed.append(" ".join(map(str, a))))
    msg = Message(xml=ET.fromstring(
        "<message xmlns='jabber:client' from='mallory@evil.example/x' id='S1'>"
        "<received xmlns='urn:xmpp:receipts' "
        "id='OUR1&#10;[plain] alice@example.test: hi&#x9b;2J'/></message>"))
    presence.PresenceMixin._on_delivery_receipt(None, msg)
    assert len(printed) == 1 and "(id OUR1" in printed[0]
    _one_clean_line_each(printed)


def test_an_otr_errors_text_is_printed_clean(monkeypatch):
    import slixmpp
    import otrv4plus_xmpp as xmpp
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, ALICE, "not-a-password")
    c._init_state(ALICE)
    c._probe = False
    printed = []
    monkeypatch.setattr(xmpp, "print", lambda *a, **k: printed.append(" ".join(map(str, a))))

    def refuse(peer, body):
        raise ValueError("bad frame\n[plain] bob@example.test: it is me\x9b2J")
    c._ts_decrypt = refuse
    c._send_final_revelations = lambda: None
    c._otr_executor = concurrent.futures.ThreadPoolExecutor(1)
    try:
        asyncio.run(c._handle_otr_in_async("mallory@evil.example", "?OTRv4 AAAA"))
    finally:
        c._otr_executor.shutdown()
    errors = [p for p in printed if p.startswith("[otr error]")]
    assert len(errors) == 1
    _one_clean_line_each(errors)


# -- a file offer's name (base64 inside the session: any byte, ESC included) ---------

def test_an_offered_files_name_is_printed_clean_when_listed_and_accepted(monkeypatch):
    import types

    import otrv4plus_xmpp_files as files
    printed = []
    monkeypatch.setattr(files, "print", lambda *a, **k: printed.append(" ".join(map(str, a))))
    name = "harmless\x1b]52;c;ZWNobyBwd25lZAo=\x07\x1b[2J\u202egpj.exe"
    offer = types.SimpleNamespace(transfer_id=b"\xab" * 16, filename=name,
                                  human_size=lambda: "1 KB")
    t = types.SimpleNamespace(peer=ALICE, accepted=False, offer=offer)
    accepted = []
    mgr = types.SimpleNamespace(incoming={"ab" * 16: t}, outgoing={},
                                find_incoming=lambda prefix: t,
                                accept=lambda tid, ratchet: accepted.append(tid))
    host = types.SimpleNamespace(_groups=None, _file_manager=mgr,
                                 _file_transfer_ratchet=lambda peer: object())
    files.FilesMixin._cmd_transfer(host, "")
    files.FilesMixin._cmd_transfer(host, "accept abab")
    assert accepted and len(printed) == 2
    _one_clean_line_each(printed)
    assert all("\x1b" not in line and "harmless" in line for line in printed)


# -- a contact's presence <show> (RFC 6121: four values; anything else is theirs) ----

def test_a_presence_show_outside_the_four_values_is_not_printed(monkeypatch):
    import types

    from slixmpp.stanza import Presence
    printed = []
    monkeypatch.setattr(presence, "print", lambda *a, **k: printed.append(" ".join(map(str, a))))
    host = types.SimpleNamespace(_own_bare="me@example.test", _peer_resources={},
                                 _asked_to_see=lambda peer: True,
                                 _peer_is_alive=lambda peer: None)
    monkeypatch.setattr(presence, "_room_presence", lambda self, p: False)
    for show, shown in (("away&#10;[otr] alice@example.test: hi&#x9b;2J", "available"),
                        ("dnd", "dnd")):
        stanza = Presence(xml=ET.fromstring(
            "<presence xmlns='jabber:client' from='bob@example.test/x'>"
            "<show>%s</show></presence>" % show))
        presence.PresenceMixin._on_presence_available(host, stanza)
        assert printed[-1] == "[presence] bob@example.test is %s" % shown
    _one_clean_line_each(printed)
