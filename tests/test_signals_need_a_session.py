# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Call and file signals go only into an ENCRYPTED session, checked first.

`handle_outgoing_message` with no session starts a handshake and returns its
DAKE1 as the frame to send. The call manager's `_signal` and the two file
senders used to take that as "sent": the signal itself never went, a
handshake nobody asked for did, and the caller was told it had worked (audit
2026-12-01, finding 4). Group setup already checked first
(`app_rooms._send_group_signal`); now all three do.

Each path is driven with a real engine and no session (nothing goes, no
handshake starts, `handle_outgoing_message` is never reached) and, as the
control, with a real encrypted session (the signal does go), so a check wired
permanently shut would fail here too.
"""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

otr = pytest.importorskip("otrv4_")
pytest.importorskip("otrv4_core")
voice = pytest.importorskip("otrv4plus_voice")

from android_bridge.app import OtrApp                             # noqa: E402
from android_bridge.events import SecurityState                   # noqa: E402
import otrv4plus_xmpp_files as xmpp_files                         # noqa: E402

from test_android_calls import (Sink, Wire, _manager,              # noqa: E402,F401
                                audio_available)


def _spy_outgoing(engine):
    """Record every call to `handle_outgoing_message`, passing it through."""
    calls = []
    real = engine.handle_outgoing_message
    engine.handle_outgoing_message = (
        lambda peer, body: (calls.append(body), real(peer, body))[1])
    return calls


@pytest.fixture
def apps(audio_available):
    import uuid
    alice_jid = "alice-%s@example.test" % uuid.uuid4().hex[:8]
    bob_jid = "bob-%s@example.test" % uuid.uuid4().hex[:8]
    otr._dake1_rate_limiter._attempts.clear()
    alice_wire, bob_wire = Wire(), Wire()
    alice = OtrApp(_manager(), alice_wire, Sink())
    bob = OtrApp(_manager(), bob_wire, Sink())
    alice_wire.peer_app, alice_wire.peer_id = bob, alice_jid
    bob_wire.peer_app, bob_wire.peer_id = alice, bob_jid
    yield alice, bob, alice_wire, bob_jid
    for app in (alice, bob):
        try:
            app.shutdown()
        except Exception:
            pass


def _no_session(alice, bob_jid):
    assert alice.security_state(bob_jid) is SecurityState.PLAINTEXT
    assert alice._engine.get_session(bob_jid) is None


def _terminal_sender(engine):
    """The terminal client's file sender, on a stand-in carrying only what
    it uses: the engine and a transport that records."""
    sent = []
    host = types.SimpleNamespace(
        otr=engine, send_otr_fragmented=lambda peer, frame: sent.append(frame))
    send = lambda peer, verb, payload: xmpp_files.FilesMixin._send_file_signal(  # noqa: E731
        host, peer, verb, payload)
    return send, sent


class TestWithNoSession:

    def test_a_call_signal_is_not_sent_and_starts_no_handshake(self, apps):
        alice, _bob, wire, bob_jid = apps
        _no_session(alice, bob_jid)
        manager = alice.calls._ensure_manager()
        out = _spy_outgoing(alice._engine)
        assert manager._signal(bob_jid, "END", ("aa" * 16,)) is False
        assert out == [], "the signal reached handle_outgoing_message"
        assert wire.sent == [], "something was sent"
        _no_session(alice, bob_jid)

    def test_an_android_file_signal_is_not_sent_and_starts_no_handshake(self, apps):
        alice, _bob, wire, bob_jid = apps
        _no_session(alice, bob_jid)
        out = _spy_outgoing(alice._engine)
        assert alice.files._send_signal(bob_jid, "CANCEL", "de" * 16) is False
        assert out == [], "the signal reached handle_outgoing_message"
        assert wire.sent == [], "something was sent"
        _no_session(alice, bob_jid)

    def test_a_terminal_file_signal_is_not_sent_and_starts_no_handshake(self, apps):
        alice, _bob, _wire, bob_jid = apps
        _no_session(alice, bob_jid)
        send, sent = _terminal_sender(alice._engine)
        out = _spy_outgoing(alice._engine)
        assert send(bob_jid, "CANCEL", "de" * 16) is False
        assert out == [] and sent == []
        _no_session(alice, bob_jid)


class TestWithASession:
    """The control: inside an encrypted session every path sends."""

    @pytest.fixture
    def session(self, apps):
        alice, bob, wire, bob_jid = apps
        alice.start_session(bob_jid)
        assert alice._engine.has_encrypted_session(bob_jid)
        return alice, wire, bob_jid

    def test_a_call_signal_goes(self, session):
        alice, wire, bob_jid = session
        before = len(wire.sent)
        assert alice.calls._ensure_manager()._signal(
            bob_jid, "END", ("aa" * 16,)) is True
        assert any(p.startswith("?OTRv4 ") for _peer, p in wire.sent[before:])

    def test_an_android_file_signal_goes(self, session):
        alice, wire, bob_jid = session
        before = len(wire.sent)
        assert alice.files._send_signal(bob_jid, "CANCEL", "de" * 16) is True
        assert any(p.startswith("?OTRv4 ") for _peer, p in wire.sent[before:])

    def test_a_terminal_file_signal_goes(self, session):
        alice, _wire, bob_jid = session
        send, sent = _terminal_sender(alice._engine)
        assert send(bob_jid, "CANCEL", "de" * 16) is True
        assert sent and all(f.startswith("?OTRv4 ") for f in sent)
