# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Android: a protocol signal that arrives OUTSIDE the OTR channel does nothing.

Call, file and group setup, and the "keys published" notice, travel inside the
OTR session (SPEC §5.7, §9.3, §9A.6; android_bridge/groups.py). Both clients
now refuse them in the clear before anything acts on them: the terminal at its
transport (`otrv4plus_xmpp._on_message`), Android at the top of
`OtrApp.receive_message`, before the engine sees the body (audit 2026-12-01,
finding 3). Behind that, two more layers stay:

  * with an encrypted session, the engine refuses any plaintext body
    (`handle_incoming_message`: "possible downgrade attack") and returns None;
  * each handler keeps its own gate: a call needs an encrypted session before
    it can ring (`_on_invite` -> `_otr_material`), a file offer needs an
    SMP-verified peer, a group signal needs an encrypted session
    (`SecureGroups.on_signal`), the keys-published notice needs one too
    (`on_keys_published_signal`).

The first two are held through the real Android inbound path; the gates are
called directly, so each is still tested now that the inbound path no longer
reaches them with a plaintext body.
"""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

otr = pytest.importorskip("otrv4_")
pytest.importorskip("otrv4_core")
voice = pytest.importorskip("otrv4plus_voice")

from android_bridge.app import OtrApp                             # noqa: E402
from android_bridge.events import (CallState, FileTransferChanged,  # noqa: E402
                                   GroupInvite, KeysPublished, SecurityState)
from android_bridge.groups import SIGNAL_PREFIX                   # noqa: E402
from android_bridge.app_deniable import KEYS_PUBLISHED_SIGNAL     # noqa: E402
import otrv4plus_filetransfer as ft                               # noqa: E402

# The call tests' doubles: a wire that delivers between two bridges, a sink
# for the events the UI would get, the engine factory, and the call loop pump.
from test_android_calls import (Sink, Wire, _manager, _settle,     # noqa: E402,F401
                                audio_available, voice_log)

ROOM = "room@conference.example.test"


@pytest.fixture(autouse=True)
def isolated_home(monkeypatch):
    """Group state lives under HOME: each test gets its own, so a lock or a
    state left by another run cannot keep the groups closed."""
    monkeypatch.setenv("HOME", tempfile.mkdtemp(prefix="plain-signals-"))
    monkeypatch.delenv("OTRV4PLUS_FILE_DIR", raising=False)


def _plaintext_signals():
    """One of each, as a peer (or a server forging the peer) would put it in
    a bare <body>, with no OTR framing."""
    return {
        "call": voice.CALL_PREFIX + "INVITE:%s|%s|%s|%s" % (
            "aa" * 16, "dest", "bb" * 56, "cc" * 1568),
        "file": ft.FILE_PREFIX + "OFFER:" + "de" * 16 + "|secret.pdf|1024",
        "group": SIGNAL_PREFIX + "INVITE:%s|%s" % (ROOM, "0" * 128),
        "published": KEYS_PUBLISHED_SIGNAL,
    }


def _apps():
    import uuid
    alice_jid = "alice-%s@example.test" % uuid.uuid4().hex[:8]
    bob_jid = "bob-%s@example.test" % uuid.uuid4().hex[:8]
    otr._dake1_rate_limiter._attempts.clear()
    alice_wire, bob_wire = Wire(), Wire()
    alice_sink, bob_sink = Sink(), Sink()
    alice = OtrApp(_manager(), alice_wire, alice_sink)
    bob = OtrApp(_manager(), bob_wire, bob_sink)
    alice_wire.peer_app, alice_wire.peer_id = bob, alice_jid
    bob_wire.peer_app, bob_wire.peer_id = alice, bob_jid
    # Open, so a refused group signal is refused by the gate and not because
    # there were no groups to deliver it to.
    assert alice.open_groups(alice_jid), "the groups did not open"
    assert bob.open_groups(bob_jid), "the groups did not open"
    return alice, bob, alice_jid, bob_jid, alice_sink


def _shut(*apps):
    for app in apps:
        try:
            app.shutdown()
        except Exception:
            pass


def _nothing_acted(alice, sink, bob_jid):
    """None of the four signals left a trace on Alice's side."""
    _settle(alice)
    assert alice.call_state(bob_jid) is CallState.IDLE, "a plaintext INVITE rang"
    assert not [e for e in sink.events if isinstance(e, FileTransferChanged)], (
        "a plaintext file offer created a transfer")
    assert not [e for e in sink.events if isinstance(e, GroupInvite)], (
        "a plaintext group invitation was offered to the user")
    assert not [e for e in sink.events if isinstance(e, KeysPublished)], (
        "a plaintext keys-published notice was acted on")
    marks = getattr(alice, "_key_marks", None)
    assert not (marks() if callable(marks) else {}).get(bob_jid), (
        "a plaintext keys-published notice marked the chat for clearing")


class TestWithAnEncryptedSession:
    """The engine refuses every plaintext body while a session is up."""

    @pytest.fixture
    def session(self, audio_available):
        alice, bob, alice_jid, bob_jid, sink = _apps()
        alice.start_session(bob_jid)
        assert alice.security_state(bob_jid) is not SecurityState.PLAINTEXT, \
            "the fixture never reached an encrypted session"
        yield alice, bob_jid, sink
        _shut(alice, bob)

    @pytest.mark.parametrize("kind", ["call", "file", "group", "published"])
    def test_the_engine_returns_nothing_for_a_plaintext_signal(self, session, kind):
        alice, bob_jid, _sink = session
        body = _plaintext_signals()[kind]
        assert alice._engine.handle_incoming_message(bob_jid, body) is None, (
            "the engine handed a plaintext %s signal on during an encrypted "
            "session" % kind)

    def test_none_of_them_acts_through_the_android_inbound_path(self, session):
        alice, bob_jid, sink = session
        for body in _plaintext_signals().values():
            assert alice.receive_message(bob_jid, body) is None
        _nothing_acted(alice, sink, bob_jid)


class TestWithNoSession:
    """No session: the engine passes plaintext on, and each handler refuses."""

    @pytest.fixture
    def apart(self, audio_available):
        alice, bob, alice_jid, bob_jid, sink = _apps()
        assert alice.security_state(bob_jid) is SecurityState.PLAINTEXT
        yield alice, bob_jid, sink
        _shut(alice, bob)

    def test_the_engine_does_hand_plaintext_on_here(self, apart):
        """The premise: with no session the engine returns the body, so the
        refusal below is the handlers', not the engine's."""
        alice, bob_jid, _sink = apart
        body = _plaintext_signals()["call"]
        assert alice._engine.handle_incoming_message(bob_jid, body) is not None

    def test_none_of_them_acts_through_the_android_inbound_path(self, apart):
        alice, bob_jid, sink = apart
        seen = []
        real = alice._engine.handle_incoming_message
        alice._engine.handle_incoming_message = (
            lambda peer, body: (seen.append(body), real(peer, body))[1])
        for body in _plaintext_signals().values():
            assert alice.receive_message(bob_jid, body) is None, (
                "a protocol signal was returned as chat text")
        _nothing_acted(alice, sink, bob_jid)
        # Refused at the door: the engine never saw any of them, and the
        # group screens still say why a group signal went nowhere.
        assert seen == [], "a plaintext signal reached the engine"
        assert "group_signal_unencrypted" in sink.codes(), sink.codes()
        assert not alice.files.transfers(), "a plaintext offer made a transfer"

    def test_a_plaintext_invite_never_reaches_handle_outgoing_message(self, apart):
        """Finding 3, pinned: the INVITE is refused before anything could
        answer it, so no REJECT is encrypted and no handshake is started
        toward whoever sent it."""
        alice, bob_jid, _sink = apart
        out = []
        real = alice._engine.handle_outgoing_message
        alice._engine.handle_outgoing_message = (
            lambda peer, body: (out.append(body), real(peer, body))[1])
        sent_before = len(alice._transport.sent)
        assert alice.receive_message(bob_jid, _plaintext_signals()["call"]) is None
        _settle(alice)
        assert out == [], "the INVITE reached handle_outgoing_message: %r" % out
        assert alice._transport.sent[sent_before:] == [], "something was sent back"
        assert alice._engine.get_session(bob_jid) is None, "a handshake was started"

    def test_each_handler_still_refuses_on_its_own(self, apart, voice_log):
        """The gates behind the door, called directly with plaintext and no
        session, each refusing for its own reason."""
        alice, bob_jid, sink = apart
        signals = _plaintext_signals()
        alice.calls.handle_signal(bob_jid, signals["call"])
        _settle(alice)
        assert any("no encrypted OTR session" in line for line in voice_log), (
            "the INVITE was not refused for want of a session: %r" % voice_log[-4:])
        alice.files.handle_signal(bob_jid, signals["file"])
        assert not alice.files.transfers(), "a plaintext offer made a transfer"
        alice.groups.on_signal(bob_jid, signals["group"])
        assert "group_signal_unencrypted" in sink.codes(), sink.codes()
        alice.on_keys_published_signal(bob_jid)
        _nothing_acted(alice, sink, bob_jid)
        assert alice._engine.get_session(bob_jid) is None, "a handshake was started"
