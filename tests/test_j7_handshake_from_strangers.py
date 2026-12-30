# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J7 (2026-12-30): a stranger's handshake is not answered until the user
writes to them.

A DAKE2 comes from the device's full address, so answering a DAKE1 tells
the sender the account is online -- and every client answered anybody's,
by itself: after P4 (presence is asked for) and J4 (receipts only to those
who see our presence), the last automatic answer to a stranger
(docs/SECURITY_ISSUES.md J7). The engine now asks the app's gate; anybody
else is held, the app is told, and the handshake starts when the user
writes (our own DAKE1).
"""
import time

import pytest

import test_smp_end_to_end as E

otr = E.otr
VICTIM, MALLORY, ALICE = "victim@example.test", "mallory@evil.example", "alice@example.test"


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


def _dake1(sender, to=VICTIM):
    first, _ = sender.handle_outgoing_message(to, "")
    return first.decode() if isinstance(first, (bytes, bytearray)) else first


def _gated(contacts=()):
    victim = E._manager()
    told = []
    victim.dake1_gate = lambda peer: peer in contacts
    victim.on_handshake_request = told.append
    return victim, told


def test_a_strangers_dake1_gets_nothing_back():
    victim, told = _gated()
    reply = victim.handle_incoming_message(MALLORY, _dake1(E._manager()))
    assert not reply, "a DAKE2 would say we are online"
    assert MALLORY not in victim.sessions and MALLORY not in victim.dake_engines
    assert told == [MALLORY]


def test_a_contact_who_sees_our_presence_is_answered_at_once():
    victim, told = _gated(contacts=(ALICE,))
    assert victim.handle_incoming_message(ALICE, _dake1(E._manager()))
    assert told == []


def test_without_a_gate_everybody_is_answered_as_before():
    victim = E._manager()                         # IRC, and every older test
    assert victim.handle_incoming_message(MALLORY, _dake1(E._manager()))


def test_a_gate_that_fails_answers_nobody():
    victim, told = _gated()
    victim.dake1_gate = lambda peer: 1 / 0
    assert not victim.handle_incoming_message(MALLORY, _dake1(E._manager()))
    assert told == [MALLORY]


def test_the_app_is_told_once_per_window_and_about_few_at_a_time(monkeypatch):
    victim, told = _gated()
    theirs = _dake1(E._manager())
    for _ in range(5):
        victim.handle_incoming_message(MALLORY, theirs)
    assert told == [MALLORY], "five DAKE1s, one notice"
    for i in range(100):
        victim.handle_incoming_message("s%d@evil.example" % i, _dake1(E._manager()))
    assert len(told) == otr.EnhancedSessionManager.MAX_HANDSHAKE_REQUESTS
    later = time.time() + otr.EnhancedSessionManager.HANDSHAKE_REQUEST_SECONDS + 1
    monkeypatch.setattr(otr.time, "time", lambda: later)
    victim.handle_incoming_message(MALLORY, _dake1(E._manager()))
    assert told[-1] == MALLORY, "after the window, told again"


def test_writing_to_them_starts_the_handshake_and_it_completes():
    victim, told = _gated()
    mallory = E._manager()
    assert not victim.handle_incoming_message(MALLORY, _dake1(mallory))
    # The user replies: the outbox starts OUR handshake, which the other
    # side answers; theirs, sent again, is now answered too.
    ours = _dake1(victim, to=MALLORY)
    assert E._relay(ours, victim, mallory, VICTIM, MALLORY) >= 3
    assert victim.has_encrypted_session(MALLORY)
    assert mallory.has_encrypted_session(VICTIM)


def test_a_session_we_hold_is_answered_whatever_the_gate_says():
    # A contact who stopped seeing our presence still re-keys a live session.
    victim, told = _gated(contacts=(ALICE,))
    alice = E._manager()
    assert E._relay(_dake1(alice), alice, victim, ALICE, VICTIM) >= 3
    victim.dake1_gate = lambda peer: False
    restarted = E._manager()                      # Alice's client, started again
    assert victim.handle_incoming_message(ALICE, _dake1(restarted))
    assert told == []


# -- the Android and desktop bridge ------------------------------------------

class _Transport:
    """Enough of XmppTransport for OtrApp: what it sends, and whom we see."""

    def __init__(self, approved=()):
        self.sent, self.approved = [], set(approved)

    def send(self, peer, payload):
        self.sent.append((peer, payload))

    def connect(self): pass
    def disconnect(self): pass
    def roster(self): return []

    def sees_our_presence(self, jid):
        return jid in self.approved


class _Sink:
    def __init__(self):
        self.events = []

    def on_event(self, event):
        self.events.append(event)


def _app(approved=()):
    from android_bridge.app import OtrApp
    sink = _Sink()
    app = OtrApp(E._manager(), _Transport(approved), sink)
    return app, sink


def _held(sink):
    from android_bridge.events import HandshakeRequested
    return [e.peer for e in sink.events if isinstance(e, HandshakeRequested)]


def test_the_app_holds_a_strangers_handshake_and_says_so():
    app, sink = _app()
    app.receive_message(MALLORY, _dake1(E._manager()))
    assert app._transport.sent == [], "nothing goes back to a stranger"
    assert _held(sink) == [MALLORY]


def test_the_app_answers_a_contact_who_sees_our_presence():
    app, sink = _app(approved=(ALICE,))
    app.receive_message(ALICE, _dake1(E._manager()))
    assert app._transport.sent, "a DAKE2 to the contact"
    assert _held(sink) == []


def test_a_transport_that_cannot_say_answers_everybody_as_before():
    from android_bridge.app import OtrApp

    class Older(_Transport):
        sees_our_presence = None

    app = OtrApp(E._manager(), Older(), _Sink())
    app.receive_message(MALLORY, _dake1(E._manager()))
    assert app._transport.sent


def test_the_transport_says_who_sees_our_presence_and_adds_nobody():
    from test_android_transport import build
    from test_p4_presence_is_asked import Roster
    t, made = build()
    try:
        t.connect()
        roster = Roster()
        for jid, sub in (("from@x.example", "from"), ("both@x.example", "both"),
                         ("to@x.example", "to"), ("none@x.example", "none")):
            dict.__setitem__(roster, jid, {"subscription": sub, "pending_out": False})
        made["client"].client_roster = roster
        assert t.sees_our_presence("from@x.example")
        assert t.sees_our_presence("Both@X.example/phone")
        assert not t.sees_our_presence("to@x.example"), "we see them; they do not see us"
        assert not t.sees_our_presence("none@x.example")
        assert not t.sees_our_presence(MALLORY)
        assert not t.sees_our_presence("")
        assert not roster.has_jid(MALLORY)
    finally:
        t.close()


# -- the terminal XMPP client -------------------------------------------------

@pytest.fixture
def terminal(monkeypatch):
    import os
    import tempfile
    import slixmpp
    import otrv4plus_xmpp as xmpp

    # tempfile, not tmp_path: pytest's tmp_path asks for the user name,
    # and conftest stands in for the password database.
    directory = tempfile.mkdtemp()

    def config(account=""):
        cfg = otr.OTRConfig(test_mode=True)
        for attribute, name in (("trust_db_path", "trust.json"),
                                ("smp_secrets_path", "smp.json"),
                                ("key_storage_path", "keys")):
            if hasattr(cfg, attribute):
                setattr(cfg, attribute, os.path.join(directory, name))
        return cfg

    monkeypatch.setattr(xmpp, "_xmpp_otr_config", config)
    c = xmpp.OTRv4PlusXMPP.__new__(xmpp.OTRv4PlusXMPP)
    slixmpp.ClientXMPP.__init__(c, VICTIM, "not-a-password")
    c._init_state(VICTIM)
    c._init_engine(False)
    lines = []
    import otrv4plus_xmpp_presence as presence_mod
    monkeypatch.setattr(presence_mod, "print", lambda *a, **k: lines.append(" ".join(map(str, a))))
    try:
        yield c, lines
    finally:
        for name in ("_crypto_executor", "_executor"):
            ex = getattr(c, name, None)
            if ex is not None and hasattr(ex, "shutdown"):
                ex.shutdown(wait=False)


def test_the_terminal_client_holds_a_strangers_handshake_and_says_how_to_start_it(terminal):
    c, lines = terminal
    assert c.otr.dake1_gate == c._may_see_our_presence
    reply = c.otr.handle_incoming_message(MALLORY, _dake1(E._manager()))
    assert not reply
    assert len(lines) == 1 and "/otr " + MALLORY in lines[0]


def test_the_terminal_client_answers_somebody_who_sees_its_presence(terminal):
    c, lines = terminal
    c.client_roster.add(ALICE, afrom=True, ato=True)
    assert c.otr.handle_incoming_message(ALICE, _dake1(E._manager()))
    assert lines == []


def test_junk_from_a_stranger_starts_no_recovery_handshake(terminal):
    c, lines = terminal
    started = []
    c.start_otr = started.append
    c.otr._orphan_data.add(MALLORY)
    c._recover_if_orphaned(MALLORY)
    assert started == [], "a recovery handshake would say we are online"
    c.client_roster.add(ALICE, afrom=True, ato=True)
    c.otr._orphan_data.add(ALICE)
    c._recover_if_orphaned(ALICE)
    assert started == [ALICE], "a contact who sees us still gets one"
