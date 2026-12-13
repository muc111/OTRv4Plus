# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""P1 on a re-handshake (2026-12-12): a handshake made over a live 1:1
session has its key checked against the contact's pin, as a first session's.

Found while reading two phones' logs of 2026-12-12: the apps checked the pin
only when a chat went from plaintext to encrypted, and the terminal client
only the first time a contact's session became encrypted. The engine accepts
a new handshake over a live session (and swaps the new session in once it is
complete), so anyone able to send as the contact -- a hostile server
included -- could replace the key under a running chat:

  * pinned, not verified: the chat stayed ENCRYPTED, with no warning;
  * SMP-verified: it dropped to ENCRYPTED, with no warning.

Before the fix the first, third and fourth tests here failed that way.
"""
from __future__ import annotations

import os
import tempfile

import pytest

import test_p1_trust_pins_per_run as P
from test_p1_trust_pins_per_run import _own_rate_limiter, home  # noqa: F401  (fixtures)

E = P.E
ME, PEER = P.ME, P.PEER


def _impostor_over_alices_live_session(alice):
    """Another identity, speaking as PEER, with alice's session still up."""
    import test_deniability_wire_audit as W
    from android_bridge.app import OtrApp
    wire = W.Wire()
    wire.delivered = []
    impostor = OtrApp(E._manager(), W.Link(wire, PEER))
    impostor.otr_capability = lambda _p: "available"
    impostor.GROUP_STATE_DIR = os.path.join(tempfile.mkdtemp(), "groups")
    alice._transport = W.Link(wire, ME)
    wire.apps.update({ME: alice, PEER: impostor})
    return impostor


def _changed(events):
    return [e for e in events if type(e).__name__ == "FingerprintChanged"]


@pytest.mark.parametrize("kind", P.KINDS)
def test_a_new_key_over_a_live_session_is_caught(home, kind):  # noqa: F811
    from android_bridge.events import SecurityState
    install = P.Install(kind)
    alice, _bob, events, _rx = P._talk(install, P._Contact())
    assert alice.security_state(PEER) is SecurityState.ENCRYPTED
    pinned = alice._engine.get_peer_fingerprint(PEER)
    impostor = _impostor_over_alices_live_session(alice)
    assert alice.security_state(PEER) is not SecurityState.PLAINTEXT   # still live
    impostor.start_session(ME)
    assert alice._engine.get_peer_fingerprint(PEER) != pinned          # the key changed
    assert alice.security_state(PEER) is SecurityState.FINGERPRINT_MISMATCH
    changed = _changed(events)
    assert changed and changed[-1].stored_fingerprint != changed[-1].received_fingerprint


@pytest.mark.parametrize("kind", P.KINDS)
def test_the_same_contact_handshaking_again_is_still_accepted(home, kind):  # noqa: F811
    """The device sequence of 2026-12-12: the other phone ended its side when
    this one's connection dropped, and handshook again, same key, while this
    one still held the old session. Nothing to warn about."""
    from android_bridge.events import SecurityState
    install = P.Install(kind)
    alice, bob, events, received = P._talk(install, P._Contact())
    bob.note_capability(ME, pinned_left=True)
    assert alice.security_state(PEER) is not SecurityState.PLAINTEXT
    bob.start_session(ME)
    assert alice.security_state(PEER) is SecurityState.ENCRYPTED
    assert not _changed(events)
    alice.send_user_text(PEER, "after the re-handshake")
    assert "after the re-handshake" in P._bodies(received)


def test_an_smp_verified_chat_does_not_quietly_drop_to_encrypted():
    """Verified first (a real SMP run), then a new key over the live session:
    the key-changed warning, not a quiet 'encrypted'."""
    import android_bridge.app  # noqa: F401  (puts client/ on the path)
    from android_bridge.events import SecurityState
    from test_wipe_and_exit import SECRET, _pair
    p = _pair()
    p.alice.start_session(p.bob_jid)
    p.alice.smp_start(p.bob_jid, SECRET)
    p.bob.smp_respond(p.alice_jid, SECRET)
    assert p.alice.security_state(p.bob_jid) is SecurityState.SMP_VERIFIED
    q = _pair()                                   # q.alice: another identity
    mallory = q.alice
    q.alice_wire.peer_app, q.alice_wire.peer_id = p.alice, p.bob_jid
    p.alice_wire.peer_app, p.alice_wire.peer_id = mallory, p.alice_jid
    mallory.start_session(p.alice_jid)
    assert p.alice.security_state(p.bob_jid) is SecurityState.FINGERPRINT_MISMATCH


def test_the_terminal_client_checks_a_new_session_over_a_live_one():
    """client/otrv4plus_xmpp.py: `_check_dake_complete` ran the pin check
    only the first time a contact's session became encrypted."""
    import otrv4plus_xmpp as X

    class _Session:
        def __init__(self, sid):
            self.session_id = sid

    class _Otr:
        def __init__(self):
            self.session = _Session(b"one")

        def has_encrypted_session(self, _peer):
            return True

        def get_session(self, _peer):
            return self.session

    from xmpp_double import bare_client
    client = bare_client(X.OTRv4PlusXMPP)
    client.otr = _Otr()
    client._encrypted, client._encrypted_marks = set(), {}
    client._hs_started, client._hs_hist = {}, []
    client._local_fp = lambda _peer: "a" * 64
    client._remote_fp = lambda _peer: client.otr.session.session_id.hex()
    client._flush_outbox = lambda _peer: None
    client._groups = None
    checked = []
    client._apply_tofu = lambda peer, fp: checked.append(fp)

    client._check_dake_complete(PEER)
    client._check_dake_complete(PEER)              # same session: once only
    assert checked == [b"one".hex()]
    client.otr.session = _Session(b"two")          # a handshake over the live one
    client._check_dake_complete(PEER)
    assert checked == [b"one".hex(), b"two".hex()]
