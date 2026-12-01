# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""After "End chat & publish keys", a third party cannot tell the real sender
of a 1:1 message from the other party (SPEC §5.8). The release-keys guarantee,
pinned on the path a user takes: two real engines in two Android bridges, a
real handshake, the real `make_chat_deniable` action, and every check made on
what crossed the wire, read the way a third party reads it.

What a third party can check of a 1:1 DATA frame, and why neither check
separates the sender from the other party:

  * the outer MAC, under a MAC key the receiver has now published: anyone
    can compute it, so the other party (or anyone holding the transcript)
    can put a valid MAC on a frame of its own;
  * the AES-GCM tag, only with the message key, which is never published
    and which the receiver derives exactly as the sender does -- the
    receiver could have sealed any frame at that position itself
    (`ratchet::l1_retirement::after_release_a_third_party_cannot_tell_the_
    sender_from_the_other_party`, the Rust half of this test).

Nothing else in the frame is the sender's: it carries no signature and no
long-term key (v3 has none in the 1:1 path, SPEC §4.3, §5.8).
"""
import base64
import os
import sys
import tempfile
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

otr = pytest.importorskip("otrv4_")
core = pytest.importorskip("otrv4_core")

from android_bridge.app import OtrApp, Transport                  # noqa: E402
from android_bridge.events import SecurityState                   # noqa: E402

DM = otr.OTRv4DataMessage


class _Sink:
    def __init__(self):
        self.events = []

    def on_event(self, event):
        self.events.append(event)


class _Wire(Transport):
    """Delivers one bridge's output to the other and keeps a copy: the
    transcript a third party (the server) holds."""

    def __init__(self):
        self.sent = []
        self.peer_app = None
        self.peer_id = None

    def send(self, peer, payload):
        text = (payload.decode("utf-8", errors="replace")
                if isinstance(payload, (bytes, bytearray)) else str(payload))
        self.sent.append(text)
        if self.peer_app is not None:
            self.peer_app.receive_message(self.peer_id, text)

    def connect(self): pass
    def disconnect(self): pass
    def roster(self): return []


def _manager():
    directory = tempfile.mkdtemp()
    config = otr.OTRConfig(test_mode=True)
    for attribute, name in (("trust_db_path", "trust.json"),
                            ("smp_secrets_path", "smp.json"),
                            ("key_storage_path", "keys")):
        if hasattr(config, attribute):
            setattr(config, attribute, os.path.join(directory, name))
    return otr.EnhancedSessionManager(config=config)


def _raw(wire):
    body = wire[len("?OTRv4 "):].rstrip(".")
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def _data_frames(wires):
    """Every DATA frame in [wires], decoded."""
    out = []
    for wire in wires:
        if not wire.startswith("?OTRv4 "):
            continue
        raw = _raw(wire)
        if DM.looks_like_data_frame(raw):
            out.append((raw, DM.decode(raw)))
    return out


def _published(wires):
    """Every MAC key [wires] publish, as anyone reads them off the wire."""
    return [bytes(k) for _raw_bytes, frame in _data_frames(wires)
            for k in frame.revealed_mac_keys]


def _third_party_check(frame, published):
    """All a third party can establish about [frame] from the transcript:
    which published MAC keys verify its outer MAC."""
    return [frame.verify_mac(core.MessageMacKey.from_revealed(k)) for k in published]


@pytest.fixture
def chat(monkeypatch):
    monkeypatch.setenv("HOME", tempfile.mkdtemp(prefix="release-keys-"))
    otr._dake1_rate_limiter._attempts.clear()
    a_jid = "alice-%s@example.test" % uuid.uuid4().hex[:8]
    b_jid = "bob-%s@example.test" % uuid.uuid4().hex[:8]
    aw, bw = _Wire(), _Wire()
    alice, bob = OtrApp(_manager(), aw, _Sink()), OtrApp(_manager(), bw, _Sink())
    aw.peer_app, aw.peer_id = bob, a_jid
    bw.peer_app, bw.peer_id = alice, b_jid
    alice.start_session(b_jid)
    assert alice.security_state(b_jid) is not SecurityState.PLAINTEXT
    yield alice, bob, aw, bw, a_jid, b_jid
    for app in (alice, bob):
        try:
            app.shutdown()
        except Exception:
            pass


def test_after_end_chat_and_publish_keys_a_third_party_cannot_tell_the_sender_from_the_other_party(chat):
    alice, bob, aw, bw, a_jid, b_jid = chat
    before = len(aw.sent)
    # More lines than one ordinary message publishes keys for (50,
    # `ratchet.rs` REVEAL_PER_MESSAGE): the rest must go in the closing
    # messages the action sends.
    for i in range(60):
        assert alice.send_user_text(b_jid, "line %d" % i) == alice.SEND_ENCRYPTED
    assert alice.send_user_text(b_jid, "what alice said") == alice.SEND_ENCRYPTED
    frames = _data_frames(aw.sent[before:])
    assert len(frames) == 61
    alice_raw, alice_frame = frames[-1]

    # Bob presses "End chat & publish keys".
    assert bob.make_chat_deniable(a_jid, restart=False).startswith("made_deniable")
    published = _published(bw.sent)
    for _raw_bytes, frame in frames:
        assert any(_third_party_check(frame, published)), (
            "a line Bob received is still provable: its MAC key is not on the wire")
    verdict = _third_party_check(alice_frame, published)
    key = core.MessageMacKey.from_revealed(published[verdict.index(True)])

    # The other party -- or anyone holding the transcript -- makes a frame of
    # its own: other content, same position, a valid outer MAC.
    made = DM.decode(alice_raw)
    made.ciphertext = b"what bob made up, in alice's name" + bytes(16)
    made.mac = made.compute_mac(key)
    assert made.ciphertext != alice_frame.ciphertext

    # Every check a third party can run answers the same for both.
    assert _third_party_check(made, published) == verdict, (
        "a third party could tell Alice's real frame from one made after "
        "the release")

    # And nothing in Alice's frame is hers alone: neither her long-term
    # identity key nor its fingerprint is in it (no signature, no key).
    identity = bytes(alice._engine.client_profile.identity_key.public_bytes())
    fingerprint = bytes.fromhex(alice._engine.get_fingerprint().replace(" ", ""))
    for raw in (alice_raw, made.encode()):
        assert identity not in raw
        assert fingerprint not in raw


def test_before_release_the_mac_key_is_not_on_the_wire(chat):
    """The control: the published key is what makes the frames
    interchangeable. Before Bob releases anything, no MAC key that verifies
    Alice's frame has crossed the wire."""
    alice, bob, aw, bw, a_jid, b_jid = chat
    before = len(aw.sent)
    assert alice.send_user_text(b_jid, "what alice said") == alice.SEND_ENCRYPTED
    [(_raw_bytes, alice_frame)] = _data_frames(aw.sent[before:])
    assert not any(_third_party_check(alice_frame, _published(aw.sent + bw.sent)))
