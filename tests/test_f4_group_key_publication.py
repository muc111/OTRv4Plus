# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""F4 -- secure groups publish the signing keys they retire (epochal signatures).

Owner (2026-10-26): add chat deniability to the MLS groups -- "instead of
releasing MAC keys, you publish a secret signing key after a time delay,
allowing forgery of past signatures but not future ones". Each rekey already
replaced a member's signing key; the old one was wiped, so everything it
signed stayed verifiable for ever. Now Rust keeps it and, after
REVEAL_DELAY_SECONDS, publishes it to the group. The keys never reach
Python: Rust builds the publication and, on receipt, checks it and reports
fingerprints only. Real MLS clients (test_secure_groups.World); the
cryptographic claims are proven in Rust (`retired_key_tests`).

rc.214 (owner): "remove the button for releasing keys / deniability in group
chats if we are making 1:1 fully deniability and group chats aren't". The
"Publish Group Keys" action is gone from both apps and the engine; the
automatic publication after each rekey is unchanged, and a group key
release from a member on an older build is still honoured.
"""
from __future__ import annotations

import pathlib
import pytest

core = pytest.importorskip("otrv4_core")

from android_bridge.groups import GroupError                        # noqa: E402
from test_secure_groups import ROOM, _group                         # noqa: E402
from test_secure_groups import _rooms_settle_at_once                 # noqa: E402,F401
from kotlin_parts import with_parts  # noqa: E402


def _clocked(members, start=1_000_000.0):
    now = [start]
    for m in members:
        m.groups._clock = lambda: now[0]
    return now


def _published_to(m):
    return [e.detail for e in m.events if getattr(e, "change", "") == "keys_published"]


def _retired(m):
    return m.groups._client.retired_count(ROOM.encode())


def test_a_rekey_retires_the_old_key_and_maintain_publishes_it_after_the_delay():
    w, (a, b, c) = _group(3)
    now = _clocked([a, b, c])
    a.groups.rekey(ROOM)
    assert _retired(a) == 1, "kept, not wiped"
    a.groups.maintain()
    assert _retired(a) == 1 and not _published_to(b), "not before the delay"
    now[0] += a.groups.REVEAL_DELAY_SECONDS + 1
    assert "published:" + ROOM in a.groups.maintain()
    assert _retired(a) == 0
    assert _published_to(b) == [a.jid] and _published_to(c) == [a.jid]


def _publish_now(members):
    """A rekey of the first member, and the delay passed: its retired key
    goes (the automatic publication, the only one since rc.214)."""
    a = members[0]
    now = _clocked(members)
    a.groups.rekey(ROOM)
    now[0] += a.groups.REVEAL_DELAY_SECONDS + 1
    return a.groups.maintain()


def test_the_group_carries_on_after_a_publication():
    w, (a, b, c) = _group(3)
    assert "published:" + ROOM in _publish_now([a, b, c])
    a.groups.send(ROOM, "after")
    b.groups.send(ROOM, "and back")
    assert ("alice@x.i2p", "after", True) in b.texts()
    assert ("bob@x.i2p", "and back", True) in a.texts()


def test_a_publication_is_never_shown_as_text():
    w, (a, b) = _group(2)
    _publish_now([a, b])
    assert _published_to(b) == [a.jid]
    assert b.texts() == [] and a.texts() == []


def test_only_fingerprints_come_out_of_rust():
    w, (a, b) = _group(2)
    seen = []
    real = b.groups._client

    class Spy:
        def __getattr__(self, name):
            return getattr(real, name)

        def process(self, group, msg):
            ev = real.process(group, msg)
            seen.append(dict(ev))
            return ev

    b.groups._client = Spy()
    _publish_now([a, b])
    [ev] = [e for e in seen if e.get("kind") == "keys_revealed"]
    assert set(ev) == {"kind", "sender", "fingerprints"}
    assert all(len(bytes(f)) == 64 for f in ev["fingerprints"]), "SHA-512 fingerprints"


def test_a_client_from_before_hides_it():
    """Behind the group verification control prefix, whose handler drops
    anything that is not its JSON: an older client shows nothing."""
    from android_bridge.group_verify import GroupVerify
    w, (a, b) = _group(2)
    shown = []
    old = GroupVerify(b.groups, emit=shown.append)
    # What reaches the handler after the shared prefix: key bytes, not JSON.
    for payload in ("\x00\x93\xffkey-bytes", "{not json", "[1, 2]", ""):
        old._on_control(ROOM, "alice@example.org", True, payload)
    assert shown == [], "an older client shows a key publication"
    import os
    rust = pathlib.Path(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "Rust", "mls", "src", "client.rs")).read_text(encoding="utf-8")
    assert 'REVEAL_MAGIC: &[u8] = b"\\x00OTRv4GV1:' in rust


def test_leaving_or_wipe_drops_unpublished_keys():
    w, (a, b) = _group(2)
    a.groups.rekey(ROOM)
    assert _retired(a) == 1
    a.groups.on_room_destroyed(ROOM)
    assert ROOM not in a.groups._retired_at


# ── the apps offer it ───────────────────────────────────────────────────────

def _src(*parts):
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return with_parts(os.path.join(root, *parts))


def test_no_app_offers_publish_group_keys():
    """Removed in rc.214: not in the engine, the controller, the desktop
    host, or either app (tests/test_deniable_wording.py checks the UI)."""
    from android_bridge.connection import ConnectionController
    from android_bridge.groups import SecureGroups
    from desktop_bridge.host import CONTROLLER_OPS
    assert not hasattr(SecureGroups, "make_deniable")
    assert not hasattr(ConnectionController, "make_group_deniable")
    assert not hasattr(ConnectionController, "group_publication_waiting")
    assert "make_group_deniable" not in CONTROLLER_OPS
    assert "group_publication_waiting" not in CONTROLLER_OPS
    for core_path in ("android/app/src/main/java/org/otrv4plus/android/bridge/ChaquopyOtrCore.kt",
                      "desktop/src/main/kotlin/org/otrv4plus/desktop/engine/DesktopCore.kt"):
        src = _src(*core_path.split("/"))
        assert '"make_group_deniable"' not in src and '"group_publication_waiting"' not in src


# ── publication waits for every member (F4 containment, option A) ──────────
#
# A member that has not processed the rotation is still in the old epoch and
# would accept a message signed with the old key (Rust:
# `residual_a_member_that_has_not_processed_the_rotation_accepts_the_retired
# _key_until_it_does`). So the keys go only once every other member has
# acknowledged the rotation (`publication_waits_until_every_member_has_
# acknowledged_the_rotation`). These drive that through the app's group
# manager, with a member offline.

def _offline(w, m):
    del w.room.occupants[m.jid]
    return len(w.room.log)


def _back(w, m, since):
    """[m] comes back and gets what the room relayed while it was away."""
    m.join_room()
    for frm, body in list(w.room.log[since:]):
        m.groups.on_room_body(ROOM, frm.split("@")[0], body, 0.0, own=(frm == m.jid))


def _published_traced():
    from android_bridge.trace import TRACE
    return [ev for ev in TRACE.events() if ev["event"] == "keys_published_ours"]


def test_publication_waits_for_a_member_who_is_offline():
    w, (a, b, c) = _group(3)
    since = _offline(w, c)
    traced = len(_published_traced())
    assert "published:" + ROOM not in _publish_now([a, b, c])
    assert _retired(a) == 1, "kept: Carol has not seen the new key"
    assert not _published_to(b)
    assert a.groups.keys_waiting(ROOM) == [c.jid]
    assert len(_published_traced()) == traced, "nothing traced as published yet"
    _back(w, c, since)                     # she processes it and acknowledges
    assert _retired(a) == 0
    assert len(_published_traced()) == traced + 1, "the device test reads this"
    assert _published_to(b) == [a.jid] and _published_to(c) == [a.jid]
    assert a.groups.keys_waiting(ROOM) == []


def test_the_delay_does_not_publish_past_a_member_who_is_offline():
    w, (a, b, c) = _group(3)
    now = _clocked([a, b, c])
    since = _offline(w, c)
    a.groups.rekey(ROOM)
    now[0] += a.groups.REVEAL_DELAY_SECONDS + 1
    assert "published:" + ROOM not in a.groups.maintain()
    assert _retired(a) == 1 and not _published_to(b)
    _back(w, c, since)
    assert _retired(a) == 0, "her acknowledgement lets the due keys go"
    assert _published_to(b) == [a.jid]


def test_each_member_acknowledges_another_members_rotation_and_shows_nothing():
    w, (a, b, c) = _group(3)
    before = len(w.room.log)
    a.groups.rekey(ROOM)
    # One message each. It goes as two room pieces: every MLS message
    # carries a composite Ed448 + ML-DSA-87 signature (about 4.7 KB).
    messages = {(frm, body.split("|")[1]) for frm, body in w.room.log[before:]}
    senders = [frm for frm, _ in messages]
    assert senders.count(b.jid) == 1 and senders.count(c.jid) == 1, senders
    assert b.texts() == [] and c.texts() == [] and a.texts() == []
    assert a.groups.keys_waiting(ROOM) == []


def test_an_acknowledgement_that_could_not_go_is_sent_by_maintain():
    """An acknowledgement refused when it was due (a commit of ours pending
    at that moment, as after re-adding a queued member) stays owed, and
    `maintain` sends it; otherwise the publisher's keys would wait for
    Bob's next message. The owed state is set directly: the moment it is
    refused has passed by the time anything can observe it."""
    w, (a, b, c) = _group(3)
    b.groups._ack_owed.add(ROOM)
    before = len(w.room.log)
    b.groups.maintain()
    assert [frm for frm, _ in w.room.log[before:]].count(b.jid) >= 1, "it went"
    assert ROOM not in b.groups._ack_owed


# ── a member on an older build pressed the button (before rc.214) ───────────

def _cleared(m):
    from android_bridge.events import KeysPublished
    return [e for e in m.events if isinstance(e, KeysPublished)]


def _older_build_marks(m):
    """What an app before rc.214 posted once its Publish Group Keys was done."""
    from android_bridge.groups import GROUP_KEYS_MARK
    m.groups._post(ROOM, bytes(m.groups._client.encrypt(ROOM.encode(),
                                                         GROUP_KEYS_MARK.encode())))


def test_an_older_builds_key_release_still_clears_every_members_copy():
    w, (a, b, c) = _group(3)
    _older_build_marks(a)
    for m in (b, c):
        [theirs] = _cleared(m)
        assert theirs.peer == ROOM and theirs.group and theirs.by == a.jid
    assert a.texts() == [] and b.texts() == [] and c.texts() == [], "never shown"


def test_an_automatic_publication_clears_nothing():
    w, (a, b, c) = _group(3)
    now = _clocked([a, b, c])
    a.groups.rekey(ROOM)
    now[0] += a.groups.REVEAL_DELAY_SECONDS + 1
    assert "published:" + ROOM in a.groups.maintain()
    assert _published_to(b) == [a.jid]
    assert _cleared(a) == [] and _cleared(b) == [] and _cleared(c) == []
