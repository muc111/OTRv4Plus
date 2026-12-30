# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J6 (2026-12-30): only somebody in our copy of a group can invite us back.

Accepting a re-invite (an invitation to a group we already hold) REPLACES
our copy of the group with the inviter's. Anybody with an OTRv4+ session
with us -- a stranger can start one -- could send one for a group we were
in: their own group under the room's name. Reproduced before the fix: Bob
tapped accept on "invited back", his copy became Mallory's two-member group,
and the next thing he wrote went to Mallory and not to Alice
(docs/SECURITY_ISSUES.md J6).
"""
import pytest

from test_secure_groups import ROOM, _group
from android_bridge.events import GroupInvite, SecurityState
from android_bridge.groups import GroupError

MALLORY = "mallory@evil.i2p"


def _members(m):
    return sorted(x["jid"] for x in m.groups.members(ROOM))


def _reinvited_by_a_stranger(w, b, level=SecurityState.ENCRYPTED):
    m = w.add(MALLORY)
    w.pair(MALLORY, b.jid, level)
    m.join_room()
    m.groups.create(ROOM)                 # her own group, the room's name
    b.events.clear()
    m.groups.invite(ROOM, b.jid)
    return m


def test_a_reinvite_from_somebody_not_in_the_group_is_refused():
    w, (a, b) = _group(2)
    _reinvited_by_a_stranger(w, b)
    assert not any(isinstance(e, GroupInvite) for e in b.events), "nothing to accept"
    assert "refused" in b.changes()
    with pytest.raises(GroupError):
        b.groups.accept(ROOM)
    assert _members(b) == sorted([a.jid, b.jid]), "our copy is untouched"


def test_what_the_member_writes_next_reaches_the_group_and_not_the_stranger():
    w, (a, b) = _group(2)
    m = _reinvited_by_a_stranger(w, b)
    try:
        b.groups.accept(ROOM)             # the tap the attack needs
    except GroupError:
        pass
    b.groups.send(ROOM, "the plan is at noon")
    assert any(body == "the plan is at noon" for _s, body, _v in a.texts())
    assert not any(body == "the plan is at noon" for _s, body, _v in m.texts())


def test_being_verified_is_not_being_in_the_group():
    w, (a, b) = _group(2)
    _reinvited_by_a_stranger(w, b, SecurityState.SMP_VERIFIED)
    assert not any(isinstance(e, GroupInvite) for e in b.events)
    assert _members(b) == sorted([a.jid, b.jid])


def test_a_member_can_still_invite_us_back():
    # As test_secure_groups.test_a_member_whose_copy_fell_behind_is_invited_back,
    # the case re-invites exist for.
    w, (a, b, c) = _group(3)
    del w.room.occupants[b.jid]
    a.groups.rekey(ROOM)
    b.join_room()
    b.events.clear()
    a.groups.invite(ROOM, b.jid)
    assert "reinvited" in b.changes()
    b.groups.accept(ROOM)
    assert "joined" in b.changes()
    assert _members(b) == sorted([a.jid, b.jid, c.jid])
