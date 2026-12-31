# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A secure group's room address holds no control or bidirectional
character (docs/SECURITY_ISSUES.md J18).

An invitation's room comes from the inviter and is shown to the user. The
address check refused whitespace, `@`, `/` and `|` but not C1 controls or a
right-to-left override, which could make one room's address read as
another's (and, on a terminal, send a control sequence). No valid address
holds one; an invitation naming such a room is refused as malformed.
"""
import os
import tempfile

import pytest

from android_bridge import groups as G
from android_bridge.events import GroupInvite, SecurityState

FP = "ab" * 64


@pytest.mark.parametrize("room,ok", [
    ("lounge@conference.example.test", True),
    ("caf\u00e9@conference.example.test", True),
    ("lo\x9bbby@conference.example.test", False),
    ("lounge@conference.\u202etset.elpmaxe", False),
    ("lounge\u2066@conference.example.test", False),
    ("lo\x7fbby@conference.example.test", False),
])
def test_the_room_check(room, ok):
    assert G._room_ok(room) is ok


def test_an_invitation_naming_such_a_room_is_refused():
    got = []
    m = G.SecureGroups(send_room=lambda *a: None, send_private=lambda *a: None,
                       emit=got.append, peer_security=lambda p: SecurityState.SMP_VERIFIED,
                       state_dir=os.path.join(tempfile.mkdtemp(), "g"))
    try:
        m._on_invite("bob@example.test", "lounge@conference.\u202etset.elpmaxe|" + FP, True)
        assert m.stats.malformed == 1
        assert not [e for e in got if isinstance(e, GroupInvite)]
    finally:
        m.close()
