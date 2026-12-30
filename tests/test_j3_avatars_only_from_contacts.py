# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J3 (2026-12-30): avatars only from somebody the user asked to see.

A contact's avatar notices reach us because the user subscribed to that
contact's presence; anybody else can put the same notice in a message of
their own, and every one was taken: a fetch through the server, a picture
decoded in pure Python, and one more entry in a table that only a fetched
picture emptied. From fresh addresses that never ends, and a stranger
could also show any face beside their name (docs/SECURITY_ISSUES.md J3).
"""
import xml.etree.ElementTree as ET

import pytest

import android_bridge.transport_avatar as transport_avatar
from test_android_transport import build
from test_p4_presence_is_asked import Roster

BOB, MALLORY = "bob@otrv4plus.i2p", "mallory@elsewhere.i2p"
AVATAR_ID = "a" * 40


class Notice:
    """A message carrying an avatar metadata notice, as slixmpp hands it on."""

    def __init__(self, sender, avatar_id=AVATAR_ID):
        self._from = sender
        self.xml = ET.fromstring(
            '<message><event xmlns="http://jabber.org/protocol/pubsub#event">'
            '<items node="urn:xmpp:avatar:metadata"><item id="%s">'
            '<metadata xmlns="urn:xmpp:avatar:metadata">'
            '<info id="%s" type="image/png" bytes="1000" width="64" height="64"/>'
            '</metadata></item></items></event></message>' % (avatar_id, avatar_id))

    def __getitem__(self, key):
        assert key == "from"
        return self._from


@pytest.fixture
def wired(monkeypatch):
    fetches = []
    t, made = build()
    t.connect()
    made["client"].client_roster = Roster()
    real_spawn = transport_avatar._tasks.spawn

    def spawn(coro, **kw):
        # Only the avatar fetch is recorded (and not run); anything else the
        # transport starts goes on as it would.
        if getattr(getattr(coro, "cr_code", None), "co_name", "") != "_fetch_avatar":
            return real_spawn(coro, **kw)
        fetches.append(coro.cr_frame.f_locals.get("jid"))
        coro.close()

    monkeypatch.setattr(transport_avatar._tasks, "spawn", spawn)
    try:
        yield t, made, fetches
    finally:
        t.close()


def _announce(made, sender, avatar_id=AVATAR_ID):
    made["client"].fire("avatar_metadata_publish", Notice(sender + "/phone", avatar_id))


def _on_roster(made, jid, subscription, pending_out=False):
    dict.__setitem__(made["client"].client_roster, jid,
                     {"subscription": subscription, "pending_out": pending_out})


def test_a_strangers_notice_fetches_nothing(wired):
    t, made, fetches = wired
    _announce(made, MALLORY)
    assert fetches == []
    assert t._avatars._wanted == {}


def test_checking_does_not_put_the_stranger_on_the_roster(wired):
    t, made, fetches = wired
    _announce(made, MALLORY)
    assert not made["client"].client_roster.has_jid(MALLORY)


@pytest.mark.parametrize("subscription", ["to", "both"])
def test_a_contact_we_see_is_fetched(wired, subscription):
    t, made, fetches = wired
    _on_roster(made, BOB, subscription)
    _announce(made, BOB)
    assert fetches == [BOB]


def test_a_contact_we_asked_to_see_is_fetched(wired):
    t, made, fetches = wired
    _on_roster(made, BOB, "none", pending_out=True)
    _announce(made, BOB)
    assert fetches == [BOB]


def test_someone_who_only_sees_us_is_not(wired):
    # "from": they see our presence; the user never asked to see theirs.
    t, made, fetches = wired
    _on_roster(made, MALLORY, "from")
    _announce(made, MALLORY)
    assert fetches == []


def test_our_own_account_is_fetched(wired):
    t, made, fetches = wired
    own = str(t._profile.jid).split("/", 1)[0]
    _announce(made, own)
    assert fetches == [own.lower()]


def test_a_flood_from_fresh_addresses_leaves_nothing_behind(wired):
    t, made, fetches = wired
    for i in range(2000):
        _announce(made, "spam%d@evil.example" % i, "%040x" % i)
    assert fetches == []
    assert t._avatars._wanted == {}
