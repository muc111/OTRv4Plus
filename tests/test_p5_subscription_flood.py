# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""P5 (2026-12-30): a flood of subscription requests stays bounded.

A presence subscription request costs its sender nothing, and a hostile
server can send them from any number of addresses. Since P4 each one is a
question on screen, and every one became an event in the app's event queue,
which holds 512 and drops the oldest: a burst could push messages and calls
out before the screen read them. The transport now reports each address once
per connection and at most SUBSCRIPTION_REPORT_LIMIT addresses; past that a
request is left pending on the server, which delivers it again at the next
sign-in (RFC 6121 section 3.1.3). A contact the user asked to see is still
approved during a flood.
"""
from test_p4_presence_is_asked import Roster, _ask, _connected
from android_bridge import transport as T
from android_bridge.transport import SubscriptionPolicy

BOB = "bob@otrv4plus.i2p"


def test_a_flood_reaches_the_app_bounded():
    t, made, seen, sent = _connected()
    try:
        for i in range(1000):
            _ask(made, "spam%d@evil.example" % i)
        assert len(seen) == T.SUBSCRIPTION_REPORT_LIMIT
        assert all(policy == SubscriptionPolicy.ASK for _jid, policy in seen)
        assert sent == [], "nothing approved"
        assert t._subscriptions_held_back == 1000 - T.SUBSCRIPTION_REPORT_LIMIT
    finally:
        t.close()


def test_one_report_per_address_per_connection():
    t, made, seen, _sent = _connected()
    try:
        for _ in range(20):
            _ask(made, "mallory@elsewhere.i2p")
        assert seen == [("mallory@elsewhere.i2p", SubscriptionPolicy.ASK)]
    finally:
        t.close()


def test_a_contact_we_asked_is_approved_even_in_a_flood():
    t, made, seen, sent = _connected()
    try:
        made["client"].client_roster[BOB] = {"subscription": "none", "pending_out": True}
        for i in range(T.SUBSCRIPTION_REPORT_LIMIT + 10):
            _ask(made, "spam%d@evil.example" % i)
        _ask(made, BOB)
        assert sent == [(BOB, "subscribed")], "the approval does not wait on the limit"
        assert (BOB, SubscriptionPolicy.ACCEPT) not in seen
    finally:
        t.close()


def test_a_new_connection_starts_afresh():
    t, made, seen, _sent = _connected()
    try:
        for i in range(T.SUBSCRIPTION_REPORT_LIMIT + 5):
            _ask(made, "spam%d@evil.example" % i)
        assert len(seen) == T.SUBSCRIPTION_REPORT_LIMIT
        t._wire(made["client"])          # what each new connection does
        made["client"].client_roster = Roster()
        _ask(made, "carol@otrv4plus.i2p")
        assert seen[-1] == ("carol@otrv4plus.i2p", SubscriptionPolicy.ASK)
        assert t._subscriptions_held_back == 0
    finally:
        t.close()


def test_the_flood_is_traced_once_not_per_stanza():
    from android_bridge.trace import TRACE

    def held_back():
        return sum(1 for e in TRACE.events()
                   if e.get("component") == "presence"
                   and e.get("event") == "subscriptions_held_back")

    t, made, _seen, _sent = _connected()
    try:
        before = held_back()
        for i in range(T.SUBSCRIPTION_REPORT_LIMIT + 50):
            _ask(made, "spam%d@evil.example" % i)
        assert held_back() - before == 1, "one trace entry, not one per stanza"
        assert t._subscriptions_held_back == 50
    finally:
        t.close()
