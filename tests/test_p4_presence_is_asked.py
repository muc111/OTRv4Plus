# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""P4, fixed 2026-12-30: the apps ask before anyone sees their presence.

Presence is metadata: approving a subscription tells that account when the
user is online, from which device and how idle, for as long as it keeps it.
The Android app and the desktop built their transport with
`SubscriptionPolicy.ACCEPT`, so anyone who knew the address and asked was
approved at once (docs/SECURITY_ISSUES.md P4). The owner chose the fix on
2026-12-30 ("Fix"):

  * the shipped default is ASK, and an unknown policy falls back to ASK, so
    nothing is approved unless the user says so;
  * a request from someone the user has asked to see (our request to them
    pending, or theirs already granted) is approved at once and reported as
    granted: the user chose that contact by adding them, and adding a
    contact still ends with presence both ways;
  * the user's Allow approves and asks for theirs back, as ACCEPT's
    auto_subscribe did, so one tap by the person added is all it takes.
"""
import pytest

from test_android_transport import build
from android_bridge.transport import SubscriptionPolicy

BOB, MALLORY = "bob@otrv4plus.i2p", "mallory@elsewhere.i2p"


class Roster(dict):
    """slixmpp's RosterNode as far as the transport may use it here:
    `has_jid` answers without side effects, and indexing an unknown JID
    ADDS it (RosterNode.__getitem__ does), which a check must never do."""

    def has_jid(self, jid):
        return dict.__contains__(self, jid)

    def __getitem__(self, jid):
        if not dict.__contains__(self, jid):
            self[jid] = {"subscription": "none", "pending_out": False}
        return dict.__getitem__(self, jid)


def _connected(**kw):
    seen, sent = [], []
    t, made = build(on_subscription_request=lambda jid, policy=None: seen.append(
        (jid, policy)), **kw)
    t.connect()
    made["client"].client_roster = Roster()
    made["client"].send_presence_subscription = lambda **k: sent.append(
        (k.get("pto"), k.get("ptype")))
    return t, made, seen, sent


def _ask(made, jid):
    made["client"].fire("presence_subscribe", {"from": jid + "/phone"})


def test_the_shipped_default_asks():
    t, made = build()
    try:
        t.connect()
        assert t.subscription_policy == SubscriptionPolicy.ASK
        assert made["client"].auto_authorize is None, "nothing approved automatically"
        assert made["client"].auto_subscribe is False
    finally:
        t.close()


def test_an_unknown_policy_falls_back_to_asking():
    t, made = build(subscription_policy="whatever")
    try:
        t.connect()
        assert t.subscription_policy == SubscriptionPolicy.ASK
        assert made["client"].auto_authorize is None
    finally:
        t.close()


def test_a_stranger_is_asked_about_and_nothing_is_sent():
    t, made, seen, sent = _connected()
    try:
        _ask(made, MALLORY)
        assert seen == [(MALLORY, SubscriptionPolicy.ASK)]
        assert sent == [], "no presence granted, none requested"
        assert not made["client"].client_roster.has_jid(MALLORY), (
            "checking the roster must not add the asker to it")
    finally:
        t.close()


@pytest.mark.parametrize("entry", [
    {"subscription": "none", "pending_out": True},     # we asked, no answer yet
    {"subscription": "to", "pending_out": False},      # we see theirs already
], ids=["asked", "granted"])
def test_someone_we_asked_to_see_is_approved_and_told(entry):
    t, made, seen, sent = _connected()
    try:
        made["client"].client_roster[BOB] = dict(entry)
        _ask(made, BOB)
        assert sent == [(BOB, "subscribed")]
        assert seen == [(BOB, SubscriptionPolicy.ACCEPT)], (
            "reported as granted, so the screen says so and offers Revoke")
    finally:
        t.close()


def test_a_contact_on_the_roster_we_never_asked_to_see_is_asked_about():
    t, made, seen, sent = _connected()
    try:
        made["client"].client_roster[BOB] = {"subscription": "from",
                                             "pending_out": False}
        made["client"].client_roster[MALLORY] = {"subscription": "none",
                                                 "pending_out": False}
        for jid in (BOB, MALLORY):
            _ask(made, jid)
        assert sent == []
        assert seen == [(BOB, SubscriptionPolicy.ASK), (MALLORY, SubscriptionPolicy.ASK)]
    finally:
        t.close()


def test_allow_approves_and_asks_for_theirs():
    t, made, _seen, sent = _connected()
    try:
        t.answer_subscription(BOB, True)
        assert sent == [(BOB, "subscribed"), (BOB, "subscribe")]
    finally:
        t.close()


def test_allow_does_not_ask_again_for_presence_already_asked_for():
    t, made, _seen, sent = _connected()
    try:
        made["client"].client_roster[BOB] = {"subscription": "none", "pending_out": True}
        t.answer_subscription(BOB, True)
        assert sent == [(BOB, "subscribed")]
    finally:
        t.close()


def test_decline_refuses_and_asks_for_nothing():
    t, made, _seen, sent = _connected()
    try:
        t.answer_subscription(MALLORY, False)
        assert sent == [(MALLORY, "unsubscribed")]
        assert not made["client"].client_roster.has_jid(MALLORY)
    finally:
        t.close()


def test_accept_still_means_accept_when_chosen():
    """The other policies are unchanged; only the default moved."""
    t, made, seen, sent = _connected(subscription_policy=SubscriptionPolicy.ACCEPT)
    try:
        assert made["client"].auto_authorize is True
        _ask(made, MALLORY)
        assert seen == [(MALLORY, SubscriptionPolicy.ACCEPT)]
        assert sent == [], "slixmpp answers under ACCEPT, not the transport"
    finally:
        t.close()


def test_the_controller_reports_the_policy_the_transport_applied():
    from test_android_connection_controller import build as build_controller
    ctl, made = build_controller()
    assert ctl.subscription_policy() == SubscriptionPolicy.ASK, (
        "before a transport exists, the default the transport would apply")
    ctl.connect("pw")
    made["transport"].subscription_policy = SubscriptionPolicy.ASK
    made["transport"].on_subscription_request(BOB, SubscriptionPolicy.ACCEPT)
    made["transport"].on_subscription_request(MALLORY)
    got = [(e["peer"], e["policy"]) for e in ctl.drain_events()
           if e.get("type") == "SubscriptionRequested"]
    assert got == [(BOB, SubscriptionPolicy.ACCEPT), (MALLORY, SubscriptionPolicy.ASK)]


def test_the_desktop_tells_a_question_from_a_grant():
    """The desktop lists requests from the shared ChatState. A request that
    was granted automatically (someone the user added) is not a question:
    it must say so and offer Revoke, not Accept and Refuse."""
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "desktop", "src", "main", "kotlin", "org",
                           "otrv4plus", "desktop", "ui", "Panes.kt"), encoding="utf-8") as f:
        src = f.read()
    assert "req.isQuestion" in src
    assert "can now see when you are online" in src
    assert 'Text("Revoke")' in src
