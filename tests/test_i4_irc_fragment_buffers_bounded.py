# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I4 (2026-12-30): the IRC client keeps a bounded number of fragment buffers.

It made one buffer per sender nick and kept it until it reconnected, so
every nick that ever sent a fragment was one more entry -- on a network
where anybody can send, under as many nicks as they cycle through
(docs/SECURITY_ISSUES.md I4).
"""
import types

import pytest

irc = pytest.importorskip("otrv4plus_irc")
LIMIT = irc.OTRv4IRCClient.MAX_FRAGMENT_SENDERS


class FakeBuffer:
    """Holds nothing; says how much it holds."""

    def __init__(self, timeout):
        self.pending = 1
        self.first_fragment_cb = None

    def get_pending_count(self):
        return self.pending

    def add_fragment(self, sender, raw):
        return None


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(irc, "OTRFragmentBuffer", FakeBuffer)
    return types.SimpleNamespace(
        fragment_buffers={}, MAX_FRAGMENT_SENDERS=LIMIT,
        config=types.SimpleNamespace(fragment_timeout=60.0),
        debug=lambda *a, **k: None)


def _fragment(client, nick):
    irc.OTRv4IRCClient._dispatch_otr_fragment(client, nick, "?OTRv4F|1|1|2|x")


def test_a_thousand_nicks_leave_at_most_the_limit(client):
    for i in range(1000):
        _fragment(client, "nick%d" % i)
    assert len(client.fragment_buffers) <= LIMIT
    assert "nick999" in client.fragment_buffers, "the newest sender keeps its buffer"


def test_idle_buffers_go_before_one_still_rebuilding(client):
    for i in range(LIMIT):
        _fragment(client, "nick%d" % i)
    for nick, buf in client.fragment_buffers.items():
        buf.pending = 0
    client.fragment_buffers["nick0"].pending = 2      # mid-way through a frame
    _fragment(client, "newcomer")
    assert "nick0" in client.fragment_buffers
    assert "newcomer" in client.fragment_buffers
