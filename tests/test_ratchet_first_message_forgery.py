# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""One forged message must not end a session's ability to receive
(audit 2026-11-29, F1).

The first message a session receives fixes the peer's ratchet key. Both the
Rust core and the Python adapter used to take that key from the message's
header BEFORE checking the message, so a forgery that arrived first --
from the server, or anyone it lets claim the peer's address -- was rejected
but left its key behind. The genuine first message, under the peer's real
key, was then taken for a DH step it never made and failed, and so did every
message after it: one packet, and the conversation could not be read until
OTR was restarted.
"""
import os
import secrets
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "client"))

pytest.importorskip("otrv4_")
from test_attacks import _ratchet_pair  # noqa: E402


def _forge(header_key):
    header = header_key + (0).to_bytes(4, "big") + (0).to_bytes(4, "big")
    return header, secrets.token_bytes(20), secrets.token_bytes(12), secrets.token_bytes(16)


@pytest.mark.parametrize("forged_key", ["a key the peer never had", "the peer's own key"])
def test_a_forgery_before_the_first_message_changes_nothing(forged_key):
    alice, bob = _ratchet_pair()
    first = alice.encrypt_message(b"first genuine message")
    key = secrets.token_bytes(56) if forged_key.startswith("a key") else bytes(first[1][:56])

    with pytest.raises(Exception):
        bob.decrypt_message(*_forge(key))
    assert bob.dh_ratchet_remote_pub is None, "a rejected message named the peer's key"

    ct, h, n, t = first[0], first[1], first[2], first[3]
    assert bob.decrypt_message(h, ct, n, t)[0] == b"first genuine message"
    for text in (b"second", b"third"):
        ct, h, n, t, *_ = alice.encrypt_message(text)
        assert bob.decrypt_message(h, ct, n, t)[0] == text


def test_many_forgeries_before_the_first_message_change_nothing():
    alice, bob = _ratchet_pair()
    for _ in range(25):
        with pytest.raises(Exception):
            bob.decrypt_message(*_forge(secrets.token_bytes(56)))
    ct, h, n, t, *_ = alice.encrypt_message(b"still readable")
    assert bob.decrypt_message(h, ct, n, t)[0] == b"still readable"
