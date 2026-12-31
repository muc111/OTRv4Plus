# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""What the bridges print names nobody and says nothing (round 6, 2026-12-29).

On Android, Chaquopy sends Python's stdout and stderr to logcat. On the
desktop, the GUI's stderr, which the engine host inherits, reaches the
terminal or, launched from the menu, the user's journal; the host's Python
stdout keeps nothing since I10 (it pointed at stderr before), and in both
apps logging writes templates only (android_bridge/log_hygiene.py). Both
are system logs that outlive the conversation. The bridges deliberately do not intercept print()
(tests/test_android_bridge.py::test_bridge_never_shadows_print), so whatever
the engine prints on these paths is what those logs keep.

This drives a real conversation through two OtrApp bridges and two real
engines, the way the phones do (tests/test_smp_android_interop.py's wire):
the handshake, a message each way, and an SMP verification with a secret.
It captures the process's own file descriptors 1 and 2 throughout, as logcat
and the journal would receive them, and requires that neither JID, their
domain, the messages or the secret appears.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
otr = pytest.importorskip("otrv4_")
pytest.importorskip("otrv4_core")

from android_bridge.app import OtrApp                           # noqa: E402
from android_bridge.events import (                             # noqa: E402
    MessageReceived, SecurityState, SmpResult, SmpState)
from tests.test_smp_android_interop import Sink, Wire, _jids, _manager  # noqa: E402

HELLO = "canary-plaintext-7f3a hello from alice"
REPLY = "canary-plaintext-91c2 and back from bob"
SECRET = "canary-secret-d84e correct horse"


def test_a_whole_conversation_prints_no_identity_and_no_content(capfd):
    alice_jid, bob_jid = _jids()
    otr._dake1_rate_limiter._attempts.clear()
    alice_wire, bob_wire = Wire(), Wire()
    alice = OtrApp(_manager(), alice_wire, Sink())
    bob = OtrApp(_manager(), bob_wire, Sink())
    alice_wire.peer_app, alice_wire.peer_id = bob, alice_jid
    bob_wire.peer_app, bob_wire.peer_id = alice, bob_jid

    alice.start_session(bob_jid)
    assert alice.security_state(bob_jid) is not SecurityState.PLAINTEXT
    alice.send_message(bob_jid, HELLO)
    bob.send_message(alice_jid, REPLY)
    alice.smp_start(bob_jid, SECRET)
    bob.smp_respond(alice_jid, SECRET)

    # The conversation really happened, or the silence would prove nothing.
    assert HELLO in [e.body for e in bob._sink.of(MessageReceived)]
    assert REPLY in [e.body for e in alice._sink.of(MessageReceived)]
    assert SmpState.VERIFIED in [e.state for e in alice._sink.of(SmpResult)]

    out, err = capfd.readouterr()
    printed = out + err
    for needle in (alice_jid, bob_jid, alice_jid.split("@")[0], bob_jid.split("@")[0],
                   "example.test", "canary-plaintext", "canary-secret"):
        assert needle not in printed, (
            "%r reached stdout/stderr, which logcat and the journal keep:\n%s"
            % (needle, "\n".join(line for line in printed.splitlines() if needle in line)[:2000]))
