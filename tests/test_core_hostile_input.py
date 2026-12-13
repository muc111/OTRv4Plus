# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""No input a peer can send makes the Rust core panic (audit 2026-11-29).

The core is built with `panic = "abort"`, so a panic reachable from a peer's
bytes is a remote crash of the whole app. tests/hostile_core.py throws
mutated real messages and junk at every entry point those bytes reach; this
runs each target briefly, in its own process, so that a panic that aborts
shows up as the process dying rather than taking the test run with it.
"""
import os
import subprocess
import sys

import pytest

pytest.importorskip("otrv4_core")

HERE = os.path.dirname(os.path.abspath(__file__))
SECONDS = float(os.environ.get("OTRV4PLUS_HOSTILE_SECONDS", "3"))


@pytest.mark.parametrize("target", ["dake", "ratchet", "files", "smp", "verify", "voice",
                                    "mls", "opus", "container"])
def test_no_hostile_input_panics_the_core(target):
    done = subprocess.run(
        [sys.executable, os.path.join(HERE, "hostile_core.py"), target, str(SECONDS), "1"],
        capture_output=True, text=True, timeout=SECONDS + 240,
        cwd=os.path.dirname(HERE))
    assert done.returncode == 0, (
        "the core panicked or died (exit %s):\n%s\n%s"
        % (done.returncode, done.stdout[-3000:], done.stderr[-3000:]))
    assert " 0 panics" in done.stdout, done.stdout
