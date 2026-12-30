# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Secure groups accept handshake messages only encrypted (2026-12-30).

Rust/mls/src/client.rs builds every group, created or joined, with
PURE_CIPHERTEXT_WIRE_FORMAT_POLICY: commits and proposals travel as MLS
PrivateMessages, so the room sees ciphertext only, and a plaintext
PublicMessage is refused.

It also keeps a known weakness of OpenMLS unreachable. Both 0.9.2, which
ships, and 0.10.0 compare a PublicMessage's membership tag with `!=`, not in
constant time (OpenMLS's TODO #133). That code runs only for PublicMessages,
which these groups never accept. docs/SECURITY_ISSUES.md D5 (the review of
0.10.0) rests on this, so it is held here: every wire-format policy the MLS
crate sets must be the pure-ciphertext one, and both group configurations
must set it.
"""
import os
import pathlib
import re

ROOT = pathlib.Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = ROOT / "Rust" / "mls" / "src"


def test_every_wire_format_policy_is_pure_ciphertext():
    policies = []
    for path in sorted(SRC.glob("*.rs")):
        for value in re.findall(r"\.wire_format_policy\(\s*([A-Za-z0-9_:]+)\s*\)", path.read_text()):
            policies.append((path.name, value))
    assert policies, "no wire_format_policy found: the gate reads nothing"
    loose = [p for p in policies if p[1] != "PURE_CIPHERTEXT_WIRE_FORMAT_POLICY"]
    assert not loose, "a group accepting plaintext handshake messages: %r" % loose


def test_both_the_create_and_the_join_configuration_set_it():
    client = (SRC / "client.rs").read_text()
    for config in ("fn create_config()", "fn join_config()"):
        start = client.index(config)
        body = client[start:client.index("\n}\n", start)]
        assert ".wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)" in body, config
