# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The documents that describe the present name the crate versions that ship.

Maintenance round 7, docs accuracy (2026-12-29). After the crate upgrades of
rounds 1 to 3, SECURITY.md, docs/TECHNICAL.md, docs/CRYPTO_SOURCE_OF_TRUTH.md
and docs/CRYPTOGRAPHER_QUESTIONS.md still said the post-quantum crates were
`ml-kem` 0.3.4 and `ml-dsa` 0.1.2 and Ed448 was `ed448-goldilocks-plus`
0.18.1, in sentences about what the build is now, and SECURITY.md named
`crypto-bigint` 0.7.8 where 0.7.12 ships.

The rule, for the documents that describe the present: a shipped crate
written as `crate` X.Y.Z names a version the core's or the MLS crate's
lockfile locks. History is still written, in words ("0.7.8 from 2026-10-25")
or as a series ("0.3"), not as a stale exact version. Dated audits and the
CHANGELOG record the past and are not read.
"""
import os
import pathlib
import re

ROOT = pathlib.Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PRESENT = ["README.md", "SECURITY.md", "docs/TECHNICAL.md", "docs/DEVELOPMENT.md",
           "docs/CRYPTO_SOURCE_OF_TRUTH.md", "docs/CRYPTOGRAPHER_QUESTIONS.md",
           "docs/VERSIONING.md"]
NAMED = re.compile(r"`([A-Za-z0-9_-]+)` (\d+\.\d+\.\d+)\b")


def _locked():
    versions = {}
    for lock in ("Rust/Cargo.lock", "Rust/mls/Cargo.lock"):
        text = (ROOT / lock).read_text(encoding="utf-8")
        for name, version in re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"', text):
            versions.setdefault(name, set()).add(version)
    return versions


def test_present_tense_docs_name_the_locked_versions():
    locked = _locked()
    assert {"ml-kem", "ml-dsa", "ed448-goldilocks-plus", "crypto-bigint"} <= set(locked)
    stale = []
    for doc in PRESENT:
        for n, line in enumerate((ROOT / doc).read_text(encoding="utf-8").splitlines(), 1):
            for crate, version in NAMED.findall(line):
                if crate in locked and version not in locked[crate]:
                    stale.append("%s:%d `%s` %s (locked: %s)"
                                 % (doc, n, crate, version, ", ".join(sorted(locked[crate]))))
    assert not stale, "a document says a version that does not ship:\n  " + "\n  ".join(stale)


def test_the_rule_reads_what_it_should():
    """The pattern is the one the documents use, and it does not take a
    series ("0.3") or another crate's name for a stale version."""
    assert NAMED.findall("RustCrypto's `ml-kem` 0.3.7 (FIPS 203)") == [("ml-kem", "0.3.7")]
    assert NAMED.findall("`ml-kem` 0.3 (FIPS 203)") == []
    assert NAMED.findall("replaced `pqcrypto-mldsa` 0.1.2") == [("pqcrypto-mldsa", "0.1.2")]
