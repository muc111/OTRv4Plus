# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M3 (2026-12-30): the Qubes source fetcher trusts pinned anchors, not the
server it downloads from.

qubes/packaging/fetch-sources.sh fetched the Rust signing key from the same
server as the Rust toolchain and accepted a signature by whatever key that
was (it printed a short key ID for a person to compare), and fetched
Gradle's checksum from the same server as Gradle (docs/SECURITY_ISSUES.md
M3). Both are now pinned in the script.
"""
import pathlib
import re

SCRIPT = (pathlib.Path(__file__).resolve().parent.parent
          / "qubes" / "packaging" / "fetch-sources.sh")
RUST_RELEASE_KEY = "108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE"


def _text():
    return SCRIPT.read_text(encoding="utf-8")


def test_the_rust_toolchain_must_be_signed_by_the_pinned_release_key():
    text = _text()
    assert "RUST_KEY_FPR=%s" % RUST_RELEASE_KEY in text
    assert "--status-fd 1 --verify" in text
    assert re.search(r"VALIDSIG \[0-9A-F\]\{40\} \.\* \$RUST_KEY_FPR", text)
    assert "gpg --fingerprint 85AB96E6FA1BE5FE" not in text, "a short ID is no anchor"


def test_gradle_is_checked_against_a_pinned_sha256():
    text = _text()
    pin = re.search(r"^GRADLE_SHA256=([0-9a-f]{64})$", text, re.M)
    assert pin, "pinned in the script"
    assert "$gz.sha256\" \\" not in text and ".sha256\" |" not in text
    assert not re.search(r"curl[^\n]*distributions/\$gz\.sha256", text), (
        "the checksum is not read from the server the zip comes from")
    assert "sha256sum --strict --check" in text
