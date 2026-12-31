# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M5 (2026-12-31): Rust/build.sh installs maturin by hash.

maturin builds the Rust core's Python module -- the one that holds the keys
-- and build.sh fetched it by version only: `pip install maturin==...` on
Linux, `pip wheel maturin==...` from the sdist on Termux. A file added to that
release later would have been taken (docs/SECURITY_ISSUES.md M5). Both now
read Rust/requirements-maturin.txt with --require-hashes.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_SH = os.path.join(ROOT, "Rust", "build.sh")
LOCK = os.path.join(ROOT, "Rust", "requirements-maturin.txt")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def test_the_lock_names_build_shs_version_with_its_hashes():
    version = re.search(r'^MATURIN_VERSION="([^"]+)"', _read(BUILD_SH), re.M).group(1)
    lock = _read(LOCK)
    assert re.search(r"^maturin==%s \\$" % re.escape(version), lock, re.M)
    assert len(re.findall(r"--hash=sha256:[0-9a-f]{64}", lock)) >= 2, "the sdist and a wheel at least"


def test_both_ways_build_sh_gets_maturin_check_the_hashes():
    text = _read(BUILD_SH)
    assert 'MATURIN_LOCK="$RUST_DIR/requirements-maturin.txt"' in text
    # Built with the locked tools since M7 (--no-build-isolation).
    assert 'pip install --ignore-installed --require-hashes --no-build-isolation -r "$MATURIN_LOCK"' in text
    assert re.search(r'pip wheel -v --no-deps --require-hashes --no-build-isolation \\\n\s+--wheel-dir "\$MATURIN_CACHE/out" -r "\$MATURIN_LOCK"', text)


def test_no_pip_call_names_maturin_by_version_alone():
    for line in _read(BUILD_SH).splitlines():
        if re.search(r"-m pip (install|wheel|download)\b", line) or re.search(r'^\s+--wheel-dir', line):
            assert '"maturin==' not in line, line.strip()
