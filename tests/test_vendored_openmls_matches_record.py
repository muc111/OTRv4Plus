# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The vendored OpenMLS crates are crates.io 0.6.0 plus the recorded diff, exactly.

Rust/vendor/VENDORED.md says Rust/vendor/patches/ holds the exact diff of
each vendored crate against its crates.io release, so that anyone can check
what was changed in code the shipped core compiles. On 2026-12-28 the record
for openmls_traits did not apply at all (a malformed hunk), and it disagreed
with the vendored source: the record said the hybrid suite hashes with
SHA2-512, while the source's comment still said SHA2-384 (it hashes with
SHA-512: the Sha2_512 and HkdfSha512 arms).

Here the recorded diff is taken back out of each vendored crate with
`git apply -R`, and what is left must be the crates.io 0.6.0 tree, file for
file. The expected trees are pinned by hash: the .crate archives, checked
against crates.io's index checksums (openmls_traits ac13edad...831c,
openmls_rust_crypto 36bf3fe8...25f1), unpacked without .cargo_vcs_info.json,
CHANGELOG.md, Cargo.lock and README.md, which are not vendored. No network.
"""
import hashlib
import os
import pathlib
import shutil
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(ROOT, "Rust", "vendor")

# sha256 over the sorted "path\0sha256(content)\n" lines of every file.
UPSTREAM_0_6_0 = {
    "openmls_traits": ("97ba27dd596137fe97caa95b177ab3e856caa8ca613f6e6762e23befca0212f9", 10),
    "openmls_rust_crypto": ("a98584117a2d977cade9d06745f63c3175b79d0736d765227db819150a443df2", 7),
}


def _tree_hash(root):
    lines = []
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            with open(p, "rb") as fh:
                lines.append("%s\0%s\n" % (rel, hashlib.sha256(fh.read()).hexdigest()))
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest(), len(lines)


@pytest.fixture
def tmp_path():
    # pytest's own tmp_path asks for the user name, which conftest stubs.
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d)


@pytest.mark.parametrize("crate", sorted(UPSTREAM_0_6_0))
def test_vendored_crate_is_upstream_plus_the_recorded_diff(crate, tmp_path):
    work = tmp_path / crate
    shutil.copytree(os.path.join(VENDOR, crate), work)
    diff = os.path.join(VENDOR, "patches", "%s-0.6.0.diff" % crate)
    # Outside any repository, git apply is a plain patch tool; it refuses a
    # hunk that does not match rather than guessing.
    done = subprocess.run(["git", "apply", "-R", "-p1", diff], cwd=work,
                          capture_output=True, text=True)
    assert done.returncode == 0, "%s: the recorded diff does not come back out: %s" % (
        crate, done.stderr.strip())
    assert _tree_hash(work) == UPSTREAM_0_6_0[crate], (
        "%s minus its recorded diff is not crates.io 0.6.0: the vendored source "
        "and Rust/vendor/patches/ disagree" % crate)


def test_each_record_changes_only_the_files_vendored_md_names():
    """VENDORED.md describes the change of each crate by file; a record that
    touches another file has grown a change nobody wrote down."""
    expected = {"openmls_traits": ["src/types.rs"], "openmls_rust_crypto": ["src/provider.rs"]}
    for crate, files in expected.items():
        with open(os.path.join(VENDOR, "patches", "%s-0.6.0.diff" % crate), encoding="utf-8") as fh:
            touched = [line.split()[2][2:] for line in fh if line.startswith("diff --git ")]
        assert touched == files, (crate, touched)
