# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Every lockfile that builds the core records the core's own version.

CI builds each crate with `--locked`, so a lockfile still naming the previous
core version fails that crate's job: at rc.216 `Rust/audit/Cargo.lock` kept
0.15.0 after the bump and the ACVP job failed on the push. Checked here, so a
version bump that misses one fails before the push instead of after it.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent

ENTRY = re.compile(r'\[\[package\]\]\nname = "otrv4_core"\nversion = "([^"]+)"')


def _core_version():
    toml = (ROOT / "Rust" / "Cargo.toml").read_text(encoding="utf-8")
    return re.search(r'^version\s*=\s*"([^"]+)"', toml, re.M).group(1)


def _lockfiles():
    return sorted(p for p in (ROOT / "Rust").rglob("Cargo.lock")
                  if not {"target", "vendor"} & set(p.parts))


def test_every_lockfile_names_the_core_at_its_version():
    want = _core_version()
    seen = {}
    for lock in _lockfiles():
        for m in ENTRY.finditer(lock.read_text(encoding="utf-8")):
            seen[lock.relative_to(ROOT).as_posix()] = m.group(1)
    # The core itself, the fuzz harnesses and the ACVP audit crate at least.
    assert {"Rust/Cargo.lock", "Rust/fuzz/Cargo.lock", "Rust/audit/Cargo.lock"} <= set(seen), seen
    assert {k: v for k, v in seen.items() if v != want} == {}, (want, seen)


def test_the_python_package_agrees():
    py = (ROOT / "Rust" / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'^version = "([^"]+)"', py, re.M).group(1) == _core_version()
