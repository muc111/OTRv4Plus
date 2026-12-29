# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The checksum merge for Android dependency verification (docs/SECURITY_ISSUES.md C2).

.github/scripts/merge-verification-metadata.py joins what the five Android
Gradle jobs wrote into the one file to commit. It is checked against the
desktop's committed file, which Gradle itself wrote: merging it alone gives
it back byte for byte, two overlapping halves of it merge back into it, and
the merge refuses two different checksums for one artifact (what
verification exists to catch) and files with different settings.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, ".github", "scripts", "merge-verification-metadata.py")
DESKTOP = os.path.join(ROOT, "desktop", "gradle", "verification-metadata.xml")


@pytest.fixture
def tmp_path():
    # pytest's own tmp_path asks for the user name, which conftest stubs.
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d)


def _merge(*paths):
    return subprocess.run([sys.executable, "-I", SCRIPT, *map(str, paths)],
                          capture_output=True, text=True)


def _parts():
    text = pathlib.Path(DESKTOP).read_text(encoding="utf-8")
    head, rest = text.split("   <components>\n", 1)
    body, tail = rest.split("   </components>\n", 1)
    blocks = re.findall(r"      <component .*?      </component>\n", body, re.S)
    assert "".join(blocks) == body and len(blocks) > 50
    return text, head + "   <components>\n", blocks, "   </components>\n" + tail


def test_the_desktop_file_comes_back_byte_for_byte(tmp_path):
    done = _merge(DESKTOP)
    assert done.returncode == 0, done.stderr
    assert done.stdout == pathlib.Path(DESKTOP).read_text(encoding="utf-8")


def test_overlapping_halves_merge_back_into_the_whole(tmp_path):
    text, head, blocks, tail = _parts()
    third = len(blocks) // 3
    first, second = tmp_path / "a.xml", tmp_path / "b.xml"
    # Out of order on purpose: the merge sorts as Gradle does.
    first.write_text(head + "".join(reversed(blocks[: 2 * third])) + tail, encoding="utf-8")
    second.write_text(head + "".join(blocks[third:]) + tail, encoding="utf-8")
    done = _merge(first, second)
    assert done.returncode == 0, done.stderr
    assert done.stdout == text


def test_two_checksums_for_one_artifact_are_refused(tmp_path):
    text, head, blocks, tail = _parts()
    value = re.search(r'<sha256 value="([0-9a-f]{64})"', blocks[0]).group(1)
    other = ("0" if value[0] != "0" else "1") + value[1:]
    first, second = tmp_path / "a.xml", tmp_path / "b.xml"
    first.write_text(head + blocks[0] + tail, encoding="utf-8")
    second.write_text(head + blocks[0].replace(value, other) + tail, encoding="utf-8")
    done = _merge(first, second)
    assert done.returncode == 1
    assert "another job saw" in done.stderr and value in done.stderr


def test_different_settings_are_refused(tmp_path):
    text, head, blocks, tail = _parts()
    first, second = tmp_path / "a.xml", tmp_path / "b.xml"
    first.write_text(head + blocks[0] + tail, encoding="utf-8")
    second.write_text(head.replace("<verify-signatures>false", "<verify-signatures>true")
                      + blocks[0] + tail, encoding="utf-8")
    done = _merge(first, second)
    assert done.returncode == 1 and "<configuration>" in done.stderr
