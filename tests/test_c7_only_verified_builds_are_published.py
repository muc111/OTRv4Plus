# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""C7 (2026-12-30): an APK is published only from a build that verified what
it downloaded.

android.yml's Gradle jobs WRITE dependency checksums, rather than check
them, while android/gradle/verification-metadata.xml is not committed (C2's
bootstrap) or while a refresh marker asks them to add an upgrade's new
artifacts; and a wrapper without distributionSha256Sum ran a Gradle nobody
checked (C6). The release job published whatever such a run built. It now
publishes only when the list is committed, no refresh is under way and the
Gradle distribution is pinned; otherwise the run is for reading what it
wrote, and nothing reaches the Releases page. The desktop honours the same
marker, and gradle-wrapper.yml reads an upgrade's published Gradle checksum
before the upgrade is pushed, so no build runs an unpinned Gradle.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows")


def _read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


def _release_job():
    text = _read(WF, "android.yml")
    start = text.index("\n  release:\n")
    end = text.index("\n  checksums:\n", start)
    return text[start:end]


def _steps(job):
    """Each step's text, in order."""
    body = job[job.index("    steps:\n"):]
    return [s for s in re.split(r"\n      - ", body)[1:]]


def test_the_release_job_checks_before_it_publishes():
    steps = _steps(_release_job())
    gate = [i for i, s in enumerate(steps) if "id: verified" in s]
    assert gate, "no verification gate in the release job"
    check = steps[gate[0]]
    assert "git ls-files --error-unmatch android/gradle/verification-metadata.xml" in check
    assert "android/gradle/verification-metadata.refresh" in check
    assert "distributionSha256Sum=[0-9a-f]{64}" in check
    assert 'publish=false' in check and '"publish=$publish" >> "$GITHUB_OUTPUT"' in check


def test_nothing_after_the_gate_runs_unless_it_said_publish():
    steps = _steps(_release_job())
    gate = [i for i, s in enumerate(steps) if "id: verified" in s][0]
    later = steps[gate + 1:]
    assert any("publish-experimental-apk.sh" in s for s in later)
    for s in later:
        assert "if: steps.verified.outputs.publish == 'true'" in s, s.splitlines()[0]
    for s in steps[:gate]:
        assert "publish-experimental-apk.sh" not in s and "download-artifact" not in s


def test_the_desktop_honours_the_refresh_marker_and_prints_the_list():
    text = _read(WF, "desktop.yml")
    assert ("[ -f gradle/verification-metadata.xml ] && "
            "[ ! -f gradle/verification-metadata.refresh ]") in text
    assert "--dependency-verification strict" in text
    assert "BEGIN desktop/gradle/verification-metadata.xml" in text


def test_a_candidate_gradle_checksum_is_read_not_computed():
    text = _read(WF, "gradle-wrapper.yml")
    assert "candidate:" in text and "inputs.candidate" in text
    step = text[text.index("The published SHA-256 of a candidate Gradle"):]
    assert "$url.sha256" in step, "the published value, not a hash of a download"
    assert "^[0-9]+(\\.[0-9]+){1,2}$" in step, "the input is checked before use"
    assert "permissions:\n  contents: read" in text
    assert "contents: write" not in text

