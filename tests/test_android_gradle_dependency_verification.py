# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The Android build's dependency verification switch (2026-12-29).

The desktop build has verified every Gradle artifact against
desktop/gradle/verification-metadata.xml since it was committed. The Android
build verified nothing (docs/SECURITY_ISSUES.md C2). Every Android Gradle step
runs through .github/scripts/gradle.sh, which now adds:

  * --write-verification-metadata sha256 while no
    android/gradle/verification-metadata.xml is committed, so that each job
    writes the checksums it saw, and android.yml uploads them for review;
  * --dependency-verification strict once it is committed.

"Committed" and not "present": the configure job runs Gradle three times, and
the second run must not be verified against what the first had only just
written. But only a file git positively reports as untracked keeps the
writing mode: a file that is there when git cannot say is verified against
(fail closed). These run the script against a stand-in ./gradlew that prints
its arguments, in a scratch directory.
"""
import os
import pathlib
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, ".github", "scripts", "gradle.sh")
GIT = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid",
       "-c", "commit.gpgsign=false"]


@pytest.fixture
def tmp_path():
    # pytest's own tmp_path asks for the user name, which conftest stubs.
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d)


def _project(path, git=True):
    if git:
        subprocess.run(GIT + ["init", "-q"], cwd=path, check=True)
    gradlew = path / "gradlew"
    # Like Gradle: asked to write checksums, it writes the file.
    gradlew.write_text("#!/bin/sh\necho \"ARGS: $*\"\n"
                       "case \"$*\" in *--write-verification-metadata*)\n"
                       "  mkdir -p gradle && echo '<written/>' > gradle/verification-metadata.xml;;\n"
                       "esac\n")
    gradlew.chmod(0o755)
    return path


def _args(path, *command):
    done = subprocess.run(["bash", SCRIPT, *command], cwd=path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    return [line for line in done.stdout.splitlines() if line.startswith("ARGS: ")][0]


def test_with_nothing_committed_each_run_writes_the_checksums(tmp_path):
    project = _project(tmp_path)
    args = _args(project, "./gradlew", ":app:assembleDebug", "--no-daemon")
    assert args == "ARGS: :app:assembleDebug --no-daemon --write-verification-metadata sha256"
    # ... and leaves a copy for the job to upload.
    assert (project / "build" / "verification-metadata.written.xml").read_text() == "<written/>\n"


def test_a_file_written_by_an_earlier_run_is_not_yet_a_reference(tmp_path):
    project = _project(tmp_path)
    (project / "gradle").mkdir()
    (project / "gradle" / "verification-metadata.xml").write_text("<verification-metadata/>\n")
    assert _args(project, "./gradlew", "tasks").endswith("--write-verification-metadata sha256")


def test_once_committed_every_artifact_is_verified(tmp_path):
    project = _project(tmp_path)
    (project / "gradle").mkdir()
    (project / "gradle" / "verification-metadata.xml").write_text("<verification-metadata/>\n")
    subprocess.run(GIT + ["add", "gradle/verification-metadata.xml"], cwd=project, check=True)
    subprocess.run(GIT + ["commit", "-q", "-m", "checksums"], cwd=project, check=True)
    args = _args(project, "./gradlew", ":app:assembleRelease")
    assert args == "ARGS: :app:assembleRelease --dependency-verification strict"
    # Nothing written, so nothing for the job to upload: the merge job then
    # has nothing to merge, rather than five copies of the committed file.
    assert not (project / "build" / "verification-metadata.written.xml").exists()


def test_other_commands_are_left_alone(tmp_path):
    project = _project(tmp_path)
    assert _args(project, "sh", "-c", 'echo "ARGS: $*"', "x", "y") == "ARGS: y"


def test_without_git_a_present_file_is_verified_against(tmp_path):
    """Fail closed: if git cannot tell whether the file is committed (no
    repository), a file that is there is treated as the reference."""
    project = _project(tmp_path, git=False)
    (project / "gradle").mkdir()
    (project / "gradle" / "verification-metadata.xml").write_text("<verification-metadata/>\n")
    env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(tmp_path.parent))
    done = subprocess.run(["bash", SCRIPT, "./gradlew", "tasks"], cwd=project, env=env,
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip().endswith("--dependency-verification strict")


def test_a_refresh_marker_adds_to_the_committed_list(tmp_path):
    """A dependency upgrade (C7): with the list committed AND a refresh
    marker committed, the run writes (adding the new artifacts' checksums
    to the committed list) instead of verifying, and leaves the result for
    the checksums job. android.yml never publishes such a run."""
    project = _project(tmp_path)
    (project / "gradle").mkdir()
    (project / "gradle" / "verification-metadata.xml").write_text("<verification-metadata/>\n")
    (project / "gradle" / "verification-metadata.refresh").write_text("Kotlin 2.5\n")
    subprocess.run(GIT + ["add", "gradle"], cwd=project, check=True)
    subprocess.run(GIT + ["commit", "-q", "-m", "upgrade"], cwd=project, check=True)
    args = _args(project, "./gradlew", ":app:assembleRelease")
    assert args == "ARGS: :app:assembleRelease --write-verification-metadata sha256"
    assert (project / "build" / "verification-metadata.written.xml").read_text() == "<written/>\n"
