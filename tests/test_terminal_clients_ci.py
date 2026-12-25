# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""CI installs the terminal clients exactly as the README says.

.github/workflows/terminal.yml reads the Termux and Ubuntu commands from
README.md and runs them on a clean Termux (termux/termux-docker) and a clean
Ubuntu 24.04, then Rust/build.sh, then starts both clients. Owner,
2026-12-25: "we also install on android termux". Nothing else in CI ran
build.sh's Termux path, and the README's Ubuntu line had lost python3-dev
without any job noticing.

These run the workflow's own README-reading steps against the README, so a
rewording cannot leave CI running nothing, and keep what the jobs check.
"""
import os
import pathlib
import shutil
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "terminal.yml")


@pytest.fixture
def tmp_path():
    # pytest's own tmp_path asks for the user name, which conftest stubs.
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d)


def _workflow():
    try:
        import yaml
    except ImportError:
        # CI installs PyYAML (python.yml); there, a missing module is a
        # broken environment and these checks must not quietly skip.
        if os.environ.get("CI"):
            pytest.fail("PyYAML is required in CI")
        pytest.skip("PyYAML is not installed here")
    with open(WORKFLOW, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _step(job, name):
    steps = [s for s in _workflow()["jobs"][job]["steps"] if s.get("name") == name]
    assert len(steps) == 1, name
    return steps[0]["run"]


def _run_reading_step(job, name, tmp_path):
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    subprocess.run(["bash", "-c", _step(job, name)], cwd=ROOT, check=True, timeout=60,
                   env=dict(os.environ, RUNNER_TEMP=str(tmp_path)), capture_output=True)
    return (tmp_path / "ci")


def test_the_termux_job_runs_the_readmes_termux_commands(tmp_path):
    lines = (_run_reading_step("termux", "The README's Termux commands", tmp_path)
             / "readme-termux.sh").read_text().splitlines()
    assert lines[0].startswith("pkg install ") and "python" in lines[0] and "rust" in lines[0]
    assert lines[1] == "pkg install libopus termux-api"


def test_the_ubuntu_job_runs_the_readmes_ubuntu_commands(tmp_path):
    lines = (_run_reading_step("ubuntu", "The README's Ubuntu commands", tmp_path)
             / "readme-ubuntu.sh").read_text().splitlines()
    assert lines[0].startswith("sudo apt install ")
    # build.sh's Rust tests link libpython3.X.so, which only python3-dev has.
    assert "python3-dev" in lines[0].split()
    assert any("sh.rustup.rs" in ln for ln in lines)
    assert any(ln.startswith('. "$HOME/.cargo/env"') for ln in lines)


def _lines(rel, prefix):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip().startswith(prefix)]


def test_every_copy_of_the_install_lines_is_the_one_ci_runs():
    """The README's lines are the ones CI runs; TECHNICAL, DEVELOPMENT and the
    stress-test guide repeat them. A fresh Termux needs cmake: there is no
    Android wheel of pycares, slixmpp's DNS library, and its build needs
    CMake (CI, 2026-12-25). A fresh Ubuntu needs python3-dev."""
    termux = [ln.split("`")[1] for ln in _lines("README.md", "On **Termux**: `")]
    apt = _lines("README.md", "sudo apt install git python3")
    assert len(termux) == 1 and len(apt) == 1
    assert "cmake" in termux[0].split() and "python3-dev" in apt[0].split()
    for rel in ("docs/TECHNICAL.md", "docs/DEVELOPMENT.md"):
        assert _lines(rel, "sudo apt install git python3") == apt, rel
    for rel in ("docs/TECHNICAL.md", "docs/DEVELOPMENT.md", "docs/STRESS_TEST.md"):
        copies = _lines(rel, "pkg install python")
        assert copies, rel
        for ln in copies:
            assert set(termux[0].split()) <= set(ln.split()), (rel, ln)


def test_both_jobs_build_and_start_both_clients():
    text = pathlib.Path(WORKFLOW).read_text(encoding="utf-8")
    assert "termux/termux-docker:x86_64" in text     # `latest` is 32-bit i686
    for check in ("bash build.sh", "grep -q 'BUILD OK'",
                  "otrv4plus_xmpp.py --help", "otrv4+.py --help", "both clients start"):
        assert text.count(check) >= 2, check
    # A clean Ubuntu, not the runner image, which already had python3-dev.
    assert "image: ubuntu:24.04" in text
    # build.sh takes Termux by $PREFIX, as the app sets it.
    assert "export PREFIX=/data/data/com.termux/files/usr" in text
