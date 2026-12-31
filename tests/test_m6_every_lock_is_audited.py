# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M6 (docs/SECURITY_ISSUES.md): python-audit.yml installs its own auditor by
hash and audits every hashed lock in the repository, and the test job's lock
is allowed exactly one advisory -- pillow 13.0.0's GHSA-rr9w-vmjp-9cg9 --
only while no release fixes it. The allowance itself is run here against
crafted pip-audit reports."""
import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "python-audit.yml")


def _workflow():
    with open(WORKFLOW, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _steps():
    return _workflow()["jobs"]["audit"]["steps"]


def _runs():
    return "\n".join(step.get("run", "") for step in _steps())


def _hashed_locks():
    """Every tracked requirements file that pins by hash."""
    out = subprocess.run(["git", "ls-files", "*.txt"], cwd=ROOT, capture_output=True,
                         text=True, check=True).stdout.split()
    locks = []
    for path in out:
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            if re.search(r"^\s+--hash=sha256:[0-9a-f]{64}", fh.read(), re.M):
                locks.append(path)
    return sorted(locks)


def test_the_repository_has_the_locks_this_test_expects():
    locks = _hashed_locks()
    for expected in ("android/app/python-lock.txt", "client/requirements-terminal.txt",
                     "client/requirements-voice.txt", "Rust/requirements-maturin.txt",
                     "tests/requirements-ci.txt", "tests/requirements-lint.txt",
                     "tests/requirements-audit.txt", "research/epochal-mldsa/requirements.txt"):
        assert expected in locks, expected


def test_every_hashed_lock_is_audited_and_triggers_the_audit():
    runs = _runs()
    paths = _workflow()[True]["push"]["paths"]
    for lock in _hashed_locks():
        assert re.search(r"(?<![\w/.-])%s(?![\w.-])" % re.escape(lock), runs), \
            "%s is a hashed lock that python-audit.yml never audits" % lock
        assert any(fnmatch.fnmatch(lock, pattern) for pattern in paths), \
            "a change to %s does not start python-audit.yml" % lock


def test_the_auditor_is_installed_by_hash():
    install = [s for s in _steps() if s.get("name") == "Install pip-audit"]
    assert len(install) == 1
    assert "--require-hashes -r tests/requirements-audit.txt" in install[0]["run"]
    for line in _runs().splitlines():
        if re.search(r"\bpip install\b", line):
            assert "--require-hashes" in line, line
    with open(os.path.join(ROOT, "tests", "requirements-audit.txt"), encoding="utf-8") as fh:
        assert re.search(r"^pip_audit==2\.10\.1 \\$", fh.read(), re.M)


def _allowance():
    run = [s for s in _steps() if s.get("name") == "The test job's tools, by hash"][0]["run"]
    assert "-r tests/requirements-ci.txt -f json" in run
    return re.search(r"<<'ALLOWANCE'\n(.*?)\nALLOWANCE\n", run, re.S).group(1)


def _judge(report, status):
    """Run the workflow's allowance on one report; its exit status and output."""
    with tempfile.TemporaryDirectory() as tmp:
        script = os.path.join(tmp, "allowance.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(_allowance())
        path = os.path.join(tmp, "ci-audit.json")
        if report is not None:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(report, fh)
        done = subprocess.run([sys.executable, "-I", script, path, str(status)],
                              capture_output=True, text=True, timeout=60)
        return done.returncode, done.stdout + done.stderr


def _report(*vulns, name="pillow", version="13.0.0", skip=None):
    dep = {"name": name, "version": version, "vulns": list(vulns)}
    if skip:
        dep = {"name": name, "skip_reason": skip}
    return {"dependencies": [{"name": "pytest", "version": "9.2.0", "vulns": []}, dep], "fixes": []}


PILLOW = {"id": "CVE-2026-137940", "fix_versions": [], "aliases": ["GHSA-rr9w-vmjp-9cg9"]}


def test_the_one_unfixed_advisory_is_allowed():
    status, out = _judge(_report(PILLOW), 1)
    assert status == 0, out
    assert "allowed while nothing fixes it: pillow 13.0.0" in out
    # Reported under its GHSA id instead: the same advisory.
    status, out = _judge(_report(dict(PILLOW, id="GHSA-rr9w-vmjp-9cg9", aliases=[])), 1)
    assert status == 0, out


def test_a_clean_report_passes():
    status, out = _judge(_report(), 0)
    assert status == 0, out


def test_a_fix_for_the_allowed_advisory_fails():
    status, out = _judge(_report(dict(PILLOW, fix_versions=["13.0.1"])), 1)
    assert status == 1 and "fixed in 13.0.1: move the pin" in out, out


def test_any_other_advisory_fails():
    other = {"id": "GHSA-xxxx-yyyy-zzzz", "fix_versions": [], "aliases": []}
    assert _judge(_report(other), 1)[0] == 1
    assert _judge(_report(PILLOW, other), 1)[0] == 1
    # The allowed advisory on another package, or another pillow version.
    assert _judge(_report(PILLOW, name="lupa", version="2.8"), 1)[0] == 1
    assert _judge(_report(PILLOW, version="13.0.1"), 1)[0] == 1


def test_a_package_that_was_not_audited_fails():
    status, out = _judge(_report(skip="could not be resolved"), 0)
    assert status == 1 and "was not audited" in out, out


def test_the_auditor_failing_fails_the_step():
    # No report written (pip-audit stopped early), an exit status pip-audit
    # never gives for findings, or a status that disagrees with the report.
    assert _judge(None, 1)[0] != 0
    assert _judge(_report(), 2)[0] == 1
    assert _judge(_report(), 1)[0] == 1
    assert _judge(_report(PILLOW), 0)[0] == 1


def test_the_allowance_names_the_version_the_lock_pins():
    with open(os.path.join(ROOT, "tests", "requirements-ci.txt"), encoding="utf-8") as fh:
        lock = fh.read()
    assert re.search(r"^pillow==13\.0\.0 \\$", lock, re.M)
    assert "GHSA-rr9w-vmjp-9cg9" in lock
    assert 'ALLOWED = ("pillow", "13.0.0", {"GHSA-rr9w-vmjp-9cg9", "CVE-2026-137940"})' in _allowance()
