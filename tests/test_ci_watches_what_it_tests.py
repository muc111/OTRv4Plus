# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A workflow with a path filter must watch everything its jobs depend on.

rc.134 moved the Python modules into client/. desktop.yml, whose job runs
desktop/install.sh on a clean Ubuntu, watched only desktop files -- so the
install broke and no run noticed for eight builds (found 2026-10-24). These
assert the dependencies are in the filter.
"""
import os
import pathlib
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _paths(workflow):
    text = pathlib.Path(os.path.join(ROOT, ".github", "workflows", workflow)).read_text(encoding="utf-8")
    block = text[text.index("paths:"):text.index("workflow_dispatch:")]
    return set(re.findall(r'^\s+-\s+"([^"]+)"\s*$', block, re.M))


def test_the_desktop_install_runs_when_what_it_installs_changes():
    watched = _paths("desktop.yml")
    for dep in ("desktop/**", "desktop_bridge/**", "client/**", "android_bridge/**",
                "Rust/**", ".github/workflows/desktop.yml"):
        assert dep in watched, "desktop.yml does not run when %s changes" % dep


def test_python_has_no_path_filter():
    """python.yml runs on every push, deliberately (see its header)."""
    text = pathlib.Path(os.path.join(ROOT, ".github", "workflows", "python.yml")).read_text(encoding="utf-8")
    on = text[text.index("\non:"):text.index("\npermissions:")]
    assert "paths:" not in on


def test_the_terminal_clients_build_when_what_they_build_changes():
    """terminal.yml installs the terminal clients as the README says, on a
    clean Termux and a clean Ubuntu (2026-12-25)."""
    watched = _paths("terminal.yml")
    for dep in ("Rust/**", "client/**", "otrv4+.py", "otrv4plus_xmpp.py", "README.md",
                ".github/workflows/terminal.yml"):
        assert dep in watched, "terminal.yml does not run when %s changes" % dep


def test_the_research_evidence_runs_when_the_prototype_changes():
    watched = _paths("research.yml")
    for dep in ("research/epochal-mldsa/**", ".github/workflows/research.yml"):
        assert dep in watched, "research.yml does not run when %s changes" % dep
