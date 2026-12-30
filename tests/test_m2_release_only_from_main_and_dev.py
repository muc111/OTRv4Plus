# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M2 (2026-12-30): only main or dev publishes, or holds the key
that signs releases.

android.yml's release job also ran for an old session branch, and the
release-APK job gave the signing keystore and its passwords to every run
that built it -- a pull request from a branch of this repository, a push to
any `claude/**` branch -- whose Gradle scripts could read them
(docs/SECURITY_ISSUES.md M2).
"""
import pathlib
import re

import yaml

WORKFLOW = pathlib.Path(__file__).resolve().parent.parent / ".github" / "workflows" / "android.yml"
GUARD = "(github.ref == 'refs/heads/main' || github.ref == 'refs/heads/dev')"


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_only_main_or_dev_publishes():
    assert _jobs()["release"]["if"] == GUARD.strip("()")
    assert "claude/otrv4plus-android-spec" not in WORKFLOW.read_text(encoding="utf-8")


def test_every_secret_is_given_only_to_main_or_dev():
    text = WORKFLOW.read_text(encoding="utf-8")
    uses = re.findall(r"\$\{\{([^}]*secrets\.[A-Z_0-9]+[^}]*)\}\}", text)
    assert len(uses) == 4, uses
    for expression in uses:
        assert expression.strip().startswith(GUARD + " && secrets."), expression
        assert expression.strip().endswith("|| ''"), expression
