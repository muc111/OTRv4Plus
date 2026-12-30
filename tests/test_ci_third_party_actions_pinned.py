# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Every action not published by GitHub itself runs at a fixed commit (2026-12-29).

A tag or a branch can be moved to new code by whoever controls the action's
repository, and the next CI run executes it: in the jobs that build and
sign the APK, and in the one that publishes it. Until 2026-12-29 the two
third-party actions ran on movable refs: dtolnay/rust-toolchain on its
`stable` and `nightly` branches, and gradle/actions/setup-gradle on its
`v4` tag. They are now pinned to the commits those refs resolved to in this
repository's own runs (each job log names the commit), with the ref kept
in a comment for whoever updates them.

GitHub's own actions (`actions/...`), C1's residual, are pinned the same way
since 2026-12-30, at their current majors (checkout and setup-python v7,
cache and setup-java v6, upload-artifact v7, download-artifact v8), to the
commits GitHub's runners resolved those tags to in this repository's runs.
So every action, whoever publishes it, runs at a fixed commit.
"""
import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml")))
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$")
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def _uses():
    for path in WORKFLOWS:
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                m = USES.match(line)
                if m:
                    yield os.path.basename(path), n, m.group(1), m.group(2)


def test_there_are_workflows_and_actions_to_check():
    assert WORKFLOWS
    assert any(ref.startswith("dtolnay/rust-toolchain@") for _, _, ref, _ in _uses())


def test_every_action_is_pinned_to_a_commit():
    loose = []
    for name, n, ref, rest in _uses():
        if ref.startswith("./"):
            continue                       # this repository's own, at this commit
        # The comment says which tag or branch the commit came from.
        if not PINNED.match(ref) or not rest.strip().startswith("#"):
            loose.append("%s:%d %s%s" % (name, n, ref, rest))
    assert not loose, "actions on a movable ref, or without a comment: %s" % loose


def test_githubs_own_actions_are_checked_too():
    """The gate reads GitHub's own actions as well: there are some, and
    each is pinned (C1's residual, resolved)."""
    own = [(name, n, ref) for name, n, ref, _ in _uses() if ref.split("/", 1)[0] == "actions"]
    assert len(own) >= 80, "only %d of GitHub's own actions found: the parse is wrong" % len(own)
    assert all(PINNED.match(ref) for _, _, ref in own)
