# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The Android build's Gradle is pinned by its SHA-256 (C6, 2026-12-30).

android/gradle/wrapper/gradle-wrapper.properties names the Gradle
distribution the wrapper downloads in the jobs that build and will sign the
APK. With `distributionSha256Sum` the wrapper refuses any file but that one.
The value is the SHA-256 Gradle publishes beside the release, read by
.github/workflows/gradle-wrapper.yml, which fails if the pin and the
published value ever differ. This holds that a pin is there at all, that it
has the shape of one, and that the workflow which checks it stays.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROPS = os.path.join(ROOT, "android", "gradle", "wrapper", "gradle-wrapper.properties")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "gradle-wrapper.yml")


def _props():
    with open(PROPS, encoding="utf-8") as fh:
        return dict(line.split("=", 1) for line in fh.read().splitlines()
                    if "=" in line and not line.startswith("#"))


def test_the_distribution_is_pinned_by_sha256():
    props = _props()
    assert re.fullmatch(r"[0-9a-f]{64}", props.get("distributionSha256Sum", "")), (
        "gradle-wrapper.properties must pin distributionSha256Sum (C6)")


def test_the_distribution_comes_from_gradle_over_https():
    url = _props()["distributionUrl"].replace("\\:", ":")
    assert re.fullmatch(r"https://services\.gradle\.org/distributions/gradle-[0-9.]+-bin\.zip", url)
    assert _props().get("validateDistributionUrl") == "true"


def test_the_workflow_that_checks_the_pin_is_there():
    with open(WORKFLOW, encoding="utf-8") as fh:
        text = fh.read()
    assert "distributionSha256Sum" in text and ".sha256" in text
    assert '"android/gradle/wrapper/**"' in text
