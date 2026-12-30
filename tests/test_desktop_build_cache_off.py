# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The desktop's Kotlin stays below the CVE-2026-53914 fix, so its build
never uses Gradle's build cache (docs/SECURITY_ISSUES.md D6, 2026-12-30).

CVE-2026-53914 is in the Kotlin Gradle plugin's build cache handling, fixed
in Kotlin 2.4.20. The Android app is on 2.5.0; the desktop is held on
2.0.21, because Kotlin 2.4 refuses StrongSkipping.disabled(), which its UI
depends on (desktop/README.md, Versions). Meanwhile the hole is out of
reach only because no desktop build turns the build cache on: not
gradle.properties, not settings.gradle.kts, not a --build-cache flag in CI,
the installer or the Qubes build. (The Qubes build's GRADLE_RO_DEP_CACHE is
Gradle's read-only DEPENDENCY cache, a different mechanism.) This holds
that while the desktop's Kotlin is older than 2.4.20.
"""
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    path = os.path.join(ROOT, *parts)
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _desktop_kotlin():
    m = re.search(r'kotlin\("jvm"\) version "([0-9.]+)"', _read("desktop", "build.gradle.kts"))
    assert m, "the desktop's Kotlin version is not where this test reads it"
    return tuple(int(x) for x in m.group(1).split("."))


@pytest.fixture(autouse=True)
def _only_while_below_the_fix():
    if _desktop_kotlin() >= (2, 4, 20):
        pytest.skip("the desktop is on a Kotlin with the CVE-2026-53914 fix")


def test_gradle_properties_leave_the_build_cache_off():
    props = _read("desktop", "gradle.properties")
    assert not re.search(r"^\s*org\.gradle\.caching\s*=\s*true", props, re.M)


def test_settings_configure_no_build_cache():
    assert "buildCache" not in _read("desktop", "settings.gradle.kts")
    assert "buildCache" not in _read("desktop", "build.gradle.kts")


@pytest.mark.parametrize("where", [
    (".github", "workflows", "desktop.yml"),
    ("desktop", "install.sh"),
    ("qubes", "packaging", "build-desktop.sh"),
])
def test_no_build_runs_with_the_build_cache(where):
    text = _read(*where)
    assert text, "/".join(where)
    assert "--build-cache" not in text
    assert "org.gradle.caching=true" not in text
