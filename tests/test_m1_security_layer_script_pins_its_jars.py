# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M1 (2026-12-30): the security-layer script runs only the jars it pins,
from a cache only the user can write.

android/verify-security-layer.sh downloads a Kotlin compiler and the test
libraries and RUNS them. It kept them in ${TMPDIR:-/tmp}/otrv4plus-kotlin
and used whatever it found there unchecked: on a shared machine anybody
could create that directory first and leave a compiler of their own in it
(docs/SECURITY_ISSUES.md M1).
"""
import os
import pathlib
import re
import stat
import subprocess
import tempfile

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "android" / "verify-security-layer.sh"


def _text():
    return SCRIPT.read_text(encoding="utf-8")


def _pins():
    return re.findall(r'^fetch "([^"]+)" (\S+\.jar) \\\n\s+([0-9a-f]{64})$', _text(), re.M)


def test_every_jar_is_pinned_by_its_sha256():
    pins = _pins()
    assert len(pins) == 9, pins
    assert len({name for _url, name, _sha in pins}) == 9
    used = set(re.findall(r"\$CACHE/([A-Za-z0-9_.-]+\.jar)", _text()))
    assert used and used <= {name for _url, name, _sha in pins}, (
        "a jar on a classpath that nothing pins")
    assert all(url.startswith("$MAVEN/") for url, _name, _sha in pins)
    assert "--proto '=https'" in _text()


def test_the_default_cache_is_the_users_own():
    text = _text()
    assert 'CACHE="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/otrv4plus-kotlin}"' in text
    assert not re.search(r'^CACHE=.*TMPDIR', text, re.M)
    assert "umask 077" in text


def test_a_planted_jar_is_refused_removed_and_never_run():
    with tempfile.TemporaryDirectory() as cache, tempfile.TemporaryDirectory() as bin_dir:
        os.chmod(cache, 0o700)
        planted = pathlib.Path(cache) / "kotlin-compiler.jar"
        planted.write_bytes(b"not the compiler")
        ran = pathlib.Path(bin_dir) / "ran"
        for tool in ("curl", "java"):
            path = pathlib.Path(bin_dir) / tool
            path.write_text("#!/bin/sh\necho %s >> %s\nexit 1\n" % (tool, ran))
            path.chmod(0o755)
        env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ["PATH"])
        result = subprocess.run(["bash", str(SCRIPT), cache], env=env,
                                capture_output=True, text=True, timeout=60)
        assert result.returncode != 0
        assert "is not the jar this script pins" in result.stderr
        assert not planted.exists(), "the planted jar is removed"
        assert not ran.exists(), "nothing was downloaded, nothing was run"


def test_a_cache_others_can_write_is_made_private_before_use():
    with tempfile.TemporaryDirectory() as cache, tempfile.TemporaryDirectory() as bin_dir:
        os.chmod(cache, 0o777)
        path = pathlib.Path(bin_dir) / "curl"
        path.write_text("#!/bin/sh\nexit 22\n")
        path.chmod(0o755)
        env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ["PATH"])
        subprocess.run(["bash", str(SCRIPT), cache], env=env,
                       capture_output=True, text=True, timeout=60)
        assert stat.S_IMODE(os.stat(cache).st_mode) == 0o700
