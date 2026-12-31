# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The desktop's launchers keep what the window shows out of crash dumps
and out of other programs' reach.

The window holds the conversations and the pictures on screen, and starts
the decoders that read others' pictures (I8). Started by either launcher --
desktop/install.sh's or the Qubes package's -- it runs with:
  * RLIMIT_CORE 0 (ulimit -c 0): no core file of it or of anything it
    starts, and systemd-coredump keeps none;
  * -XX:-CreateCoredumpOnCrash: a fatal error exits instead of aborting,
    so no core at all reaches a collector such as apport;
  * -XX:ErrorFile in the RAM runtime directory (else nowhere): the JVM's
    crash report, with bytes from the stack, is not left in the
    repository folder;
  * -XX:+DisableAttachMechanism: another program of the user's cannot load
    an agent into the JVM through the attach API, which ptrace limits
    (Yama) do not stop.
These render each launcher as it is installed and run it with a stand-in
java that reports what it got.
"""
import os
import shutil
import stat
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAKE_JAVA = """#!/bin/sh
echo "core=$(ulimit -c)"
for a in "$@"; do echo "arg=$a"; done
"""


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _heredoc(script, opener):
    start = script.index(opener) + len(opener)
    return script[start:script.index("\nEOF\n", start) + 1]


def _executable(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


#: Started as a desktop session might start it: with core files allowed, as
#: far as the hard limit lets, so that the launcher's own limit is what shows.
#: (A shell sets it: the tests' conftest stands in for Python's resource.)
ALLOW_CORES = 'ulimit -c "$(ulimit -Hc)"; exec sh "$@"'


def _run(launcher, env):
    out = subprocess.run(["sh", "-c", ALLOW_CORES, "allow-cores", launcher, "--flag-for-the-app"],
                         capture_output=True, text=True, timeout=30, env=env)
    assert out.returncode == 0, out.stderr
    core = [l for l in out.stdout.splitlines() if l.startswith("core=")]
    args = [l[4:] for l in out.stdout.splitlines() if l.startswith("arg=")]
    return core, args


def _check(core, args, runtime):
    assert core == ["core=0"], core
    assert "-XX:+DisableAttachMechanism" in args
    assert "-XX:-CreateCoredumpOnCrash" in args
    want = os.path.join(runtime, "otrv4plus-desktop-crash-%p.log") if runtime else "/dev/null"
    assert "-XX:ErrorFile=%s" % want in args, args
    assert args[-2:] == ["org.otrv4plus.desktop.MainKt", "--flag-for-the-app"], args


@pytest.mark.parametrize("with_runtime", [True, False])
def test_the_installers_launcher(with_runtime):
    script = _read("desktop", "install.sh")
    body = _heredoc(script, 'cat > "$LAUNCHER" <<EOF\n')
    work = tempfile.mkdtemp()
    try:
        jdk = os.path.join(work, "jdk")
        os.makedirs(os.path.join(jdk, "bin"))
        _executable(os.path.join(jdk, "bin", "java"), FAKE_JAVA)
        repo = os.path.join(work, "repo")
        os.makedirs(repo)
        # Rendered as install.sh renders it: its own variables expanded.
        rendered = subprocess.run(["bash", "-c", "cat <<EOF\n" + body + "EOF\n"], capture_output=True,
                                  text=True, check=True,
                                  env={"PATH": os.environ["PATH"], "REPO": repo, "JAVA_HOME": jdk}).stdout
        launcher = os.path.join(work, "otrv4plus-desktop")
        _executable(launcher, rendered)
        runtime = os.path.join(work, "run") if with_runtime else ""
        if runtime:
            os.makedirs(runtime)
        env = {"PATH": os.environ["PATH"]}
        if runtime:
            env["XDG_RUNTIME_DIR"] = runtime
        core, args = _run(launcher, env)
        _check(core, args, runtime)
    finally:
        shutil.rmtree(work)


@pytest.mark.parametrize("with_runtime", [True, False])
def test_the_qubes_packages_launcher(with_runtime):
    body = _heredoc(_read("qubes", "packaging", "build-desktop.sh"),
                    'cat > "$ROOT/usr/bin/otrv4plus-desktop" <<\'EOF\'\n')
    work = tempfile.mkdtemp()
    try:
        bindir = os.path.join(work, "bin")
        os.makedirs(bindir)
        _executable(os.path.join(bindir, "java"), FAKE_JAVA)
        launcher = os.path.join(work, "otrv4plus-desktop")
        _executable(launcher, body)
        runtime = os.path.join(work, "run") if with_runtime else ""
        env = {"PATH": bindir + os.pathsep + os.environ["PATH"]}
        if runtime:
            os.makedirs(runtime)
            env["XDG_RUNTIME_DIR"] = runtime
        core, args = _run(launcher, env)
        _check(core, args, runtime)
    finally:
        shutil.rmtree(work)


def test_ci_still_finds_the_jdk_in_the_launcher():
    """desktop.yml reads the JDK from the launcher's exec line."""
    script = _read("desktop", "install.sh")
    body = _heredoc(script, 'cat > "$LAUNCHER" <<EOF\n')
    exec_line = next(l for l in body.splitlines() if l.startswith("exec "))
    assert exec_line.startswith('exec "$JAVA_HOME/bin/java" ')
    assert "sed -n 's|^exec \"\\(.*\\)/bin/java\" .*|\\1|p'" in _read(".github", "workflows", "desktop.yml")


@pytest.mark.skipif(not shutil.which("java"), reason="no JDK here")
def test_a_jdk_takes_the_flags():
    out = subprocess.run(["java", "-XX:+DisableAttachMechanism", "-XX:-CreateCoredumpOnCrash",
                          "-XX:ErrorFile=/dev/null", "-version"], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
