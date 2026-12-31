# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M7 step 3 (docs/SECURITY_ISSUES.md): Rust/build.sh builds every sdist the
terminal clients need with the tools client/requirements-build.txt pins, by
hash. To build an sdist -- or only to read its metadata -- pip makes an
environment of its own from the index: the newest setuptools,
setuptools-rust and setuptools-scm, unhashed, run on the user's machine."""
import os
import re
import subprocess

import otrv4plus_termux as termux

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_SH = os.path.join(ROOT, "Rust", "build.sh")
BUILD_LOCK = os.path.join(ROOT, "client", "requirements-build.txt")
TERMINAL_LOCK = os.path.join(ROOT, "client", "requirements-terminal.txt")
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==(\S+) \\$", re.M)


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _pip_calls():
    """(line number, command) of every pip install/wheel build.sh runs,
    continuation lines joined; advice strings are not commands."""
    calls = []
    for n, line in enumerate(_read(BUILD_SH).replace("\\\n", " ").splitlines(), 1):
        m = re.search(r'"\$PY" -m pip (install|wheel)\b.*', line)
        if m and not line.lstrip().startswith("#"):
            calls.append((n, m.group(0)))
    return calls


def test_the_build_lock_pins_every_tool_the_sdists_name():
    pins = {n.lower(): v for n, v in PIN.findall(_read(BUILD_LOCK))}
    # cffi: setuptools; pycares: setuptools, wheel (and cffi); opuslib:
    # setuptools; slixmpp: setuptools, setuptools-rust, setuptools-scm;
    # maturin: setuptools, setuptools-rust.
    for tool in ("setuptools", "setuptools-rust", "setuptools-scm", "wheel",
                 "vcs-versioning", "packaging", "semantic-version"):
        assert tool in pins, tool
    entries = re.split(r"\n(?=[A-Za-z])", _read(BUILD_LOCK).split("\n\n", 1)[-1].strip())
    for entry in entries:
        if entry.startswith("#"):
            continue
        assert len(re.findall(r"--hash=sha256:[0-9a-f]{64}", entry)) >= 2, entry.splitlines()[0]


def test_the_tools_go_in_first_by_hash_and_as_wheels():
    text = _read(BUILD_SH)
    assert 'BUILD_LOCK="$RUST_DIR/../client/requirements-build.txt"' in text
    tools = [c for _, c in _pip_calls() if '-r "$BUILD_LOCK"' in c]
    assert len(tools) == 1, tools
    assert '-m pip install --disable-pip-version-check -q --require-hashes --only-binary :all: -r "$BUILD_LOCK"' in tools[0]
    # Once per run: the guard makes later calls return at once.
    body = text[text.index("ensure_build_tools() {"):]
    body = body[:body.index("\n}\n")]
    assert body.splitlines()[1].strip() == '[ -z "$build_tools_ready" ] || return 0'
    assert "build_tools_ready=1" in body


def test_every_install_that_can_build_uses_the_locked_tools():
    """Every pip call but the build tools' own and the two that install a
    wheel this script built builds without isolation, after
    ensure_build_tools."""
    text = _read(BUILD_SH).replace("\\\n", " ")
    lines = text.splitlines()
    checked = 0
    for n, call in _pip_calls():
        if '-r "$BUILD_LOCK"' in call:
            continue
        if re.search(r'--no-deps --ignore-installed "(\$1|\$\{wheels\[0\]\})"', call) or \
                re.search(r'--no-index --no-deps --ignore-installed "\$1"', call):
            continue          # a wheel file this script built: nothing to build
        assert "--no-build-isolation" in call, "line %d: %s" % (n, call)
        assert "--require-hashes" in call, "line %d: %s" % (n, call)
        checked += 1
    assert checked == 5, checked   # cffi first, terminal, voice, maturin wheel, maturin install
    # ensure_build_tools runs before each of those installs.
    for marker in ('-r "$cffi_first"', '-r "$VOICE_LOCK"', '-r "$MATURIN_LOCK" 2>&1 | tee'):
        at = next(i for i, line in enumerate(lines) if marker in line and "-m pip" in line)
        before = "\n".join(lines[max(0, at - 12):at])
        assert "ensure_build_tools" in before, marker
    wheel_build = next(i for i, line in enumerate(lines) if line.strip() == "build_maturin_wheel")
    assert lines[wheel_build - 1].strip() == "ensure_build_tools"


def test_cffi_goes_in_before_the_rest_of_the_chat_lock():
    """pycares builds against cffi; where both come as source (Termux), cffi
    must be installed first. The awk line build.sh uses, run on the real lock:
    exactly cffi and pycparser, each with all its hashes."""
    text = _read(BUILD_SH)
    awk = re.search(r"awk '([^']+)' \"\$TERMINAL_LOCK\" > \"\$cffi_first\"", text).group(1)
    out = subprocess.run(["awk", awk, TERMINAL_LOCK], capture_output=True, text=True,
                         check=True).stdout
    assert sorted(n.lower() for n, _ in PIN.findall(out)) == ["cffi", "pycparser"]
    lock = _read(TERMINAL_LOCK)
    for name in ("cffi", "pycparser"):
        block = re.search(r"^%s==.*?(?=^\S|\Z)" % name, lock, re.M | re.S).group(0)
        assert block.strip() in out, name
    assert text.index('-r "$cffi_first"') < text.index('--no-build-isolation -r "$TERMINAL_LOCK"')


def _termux_runs(monkeypatch, distributions):
    """The Termux set-up's pip calls for [distributions]: argv, env, and the
    text of the file each -r names, read while it still exists."""
    runs = []

    def fake(argv, timeout=120, env=None, detach=False):
        lock = argv[argv.index("-r") + 1]
        runs.append((list(argv), env, _read(lock)))
        return 0, "", ""
    monkeypatch.setattr(termux, "_run", fake)
    termux._pip_install(distributions)
    return runs


def test_the_termux_set_up_puts_the_tools_in_a_private_directory_first(monkeypatch):
    """Not into Termux's own Python, whose packages may hold another
    setuptools: a --target directory for this set-up only."""
    runs = _termux_runs(monkeypatch, ["slixmpp", "opuslib"])
    argv, env, text = runs[0]
    assert argv[argv.index("-r") + 1] == os.path.realpath(BUILD_LOCK)
    assert "--require-hashes" in argv and argv[argv.index("--only-binary") + 1] == ":all:"
    assert "--break-system-packages" not in argv
    tools = argv[argv.index("--target") + 1]
    assert not os.path.exists(tools), "the tools are gone after the set-up"
    for argv, env, _ in runs[1:]:
        assert "--no-build-isolation" in argv and "--require-hashes" in argv, argv
        assert env["PYTHONPATH"] == tools


def test_the_termux_set_up_installs_cffi_before_the_chat_lock(monkeypatch):
    runs = _termux_runs(monkeypatch, ["slixmpp", "opuslib"])
    names = [os.path.basename(argv[argv.index("-r") + 1]) for argv, _, _ in runs]
    assert names == ["requirements-build.txt", "cffi-first.txt",
                     "requirements-terminal.txt", "requirements-voice.txt"]
    first = runs[1][2]
    assert sorted(n.lower() for n, _ in PIN.findall(first)) == ["cffi", "pycparser"]
    lock = _read(TERMINAL_LOCK)
    for name in ("cffi", "pycparser"):
        block = re.search(r"^%s==.*?(?=^\S|\Z)" % name, lock, re.M | re.S).group(0)
        assert block.strip() in first, name
    # Voice alone needs no cffi.
    runs = _termux_runs(monkeypatch, ["opuslib"])
    assert [os.path.basename(a[a.index("-r") + 1]) for a, _, _ in runs] == \
        ["requirements-build.txt", "requirements-voice.txt"]
