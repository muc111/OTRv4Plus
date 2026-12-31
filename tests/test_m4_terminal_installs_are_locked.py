# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M4 (2026-12-31): the terminal clients' Python modules are installed by hash.

Rust/build.sh pinned PySocks and slixmpp but left slixmpp's own dependencies
-- aiodns, pycares, cffi, pycparser, pyasn1, pyasn1-modules -- to resolve to
whatever PyPI held that day; the Termux set-up installed slixmpp, aiodns,
opuslib, PySocks and cryptography with no versions at all, so a phone set up
after 2026-11-28 got slixmpp 1.18.0, not the 1.17.0 the client is tested with
(docs/SECURITY_ISSUES.md M4). Both now install from client/
requirements-terminal.txt and requirements-voice.txt with --require-hashes.
"""
import os
import re

import otrv4plus_termux as termux

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD_SH = os.path.join(ROOT, "Rust", "build.sh")
LOCKS = {name: os.path.join(ROOT, "client", "requirements-%s.txt" % name)
         for name in ("terminal", "voice")}
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([^ \\]+)", re.M)



def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def test_every_entry_is_pinned_and_hashed():
    for path in LOCKS.values():
        entries = re.split(r"\n(?=[A-Za-z0-9])", _read(path).split("\n\n", 1)[-1].strip())
        entries = [e for e in entries if not e.startswith("#")]
        assert entries
        for entry in entries:
            assert PIN.match(entry), entry.splitlines()[0]
            assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), entry.splitlines()[0]


def test_the_chat_lock_holds_its_whole_dependency_closure():
    """Every runtime requirement of every locked package is itself locked
    (read from the installed metadata where the installed version is the
    locked one; pip --require-hashes would refuse the install otherwise)."""
    from importlib import metadata
    from packaging.requirements import Requirement

    pins = {_norm(n): v for n, v in PIN.findall(_read(LOCKS["terminal"]))}
    checked = 0
    for name, version in pins.items():
        try:
            if metadata.version(name) != version:
                continue
        except metadata.PackageNotFoundError:
            continue
        for spec in metadata.requires(name) or ():
            req = Requirement(spec)
            if req.marker is not None and not req.marker.evaluate({"extra": ""}):
                continue
            assert _norm(req.name) in pins, "%s needs %s, which is not locked" % (name, req.name)
        checked += 1
    assert checked >= 3, "too few locked packages installed here to check"


def test_build_sh_installs_the_modules_only_from_the_locks():
    text = _read(BUILD_SH)
    assert 'TERMINAL_LOCK="$RUST_DIR/../client/requirements-terminal.txt"' in text
    assert 'VOICE_LOCK="$RUST_DIR/../client/requirements-voice.txt"' in text
    # Built with the locked tools since M7 (--no-build-isolation).
    assert '--require-hashes --no-build-isolation -r "$TERMINAL_LOCK"' in text
    assert '--require-hashes --no-build-isolation -r "$VOICE_LOCK"' in text
    for line in text.splitlines():
        if re.search(r"-m pip install\b", line) and re.search(
                r"slixmpp|PySocks|opuslib|aiodns|pycares", line, re.I):
            assert re.search(r"--require-hashes (?:--[a-z-]+ )*-r", line), line.strip()


def test_build_sh_reinstalls_a_module_at_another_version():
    """Importable is not enough: on Termux the venv sees the system's
    packages, which an unpinned set-up may have filled with other versions."""
    text = _read(BUILD_SH)
    assert '|| ! locked_versions_installed "$TERMINAL_LOCK"' in text
    assert '|| ! locked_versions_installed "$VOICE_LOCK"' in text


def test_the_termux_set_up_installs_only_from_the_locks(monkeypatch):
    runs = []
    monkeypatch.setattr(termux, "_run", lambda argv, **kw: runs.append(argv))
    termux._pip_install(["slixmpp", "pysocks", "opuslib"])
    # One install per lock, after the build tools and cffi (M7).
    locks = [argv[argv.index("-r") + 1] for argv in runs]
    assert sorted(lk for lk in locks if lk in (LOCKS["terminal"], LOCKS["voice"])) == \
        sorted([LOCKS["terminal"], LOCKS["voice"]])
    for argv in runs:
        assert "--require-hashes" in argv
        assert argv[argv.index("-r") + 1].endswith(".txt")
        assert not [a for a in argv if re.search(r"slixmpp|pysocks|opuslib|aiodns", a)
                    and not a.endswith(".txt")]
    termux._pip_install(["aiodns"])
    assert runs[-1][runs[-1].index("-r") + 1] == LOCKS["terminal"]


def test_the_termux_set_up_counts_another_version_as_missing(monkeypatch):
    from importlib import metadata

    real = metadata.version
    monkeypatch.setattr(termux, "_PIP_REQUIREMENTS", (("json", "slixmpp"),))
    monkeypatch.setattr(metadata, "version",
                        lambda d: "1.18.0" if d == "slixmpp" else real(d))
    assert termux._pip_missing() == ["slixmpp"]
    monkeypatch.setattr(metadata, "version",
                        lambda d: "1.17.0" if d == "slixmpp" else real(d))
    assert termux._pip_missing() == []


def test_the_termux_set_up_no_longer_installs_cryptography():
    assert "cryptography" not in {d for _, d in termux._PIP_REQUIREMENTS}


def test_existing_termux_set_ups_run_once_more():
    """A new bootstrap version is how a phone set up before M4 gets the
    locked versions: its marker names the old one."""
    assert termux.BOOTSTRAP_VERSION >= 6
