# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Every place that pins a Python dependency names the same version (2026-12-30).

The engine's Python dependencies are pinned in four places: the APK's lock
(android/app/python-lock.txt, by hash), the Qubes build's fetcher
(qubes/packaging/fetch-sources.sh) and the two locks it checks its downloads
against (lock-cp312.sha256, lock-cp313.sha256), and Rust/build.sh, which the
terminal clients and the desktop installer run.

They had drifted: fetch-sources.sh downloaded pyasn1 0.6.5, as the APK
ships, while both Qubes locks named pyasn1 0.6.4, so the Qubes build's
`sha256sum --strict --check` failed on a file that was never downloaded and
the offline build could not start. These hold them together: a version
named anywhere is the version named everywhere, each Qubes lock lists
exactly what the fetcher downloads, and a pure-Python wheel the Qubes locks
share with the APK has the hash the APK's lock pins.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APK_LOCK = os.path.join(ROOT, "android", "app", "python-lock.txt")
FETCH = os.path.join(ROOT, "qubes", "packaging", "fetch-sources.sh")
QUBES_LOCKS = [os.path.join(ROOT, "qubes", "packaging", "lock-cp%s.sha256" % v)
               for v in ("312", "313")]
BUILD_SH = os.path.join(ROOT, "Rust", "build.sh")
#: The terminal clients' hashed locks (M4, 2026-12-31): Rust/build.sh and the
#: Termux set-up install the clients' modules from these and nothing else.
TERMINAL_LOCKS = [os.path.join(ROOT, "client", f)
                  for f in ("requirements-terminal.txt", "requirements-voice.txt",
                            "requirements-build.txt")]
#: maturin, by hash, for Rust/build.sh (M5): its version is MATURIN_VERSION's.
MATURIN_LOCK = os.path.join(ROOT, "Rust", "requirements-maturin.txt")
#: The Python test job's own tools, by hash (M6), and the lint job's.
CI_LOCK = os.path.join(ROOT, "tests", "requirements-ci.txt")
LINT_LOCK = os.path.join(ROOT, "tests", "requirements-lint.txt")
#: The Python audit's own pip-audit, by hash (M6).
AUDIT_LOCK = os.path.join(ROOT, "tests", "requirements-audit.txt")
#: research.yml's OpenSSL verifier, by hash (M6).
RESEARCH_LOCK = os.path.join(ROOT, "research", "epochal-mldsa", "requirements.txt")
#: The workflows that build the APK's core and test the engine, at the
#: versions above (2026-12-30: maturin floated to the newest release, and
#: the suite installed the APK's packages unpinned).
WORKFLOW_PINS = [os.path.join(ROOT, ".github", "workflows", w) for w in ("android.yml", "python.yml")]
WORKFLOWS_DIR = os.path.join(ROOT, ".github", "workflows")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _norm(name):
    """PEP 503: case, and runs of -, _ and . , do not distinguish names."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _apk_pins(path=APK_LOCK):
    """name -> (version, [sha256, ...]) from a hashed pip lock: the APK's,
    or a terminal one."""
    pins = {}
    name = None
    for line in _read(path).splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==([0-9][^ \\]*)", line)
        if m:
            name = _norm(m.group(1))
            pins[name] = (m.group(2), [])
        for digest in re.findall(r"--hash=sha256:([0-9a-f]{64})", line):
            pins[name][1].append(digest)
    return pins


def _quoted_pins(path):
    """name -> version for every "name==version" a script passes to pip,
    and maturin's from a `MATURIN_VERSION="..."` line (Rust/build.sh)."""
    text = _read(path)
    pins = {_norm(n): v for n, v in re.findall(r'["\']([A-Za-z0-9_.-]+)==([0-9][^"\']*)["\']', text)}
    m = re.search(r'^MATURIN_VERSION="([0-9][^"]*)"', text, re.M)
    if m:
        pins["maturin"] = m.group(1)
    return pins


def _qubes_lock(path):
    """name -> (version, sha256) from a `sha256sum` lock of wheels and sdists."""
    entries = {}
    for line in _read(path).splitlines():
        m = re.match(r"^([0-9a-f]{64})  (\S+)$", line)
        if not m:
            continue
        digest, filename = m.groups()
        f = re.match(r"^([A-Za-z0-9_.]+?)-([0-9][^-]*?)(?:-|\.tar\.gz$)", filename)
        assert f, "unparseable lock entry %r in %s" % (filename, path)
        entries[_norm(f.group(1))] = (f.group(2), digest)
    return entries


def test_the_parses_found_the_pins():
    apk = _apk_pins()
    assert {"slixmpp", "pysocks", "pyasn1", "pyasn1-modules"} <= set(apk)
    assert all(len(h) >= 1 for _, h in apk.values())
    assert len(_quoted_pins(FETCH)) >= 5
    for lock in QUBES_LOCKS:
        assert len(_qubes_lock(lock)) >= 5, lock
    assert "maturin" in _quoted_pins(BUILD_SH)
    terminal = {}
    for lock in TERMINAL_LOCKS:
        terminal.update(_apk_pins(lock))
    assert {"slixmpp", "pysocks", "aiodns", "pycares", "cffi", "pycparser",
            "pyasn1", "pyasn1-modules", "opuslib"} <= set(terminal)
    assert all(len(h) >= 1 for _, h in terminal.values())


def test_a_version_named_anywhere_is_named_everywhere():
    named = {}
    sources = [("android/app/python-lock.txt", {n: v for n, (v, _) in _apk_pins().items()}),
               ("qubes/packaging/fetch-sources.sh", _quoted_pins(FETCH)),
               ("Rust/build.sh", _quoted_pins(BUILD_SH))]
    sources += [(os.path.relpath(p, ROOT), {n: v for n, (v, _) in _qubes_lock(p).items()})
                for p in QUBES_LOCKS]
    sources += [(os.path.relpath(p, ROOT), _quoted_pins(p)) for p in WORKFLOW_PINS]
    sources += [(os.path.relpath(p, ROOT), {n: v for n, (v, _) in _apk_pins(p).items()})
                for p in TERMINAL_LOCKS + [MATURIN_LOCK, CI_LOCK, LINT_LOCK, AUDIT_LOCK, RESEARCH_LOCK]]
    for where, pins in sources:
        for name, version in pins.items():
            named.setdefault(name, {})[where] = version
    drift = {n: w for n, w in named.items() if len(set(w.values())) > 1}
    assert not drift, "one package, different versions: %r" % drift


def test_each_qubes_lock_lists_exactly_what_the_fetcher_downloads():
    fetched = _quoted_pins(FETCH)
    for lock in QUBES_LOCKS:
        listed = {n: v for n, (v, _) in _qubes_lock(lock).items()}
        wanted = {n: v for n, v in fetched.items() if n in listed or n != "maturin"}
        assert listed == wanted, "%s: %r, fetcher: %r" % (os.path.basename(lock), listed, wanted)


def test_a_shared_pure_python_wheel_has_the_apks_hash():
    apk = _apk_pins()
    for lock in QUBES_LOCKS:
        for name, (version, digest) in _qubes_lock(lock).items():
            if name in apk and name != "slixmpp":       # slixmpp's wheels are per-ABI
                assert apk[name][0] == version
                assert digest in apk[name][1], "%s %s in %s" % (name, version, lock)


def test_no_workflow_installs_maturin_unpinned():
    """maturin builds the core the APK ships. An unpinned or ranged install
    runs whatever PyPI published that day, in the job that builds (and will
    sign) the APK; and since M5 an exact version is not enough either: a file
    added to that release later would be taken. Only the hashed lock."""
    loose = []
    for name in sorted(os.listdir(WORKFLOWS_DIR)):
        if not name.endswith((".yml", ".yaml")):
            continue
        for n, line in enumerate(_read(os.path.join(WORKFLOWS_DIR, name)).splitlines(), 1):
            if "pip install" in line and "maturin" in line:
                if not ("--require-hashes" in line and "requirements-maturin.txt" in line):
                    loose.append("%s:%d %s" % (name, n, line.strip()))
    assert not loose, "maturin installed other than by hash from the lock: %r" % loose


def test_the_workflows_pin_the_apks_packages_and_maturin():
    for path in WORKFLOW_PINS:
        assert "--require-hashes -r requirements-maturin.txt" in _read(path), path
    # python.yml: the APK's closure and the test tools, both by hash (M6).
    text = _read(WORKFLOW_PINS[1])
    assert "pip install --require-hashes -r client/requirements-terminal.txt" in text
    assert "-r tests/requirements-ci.txt" in text


def test_python_yml_fetches_nothing_unhashed():
    """Every pip install in python.yml -- the lint job's and the test job's
    -- either reads a hashed lock or installs a wheel the job built itself
    (M6)."""
    loose = []
    for n, line in enumerate(_read(WORKFLOW_PINS[1]).splitlines(), 1):
        if re.search(r"\bpip install\b", line) and not line.strip().startswith("#"):
            if "--require-hashes" in line or re.search(r"\.whl\b", line):
                continue
            loose.append("%d: %s" % (n, line.strip()))
    assert not loose, "unhashed pip installs in python.yml: %r" % loose
    text = _read(WORKFLOW_PINS[1])
    assert text.count("--require-hashes -r tests/requirements-lint.txt") == 2, "reuse and ruff"


def test_the_terminal_locks_list_every_hash_the_other_locks_pin():
    """The terminal locks list every file PyPI publishes for a version; the
    APK's and the Qubes locks pin some of the same files. Each of those must
    be there, hash for hash -- two locks read from PyPI at different times
    that disagree mean one of them was not."""
    terminal = {}
    for lock in TERMINAL_LOCKS:
        terminal.update(_apk_pins(lock))
    for name, (version, hashes) in _apk_pins().items():
        if name in terminal:
            assert terminal[name][0] == version
            assert set(hashes) <= set(terminal[name][1]), name
    for lock in QUBES_LOCKS:
        for name, (version, digest) in _qubes_lock(lock).items():
            assert terminal[name][0] == version, name
            assert digest in terminal[name][1], "%s %s in %s" % (name, version, lock)

