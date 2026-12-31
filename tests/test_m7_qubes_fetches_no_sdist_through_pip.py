# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""M7 step 2 (docs/SECURITY_ISSUES.md): the Qubes fetcher reads no sdist
through pip. To read one pip builds an environment of its own from the
index -- the newest setuptools, unhashed -- and runs it and the sdist's
setup.py, in the qube that has just cloned the source and before the lock
check. opuslib, published as source only, is fetched by its pinned URL; the
fetcher's own block is run here with a stand-in curl."""
import os
import re
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FETCH = os.path.join(ROOT, "qubes", "packaging", "fetch-sources.sh")
LOCKS = [os.path.join(ROOT, "qubes", "packaging", "lock-cp%s.sha256" % v) for v in ("312", "313")]


def _source():
    with open(FETCH, encoding="utf-8") as fh:
        return fh.read()


def _pip_downloads():
    """Each `pip download` command, continuation lines joined."""
    text = _source().replace("\\\n", " ")
    return [line for line in text.splitlines() if "pip download" in line]


def test_every_pip_download_takes_wheels_only():
    downloads = _pip_downloads()
    assert len(downloads) >= 2
    for line in downloads:
        assert "--only-binary=:all:" in line, line
        assert "--no-binary" not in line, line


def test_opuslib_comes_by_its_pinned_url_into_the_checked_directory():
    src = _source()
    pin = re.search(r'^OPUSLIB_PIN="opuslib==([0-9][^"]*)"$', src, re.M).group(1)
    url = re.search(r'^OPUSLIB_URL="(https://files\.pythonhosted\.org/packages/[0-9a-f/]+/'
                    r'opuslib-([0-9][^"/]*)\.tar\.gz)"$', src, re.M)
    assert url and url.group(2) == pin
    curl = re.search(r'^curl (.*) "\$OPUSLIB_URL"$', src, re.M).group(1)
    assert "--proto '=https' --tlsv1.2 -fsSLo" in curl
    assert '"$OUT/wheels/${OPUSLIB_URL##*/}"' in curl
    # The download comes before the lock check, which therefore covers it.
    assert src.index('"$OPUSLIB_URL"\n') < src.index('sha256sum --strict --check "$LOCK"')
    for lock in LOCKS:
        with open(lock, encoding="utf-8") as fh:
            assert re.search(r"^[0-9a-f]{64}  opuslib-%s\.tar\.gz$" % re.escape(pin), fh.read(), re.M)


def _run_block(pin=None, url=None):
    """The fetcher's opuslib block, run by sh with curl replaced by a
    function that records its arguments; optionally with another pin or URL."""
    src = _source()
    block = src[src.index('OPUSLIB_PIN="'):src.index('"$OPUSLIB_URL"\n') + len('"$OPUSLIB_URL"\n')]
    if pin:
        block = re.sub(r'^OPUSLIB_PIN="[^"]*"$', 'OPUSLIB_PIN="%s"' % pin, block, flags=re.M)
    if url:
        block = re.sub(r'^OPUSLIB_URL="[^"]*"$', 'OPUSLIB_URL="%s"' % url, block, flags=re.M)
    with tempfile.TemporaryDirectory() as tmp:
        script = os.path.join(tmp, "block.sh")
        record = os.path.join(tmp, "curl-args")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write('set -eu\nOUT="%s"\n' % tmp)
            fh.write('die() { echo "fetch-sources: $*" >&2; exit 1; }\n')
            fh.write('curl() { printf "%%s\\n" "$@" > "%s"; }\n' % record)
            fh.write(block)
        done = subprocess.run(["sh", script], capture_output=True, text=True, timeout=60)
        args = open(record).read().splitlines() if os.path.exists(record) else None
        return done.returncode, done.stderr, args, tmp


def test_the_block_downloads_the_pinned_file():
    status, err, args, tmp = _run_block()
    assert status == 0, err
    assert args[-1].startswith("https://files.pythonhosted.org/packages/")
    assert args[-2] == os.path.join(tmp, "wheels", "opuslib-3.0.1.tar.gz")


def test_a_pin_the_url_does_not_carry_is_refused_before_any_download():
    status, err, args, _ = _run_block(pin="opuslib==3.0.2")
    assert status == 1 and "is not the sdist of opuslib==3.0.2" in err
    assert args is None


def test_a_url_on_another_host_is_refused():
    status, err, args, _ = _run_block(
        url="https://example.invalid/packages/aa/bb/opuslib-3.0.1.tar.gz")
    assert status == 1 and args is None, err
    status, err, args, _ = _run_block(
        url="http://files.pythonhosted.org/packages/aa/bb/opuslib-3.0.1.tar.gz")
    assert status == 1 and args is None, err
