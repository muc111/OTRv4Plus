# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Rust/build.sh says what is missing before the long compile, and names
each system's package.

A clean Termux needed cmake: there is no Android wheel of pycares,
slixmpp's DNS library, and its build needs CMake (CI, 2026-12-25); build.sh
said "network?". A fresh Ubuntu needed python3-dev: the Rust tests link
libpython3.X.so, which only the development package has (openSUSE in CI,
2026-12-19), and the build failed at link time after the whole compile.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = pathlib.Path(ROOT, "Rust", "build.sh").read_text(encoding="utf-8")


@pytest.fixture
def tmp_path():
    # pytest's own tmp_path asks for the user name, which conftest stubs.
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d)


def _libpython_check():
    """The Python build.sh runs to look for libpython, as it is in the file."""
    m = re.search(r"^\"\$BASE_PY\" -c '(import os, sysconfig as s\n.*?)' \\\n", BUILD, re.S | re.M)
    assert m, "build.sh no longer checks for libpython"
    return m.group(1)


def _run(config):
    """Run that check with these sysconfig values in place of this Python's."""
    prelude = ("import sysconfig\n_real = sysconfig.get_config_var\n"
               "sysconfig.get_config_var = lambda k: %r.get(k, _real(k))\n" % config)
    return subprocess.run([sys.executable, "-c", prelude + _libpython_check()],
                          timeout=60).returncode


def test_a_shared_python_without_its_library_is_stopped(tmp_path):
    assert _run({"LIBDIR": str(tmp_path), "LDLIBRARY": "libpython3.99.so",
                 "Py_ENABLE_SHARED": 1}) == 1


def test_a_shared_python_with_its_library_passes(tmp_path):
    (tmp_path / "libpython3.99.so").write_bytes(b"")
    assert _run({"LIBDIR": str(tmp_path), "LDLIBRARY": "libpython3.99.so",
                 "Py_ENABLE_SHARED": 1}) == 0


def test_a_static_python_is_not_stopped(tmp_path):
    """pyenv builds Python static by default; its library is elsewhere."""
    assert _run({"LIBDIR": str(tmp_path), "LDLIBRARY": "libpython3.99.a",
                 "Py_ENABLE_SHARED": 0}) == 0


def test_it_is_checked_before_anything_is_built():
    assert BUILD.index("Py_ENABLE_SHARED") < BUILD.index('step "2/7 Project virtualenv')
    assert "Install: $PKG_HINT_PYDEV" in BUILD


def _hints(platform):
    start = BUILD.index('    info "platform: %s' % platform)
    return BUILD[start:BUILD.index("\nfi\n", start)]


def test_the_hints_name_each_systems_package():
    termux, other = _hints("Termux"), _hints("$(uname -s)")
    assert "pkg install cmake" in termux
    for pkg in ("python3-dev", "python3-devel", "base-devel"):
        assert pkg in other, pkg
    # pip's failure to install slixmpp is not put down to the network alone.
    fails = BUILD[BUILD.index("could not install PySocks and slixmpp"):]
    assert "$PKG_HINT_MODULES" in fails.split("\n")[0]
    assert "(network?)" not in fails.split("\n")[0]
    # The prerequisites line in the header is the README's Termux line.
    assert "#     Termux: pkg install python rust openssl clang git cmake" in BUILD
