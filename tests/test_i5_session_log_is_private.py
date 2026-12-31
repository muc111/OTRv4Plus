# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I5 (2026-12-30): the terminal client's --debug transcript is private.

It records who the user talked to and when -- message bodies are redacted
(INV-03) -- along with presence and the identity, trust, I2P and XMPP
diagnostics, and it was opened with the umask's modes: 0644 in a 0755 directory, readable by any
other user of the machine whose home directory they can enter -- the default
on Debian (docs/SECURITY_ISSUES.md I5).
"""
import os
import stat
import tempfile
import types

import pytest

xmpp = pytest.importorskip("otrv4plus_xmpp")
import otrv4plus_term as term                                           # noqa: E402


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def home(monkeypatch):
    # tempfile, not tmp_path: conftest stands in for the password database.
    directory = tempfile.mkdtemp()
    monkeypatch.setenv("HOME", directory)
    old = os.umask(0o022)
    yield directory
    os.umask(old)
    if term._SESSION_LOG_FH is not None:
        term._SESSION_LOG_FH.close()
        term._SESSION_LOG_FH = None


def _args(**kw):
    return types.SimpleNamespace(**{"debug": True, "no_log": False,
                                    "log_file": None, "keep_log": True, **kw})


def test_the_default_transcript_and_its_directory_are_private(home):
    xmpp._open_session_log(_args())
    logs = os.path.join(home, ".otrv4plus", "logs")
    (name,) = os.listdir(logs)
    assert _mode(os.path.join(logs, name)) == 0o600
    assert _mode(logs) == 0o700


def test_an_existing_logs_directory_is_closed_too(home):
    logs = os.path.join(home, ".otrv4plus", "logs")
    os.makedirs(logs, mode=0o755)
    os.chmod(logs, 0o755)
    xmpp._open_session_log(_args())
    assert _mode(logs) == 0o700


def test_a_chosen_log_file_is_made_private_and_its_directory_left_alone(home):
    where = tempfile.mkdtemp()
    os.chmod(where, 0o755)
    chosen = os.path.join(where, "mine.log")
    with open(chosen, "w") as fh:
        fh.write("earlier\n")
    os.chmod(chosen, 0o644)
    xmpp._open_session_log(_args(log_file=chosen))
    assert _mode(chosen) == 0o600
    assert _mode(where) == 0o755, "a directory the user chose is not ours to change"
    term._SESSION_LOG_FH.write("more\n")
    term._SESSION_LOG_FH.flush()
    with open(chosen) as fh:
        assert fh.read() == "earlier\nmore\n", "the log is appended to, not replaced"
