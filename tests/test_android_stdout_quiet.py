# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""On a phone, a release build prints nothing to logcat (2026-12-30, I3).

Chaquopy sends Python's stdout to logcat, which `adb logcat` and any app
holding READ_LOGS can read, and the engine's terminal-client lines can name
peers and carry key fingerprints (the voice engine's call lines do). The
Android app calls `OtrApp.set_debug_logging(BuildConfig.DEBUG)` once at start;
from it, a release build's stdout keeps nothing, a debug build's is left as
it is, and the switch changes nothing off the phone: the desktop's engine
host quiets its own stdout at start (I10), and on Termux the terminal clients
print to their user. "The phone" is told apart by `sys.getandroidapilevel`, which the Python
in an APK has, and is simulated here.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "client"))

from android_bridge import app_calls, log_hygiene  # noqa: E402

SECRET_LINE = "[voice-bind] role=caller x448=0123456789ab peer bob@example.i2p"


@pytest.fixture
def phone(monkeypatch):
    monkeypatch.setattr(sys, "getandroidapilevel", lambda: 34, raising=False)
    monkeypatch.delenv("TERMUX_VERSION", raising=False)
    monkeypatch.delenv("OTRV4PLUS_HOST", raising=False)
    monkeypatch.setattr(app_calls, "_ORIGINAL_STDOUT", None)
    saved = sys.stdout
    yield
    sys.stdout = saved
    # A release build on the phone also installs the log hygiene (I10):
    # leave the test process's logging as it found it.
    log_hygiene.remove()


def _set_debug_logging(on):
    return app_calls.CallsMixin.set_debug_logging(None, on)


def test_a_release_build_on_the_phone_prints_nothing(phone, capsys):
    assert _set_debug_logging(False)
    print(SECRET_LINE)
    assert isinstance(sys.stdout, app_calls._Nowhere)
    sys.stdout = app_calls._ORIGINAL_STDOUT
    assert SECRET_LINE not in capsys.readouterr().out


def test_a_debug_build_keeps_stdout(phone, capsys):
    before = sys.stdout
    assert _set_debug_logging(True)
    assert sys.stdout is before
    print(SECRET_LINE)
    assert SECRET_LINE in capsys.readouterr().out


def test_turning_debug_on_again_puts_stdout_back(phone):
    before = sys.stdout
    _set_debug_logging(False)
    assert sys.stdout is not before
    _set_debug_logging(True)
    assert sys.stdout is before


def test_the_desktop_keeps_its_stdout(phone, monkeypatch):
    from android_bridge import android_audio
    monkeypatch.setenv(android_audio.HOST_ENV, "desktop")
    before = sys.stdout
    _set_debug_logging(False)
    assert sys.stdout is before


def test_termux_keeps_its_stdout(phone, monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118.1")
    before = sys.stdout
    _set_debug_logging(False)
    assert sys.stdout is before


def test_off_the_phone_nothing_changes(monkeypatch):
    monkeypatch.delattr(sys, "getandroidapilevel", raising=False)
    before = sys.stdout
    try:
        _set_debug_logging(False)
        assert sys.stdout is before
    finally:
        sys.stdout = before
