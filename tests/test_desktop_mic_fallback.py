# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""A desktop call whose echo canceller gives only silence moves to the
microphone itself -- never past a mute, never off a canceller that works.

Owner's desktop, group call of 2026-12-12: the call recorded through
module-echo-cancel's source and got 154 s of digital silence while the
microphone worked; the phones received every frame, all of them silent, and
the red "microphone sends only silence" notice was right but could do
nothing about it.

The fakes below are real programs: PulseCapture starts them as it starts
parec and pactl, so the pipes, the hand-over and the pactl parsing are the
code under test, not a mock of it.
"""
import os
import stat
import sys
import textwrap
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "client")):
    if p not in sys.path:
        sys.path.insert(0, p)

import otrv4plus_audio as A  # noqa: E402
import otrv4plus_groupcall as G  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes and shebangs")

PAREC = textwrap.dedent('''\
    #!{python}
    import os, struct, sys, time
    dev = ""
    for a in sys.argv[1:]:
        if a.startswith("--device="):
            dev = a.split("=", 1)[1]
    levels = dict(item.split("=", 1) for item in
                  os.environ.get("FAKE_LEVELS", "").split(";") if "=" in item)
    level = int(levels.get(dev, "0"))
    with open(os.environ["FAKE_LOG"], "a") as fh:
        fh.write("parec %s\\n" % (dev or "<default>"))
    block = struct.pack("<2h", level, -level) * 480
    out = sys.stdout.buffer
    try:
        while True:
            out.write(block)
            out.flush()
            time.sleep(0.005)
    except (BrokenPipeError, OSError):
        pass
''')

PACTL = textwrap.dedent('''\
    #!{python}
    import os, sys
    args = sys.argv[1:]
    log = os.environ["FAKE_LOG"]
    with open(log, "a") as fh:
        fh.write("pactl %s\\n" % " ".join(args))
    muted = set(filter(None, os.environ.get("FAKE_MUTED", "").split(";")))
    default = os.environ.get("FAKE_DEFAULT_SOURCE", "alsa_input.pci")
    loaded = log + ".loaded"
    ec = os.environ.get("FAKE_EC_PRESENT") == "1" or os.path.exists(loaded)
    if args[:3] == ["list", "short", "sources"]:
        print("0\\talsa_input.pci\\tmodule-alsa-card.c\\ts16le 2ch 48000Hz\\tRUNNING")
        print("1\\talsa_output.pci.monitor\\tmodule-alsa-card.c\\ts16le 2ch 48000Hz\\tIDLE")
        if ec:
            print("3\\techo-cancel-source\\tmodule-echo-cancel.c\\tfloat32le 1ch 32000Hz\\tIDLE")
    elif args[:3] == ["list", "short", "sinks"]:
        print("0\\talsa_output.pci\\tmodule-alsa-card.c\\ts16le 2ch 48000Hz\\tRUNNING")
        if ec:
            print("3\\techo-cancel-sink\\tmodule-echo-cancel.c\\tfloat32le 1ch 32000Hz\\tIDLE")
    elif args[:1] == ["load-module"]:
        open(loaded, "w").close()
        print("42")
    elif args[:1] == ["unload-module"]:
        if os.path.exists(loaded):
            os.remove(loaded)
    elif args[:1] == ["get-default-source"]:
        print(default)
    elif args[:1] == ["get-source-mute"]:
        name = default if args[1] == "@DEFAULT_SOURCE@" else args[1]
        print("Mute: %s" % ("yes" if name in muted else "no"))
    else:
        sys.exit(1)
''')

VOICE = 6000          # a voice: far above SPEECH_PEAK
ROOM = 200            # a quiet room through a plain microphone: below it


@pytest.fixture
def pulse(monkeypatch):
    """A fake parec and pactl on a private path, the canceller's shared
    state reset, and the wait shortened from 5 s. (A tempfile directory, not
    tmp_path: tests/conftest.py stubs `pwd`, which tmp_path asks for the
    user's name where no LOGNAME/USER is set.)"""
    import pathlib
    import shutil
    import tempfile
    tmp_path = pathlib.Path(tempfile.mkdtemp(prefix="otrv4plus-mic-"))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("parec", PAREC), ("pactl", PACTL)):
        path = bin_dir / name
        path.write_text(body.format(python=sys.executable))
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "calls.log"
    log.write_text("")
    for name in ("OTRV4PLUS_NO_AUTO_ECHO_CANCEL", "OTRV4PLUS_PULSE_SOURCE",
                 "OTRV4PLUS_PULSE_SINK", "OTRV4PLUS_AEC_METHOD",
                 "FAKE_MUTED", "FAKE_DEFAULT_SOURCE", "FAKE_EC_PRESENT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.setattr(A, "ECHO_CANCEL_SILENT_S", 0.3)
    monkeypatch.setitem(A._EC, "refs", 0)
    monkeypatch.setitem(A._EC, "index", None)

    class Pulse:
        which = staticmethod(lambda binary: str(bin_dir / binary))

        @staticmethod
        def levels(by_device):
            """How loud each source is: {name: peak}; "" is the default."""
            monkeypatch.setenv("FAKE_LEVELS", ";".join(
                "%s=%d" % item for item in by_device.items()))

        @staticmethod
        def calls():
            return log.read_text().splitlines()

    try:
        yield Pulse
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)
    assert A._EC["refs"] == 0, "a stream kept its reference on the canceller"


def _read(cap, seconds, until=None):
    """Read for [seconds] (or until [until]() holds); the frames' peaks."""
    peaks = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        frame = cap.read_frame()
        if frame is None:
            break
        peaks.append(A.frame_peak(frame))
        if until is not None and until():
            break
    return peaks


EC = "echo-cancel-source"
MIC = "alsa_input.pci"
DEFAULT = ""                          # parec with no --device


class TestASilentCanceller:

    def test_the_call_moves_to_the_microphone(self, pulse, monkeypatch):
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        pulse.levels({EC: 0, DEFAULT: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            assert cap.route == "echo_cancel_existing" and cap.echo_cancelled
            _read(cap, 5.0, until=lambda: cap.route != "echo_cancel_existing")
            assert cap.route == "plain_after_silent_echo_cancel"
            assert not cap.echo_cancelled
            after = _read(cap, 0.3)
            assert after and min(after) >= A.SPEECH_PEAK, "the microphone's voice"
            assert cap.diagnostics()["route"] == "plain_after_silent_echo_cancel"
            assert cap.ec_muted is False and cap.plain_muted is False
        finally:
            cap.stop()
        assert "parec echo-cancel-source" in pulse.calls()
        assert "parec <default>" in pulse.calls()

    def test_a_canceller_this_call_loaded_is_watched_too(self, pulse):
        pulse.levels({EC: 0, DEFAULT: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            assert cap.route == "echo_cancel_ours"
            _read(cap, 5.0, until=lambda: cap.route != "echo_cancel_ours")
            assert cap.route == "plain_after_silent_echo_cancel"
        finally:
            cap.stop()
        # The canceller it loaded is unloaded once the last stream is gone.
        assert any(line.startswith("pactl unload-module") for line in pulse.calls())

    def test_when_the_canceller_is_the_default_the_microphone_is_found(self, pulse, monkeypatch):
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        monkeypatch.setenv("FAKE_DEFAULT_SOURCE", "echo-cancel-source")
        pulse.levels({EC: 0, MIC: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            _read(cap, 5.0, until=lambda: cap.route != "echo_cancel_existing")
            assert cap.route == "plain_after_silent_echo_cancel"
            assert cap.device == "alsa_input.pci", "not the monitor, not the canceller"
        finally:
            cap.stop()


class TestNothingIsWorkedAround:

    def test_a_canceller_that_carries_a_voice_is_kept(self, pulse, monkeypatch):
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        pulse.levels({EC: VOICE, DEFAULT: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            _read(cap, 1.2)
            assert cap.route == "echo_cancel_existing" and cap.echo_cancelled
        finally:
            cap.stop()
        assert "parec <default>" not in pulse.calls(), "the microphone was never opened"

    def test_a_quiet_room_through_a_working_canceller_is_not_a_fault(self, pulse, monkeypatch):
        """Noise suppression can take a quiet room below the silence line;
        the plain microphone then has room noise, not a voice, and nothing
        moves."""
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        pulse.levels({EC: 3, DEFAULT: ROOM})
        cap = A.PulseCapture(which=pulse.which)
        try:
            _read(cap, 1.5)
            assert cap.route == "echo_cancel_existing"
        finally:
            cap.stop()

    def test_a_canceller_muted_in_the_system_stays_muted(self, pulse, monkeypatch):
        """The tray's mute is on the canceller when the session made it the
        default: the user's silence, not a fault."""
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        monkeypatch.setenv("FAKE_MUTED", "echo-cancel-source")
        pulse.levels({EC: 0, DEFAULT: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            _read(cap, 1.5)
            assert cap.route == "echo_cancel_existing"
            assert cap.ec_muted is True
        finally:
            cap.stop()
        assert "parec <default>" not in pulse.calls(), "a muted canceller is not bypassed"

    def test_a_muted_microphone_is_not_worked_around(self, pulse, monkeypatch):
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        monkeypatch.setenv("FAKE_MUTED", "alsa_input.pci")
        pulse.levels({EC: 0, DEFAULT: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            _read(cap, 1.5)
            assert cap.route == "echo_cancel_existing"
            assert cap.plain_muted is True
        finally:
            cap.stop()
        assert "parec <default>" not in pulse.calls()

    def test_a_device_the_user_named_is_left_alone(self, pulse, monkeypatch):
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        monkeypatch.setenv("OTRV4PLUS_PULSE_SOURCE", "echo-cancel-source")
        pulse.levels({EC: 0, DEFAULT: VOICE})
        cap = A.PulseCapture(which=pulse.which)
        try:
            _read(cap, 1.2)
            assert cap.route == "pinned" and cap.device == "echo-cancel-source"
        finally:
            cap.stop()
        assert "parec <default>" not in pulse.calls()

    def test_stopping_while_listening_leaves_no_parec(self, pulse, monkeypatch):
        monkeypatch.setenv("FAKE_EC_PRESENT", "1")
        pulse.levels({EC: 0, DEFAULT: ROOM})
        cap = A.PulseCapture(which=pulse.which)
        _read(cap, 3.0, until=lambda: cap._probe is not None)
        probe = cap._probe
        assert probe is not None, "the microphone is listened to"
        cap.stop()
        assert cap._proc.poll() is not None
        assert probe._proc.poll() is not None


class TestTheReport:

    def test_the_silence_line_and_wait_are_the_calls_own(self):
        assert A.SILENT_PEAK == G.MIC_SILENT_PEAK
        assert A.frame_peak(b"\x10\x00\xf0\xff") == G.frame_peak(b"\x10\x00\xf0\xff") == 16

    def test_the_group_call_report_says_where_the_microphone_came_from(self):
        import asyncio
        loop = asyncio.new_event_loop()
        try:
            m = G.GroupCallMedia(loop=loop, sam_host="127.0.0.1", sam_port=7656,
                                 printer=lambda *a: None)

            class Capture:
                name = "pulseaudio"

                def diagnostics(self):
                    return {"route": "plain_after_silent_echo_cancel",
                            "ec_muted": False, "plain_muted": None}

            m._capture = Capture()
            info = m.describe()
        finally:
            loop.close()
        assert info["mic_route"] == "plain_after_silent_echo_cancel"
        assert info["ec_muted"] == "no" and info["mic_muted"] == "-"

    def test_android_capture_adds_nothing(self):
        import asyncio
        loop = asyncio.new_event_loop()
        try:
            m = G.GroupCallMedia(loop=loop, sam_host="127.0.0.1", sam_port=7656,
                                 printer=lambda *a: None)

            class Capture:
                name = "aaudio"

                def diagnostics(self):
                    return {"backend": "aaudio"}

            m._capture = Capture()
            info = m.describe()
        finally:
            loop.close()
        assert "mic_route" not in info

    def test_pactl_answers_are_read(self):
        def which(binary):
            return "/usr/bin/" + binary

        assert A.source_muted("x", which, runner=lambda argv: "Mute: yes\n") is True
        assert A.source_muted("x", which, runner=lambda argv: "Mute: no\n") is False
        assert A.source_muted("x", which, runner=lambda argv: None) is None
        assert A.source_muted("x", lambda b: None) is None
        listing = ("1\talsa_output.pci.monitor\tx\n"
                   "3\techo-cancel-source\tx\n"
                   "0\talsa_input.usb\tx\n")

        def run(argv):
            if argv[1] == "get-default-source":
                return "echo-cancel-source\n"
            return listing
        assert A.plain_source(which, runner=run) == "alsa_input.usb"
        assert A.plain_source(which, runner=lambda argv: "alsa_input.pci\n") == ""

        def old_pulse(argv):
            if argv[1] == "get-default-source":
                return None
            if argv[1] == "info":
                return "Server Name: pulseaudio\nDefault Source: alsa_input.pci\n"
            return listing
        assert A.plain_source(which, runner=old_pulse) == ""
