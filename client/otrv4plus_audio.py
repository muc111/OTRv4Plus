"""Audio capture and playback for OTRv4+ voice, without PulseAudio.

WHY THIS IS AAUDIO AND NOT android.media.AudioRecord
=====================================================

The brief asks for `android.media.AudioRecord` behind a Python -> Rust ->
AudioRecord FFI boundary.  That cannot be built in this repository, and the
reason is structural rather than a matter of effort:

  * `android.media.AudioRecord` is a **Java** class.  Reaching it requires a
    JNI attachment to a live ART/Dalvik VM.
  * Termux runs a plain Linux userland.  The process holding this code is
    CPython, started from a shell.  There is no JVM in it and Termux ships
    none.  `AttachCurrentThread` has nothing to attach to.
  * Repository inspection confirms there is no Java anywhere: otrv4_core is
    `crate-type = ["cdylib"]`, a PyO3 extension module.  No JNI, no
    AndroidManifest.xml, no Gradle.
  * Getting a JVM would mean shipping a companion Android APK with a
    foreground service and an IPC channel — a second build system, which the
    brief explicitly rules out.

So the requested call graph is not implementable here.  Writing something
that claimed to be it would be fiction.

What IS implementable gives the brief everything it actually asks for:

**AAudio** (`libaaudio.so`), the NDK **C** audio API added in Android 8.0.
It is Android's audio framework — the same AudioFlinger path that
`AudioRecord` sits on top of — exposed as plain C symbols.  No JVM, no JNI,
no Java.  A Termux process dlopens it directly.  It gives real-time
streaming PCM with no intermediate files, and it satisfies every constraint
in the brief:

    no PulseAudio, no module-sles-source, no module-sles-sink, no ALSA,
    no /dev/snd, no D-Bus, no systemd, no root, no audio files.

The mapping from the requested API to what is actually used:

    AudioRecord                  -> AAudioStream, DIRECTION_INPUT
    AudioTrack                   -> AAudioStream, DIRECTION_OUTPUT
    AudioSource.VOICE_COMMUNICATION -> AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION
    AudioFormat.ENCODING_PCM_16BIT  -> AAUDIO_FORMAT_PCM_I16
    getMinBufferSize()           -> AAudioStream_getBufferCapacityInFrames()
    getState() == STATE_INITIALIZED -> openStream() returning AAUDIO_OK
    ERROR_DEAD_OBJECT            -> AAUDIO_ERROR_DISCONNECTED (-899)

Every semantic requirement in the brief maps onto something real.


WHAT THIS CANNOT TELL YOU FROM HERE
===================================

Your device reports OpenSL ES error 12 for BOTH module-sles-source and
module-sles-sink.  12 is `SL_RESULT_FEATURE_UNSUPPORTED`.  Sink failing as
well as source matters: a pure permission problem would break capture and
leave playback working, so the OpenSL ES path is likely failing at engine or
device-capability level rather than at RECORD_AUDIO.

AAudio is a different code path and is worth trying.  But there is a
possibility I cannot resolve without your hardware:

    `termux-microphone-record` working proves the **Termux:API app** holds
    RECORD_AUDIO.  It does NOT prove the **Termux app** does.  Code in this
    process runs under Termux's UID and inherits Termux's permissions, not
    Termux:API's.  If Termux itself lacks RECORD_AUDIO, AAudio input will
    fail here exactly as OpenSL ES did, because the limit is the package
    manifest and no native API can route around it.

That is why `probe()` exists.  Run it on the device and it will say which
backend actually works, and — if AAudio input fails — distinguish a
permission refusal from a device-capability refusal.  I have not tested any
of this on Android; nothing below should be believed until probe() has run.

If AAudio input does turn out to be blocked by Termux's manifest, the only
remaining route to the microphone is the Termux:API app, and that is
file-based (MediaRecorder, AAC/AMR in a container). It cannot carry a live
call: containers need seekable output, MediaRecorder buffers on the order of
hundreds of milliseconds, and the brief rules out file recording as
transport. `probe()` reports this rather than pretending otherwise.


FORMAT
======

The voice pipeline is fixed at PCM signed 16-bit, mono, 24 kHz,
little-endian, in 60 ms frames (1440 samples, 2880 bytes).  AAudio is asked
for exactly that.  When the device refuses and grants another rate — 48 kHz
is the common case — the stream is resampled here so the pipeline above
always sees the canonical format.  The negotiated values are reported by
diagnostics() rather than hidden.
"""

from __future__ import annotations

import ctypes
import math
import os
import struct
import threading
import time

# Canonical pipeline format.  These mirror otrv4plus_voice and are asserted
# against it by the test suite so the two cannot drift apart.
#
# 24 kHz (rc.61; was 16 kHz). Opus then codes "super-wideband" speech, up to
# 12 kHz of audio instead of 8 -- the sibilants and air that make a voice
# sound present rather than telephone-like -- at the SAME bitrate and packet
# size, and with no added delay (delay comes from FRAME_MS and buffering,
# not the rate). NOT wire format: an Opus packet decodes at any rate, so a
# peer still at 16 kHz plays ours (band-limited to 8 kHz) and we play
# theirs. OTRV4PLUS_SAMPLE_RATE=16000 goes back, for a device that misbehaves.
_RATE_RAW = os.environ.get("OTRV4PLUS_SAMPLE_RATE", "").strip()
SAMPLE_RATE = (int(_RATE_RAW) if _RATE_RAW in ("16000", "24000", "48000")
               else 24000)
CHANNELS = 1
SAMPLE_WIDTH = 2                      # PCM_16BIT
def _env_choice(name: str, default: int, allowed) -> int:
    """Read an integer restricted to a fixed set, else the default."""
    raw = os.environ.get(name, "").strip()
    if raw.isdigit() and int(raw) in allowed:
        return int(raw)
    return default


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    """Read an integer clamped to [lo, hi], else the default."""
    raw = os.environ.get(name, "").strip()
    try:
        return max(lo, min(hi, int(raw)))
    except (TypeError, ValueError):
        return default


# Frame duration. THE one place it is defined -- otrv4plus_voice derives its
# geometry from here rather than redeclaring it.
#
# 60 ms by default: a third fewer packets per second than 40 ms, and packet
# RATE is what I2P charges for, since a media packet and its datagram header
# occupy one ~1 KB tunnel message at any of these durations. It costs 20 ms
# of accumulation delay against 40 ms, and 40 ms against 20 ms.
#
# Which is actually best on a given path is an empirical question and the
# answer is not knowable from here -- it depends on that path's burst
# behaviour. OTRV4PLUS_OPUS_FRAME_MS exists so it can be measured rather than
# argued about. libopus accepts 2.5/5/10/20/40/60; below 10 ms the packet
# rate makes constant-rate shaping pointless over I2P.
#
# WIRE FORMAT: both peers must use the same value.
FRAME_MS = _env_choice("OTRV4PLUS_OPUS_FRAME_MS", 60, (10, 20, 40, 60))
FRAME_SAMPLES = SAMPLE_RATE * FRAME_MS // 1000        # 1440 at 24 kHz

#: Align playback writes to the device's burst.  On by default because the
#: alternative is measured: a device with framesPerBurst=1920 at 16 kHz took a
#: p50 of 95-100 ms to accept a 960-frame write, playout ran at 9.3 fps against
#: a 16.7 fps stream, and the jitter buffer shed 32% of received audio.  Set to
#: 0 to write frame-at-a-time again, which is the only way to reproduce that.
ALIGN_WRITES = _env_flag("OTRV4PLUS_AAUDIO_ALIGN_WRITES", True)

#: Playback buffer size, in device bursts.  Two is the documented floor for a
#: blocking writer -- below it a write cannot get ahead of the device however
#: well aligned it is.  More costs device-side latency.
OUTPUT_BURSTS = _env_int("OTRV4PLUS_AAUDIO_OUTPUT_BURSTS", 2, 2, 8)

#: Requested playback capacity, in frames of ours.
#:
#: This is NOT free headroom, which is what it was first assumed to be.  On the
#: handset this was measured on, the device derives its burst from the capacity
#: it grants -- framesPerBurst came back as exactly half of it, twice:
#:
#:     requested 3840 (4 frames)  ->  capacity 3840, burst 1920 (120 ms)
#:     requested 7680 (8 frames)  ->  capacity 7680, burst 3840 (240 ms)
#:
#: So asking for more made the transfer unit bigger, and with it the amount of
#: audio that has to be accumulated before a write.  Raising this from 4 to 8
#: doubled the alignment quantum and left playout at 13.0 fps against 16.7.
#:
#: 2 asks for the smallest useful capacity, in the expectation that the burst
#: comes back at 960 frames -- exactly one packet -- at which point no
#: alignment is needed at all and each write simply paces at one frame.  A
#: device with a larger minimum will clamp this upward and is no worse off than
#: before.  Sweep it (2, 4, 8) and read `burst` from the `[voice] playout:`
#: line if this device behaves differently.
OUTPUT_CAPACITY_FRAMES = _env_int("OTRV4PLUS_AAUDIO_OUTPUT_CAPACITY", 2, 2, 32)


def alignment_frames(frames_per_burst: int, device_frames_per_packet: int = None,
                     enabled: bool = None) -> int:
    """How many DEVICE frames to accumulate per write, or 0 to write as we go.

    A device whose transfer unit is larger than our packet makes every write
    wait on a burst boundary. Rounding UP to a whole number of our packets
    matters as much as aligning at all: a unit that is not a packet multiple
    would split a packet and strand the remainder indefinitely.

    Everything here is in DEVICE frames, including the packet size, because
    `framesPerBurst` is. Comparing a device burst against `FRAME_SAMPLES` --
    our count, at our 16 kHz -- is only correct when the device runs at 16 kHz
    too, and silently wrong when it does not: on a 48 kHz device a 1920-frame
    burst is 40 ms, comfortably under our 60 ms packet and needing no
    alignment at all, yet it compares as larger than 960 and would align to
    two thirds of a packet.
    """
    if enabled is None:
        enabled = ALIGN_WRITES
    burst = int(frames_per_burst or 0)
    packet = int(device_frames_per_packet or FRAME_SAMPLES)
    if not enabled or packet <= 0 or burst <= packet:
        return 0
    return -(-burst // packet) * packet
FRAME_BYTES = FRAME_SAMPLES * CHANNELS * SAMPLE_WIDTH  # 1920


# ---------------------------------------------------------------------------
# Structured errors
# ---------------------------------------------------------------------------

class AudioError(RuntimeError):
    """An audio backend failure with a stable machine-readable code."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(detail and "%s: %s" % (code, detail) or code)


MICROPHONE_PERMISSION_DENIED = "MICROPHONE_PERMISSION_DENIED"
AUDIO_RECORD_INITIALIZATION_FAILED = "AUDIO_RECORD_INITIALIZATION_FAILED"
AUDIO_FORMAT_UNAVAILABLE = "AUDIO_FORMAT_UNAVAILABLE"
AUDIO_BACKEND_UNAVAILABLE = "AUDIO_BACKEND_UNAVAILABLE"
AUDIO_DEVICE_DISCONNECTED = "AUDIO_DEVICE_DISCONNECTED"
AUDIO_PLAYBACK_INITIALIZATION_FAILED = "AUDIO_PLAYBACK_INITIALIZATION_FAILED"


# ---------------------------------------------------------------------------
# Resampling
# ---------------------------------------------------------------------------

try:                                   # removed in Python 3.13
    import warnings as _warnings
    with _warnings.catch_warnings():
        # Deprecated since 3.11 and gone in 3.13. The fallback below covers
        # 3.13+; until then ratecv is the better resampler, so the warning is
        # suppressed rather than the module avoided.
        _warnings.simplefilter("ignore", DeprecationWarning)
        import audioop as _audioop
except Exception:                      # pragma: no cover - version dependent
    _audioop = None


class Resampler:
    """Rate conversion to the canonical 16 kHz mono stream.

    Uses stdlib `audioop.ratecv` where available: it is C, it carries filter
    state across calls so block boundaries do not click, and it is already on
    every Termux Python before 3.13.

    The fallback matters because audioop was removed in 3.13.  For an integer
    decimation such as 48000 -> 16000 it averages each group of N input
    samples before dropping them, which is a length-N box FIR and enough
    anti-aliasing for 16 kHz speech.  For non-integer ratios it interpolates
    linearly.  Neither is hi-fi; both are honest about being adequate for
    voice and nothing more.
    """

    def __init__(self, in_rate: int, out_rate: int = SAMPLE_RATE,
                 channels: int = 1):
        self.in_rate = int(in_rate)
        self.out_rate = int(out_rate)
        self.channels = int(channels)
        self._state = None
        self._carry = b""
        self.needed = (self.in_rate != self.out_rate or self.channels != CHANNELS)

    def process(self, pcm: bytes) -> bytes:
        if not self.needed:
            return pcm
        if self.channels > 1:
            pcm = self._downmix(pcm, self.channels)
        if self.in_rate == self.out_rate:
            return pcm
        if _audioop is not None:
            converted, self._state = _audioop.ratecv(
                pcm, SAMPLE_WIDTH, 1, self.in_rate, self.out_rate, self._state)
            return converted
        return self._pure_python(pcm)

    @staticmethod
    def _downmix(pcm: bytes, channels: int) -> bytes:
        """Average interleaved channels down to mono."""
        n = len(pcm) // (SAMPLE_WIDTH * channels)
        if n == 0:
            return b""
        samples = struct.unpack("<%dh" % (n * channels), pcm[:n * channels * 2])
        out = [sum(samples[i * channels:(i + 1) * channels]) // channels
               for i in range(n)]
        return struct.pack("<%dh" % n, *out)

    def _pure_python(self, pcm: bytes) -> bytes:
        data = self._carry + pcm
        self._carry = b""
        n = len(data) // SAMPLE_WIDTH
        if n == 0:
            return b""
        samples = struct.unpack("<%dh" % n, data[:n * SAMPLE_WIDTH])

        if self.in_rate % self.out_rate == 0:
            step = self.in_rate // self.out_rate
            usable = (n // step) * step
            self._carry = data[usable * SAMPLE_WIDTH:]
            out = [sum(samples[i:i + step]) // step
                   for i in range(0, usable, step)]
        else:
            ratio = self.out_rate / float(self.in_rate)
            count = int(n * ratio)
            out = []
            for i in range(count):
                pos = i / ratio
                lo = int(pos)
                hi = min(lo + 1, n - 1)
                frac = pos - lo
                out.append(int(samples[lo] * (1.0 - frac) + samples[hi] * frac))
        if not out:
            return b""
        return struct.pack("<%dh" % len(out),
                           *[max(-32768, min(32767, v)) for v in out])


# ---------------------------------------------------------------------------
# AAudio bindings
# ---------------------------------------------------------------------------

AAUDIO_OK = 0
AAUDIO_DIRECTION_OUTPUT = 0
AAUDIO_DIRECTION_INPUT = 1
AAUDIO_FORMAT_PCM_I16 = 1
AAUDIO_SHARING_MODE_SHARED = 1
AAUDIO_PERFORMANCE_MODE_LOW_LATENCY = 12
AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION = 7
AAUDIO_INPUT_PRESET_GENERIC = 1

#: Readable names for the diagnostic report, so a log says whether the
#: platform echo canceller was actually engaged rather than leaving it to be
#: inferred. GENERIC means the VOICE_COMMUNICATION open failed and the stream
#: fell back without AEC/AGC/NS -- the first thing to check for echo.
_INPUT_PRESET_NAMES = {AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION: "voice_communication",
                       AAUDIO_INPUT_PRESET_GENERIC: "generic"}

# Output attributes.  Android 9+ (API 28); absent setters are skipped.
#
# The capture stream asks for AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION, which
# switches on the platform echo canceller, AGC and noise suppression. An echo
# canceller needs a REFERENCE: the signal being played, so it can subtract it
# from what the microphone hears. Android pairs that reference with the voice
# communication output stream.
#
# The playback stream used to declare no usage at all, so it defaulted to
# AAUDIO_USAGE_MEDIA and the AEC had no reference to work from. Two things
# follow, and both were observed on a live call:
#
#   * the call goes half duplex. With no reference the platform cannot tell
#     the far end's speech coming out of the speaker from the near end's
#     speech going into the microphone, so the suppressor gates the
#     microphone whenever the speaker is active. One party talks, then the
#     other -- never both.
#   * playback lands on the media volume stream rather than the call one, so
#     it is quiet and follows the wrong volume keys.
#
# Declaring VOICE_COMMUNICATION makes this stream the AEC reference and puts
# it on the call stream, which is what a phone call is.
AAUDIO_USAGE_MEDIA = 1
AAUDIO_USAGE_VOICE_COMMUNICATION = 2
AAUDIO_CONTENT_TYPE_SPEECH = 3

#: Readable names for the diagnostic report. MEDIA on the playback stream
#: means it is NOT the echo canceller's reference, so echo is expected: the
#: canceller has nothing to subtract.
_USAGE_NAMES = {AAUDIO_USAGE_VOICE_COMMUNICATION: "voice_communication",
                AAUDIO_USAGE_MEDIA: "media"}
AAUDIO_STREAM_STATE_STARTED = 5

AAUDIO_ERROR_DISCONNECTED = -899       # the AAudio analogue of ERROR_DEAD_OBJECT
AAUDIO_ERROR_INVALID_STATE = -895
AAUDIO_ERROR_UNIMPLEMENTED = -890
AAUDIO_ERROR_UNAVAILABLE = -889
AAUDIO_ERROR_NO_MEMORY = -887
AAUDIO_ERROR_TIMEOUT = -885
AAUDIO_ERROR_INVALID_FORMAT = -883
AAUDIO_ERROR_NO_SERVICE = -881
AAUDIO_ERROR_INVALID_RATE = -880

# AAudio has no distinct "permission denied".  A capture stream refused
# because the package lacks RECORD_AUDIO surfaces as one of these, so they
# are classified as a permission problem and the user is told to check the
# manifest rather than the format.
_PERMISSION_LIKE = (AAUDIO_ERROR_UNAVAILABLE, AAUDIO_ERROR_NO_SERVICE,
                    AAUDIO_ERROR_INVALID_STATE)
_FORMAT_LIKE = (AAUDIO_ERROR_INVALID_FORMAT, AAUDIO_ERROR_INVALID_RATE)

_LIB = None
_LIB_ERROR = None


def _load_aaudio():
    """dlopen libaaudio.so once.  Returns the handle or None."""
    global _LIB, _LIB_ERROR
    if _LIB is not None or _LIB_ERROR is not None:
        return _LIB
    for name in ("libaaudio.so", "/system/lib64/libaaudio.so",
                 "/system/lib/libaaudio.so"):
        try:
            lib = ctypes.CDLL(name)
        except OSError as exc:
            _LIB_ERROR = str(exc)
            continue
        if not hasattr(lib, "AAudio_createStreamBuilder"):
            _LIB_ERROR = "%s has no AAudio_createStreamBuilder" % name
            continue
        _bind(lib)
        _LIB, _LIB_ERROR = lib, None
        return _LIB
    if _LIB_ERROR is None:
        _LIB_ERROR = "libaaudio.so not found (Android 8.0+ required)"
    return None


def _bind(lib) -> None:
    """Declare argtypes/restypes.

    Not optional on 64-bit: without restype ctypes assumes int and truncates
    returned pointers to 32 bits, which produces a stream handle that appears
    valid and segfaults on first use.
    """
    p = ctypes.c_void_p
    i32 = ctypes.c_int32
    i64 = ctypes.c_int64

    lib.AAudio_createStreamBuilder.argtypes = [ctypes.POINTER(p)]
    lib.AAudio_createStreamBuilder.restype = i32
    for fn, arg in (("setDeviceId", i32), ("setSampleRate", i32),
                    ("setChannelCount", i32), ("setFormat", i32),
                    ("setDirection", i32), ("setSharingMode", i32),
                    ("setPerformanceMode", i32), ("setBufferCapacityInFrames", i32)):
        f = getattr(lib, "AAudioStreamBuilder_" + fn, None)
        if f is not None:
            f.argtypes = [p, arg]
            f.restype = None
    for fn in ("setInputPreset", "setUsage", "setContentType"):
        f = getattr(lib, "AAudioStreamBuilder_" + fn, None)
        if f is not None:              # Android 9+
            f.argtypes = [p, i32]
            f.restype = None
    lib.AAudioStreamBuilder_openStream.argtypes = [p, ctypes.POINTER(p)]
    lib.AAudioStreamBuilder_openStream.restype = i32
    lib.AAudioStreamBuilder_delete.argtypes = [p]
    lib.AAudioStreamBuilder_delete.restype = i32

    lib.AAudioStream_requestStart.argtypes = [p]
    lib.AAudioStream_requestStart.restype = i32
    lib.AAudioStream_requestStop.argtypes = [p]
    lib.AAudioStream_requestStop.restype = i32
    lib.AAudioStream_close.argtypes = [p]
    lib.AAudioStream_close.restype = i32
    lib.AAudioStream_read.argtypes = [p, ctypes.c_void_p, i32, i64]
    lib.AAudioStream_read.restype = i32
    lib.AAudioStream_write.argtypes = [p, ctypes.c_void_p, i32, i64]
    lib.AAudioStream_write.restype = i32
    # Buffer SIZE is a runtime setter, unlike capacity which is a builder
    # call.  It has to be: the right size is a multiple of framesPerBurst,
    # and framesPerBurst is only knowable after the stream opens.
    f = getattr(lib, "AAudioStream_setBufferSizeInFrames", None)
    if f is not None:
        f.argtypes = [p, i32]
        f.restype = i32

    for fn in ("getSampleRate", "getChannelCount", "getFormat", "getState",
               "getBufferCapacityInFrames", "getFramesPerBurst",
               "getBufferSizeInFrames", "getPerformanceMode"):
        f = getattr(lib, "AAudioStream_" + fn, None)
        if f is not None:
            f.argtypes = [p]
            f.restype = i32
    f = getattr(lib, "AAudio_convertResultToText", None)
    if f is not None:
        f.argtypes = [i32]
        f.restype = ctypes.c_char_p


def _result_text(code: int) -> str:
    lib = _LIB
    fn = getattr(lib, "AAudio_convertResultToText", None) if lib else None
    if fn is not None:
        try:
            raw = fn(ctypes.c_int32(code))
            if raw:
                return raw.decode("ascii", "replace")
        except Exception:
            pass
    return "AAUDIO_ERROR_%d" % code


def aaudio_available() -> bool:
    return _load_aaudio() is not None


# ---------------------------------------------------------------------------
# Stream interface
# ---------------------------------------------------------------------------

class AudioStream:
    """One direction of one backend.

    read_frame / write_frame move exactly FRAME_BYTES of canonical-format PCM.
    Everything above this class — codec, AEAD, ratchet, transport — is
    unchanged by which backend is underneath.
    """

    name = "abstract"
    direction = "none"

    def read_frame(self, timeout_ms: int = 200):
        raise NotImplementedError

    #: Split of the last write_frame call, in seconds.  `convert` is the
    #: pure-Python resample/upmix; `device` is the blocking handoff to the
    #: audio device.  Measured separately because they fail for opposite
    #: reasons and the fix for one is not the fix for the other: a slow
    #: convert is CPU we are spending, a slow device write is the device
    #: refusing to take audio any faster than it plays it.
    last_convert_s = 0.0
    last_device_s = 0.0

    def write_frame(self, pcm) -> bool:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError

    def diagnostics(self) -> dict:
        return {"backend": self.name, "direction": self.direction}


class AAudioStreamBase(AudioStream):
    """Shared open/close for an AAudio input or output stream."""

    name = "aaudio"

    def __init__(self, direction: int, input_preset=None, usage=None,
                 content_type=None, capacity_frames=None):
        lib = _load_aaudio()
        if lib is None:
            raise AudioError(AUDIO_BACKEND_UNAVAILABLE, _LIB_ERROR or "no libaaudio")
        self._lib = lib
        self._stream = None
        self._closed = False
        self._lock = threading.Lock()
        #: Held for every native read/write and for the close. AAudio forbids
        #: AAudioStream_close while another thread is inside read or write on
        #: the same stream: it frees the stream under them. Device report
        #: (2026-10-15): the app crashed on hanging up a group call -- the
        #: speaker thread was mid-write when the hang-up closed the stream.
        self._io = threading.Lock()
        self._is_input = (direction == AAUDIO_DIRECTION_INPUT)
        self.disconnected = False

        builder = ctypes.c_void_p()
        rc = lib.AAudio_createStreamBuilder(ctypes.byref(builder))
        if rc != AAUDIO_OK or not builder.value:
            raise AudioError(AUDIO_RECORD_INITIALIZATION_FAILED,
                             "createStreamBuilder: %s" % _result_text(rc))
        try:
            lib.AAudioStreamBuilder_setDirection(builder, direction)
            lib.AAudioStreamBuilder_setSampleRate(builder, SAMPLE_RATE)
            lib.AAudioStreamBuilder_setChannelCount(builder, CHANNELS)
            lib.AAudioStreamBuilder_setFormat(builder, AAUDIO_FORMAT_PCM_I16)
            lib.AAudioStreamBuilder_setSharingMode(
                builder, AAUDIO_SHARING_MODE_SHARED)
            lib.AAudioStreamBuilder_setPerformanceMode(
                builder, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY)
            # Capacity is a ceiling, not a latency: what the stream actually
            # runs at is the buffer SIZE, set after opening once framesPerBurst
            # is known.  Asking for headroom here costs nothing and stops the
            # device granting exactly two bursts, which leaves a blocking
            # writer no room to get ahead.
            lib.AAudioStreamBuilder_setBufferCapacityInFrames(
                builder, int(capacity_frames or FRAME_SAMPLES * 4))
            for name, value in (("setInputPreset", input_preset),
                                ("setUsage", usage),
                                ("setContentType", content_type)):
                if value is None:
                    continue
                setter = getattr(lib, "AAudioStreamBuilder_" + name, None)
                if setter is not None and callable(setter):
                    # Advisory on Android 9+, absent before it. A device that
                    # ignores the hint still opens the stream, so this is
                    # never worth failing over.
                    setter(builder, value)

            stream = ctypes.c_void_p()
            rc = lib.AAudioStreamBuilder_openStream(builder,
                                                    ctypes.byref(stream))
            if rc != AAUDIO_OK or not stream.value:
                raise self._classify_open_failure(rc)
            self._stream = stream
        finally:
            lib.AAudioStreamBuilder_delete(builder)

        self.device_rate = self._get("getSampleRate", SAMPLE_RATE)
        self.device_channels = self._get("getChannelCount", CHANNELS)
        self.device_format = self._get("getFormat", AAUDIO_FORMAT_PCM_I16)
        self.buffer_capacity = self._get("getBufferCapacityInFrames", 0)
        self.frames_per_burst = self._get("getFramesPerBurst", 0)
        self.buffer_size = self._get("getBufferSizeInFrames", 0)

        if self.device_format != AAUDIO_FORMAT_PCM_I16:
            self._close_locked()
            raise AudioError(
                AUDIO_FORMAT_UNAVAILABLE,
                "device granted format %d, not PCM_I16" % self.device_format)

        rc = lib.AAudioStream_requestStart(self._stream)
        if rc != AAUDIO_OK:
            self._close_locked()
            raise self._classify_open_failure(rc)

    def _classify_open_failure(self, rc: int) -> AudioError:
        """Map an AAudio result onto the brief's structured error codes."""
        text = _result_text(rc)
        if self._is_input and rc in _PERMISSION_LIKE:
            return AudioError(
                MICROPHONE_PERMISSION_DENIED,
                "AAudio refused a capture stream (%s). The Termux app itself "
                "must hold android.permission.RECORD_AUDIO — Termux:API "
                "holding it is not enough, because this process runs under "
                "Termux's UID." % text)
        if rc in _FORMAT_LIKE:
            return AudioError(
                AUDIO_FORMAT_UNAVAILABLE,
                "device rejected %d Hz mono PCM_I16 (%s)" % (SAMPLE_RATE, text))
        code = (AUDIO_RECORD_INITIALIZATION_FAILED if self._is_input
                else AUDIO_PLAYBACK_INITIALIZATION_FAILED)
        return AudioError(code, text)

    def _get(self, fn_name: str, default: int) -> int:
        fn = getattr(self._lib, "AAudioStream_" + fn_name, None)
        if fn is None or self._stream is None:
            return default
        try:
            value = fn(self._stream)
            return value if value > 0 else default
        except Exception:
            return default

    def _close_locked(self) -> None:
        if self._stream is not None:
            try:
                self._lib.AAudioStream_requestStop(self._stream)
            except Exception:
                pass
            try:
                self._lib.AAudioStream_close(self._stream)
            except Exception:
                pass
            self._stream = None

    def _io_call(self, fn, *args):
        """One native read/write, never concurrent with the close. None when
        the stream is closed (or closing): the caller treats it as nothing."""
        with self._io_lock():
            if self._closed or self._stream is None:
                return None
            return fn(self._stream, *args)

    def _io_lock(self):
        # Created in __init__; made here for a stream built without it.
        io = self.__dict__.get("_io")
        if io is None:
            io = self.__dict__.setdefault("_io", threading.Lock())
        return io

    def stop(self) -> None:
        """Release the device.  Idempotent — teardown may run twice.

        requestStop first (thread-safe, and it makes a blocked read or write
        return), then the close only once no read or write is in flight."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            stream = self._stream
        if stream is not None:
            try:
                self._lib.AAudioStream_requestStop(stream)
            except Exception:
                pass
        with self._io_lock():
            self._close_locked()

    def diagnostics(self) -> dict:
        return {
            "backend": "aaudio",
            "direction": "input" if self._is_input else "output",
            "requested_rate": SAMPLE_RATE,
            "device_rate": getattr(self, "device_rate", None),
            "requested_channels": CHANNELS,
            "device_channels": getattr(self, "device_channels", None),
            "encoding": "PCM_16BIT",
            # Echo-cancellation provenance: the capture preset (input) and the
            # playback usage (output). Named so a report says plainly whether
            # the platform AEC was engaged -- a capture that fell back to
            # `generic`, or a playback left on `media`, means no echo canceller.
            "input_preset": _INPUT_PRESET_NAMES.get(getattr(self, "input_preset", None)),
            "usage": _USAGE_NAMES.get(getattr(self, "usage", None)),
            "buffer_capacity_frames": getattr(self, "buffer_capacity", None),
            "buffer_size_frames": getattr(self, "buffer_size", None),
            "frames_per_burst": getattr(self, "frames_per_burst", None),
            "write_align_frames": getattr(self, "_align_frames", 0),
            "state": self._get("getState", -1),
            "resampling": getattr(self, "device_rate", SAMPLE_RATE) != SAMPLE_RATE,
            "disconnected": self.disconnected,
            "closed": self._closed,
        }


# ---------------------------------------------------------------------------
# Gain
# ---------------------------------------------------------------------------

try:                                   # removed in Python 3.13 (PEP 594)
    import audioop as _audioop
except Exception:                      # pragma: no cover - version dependent
    _audioop = None

#: Full scale for PCM_16BIT.
PCM_FULL_SCALE = 32767

#: Ceiling the limiter holds output below, about -1 dBFS. Leaving headroom
#: rather than running to full scale keeps the resampler and the codec from
#: clipping on intersample peaks that a sample-domain check cannot see.
GAIN_CEILING = 29200

#: What automatic gain aims a speech peak at, about -6 dBFS. Loud enough to
#: use the codec's range, quiet enough that a sudden louder talker has
#: somewhere to go before the limiter has to work.
GAIN_TARGET_PEAK = 16384

#: Ceiling on automatic boost, 18 dB. Past this the noise floor comes up as
#: fast as the speech does and the result is louder but no clearer.
GAIN_MAX_AUTO = 8.0


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if value != value or value < lo or value > hi:   # NaN or out of range
        return default
    return value


def dbfs(level: int) -> str:
    """Format a linear PCM level as dBFS, for logs."""
    if level <= 0:
        return "-inf dBFS"
    return "%.0f dBFS" % (20.0 * math.log10(min(level, PCM_FULL_SCALE)
                                           / float(PCM_FULL_SCALE)))


#: Compressor block size. 10 ms is short enough to catch a syllable's attack
#: and long enough that six audioop calls cover a 60 ms frame.
COMP_BLOCK_MS = 10

#: Below this the signal is treated as room noise and makeup gain is withheld.
#: Without it, +12 dB of makeup lands on the silence between words and the
#: call hisses.
COMP_GATE_DBFS = -55.0

#: Compression starts here and rises at COMP_RATIO:1 above it.
COMP_THRESHOLD_DBFS = -30.0
COMP_RATIO = 4.0

#: Makeup gain, applied after compression. Compression alone only makes a
#: signal quieter and more even; makeup is where the loudness comes from.
#:
#: None means derive it from the curve: -threshold * (1 - 1/ratio) is the
#: gain that leaves a full-scale input at full scale, so everything below it
#: is lifted and the top is left where it was. Picking a number by hand
#: instead is how the first attempt ended up 12 dB short, pushing peaks into
#: the limiter, which then pulled whole frames down and made the compressed
#: path 2.6 dB QUIETER than plain gain.
COMP_MAKEUP_DB = None

#: Per-block smoothing. Attack fast enough not to let a syllable through
#: uncompressed, release slow enough not to pump between words.
COMP_ATTACK = 0.45
COMP_RELEASE = 0.06


#: Speech clarity filtering, ahead of the compressor.
#:
#: Two problems the compressor cannot solve on its own:
#:
#: 1. Everything below ~120 Hz -- handling noise, desk thump, breath, mains
#:    hum -- carries no speech but does carry level. The compressor sees it as
#:    signal and turns the whole frame down for it, so rumble literally makes
#:    speech quieter. Removing it hands that headroom back.
#: 2. Consonants live at 2-4 kHz and are what makes speech intelligible rather
#:    than merely audible. Vowels dominate the energy, so a compressor set for
#:    loudness flattens exactly the band that carries meaning.
#:
#: A high-pass and a presence peak fix both, and they raise INTELLIGIBILITY
#: without raising peak level -- which matters here because the output already
#: peaks near -3 dBFS and has no room to get louder.
SPEECH_HPF_HZ = _env_float("OTRV4PLUS_SPEECH_HPF_HZ", 120.0, 0.0, 400.0)
SPEECH_PRESENCE_HZ = _env_float("OTRV4PLUS_SPEECH_PRESENCE_HZ", 2600.0, 800.0, 6000.0)
SPEECH_PRESENCE_DB = _env_float("OTRV4PLUS_SPEECH_PRESENCE_DB", 5.0, 0.0, 12.0)
SPEECH_PRESENCE_Q = _env_float("OTRV4PLUS_SPEECH_PRESENCE_Q", 0.9, 0.3, 4.0)


class Biquad:
    """One RBJ-cookbook biquad section, transposed direct form II.

    Transposed DF-II because it needs two state words rather than four and is
    the better-behaved form in fixed precision. State is per instance, so a
    stage must not be shared between the capture and playback chains.
    """

    __slots__ = ("b0", "b1", "b2", "a1", "a2", "_z1", "_z2")

    def __init__(self, b0, b1, b2, a0, a1, a2):
        self.b0 = b0 / a0
        self.b1 = b1 / a0
        self.b2 = b2 / a0
        self.a1 = a1 / a0
        self.a2 = a2 / a0
        self._z1 = 0.0
        self._z2 = 0.0

    @classmethod
    def highpass(cls, hz, rate, q=0.707):
        w0 = 2.0 * math.pi * hz / rate
        cw, alpha = math.cos(w0), math.sin(w0) / (2.0 * q)
        return cls((1.0 + cw) / 2.0, -(1.0 + cw), (1.0 + cw) / 2.0,
                   1.0 + alpha, -2.0 * cw, 1.0 - alpha)

    @classmethod
    def peaking(cls, hz, rate, gain_db, q=0.9):
        a = 10.0 ** (gain_db / 40.0)
        w0 = 2.0 * math.pi * hz / rate
        cw, alpha = math.cos(w0), math.sin(w0) / (2.0 * q)
        return cls(1.0 + alpha * a, -2.0 * cw, 1.0 - alpha * a,
                   1.0 + alpha / a, -2.0 * cw, 1.0 - alpha / a)


class SpeechClarity:
    """High-pass plus presence lift, for intelligibility rather than level.

    Runs BEFORE the compressor deliberately. After it, the presence boost
    would be squashed by the same gain reduction it triggered; before it, the
    compressor sees a signal whose level is speech rather than rumble and
    spends its range on the part that carries meaning.
    """

    def __init__(self, rate=None, hpf_hz=None, presence_hz=None,
                 presence_db=None, presence_q=None, enabled=True):
        rate = int(rate or SAMPLE_RATE)
        hpf = SPEECH_HPF_HZ if hpf_hz is None else float(hpf_hz)
        p_hz = SPEECH_PRESENCE_HZ if presence_hz is None else float(presence_hz)
        p_db = SPEECH_PRESENCE_DB if presence_db is None else float(presence_db)
        p_q = SPEECH_PRESENCE_Q if presence_q is None else float(presence_q)
        self.enabled = bool(enabled)
        self.rate = rate
        self.hpf_hz = hpf
        self.presence_hz = p_hz
        self.presence_db = p_db
        self._sections = []
        if hpf > 0.0:
            self._sections.append(Biquad.highpass(hpf, rate))
        if p_db > 0.0 and 0.0 < p_hz < rate / 2.0:
            self._sections.append(Biquad.peaking(p_hz, rate, p_db, p_q))
        # Make room for the lift instead of clipping into it -- but only as
        # much room as the frame in hand actually needs.
        #
        # A presence peak adds up to p_db at its centre, so a frame already
        # near full scale there clips, and this runs BEFORE the limiter, so
        # that clipping is distortion nothing downstream can undo. Attenuating
        # by the full boost on every frame does prevent it, and costs: the
        # compressor recovers only (1 - 1/ratio) of what is taken away, so a
        # flat 5 dB gave back 3.75 and the measured speech gain fell from
        # +2.1 dB to +0.8.
        #
        # Real speech peaks nowhere near full scale, so almost no frame needs
        # any of it. The headroom is computed per frame from the actual peak
        # and smoothed, so quiet speech keeps the whole lift and only a hot
        # frame gives some back.
        self._boost = 10.0 ** (p_db / 20.0) if p_db > 0.0 else 1.0
        self._headroom = 1.0

    def process(self, pcm):
        if not self.enabled or not self._sections or not pcm:
            return pcm
        n = len(pcm) // SAMPLE_WIDTH
        if n == 0:
            return pcm
        raw = bytes(pcm)[:n * SAMPLE_WIDTH]
        samples = list(struct.unpack("<%dh" % n, raw))

        if self._boost > 1.0:
            peak = 0
            if _audioop is not None:
                try:
                    peak = _audioop.max(raw, SAMPLE_WIDTH)
                except Exception:
                    peak = 0
            if not peak:
                peak = max((abs(v) for v in samples), default=0)
            # Worst case the peak lands exactly on the presence centre.
            want = 1.0 if peak * self._boost <= PCM_FULL_SCALE else \
                PCM_FULL_SCALE / float(peak * self._boost)
            # Down fast, back up slowly: an abrupt change of a few dB between
            # frames is audible as a click, and coming back up is never urgent.
            if want < self._headroom:
                self._headroom = want
            else:
                self._headroom = min(want, self._headroom * 1.05)
            if self._headroom < 0.999:
                h = self._headroom
                samples = [v * h for v in samples]

        for sec in self._sections:
            b0, b1, b2 = sec.b0, sec.b1, sec.b2
            a1, a2 = sec.a1, sec.a2
            z1, z2 = sec._z1, sec._z2
            for i in range(n):
                x = samples[i]
                y = b0 * x + z1
                z1 = b1 * x - a1 * y + z2
                z2 = b2 * x - a2 * y
                samples[i] = y
            sec._z1, sec._z2 = z1, z2
        out = []
        for v in samples:
            iv = int(v)
            if iv > 32767:
                iv = 32767
            elif iv < -32768:
                iv = -32768
            out.append(iv)
        return bytearray(struct.pack("<%dh" % n, *out))


def make_speech_clarity() -> SpeechClarity:
    """Playback speech filtering, on by default.

    Local and reversible: OTRV4PLUS_SPEECH_CLARITY=0 turns it off, and the
    three shaping parameters are individually tunable. Nothing about it
    touches the wire.
    """
    return SpeechClarity(enabled=_env_flag("OTRV4PLUS_SPEECH_CLARITY", True))


class Compressor:
    """Dynamic range compression for speech, ahead of the gain stage.

    Gain and a limiter cannot make a call loud. Speech has a crest factor of
    12-18 dB, so normalising the PEAK to just under full scale still leaves
    the RMS -- which is what the ear reports as loudness -- around -20 dBFS.
    A live call showed exactly that: playback peaking at 24422 of 32767,
    2.5 dB from full scale, and still described as barely audible. There was
    no headroom left to turn up, because the problem was never the peaks.

    Reducing the crest factor is the only thing that helps. Compressing at
    4:1 above -30 dBFS and applying 12 dB of makeup typically buys 6-10 dB of
    RMS at the same peak level, which is the difference between a call you
    strain at and one you do not. It is what every telephone in the world
    does to the voice channel.

    Operates on 10 ms blocks with a smoothed gain: per-frame gain at 60 ms is
    coarse enough to pump audibly, and per-sample is not worth the CPU on a
    phone. A gate withholds makeup below COMP_GATE_DBFS so the quiet between
    words does not come up as hiss.

    The limiter in GainStage still runs after this and is still what
    guarantees the output cannot clip.
    """

    def __init__(self, threshold_dbfs=COMP_THRESHOLD_DBFS, ratio=COMP_RATIO,
                 makeup_db=COMP_MAKEUP_DB, gate_dbfs=COMP_GATE_DBFS,
                 block_ms=COMP_BLOCK_MS, enabled=True):
        self.threshold = float(threshold_dbfs)
        self.ratio = max(1.0, float(ratio))
        if makeup_db is None:
            makeup_db = -self.threshold * (1.0 - 1.0 / self.ratio)
        self.makeup_db = float(makeup_db)
        self.gate = float(gate_dbfs)
        self.block = max(1, int(SAMPLE_RATE * block_ms // 1000)) * SAMPLE_WIDTH
        self.enabled = bool(enabled)
        self._gain_db = 0.0
        self.blocks = 0
        self.gated_blocks = 0

    def _block_gain_db(self, peak: int) -> float:
        """Gain for one block, driven by its PEAK.

        An RMS detector does not work here. Makeup gain raises the peak along
        with everything else, the limiter downstream then pulls the whole
        frame back, and the net effect measured +0.7 dB -- the compressor was
        paying CPU to accomplish nothing.

        Driving from the peak is what actually compresses the loud-to-quiet
        spread: a syllable peaking at -8 dBFS is pulled down 16 dB while a
        quiet passage at -40 gets the full makeup, so a 32 dB spread becomes
        8 dB. The quiet parts coming UP is where the loudness is; the loud
        parts were never the problem.
        """
        if peak <= 0:
            return 0.0
        level = 20.0 * math.log10(min(peak, PCM_FULL_SCALE)
                                  / float(PCM_FULL_SCALE))
        if level < self.gate:
            self.gated_blocks += 1
            return 0.0                      # leave noise where it is
        if level > self.threshold:
            target = self.threshold + (level - self.threshold) / self.ratio
        else:
            target = level
        return (target - level) + self.makeup_db

    def process(self, pcm) -> bytearray:
        if not self.enabled or not pcm:
            return bytearray(pcm or b"")
        out = bytearray()
        for start in range(0, len(pcm), self.block):
            chunk = bytes(pcm[start:start + self.block])
            if not chunk:
                continue
            self.blocks += 1
            wanted = self._block_gain_db(GainStage._peak(chunk))
            # Attack when the required gain falls (signal got louder),
            # release when it rises. Asymmetric on purpose: catching a loud
            # syllable late is a click, recovering after one too fast pumps.
            coeff = COMP_ATTACK if wanted < self._gain_db else COMP_RELEASE
            self._gain_db += (wanted - self._gain_db) * coeff
            factor = 10.0 ** (self._gain_db / 20.0)
            out += GainStage._scale(chunk, factor)
        return out

    def summary(self) -> str:
        return ("comp %+.1fdB gated=%d/%d"
                % (self._gain_db, self.gated_blocks, self.blocks))


def make_speaker_compressor() -> Compressor:
    """Playback compression, on by default.

    Applied on playback rather than capture so it fixes what this device
    hears regardless of what the peer is running.

    NOTE on ``OTRV4PLUS_SPEAKER_MAKEUP_DB``: it REPLACES the automatic makeup,
    it does not add to it. Left unset the compressor computes its own from the
    threshold and ratio, which at the shipped -30 dBFS and 4:1 comes to
    22.5 dB. So setting a plausible-looking 12 makes a call QUIETER, not
    louder -- measured at +0.9 dB of output RMS against +7.4 dB for the
    default. Anything below the automatic value turns the compressor down.
    """
    raw = os.environ.get("OTRV4PLUS_SPEAKER_MAKEUP_DB", "").strip()
    makeup = _env_float("OTRV4PLUS_SPEAKER_MAKEUP_DB", 0.0, 0.0, 30.0) \
        if raw else None
    return Compressor(
        makeup_db=makeup,
        enabled=_env_flag("OTRV4PLUS_SPEAKER_COMPRESSOR", True))


def make_mic_compressor() -> Compressor:
    """Capture compression, off by default.

    The capture path already has automatic gain; compressing at both ends of
    a call is what makes voice sound over-processed and pumpy.
    """
    raw = os.environ.get("OTRV4PLUS_MIC_MAKEUP_DB", "").strip()
    makeup = _env_float("OTRV4PLUS_MIC_MAKEUP_DB", 0.0, 0.0, 30.0) \
        if raw else None
    return Compressor(
        makeup_db=makeup,
        enabled=_env_flag("OTRV4PLUS_MIC_COMPRESSOR", False))


class GainStage:
    """Level control for one PCM_16BIT mono stream.

    Two devices on the same call measured 4090 and 31226 for the same
    microphone self-test -- a 17 dB difference in what the hardware hands
    back for the same speech. Opus encodes what it is given, so on the quiet
    device the far end hears a quiet, thin call no matter what the codec is
    doing. The platform AGC is already requested through the
    VOICE_COMMUNICATION input preset and evidently did not deliver, so this
    is applied on top.

    Fixed gain, then optional automatic gain, then a limiter -- in that
    order, and the limiter is not optional. A plain multiply would clip: at
    4x a -18 dBFS peak lands at -6, but any louder passage lands past full
    scale and hard clipping is far more destructive to intelligibility than
    the quietness it was meant to fix. Here the frame's own peak sets a
    ceiling on the gain actually applied, so output cannot clip regardless of
    how the gain is configured.

    Automatic gain rises slowly and falls quickly. The reverse pumps: a door
    slam drops the gain, and a slow recovery leaves the following speech
    inaudible for a second.
    """

    #: Per-frame multiplicative limits on automatic gain movement. Up is
    #: gentle so a pause does not audibly hunt; down is immediate enough that
    #: the limiter rarely has to intervene twice.
    _AUTO_RISE = 1.06
    _AUTO_FALL = 0.80

    def __init__(self, gain=1.0, auto=False, name="gain",
                 target_peak=GAIN_TARGET_PEAK, max_auto=GAIN_MAX_AUTO):
        self.name = name
        self.gain = float(gain)
        self.auto = bool(auto)
        self.target_peak = int(target_peak)
        self.max_auto = float(max_auto)
        self._auto_gain = 1.0
        # Peak HELD across the reporting window, not the last frame's value.
        # The device self-test holds its peak over two seconds; this reported
        # whatever single 60 ms frame happened to coincide with the stats
        # line, so it read 0 through most of a call and was not comparable
        # with the self-test it was being compared against.
        self.peak_in = 0
        self.peak_out = 0
        self._hold_in = 0
        self._hold_out = 0
        # RMS matters more than peak for how loud something sounds. Speech
        # has a crest factor of 12-18 dB, so a signal can peak near full
        # scale and still be quiet to listen to -- which is exactly the case
        # this instrumentation failed to show.
        self.rms_in = 0
        self.rms_out = 0
        self._rms_in_acc = 0.0
        self._rms_out_acc = 0.0
        self._rms_n = 0
        self.limited_frames = 0
        self.frames = 0

    # -- primitives -------------------------------------------------------

    @staticmethod
    def _peak(pcm) -> int:
        if not pcm:
            return 0
        if _audioop is not None:
            return _audioop.max(bytes(pcm), SAMPLE_WIDTH)
        n = len(pcm) // SAMPLE_WIDTH
        if n == 0:
            return 0
        worst = 0
        for sample in struct.unpack("<%dh" % n, bytes(pcm[:n * SAMPLE_WIDTH])):
            if sample < 0:
                sample = -sample
            if sample > worst:
                worst = sample
        return worst

    @staticmethod
    def _rms(pcm) -> int:
        if not pcm:
            return 0
        if _audioop is not None:
            return _audioop.rms(bytes(pcm), SAMPLE_WIDTH)
        n = len(pcm) // SAMPLE_WIDTH
        if n == 0:
            return 0
        total = 0
        for sample in struct.unpack("<%dh" % n, bytes(pcm[:n * SAMPLE_WIDTH])):
            total += sample * sample
        return int((total / n) ** 0.5)

    @staticmethod
    def _scale(pcm, factor: float) -> bytearray:
        if _audioop is not None:
            # audioop.mul saturates rather than wrapping, so it is a correct
            # backstop even though the limiter means it should never engage.
            return bytearray(_audioop.mul(bytes(pcm), SAMPLE_WIDTH, factor))
        n = len(pcm) // SAMPLE_WIDTH
        if n == 0:
            return bytearray()
        samples = struct.unpack("<%dh" % n, bytes(pcm[:n * SAMPLE_WIDTH]))
        out = []
        for sample in samples:
            scaled = int(sample * factor)
            if scaled > PCM_FULL_SCALE:
                scaled = PCM_FULL_SCALE
            elif scaled < -PCM_FULL_SCALE - 1:
                scaled = -PCM_FULL_SCALE - 1
            out.append(scaled)
        return bytearray(struct.pack("<%dh" % len(out), *out))

    # -- main -------------------------------------------------------------

    def process(self, pcm) -> bytearray:
        """Apply gain to one frame.  Returns a new buffer; never clips."""
        if not pcm:
            return bytearray(pcm or b"")

        peak = self._peak(pcm)
        self._hold_in = max(self._hold_in, peak)
        self._rms_in_acc += self._rms(pcm)
        self._rms_n += 1
        self.frames += 1

        applied = self.gain

        if self.auto and peak > 0:
            desired = self.target_peak / float(peak)
            if desired < 1.0:
                desired = 1.0            # only ever boost; never duck speech
            elif desired > self.max_auto:
                desired = self.max_auto
            if desired < self._auto_gain:
                self._auto_gain = max(desired, self._auto_gain * self._AUTO_FALL)
            else:
                self._auto_gain = min(desired, self._auto_gain * self._AUTO_RISE)
            applied *= self._auto_gain

        # The limiter. Whatever the configuration asked for, this frame's own
        # peak decides what can actually be applied.
        if peak > 0 and peak * applied > GAIN_CEILING:
            # One LSB of headroom: both scaling paths round to nearest, so
            # targeting the ceiling exactly can land one count above it. The
            # ceiling is a guarantee, and a guarantee that holds to within a
            # rounding error is not one.
            applied = (GAIN_CEILING - 1.0) / float(peak)
            self.limited_frames += 1

        if abs(applied - 1.0) < 1e-3:
            out = bytearray(pcm)
        else:
            out = self._scale(pcm, applied)
        self._hold_out = max(self._hold_out, self._peak(out))
        self._rms_out_acc += self._rms(out)
        return out

    def sample(self) -> None:
        """Latch the held measurements and start a new window.

        Called once per reporting interval. Without it the peak hold would
        run for the whole call and the first loud moment would mask every
        quiet stretch after it.
        """
        self.peak_in = self._hold_in
        self.peak_out = self._hold_out
        n = max(1, self._rms_n)
        self.rms_in = int(self._rms_in_acc / n)
        self.rms_out = int(self._rms_out_acc / n)
        self._hold_in = 0
        self._hold_out = 0
        self._rms_in_acc = 0.0
        self._rms_out_acc = 0.0
        self._rms_n = 0

    def summary(self) -> str:
        """Levels for the window just closed.  Call sample() first."""
        return ("%s peak %d->%d rms %d->%d (%s) fixed=%.2f auto=%.2f lim=%d/%d"
                % (self.name, self.peak_in, self.peak_out,
                   self.rms_in, self.rms_out, dbfs(self.rms_out),
                   self.gain, self._auto_gain,
                   self.limited_frames, self.frames))


def make_mic_gain() -> GainStage:
    """Capture gain.  Automatic by default: device levels vary by 17 dB."""
    return GainStage(gain=_env_float("OTRV4PLUS_MIC_GAIN", 1.0, 0.1, 16.0),
                     auto=_env_flag("OTRV4PLUS_MIC_AGC", True),
                     name="mic")


def make_speaker_gain() -> GainStage:
    """Playback gain.  Fixed by default -- the far end's level is already
    normalised by its own capture stage, so a second automatic stage here
    would chase the first."""
    # Unity by default. The compressor ahead of this carries the loudness,
    # and stacking a fixed 2x on top of it only drives the limiter, which
    # then attenuates the whole frame -- including the quiet blocks the
    # compressor had just lifted.
    return GainStage(gain=_env_float("OTRV4PLUS_SPEAKER_GAIN", 1.0, 0.1, 16.0),
                     auto=_env_flag("OTRV4PLUS_SPEAKER_AGC", False),
                     name="speaker")


class AAudioCapture(AAudioStreamBase):
    """Microphone capture.  Replaces parec.

    VOICE_COMMUNICATION is preferred for the platform echo canceller and AGC;
    GENERIC is the fallback when the preset is unsupported (Android 8, where
    setInputPreset does not exist).
    """

    direction = "input"

    def __init__(self):
        self.input_preset = AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION
        try:
            super().__init__(AAUDIO_DIRECTION_INPUT,
                             AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION)
        except AudioError as exc:
            # Retry with GENERIC only where the preset could plausibly be the
            # cause.  A permission refusal and a format refusal are both
            # about something else, and reopening the device to fail the same
            # way twice just holds the microphone longer and doubles the log.
            if exc.code in (MICROPHONE_PERMISSION_DENIED,
                            AUDIO_FORMAT_UNAVAILABLE):
                raise
            self.input_preset = AAUDIO_INPUT_PRESET_GENERIC
            super().__init__(AAUDIO_DIRECTION_INPUT,
                             AAUDIO_INPUT_PRESET_GENERIC)
        self._resampler = Resampler(self.device_rate, SAMPLE_RATE,
                                    self.device_channels)
        self._pending = bytearray()

        # Read one hardware burst at a time and let _pending reassemble the
        # 60 ms frame.  Asking for a non-multiple of framesPerBurst makes
        # AAudio wait on a partially filled burst for every read, which adds
        # jitter and costs frames at the start of a call.  Measured on a
        # Xiaomi 25028RN03Y: framesPerBurst=480 against a 960-sample frame,
        # so a 960-frame read straddles two bursts every time.
        device_frame = max(
            1, int(FRAME_SAMPLES * self.device_rate / float(SAMPLE_RATE)))
        burst = self.frames_per_burst
        if 0 < burst <= device_frame * 4:
            self._chunk_frames = burst
        else:
            self._chunk_frames = device_frame
        self._raw = (ctypes.c_int16 * (self._chunk_frames
                                       * max(1, self.device_channels)))()

    def read_frame(self, timeout_ms: int = 200):
        """Return exactly FRAME_BYTES of canonical PCM, or None.

        None means "nothing yet" — a timeout, not a failure.  The caller
        loops; it must not treat None as end-of-stream, or a momentarily
        starved device would end the call.
        """
        if self._closed or self._stream is None:
            return None
        while len(self._pending) < FRAME_BYTES:
            got = self._io_call(
                self._lib.AAudioStream_read, ctypes.byref(self._raw),
                ctypes.c_int32(self._chunk_frames),
                ctypes.c_int64(int(timeout_ms) * 1000000))
            if got is None:
                return None                     # closed under us: hung up
            if got == AAUDIO_ERROR_DISCONNECTED:
                # Route change, headset unplug, or the audio server dying.
                # The AAudio equivalent of ERROR_DEAD_OBJECT: the stream is
                # dead and must be reopened, never re-read.
                self.disconnected = True
                raise AudioError(AUDIO_DEVICE_DISCONNECTED,
                                 "capture stream disconnected")
            if got < 0:
                if got == AAUDIO_ERROR_TIMEOUT:
                    return None
                raise AudioError(AUDIO_RECORD_INITIALIZATION_FAILED,
                                 "read failed: %s" % _result_text(got))
            if got == 0:
                # A zero-frame read with a real timeout already elapsed inside
                # AAudio.  Returning here rather than spinning is what keeps
                # this off 100% CPU.
                return None
            raw = bytes(memoryview(self._raw).cast("B")[
                :got * self.device_channels * SAMPLE_WIDTH])
            self._pending += self._resampler.process(raw)

        frame = bytes(self._pending[:FRAME_BYTES])
        del self._pending[:FRAME_BYTES]
        return frame

    def stop(self) -> None:
        super().stop()
        # Residual microphone samples are plaintext audio; do not leave them
        # for the allocator.  Both buffers matter: _pending holds the partial
        # frame, and _raw holds the last burst read straight off the device.
        # Wiping only the first leaves up to one burst of real speech behind.
        if self._pending:
            for i in range(len(self._pending)):
                self._pending[i] = 0
            self._pending.clear()
        raw = getattr(self, "_raw", None)
        if raw is not None:
            try:
                ctypes.memset(ctypes.byref(raw), 0, ctypes.sizeof(raw))
            except Exception:
                pass


def playback_usage() -> int:
    """Which AAudio usage the playback stream declares.

    VOICE_COMMUNICATION is right for a call: it makes this stream the echo
    canceller's reference and puts it on the call volume stream.

    ``OTRV4PLUS_AUDIO_USAGE=media`` restores the old MEDIA usage. Worth
    keeping reachable because usage also drives routing, and a device that
    routes voice communication to the earpiece will sound quieter held away
    from the ear -- on such a device the media stream plus no echo canceller
    may genuinely be the better trade.
    """
    if os.environ.get("OTRV4PLUS_AUDIO_USAGE", "").strip().lower() == "media":
        return AAUDIO_USAGE_MEDIA
    return AAUDIO_USAGE_VOICE_COMMUNICATION


class AAudioPlayback(AAudioStreamBase):
    """Speaker playback.  Replaces pacat, and AudioTrack's role.

    Declares VOICE_COMMUNICATION usage and SPEECH content.  Without a usage
    the stream defaulted to MEDIA, which left the platform echo canceller
    with no reference signal: the capture side asks for the
    VOICE_COMMUNICATION input preset, which turns on AEC, AGC and noise
    suppression, and an AEC with nothing to subtract gates the microphone
    whenever the speaker is active.  On a live call that presented as a
    half-duplex conversation -- one party audible at a time -- with playback
    also stuck on the media volume keys.
    """

    direction = "output"

    def __init__(self):
        self.usage = playback_usage()
        super().__init__(AAUDIO_DIRECTION_OUTPUT, None,
                         usage=self.usage,
                         content_type=AAUDIO_CONTENT_TYPE_SPEECH,
                         capacity_frames=FRAME_SAMPLES * OUTPUT_CAPACITY_FRAMES)
        # Playback runs the conversion the other way: the pipeline produces
        # 16 kHz and the device may want 48 kHz.
        self._resampler = Resampler(SAMPLE_RATE, self.device_rate, 1)
        self._upmix = max(1, self.device_channels)

        # Write in whole bursts.
        #
        # Measured on a live call: the device reported framesPerBurst=1920 at
        # 16 kHz -- a 120 ms transfer unit -- while the pipeline wrote 960
        # frames (60 ms) at a time.  Feeding half a burst per call made every
        # write block for a p50 of 95-100 ms against a 60 ms frame period, so
        # playout ran at 9.3 fps against a 16.7 fps stream and the jitter
        # buffer shed 32% of all received audio to keep latency bounded.  The
        # network was losing 2.7% over the same call.
        #
        # Buffering to a burst boundary costs one frame of accumulation and
        # removes the stall.  When the device's burst is already <= our frame
        # there is nothing to align and this is a no-op.
        # One packet of ours, counted in the device's frames -- which is what
        # the resampler above has already produced by the time a write happens.
        self._device_frames_per_packet = max(
            1, int(round(FRAME_SAMPLES * self.device_rate / float(SAMPLE_RATE))))
        self._align_frames = alignment_frames(
            getattr(self, "frames_per_burst", 0),
            self._device_frames_per_packet)
        self._pending_pcm = bytearray()

        # Buffer size is what the stream actually runs at, and it must be a
        # multiple of the burst or the device rounds it anyway. Two bursts is
        # the documented floor for a blocking writer; without the room, a
        # write cannot get ahead of the device even when aligned.
        self._set_buffer_size(max(2, OUTPUT_BURSTS) *
                              int(getattr(self, "frames_per_burst", 0) or 0))

    def _set_buffer_size(self, frames: int) -> None:
        """Ask for a working buffer size. Advisory: the device clamps it."""
        setter = getattr(self._lib, "AAudioStream_setBufferSizeInFrames", None)
        if setter is None or not frames or self._stream is None:
            return
        cap = int(getattr(self, "buffer_capacity", 0) or 0)
        if cap:
            frames = min(int(frames), cap)
        try:
            got = setter(self._stream, ctypes.c_int32(int(frames)))
        except Exception:
            return
        if got and got > 0:
            self.buffer_size = int(got)

    def write_frame(self, pcm, timeout_ms: int = 200) -> bool:
        if self._closed or self._stream is None:
            return False
        _t0 = time.monotonic()
        data = self._resampler.process(bytes(pcm))
        if self._upmix > 1:
            data = self._duplicate_channels(data, self._upmix)
        if self._align_frames:
            # Hold back until there is a whole burst to hand over. The
            # remainder stays for the next frame; nothing is dropped.
            self._pending_pcm += data
            need = self._align_frames * SAMPLE_WIDTH * self._upmix
            if len(self._pending_pcm) < need:
                self.last_convert_s = time.monotonic() - _t0
                self.last_device_s = 0.0
                return True
            whole = (len(self._pending_pcm) // need) * need
            data = bytes(self._pending_pcm[:whole])
            del self._pending_pcm[:whole]
        self.last_convert_s = time.monotonic() - _t0
        self.last_device_s = 0.0
        if not data:
            return True
        total = len(data) // (SAMPLE_WIDTH * self._upmix)
        buf = (ctypes.c_char * len(data)).from_buffer_copy(data)
        _t1 = time.monotonic()
        written = 0
        while written < total:
            offset = written * SAMPLE_WIDTH * self._upmix
            got = self._io_call(
                self._lib.AAudioStream_write,
                ctypes.byref(buf, offset),
                ctypes.c_int32(total - written),
                ctypes.c_int64(int(timeout_ms) * 1000000))
            if got is None:                     # closed under us: hung up
                self.last_device_s = time.monotonic() - _t1
                return False
            if got == AAUDIO_ERROR_DISCONNECTED:
                self.disconnected = True
                raise AudioError(AUDIO_DEVICE_DISCONNECTED,
                                 "playback stream disconnected")
            if got < 0:
                if got == AAUDIO_ERROR_TIMEOUT:
                    self.last_device_s = time.monotonic() - _t1
                    return False
                raise AudioError(AUDIO_PLAYBACK_INITIALIZATION_FAILED,
                                 "write failed: %s" % _result_text(got))
            if got == 0:
                self.last_device_s = time.monotonic() - _t1
                return False
            written += got
        self.last_device_s = time.monotonic() - _t1
        return True

    def flush(self) -> None:
        """Hand over any partial burst being held, padded with silence.

        Alignment holds back up to one burst of audio. At teardown that would
        be the last words of the call, so it is padded out and written rather
        than dropped -- the padding is silence the listener would have heard
        anyway once the talker stopped.
        """
        if not self._pending_pcm or self._closed or self._stream is None:
            self._pending_pcm = bytearray()
            return
        need = self._align_frames * SAMPLE_WIDTH * self._upmix
        if need and len(self._pending_pcm) < need:
            self._pending_pcm += b"\x00" * (need - len(self._pending_pcm))
        data = bytes(self._pending_pcm)
        self._pending_pcm = bytearray()
        try:
            total = len(data) // (SAMPLE_WIDTH * self._upmix)
            buf = (ctypes.c_char * len(data)).from_buffer_copy(data)
            written = 0
            while written < total:
                got = self._io_call(
                    self._lib.AAudioStream_write,
                    ctypes.byref(buf, written * SAMPLE_WIDTH * self._upmix),
                    ctypes.c_int32(total - written),
                    ctypes.c_int64(200 * 1000000))
                if got is None or got <= 0:
                    return
                written += got
        except Exception:
            # Teardown is not the place to raise. Losing the tail of a call
            # that is already ending costs nothing worth an exception.
            pass

    def stop(self) -> None:
        try:
            self.flush()
        except Exception:
            pass
        super().stop()

    @staticmethod
    def _duplicate_channels(pcm: bytes, channels: int) -> bytes:
        n = len(pcm) // SAMPLE_WIDTH
        if n == 0:
            return b""
        samples = struct.unpack("<%dh" % n, pcm[:n * SAMPLE_WIDTH])
        out = []
        for s in samples:
            out.extend([s] * channels)
        return struct.pack("<%dh" % len(out), *out)


# ---------------------------------------------------------------------------
# PulseAudio backend (retained, deprecated for voice)
# ---------------------------------------------------------------------------
# Not deleted.  otrv4plus_xmpp.py uses parec for the /audiotest self-test and
# the bootstrap installs the package, so removing it would break paths the
# brief says to leave alone.  It is simply no longer the default for calls.

#: The source/sink names ensure_echo_cancel creates, matched by pulse_device.
ECHO_CANCEL_SOURCE = "echo-cancel-source"
ECHO_CANCEL_SINK = "echo-cancel-sink"


def _env_true(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


# Echo-cancellation algorithm. Both run ENTIRELY LOCALLY as a PulseAudio/
# PipeWire filter -- PCM in, PCM out -- and NEITHER touches the network:
#
#   * "webrtc" is module-echo-cancel's libwebrtc-audio-processing backend: the
#     AEC/AGC/NS *digital signal processing* lifted out of WebRTC. It is NOT
#     the WebRTC that leaks addresses. The IP leak is RTCPeerConnection/ICE/
#     STUN -- the peer-to-peer *networking* stack a browser uses to find a
#     route around a proxy. That code is not in this library and is never
#     invoked here: module-echo-cancel opens no socket, gathers no ICE
#     candidate, sends no STUN. Our call media still leaves only through the
#     I2P SAM transport, exactly as before. Best quality; a large C++ blob.
#
#   * "speex" is speexdsp's canceller: smaller, older, a much smaller trust
#     surface, no WebRTC code in the process at all. Lower quality on hard
#     echo. CLASSIC PULSEAUDIO ONLY: PipeWire (Ubuntu 24.04's default) ships
#     only the webrtc canceller, so there speex does not load and the call
#     runs without echo cancellation -- and says so. It never falls back to
#     webrtc behind the back of someone who chose not to have it.
#
# Default "webrtc" for quality; OTRV4PLUS_AEC_METHOD=speex selects the other.
_AEC_METHODS = ("webrtc", "speex")

#: Extra canceller arguments, tried first and dropped if the server refuses
#: them. Classic PulseAudio's webrtc canceller runs ANALOG gain control by
#: default: it moves the hardware microphone volume -- undoing a level the user
#: set, and leaving it moved after the call, which is not leaving the system as
#: we found it. The call already levels the microphone itself (mic gain and
#: compressor), so the canceller's gain control is switched off. PipeWire's
#: canceller has gain control off by default and ignores these keys.
_AEC_EXTRA_ARGS = {
    "webrtc": ['aec_args="analog_gain_control=0 digital_gain_control=0"'],
}


def aec_method() -> str:
    chosen = (os.environ.get("OTRV4PLUS_AEC_METHOD") or "").strip().lower()
    return chosen if chosen in _AEC_METHODS else "webrtc"


def echo_cancel_command() -> str:
    """The pactl command that loads the canceller, with the chosen method.
    Printed by /audiotest for a user loading it by hand or after opting the
    automatic one out (OTRV4PLUS_NO_AUTO_ECHO_CANCEL)."""
    method = aec_method()
    # Single-quoted whole, so a shell passes the inner double quotes through
    # and PulseAudio receives aec_args as one quoted value.
    extra = "".join(" '%s'" % a for a in _AEC_EXTRA_ARGS.get(method, []))
    return ("pactl load-module module-echo-cancel aec_method=%s "
            "source_name=%s sink_name=%s%s"
            % (method, ECHO_CANCEL_SOURCE, ECHO_CANCEL_SINK, extra))


#: Back-compat alias: the command string with the current method. Kept because
#: /audiotest and termux setup reference it by name.
ECHO_CANCEL_COMMAND = echo_cancel_command()


def pulse_device(kind: str, which=None, env=None, runner=None) -> str:
    """The PulseAudio source or sink to use: the echo-cancelled one if it is
    loaded, else the default ("").

    Linux has no system echo cancellation for a plain parec/pacat, so a
    laptop on speakers sends the far end's own voice back to them -- the
    phones get theirs from Android's VOICE_COMMUNICATION path. With
    module-echo-cancel loaded (ECHO_CANCEL_COMMAND) its source and sink are
    picked up by themselves. OTRV4PLUS_PULSE_SOURCE / _SINK choose by name."""
    override = os.environ.get(
        "OTRV4PLUS_PULSE_SOURCE" if kind == "source" else "OTRV4PLUS_PULSE_SINK", "").strip()
    if override:
        return override
    which = which or _default_which
    pactl = which("pactl")
    if pactl is None:
        return ""
    try:
        if runner is None:
            import subprocess
            out = subprocess.run([pactl, "list", "short", kind + "s"],
                                 capture_output=True, text=True, timeout=2,
                                 env=env or dict(os.environ)).stdout
        else:
            out = runner([pactl, "list", "short", kind + "s"])
    except Exception:
        return ""
    for line in (out or "").splitlines():
        fields = line.split("\t")
        name = fields[1] if len(fields) > 1 else ""
        if "echo-cancel" in name and not name.endswith(".monitor"):
            return name
    return ""


def ensure_echo_cancel(which=None, env=None, runner=None):
    """Load module-echo-cancel if nothing is cancelling echo yet, so a laptop
    on speakers does not loop the far end's voice back. Returns the module
    index we loaded (to unload on teardown), or None if we loaded nothing.

    WHY THIS IS NOW AUTOMATIC. The module used to be the user's job: it
    "changes the user's audio system." But a phone's AEC is automatic, a
    desktop call without one echoes, and "clear on the phone, echo on the
    laptop" is not an acceptable cross-platform call. So the call loads it
    itself -- NARROWLY and REVERSIBLY, which is what makes that safe:

      * the source and sink are NAMED and NOT made default, so only our own
        parec/pacat select them (pulse_device); every other app is untouched;
      * we unload exactly what we loaded, on teardown, so the system is left
        as we found it;
      * we never load over an existing one, a pinned device
        (OTRV4PLUS_PULSE_SOURCE/_SINK), or an opt-out
        (OTRV4PLUS_NO_AUTO_ECHO_CANCEL=1);
      * if the load fails or the device does not actually appear, we undo it
        and the call proceeds on the default device exactly as before -- a
        missing canceller is echo, but a call routed through a device that is
        not there is silence, and silence is the worse failure.

    Not used on Android: there the platform AEC rides the VOICE_COMMUNICATION
    streams and this backend is never opened.
    """
    if _env_true("OTRV4PLUS_NO_AUTO_ECHO_CANCEL"):
        return None
    if (os.environ.get("OTRV4PLUS_PULSE_SOURCE", "").strip()
            or os.environ.get("OTRV4PLUS_PULSE_SINK", "").strip()):
        return None                              # the user pinned the devices
    which = which or _default_which
    pactl = which("pactl")
    if pactl is None:
        return None
    if pulse_device("source", which, env, runner=runner):
        return None                              # already cancelling; leave it
    method = aec_method()
    base = [pactl, "load-module", "module-echo-cancel", "aec_method=" + method,
            "source_name=" + ECHO_CANCEL_SOURCE, "sink_name=" + ECHO_CANCEL_SINK]
    extra = _AEC_EXTRA_ARGS.get(method, [])
    index = None
    # With the extra arguments first; a server that refuses them gets the
    # plain load, so an unknown key can never cost the call its canceller.
    for args in ([base + extra, base] if extra else [base]):
        index = _load_module(args, env, runner)
        if index is not None:
            break
    if index is None:
        return None
    # Confirm the source really appeared. A load that reports success but
    # leaves no usable device must not route the call through nothing.
    if not pulse_device("source", which, env, runner=runner):
        unload_module(index, which, env, runner)
        return None
    return index


def _load_module(args, env=None, runner=None):
    """Run one `pactl load-module`; the module index, or None if refused."""
    try:
        if runner is None:
            import subprocess
            out = subprocess.run(args, capture_output=True, text=True,
                                 timeout=5, env=env or dict(os.environ))
            if out.returncode != 0:
                return None
            raw = out.stdout.strip()
        else:
            raw = str(runner(args)).strip()
    except Exception:
        return None
    return int(raw) if raw.isdigit() else None


def auto_echo_cancel_enabled(which=None) -> bool:
    """Whether a call will switch echo cancellation on by itself: not opted
    out, no device pinned, and pactl there to load it. For what /audiotest and
    the call say to the user -- not a substitute for ensure_echo_cancel."""
    if _env_true("OTRV4PLUS_NO_AUTO_ECHO_CANCEL"):
        return False
    if (os.environ.get("OTRV4PLUS_PULSE_SOURCE", "").strip()
            or os.environ.get("OTRV4PLUS_PULSE_SINK", "").strip()):
        return False
    return (which or _default_which)("pactl") is not None


def unload_module(index, which=None, env=None, runner=None) -> None:
    """Unload a PulseAudio module we loaded. Never raises."""
    if index is None:
        return
    which = which or _default_which
    pactl = which("pactl")
    if pactl is None:
        return
    args = [pactl, "unload-module", str(index)]
    try:
        if runner is None:
            import subprocess
            subprocess.run(args, capture_output=True, text=True, timeout=5,
                           env=env or dict(os.environ))
        else:
            runner(args)
    except Exception:
        pass


# -- one shared canceller, held by every live PulseAudio stream ----------------
#
# The canceller is ONE module providing both the echo-cancelled source (mic)
# and sink (speaker). It must stay loaded while EITHER stream of a call is
# alive: mute releases the microphone (so the OS recording indicator goes out)
# while the speaker keeps playing, and a canceller owned by the microphone
# alone was unloaded on mute -- taking the speaker's sink with it, so after
# the first mute/unmute the speaker was no longer the canceller's reference
# and the echo came back. So each stream acquires a reference and releases it
# in stop(); the module is loaded by the first and unloaded by the last.

_EC_LOCK = threading.Lock()
_EC = {"refs": 0, "index": None, "ctx": (None, None, None)}


def acquire_echo_cancel(which=None, env=None, runner=None) -> bool:
    """Take a reference on the shared canceller, loading it if this is the
    first. Returns True: the caller must release_echo_cancel() exactly once.

    Held under the lock while pactl runs, on purpose: a playback stream opened
    a moment after the capture waits for the module, so it finds the
    echo-cancelled sink rather than racing past it to the default one."""
    with _EC_LOCK:
        _EC["refs"] += 1
        if _EC["refs"] == 1:
            # First holder: load if nothing is cancelling yet. A failed load
            # is not retried by later holders of the same call -- each retry
            # would add pactl's latency to a stream open for the same answer.
            _EC["index"] = ensure_echo_cancel(which, env, runner)
            _EC["ctx"] = (which, env, runner)
    return True


def release_echo_cancel() -> None:
    """Drop a reference; the last one unloads what we loaded. Never raises,
    and harmless if called more often than acquired."""
    with _EC_LOCK:
        if _EC["refs"] > 0:
            _EC["refs"] -= 1
        if _EC["refs"] > 0 or _EC["index"] is None:
            return
        index, _EC["index"] = _EC["index"], None
        which, env, runner = _EC["ctx"]
        # Unloaded UNDER the lock. Released first, a call opened in the gap
        # (hang up, call again at once) saw the old canceller still listed,
        # took it for someone else's and loaded none -- then this unload took
        # it away, and that call ran with no echo cancellation.
        unload_module(index, which, env, runner)


def _release_echo_cancel_at_exit() -> None:
    """A client that exits with a call up (crash, kill) leaves no canceller
    behind that it loaded: the system is put back however we leave."""
    with _EC_LOCK:
        index, _EC["index"] = _EC["index"], None
        _EC["refs"] = 0
        which, env, runner = _EC["ctx"]
        if index is not None:
            unload_module(index, which, env, runner)


import atexit as _atexit                                 # noqa: E402
_atexit.register(_release_echo_cancel_at_exit)


# -- an echo canceller that gives silence -------------------------------------
#
# The desktop records through module-echo-cancel's source whenever one is
# loaded (pulse_device). On the owner's desktop that source gave a whole group
# call of digital silence while the microphone worked (2026-12-12: 154 s of
# frames no louder than SILENT_PEAK, the phones' microphones fine, every
# frame delivered). A call nobody can hear is worse than one with echo -- the
# rule ensure_echo_cancel already follows when the canceller cannot be loaded.
# So while the echo-cancelled source gives only silence, the plain microphone
# is listened to beside it, and once that one carries a voice the call moves
# to it. Never past a mute: a canceller or microphone the system has muted is
# left as it is (the tray's mute may be on the canceller, when the session
# made it the default).

#: A frame whose loudest sample is at or below this is silence (about
#: -66 dBFS). otrv4plus_groupcall.MIC_SILENT_PEAK draws the same line for the
#: call's "microphone sends only silence" warning.
SILENT_PEAK = 16
#: A frame whose loudest sample reaches this (about -36 dBFS) has a voice in
#: it: far above a room's noise, well below anyone speaking.
SPEECH_PEAK = 500
#: Seconds of silence from the echo-cancelled source before the plain
#: microphone is listened to (MIC_SILENT_WARN in the calls).
ECHO_CANCEL_SILENT_S = 5.0
#: Frames with a voice (about half a second) the plain microphone must give,
#: while the echo-cancelled source stays silent, before the call moves to it.
SPEECH_FRAMES_TO_SWITCH = 8


def frame_peak(raw) -> int:
    """The largest absolute 16-bit sample in little-endian PCM [raw]."""
    import array
    import sys
    samples = array.array("h")
    samples.frombytes(bytes(raw[: len(raw) // 2 * 2]))
    if sys.byteorder == "big":                               # pragma: no cover
        samples.byteswap()
    if not samples:
        return 0
    return max(max(samples), -min(samples))


def _pactl_text(args, which=None, env=None, runner=None):
    """stdout of `pactl <args>`, or None when pactl is missing or fails."""
    import subprocess
    which = which or _default_which
    pactl = which("pactl")
    if pactl is None:
        return None
    argv = [pactl] + list(args)
    if runner is not None:
        text = runner(argv)
        return None if text is None else str(text)
    try:
        out = subprocess.run(argv, capture_output=True, text=True, timeout=2,
                             env=env or dict(os.environ))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


def source_muted(name: str, which=None, env=None, runner=None):
    """Whether the system has the source [name] muted ("" for the default):
    True or False, or None when pactl cannot say."""
    text = _pactl_text(["get-source-mute", name or "@DEFAULT_SOURCE@"],
                       which, env, runner)
    if text is None:
        return None
    word = text.strip().lower().rsplit(":", 1)[-1].strip()
    return {"yes": True, "no": False}.get(word)


def plain_source(which=None, env=None, runner=None):
    """The microphone itself, not a canceller or a monitor: "" for the
    default when the default is one, else the first source that is; None
    when there is none or pactl cannot say."""
    default = _pactl_text(["get-default-source"], which, env, runner)
    if default is None:                  # before PulseAudio 15: `pactl info`
        info = _pactl_text(["info"], which, env, runner)
        if info is None:
            return None
        default = next((line.split(":", 1)[1] for line in info.splitlines()
                        if line.startswith("Default Source:")), "")
    default = default.strip()
    if default and "echo-cancel" not in default and not default.endswith(".monitor"):
        return ""
    listing = _pactl_text(["list", "short", "sources"], which, env, runner)
    for line in (listing or "").splitlines():
        fields = line.split("\t")
        name = fields[1] if len(fields) > 1 else ""
        if name and "echo-cancel" not in name and not name.endswith(".monitor"):
            return name
    return None


def _parec_argv(parec: str, device: str) -> list:
    return ([parec, "--client-name=otrv4plus-mic", "--channels=%d" % CHANNELS,
             "--rate=%d" % SAMPLE_RATE, "--format=s16le",
             "--latency-msec=%d" % FRAME_MS]
            + (["--device=%s" % device] if device else []))


def _read_pipe_frame(stream):
    """One whole frame from a parec pipe, or None at its end."""
    buf = b""
    while len(buf) < FRAME_BYTES:
        chunk = stream.read(FRAME_BYTES - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


class _PlainMicProbe:
    """parec on the plain microphone, read on a thread of its own while the
    call goes on reading the echo-cancelled source. Counts frames with a
    voice in them; hands its stream over at a frame boundary."""

    def __init__(self, parec: str, device: str, env=None):
        import subprocess
        self.device = device
        self.speech_frames = 0
        self._stop = threading.Event()
        self._proc = subprocess.Popen(
            _parec_argv(parec, device), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, bufsize=0,
            env=env or dict(os.environ))
        self._thread = threading.Thread(target=self._listen, daemon=True,
                                        name="otrv4plus-mic-check")
        self._thread.start()

    def _listen(self) -> None:
        while not self._stop.is_set():
            try:
                frame = _read_pipe_frame(self._proc.stdout)
            except (OSError, ValueError):
                return
            if frame is None:
                return
            if frame_peak(frame) >= SPEECH_PEAK:
                self.speech_frames += 1

    def hand_over(self):
        """Stop listening and give the running parec to the caller; None if
        the listener did not stop (then close() it)."""
        self._stop.set()
        self._thread.join(timeout=1.0)
        if self._thread.is_alive() or self._proc.poll() is not None:
            return None
        return self._proc

    def close(self) -> None:
        self._stop.set()
        _terminate(self._proc)
        self._thread.join(timeout=1.0)


class PulseCapture(AudioStream):
    """parec -> pipe.  The legacy path, kept as an explicit opt-in."""

    name = "pulseaudio"
    direction = "input"

    def __init__(self, which=None, read_exact=None, env=None, clock=None):
        import subprocess
        which = which or _default_which
        parec = which("parec")
        if parec is None:
            raise AudioError(AUDIO_BACKEND_UNAVAILABLE, "parec not found")
        self._which, self._env, self._parec = which, env, parec
        self._clock = clock or time.monotonic
        self._read_exact = read_exact
        self._closed = False
        self._lock = threading.Lock()
        # Make echo cancellation exist before choosing the source: on a laptop
        # with nothing loaded this is what stops the far end hearing itself.
        # A reference on the shared canceller (acquire_echo_cancel), released
        # in stop() -- the playback stream holds its own, so mute (which stops
        # this stream) does not take the speaker's reference sink away.
        self._ec_held = acquire_echo_cancel(which, env)
        #: The echo-cancelled source when one is loaded (see pulse_device).
        self.device = pulse_device("source", which, env)
        self.echo_cancelled = "echo-cancel" in self.device
        #: Where the microphone comes from, for the diagnostic report:
        #: "pinned" (OTRV4PLUS_PULSE_SOURCE), "echo_cancel_ours" (loaded for
        #: this call), "echo_cancel_existing" (found loaded), "default", or
        #: "plain_after_silent_echo_cancel" once the call moved off a silent
        #: canceller.
        if os.environ.get("OTRV4PLUS_PULSE_SOURCE", "").strip():
            self.route = "pinned"
        elif self.echo_cancelled:
            self.route = ("echo_cancel_ours" if _EC["index"] is not None
                          else "echo_cancel_existing")
        else:
            self.route = "default"
        #: Whether the system had the canceller / the plain microphone muted,
        #: asked once the canceller had been silent (None: not asked, or
        #: pactl could not say).
        self.ec_muted = None
        self.plain_muted = None
        self._quiet_since = self._clock()
        self._ec_heard_voice = False
        self._probe = None
        try:
            self._proc = subprocess.Popen(
                _parec_argv(parec, self.device),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL, bufsize=0, env=env or dict(os.environ))
        except BaseException:
            self._release_ec()           # no stream, so no reference either
            raise
        time.sleep(0.25)
        if self._proc.poll() is not None:
            # Reap the pipes before raising. Leaving them to the GC leaked a
            # file descriptor per failed attempt, and open_capture() retries.
            _terminate(self._proc)
            self._release_ec()
            raise AudioError(AUDIO_RECORD_INITIALIZATION_FAILED,
                             "parec exited immediately")

    def read_frame(self, timeout_ms: int = 200):
        if self._closed or self._proc.stdout is None:
            return None
        if self._read_exact is not None:
            frame = self._read_exact(self._proc.stdout, FRAME_BYTES,
                                     lambda: not self._closed)
        else:
            frame = _read_pipe_frame(self._proc.stdout)
        if frame is not None and self.route in ("echo_cancel_ours",
                                                "echo_cancel_existing"):
            self._watch_canceller(frame)
        return frame

    # -- a canceller that gives silence (see SILENT_PEAK) ---------------------

    def _watch_canceller(self, frame) -> None:
        """Called with every frame while the call records through a
        canceller this code chose. Once it has carried a voice it is trusted
        for the rest of the stream; until then, a stretch of silence starts
        listening to the plain microphone beside it."""
        if self._ec_heard_voice:
            return
        peak = frame_peak(frame)
        now = self._clock()
        if peak > SILENT_PEAK:
            self._ec_heard_voice = peak >= SPEECH_PEAK
            self._quiet_since = now
            self._close_probe()
            return
        if self._probe is None:
            if now - self._quiet_since >= ECHO_CANCEL_SILENT_S:
                # Asked again after as long again: a microphone unmuted later,
                # or a voice that starts later, still moves the call.
                self._quiet_since = now
                self._start_probe()
            return
        if self._probe.speech_frames >= SPEECH_FRAMES_TO_SWITCH:
            self._move_to_plain()

    def _start_probe(self) -> None:
        """Listen to the plain microphone -- unless the system has the
        canceller or the microphone muted (then the silence is the user's),
        or there is no plain microphone to listen to."""
        self.ec_muted = source_muted(self.device, self._which, self._env)
        plain = plain_source(self._which, self._env)
        if plain is not None:
            self.plain_muted = source_muted(plain, self._which, self._env)
        if self.ec_muted is not False or plain is None or self.plain_muted is not False:
            return
        try:
            probe = _PlainMicProbe(self._parec, plain, self._env)
        except (OSError, ValueError):
            return
        with self._lock:
            if self._closed:
                probe.close()
                return
            self._probe = probe

    def _move_to_plain(self) -> None:
        """The plain microphone carries a voice and the canceller still gives
        silence: the call records from the plain microphone from now on.
        Asked again first: a canceller muted meanwhile stays muted."""
        self.ec_muted = source_muted(self.device, self._which, self._env)
        if self.ec_muted is not False:
            self._close_probe()
            return
        with self._lock:
            probe, self._probe = self._probe, None
            if probe is None or self._closed:
                if probe is not None:
                    probe.close()
                return
            proc = probe.hand_over()
            if proc is None:
                probe.close()
                return
            old, self._proc = self._proc, proc
            self.device = probe.device
            self.echo_cancelled = False
            self.route = "plain_after_silent_echo_cancel"
        _terminate(old)
        self._release_ec()

    def _close_probe(self) -> None:
        with self._lock:
            probe, self._probe = self._probe, None
        if probe is not None:
            probe.close()

    def stop(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            probe, self._probe = self._probe, None
        if probe is not None:
            probe.close()
        _terminate(self._proc)
        self._release_ec()

    def _release_ec(self) -> None:
        """Our reference on the shared canceller, exactly once."""
        if getattr(self, "_ec_held", False):
            self._ec_held = False
            release_echo_cancel()

    def diagnostics(self) -> dict:
        return {"backend": "pulseaudio", "direction": "input",
                "device_rate": SAMPLE_RATE, "device_channels": CHANNELS,
                "encoding": "PCM_16BIT", "resampling": False,
                # Linux has no system echo cancellation for a plain parec, so a
                # report has to say whether module-echo-cancel was in the path.
                "echo_cancelled": bool(self.echo_cancelled),
                "route": self.route,
                "ec_muted": self.ec_muted,
                "plain_muted": self.plain_muted,
                "alive": self._proc.poll() is None}


class PulsePlayback(AudioStream):
    """pipe -> pacat.  The legacy path, kept as an explicit opt-in."""

    name = "pulseaudio"
    direction = "output"

    def __init__(self, which=None, write_all=None, env=None, echo_cancel=True):
        import subprocess
        which = which or _default_which
        pacat = which("pacat")
        if pacat is None:
            raise AudioError(AUDIO_BACKEND_UNAVAILABLE, "pacat not found")
        self._write_all = write_all
        self._closed = False
        # Playback must go through the echo canceller's sink too, or it has
        # nothing to subtract -- and it holds its own reference, so the sink
        # outlives a muted (stopped) microphone. echo_cancel=False is for a
        # sound that is not a call (the ringtone): it plays wherever the
        # canceller already is, without loading one just to ring.
        self._ec_held = acquire_echo_cancel(which, env) if echo_cancel else False
        self.device = pulse_device("sink", which, env)
        try:
            self._proc = subprocess.Popen(
                [pacat, "--playback", "--client-name=otrv4plus-spk",
                 "--channels=%d" % CHANNELS, "--rate=%d" % SAMPLE_RATE,
                 "--format=s16le", "--latency-msec=%d" % FRAME_MS]
                + (["--device=%s" % self.device] if self.device else []),
                stdin=subprocess.PIPE, stderr=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, bufsize=0, env=env or dict(os.environ))
        except BaseException:
            self._release_ec()           # no stream, so no reference either
            raise
        time.sleep(0.25)
        if self._proc.poll() is not None:
            _terminate(self._proc)
            self._release_ec()
            raise AudioError(AUDIO_PLAYBACK_INITIALIZATION_FAILED,
                             "pacat exited immediately")

    def write_frame(self, pcm, timeout_ms: int = 200) -> bool:
        if self._closed or self._proc.poll() is not None:
            return False
        try:
            if self._write_all is not None:
                return bool(self._write_all(self._proc.stdin, bytes(pcm)))
            self._proc.stdin.write(bytes(pcm))
            return True
        except Exception:
            return False

    def stop(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._proc.stdin is not None:
                self._proc.stdin.close()
        except Exception:
            pass
        _terminate(self._proc)
        self._release_ec()

    def _release_ec(self) -> None:
        """Our reference on the shared canceller, exactly once."""
        if getattr(self, "_ec_held", False):
            self._ec_held = False
            release_echo_cancel()

    def diagnostics(self) -> dict:
        return {"backend": "pulseaudio", "direction": "output",
                "device_rate": SAMPLE_RATE, "device_channels": CHANNELS,
                "encoding": "PCM_16BIT", "resampling": False,
                "echo_cancelled": "echo-cancel" in self.device,
                "alive": self._proc.poll() is None}


def _terminate(proc) -> None:
    """Stop a child and close its pipes. Never raises."""
    for stream in ("stdin", "stdout", "stderr"):
        handle = getattr(proc, stream, None)
        if handle is not None:
            try:
                handle.close()
            except Exception:
                pass
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
    except Exception:
        pass


def _default_which(binary: str):
    import shutil
    return shutil.which(binary)


# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------

BACKEND_AAUDIO = "aaudio"
BACKEND_PULSE = "pulseaudio"

# AAudio first.  On this hardware PulseAudio exposes only auto_null, so a
# call placed through it would connect, negotiate keys, encrypt and transmit
# pure silence — the worst failure mode available, because everything looks
# healthy.  Ordering AAudio ahead of it means the working path is tried
# first, and open_capture() below refuses to fall back silently.
BACKEND_ORDER = (BACKEND_AAUDIO, BACKEND_PULSE)


def _env_backend():
    value = (os.environ.get("OTRV4PLUS_AUDIO_BACKEND") or "").strip().lower()
    return value or None


def open_capture(preferred=None, which=None, read_exact=None, env=None):
    """Open a capture stream.  Returns (stream, notes).

    A fallback from AAudio to PulseAudio is NEVER silent: `notes` carries why
    the preferred backend was skipped, and the caller prints it. Silently
    demoting to a backend that yields auto_null would encrypt and transmit
    silence while reporting a healthy call.
    """
    order = _pick_order(preferred)
    notes, first_error = [], None
    for backend in order:
        try:
            if backend == BACKEND_AAUDIO:
                return AAudioCapture(), notes
            if backend == BACKEND_PULSE:
                return PulseCapture(which=which, read_exact=read_exact,
                                    env=env), notes
        except AudioError as exc:
            first_error = first_error or exc
            notes.append("%s capture unavailable: %s" % (backend, exc))
            if exc.code == MICROPHONE_PERMISSION_DENIED:
                # No other backend can route around a missing manifest
                # permission — they all run under the same UID.
                raise
    raise first_error or AudioError(AUDIO_BACKEND_UNAVAILABLE,
                                    "no capture backend available")


def open_playback(preferred=None, which=None, write_all=None, env=None,
                  echo_cancel=True):
    """Open a playback stream.  Returns (stream, notes).

    Callers that already have a capture stream should pass its backend as
    `preferred`, which pins playback to the same one.  Letting playback fall
    back independently produces a half-working call: on this hardware
    PulseAudio exposes only auto_null, so AAudio capture plus PulseAudio
    playback means the peer hears you and you hear silence, with no error
    anywhere.  A clear failure beats a one-way call the user cannot diagnose.
    """
    order = _pick_order(preferred)
    notes, first_error = [], None
    for backend in order:
        try:
            if backend == BACKEND_AAUDIO:
                return AAudioPlayback(), notes
            if backend == BACKEND_PULSE:
                return PulsePlayback(which=which, write_all=write_all,
                                     env=env, echo_cancel=echo_cancel), notes
        except AudioError as exc:
            first_error = first_error or exc
            notes.append("%s playback unavailable: %s" % (backend, exc))
    raise first_error or AudioError(AUDIO_BACKEND_UNAVAILABLE,
                                    "no playback backend available")


def _pick_order(preferred):
    choice = preferred or _env_backend()
    if choice in (BACKEND_AAUDIO, BACKEND_PULSE):
        return (choice,)          # explicit choice is honoured exactly
    # Where AAudio cannot even load -- every desktop Linux -- it is not tried.
    # Trying it failed with "No such file or directory" before falling back
    # to PulseAudio, and that note reached the call log as an error on every
    # call (desktop report, 2026-11-10) although nothing was wrong.
    if not aaudio_available():
        return tuple(b for b in BACKEND_ORDER if b != BACKEND_AAUDIO)
    return BACKEND_ORDER


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------

def probe(duration: float = 2.0, verbose: bool = True) -> dict:
    """Determine, on the actual device, which audio backend works.

    This exists because I cannot test on your hardware.  It opens each
    backend for real, captures for `duration` seconds, and reports the peak
    amplitude — the byte count alone cannot distinguish a working microphone
    from a stream of zeroes, and a stream of zeroes is exactly what a revoked
    RECORD_AUDIO or an auto_null sink produces.

    Never writes audio to disk and never prints samples.  Peak amplitude is a
    single integer derived from the frame; it carries no speech content.
    """
    report = {
        "aaudio_library": aaudio_available(),
        "aaudio_library_error": None if aaudio_available() else _LIB_ERROR,
        "capture": {}, "playback": {},
        "termux_api": _probe_termux_api(),
        "recommended": None,
    }

    def say(msg):
        if verbose:
            print(msg)

    say("[audio] libaaudio.so: %s"
        % ("loaded" if report["aaudio_library"]
           else "UNAVAILABLE (%s)" % report["aaudio_library_error"]))

    for backend in BACKEND_ORDER:
        entry = {"opened": False, "error": None, "bytes": 0, "peak": 0}
        stream = None
        try:
            stream, _ = open_capture(preferred=backend)
            entry["opened"] = True
            entry["diagnostics"] = stream.diagnostics()
            deadline = time.time() + duration
            while time.time() < deadline:
                frame = stream.read_frame(timeout_ms=200)
                if not frame:
                    continue
                entry["bytes"] += len(frame)
                n = len(frame) // 2
                peak = max(abs(v) for v in struct.unpack("<%dh" % n, frame))
                entry["peak"] = max(entry["peak"], peak)
        except AudioError as exc:
            entry["error"] = {"code": exc.code, "detail": exc.detail}
        except Exception as exc:
            entry["error"] = {"code": "UNEXPECTED", "detail": str(exc)}
        finally:
            if stream is not None:
                stream.stop()
        report["capture"][backend] = entry

        if entry["opened"]:
            d = entry.get("diagnostics", {})
            say("[audio] %-11s capture OK  rate=%s ch=%s resample=%s "
                "bytes=%d peak=%d"
                % (backend, d.get("device_rate"), d.get("device_channels"),
                   d.get("resampling"), entry["bytes"], entry["peak"]))
            if entry["bytes"] == 0:
                say("           opened but delivered nothing — the device is "
                    "not producing samples")
            elif entry["peak"] == 0:
                say("           delivered %d bytes of pure silence. Either "
                    "RECORD_AUDIO is revoked or this is a null source; a live "
                    "room never reads exactly zero." % entry["bytes"])
        else:
            say("[audio] %-11s capture FAILED  %s"
                % (backend, entry["error"]["code"]))
            if entry["error"]["detail"]:
                say("           %s" % entry["error"]["detail"])

    for backend in BACKEND_ORDER:
        entry = {"opened": False, "error": None}
        stream = None
        try:
            stream, _ = open_playback(preferred=backend)
            entry["opened"] = True
            entry["diagnostics"] = stream.diagnostics()
            stream.write_frame(b"\x00" * FRAME_BYTES)
        except AudioError as exc:
            entry["error"] = {"code": exc.code, "detail": exc.detail}
        except Exception as exc:
            entry["error"] = {"code": "UNEXPECTED", "detail": str(exc)}
        finally:
            if stream is not None:
                stream.stop()
        report["playback"][backend] = entry
        if entry["opened"]:
            d = entry.get("diagnostics", {})
            # These four were collected and discarded before v10.12.0, which
            # is why a playout stall could not be diagnosed from a probe run.
            # burst and capacity are what a blocking write actually waits on;
            # resample and channels are what the conversion costs before it.
            say("[audio] %-11s playback OK  rate=%s ch=%s resample=%s "
                "burst=%s capacity=%s frames"
                % (backend, d.get("device_rate"), d.get("device_channels"),
                   d.get("resampling"), d.get("frames_per_burst"),
                   d.get("buffer_capacity_frames")))
            cap = d.get("buffer_capacity_frames") or 0
            rate = d.get("device_rate") or SAMPLE_RATE
            if cap and rate:
                held = 1000.0 * cap / float(rate)
                say("           capacity holds %.0f ms of audio (%d ms per "
                    "frame at %d ms packetisation)" % (held, FRAME_MS, FRAME_MS))
                if held < FRAME_MS:
                    say("           WARNING: capacity is smaller than one "
                        "frame, so every write must wait for the device")
        else:
            say("[audio] %-11s playback FAILED  %s"
                % (backend, entry["error"]["code"]))
            if entry["error"].get("detail"):
                say("           %s" % entry["error"]["detail"])

    for backend in BACKEND_ORDER:
        cap = report["capture"].get(backend, {})
        play = report["playback"].get(backend, {})
        if cap.get("opened") and cap.get("peak", 0) > 0 and play.get("opened"):
            report["recommended"] = backend
            break

    if report["recommended"]:
        say("\n[audio] usable backend: %s" % report["recommended"])
        if report["recommended"] == BACKEND_AAUDIO:
            say("[audio] PulseAudio is not required for voice.")
    else:
        say("\n[audio] no backend delivered live audio in both directions.")
        cap = report["capture"].get(BACKEND_AAUDIO, {})
        err = (cap.get("error") or {}).get("code")
        if err == MICROPHONE_PERMISSION_DENIED:
            say("[audio] AAudio capture was refused. This process runs under "
                "the Termux app's UID, so the TERMUX app must hold "
                "RECORD_AUDIO — Termux:API holding it does not help.")
            say("[audio] Check: Android Settings > Apps > Termux > "
                "Permissions > Microphone.")
            say("[audio] If Termux has no Microphone entry at all, its "
                "manifest does not declare RECORD_AUDIO and no native API "
                "in this process can reach the microphone. The F-Droid "
                "Termux build is worth testing; the Play build is more "
                "restricted.")
        if report["termux_api"]["available"]:
            say("[audio] termux-microphone-record is present, but it records "
                "to a file via MediaRecorder (AAC/AMR in a container). It "
                "cannot carry a live call: containers need seekable output "
                "and MediaRecorder buffers hundreds of milliseconds. It "
                "proves the microphone works; it is not a transport.")
    return report


def _probe_termux_api() -> dict:
    """Is Termux:API present?  Diagnostic only — never a live backend."""
    path = _default_which("termux-microphone-record")
    return {"available": path is not None, "path": path,
            "usable_for_calls": False,
            "reason": "file-based MediaRecorder; not a real-time PCM stream"}


def backend_summary() -> str:
    lib = "available" if aaudio_available() else "unavailable"
    return ("audio backends: aaudio=%s pulseaudio=%s (order: %s)"
            % (lib,
               "available" if _default_which("parec") else "unavailable",
               ", ".join(BACKEND_ORDER)))


if __name__ == "__main__":
    import json
    result = probe()
    if os.environ.get("OTRV4PLUS_AUDIO_JSON"):
        print(json.dumps(result, indent=2, default=str))


# ---------------------------------------------------------------------------
# Incoming-call ringer
# ---------------------------------------------------------------------------

class Ringer:
    """Ring pattern for an incoming call, synthesised and played via AAudio.

    No audio file is read or written: the tone is generated as PCM in memory,
    which keeps the "nothing touches disk" property and needs no extra
    package. It plays through the same backend the call will use, so if the
    ringer is audible the call will be too — a silent ringer is itself a
    useful signal that playback is broken.

    Termux:API notification and vibration run alongside it, because the phone
    is usually screen-off and face-down when a call arrives and a tone from a
    backgrounded terminal is easy to miss.

    stop() is idempotent and must be called before the call opens its own
    playback stream, so the two never contend for the device.
    """

    # UK-style double ring: 400 + 450 Hz, 0.4 s on, 0.2 s gap, 0.4 s on,
    # then two seconds of silence. Distinct from a notification chirp and
    # recognisable as a call without being shrill.
    TONE_HZ = (400.0, 450.0)
    PATTERN = ((0.4, True), (0.2, False), (0.4, True), (2.0, False))
    AMPLITUDE = 0.28                      # headroom: two summed tones

    # Flags we pass to termux-notification ourselves.  Anything NOT in this
    # set is treated as untrusted data and hardened before it becomes an
    # argument.  Mirrors the same defence in otrv4+.py.
    _TERMUX_FLAGS = frozenset({
        "--id", "--title", "--content", "--priority", "--sound",
        "--button1", "--button1-action", "--button2", "--button2-action",
    })

    # Button actions are shell commands run by the Termux app.  Nothing
    # peer-derived may ever reach one, so the only characters permitted are
    # those our own generated commands are built from: a path, a hex token
    # and shell punctuation we wrote ourselves.  A command that fails this
    # is dropped rather than sanitised — silently repairing a command we did
    # not expect to generate is how injections get through.
    _ACTION_ALLOWED = frozenset(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        "_./@+-'\\ =&|>")
    MAX_BUTTONS = 2

    def __init__(self, notify=True, vibrate=True, actions=None):
        self._helpers = []              # Termux:API children awaiting reap
        self._actions = list(actions or ())[:self.MAX_BUTTONS]
        self._stop = threading.Event()
        self._thread = None
        self._stream = None
        self._notify = notify
        self._vibrate = vibrate
        self._notif_id = "otrv4plus-call"
        self.started = False
        self.error = None

    # -- tone generation --------------------------------------------------

    _PATTERN_CACHE = None

    @classmethod
    def _build_pattern(cls):
        """One full ring cycle as a list of canonical-format PCM frames.

        Cached: this is ~80 frames of pure-Python sine, and generating it
        after the device opens delayed the first audible ring on a slow
        phone. Same bytes every call, so building it once is free.
        """
        if cls._PATTERN_CACHE is not None:
            return cls._PATTERN_CACHE
        import math
        frames = []
        phase = 0
        for seconds, voiced in cls.PATTERN:
            for _ in range(max(1, int(round(seconds / (FRAME_MS / 1000.0))))):
                samples = []
                for i in range(FRAME_SAMPLES):
                    if not voiced:
                        samples.append(0)
                        continue
                    t = (phase + i) / float(SAMPLE_RATE)
                    v = sum(math.sin(2.0 * math.pi * f * t)
                            for f in cls.TONE_HZ) / len(cls.TONE_HZ)
                    samples.append(int(max(-1.0, min(1.0, v))
                                       * cls.AMPLITUDE * 32767))
                phase += FRAME_SAMPLES
                frames.append(struct.pack("<%dh" % FRAME_SAMPLES, *samples))
        cls._PATTERN_CACHE = frames
        return frames

    # -- lifecycle --------------------------------------------------------

    def start(self, peer: str = "", which=None, write_all=None) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        if self._notify:
            self._post_notification(peer, which)
        self._thread = threading.Thread(target=self._run, name="voice-ringer",
                                        args=(which, write_all), daemon=True)
        self._thread.start()

    def _run(self, which, write_all) -> None:
        pattern = self._build_pattern()
        try:
            self._stream, _notes = open_playback(which=which,
                                                 write_all=write_all,
                                                 echo_cancel=False)
            self.started = True
        except Exception as exc:
            # A silent ring is survivable — the call still shows on screen —
            # so this never propagates into the call path.
            self.error = str(exc)
            return
        try:
            while not self._stop.is_set():
                for frame in pattern:
                    if self._stop.is_set():
                        break
                    try:
                        self._stream.write_frame(frame)
                    except Exception:
                        return
        finally:
            try:
                self._stream.stop()
            except Exception:
                pass
            self._stream = None

    def stop(self) -> None:
        """Silence the ringer and release the device.  Idempotent."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread.is_alive():
            # Bounded: the loop checks the flag once per 40 ms frame.
            thread.join(timeout=1.5)
        stream = self._stream
        if stream is not None:
            try:
                stream.stop()
            except Exception:
                pass
            self._stream = None
        self._clear_notification()

    # -- Termux:API -------------------------------------------------------

    @classmethod
    def _clean(cls, value: str, maxlen: int = 96) -> str:
        """Neutralise untrusted text before it becomes a subprocess argument.

        Strips ANSI/CSI sequences and C0/C1 controls — including NUL and
        newline — so a hostile JID cannot spoof the notification or smuggle
        terminal control codes, and caps the length.  Printable Unicode
        survives.  Option injection is handled separately, in _notify_argv:
        a value is data, and a value that could be read as a flag is not
        allowed to be.
        """
        import re
        text = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", str(value))
        text = "".join(ch for ch in text
                       if ch == "\t" or (0x20 <= ord(ch) < 0x7F)
                       or ord(ch) >= 0xA0)
        return text[:maxlen]

    @classmethod
    def _action_ok(cls, command: str) -> bool:
        """A button action must be one of ours, character for character."""
        if not command or len(command) > 512:
            return False
        return set(command) <= cls._ACTION_ALLOWED

    def _notify_argv(self, notif: str, content: str) -> list:
        """Build the termux-notification command line.

        Every value is cleaned, and a value that begins with '-' is de-fanged
        so termux-notification cannot parse peer-controlled text as one of
        its own options.
        """
        argv = [notif, "--id", self._notif_id,
                "--title", "Incoming encrypted call",
                "--content", content,
                "--priority", "max", "--sound"]
        for index, (label, command) in enumerate(self._actions, start=1):
            if not self._action_ok(command):
                # Not a command we generated.  Drop the button entirely: the
                # ring and the terminal still answer the call.
                continue
            argv += ["--button%d" % index, self._clean(label, 24),
                     "--button%d-action" % index, command]
        safe = []
        for arg in argv:
            if arg is not argv[0] and arg not in self._TERMUX_FLAGS \
                    and str(arg).startswith("-"):
                arg = " " + str(arg)
            safe.append(arg)
        return safe

    def _post_notification(self, peer: str, which) -> None:
        """Notification plus vibration, best effort.

        The peer's JID stays off the lock screen, where anyone holding the
        phone can read it, as every other notification here names nobody
        (J32: the default since client 10.34.25; it used to take
        OTRV4PLUS_RING_PRIVACY=1). OTRV4PLUS_RING_PRIVACY=0 shows it.
        """
        which = which or _default_which
        if os.environ.get("OTRV4PLUS_RING_PRIVACY", "1").strip() != "0":
            content = "Open Termux to answer"
        else:
            content = self._clean(peer) or "unknown peer"

        notif = which("termux-notification")
        if notif:
            self._spawn(self._notify_argv(notif, content))
        if self._vibrate:
            vib = which("termux-vibrate")
            if vib:
                self._spawn([vib, "-d", "800"])

    def _spawn(self, argv) -> None:
        """Launch a Termux:API helper without blocking or leaking it.

        These are fire-and-forget and exit in well under a second, but a
        Popen garbage-collected while its child still runs leaves a zombie
        and emits a ResourceWarning. Holding the handle and reaping finished
        ones on the next call keeps that tidy without ever blocking the
        receive path on an external binary.
        """
        import subprocess
        self._helpers = [p for p in self._helpers if p.poll() is None]
        try:
            self._helpers.append(subprocess.Popen(
                argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL))
        except Exception:
            pass

    def _reap_helpers(self) -> None:
        for proc in self._helpers:
            try:
                if proc.poll() is None:
                    proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self._helpers = []

    def _clear_notification(self) -> None:
        remove = _default_which("termux-notification-remove")
        if remove:
            self._spawn([remove, self._notif_id])
        self._reap_helpers()


# ── Voice masking for live calls (Rust live_mask.rs) ────────────────────────
#
# Owner, 2026-11-09: "we must clearly understand the person speaking but
# can't identify who ... keep it simple for a user to cloak voice in
# realtime, add a button". One switch, read by every call's capture loop on
# every frame, so the button takes effect at once. The mask itself (pitch
# and formants moved together, a low voice up and a high one down, random
# per call) is Rust's; nothing about it is chosen, kept or logged here.

_LIVE_MASK = {"on": False}


def set_live_mask(on: bool) -> None:
    """The "Mask my voice" switch (apps: OtrApp.set_voice_mask; /mask)."""
    _LIVE_MASK["on"] = bool(on)


def live_mask_on() -> bool:
    return _LIVE_MASK["on"]


def live_mask_available() -> bool:
    """Whether this build's Rust core has the live mask."""
    try:
        import otrv4_core
        return hasattr(otrv4_core, "LiveVoiceMask")
    except Exception:
        return False


class LiveMasker:
    """One call's voice mask, between the microphone levelling and Opus.

    Passes audio through while the switch is off. While it is on, returns
    the masked audio -- or SILENCE when masking cannot run (a core without
    it, an error) or is still finding which way to move the voice: a user
    who asked to be masked is never sent their real voice. The mask is made
    on first use in the call, so each call draws its own.
    """

    def __init__(self):
        self._mask = None
        self.failed = False

    @property
    def active(self) -> bool:
        return _LIVE_MASK["on"]

    @property
    def ready(self) -> bool:
        """Masked audio is coming out (not the start-of-call silence)."""
        return self._mask is not None and bool(getattr(self._mask, "ready", False))

    def process(self, pcm) -> bytearray:
        if not _LIVE_MASK["on"]:
            return pcm
        silent = bytearray(len(pcm))
        if self._mask is None:
            try:
                import otrv4_core
                self._mask = otrv4_core.LiveVoiceMask()
            except Exception:
                self.failed = True
                return silent
        try:
            return bytearray(self._mask.process(bytes(pcm)))
        except Exception:
            self.failed = True
            return silent
