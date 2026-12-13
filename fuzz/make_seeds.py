#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Write the seed inputs for fuzz/fuzz_targets/opus_decode.rs.

No captured call payloads are checked in, so the seeds are real Opus frames
made the way a call makes them: the Android app's encoder
(`otrv4_core.OpusEncoder`, Rust/opus-codec over libopus) at the app's
default 24 kHz mono, set up by the one encoder configuration calls use
(client/otrv4plus_voice_params.py `configure_encoder`: 24 kbit/s constant
rate, in-band FEC, no DTX, voice signal). One seed per frame duration the
app allows (10, 20, 40 and 60 ms; 60 is the default), each three frames of
a synthetic voiced signal laid out as the target reads them:

    config byte, then per frame: gap, length (2 bytes, big-endian), frame

with gaps 0, 1 and 2, so each seed walks the plain decode, the FEC
recovery and the concealment path once.

Needs the core built with the `android-opus` feature (CI's test build is).
Deterministic: the same core writes the same bytes.

    .venv/bin/python fuzz/make_seeds.py
"""
import hashlib
import math
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "client"))

import otrv4_core  # noqa: E402
from android_bridge import android_audio  # noqa: E402
from otrv4plus_voice_params import configure_encoder  # noqa: E402

OUT = os.path.join(ROOT, "fuzz", "seeds", "opus_decode")
RATE = 24_000                         # client/otrv4plus_audio.py default
RATE_INDEX = 1                        # opus_decode.rs RATES[1]
FRAME_MS = (10, 20, 40, 60)           # client/otrv4plus_audio.py choices
GAPS = (0, 1, 2)                      # plain, FEC, concealment


def voiced(n_samples, start):
    """A vowel-like signal: harmonics of 140 Hz under three formant peaks,
    with a slow loudness swell. 16-bit little-endian PCM."""
    out = bytearray()
    for i in range(start, start + n_samples):
        t = i / RATE
        value = 0.0
        for k in range(1, 30):
            f = 140.0 * k
            if f >= RATE / 2:
                break
            weight = sum(math.exp(-((f - peak) / 120.0) ** 2)
                         for peak in (700.0, 1220.0, 2600.0))
            value += weight * math.sin(2 * math.pi * f * t) / k ** 0.5
        swell = 0.6 + 0.4 * math.sin(2 * math.pi * 3.0 * t)
        sample = int(max(-1.0, min(1.0, 0.25 * swell * value)) * 32767)
        out += struct.pack("<h", sample)
    return bytes(out)


def main():
    codec = android_audio.codec()
    if codec is None:
        sys.exit("otrv4_core was built without the android-opus feature")
    os.makedirs(OUT, exist_ok=True)
    for index, ms in enumerate(FRAME_MS):
        encoder = codec.Encoder(RATE, 1, codec.APPLICATION_VOIP)
        applied, failed = configure_encoder(encoder, codec)
        if failed:
            sys.exit("encoder settings not applied: %s" % failed)
        frame_samples = RATE * ms // 1000
        seed = bytearray([RATE_INDEX | (index << 2)])
        for n, gap in enumerate(GAPS):
            frame = bytes(encoder.encode(voiced(frame_samples, n * frame_samples),
                                         frame_samples))
            seed += bytes([gap]) + struct.pack(">H", len(frame)) + frame
        name = "24k-%02dms" % ms
        with open(os.path.join(OUT, name), "wb") as fh:
            fh.write(seed)
        print("%s  %4d bytes  sha256 %s" % (
            name, len(seed), hashlib.sha256(seed).hexdigest()[:16]))
    print("libopus:", otrv4_core.opus_version())


if __name__ == "__main__":
    main()
