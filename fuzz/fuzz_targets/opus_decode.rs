// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! Fuzz target: the call path's Opus decoder, driven as the jitter buffer
//! drives it.
//!
//! What a frame reaches. A voice frame is authenticated (AES-256-GCM under
//! the call's media key) before its Opus payload is decoded, so the bytes
//! here are what a VERIFIED peer can send: the contact, or whoever controls
//! the contact's device. Not an outside attacker. Within that, a payload is
//! entirely the sender's choice, and every byte below is arbitrary.
//!
//! What it calls. `otrv4_opus_codec::Decoder` (Rust/opus-codec/src/lib.rs),
//! the decoder behind `otrv4_core.OpusDecoder` (Rust/src/opus_codec.rs) that
//! the Android app plays calls with. One decoder per stream, kept across
//! frames as the call keeps it, mono, and per popped frame exactly the calls
//! `client/otrv4plus_voice.py` makes (`_playback_worker`, `_decode`,
//! `_conceal`):
//!
//!   gap == 1  decode(frame, FRAME_SAMPLES, fec = true): the lost frame
//!             rebuilt from this one's in-band FEC; if that fails, one
//!             concealment frame instead;
//!   gap  > 1  decode(None, FRAME_SAMPLES) up to min(gap, 3) times:
//!             concealment, stopping at the first error;
//!   then      decode(frame, FRAME_SAMPLES), the frame itself.
//!
//! Input layout (so a crash file replays one stream exactly):
//!   byte 0             bits 0-1: sample rate, 16 / 24 / 48 kHz (3 = 24);
//!                      bits 2-3: frame duration, 10 / 20 / 40 / 60 ms.
//!                      The values client/otrv4plus_audio.py allows
//!                      (SAMPLE_RATE, FRAME_MS); the app's defaults are 24 kHz
//!                      and 60 ms.
//!   then, per frame    gap (1 byte, taken mod 5), payload length (2 bytes,
//!                      big-endian, mod 4096: past the codec's own 3832-byte
//!                      refusal), payload (shorter if the input ends).
//!
//! Running this is not a claim about libopus. See fuzz/README.md.
#![no_main]

use libfuzzer_sys::fuzz_target;
use otrv4_opus_codec::Decoder;

/// client/otrv4plus_audio.py `SAMPLE_RATE` choices.
const RATES: [i32; 4] = [16_000, 24_000, 48_000, 24_000];
/// client/otrv4plus_audio.py `FRAME_MS` choices.
const FRAME_MS: [i32; 4] = [10, 20, 40, 60];
/// `_conceal` makes at most this many concealment frames for one gap.
const MAX_CONCEALED: u8 = 3;
/// Frames per input, so one input cannot run for seconds.
const MAX_FRAMES: usize = 64;

fuzz_target!(|data: &[u8]| {
    let Some((&config, mut rest)) = data.split_first() else {
        return;
    };
    let rate = RATES[(config & 0b11) as usize];
    let frame_samples = rate * FRAME_MS[((config >> 2) & 0b11) as usize] / 1000;
    let Ok(mut decoder) = Decoder::new(rate, 1) else {
        return;
    };

    for _ in 0..MAX_FRAMES {
        if rest.len() < 3 {
            break;
        }
        let gap = rest[0] % 5;
        let wanted = (u16::from_be_bytes([rest[1], rest[2]]) % 4096) as usize;
        rest = &rest[3..];
        let (frame, tail) = rest.split_at(wanted.min(rest.len()));
        rest = tail;

        if gap == 1 {
            if decoder.decode(Some(frame), frame_samples, true).is_err() {
                let _ = decoder.decode(None, frame_samples, false);
            }
        } else if gap > 1 {
            for _ in 0..gap.min(MAX_CONCEALED) {
                if decoder.decode(None, frame_samples, false).is_err() {
                    break;
                }
            }
        }
        if let Ok(pcm) = decoder.decode(Some(frame), frame_samples, false) {
            // What the playback path does next: hand on frame_samples of PCM
            // at most.
            assert!(pcm.len() <= frame_samples as usize, "more PCM than one frame");
        }
    }
});
