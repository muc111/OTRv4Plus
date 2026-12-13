# Fuzzing the Opus decoder

One cargo-fuzz (libFuzzer) target, `opus_decode`, for the Opus decoder the
Android app plays calls with: `Rust/opus-codec` (`otrv4-opus-codec`) over
libopus, built from source by opusic-sys. The core's own harnesses are in
`Rust/fuzz`; this crate is apart from them and from every build that ships.

## What it is, and what it is not

This is a harness and its wiring, added 2026-12-02. It is not a result. It
says nothing about libopus until it has run nightly for weeks, and even then
a quiet fuzzer is not a proof that there is no bug. libopus itself is also
fuzzed upstream.

Who can reach the decoder: a voice frame is authenticated before its Opus
payload is decoded, so only a verified peer (the contact, or whoever controls
the contact's device) can send it bytes. The decoder runs in the app's main
process, next to the keys. Moving it into an isolated process matters more
than this target does (docs/ROADMAP.md, "Next minor release").

## What the target does

`fuzz_targets/opus_decode.rs` makes one decoder per input and feeds it a
stream of frames, making exactly the calls the call path's jitter buffer makes
(`client/otrv4plus_voice.py` `_playback_worker`, `_decode`, `_conceal`): FEC
recovery for a one-frame gap, up to three concealment frames for a longer one,
then the frame itself. The first byte picks the sample rate and frame duration
from the values the app allows. The layout is in the file's header.

## Seeds

No captured call payloads are checked in, so `seeds/opus_decode/` holds real
frames from the app's own encoder: 24 kHz mono, 24 kbit/s constant rate,
in-band FEC, one seed per frame duration (10, 20, 40 and 60 ms).
`make_seeds.py` writes them, and the same core writes the same bytes:

    .venv/bin/python fuzz/make_seeds.py

## Running it

From the repository root, with nightly Rust and cargo-fuzz 0.13.2:

    mkdir -p fuzz/corpus/opus_decode
    CC=clang CFLAGS=-fsanitize=fuzzer-no-link,address \
      cargo +nightly fuzz run --fuzz-dir fuzz opus_decode \
      fuzz/corpus/opus_decode fuzz/seeds/opus_decode -- -max_total_time=600

`CC` and `CFLAGS` matter. cargo-fuzz instruments Rust only; libopus is C and
built through CMake. Without these flags the fuzzer gets no coverage feedback
inside the decoder, and AddressSanitizer does not see its memory. The first
corpus directory receives what the fuzzer finds (ignored by git); the seeds
are only read. A crash leaves its input in `fuzz/artifacts/opus_decode/`, and
running the same command with that file in place of the directories replays
it.

## In CI

`.github/workflows/fuzz-opus.yml` runs it nightly for an hour, never on a
push or a pull request. It keeps the corpus between runs, uploads a crash's
reproducer as an artifact and opens an issue. A scheduled workflow only runs
from the default branch, so it starts once it is on `main`.
