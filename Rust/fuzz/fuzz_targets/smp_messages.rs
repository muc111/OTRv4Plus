// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! SMP messages from the network, at every step.
//!
//! Step 1 (responder): fuzzed SMP1. Steps 2-4: the fuzzed bytes replace the
//! peer's message at that step of a genuine run. Never panics; a fuzzed
//! message never produces "verified". The secret is set with the fuzz-only
//! helper (no Argon2id per run).
//!
//! The genuine run is made once per protocol version and kept: each input is
//! read against a copy of the state at its step (`SmpState::fuzz_snapshot`,
//! cargo-fuzz only), not against a fresh exchange, which cost about half a
//! second an input (735 inputs in six minutes, maintenance round 9). The run
//! is checked to verify when its own messages are fed to copies, so the
//! states the fuzzer meets are ones where "verified" is reachable.
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use otrv4_core::smp::SmpState;

#[derive(Arbitrary, Debug)]
struct In { step: u8, classical: bool, msg: Vec<u8> }

fn state(init: bool, v: u8) -> SmpState {
    let mut s = SmpState::new(init);
    s.fuzz_set_secret_scalar(v);
    s
}

/// Each state where a peer's message is next read: the responder before
/// SMP1, the initiator after sending SMP1, the responder after answering it,
/// the initiator after sending SMP3.
struct Steps { b0: SmpState, a1: SmpState, b2: SmpState, a3: SmpState }

fn steps(v: u8) -> Steps {
    let (mut a, mut b) = (state(true, v), state(false, v));
    let b0 = b.fuzz_snapshot();
    let m1 = a.generate_smp1(None).expect("genuine SMP1");
    let a1 = a.fuzz_snapshot();
    let m2 = b.process_smp1_generate_smp2(&m1).expect("genuine SMP2");
    let b2 = b.fuzz_snapshot();
    let m3 = a.process_smp2_generate_smp3(&m2).expect("genuine SMP3");
    let a3 = a.fuzz_snapshot();

    // Live states: the run's own messages, fed to copies, verify.
    let mut b_live = b2.fuzz_snapshot();
    let m4 = b_live.process_smp3_generate_smp4(&m3).expect("genuine SMP4");
    assert!(b_live.is_verified(), "the genuine SMP3 verifies on a copy");
    assert!(matches!(a3.fuzz_snapshot().process_smp4(&m4), Ok(true)),
            "the genuine SMP4 verifies on a copy");
    Steps { b0, a1, b2, a3 }
}

thread_local! {
    // 0x01 classical keeps runs fast; 0x04, the version a build speaks,
    // exercises the ML-DSA/ML-KEM layer.
    static CLASSICAL: Steps = steps(0x01);
    static HYBRID: Steps = steps(0x04);
}

fuzz_target!(|x: In| {
    if x.msg.len() > 64 * 1024 { return; }
    let read = |s: &Steps| match x.step % 4 {
        0 => { let _ = s.b0.fuzz_snapshot().process_smp1_generate_smp2(&x.msg); }
        1 => {
            let mut a = s.a1.fuzz_snapshot();
            let _ = a.process_smp2_generate_smp3(&x.msg);
            assert!(!a.is_verified());
        }
        2 => {
            let mut b = s.b2.fuzz_snapshot();
            let _ = b.process_smp3_generate_smp4(&x.msg);
            assert!(!b.is_verified(), "fuzzed SMP3 verified");
        }
        _ => {
            if let Ok(true) = s.a3.fuzz_snapshot().process_smp4(&x.msg) {
                panic!("fuzzed SMP4 verified");
            }
        }
    };
    if x.classical { CLASSICAL.with(read) } else { HYBRID.with(read) }
});
