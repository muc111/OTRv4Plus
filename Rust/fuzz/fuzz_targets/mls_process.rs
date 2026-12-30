// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! The secure-group (MLS) doors a peer reaches, coverage-guided: never a
//! panic (maintenance round 9, 2026-12-30).
//!
//! `MlsClient::process` takes whatever anyone posts to the room;
//! `key_package_identity` takes whatever anyone publishes as a key package.
//! Rust/mls/tests/hostile_input.rs throws random mutations at them; this lets
//! libFuzzer follow coverage into OpenMLS's decoding instead. The first byte
//! picks the door and the shape: raw bytes, or the rest applied as patches
//! (two bytes of offset, one byte of value, repeated) to a real application
//! message, a real commit or a real key package from a real group, so the
//! input starts inside a structure that decodes. The build is panic = "abort"
//! in the apps, so a panic here is a remote crash there.
#![no_main]

use libfuzzer_sys::fuzz_target;
use otrv4_mls::{Event, MlsClient};
use std::cell::RefCell;

const GROUP: &[u8] = b"fuzz-room@conference.example.i2p";

struct Fixture {
    bob: MlsClient,
    application: Vec<u8>,
    commit: Vec<u8>,
    key_package: Vec<u8>,
}

fn fixture() -> Fixture {
    let mut alice = MlsClient::new(b"alice@example.i2p");
    let mut bob = MlsClient::new(b"bob@example.i2p");
    let mut carol = MlsClient::new(b"carol@example.i2p");
    alice.create_group(GROUP).expect("create");
    let kp = bob.key_package().expect("key package");
    let commit = alice.add_members(GROUP, std::slice::from_ref(&kp)).expect("add");
    let welcome = match alice.process(GROUP, &commit).expect("own commit") {
        Event::Commit { ours: true, welcome: Some(w), .. } => w,
        other => panic!("{other:?}"),
    };
    bob.join(&welcome).expect("join");
    let application = alice.encrypt(GROUP, b"a message for the room").expect("encrypt");
    let key_package = carol.key_package().expect("key package");
    // A commit Bob has not seen: Alice adds Carol.
    let next = alice.add_members(GROUP, std::slice::from_ref(&key_package)).expect("add");
    Fixture { bob, application, commit: next, key_package }
}

thread_local! {
    static FIXTURE: RefCell<Option<Fixture>> = const { RefCell::new(None) };
}

/// [base] with [patches] applied: each 3 bytes are a big-endian offset into
/// [base] (wrapped) and the byte to put there.
fn patched(base: &[u8], patches: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if out.is_empty() {
        return out;
    }
    let (whole, _) = patches.as_chunks::<3>();
    for &[hi, lo, value] in whole {
        let at = usize::from(u16::from_be_bytes([hi, lo])) % out.len();
        out[at] = value;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    FIXTURE.with(|cell| {
        let mut slot = cell.borrow_mut();
        let f = slot.get_or_insert_with(fixture);
        match mode % 6 {
            0 => { let _ = f.bob.process(GROUP, rest); }
            1 => { let _ = f.bob.process(GROUP, &patched(&f.application, rest)); }
            2 => { let _ = f.bob.process(GROUP, &patched(&f.commit, rest)); }
            3 => { let _ = MlsClient::key_package_identity(rest); }
            4 => { let _ = MlsClient::key_package_identity(&patched(&f.key_package, rest)); }
            _ => {
                // A message that decodes and verifies must be one of ours; a
                // commit that went through moves Bob on, so start afresh.
                if let Ok(Event::Commit { .. }) = f.bob.process(GROUP, &patched(&f.commit, rest)) {
                    *slot = None;
                }
            }
        }
    });
});
