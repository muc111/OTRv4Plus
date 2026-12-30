// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! Hostile bytes into the three doors a peer can reach: never a panic
//! (maintenance round 8, 2026-12-30).
//!
//! The core's release profile is `panic = "abort"`, with overflow checks on:
//! a panic reachable from bytes a peer sends is a remote kill of the app,
//! not an error. A group member, the room's server or anyone who can post to
//! the room reaches `MlsClient::process`; an inviter reaches `join`; anyone
//! who publishes a key package reaches `key_package_identity`. The core's
//! own parsers are fuzzed (Rust/fuzz); these three, OpenMLS's decoding behind
//! them, were not.
//!
//! Real messages are taken from a real group (an application message, a
//! commit, a Welcome, a key package) and mutated many ways: bytes flipped,
//! truncated at every length near the structure boundaries, bytes inserted,
//! segments repeated, plus plain random input. Each call must come back as
//! `Ok` or `Err`. The generator is a fixed-seed xorshift, so a failure
//! reproduces exactly.

use otrv4_mls::{Event, MlsClient};

const GROUP: &[u8] = b"hostile-room@conference.example.i2p";

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// One mutation of `good`, chosen and placed by the generator.
fn mutate(good: &[u8], rng: &mut Xorshift) -> Vec<u8> {
    let mut v = good.to_vec();
    match rng.below(6) {
        0 => {
            // A few bytes flipped.
            for _ in 0..=rng.below(4) {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] ^= 1u8 << rng.below(8);
                }
            }
        }
        1 => v.truncate(rng.below(v.len() + 1)),
        2 => {
            let at = rng.below(v.len() + 1);
            let extra: Vec<u8> = (0..1 + rng.below(32)).map(|_| rng.next() as u8).collect();
            v.splice(at..at, extra);
        }
        3 => {
            // A segment repeated in place: lengths and counts stop agreeing.
            if !v.is_empty() {
                let a = rng.below(v.len());
                let b = (a + 1 + rng.below(64)).min(v.len());
                let seg = v[a..b].to_vec();
                v.splice(b..b, seg);
            }
        }
        4 => {
            // A length-like field set to an extreme value.
            if v.len() >= 4 {
                let i = rng.below(v.len() - 3);
                let big = [0xFF, 0xFF, 0xFF, 0xFF];
                v[i..i + 4].copy_from_slice(&big);
            }
        }
        _ => {
            let n = rng.below(2 * good.len() + 64);
            v = (0..n).map(|_| rng.next() as u8).collect();
        }
    }
    v
}

/// Alice's group with Bob in it, and the real messages it produced.
fn group() -> (MlsClient, MlsClient, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut alice = MlsClient::new(b"alice@example.i2p");
    let mut bob = MlsClient::new(b"bob@example.i2p");
    alice.create_group(GROUP).unwrap();
    let kp = bob.key_package().unwrap();
    let commit = alice.add_members(GROUP, std::slice::from_ref(&kp)).unwrap();
    let welcome = match alice.process(GROUP, &commit).unwrap() {
        Event::Commit { ours: true, welcome: Some(w), .. } => w,
        other => panic!("{other:?}"),
    };
    assert_eq!(bob.join(&welcome).unwrap(), GROUP);
    let application = alice.encrypt(GROUP, b"a message for the room").unwrap();
    (alice, bob, application, commit, welcome, kp)
}

#[test]
fn hostile_room_messages_are_errors_not_panics() {
    let (mut alice, mut bob, application, commit, _welcome, _kp) = group();
    let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
    for round in 0..3000 {
        let good = if round % 2 == 0 { &application } else { &commit };
        let bad = mutate(good, &mut rng);
        let _ = bob.process(GROUP, &bad);
        let _ = alice.process(GROUP, &bad);
    }
    // The group still works after all of it.
    let m = alice.encrypt(GROUP, b"still here").unwrap();
    assert!(matches!(bob.process(GROUP, &m), Ok(Event::Application { .. })));
}

#[test]
fn hostile_welcomes_are_errors_not_panics() {
    let (_alice, _bob, _application, _commit, welcome, _kp) = group();
    let mut rng = Xorshift(0xD1B5_4A32_D192_ED03);
    let mut carol = MlsClient::new(b"carol@example.i2p");
    let _ = carol.key_package().unwrap();
    for _ in 0..600 {
        let bad = mutate(&welcome, &mut rng);
        let _ = carol.join(&bad);
    }
}

#[test]
fn hostile_key_packages_are_errors_not_panics() {
    let (mut alice, _bob, _application, _commit, _welcome, kp) = group();
    let mut rng = Xorshift(0x2545_F491_4F6C_DD1D);
    for round in 0..3000 {
        let bad = mutate(&kp, &mut rng);
        let _ = MlsClient::key_package_identity(&bad);
        if round % 10 == 0 {
            // And offered to a group, where it is parsed and validated too.
            let _ = alice.add_members(GROUP, &[bad]);
        }
    }
}

/// A well-formed ML-DSA-87 expanded secret key with arbitrary content: every
/// s1/s2 coefficient field (3840 three-bit fields, LSB-first) holds 0..=4, so
/// `ml-dsa` decodes it; rho, K, tr and t0 are random. With `bad_field`, one
/// field holds 5..=7, which `ml-dsa`'s decoder would abort on.
fn mldsa_secret(rng: &mut Xorshift, bad_field: bool) -> Vec<u8> {
    use otrv4_mls::provider::MLDSA87_SECRET_KEY_BYTES;
    let mut sk: Vec<u8> = (0..MLDSA87_SECRET_KEY_BYTES).map(|_| rng.next() as u8).collect();
    let bad = if bad_field { Some(rng.below(3840)) } else { None };
    let (mut acc, mut bits, mut at) = (0u32, 0u32, 128usize);
    for field in 0..3840 {
        let value = if Some(field) == bad { 5 + rng.below(3) } else { rng.below(5) };
        acc |= (value as u32) << bits;
        bits += 3;
        while bits >= 8 {
            sk[at] = acc as u8;
            at += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
    assert_eq!(at, 128 + 1440);
    sk
}

/// One key of a reveal: ML-DSA-87 alone or Ed448 + ML-DSA-87, with an Ed448
/// half that matches its seed (or, sometimes, does not).
fn reveal_key(rng: &mut Xorshift) -> (Vec<u8>, Vec<u8>) {
    use otrv4_mls::provider::{MLDSA87_PUBLIC_KEY_BYTES, ED448_SEED_BYTES};
    let public_ml: Vec<u8> = (0..MLDSA87_PUBLIC_KEY_BYTES).map(|_| rng.next() as u8).collect();
    let bad_field = rng.below(4) == 0;
    let secret_ml = mldsa_secret(rng, bad_field);
    if rng.below(2) == 0 {
        return (public_ml, secret_ml);
    }
    let seed: Vec<u8> = (0..ED448_SEED_BYTES).map(|_| rng.next() as u8).collect();
    let mut ed_public = ed448_goldilocks_plus::SigningKey::try_from(&seed[..])
        .unwrap().verifying_key().to_bytes().to_vec();
    if rng.below(4) == 0 {
        let i = rng.below(ed_public.len());
        ed_public[i] ^= 1;
    }
    let public = [ed_public, public_ml].concat();
    let secret = [seed, secret_ml].concat();
    (public, secret)
}

/// What `reveal_retired` sends: count, then each public and secret half,
/// length-prefixed.
fn reveal_body(keys: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut body = (keys.len() as u16).to_be_bytes().to_vec();
    for (public, secret) in keys {
        body.extend_from_slice(&(public.len() as u32).to_be_bytes());
        body.extend_from_slice(public);
        body.extend_from_slice(&(secret.len() as u32).to_be_bytes());
        body.extend_from_slice(secret);
    }
    body
}

/// A member's publication of retired signing keys (F4) reaches our own
/// parser and then `ml-dsa` with key material the sender chose: Bob signs a
/// probe with each key that decodes, to see that it signs for its public
/// half. Well-formed but arbitrary keys, keys `ml-dsa` would abort on, and
/// mutated publications must all come back as a KeysRevealed with nothing
/// in it: none of these keys signs for its public half.
#[test]
fn hostile_key_reveals_from_a_member_are_refused_not_panics() {
    use otrv4_mls::client::REVEAL_MAGIC;
    let (mut alice, mut bob, _application, _commit, _welcome, _kp) = group();
    let mut rng = Xorshift(0xA076_1D64_78BD_642F);
    for round in 0..160 {
        let keys: Vec<_> = (0..1 + rng.below(4)).map(|_| reveal_key(&mut rng)).collect();
        let mut body = reveal_body(&keys);
        if round % 4 == 3 {
            body = mutate(&body, &mut rng);
        }
        let plaintext = [REVEAL_MAGIC, &body].concat();
        let message = alice.encrypt(GROUP, &plaintext).unwrap();
        match bob.process(GROUP, &message) {
            Ok(Event::KeysRevealed { fingerprints, .. }) => {
                assert!(fingerprints.is_empty(), "round {round}: a key that does not sign for its public half was taken");
            }
            other => panic!("round {round}: {other:?}"),
        }
    }
}
