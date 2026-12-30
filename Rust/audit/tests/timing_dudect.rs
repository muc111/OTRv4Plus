// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! dudect-style timing checks (Reparaz, Balasch, Verbauwhede 2017).
//!
//! Two input classes -- one fixed, one random -- are timed interleaved in a
//! random order, the upper tail is cropped, and Welch's t is computed. |t|
//! above ~4.5 suggests a data-dependent timing difference; above 10 it is
//! near certain. The harness proves its own sensitivity first with a
//! comparison that exits early (it must show a leak), so a quiet result on
//! the real primitives means something.
//!
//! Statistical, and noisy on a shared machine, so every test is #[ignore]:
//!
//!   cd Rust/audit && cargo test --release --test timing_dudect -- --ignored --nocapture --test-threads=1
//!
//! A clean run is evidence, not proof, of constant time; see the report.
use rand::{Rng, RngExt};
use std::hint::black_box;
use std::time::Instant;

const N: usize = 200_000;

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let m = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], mu: f64| v.iter().map(|x| (x - mu).powi(2)).sum::<f64>() / (v.len() - 1) as f64;
    let (ma, mb) = (m(a), m(b));
    (ma - mb) / (var(a, ma) / a.len() as f64 + var(b, mb) / b.len() as f64).sqrt()
}

/// Time `op` on inputs from `class(c)` for random classes; return max |t|
/// over a few crop percentiles, as dudect does.
fn measure<I, P: FnMut(bool) -> I, O: FnMut(&I)>(mut prepare: P, mut op: O, n: usize) -> f64 {
    let mut rng = rand::rng();
    let classes: Vec<bool> = (0..n).map(|_| rng.random()).collect();
    let inputs: Vec<I> = classes.iter().map(|c| prepare(*c)).collect();
    let mut t = vec![0f64; n];
    for i in 0..n {
        let s = Instant::now();
        op(&inputs[i]);
        t[i] = s.elapsed().as_nanos() as f64;
    }
    let mut sorted = t.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mut worst = 0f64;
    for pct in [0.5, 0.75, 0.9, 0.99] {
        let cut = sorted[((n as f64) * pct) as usize];
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for i in 0..n {
            if t[i] <= cut { if classes[i] { a.push(t[i]) } else { b.push(t[i]) } }
        }
        // A crop that keeps (almost) none of one class: the classes separate
        // completely, the strongest evidence there is. (welch_t needs two
        // samples of each; with fewer, `len() - 1` would underflow.)
        if a.len() < 2 || b.len() < 2 {
            worst = f64::INFINITY;
            continue;
        }
        worst = worst.max(welch_t(&a, &b).abs());
    }
    worst
}

fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    for i in 0..a.len() { if a[i] != b[i] { return false; } }
    true
}

#[test]
#[ignore]
fn control_an_early_exit_comparison_is_detected() {
    let secret = [0x5au8; 4096];
    let t = measure(
        |c| { let mut v = secret; if !c { v[0] ^= 1 } v },
        |v| { black_box(leaky_eq(black_box(v), black_box(&secret))); },
        N);
    println!("control (leaky compare, 4 KiB): max|t| = {t:.1}");
    assert!(t > 10.0, "the harness cannot see an obvious leak here (|t|={t:.1}); results below are meaningless");
}

#[test]
#[ignore]
fn ct_eq_of_a_mac_tag() {
    let secret = [0x5au8; 64];
    let t = measure(
        |c| { let mut v = secret; if !c { v[0] ^= 1 } v },
        |v| { black_box(otrv4_core::secure_mem::ct_eq(black_box(v), black_box(&secret))); },
        N);
    println!("secure_mem::ct_eq (64 B, equal vs first-byte-differs): max|t| = {t:.1}");
    assert!(t < 10.0);
}

#[test]
#[ignore]
fn verify_mac_where_a_forged_tag_differs() {
    // Accept vs reject is public (the caller acts on it); what must not
    // leak is HOW CLOSE a forgery was. Both classes are rejections: the
    // first byte wrong vs only the last byte wrong.
    let key = [7u8; 64];
    let data = [9u8; 256];
    let good = otrv4_core::kdf::hmac_sha3_512(&key, &data);
    let t = measure(
        |c| { let mut v = good; if c { v[0] ^= 1 } else { v[63] ^= 1 } v },
        |v| { black_box(otrv4_core::kdf::verify_mac(&key, &data, black_box(v)).is_ok()); },
        N);
    println!("kdf::verify_mac (reject at byte 0 vs byte 63): max|t| = {t:.1}");
    assert!(t < 10.0);
}

#[test]
#[ignore]
fn ring_sign_fixed_vs_random_secret() {
    // The signer's scalar multiplications use the secret; fixed-vs-random
    // secret is dudect's standard test for that.
    let a2 = otrv4_core::ring_sig::public_key_from_seed(&[0x22; 57]);
    let fixed = [0u8; 57];
    let t = measure(
        |c| {
            let mut s = [0u8; 57];
            if c { s = fixed } else { rand::rng().fill_bytes(&mut s) }
            let a1 = otrv4_core::ring_sig::public_key_from_seed(&s);
            (s, a1)
        },
        |(s, a1)| { black_box(otrv4_core::ring_sig::ring_sign_bytes(s, a1, &a2, b"m").unwrap()); },
        4_000);
    println!("ring_sign_bytes (fixed vs random secret seed): max|t| = {t:.1}");
    assert!(t < 10.0);
}

// ─── D2: SMP's exponentiation, as it is built ────────────────────────────────
//
// SMP's secret exponents (the SMP secret, the a2/a3 and r blinding scalars,
// the ZKP randomisers) go through crypto-bigint's FixedMontyForm::pow over the
// RFC 3526 3072-bit group (Rust/src/smp.rs, mod_exp). crypto-bigint documents
// its constant-time behaviour for a build with overflow checks off; the
// release profile the core ships with turns them on (docs/SECURITY_ISSUES.md
// D2). These time the same call, fixed exponent (zero) against random ones,
// and are run both ways (the profile comes from the environment):
//
//   cd Rust/audit
//   CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=true \
//   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
//     cargo test --release --test timing_dudect -- --ignored --nocapture --test-threads=1 mod_exp
//
// and the same with CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=false. The control
// times num-bigint's variable-time modpow the same way, and must show.

/// The SMP prime, as in Rust/src/smp.rs.
const SMP_PRIME_HEX: [&str; 8] = [
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
];

fn smp_prime_bytes() -> Vec<u8> {
    hex::decode(SMP_PRIME_HEX.concat()).expect("the SMP prime is hex")
}

fn random_exponent() -> [u8; 384] {
    let mut e = [0u8; 384];
    rand::rng().fill_bytes(&mut e);
    e
}

const N_EXP: usize = 3_000;

#[test]
#[ignore]
fn smp_mod_exp_fixed_vs_random_exponent() {
    use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
    use crypto_bigint::{Odd, U3072};
    let p = U3072::from_be_slice(&smp_prime_bytes());
    let params = FixedMontyParams::new(Odd::new(p).into_option().expect("the SMP prime is odd"));
    let g = FixedMontyForm::new(&U3072::from_u64(2), &params);
    let t = measure(
        |c| if c { U3072::ZERO } else { U3072::from_be_slice(&random_exponent()) },
        |e| { black_box(g.pow(black_box(e)).retrieve()); },
        N_EXP);
    println!("SMP mod_exp, FixedMontyForm::pow (zero vs random exponent): max|t| = {t:.1}");
    assert!(t < 10.0);
}

/// Textbook square-and-multiply: a multiplication for each 1 bit of the
/// exponent, so its time follows the exponent's weight. (num-bigint's own
/// modpow is a fixed-window Montgomery ladder and showed nothing here, so it
/// cannot serve as the control.)
fn square_and_multiply(g: &num_bigint::BigUint, e: &[u8], p: &num_bigint::BigUint) -> num_bigint::BigUint {
    let mut r = num_bigint::BigUint::from(1u8);
    for byte in e {
        for bit in (0..8).rev() {
            r = &r * &r % p;
            if (byte >> bit) & 1 == 1 {
                r = &r * g % p;
            }
        }
    }
    r
}

#[test]
#[ignore]
fn control_a_variable_time_mod_exp_is_detected() {
    let p = num_bigint::BigUint::from_bytes_be(&smp_prime_bytes());
    let g = num_bigint::BigUint::from(3u8);
    let mut one_bit = [0u8; 384];
    one_bit[0] = 0x80;
    let t = measure(
        |c| if c { one_bit } else { random_exponent() },
        |e| { black_box(square_and_multiply(&g, black_box(e), &p)); },
        N_EXP);
    println!("control, square-and-multiply (one bit set vs random exponent): max|t| = {t:.1}");
    assert!(t > 10.0, "the harness did not see a variable-time exponentiation");
}

// ── ML-KEM-1024 decapsulation (D1) ──────────────────────────────────────
//
// FIPS 203's decapsulation re-encrypts the message it recovers and compares
// the result with the ciphertext; on a mismatch it returns the
// implicit-rejection key instead. The two outcomes must take the same time,
// or a chosen-ciphertext attacker learns which ciphertexts were valid. Fixed
// class: one valid ciphertext, accepted. Random class: random ciphertexts,
// rejected. The control adds the leak the check must not have, an early-exit
// comparison of the ciphertext, and must show. D1 asks for this check on the
// code that ships and on any ml-kem release before it is taken.

const N_DECAPS: usize = 100_000;

fn mlkem_key_and_valid_ciphertext() -> (
    ml_kem::DecapsulationKey<ml_kem::MlKem1024>,
    ml_kem::Ciphertext<ml_kem::MlKem1024>,
) {
    use ml_kem::array::Array;
    let mut seed = [0u8; 64];
    rand::rng().fill_bytes(&mut seed);
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(Array::from(seed));
    let mut m = [0u8; 32];
    rand::rng().fill_bytes(&mut m);
    let (c, _k) = dk.encapsulation_key().encapsulate_deterministic(&Array::from(m));
    (dk, c)
}

fn random_ciphertext() -> ml_kem::Ciphertext<ml_kem::MlKem1024> {
    let mut c = ml_kem::Ciphertext::<ml_kem::MlKem1024>::default();
    rand::rng().fill_bytes(c.as_mut_slice());
    c
}

#[test]
#[ignore]
fn mlkem_decaps_accepted_vs_rejected_ciphertext() {
    use ml_kem::Decapsulate;
    let (dk, valid) = mlkem_key_and_valid_ciphertext();
    let t = measure(
        |c| if c { valid.clone() } else { random_ciphertext() },
        |c| { black_box(dk.decapsulate(black_box(c))); },
        N_DECAPS);
    println!("ML-KEM-1024 decapsulate (accepted vs rejected ciphertext): max|t| = {t:.1}");
    assert!(t < 10.0);
}

/// The secret the ciphertext carries: valid ciphertexts of an all-zero
/// message against valid ciphertexts of random ones. Decryption, the
/// re-encryption and its noise sampling all run on that message.
#[test]
#[ignore]
fn mlkem_decaps_fixed_vs_random_message() {
    use ml_kem::array::Array;
    use ml_kem::Decapsulate;
    let (dk, _) = mlkem_key_and_valid_ciphertext();
    let ek = dk.encapsulation_key();
    let fixed = ek.encapsulate_deterministic(&Array::from([0u8; 32])).0;
    let t = measure(
        |c| if c { fixed.clone() } else {
            let mut m = [0u8; 32];
            rand::rng().fill_bytes(&mut m);
            ek.encapsulate_deterministic(&Array::from(m)).0
        },
        |c| { black_box(dk.decapsulate(black_box(c))); },
        N_DECAPS);
    println!("ML-KEM-1024 decapsulate (zero vs random message): max|t| = {t:.1}");
    assert!(t < 10.0);
}

#[test]
#[ignore]
fn control_a_variable_time_decaps_rejection_is_detected() {
    use ml_kem::Decapsulate;
    let (dk, valid) = mlkem_key_and_valid_ciphertext();
    let t = measure(
        |c| if c { valid.clone() } else { random_ciphertext() },
        |c| {
            black_box(dk.decapsulate(black_box(c)));
            // The leak: the ciphertext compared byte by byte, stopping at
            // the first difference, as a variable-time check would.
            black_box(leaky_eq(black_box(c.as_slice()), black_box(valid.as_slice())));
        },
        N_DECAPS);
    println!("control, decapsulate + early-exit ciphertext compare: max|t| = {t:.1}");
    assert!(t > 10.0, "the harness cannot see a variable-time rejection (|t|={t:.1}); the decapsulation result means nothing");
}
