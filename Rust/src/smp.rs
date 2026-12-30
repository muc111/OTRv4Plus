// src/smp.rs - Hybrid Post-Quantum Socialist Millionaire Protocol
//
// Version: OTRv4+ v10.13.0
//
// Security model
// ==============
// The classical OTRv4 SMP (four-step Schnorr ZKPs over the 3072-bit RFC 3526
// safe prime, generator 2, order q = (p-1)/2) with every proof OTRv4 has
// (wire 0x04, rc.216), and alongside it a PQ binding layer (docs/SPEC.md
// §6.7):
//
//   SMP1  Initiator makes an ML-KEM-1024 key pair and an ML-DSA-87 key pair
//           for this run.  Sends: version || classical fields ||
//           mlkem_ek (1568) || mldsa_pk (2592).  Nothing signs SMP1.
//
//   SMP2  Responder encapsulates to mlkem_ek -> kem_ss, and derives
//           pq_binding_key = KDF_1(PQ_BRACE_KEY, PQ_BINDING_DOMAIN || kem_ss
//           || transcript tag after SMP1, 32).  Makes its own ML-DSA-87 key
//           pair and signs version || classical || mlkem_ct || mldsa_pk.
//           Sends that || mldsa_sig (4627).
//
//   SMP3  Initiator decapsulates -> kem_ss, derives the same pq_binding_key
//           (from the same SMP1-only tag), verifies SMP2's signature.
//           Signs version || classical.  Sends that || mldsa_sig.
//
//   SMP4  Responder verifies SMP3's signature, signs version || classical,
//           makes the final equality check; the initiator verifies SMP4's
//           signature and makes its own.
//
// Every signature is pure ML-DSA-87, empty FIPS 204 context, over
// len(pq_binding_key) (4 bytes BE) || pq_binding_key || the message.
//
// What the PQ layer is worth.  Its keys are fresh per run and travel
// unsigned (the initiator's in SMP1, the responder's in SMP2), so they
// authenticate no one: they tie a run's four messages to each other and to
// its SMP1.  Whoever can rewrite SMP messages substitutes its own keys and
// holds both ends' pq_binding_key without breaking ML-KEM-1024 or ML-DSA-87.
// An attacker who is not an endpoint is kept out by the session SMP runs in
// (its TLVs travel inside ratchet-encrypted data messages: X448 and
// ML-KEM-1024 both have to fall); inside it, the equality proof rests on the
// 3072-bit discrete logarithm.  Against an endpoint (a man in the middle of
// the handshake) that can take 3072-bit discrete logarithms, SMP is only as
// strong as the passphrase (SPEC §6.7).  An earlier version of this comment
// said a quantum adversary had to break the discrete logarithm, ML-KEM-1024
// and ML-DSA-87 all three; review of 2026-12-03 corrected it.
//
// Wire format
// ===========
// All messages are prefixed with a single VERSION byte:
//   0x01 = classical SMP only (backward compat, no PQ)
//   0x02 = hybrid PQ SMP, iterated SHAKE-256 secret stretch
//   0x03 = hybrid PQ SMP, Argon2id secret stretch  (v10.13.0 to rc.215)
//   0x04 = as 0x03, SMP3 with the Pa/Qa proof and both R proofs two-base
//          (rc.216).  The only version a build sends or accepts.
//
// 0x02 and 0x03 have IDENTICAL message layouts.  They differ only in
// set_secret: 0x02 stretches the passphrase alone through 50,000 SHAKE-256
// rounds, 0x03 uses Argon2id salted with the session id and both fingerprints.
// The same passphrase therefore yields different scalars under the two, which
// is exactly why this needed a version byte and not a quiet upgrade.
//
// Peers MUST agree on version.  The check is explicit at every step and fires
// before any secret is compared, so a mixed pair aborts with "version
// mismatch" rather than completing the protocol and reporting that the
// passphrases differ -- which, for a 0x02/0x03 pair, they may well not.
// No silent downgrade is possible.
//
// Memory safety
// =============
// All secret scalars (a2, a3, b2, b3, r*, secret) live in SecretVec with
// ZeroizeOnDrop.  The KEM secret key and ML-DSA signing key live in
// SecretBytes with ZeroizeOnDrop.  The pq_binding_key is a SecretBytes<32>,
// kept for the run (SMP2 to SMP4 sign and verify under it) and wiped when it
// ends (PqBundle::wipe) or is destroyed.
//
// The destroy() method overwrites all secret fields and sets phase = Aborted.
// fail_and_zeroize() calls destroy() on the third failure; before that it
// calls lifecycle.record_failure() and sets phase = Failed so the caller can
// retry after the cooldown.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyByteArray};
use zeroize::{Zeroize, ZeroizeOnDrop};
use sha3::{Sha3_512, Digest};
use sha3::digest::Update;
// SimpleHmac: hmac 0.13's Hmac needs a block-level core sha3 0.12 no longer
// exposes; SimpleHmac is the same HMAC (RFC 2104) over any Digest.
use hmac::{KeyInit, Mac, SimpleHmac as Hmac};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

// crypto-bigint 0.7 (RUSTSEC-2026-0387: 0.5's subtraction, division and
// Montgomery multiplication could branch on secret values). FixedMontyForm is
// 0.5's DynResidue renamed; the arithmetic and every value are the same
// (mod_exp_matches_reference_* below).
use crypto_bigint::{U3072, Odd};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};

use crate::error::{OtrError, Result, SafeSlice, check_wire_length};
use crate::kdf::{self, usage};
use crate::secure_mem::{SecretBytes, SecretVec};

// ─── constants ────────────────────────────────────────────────────────────────

const MAX_ATTEMPTS:         u32   = 3;
const SESSION_TIMEOUT_SECS: u64   = 2700;  // 45 minutes - accommodates I2P + hybrid PQC SMP latency
const RETRY_COOLDOWN_SECS:  u64   = 30;
const KDF_ROUNDS:           u32   = 50_000;
const SMP_PRIME_BYTES:      usize = 384;   // 3072-bit prime = 384 bytes
const SMP_SCALAR_BYTES:     usize = 384;

// ML-KEM-1024 sizes (FIPS 203)
const MLKEM_EK_SIZE:  usize = 1568;
const MLKEM_CT_SIZE:  usize = 1568;

// ML-DSA-87 sizes (FIPS 204)
const MLDSA_PUB_SIZE: usize = 2592;
const MLDSA_PRV_SIZE: usize = 4896;
const MLDSA_SIG_SIZE: usize = 4627;

// Wire version bytes
#[allow(dead_code)]
const SMP_VERSION_CLASSICAL: u8 = 0x01;
const SMP_VERSION_PQ:        u8 = 0x02;
// v10.13.0.  Identical wire layout to 0x02; the difference is entirely in how
// set_secret turns the passphrase into the scalar.  0x02 stretched the
// passphrase alone for 50,000 SHAKE-256 rounds and bound the session id and
// fingerprints in afterwards, so the expensive part contained nothing
// user-specific and was precomputable once against every user and session.
// 0x03 uses Argon2id (memory-hard) with the session id and both fingerprints
// carried in the SALT, so no precomputation survives across sessions.
const SMP_VERSION_PQ_ARGON2: u8 = 0x03;
// rc.216 (review of 2026-11-30). As 0x03 (Argon2id, hybrid PQ), with the two
// proofs OTRv4's SMP has and 0x03 did not: in SMP3 the proof that Pa and Qa
// share one exponent and carry the sender's secret (cP, D5, D6), and for Ra
// and Rb a proof that the exponent is the one in the sender's g3 share. The
// responder's equality check reads Pa, Qa and Ra; under 0x03 an initiator who
// did not know the secret could choose them so that it passed, and the
// responder showed the run as verified. Every new run is 0x04, and a peer on
// anything else is refused as a version mismatch.
const SMP_VERSION_PROVEN: u8 = 0x04;

// 0x02 and later carry the ML-KEM / ML-DSA payloads.  Only 0x01 does not.
#[inline]
fn is_pq(version: u8) -> bool {
    version == SMP_VERSION_PQ || version == SMP_VERSION_PQ_ARGON2
        || version == SMP_VERSION_PROVEN
}

// Argon2id stretches the passphrase from 0x03 on.
#[inline]
fn uses_argon2(version: u8) -> bool {
    version == SMP_VERSION_PQ_ARGON2 || version == SMP_VERSION_PROVEN
}

// Argon2id parameters for the SMP passphrase stretch (wire version 0x03).
//
// These are part of the WIRE FORMAT.  Both peers must use identical values or
// they derive different scalars and SMP fails with a bare "no match", which
// looks exactly like a wrong passphrase.  Changing any of them needs a new
// version byte, the same as changing the algorithm.
//
// 64 MiB / t=3 / p=4 matches the at-rest parameters in otrv4+.py::_derive_key,
// deliberately: two different cost profiles in one codebase is one more thing
// to get wrong.  This runs once per SMP verification, not per message, and the
// SMP session timeout is 45 minutes, so a second or two on an old handset is
// not a problem.
const ARGON2_M_COST_KIB: u32 = 65_536;  // 64 MiB
const ARGON2_T_COST:     u32 = 3;
const ARGON2_P_COST:     u32 = 4;

// Domain label for the deterministic Argon2id salt.  The salt cannot be random:
// both peers must derive the same scalar and there is no message in which to
// carry one.  It is bound to the session id and both fingerprints instead,
// which is what kills the precomputation.
const ARGON2_SALT_DOMAIN: &[u8] = b"OTRv4+SMP-ARGON2-SALT-v3\x00";

// Domain label mixed into pq_binding_key derivation
const PQ_BINDING_DOMAIN: &[u8] = b"OTRv4+SMP-PQ-BIND-v1\x00";

// ─── 3072-bit SMP group (OTRv4 §5.3) ─────────────────────────────────────────

static SMP_PRIME: LazyLock<num_bigint::BigUint> = LazyLock::new(|| {
    num_bigint::BigUint::parse_bytes(
        b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
          29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
          EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
          E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
          EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D\
          C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F\
          83655D23DCA3AD961C62F356208552BB9ED529077096966D\
          670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
          E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9\
          DE2BCBF6955817183995497CEA956AE515D2261898FA0510\
          15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64\
          ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\
          ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B\
          F12FFA06D98A0864D87602733EC86A64521F2B18177B200C\
          BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31\
          43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
        16,
    ).expect("SMP prime literal is valid hex")
});

static SMP_ORDER: LazyLock<num_bigint::BigUint> = LazyLock::new(|| {
    (SMP_PRIME.clone() - 1u64) >> 1
});

static SMP_GEN: LazyLock<num_bigint::BigUint> = LazyLock::new(|| {
    num_bigint::BigUint::from(2u8)
});

static SMP_PRIME_CT: LazyLock<U3072> = LazyLock::new(|| {
    let be = pad_be_384(&SMP_PRIME.to_bytes_be());
    U3072::from_be_slice(&be)
});

// LIMBS from the type, not 48: a 32-bit target (armeabi-v7a) has 96 limbs.
static SMP_MONTY: LazyLock<FixedMontyParams<{ U3072::LIMBS }>> = LazyLock::new(|| {
    let modulus = Odd::new(*SMP_PRIME_CT).into_option().expect("the SMP prime is odd");
    FixedMontyParams::new(modulus)
});

/// The group order q = (p - 1) / 2, for constant-time scalar arithmetic.
/// q is odd (p is a safe prime), so it is a valid Montgomery modulus.
static SMP_ORDER_MONTY: LazyLock<FixedMontyParams<{ U3072::LIMBS }>> = LazyLock::new(|| {
    let be = pad_be_384(&SMP_ORDER.to_bytes_be());
    let q = U3072::from_be_slice(&be);
    let modulus = Odd::new(q).into_option().expect("the SMP group order is odd");
    FixedMontyParams::new(modulus)
});

/// A value mod q, from big-endian bytes, without a `num_bigint` copy.
/// The padded copy is wiped here; the caller wipes the result.
fn scalar_mod_q(bytes: &[u8]) -> FixedMontyForm<{ U3072::LIMBS }> {
    let mut padded = pad_be_384(bytes);
    let mut int = U3072::from_be_slice(&padded);
    let out = FixedMontyForm::new(&int, &SMP_ORDER_MONTY);
    padded.zeroize();
    int.zeroize();
    out
}

/// The Schnorr response `d = (r - c * x) mod q`, in constant time.
///
/// Review F2 (2026-11-11): this was `num_bigint` arithmetic -- variable-time
/// multiply and modulo on the secret `x` (the SMP secret itself in d6, the
/// a2/a3/b2/b3/r4 exponents elsewhere) and on the nonce `r`, with heap
/// copies of both freed unwiped. Montgomery arithmetic mod q takes the same
/// time for every value, and every intermediate is zeroized. The output is
/// the minimal big-endian encoding `num_bigint::to_bytes_be` gave (`[0]` for
/// zero), so the wire format is unchanged; trimming it works on the public
/// result only.
fn zkp_response(r: &[u8], c: &[u8], x: &[u8]) -> Vec<u8> {
    let mut r_m = scalar_mod_q(r);
    let mut c_m = scalar_mod_q(c);
    let mut x_m = scalar_mod_q(x);
    // By reference on purpose: the forms are Copy, and by-value operands
    // would leave extra, unwiped copies of x and r on the stack.
    #[allow(clippy::op_ref)]
    let mut cx = &c_m * &x_m;
    #[allow(clippy::op_ref)]
    let mut d_m = &r_m - &cx;
    let mut d = d_m.retrieve();
    let full = d.to_be_bytes();
    let bytes: &[u8] = full.as_ref();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    let out = bytes[first..].to_vec();
    r_m.zeroize(); c_m.zeroize(); x_m.zeroize(); cx.zeroize(); d_m.zeroize(); d.zeroize();
    out
}

fn pad_be_384(raw: &[u8]) -> [u8; 384] {
    let mut out = [0u8; 384];
    let n = raw.len().min(384);
    out[384 - n..].copy_from_slice(&raw[raw.len() - n..]);
    out
}

// ─── phase enum ───────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum SmpPhase {
    Idle,
    /// SMP1 arrived while no secret was set.
    ///
    /// The alternative was to abort, which is what this engine used to do, and
    /// it made a setup problem look like a protocol failure: the initiator was
    /// told SMP had been aborted when in truth the responder had simply never
    /// been given the passphrase.  Holding the message instead lets the
    /// responder supply it and answer the SMP1 that already arrived, so the
    /// run continues rather than restarting.
    ///
    /// This is a LOCAL state.  Nothing about it goes on the wire, and the only
    /// way out of it is `resume_held_smp1_generate_smp2` (after the secret is
    /// set) or `discard_held_smp1`.
    SecretRequired,
    AwaitingMsg2,
    AwaitingMsg3,
    AwaitingMsg4,
    Verified,
    Failed,
    Aborted,
}

// ─── transcript accumulator ───────────────────────────────────────────────────
//
// HMAC-SHA3-512 keyed with the session_id itself, zero-padded (or cut) to
// 64 bytes; not a hash of it (SPEC §6.10).  Every message's wire bytes are
// fed in order: SMP1, SMP2, SMP3, SMP4.  One tag is used: the one after
// SMP1, which goes into pq_binding_key (derive_binding_key) on both sides.
// The later tags enter no key or signature.  An earlier version of this
// comment said the running tag went into every ML-DSA-87 signature; no
// build has done that, and changing it now would change the wire.

struct SmpTranscript {
    mac:       Hmac<Sha3_512>,
    finalized: bool,
    current:   [u8; 64],   // tag after the most recent feed()
}

impl SmpTranscript {
    fn new(session_id: &[u8]) -> Self {
        let mut key = [0u8; 64];
        let n = session_id.len().min(64);
        key[..n].copy_from_slice(&session_id[..n]);
        let mac = Hmac::<Sha3_512>::new_from_slice(&key)
            .expect("HMAC-SHA3-512 accepts any key length");
        Self { mac, finalized: false, current: [0u8; 64] }
    }

    /// Feed one message's wire bytes into the running transcript.
    fn feed(&mut self, wire_bytes: &[u8]) {
        if self.finalized {
            return;
        }
        Update::update(&mut self.mac, wire_bytes);
        // Snapshot the current tag without consuming the MAC so further
        // feeds are still possible.  We clone and finalize a side-copy.
        let snapshot = self.mac.clone().finalize().into_bytes();
        self.current.copy_from_slice(&snapshot);
    }

    /// Return the current transcript tag (additional data for ML-DSA).
    fn current_tag(&self) -> &[u8; 64] {
        &self.current
    }
}

impl Drop for SmpTranscript {
    fn drop(&mut self) {
        self.current.zeroize();
        self.finalized = true;
    }
}

// ─── rate-limit / lifecycle ───────────────────────────────────────────────────

struct SmpLifecycle {
    created_at:    Instant,
    last_failure:  Option<Instant>,
    attempt_count: u32,
}

impl SmpLifecycle {
    fn new() -> Self {
        Self { created_at: Instant::now(), last_failure: None, attempt_count: 0 }
    }

    fn check_not_expired(&self) -> Result<()> {
        if self.created_at.elapsed() > Duration::from_secs(SESSION_TIMEOUT_SECS) {
            return Err(OtrError::Smp("SMP session expired (45-minute limit)"));
        }
        Ok(())
    }

    fn check_rate_limit(&self) -> Result<()> {
        if self.attempt_count >= MAX_ATTEMPTS {
            return Err(OtrError::Smp("SMP aborted: max attempt limit exceeded"));
        }
        if let Some(last) = self.last_failure {
            if last.elapsed() < Duration::from_secs(RETRY_COOLDOWN_SECS) {
                return Err(OtrError::Smp("SMP retry too soon: cooldown in effect"));
            }
        }
        Ok(())
    }

    fn record_failure(&mut self) {
        self.attempt_count += 1;
        self.last_failure = Some(Instant::now());
    }
}

// ─── PQ key bundle held during the SMP exchange ───────────────────────────────
//
// The initiator owns a (mlkem_ek, mlkem_sk) pair generated at SMP1.
// The responder encapsulates to mlkem_ek and sends back mlkem_ct plus its
// ML-DSA-87 public key.  Both sides derive pq_binding_key from kem_ss and
// use it as additional data in all subsequent ML-DSA-87 sign/verify calls.
//
// All fields use ZeroizeOnDrop wrappers via SecretBytes / SecretVec.

#[derive(ZeroizeOnDrop)]
struct PqBundle {
    // Initiator's KEM keypair (present on initiator side after SMP1)
    mlkem_sk:        Option<SecretVec>,        // 3168-byte ML-KEM-1024 secret key
    mlkem_ek:        Option<Vec<u8>>,          // 1568-byte encapsulation key (public)

    // Responder's KEM ciphertext (present on responder after encaps, initiator after SMP2)
    mlkem_ct:        Option<Vec<u8>>,          // 1568-byte ciphertext

    // ML-DSA-87 signing keypair for this SMP session (both sides generate one)
    mldsa_sk:        Option<SecretBytes<MLDSA_PRV_SIZE>>,
    mldsa_pk:        Option<Vec<u8>>,          // 2592-byte public key
    peer_mldsa_pk:   Option<Vec<u8>>,          // peer's 2592-byte public key

    // Derived PQ binding key (32 bytes, wiped after each use)
    // Both sides derive this after KEM encaps/decaps.
    pq_binding_key:  Option<SecretBytes<32>>,
}

impl PqBundle {
    fn none() -> Self {
        Self {
            mlkem_sk: None, mlkem_ek: None, mlkem_ct: None,
            mldsa_sk: None, mldsa_pk: None, peer_mldsa_pk: None,
            pq_binding_key: None,
        }
    }

    /// Generate fresh ML-KEM-1024 and ML-DSA-87 keypairs.
    fn generate() -> Result<Self> {
        let (ek, sk_bytes) = mlkem_keygen()?;
        let (pk_bytes, sk_dsa) = mldsa_keygen()?;
        Ok(Self {
            mlkem_sk: Some(SecretVec::from_slice(&sk_bytes)),
            mlkem_ek: Some(ek),
            mlkem_ct: None,
            mldsa_sk: Some(sk_dsa),
            mldsa_pk: Some(pk_bytes),
            peer_mldsa_pk: None,
            pq_binding_key: None,
        })
    }

    /// Responder: generate ML-DSA-87 keypair only (no KEM keypair on responder side).
    fn generate_responder() -> Result<Self> {
        let (pk_bytes, sk_dsa) = mldsa_keygen()?;
        Ok(Self {
            mlkem_sk: None, mlkem_ek: None, mlkem_ct: None,
            mldsa_sk: Some(sk_dsa),
            mldsa_pk: Some(pk_bytes),
            peer_mldsa_pk: None,
            pq_binding_key: None,
        })
    }

    /// Derive and store pq_binding_key from a KEM shared secret and the
    /// current transcript tag.  Wipes kem_ss immediately after use.
    fn derive_binding_key(&mut self, kem_ss: &[u8], transcript_tag: &[u8; 64]) {
        let mut ikm = Vec::with_capacity(
            PQ_BINDING_DOMAIN.len() + kem_ss.len() + 64,
        );
        ikm.extend_from_slice(PQ_BINDING_DOMAIN);
        ikm.extend_from_slice(kem_ss);
        ikm.extend_from_slice(transcript_tag);
        let raw = kdf::kdf_1(usage::PQ_BRACE_KEY, &ikm, 32);
        ikm.zeroize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        self.pq_binding_key = Some(SecretBytes::new(arr));
    }

    /// Sign `wire_bytes` with ML-DSA-87.  Uses pq_binding_key as the
    /// context byte-string passed to the ML-DSA-87 context-API.
    /// Returns the 4627-byte detached signature.
    fn sign(&self, wire_bytes: &[u8]) -> Result<Vec<u8>> {
        let sk = self.mldsa_sk.as_ref()
            .ok_or(OtrError::Smp("PQ sign: no ML-DSA signing key"))?;
        let ctx = self.pq_binding_key.as_ref()
            .ok_or(OtrError::Smp("PQ sign: pq_binding_key not derived yet"))?;
        mldsa_sign_with_context(sk.expose(), wire_bytes, ctx.expose())
    }

    /// Verify an ML-DSA-87 signature from the peer.
    fn verify(&self, wire_bytes: &[u8], sig: &[u8]) -> Result<()> {
        let pk = self.peer_mldsa_pk.as_ref()
            .ok_or(OtrError::Smp("PQ verify: no peer ML-DSA public key"))?;
        let ctx = self.pq_binding_key.as_ref()
            .ok_or(OtrError::Smp("PQ verify: pq_binding_key not derived yet"))?;
        mldsa_verify_with_context(pk, wire_bytes, sig, ctx.expose())
    }

    /// Wipe all secret material (called by destroy()).
    fn wipe(&mut self) {
        self.mlkem_sk       = None;
        self.mldsa_sk       = None;
        self.pq_binding_key = None;
        // Public material can stay but there is no reason to keep it
        self.mlkem_ek     = None;
        self.mlkem_ct     = None;
        self.mldsa_pk     = None;
        self.peer_mldsa_pk = None;
    }
}

// ─── ML-KEM-1024 helpers ──────────────────────────────────────────────────────

fn mlkem_keygen() -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> {
    // FIPS 203 ML-KEM-1024, the pure-Rust `ml-kem` crate (crate::mlkem).
    // Returns (ek 1568, expanded dk 3168).
    Ok(crate::mlkem::raw_keypair())
}

fn mlkem_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, SecretVec)> {
    if ek.len() != MLKEM_EK_SIZE {
        return Err(OtrError::TooShort { need: MLKEM_EK_SIZE, got: ek.len() });
    }
    // Returns (ciphertext, shared secret).
    let (ct_bytes, ss_bytes) = crate::mlkem::raw_encapsulate(ek).ok_or(OtrError::MlKem)?;
    Ok((ct_bytes, SecretVec::from_slice(&ss_bytes)))  // ss_bytes is wiped on drop
}

fn mlkem_decapsulate(sk_bytes: &[u8], ct_bytes: &[u8]) -> Result<SecretVec> {
    if ct_bytes.len() != MLKEM_CT_SIZE {
        return Err(OtrError::TooShort { need: MLKEM_CT_SIZE, got: ct_bytes.len() });
    }
    let ss_bytes = crate::mlkem::raw_decapsulate(sk_bytes, ct_bytes).ok_or(OtrError::MlKem)?;
    Ok(SecretVec::from_slice(&ss_bytes))  // ss_bytes is wiped on drop
}

// ─── ML-DSA-87 helpers ────────────────────────────────────────────────────────

fn mldsa_keygen() -> Result<(Vec<u8>, SecretBytes<MLDSA_PRV_SIZE>)> {
    // FIPS 204 ML-DSA-87, the pure-Rust `ml-dsa` crate (crate::mldsa).
    // Returns (pk 2592, expanded sk 4896).
    let (pk_bytes, mut sk_raw) = crate::mldsa::raw_keypair();
    let mut arr = [0u8; MLDSA_PRV_SIZE];
    if sk_raw.len() != MLDSA_PRV_SIZE {
        sk_raw.zeroize();
        return Err(OtrError::MlDsa);
    }
    arr.copy_from_slice(&sk_raw);
    sk_raw.zeroize();
    let sk = SecretBytes::new(arr);
    arr.zeroize(); // `arr` is Copy: the move above left this copy behind
    Ok((pk_bytes, sk))
}

/// Sign with ML-DSA-87, binding pq_binding_key into the signed message.
/// The binding key is prepended to the message before signing (pure
/// ML-DSA, empty FIPS 204 context), so signatures produced under different
/// binding keys cannot be confused. This is domain separation in the
/// message, NOT the FIPS 204 context: that is encoded as
/// `0 || len(ctx) || ctx || M`, and the ml-dsa crate does offer it
/// (as the M' prefix of `sign_internal`). Changing to it would change the wire
/// (audit 2026-10-26; docs/CRYPTOGRAPHER_QUESTIONS.md Q7).
fn mldsa_sign_with_context(
    sk_bytes: &[u8],
    message:  &[u8],
    context:  &[u8],
) -> Result<Vec<u8>> {
    if sk_bytes.len() != MLDSA_PRV_SIZE {
        return Err(OtrError::MlDsa);
    }

    // Construct the input that will be signed: context_len (4 bytes BE)
    // || context || message.  Both sides must use the same construction.
    // This is the domain separation in the MESSAGE; the FIPS 204 context is
    // empty (crate::mldsa::raw_sign), as before.
    let ctx_len = (context.len() as u32).to_be_bytes();
    let mut input = Vec::with_capacity(4 + context.len() + message.len());
    input.extend_from_slice(&ctx_len);
    input.extend_from_slice(context);
    input.extend_from_slice(message);

    let out = crate::mldsa::raw_sign(sk_bytes, &input).ok_or(OtrError::MlDsa);
    input.zeroize();
    out
}

/// Verify with ML-DSA-87 using the same context construction.
fn mldsa_verify_with_context(
    pk_bytes: &[u8],
    message:  &[u8],
    sig_bytes: &[u8],
    context:  &[u8],
) -> Result<()> {
    if pk_bytes.len() != MLDSA_PUB_SIZE {
        return Err(OtrError::TooShort { need: MLDSA_PUB_SIZE, got: pk_bytes.len() });
    }
    if sig_bytes.len() != MLDSA_SIG_SIZE {
        return Err(OtrError::TooShort { need: MLDSA_SIG_SIZE, got: sig_bytes.len() });
    }

    let ctx_len = (context.len() as u32).to_be_bytes();
    let mut input = Vec::with_capacity(4 + context.len() + message.len());
    input.extend_from_slice(&ctx_len);
    input.extend_from_slice(context);
    input.extend_from_slice(message);

    let ok = crate::mldsa::raw_verify(pk_bytes, &input, sig_bytes);
    input.zeroize();
    if ok { Ok(()) } else { Err(OtrError::SignatureInvalid) }
}

// ─── core SMP state ───────────────────────────────────────────────────────────

#[derive(ZeroizeOnDrop)]
pub struct SmpState {
    // Classical secret scalars (all ZeroizeOnDrop via SecretVec)
    secret: SecretVec,
    a2: SecretVec, a3: SecretVec,
    b2: SecretVec, b3: SecretVec,
    r2: SecretVec, r3: SecretVec, r4: SecretVec, r5: SecretVec, r6: SecretVec,
    r2b: SecretVec, r3b: SecretVec, r4b: SecretVec, r5b: SecretVec, r6b: SecretVec,

    // Classical group elements (public, not secret)
    #[zeroize(skip)] g2a: Option<Vec<u8>>,
    #[zeroize(skip)] g3a: Option<Vec<u8>>,
    #[zeroize(skip)] g2b: Option<Vec<u8>>,
    #[zeroize(skip)] g3b: Option<Vec<u8>>,
    #[zeroize(skip)] g2:  Option<Vec<u8>>,
    #[zeroize(skip)] g3:  Option<Vec<u8>>,
    #[zeroize(skip)] pa:  Option<Vec<u8>>,
    #[zeroize(skip)] qa:  Option<Vec<u8>>,
    #[zeroize(skip)] pb:  Option<Vec<u8>>,
    #[zeroize(skip)] qb:  Option<Vec<u8>>,

    // State
    #[zeroize(skip)] pub phase:        SmpPhase,
    /// SMP1 received before a secret was available, kept so it can be
    /// answered rather than made to arrive again.  Not secret -- it is a
    /// message the peer broadcast to us -- so it is not zeroized; it is
    /// bounded and dropped on `destroy`.
    #[zeroize(skip)] held_smp1:        Option<Vec<u8>>,
    #[zeroize(skip)] pub is_initiator: bool,
    #[zeroize(skip)] question:         Option<String>,
    #[zeroize(skip)] session_id:       Option<Vec<u8>>,
    #[zeroize(skip)] our_fp:           Option<Vec<u8>>,
    #[zeroize(skip)] peer_fp:          Option<Vec<u8>>,
    #[zeroize(skip)] lifecycle:        SmpLifecycle,
    #[zeroize(skip)] transcript:       Option<SmpTranscript>,

    // PQ bundle (ZeroizeOnDrop internally)
    #[zeroize(skip)] pq: PqBundle,

    // Wire version negotiated for this session
    #[zeroize(skip)] version: u8,
}

impl SmpState {
    pub fn new(is_initiator: bool) -> Self {
        let e = || SecretVec::new(vec![]);
        Self {
            secret: e(),
            a2: e(), a3: e(), b2: e(), b3: e(),
            r2: e(), r3: e(), r4: e(), r5: e(), r6: e(),
            r2b: e(), r3b: e(), r4b: e(), r5b: e(), r6b: e(),
            g2a: None, g3a: None, g2b: None, g3b: None, g2: None, g3: None,
            pa: None, qa: None, pb: None, qb: None,
            phase: SmpPhase::Idle,
            held_smp1: None,
            is_initiator,
            question: None,
            session_id: None,
            our_fp: None,
            peer_fp: None,
            lifecycle: SmpLifecycle::new(),
            transcript: None,
            pq: PqBundle::none(),
            version: SMP_VERSION_PROVEN,      // hybrid PQ + Argon2id + full proofs
        }
    }

    fn guard(&mut self) -> Result<()> {
        if self.phase == SmpPhase::Aborted {
            return Err(OtrError::Smp("SMP session permanently aborted"));
        }
        self.lifecycle.check_not_expired()?;
        self.lifecycle.check_rate_limit()?;
        Ok(())
    }

    pub fn destroy(&mut self) {
        let e = || SecretVec::new(vec![]);
        self.secret = e();
        self.a2 = e(); self.a3 = e(); self.b2 = e(); self.b3 = e();
        self.r2 = e(); self.r3 = e(); self.r4 = e(); self.r5 = e(); self.r6 = e();
        self.r2b = e(); self.r3b = e(); self.r4b = e(); self.r5b = e(); self.r6b = e();
        self.transcript = None;
        self.g2a = None; self.g3a = None; self.g2b = None;
        self.g3b = None; self.g2 = None; self.g3 = None;
        self.pa = None; self.qa = None; self.pb = None; self.qb = None;
        self.session_id = None; self.our_fp = None; self.peer_fp = None;
        self.held_smp1 = None;
        self.pq.wipe();
        self.phase = SmpPhase::Aborted;
    }

    fn fail_and_zeroize(&mut self, err: OtrError) -> OtrError {
        self.lifecycle.record_failure();
        if self.lifecycle.attempt_count >= MAX_ATTEMPTS {
            self.destroy();
        } else {
            self.mark_failed();
        }
        err
    }

    /// End a run as Failed. The secret it used is forgotten with it: a
    /// failed run's passphrase is either wrong or was answered by the wrong
    /// party, and keeping it would answer the next SMP1 with it silently.
    /// The attempt count and cooldown are the lifecycle's and survive.
    fn mark_failed(&mut self) {
        self.secret = SecretVec::new(vec![]);
        self.phase = SmpPhase::Failed;
    }

    /// Per-run material only: exponents, received elements, the transcript,
    /// a held SMP1 and the PQ bundle. Not the secret, not the binding, not
    /// the lifecycle.
    fn clear_run(&mut self) {
        let e = || SecretVec::new(vec![]);
        self.a2 = e(); self.a3 = e(); self.b2 = e(); self.b3 = e();
        self.r2 = e(); self.r3 = e(); self.r4 = e(); self.r5 = e(); self.r6 = e();
        self.r2b = e(); self.r3b = e(); self.r4b = e(); self.r5b = e(); self.r6b = e();
        self.transcript = None;
        self.g2a = None; self.g3a = None; self.g2b = None;
        self.g3b = None; self.g2 = None; self.g3 = None;
        self.pa = None; self.qa = None; self.pb = None; self.qb = None;
        self.held_smp1 = None;
        self.question = None;
        self.pq.wipe();
    }

    /// Leave a finished-unsuccessfully run (Failed, or Aborted by either
    /// side) so a new run can begin, from either side.
    ///
    /// Before this existed such a run was terminal for the session: the
    /// responder's `hold_smp1` and `process_smp1_generate_smp2` require Idle,
    /// and `guard()` refuses everything once Aborted, so every retry after
    /// one wrong passphrase or one cancelled prompt was refused -- or,
    /// through the Python race path, silently ignored by the side with the
    /// lower fingerprint.
    ///
    /// This is no way around the rate limit. The attempt count and cooldown
    /// live in the lifecycle, which is kept; `guard()` on the next step still
    /// enforces the cooldown; and once the attempt limit is reached the
    /// engine stays Aborted for good, as `fail_and_zeroize` intends.
    pub fn restart_after_failure(&mut self) -> Result<()> {
        match self.phase {
            SmpPhase::Idle => Ok(()),
            SmpPhase::Failed | SmpPhase::Aborted => {
                if self.lifecycle.attempt_count >= MAX_ATTEMPTS {
                    return Err(OtrError::Smp("SMP aborted: max attempt limit exceeded"));
                }
                self.clear_run();
                self.phase = SmpPhase::Idle;
                Ok(())
            }
            _ => Err(OtrError::Smp("SMP run has not ended: cannot restart it")),
        }
    }

    // ─── classical math helpers ──────────────────────────────────────────────

    fn fixed_bytes(val: &num_bigint::BigUint, len: usize) -> Vec<u8> {
        let raw = val.to_bytes_be();
        if raw.len() >= len { return raw; }
        let mut padded = vec![0u8; len - raw.len()];
        padded.extend_from_slice(&raw);
        padded
    }

    fn fe_bytes(val: &num_bigint::BigUint) -> Vec<u8> {
        Self::fixed_bytes(val, SMP_PRIME_BYTES)
    }

    /// Constant-time modular exponentiation via crypto-bigint FixedMontyForm.
    fn mod_exp(
        base:    &num_bigint::BigUint,
        exp_bytes: &[u8],
        _modulus: &num_bigint::BigUint,
    ) -> num_bigint::BigUint {
        let base_ct = Self::biguint_to_u3072(base);
        // The exponent is usually secret (a2, a3, r4, the SMP scalar, ...):
        // wipe the padded copy and the U3072 copy once the power is taken.
        let mut exp_be = pad_be_384(exp_bytes);
        let mut exp_ct = U3072::from_be_slice(&exp_be);
        exp_be.zeroize();
        let base_m  = FixedMontyForm::new(&base_ct, &SMP_MONTY);
        let res_m   = base_m.pow(&exp_ct);
        exp_ct.zeroize();
        Self::u3072_to_biguint(&res_m.retrieve())
    }

    fn mod_inv(val: &num_bigint::BigUint) -> num_bigint::BigUint {
        let p_minus_2 = &*SMP_PRIME - 2u8;
        Self::mod_exp(val, &p_minus_2.to_bytes_be(), &SMP_PRIME)
    }

    fn biguint_to_u3072(v: &num_bigint::BigUint) -> U3072 {
        U3072::from_be_slice(&pad_be_384(&v.to_bytes_be()))
    }

    fn u3072_to_biguint(v: &U3072) -> num_bigint::BigUint {
        num_bigint::BigUint::from_bytes_be(v.to_be_bytes().as_ref())
    }

    fn zkp_challenge(version: u8, commitment: &[u8], statement: &[u8]) -> num_bigint::BigUint {
        let mut h = Sha3_512::new();
        Digest::update(&mut h, [version]);
        Digest::update(&mut h, commitment);
        Digest::update(&mut h, statement);
        num_bigint::BigUint::from_bytes_be(&h.finalize()) % &*SMP_ORDER
    }

    fn compute_zkp(
        version:   u8,
        r_bytes:   &[u8],
        exp_bytes: &[u8],
        base_val:  &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        Self::compute_zkp_custom_base(version, r_bytes, exp_bytes, base_val, &SMP_GEN)
    }

    fn compute_zkp_custom_base(
        version:   u8,
        r_bytes:   &[u8],
        exp_bytes: &[u8],
        base_val:  &[u8],
        base:      &num_bigint::BigUint,
    ) -> (Vec<u8>, Vec<u8>) {
        let commitment   = Self::mod_exp(base, r_bytes, &SMP_PRIME);
        let commitment_b = Self::fe_bytes(&commitment);
        let c            = Self::zkp_challenge(version, &commitment_b, base_val);
        let c_b          = c.to_bytes_be();
        let d            = zkp_response(r_bytes, &c_b, exp_bytes);
        (c_b, d)
    }

    /// A proof's challenge or response as the peer sent it must be a value
    /// in [0, q) in at most the size of q (audit 2026-11-29, H1), as libotr
    /// requires of exponents. Without this a response padded with extra
    /// leading bytes still verified (`pad_be_384` keeps the low 384 bytes),
    /// so one proof had many accepted encodings. That gave a forger nothing
    /// (the value used is the same), but nothing in SMP should accept a
    /// field it would never send.
    fn check_scalar(bytes: &[u8]) -> Result<()> {
        if bytes.len() > SMP_SCALAR_BYTES
            || num_bigint::BigUint::from_bytes_be(bytes) >= *SMP_ORDER
        {
            return Err(OtrError::SmpRange);
        }
        Ok(())
    }

    fn verify_zkp(version: u8, c_bytes: &[u8], d_bytes: &[u8], base_val: &[u8]) -> Result<()> {
        Self::verify_zkp_custom_base(version, c_bytes, d_bytes, base_val, &SMP_GEN)
    }

    fn verify_zkp_custom_base(
        version:  u8,
        c_bytes:  &[u8],
        d_bytes:  &[u8],
        base_val: &[u8],
        base:     &num_bigint::BigUint,
    ) -> Result<()> {
        Self::check_scalar(c_bytes)?;
        Self::check_scalar(d_bytes)?;
        let c  = num_bigint::BigUint::from_bytes_be(c_bytes);
        let bv = num_bigint::BigUint::from_bytes_be(base_val);
        let gd = Self::mod_exp(base, d_bytes, &SMP_PRIME);
        let gc = Self::mod_exp(&bv, &c.to_bytes_be(), &SMP_PRIME);
        let gr = (gd * gc) % &*SMP_PRIME;
        let c2 = Self::zkp_challenge(version, &Self::fe_bytes(&gr), base_val);
        if crate::secure_mem::ct_eq(&c.to_bytes_be(), &c2.to_bytes_be()) {
            Ok(())
        } else {
            Err(OtrError::Smp("ZKP verification failed"))
        }
    }

    /// The proof that P = g3^r and Q = g1^r g2^x for one exponent r and the
    /// sender's secret x (OTRv4's SMP: cP, D5, D6). Bob's, version 5,
    /// is in SMP2 (Pb, Qb); Alice's, version 6, in SMP3 (Pa, Qa). `r5` and
    /// `r6` are fresh exponents. From 0x04 the challenge also covers P and
    /// Q themselves, not only the commitments.
    #[allow(clippy::too_many_arguments)]
    fn compute_pq_proof(
        version: u8, r5: &[u8], r6: &[u8], r: &[u8], x: &[u8],
        p_val: &[u8], q_val: &[u8],
        g2: &num_bigint::BigUint, g3: &num_bigint::BigUint,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let t1 = Self::mod_exp(g3, r5, &SMP_PRIME);
        let t2 = (Self::mod_exp(&SMP_GEN, r5, &SMP_PRIME)
                  * Self::mod_exp(g2, r6, &SMP_PRIME)) % &*SMP_PRIME;
        let cp = Self::pq_challenge(version, &t1, &t2, p_val, q_val).to_bytes_be();
        let d5 = zkp_response(r5, &cp, r);
        let d6 = zkp_response(r6, &cp, x);
        (cp, d5, d6)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_pq_proof(
        version: u8, cp: &[u8], d5: &[u8], d6: &[u8], p_val: &[u8], q_val: &[u8],
        g2: &num_bigint::BigUint, g3: &num_bigint::BigUint,
    ) -> Result<()> {
        Self::check_scalar(cp)?;
        Self::check_scalar(d5)?;
        Self::check_scalar(d6)?;
        let p_n = num_bigint::BigUint::from_bytes_be(p_val);
        let q_n = num_bigint::BigUint::from_bytes_be(q_val);
        let t1 = (Self::mod_exp(g3, d5, &SMP_PRIME)
                  * Self::mod_exp(&p_n, cp, &SMP_PRIME)) % &*SMP_PRIME;
        let t2 = (Self::mod_exp(&SMP_GEN, d5, &SMP_PRIME)
                  * Self::mod_exp(g2, d6, &SMP_PRIME) % &*SMP_PRIME
                  * Self::mod_exp(&q_n, cp, &SMP_PRIME)) % &*SMP_PRIME;
        let check = Self::pq_challenge(version, &t1, &t2, p_val, q_val);
        let cp_n = num_bigint::BigUint::from_bytes_be(cp);
        if crate::secure_mem::ct_eq(&cp_n.to_bytes_be(), &check.to_bytes_be()) {
            Ok(())
        } else if version == 5 {
            Err(OtrError::Smp("Pb/Qb ZKP verification failed"))
        } else {
            Err(OtrError::Smp("Pa/Qa ZKP verification failed"))
        }
    }

    fn pq_challenge(
        version: u8, t1: &num_bigint::BigUint, t2: &num_bigint::BigUint,
        p_val: &[u8], q_val: &[u8],
    ) -> num_bigint::BigUint {
        let mut commitment = Self::fe_bytes(t1);
        commitment.extend_from_slice(&Self::fe_bytes(t2));
        let mut statement = Self::fe_bytes(&num_bigint::BigUint::from_bytes_be(p_val));
        statement.extend_from_slice(&Self::fe_bytes(&num_bigint::BigUint::from_bytes_be(q_val)));
        Self::zkp_challenge(version, &commitment, &statement)
    }

    /// The proof for R = (Qa/Qb)^x that x is the exponent of the sender's g3
    /// share, g3x = g1^x: log_g1(g3x) == log_base(R) (OTRv4's SMP: cR,
    /// D7). Alice's, version 7, is in SMP3 (Ra, x = a3); Bob's, version 8, in
    /// SMP4 (Rb, x = b3). A proof of knowledge of log_base(R) alone, which
    /// is what 0x03 had, lets the sender use any exponent it likes.
    fn compute_eq_proof(
        version: u8, r7: &[u8], x: &[u8], g3x: &[u8],
        base: &num_bigint::BigUint, r_val: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let t1 = Self::mod_exp(&SMP_GEN, r7, &SMP_PRIME);
        let t2 = Self::mod_exp(base, r7, &SMP_PRIME);
        let c = Self::eq_challenge(version, &t1, &t2, g3x, base, r_val).to_bytes_be();
        let d = zkp_response(r7, &c, x);
        (c, d)
    }

    fn verify_eq_proof(
        version: u8, c: &[u8], d: &[u8], g3x: &[u8],
        base: &num_bigint::BigUint, r_val: &[u8],
    ) -> Result<()> {
        Self::check_scalar(c)?;
        Self::check_scalar(d)?;
        let g3x_n = num_bigint::BigUint::from_bytes_be(g3x);
        let r_n   = num_bigint::BigUint::from_bytes_be(r_val);
        let t1 = (Self::mod_exp(&SMP_GEN, d, &SMP_PRIME)
                  * Self::mod_exp(&g3x_n, c, &SMP_PRIME)) % &*SMP_PRIME;
        let t2 = (Self::mod_exp(base, d, &SMP_PRIME)
                  * Self::mod_exp(&r_n, c, &SMP_PRIME)) % &*SMP_PRIME;
        let check = Self::eq_challenge(version, &t1, &t2, g3x, base, r_val);
        let c_n = num_bigint::BigUint::from_bytes_be(c);
        if crate::secure_mem::ct_eq(&c_n.to_bytes_be(), &check.to_bytes_be()) {
            Ok(())
        } else {
            Err(OtrError::Smp("R ZKP verification failed"))
        }
    }

    fn eq_challenge(
        version: u8, t1: &num_bigint::BigUint, t2: &num_bigint::BigUint,
        g3x: &[u8], base: &num_bigint::BigUint, r_val: &[u8],
    ) -> num_bigint::BigUint {
        let mut commitment = Self::fe_bytes(t1);
        commitment.extend_from_slice(&Self::fe_bytes(t2));
        let mut statement = Self::fe_bytes(&num_bigint::BigUint::from_bytes_be(g3x));
        statement.extend_from_slice(&Self::fe_bytes(base));
        statement.extend_from_slice(&Self::fe_bytes(&num_bigint::BigUint::from_bytes_be(r_val)));
        Self::zkp_challenge(version, &commitment, &statement)
    }

    /// A secret exponent, uniform in [2, q) where q is [`SMP_ORDER`].
    ///
    /// Rejection sampling over exactly the bit length of q - 2: a draw below
    /// q - 2 is kept and shifted up by 2, anything else is drawn again. No
    /// reduction, so no modulo bias. The top bit of q - 2 is set, so each
    /// draw is kept with probability above 1/2. The raw bytes are wiped
    /// whether the draw is kept or not.
    fn random_exponent() -> SecretVec {
        use num_bigint::BigUint;
        static SPAN: LazyLock<BigUint> = LazyLock::new(|| &*SMP_ORDER - 2u8);
        let bits = SPAN.bits() as usize;
        let mut raw = zeroize::Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
        let spare_bits = raw.len() * 8 - bits;
        loop {
            crate::os_random::fill(&mut raw);
            raw[0] &= 0xff >> spare_bits;
            let draw = BigUint::from_bytes_be(&raw);
            if draw < *SPAN {
                let exponent = draw + 2u8;
                return SecretVec::from_slice(&Self::fixed_bytes(&exponent, SMP_SCALAR_BYTES));
            }
        }
    }

    // ─── wire encode / decode ────────────────────────────────────────────────
    //
    // Format: each field is length-prefixed (4 bytes BE) followed by data.
    // The PQ extension appends raw fixed-size fields AFTER the classical
    // group-element encoding, protected by the version byte at offset 0.

    fn encode_group_elems(elems: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in elems {
            let len = e.len() as u32;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(e);
        }
        out
    }

    fn decode_group_elems(data: &[u8], count: usize) -> Result<(Vec<Vec<u8>>, usize)> {
        let mut out = Vec::with_capacity(count);
        let mut off = 0usize;
        for _ in 0..count {
            if off + 4 > data.len() {
                return Err(OtrError::TruncatedMessage);
            }
            let len = u32::from_be_bytes(
                data[off..off + 4].try_into().map_err(|_| OtrError::WireFormat)?,
            ) as usize;
            check_wire_length(len, data.len() - off - 4)?;
            off += 4;
            out.push(data[off..off + len].to_vec());
            off += len;
        }
        Ok((out, off))
    }

    fn validate_group_elem(bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Err(OtrError::SmpRange);
        }
        let v = num_bigint::BigUint::from_bytes_be(bytes);
        // Audit M1: accepted range is [2, p-2].  The previous bound accepted
        // p-1 (the order-2 element); libotr requires p-2 as the upper bound.
        let two  = num_bigint::BigUint::from(2u8);
        let p_m1 = &*SMP_PRIME - 1u8;          // p - 1
        if v < two || v >= p_m1 {
            return Err(OtrError::SmpRange);
        }
        // Audit M1: prime-order subgroup membership.  For this prime
        // (p ≡ 7 mod 8) the generator g = 2 is a quadratic residue and
        // generates the order-q subgroup (q = SMP_ORDER), so every honest
        // protocol value x satisfies x^q == 1 (mod p).  Rejecting anything
        // else removes the small-subgroup / non-residue confinement vector
        // instead of relying solely on the per-element ZKPs.
        let one = num_bigint::BigUint::from(1u8);
        if Self::mod_exp(&v, &SMP_ORDER.to_bytes_be(), &SMP_PRIME) != one {
            return Err(OtrError::SmpRange);
        }
        Ok(())
    }

    // ─── secret derivation (SPEC §6.4) ───────────────────────────────────────
    //
    //   Step 1: stretch the passphrase: Argon2id salted with the session id
    //           and both identity keys (0x03, 0x04), or the legacy 50,000
    //           rounds of SHAKE-256 (0x01, 0x02).
    //   Step 2: HMAC-SHA3-512 keyed with SHA3-512(session_id) over both
    //           identity keys (in byte order) and the stretched state.
    //   Step 3: the 64-byte result as a scalar (it is below q; zero becomes 1).
    //
    // No ML-KEM material enters the scalar, on any version.  An earlier
    // version of this comment said the initiator's ML-KEM key was mixed in
    // and that this kept a quantum adversary who recovered the scalar from
    // being able to use it; neither was ever true (see set_secret).

    // Wire version 0x02 and earlier: 50,000 rounds of SHAKE-256 over the
    // passphrase alone.
    //
    // Kept verbatim, and it must stay verbatim: any peer still speaking 0x02
    // derives its scalar this way, and one changed byte here turns every
    // cross-version SMP into a silent "no match".
    //
    // Its weakness is not the round count, it is that nothing user-specific
    // goes in.  An attacker computes stretch(candidate) once and reuses it
    // against every OTRv4Plus user and every session ever; the session and
    // fingerprint binding that follows is a single HMAC, so testing a
    // candidate against a captured transcript costs one hash.  That is what
    // 0x03 fixes.
    fn stretch_shake_legacy(raw_secret: &[u8]) -> [u8; 64] {
        use shake::Shake256;
        use sha3::digest::{ExtendableOutput, XofReader};

        let mut state = {
            let mut h = Shake256::default();
            Update::update(&mut h, b"OTRv4+SMP-v2\x00");
            Update::update(&mut h, raw_secret);
            let mut buf = [0u8; 64];
            h.finalize_xof().read(&mut buf);
            buf
        };
        for i in 0u32..KDF_ROUNDS - 1 {
            let mut h = Shake256::default();
            Update::update(&mut h, &i.to_be_bytes());
            Update::update(&mut h, &state);
            h.finalize_xof().read(&mut state);
        }
        state
    }

    // Wire version 0x03: Argon2id, salted with the session id and both
    // fingerprints.
    //
    // Two separate properties, both missing from 0x02:
    //
    //   memory-hardness -- 64 MiB per guess instead of a chain of SHAKE-256
    //   calls that a GPU runs thousands of at once for nothing.
    //
    //   no precomputation -- the salt is unique per (session, peer pair), so
    //   a dictionary ground out against one transcript is worth nothing
    //   against the next one, and nothing at all against another user.
    //
    // The salt is DETERMINISTIC, not random, and that is forced: both peers
    // must arrive at the same scalar and SMP has no message in which to carry
    // a salt.  Determinism costs nothing here -- the salt's job in Argon2 is
    // domain separation between derivations, not secrecy, and session_id plus
    // the fingerprint pair already differ for every derivation that matters.
    // (session_id is per-DAKE, so even the same two peers re-running SMP get a
    // fresh salt.)
    //
    // fps are ordered by the caller; passing them the other way round would
    // make initiator and responder disagree.
    fn stretch_argon2id(
        raw_secret: &[u8],
        session_id: &[u8],
        first_fp:   &[u8],
        second_fp:  &[u8],
    ) -> [u8; 64] {
        use argon2::{Algorithm, Argon2, Params, Version};

        let mut salt = {
            let mut h = Sha3_512::new();
            Digest::update(&mut h, ARGON2_SALT_DOMAIN);
            // Length-prefixed so that concatenation is unambiguous: without
            // this, (session_id="ab", fp="c") and (session_id="a", fp="bc")
            // would hash to the same salt.
            for field in [session_id, first_fp, second_fp] {
                Digest::update(&mut h, (field.len() as u64).to_be_bytes());
                Digest::update(&mut h, field);
            }
            let out = h.finalize();
            let mut s = [0u8; 32];
            s.copy_from_slice(&out[..32]);
            s
        };

        let params = Params::new(
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
            Some(64),
        ).expect("SMP Argon2 parameters are compile-time constants and valid");

        let mut state = [0u8; 64];
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        // This can only fail on invalid lengths, and every length here is
        // fixed by the constants above: a 32-byte salt (>= MIN_SALT_LEN) and a
        // 64-byte output.  A panic would be a bug in this function, not a
        // runtime condition -- and failing open by falling back to the weaker
        // 0x02 stretch is the one thing that must not happen, because both
        // peers would have to make the same mistake to still interoperate.
        argon
            .hash_password_into(raw_secret, &salt, &mut state)
            .expect("SMP Argon2id parameters are valid by construction");

        salt.zeroize();
        state
    }

    pub fn set_secret(
        &mut self,
        raw_secret: &[u8],
        session_id: &[u8],
        our_fp:     &[u8],
        peer_fp:    &[u8],
    ) {
        // Lexicographic ordering ensures initiator and responder compute
        // identical secrets regardless of role.  Needed by both the 0x03 salt
        // and the 0x02 HMAC binding, so it is computed first.
        let (first_fp, second_fp) = if our_fp <= peer_fp {
            (our_fp, peer_fp)
        } else {
            (peer_fp, our_fp)
        };

        // Step 1: key-stretching.  Which one depends on the negotiated wire
        // version, and the two are NOT interchangeable -- they produce
        // different scalars from the same passphrase, which is exactly why
        // this needed a version byte.
        let mut state = if uses_argon2(self.version) {
            Self::stretch_argon2id(raw_secret, session_id, first_fp, second_fp)
        } else {
            Self::stretch_shake_legacy(raw_secret)
        };

        // Step 2: HMAC-SHA3-512 session + fingerprint binding
        //
        // Under 0x03 the session id and fingerprints are already in the Argon2
        // salt, so this step is redundant there.  It is kept for both versions
        // anyway: it costs one hash, it keeps a single code path from here to
        // the scalar reduction, and belt-and-braces on domain separation has
        // never been the thing that broke a protocol.
        let hmac_key = {
            let mut h = Sha3_512::new();
            Digest::update(&mut h, session_id);
            h.finalize()
        };
        let mut mac = Hmac::<Sha3_512>::new_from_slice(&hmac_key)
            .expect("HMAC accepts any key length");
        Update::update(&mut mac, first_fp);
        Update::update(&mut mac, second_fp);
        Update::update(&mut mac, &state);

        // The secret scalar is derived from the raw secret, session ID,
        // and fingerprints only.  PQ binding is provided by the ML-KEM
        // pq_binding_key and ML-DSA-87 signatures at each step, not by
        // mixing the KEM key into the secret scalar.  This ensures both
        // sides always derive the same secret scalar regardless of when
        // set_secret is called relative to KEM key generation.

        let mut binding = mac.finalize().into_bytes();
        state.zeroize();

        // Step 3: the binding as a scalar mod q. It is an HMAC-SHA3-512
        // output -- 64 bytes, below 2^512 and so far below q (3071 bits) --
        // so "mod q" leaves it unchanged; it is padded straight into the
        // 384-byte scalar. Review F2: this went through a `num_bigint`
        // reduction that left heap copies of the secret unwiped. Identical
        // value to before, including the "zero becomes one" rule.
        let mut scalar = zeroize::Zeroizing::new(vec![0u8; SMP_SCALAR_BYTES]);
        scalar[SMP_SCALAR_BYTES - binding.len()..].copy_from_slice(&binding);
        if scalar.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            scalar[SMP_SCALAR_BYTES - 1] = 1;
        }
        Zeroize::zeroize(&mut binding[..]);

        self.secret     = SecretVec::from_slice(&scalar);
        self.session_id = Some(session_id.to_vec());
        self.our_fp     = Some(our_fp.to_vec());
        self.peer_fp    = Some(peer_fp.to_vec());
        self.transcript = Some(SmpTranscript::new(session_id));
    }

    /// cargo-fuzz only (`--cfg fuzzing`; never in a shipped or test build).
    /// Sets a fixed secret scalar and transcript without Argon2id, which at
    /// 64 MiB per call would hold the fuzzer to a few executions a second.
    /// Everything after the secret -- parsing, range and subgroup checks,
    /// ZKPs, ML-DSA verification -- is the real code path.
    #[cfg(fuzzing)]
    pub fn fuzz_set_secret_scalar(&mut self, version: u8) {
        self.version = version;
        self.secret = SecretVec::from_slice(&Self::fixed_bytes(
            &num_bigint::BigUint::from(0x1234_5678u32), SMP_SCALAR_BYTES));
        let sid = [7u8; 32];
        self.session_id = Some(sid.to_vec());
        self.our_fp = Some(vec![1u8; 56]);
        self.peer_fp = Some(vec![2u8; 56]);
        self.transcript = Some(SmpTranscript::new(&sid));
    }

    /// cargo-fuzz only (`--cfg fuzzing`; never in a shipped or test build),
    /// like `fuzz_set_secret_scalar`. A deep copy of this state, so that
    /// `fuzz/smp_messages` makes a genuine exchange once and reads each
    /// fuzzed message against a copy of the state at its step, rather than
    /// re-running the exchange (3072-bit exponentiations, ML-KEM and ML-DSA
    /// keys) for every input: 735 inputs in six minutes before (round 9,
    /// 2026-12-30). The lifecycle starts afresh, so a long run never ages a
    /// copy past SESSION_TIMEOUT_SECS or into a cooldown; everything else,
    /// secrets included, is copied as it is.
    #[cfg(fuzzing)]
    pub fn fuzz_snapshot(&self) -> Self {
        let v = |s: &SecretVec| SecretVec::from_slice(s.expose());
        Self {
            secret: v(&self.secret),
            a2: v(&self.a2), a3: v(&self.a3), b2: v(&self.b2), b3: v(&self.b3),
            r2: v(&self.r2), r3: v(&self.r3), r4: v(&self.r4), r5: v(&self.r5),
            r6: v(&self.r6),
            r2b: v(&self.r2b), r3b: v(&self.r3b), r4b: v(&self.r4b), r5b: v(&self.r5b),
            r6b: v(&self.r6b),
            g2a: self.g2a.clone(), g3a: self.g3a.clone(),
            g2b: self.g2b.clone(), g3b: self.g3b.clone(),
            g2: self.g2.clone(), g3: self.g3.clone(),
            pa: self.pa.clone(), qa: self.qa.clone(),
            pb: self.pb.clone(), qb: self.qb.clone(),
            phase: self.phase,
            held_smp1: self.held_smp1.clone(),
            is_initiator: self.is_initiator,
            question: self.question.clone(),
            session_id: self.session_id.clone(),
            our_fp: self.our_fp.clone(),
            peer_fp: self.peer_fp.clone(),
            lifecycle: SmpLifecycle::new(),
            transcript: self.transcript.as_ref().map(|t| SmpTranscript {
                mac: t.mac.clone(), finalized: t.finalized, current: t.current,
            }),
            pq: PqBundle {
                mlkem_sk: self.pq.mlkem_sk.as_ref().map(v),
                mlkem_ek: self.pq.mlkem_ek.clone(),
                mlkem_ct: self.pq.mlkem_ct.clone(),
                mldsa_sk: self.pq.mldsa_sk.as_ref().map(|k| SecretBytes::new(*k.expose())),
                mldsa_pk: self.pq.mldsa_pk.clone(),
                peer_mldsa_pk: self.pq.peer_mldsa_pk.clone(),
                pq_binding_key: self.pq.pq_binding_key.as_ref()
                    .map(|k| SecretBytes::new(*k.expose())),
            },
            version: self.version,
        }
    }

    fn feed_transcript(&mut self, wire: &[u8]) {
        if let Some(ref mut t) = self.transcript {
            t.feed(wire);
        }
    }

    fn transcript_tag(&self) -> [u8; 64] {
        self.transcript.as_ref().map(|t| *t.current_tag()).unwrap_or([0u8; 64])
    }

    // ─── SMP1 ────────────────────────────────────────────────────────────────
    //
    // Wire format (SMP_VERSION_PQ):
    //   0x02                   (1 byte version)
    //   classical_fields       (encode_group_elems of g2a, c2, d2, g3a, c3, d3)
    //   mlkem_ek               (1568 bytes, initiator's KEM encapsulation key)
    //   mldsa_pk               (2592 bytes, initiator's ML-DSA-87 public key)

    pub fn generate_smp1(&mut self, question: Option<String>) -> Result<Vec<u8>> {
        self.guard()?;
        if self.secret.is_empty() {
            return Err(OtrError::Smp("Secret not set before SMP1"));
        }

        // Generate PQ keypairs for the initiator
        if is_pq(self.version) {
            self.pq = PqBundle::generate()
                .map_err(|_| OtrError::Smp("PQ keygen failed in SMP1"))?;
        }

        // Classical exponents
        self.a2 = Self::random_exponent();
        self.a3 = Self::random_exponent();
        self.r2 = Self::random_exponent();
        self.r3 = Self::random_exponent();

        let g2a   = Self::mod_exp(&SMP_GEN, self.a2.expose(), &SMP_PRIME);
        let g3a   = Self::mod_exp(&SMP_GEN, self.a3.expose(), &SMP_PRIME);
        let g2a_b = Self::fe_bytes(&g2a);
        let g3a_b = Self::fe_bytes(&g3a);

        let (c2, d2) = Self::compute_zkp(1, self.r2.expose(), self.a2.expose(), &g2a_b);
        let (c3, d3) = Self::compute_zkp(2, self.r3.expose(), self.a3.expose(), &g3a_b);

        let classical = Self::encode_group_elems(&[&g2a_b, &c2, &d2, &g3a_b, &c3, &d3]);

        self.g2a      = Some(g2a_b.clone());
        self.g3a      = Some(g3a_b.clone());
        self.phase    = SmpPhase::AwaitingMsg2;
        self.question = question;

        let mut wire = vec![self.version];
        wire.extend_from_slice(&classical);

        if is_pq(self.version) {
            let ek = self.pq.mlkem_ek.as_ref()
                .ok_or(OtrError::Smp("SMP1: no mlkem_ek after keygen"))?;
            let pk = self.pq.mldsa_pk.as_ref()
                .ok_or(OtrError::Smp("SMP1: no mldsa_pk after keygen"))?;
            if ek.len() != MLKEM_EK_SIZE {
                return Err(OtrError::Smp("SMP1: mlkem_ek wrong size"));
            }
            if pk.len() != MLDSA_PUB_SIZE {
                return Err(OtrError::Smp("SMP1: mldsa_pk wrong size"));
            }
            wire.extend_from_slice(ek);
            wire.extend_from_slice(pk);
        }

        self.feed_transcript(&wire);
        Ok(wire)
    }

    // ─── SMP2 ────────────────────────────────────────────────────────────────
    //
    // Wire format (SMP_VERSION_PQ):
    //   0x02                   (1 byte version)
    //   classical_fields       (g2b,c2b,d2b, g3b,c3b,d3b, pb,qb,cp,d5,d6)
    //   mlkem_ct               (1568 bytes, KEM ciphertext)
    //   mldsa_pk               (2592 bytes, responder's ML-DSA-87 public key)
    //   mldsa_sig              (4627 bytes, ML-DSA-87 sig over version||classical||mlkem_ct||mldsa_pk)

    // ─── SMP1 held pending a local secret ────────────────────────────────────
    //
    // The responder-with-no-passphrase case.  Previously the engine aborted
    // and the initiator was told "SMP aborted", which is indistinguishable
    // from a real failure to anyone reading it.  These three methods let the
    // client pause instead.
    //
    // What must remain true, and is what the phase exists to make checkable:
    // arriving here is caused by a REMOTE message, but leaving here towards
    // SMP2 requires a secret that only local input can supply.  The engine
    // will not take a secret from the wire and will not answer the held SMP1
    // until `check_secret_set()` is true.

    /// Hold an SMP1 that arrived before a secret was available.
    ///
    /// Refuses if a secret is already set -- in that case the caller should
    /// process the message normally rather than pausing on it -- and refuses
    /// outside `Idle`, so a peer cannot use it to disturb a run in progress.
    pub fn hold_smp1(&mut self, smp1_data: &[u8]) -> Result<()> {
        self.guard()?;
        if self.phase != SmpPhase::Idle {
            return Err(OtrError::Smp("SMP not Idle: cannot hold SMP1"));
        }
        if !self.secret.is_empty() {
            return Err(OtrError::Smp("secret already set: process SMP1 instead of holding it"));
        }
        if smp1_data.is_empty() {
            return Err(OtrError::TruncatedMessage);
        }
        // Bounded so a peer cannot make us hold something large while a human
        // decides.  SMP1 is ~4 KiB (classical fields + ML-KEM ek + ML-DSA pk);
        // 16 KiB is generous and still bounded.
        if smp1_data.len() > 16384 {
            return Err(OtrError::Smp("SMP1 too large to hold"));
        }
        self.held_smp1 = Some(smp1_data.to_vec());
        self.phase = SmpPhase::SecretRequired;
        Ok(())
    }

    pub fn has_held_smp1(&self) -> bool { self.held_smp1.is_some() }

    /// Answer the held SMP1 now that a secret has been set.
    ///
    /// Fails closed: without a secret this returns an error and the message
    /// stays held, rather than proceeding with an empty scalar.
    pub fn resume_held_smp1_generate_smp2(&mut self) -> Result<Vec<u8>> {
        self.guard()?;
        if self.phase != SmpPhase::SecretRequired {
            return Err(OtrError::Smp("no SMP1 is being held"));
        }
        if self.secret.is_empty() {
            return Err(OtrError::Smp("secret still not set: cannot answer the held SMP1"));
        }
        let held = match self.held_smp1.take() {
            Some(bytes) => bytes,
            None => return Err(OtrError::Smp("no SMP1 is being held")),
        };
        // process_smp1_generate_smp2 requires Idle, which is exactly what this
        // is: an SMP1 arriving at an engine that has done nothing else yet.
        self.phase = SmpPhase::Idle;
        self.process_smp1_generate_smp2(&held)
    }

    /// Drop a held SMP1 -- the user declined, cancelled, or timed out.
    ///
    /// Returns to Idle rather than Aborted: nothing failed, and the user must
    /// be able to start or accept SMP later without rebuilding the engine.
    pub fn discard_held_smp1(&mut self) {
        self.held_smp1 = None;
        if self.phase == SmpPhase::SecretRequired {
            self.phase = SmpPhase::Idle;
        }
    }

    pub fn process_smp1_generate_smp2(&mut self, smp1_data: &[u8]) -> Result<Vec<u8>> {
        self.guard()?;
        if self.phase != SmpPhase::Idle {
            return Err(self.fail_and_zeroize(OtrError::Smp("SMP not Idle for SMP1")));
        }
        if self.secret.is_empty() {
            return Err(OtrError::Smp("Secret not set before SMP2"));
        }
        if smp1_data.is_empty() {
            return Err(self.fail_and_zeroize(OtrError::TruncatedMessage));
        }

        let wire_version = smp1_data.try_byte(0)?;
        if wire_version != self.version {
            return Err(self.fail_and_zeroize(OtrError::Smp(
                "SMP version mismatch: the other device is running a different OTRv4Plus build.  This build speaks SMP 0x04 only (rc.216: earlier versions let a peer forge the result), so this is not a wrong passphrase -- both devices must be updated together."
            )));
        }

        let payload = smp1_data.try_slice_from(1)?;

        // Parse classical group elements
        let (fields, classical_end) = Self::decode_group_elems(payload, 6)
            .map_err(|e| self.fail_and_zeroize(e))?;
        let (g2a, c2, d2, g3a, c3, d3) = (
            &fields[0], &fields[1], &fields[2],
            &fields[3], &fields[4], &fields[5],
        );

        Self::validate_group_elem(g2a)
            .and(Self::validate_group_elem(g3a))
            .and(Self::verify_zkp(1, c2, d2, g2a))
            .and(Self::verify_zkp(2, c3, d3, g3a))
            .map_err(|e| self.fail_and_zeroize(e))?;

        // Parse PQ fields from SMP1
        if is_pq(wire_version) {
            let pq_off = classical_end;
            let remaining = payload.len() - pq_off;
            if remaining < MLKEM_EK_SIZE + MLDSA_PUB_SIZE {
                return Err(self.fail_and_zeroize(OtrError::TooShort {
                    need: pq_off + MLKEM_EK_SIZE + MLDSA_PUB_SIZE,
                    got:  payload.len(),
                }));
            }
            let ek_bytes  = payload.try_slice(pq_off..pq_off + MLKEM_EK_SIZE)?;
            let pk_bytes  = payload.try_slice(
                pq_off + MLKEM_EK_SIZE..pq_off + MLKEM_EK_SIZE + MLDSA_PUB_SIZE,
            )?;

            // The responder's own ML-DSA-87 keypair, carrying the peer's KEM
            // key and ML-DSA public key.
            self.pq = {
                let mut bundle = PqBundle::generate_responder()
                    .map_err(|_| self.fail_and_zeroize(
                        OtrError::Smp("PQ keygen failed in SMP2"),
                    ))?;
                bundle.mlkem_ek      = Some(ek_bytes.to_vec());
                bundle.peer_mldsa_pk = Some(pk_bytes.to_vec());
                bundle
            };
        }


        self.feed_transcript(smp1_data);

        // Classical SMP2 computation
        self.b2  = Self::random_exponent();
        self.b3  = Self::random_exponent();
        self.r2b = Self::random_exponent();
        self.r3b = Self::random_exponent();
        self.r4b = Self::random_exponent();
        self.r5b = Self::random_exponent();
        self.r6b = Self::random_exponent();

        let g2b   = Self::mod_exp(&SMP_GEN, self.b2.expose(), &SMP_PRIME);
        let g3b   = Self::mod_exp(&SMP_GEN, self.b3.expose(), &SMP_PRIME);
        let g2b_b = Self::fe_bytes(&g2b);
        let g3b_b = Self::fe_bytes(&g3b);

        let (c2b, d2b) = Self::compute_zkp(3, self.r2b.expose(), self.b2.expose(), &g2b_b);
        let (c3b, d3b) = Self::compute_zkp(4, self.r3b.expose(), self.b3.expose(), &g3b_b);

        let g2a_big = num_bigint::BigUint::from_bytes_be(g2a);
        let g3a_big = num_bigint::BigUint::from_bytes_be(g3a);
        let g2 = Self::mod_exp(&g2a_big, self.b2.expose(), &SMP_PRIME);
        let g3 = Self::mod_exp(&g3a_big, self.b3.expose(), &SMP_PRIME);

        let pb   = Self::mod_exp(&g3, self.r4b.expose(), &SMP_PRIME);
        let pb_b = Self::fe_bytes(&pb);
        let gr4b = Self::mod_exp(&SMP_GEN, self.r4b.expose(), &SMP_PRIME);
        let g2s  = Self::mod_exp(&g2, self.secret.expose(), &SMP_PRIME);
        let qb   = (gr4b * g2s) % &*SMP_PRIME;
        let qb_b = Self::fe_bytes(&qb);

        // Pb and Qb share r4b, and Qb carries our secret (cP, D5, D6;
        // d5 = r5 - cp*r4, d6 = r6 - cp*secret mod q, in constant time).
        let (cp_b, d5, d6) = Self::compute_pq_proof(
            5, self.r5b.expose(), self.r6b.expose(), self.r4b.expose(),
            self.secret.expose(), &pb_b, &qb_b, &g2, &g3,
        );

        self.g2a   = Some(g2a.to_vec());
        self.g3a   = Some(g3a.to_vec());
        self.g2b   = Some(g2b_b.clone());
        self.g3b   = Some(g3b_b.clone());
        self.pb    = Some(pb_b.clone());
        self.qb    = Some(qb_b.clone());
        self.g2    = Some(Self::fe_bytes(&g2));
        self.g3    = Some(Self::fe_bytes(&g3));
        self.phase = SmpPhase::AwaitingMsg3;

        let classical_out = Self::encode_group_elems(&[
            &g2b_b, &c2b, &d2b, &g3b_b, &c3b, &d3b,
            &pb_b, &qb_b, &cp_b, &d5, &d6,
        ]);

        let mut wire = vec![self.version];
        wire.extend_from_slice(&classical_out);

        if is_pq(wire_version) {
            // KEM encapsulation - clone out of self.pq before any mutable borrow
            let ek = match self.pq.mlkem_ek.clone() {
                Some(v) => v,
                None => return Err(self.fail_and_zeroize(
                    OtrError::Smp("SMP2: peer mlkem_ek not stored"),
                )),
            };

            let (ct_bytes, kem_ss) = mlkem_encapsulate(&ek)
                .map_err(|e| self.fail_and_zeroize(e))?;

            // Derive pq_binding_key before signing
            let tag = self.transcript_tag();
            self.pq.derive_binding_key(kem_ss.expose(), &tag);

            // Append KEM ciphertext and our ML-DSA-87 public key
            let our_pk = match self.pq.mldsa_pk.clone() {
                Some(v) => v,
                None => return Err(self.fail_and_zeroize(
                    OtrError::Smp("SMP2: no mldsa_pk"),
                )),
            };

            wire.extend_from_slice(&ct_bytes);
            wire.extend_from_slice(&our_pk);

            // Sign everything up to (but not including) the signature itself
            let sig = self.pq.sign(&wire)
                .map_err(|e| self.fail_and_zeroize(e))?;
            wire.extend_from_slice(&sig);

            self.pq.mlkem_ct = Some(ct_bytes);
        }

        self.feed_transcript(&wire);
        Ok(wire)
    }

    // ─── SMP3 ────────────────────────────────────────────────────────────────
    //
    // Wire format (SMP_VERSION_PQ):
    //   0x02                   (1 byte version)
    //   classical_fields       (pa, qa, cp, d5, d6, ra, cr, d7; from 0x04)
    //   mldsa_sig              (4627 bytes over version||classical)

    pub fn process_smp2_generate_smp3(&mut self, smp2_data: &[u8]) -> Result<Vec<u8>> {
        self.guard()?;
        if self.phase != SmpPhase::AwaitingMsg2 {
            return Err(self.fail_and_zeroize(OtrError::Smp("SMP not awaiting SMP2")));
        }
        if smp2_data.is_empty() {
            return Err(self.fail_and_zeroize(OtrError::TruncatedMessage));
        }

        let wire_version = smp2_data.try_byte(0)?;
        if wire_version != self.version {
            return Err(self.fail_and_zeroize(OtrError::Smp(
                "SMP version mismatch: the other device is running a different OTRv4Plus build.  This build speaks SMP 0x04 only (rc.216: earlier versions let a peer forge the result), so this is not a wrong passphrase -- both devices must be updated together.",
            )));
        }

        let payload = smp2_data.try_slice_from(1)?;

        // Parse classical fields
        let (fields, classical_end) = Self::decode_group_elems(payload, 11)
            .map_err(|e| self.fail_and_zeroize(e))?;
        let (g2b, c2b, d2b, g3b, c3b, d3b, pb, qb, cp, d5, d6) = (
            &fields[0],  &fields[1],  &fields[2],
            &fields[3],  &fields[4],  &fields[5],
            &fields[6],  &fields[7],  &fields[8],
            &fields[9],  &fields[10],
        );

        Self::validate_group_elem(g2b)
            .and(Self::validate_group_elem(g3b))
            .and(Self::validate_group_elem(pb))
            .and(Self::validate_group_elem(qb))
            .and(Self::verify_zkp(3, c2b, d2b, g2b))
            .and(Self::verify_zkp(4, c3b, d3b, g3b))
            .map_err(|e| self.fail_and_zeroize(e))?;

        if is_pq(wire_version) {
            let pq_off = classical_end;
            if payload.len() < pq_off + MLKEM_CT_SIZE + MLDSA_PUB_SIZE + MLDSA_SIG_SIZE {
                return Err(self.fail_and_zeroize(OtrError::TooShort {
                    need: pq_off + MLKEM_CT_SIZE + MLDSA_PUB_SIZE + MLDSA_SIG_SIZE,
                    got:  payload.len(),
                }));
            }
            let ct_bytes  = payload.try_slice(pq_off..pq_off + MLKEM_CT_SIZE)?;
            let pk_off    = pq_off + MLKEM_CT_SIZE;
            let pk_bytes  = payload.try_slice(pk_off..pk_off + MLDSA_PUB_SIZE)?;
            let sig_off   = pk_off + MLDSA_PUB_SIZE;
            let sig_bytes = payload.try_slice(sig_off..sig_off + MLDSA_SIG_SIZE)?;

            // Store peer's ML-DSA-87 public key
            self.pq.peer_mldsa_pk = Some(pk_bytes.to_vec());

            // Decapsulate to get kem_ss and derive pq_binding_key.
            // Clone sk bytes out first to release the immutable borrow on
            // self.pq before the map_err closure takes &mut self.
            let sk_bytes_owned: Vec<u8> = match self.pq.mlkem_sk.as_ref() {
                Some(sk) => sk.expose().to_vec(),
                None => return Err(self.fail_and_zeroize(
                    OtrError::Smp("SMP3: no mlkem_sk for decapsulation"),
                )),
            };
            let kem_ss = mlkem_decapsulate(&sk_bytes_owned, ct_bytes)
                .map_err(|e| self.fail_and_zeroize(e))?;
            // Zeroize the owned copy immediately after use
            let mut sk_bytes_owned = sk_bytes_owned;
            sk_bytes_owned.zeroize();

            let tag = self.transcript_tag();
            self.pq.derive_binding_key(kem_ss.expose(), &tag);
            // kem_ss wiped by SecretVec drop

            // Verify ML-DSA-87 signature over everything before the sig
            let signed_portion = smp2_data.try_slice(0..1 + pq_off + MLKEM_CT_SIZE + MLDSA_PUB_SIZE)?;
            self.pq.verify(signed_portion, sig_bytes)
                .map_err(|e| self.fail_and_zeroize(e))?;

            // Wipe KEM secret key - it is no longer needed
            self.pq.mlkem_sk = None;
        }

        self.feed_transcript(smp2_data);

        // Classical SMP3 computation
        let g2b_big = num_bigint::BigUint::from_bytes_be(g2b);
        let g3b_big = num_bigint::BigUint::from_bytes_be(g3b);
        let g2 = Self::mod_exp(&g2b_big, self.a2.expose(), &SMP_PRIME);
        let g3 = Self::mod_exp(&g3b_big, self.a3.expose(), &SMP_PRIME);

        // Pb and Qb share one exponent and carry the responder's secret.
        Self::verify_pq_proof(5, cp, d5, d6, pb, qb, &g2, &g3)
            .map_err(|e| self.fail_and_zeroize(e))?;
        let qb_n = num_bigint::BigUint::from_bytes_be(qb);

        self.r4 = Self::random_exponent();
        self.r5 = Self::random_exponent();
        self.r6 = Self::random_exponent();
        let r7 = Self::random_exponent();

        let pa   = Self::mod_exp(&g3, self.r4.expose(), &SMP_PRIME);
        let pa_b = Self::fe_bytes(&pa);
        let gr4  = Self::mod_exp(&SMP_GEN, self.r4.expose(), &SMP_PRIME);
        let g2x  = Self::mod_exp(&g2, self.secret.expose(), &SMP_PRIME);
        let qa   = (gr4 * g2x) % &*SMP_PRIME;
        let qa_b = Self::fe_bytes(&qa);

        // Pa and Qa share r4, and Qa carries our secret (cP, D5, D6). The
        // responder's equality check reads them.
        let (cp_a, d5_a, d6_a) = Self::compute_pq_proof(
            6, self.r5.expose(), self.r6.expose(), self.r4.expose(),
            self.secret.expose(), &pa_b, &qa_b, &g2, &g3,
        );

        let qa_n   = num_bigint::BigUint::from_bytes_be(&qa_b);
        let qb_inv = Self::mod_inv(&qb_n);
        let base_ra = (qa_n * qb_inv) % &*SMP_PRIME;
        let ra      = Self::mod_exp(&base_ra, self.a3.expose(), &SMP_PRIME);
        let ra_b    = Self::fe_bytes(&ra);

        // Ra is (Qa/Qb) to the exponent of our g3a share (cR, D7).
        let g3a_b = self.g3a.clone().ok_or(OtrError::Smp("no g3a stored"))?;
        let (cr, d7) = Self::compute_eq_proof(
            7, r7.expose(), self.a3.expose(), &g3a_b, &base_ra, &ra_b,
        );

        self.pa    = Some(pa_b.clone());
        self.qa    = Some(qa_b.clone());
        self.qb    = Some(qb.to_vec());
        self.pb    = Some(pb.to_vec());
        self.g2    = Some(Self::fe_bytes(&g2));
        self.g3    = Some(Self::fe_bytes(&g3));
        self.g3b   = Some(g3b.to_vec());
        self.phase = SmpPhase::AwaitingMsg4;

        let classical_out = Self::encode_group_elems(&[
            &pa_b, &qa_b, &cp_a, &d5_a, &d6_a, &ra_b, &cr, &d7,
        ]);

        let mut wire = vec![self.version];
        wire.extend_from_slice(&classical_out);

        if is_pq(wire_version) {
            let sig = self.pq.sign(&wire)
                .map_err(|e| self.fail_and_zeroize(e))?;
            wire.extend_from_slice(&sig);
        }

        self.feed_transcript(&wire);
        Ok(wire)
    }

    // ─── SMP4 ────────────────────────────────────────────────────────────────
    //
    // Wire format (SMP_VERSION_PQ):
    //   0x02                   (1 byte version)
    //   classical_fields       (rb, cr2, d8)
    //   mldsa_sig              (4627 bytes over version||classical)

    pub fn process_smp3_generate_smp4(&mut self, smp3_data: &[u8]) -> Result<Vec<u8>> {
        self.guard()?;
        if self.phase != SmpPhase::AwaitingMsg3 {
            return Err(self.fail_and_zeroize(OtrError::Smp("SMP not awaiting SMP3")));
        }
        if smp3_data.is_empty() {
            return Err(self.fail_and_zeroize(OtrError::TruncatedMessage));
        }

        let wire_version = smp3_data.try_byte(0)?;
        if wire_version != self.version {
            return Err(self.fail_and_zeroize(OtrError::Smp(
                "SMP version mismatch: the other device is running a different OTRv4Plus build.  This build speaks SMP 0x04 only (rc.216: earlier versions let a peer forge the result), so this is not a wrong passphrase -- both devices must be updated together.",
            )));
        }

        let payload = smp3_data.try_slice_from(1)?;

        let (fields, classical_end) = Self::decode_group_elems(payload, 8)
            .map_err(|e| self.fail_and_zeroize(e))?;
        let (pa, qa, cp, d5, d6, ra, cr, d7) = (
            &fields[0], &fields[1], &fields[2], &fields[3],
            &fields[4], &fields[5], &fields[6], &fields[7],
        );

        Self::validate_group_elem(pa)
            .and(Self::validate_group_elem(qa))
            .and(Self::validate_group_elem(ra))
            .map_err(|e| self.fail_and_zeroize(e))?;

        // Verify PQ signature before processing classical fields
        if is_pq(wire_version) {
            let pq_off = classical_end;
            if payload.len() < pq_off + MLDSA_SIG_SIZE {
                return Err(self.fail_and_zeroize(OtrError::TooShort {
                    need: pq_off + MLDSA_SIG_SIZE,
                    got:  payload.len(),
                }));
            }
            let sig_bytes    = payload.try_slice(pq_off..pq_off + MLDSA_SIG_SIZE)?;
            let signed_portion = smp3_data.try_slice(0..1 + pq_off)?;
            self.pq.verify(signed_portion, sig_bytes)
                .map_err(|e| self.fail_and_zeroize(e))?;
        }

        self.feed_transcript(smp3_data);

        let qb = self.qb.as_ref().ok_or(OtrError::Smp("no Qb stored"))?.clone();
        let pb = self.pb.as_ref().ok_or(OtrError::Smp("no Pb stored"))?.clone();

        let g2  = num_bigint::BigUint::from_bytes_be(
            self.g2.as_ref().ok_or(OtrError::Smp("no g2 stored"))?);
        let g3  = num_bigint::BigUint::from_bytes_be(
            self.g3.as_ref().ok_or(OtrError::Smp("no g3 stored"))?);
        let g3a = self.g3a.clone().ok_or(OtrError::Smp("no g3a stored"))?;
        let g3b = self.g3b.clone().ok_or(OtrError::Smp("no g3b stored"))?;

        // Pa and Qa share one exponent and carry the initiator's secret. The
        // equality check below reads them: without this proof an initiator
        // who did not know the secret could choose them so that it passed.
        Self::verify_pq_proof(6, cp, d5, d6, pa, qa, &g2, &g3)
            .map_err(|e| self.fail_and_zeroize(e))?;

        let qa_n   = num_bigint::BigUint::from_bytes_be(qa);
        let qb_n   = num_bigint::BigUint::from_bytes_be(&qb);
        let pb_n   = num_bigint::BigUint::from_bytes_be(&pb);
        let qb_inv = Self::mod_inv(&qb_n);
        let base_ra = (qa_n * qb_inv) % &*SMP_PRIME;

        // Ra is (Qa/Qb) to the exponent of the initiator's g3a share.
        Self::verify_eq_proof(7, cr, d7, &g3a, &base_ra, ra)
            .map_err(|e| self.fail_and_zeroize(e))?;

        self.r6b = Self::random_exponent();

        let rb   = Self::mod_exp(&base_ra, self.b3.expose(), &SMP_PRIME);
        let rb_b = Self::fe_bytes(&rb);

        let (cr2, d8) = Self::compute_eq_proof(
            8, self.r6b.expose(), self.b3.expose(), &g3b, &base_ra, &rb_b,
        );

        let pa_n       = num_bigint::BigUint::from_bytes_be(pa);
        let pa_over_pb = (pa_n * Self::mod_inv(&pb_n)) % &*SMP_PRIME;
        let ra_n       = num_bigint::BigUint::from_bytes_be(ra);
        let rab        = Self::mod_exp(&ra_n, self.b3.expose(), &SMP_PRIME);

        let matched = crate::secure_mem::ct_eq(
            &Self::fe_bytes(&pa_over_pb),
            &Self::fe_bytes(&rab),
        );
        if matched {
            self.phase = SmpPhase::Verified;
        } else {
            self.lifecycle.record_failure();
            self.mark_failed();
        }

        let classical_out = Self::encode_group_elems(&[&rb_b, &cr2, &d8]);

        let mut wire = vec![self.version];
        wire.extend_from_slice(&classical_out);

        if is_pq(wire_version) {
            let sig = self.pq.sign(&wire)
                .map_err(|e| self.fail_and_zeroize(e))?;
            wire.extend_from_slice(&sig);
        }

        self.feed_transcript(&wire);
        Ok(wire)
    }

    // ─── SMP final ───────────────────────────────────────────────────────────

    pub fn process_smp4(&mut self, smp4_data: &[u8]) -> Result<bool> {
        self.guard()?;
        if self.phase != SmpPhase::AwaitingMsg4 {
            return Err(self.fail_and_zeroize(OtrError::Smp("SMP not awaiting SMP4")));
        }
        if smp4_data.is_empty() {
            return Err(self.fail_and_zeroize(OtrError::TruncatedMessage));
        }

        let wire_version = smp4_data.try_byte(0)?;
        if wire_version != self.version {
            return Err(self.fail_and_zeroize(OtrError::Smp(
                "SMP version mismatch: the other device is running a different OTRv4Plus build.  This build speaks SMP 0x04 only (rc.216: earlier versions let a peer forge the result), so this is not a wrong passphrase -- both devices must be updated together.",
            )));
        }

        let payload = smp4_data.try_slice_from(1)?;

        let (fields, classical_end) = Self::decode_group_elems(payload, 3)
            .map_err(|e| self.fail_and_zeroize(e))?;
        let (rb, cr2, d8) = (&fields[0], &fields[1], &fields[2]);

        // Audit L3: range/subgroup-validate rb for consistency with pa/qa/ra
        // (the ZKP already constrains it, but fail fast on malformed input).
        Self::validate_group_elem(rb).map_err(|e| self.fail_and_zeroize(e))?;

        // Verify PQ signature before accepting the equality result
        if is_pq(wire_version) {
            let pq_off = classical_end;
            if payload.len() < pq_off + MLDSA_SIG_SIZE {
                return Err(self.fail_and_zeroize(OtrError::TooShort {
                    need: pq_off + MLDSA_SIG_SIZE,
                    got:  payload.len(),
                }));
            }
            let sig_bytes    = payload.try_slice(pq_off..pq_off + MLDSA_SIG_SIZE)?;
            let signed_portion = smp4_data.try_slice(0..1 + pq_off)?;
            self.pq.verify(signed_portion, sig_bytes)
                .map_err(|e| self.fail_and_zeroize(e))?;
        }

        self.feed_transcript(smp4_data);

        let qa = self.qa.as_ref().ok_or(OtrError::Smp("no Qa"))?.clone();
        let qb = self.qb.as_ref().ok_or(OtrError::Smp("no Qb"))?.clone();
        let pa = self.pa.as_ref().ok_or(OtrError::Smp("no Pa"))?.clone();
        let pb = self.pb.as_ref().ok_or(OtrError::Smp("no Pb"))?.clone();

        let qa_n  = num_bigint::BigUint::from_bytes_be(&qa);
        let qb_n  = num_bigint::BigUint::from_bytes_be(&qb);
        let pb_n  = num_bigint::BigUint::from_bytes_be(&pb);
        let pa_n  = num_bigint::BigUint::from_bytes_be(&pa);
        let base  = (qa_n * Self::mod_inv(&qb_n)) % &*SMP_PRIME;

        // Rb is (Qa/Qb) to the exponent of the responder's g3b share.
        let g3b = self.g3b.clone().ok_or(OtrError::Smp("no g3b stored"))?;
        Self::verify_eq_proof(8, cr2, d8, &g3b, &base, rb)
            .map_err(|e| self.fail_and_zeroize(e))?;

        let pa_over_pb = (pa_n * Self::mod_inv(&pb_n)) % &*SMP_PRIME;
        let rb_n       = num_bigint::BigUint::from_bytes_be(rb);
        let rab        = Self::mod_exp(&rb_n, self.a3.expose(), &SMP_PRIME);

        let verified = crate::secure_mem::ct_eq(
            &Self::fe_bytes(&pa_over_pb),
            &Self::fe_bytes(&rab),
        );
        if verified {
            self.phase = SmpPhase::Verified;
        } else {
            self.lifecycle.record_failure();
            self.mark_failed();
        }

        // Wipe PQ material - all steps complete
        self.pq.wipe();

        Ok(verified)
    }

    // ─── accessors ───────────────────────────────────────────────────────────

    pub fn is_verified(&self)       -> bool    { self.phase == SmpPhase::Verified }
    pub fn is_failed(&self)         -> bool    { matches!(self.phase, SmpPhase::Failed | SmpPhase::Aborted) }
    pub fn check_secret_set(&self)  -> bool    { !self.secret.is_empty() }
    pub fn get_attempt_count(&self) -> u32     { self.lifecycle.attempt_count }
    pub fn get_elapsed_secs(&self)  -> u64     { self.lifecycle.created_at.elapsed().as_secs() }
    pub fn is_expired(&self)        -> bool    { self.lifecycle.created_at.elapsed() > Duration::from_secs(SESSION_TIMEOUT_SECS) }

    pub fn get_phase(&self) -> &'static str {
        match self.phase {
            SmpPhase::Idle           => "IDLE",
            SmpPhase::SecretRequired => "SECRET_REQUIRED",
            SmpPhase::AwaitingMsg2 => "AWAITING_MSG2",
            SmpPhase::AwaitingMsg3 => "AWAITING_MSG3",
            SmpPhase::AwaitingMsg4 => "AWAITING_MSG4",
            SmpPhase::Verified     => "VERIFIED",
            SmpPhase::Failed       => "FAILED",
            SmpPhase::Aborted      => "ABORTED",
        }
    }
}

// ─── PyO3 bindings ────────────────────────────────────────────────────────────

#[pyclass(name = "RustSMP")]
pub struct PySmp { inner: SmpState }

#[pymethods]
impl PySmp {
    #[new]
    fn new(is_initiator: bool) -> Self {
        Self { inner: SmpState::new(is_initiator) }
    }

    fn set_secret(
        &mut self,
        raw_secret: &[u8],
        session_id: &[u8],
        our_fp:     &[u8],
        peer_fp:    &[u8],
    ) {
        self.inner.set_secret(raw_secret, session_id, our_fp, peer_fp);
    }

    /// Preferred secret-input path.  Copies the bytearray into Rust,
    /// derives the SMP secret, then zeroes the Python bytearray in-place.
    fn set_secret_from_bytearray(
        &mut self,
        secret:     &Bound<'_, PyByteArray>,
        session_id: &[u8],
        our_fp:     &[u8],
        peer_fp:    &[u8],
    ) -> PyResult<()> {
        // Zeroizing uses volatile writes the optimiser cannot drop, unlike
        // the hand-written `*b = 0` loop this replaces.
        let snapshot = zeroize::Zeroizing::new(secret.to_vec());
        self.inner.set_secret(&snapshot, session_id, our_fp, peer_fp);
        drop(snapshot);
        let n = secret.len();
        for i in 0..n { secret.set_item(i, 0u8)?; }
        Ok(())
    }

    fn set_secret_from_vault(
        &mut self,
        vault:      &crate::smp_vault::PySMPVault,
        name:       &str,
        session_id: &[u8],
        our_fp:     &[u8],
        peer_fp:    &[u8],
    ) -> PyResult<bool> {
        match vault.expose_for_smp(name) {
            Some(bytes) => {
                self.inner.set_secret(bytes, session_id, our_fp, peer_fp);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn generate_smp1<'py>(
        &mut self,
        py:       Python<'py>,
        question: Option<String>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.inner.generate_smp1(question)
            .map(|d| PyBytes::new(py, &d))
            .map_err(PyErr::from)
    }

    fn process_smp1_generate_smp2<'py>(
        &mut self,
        py:   Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.inner.process_smp1_generate_smp2(data)
            .map(|d| PyBytes::new(py, &d))
            .map_err(PyErr::from)
    }

    fn process_smp2_generate_smp3<'py>(
        &mut self,
        py:   Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.inner.process_smp2_generate_smp3(data)
            .map(|d| PyBytes::new(py, &d))
            .map_err(PyErr::from)
    }

    fn process_smp3_generate_smp4<'py>(
        &mut self,
        py:   Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.inner.process_smp3_generate_smp4(data)
            .map(|d| PyBytes::new(py, &d))
            .map_err(PyErr::from)
    }

    fn process_smp4(&mut self, data: &[u8]) -> PyResult<bool> {
        self.inner.process_smp4(data).map_err(PyErr::from)
    }

    fn abort(&mut self)             { self.inner.destroy(); }

    /// Hold an SMP1 that arrived with no secret set.  See `SmpState::hold_smp1`.
    fn hold_smp1(&mut self, smp1_data: &[u8]) -> PyResult<()> {
        self.inner.hold_smp1(smp1_data)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn has_held_smp1(&self) -> bool { self.inner.has_held_smp1() }

    /// Answer the held SMP1.  Requires the secret to have been set locally.
    fn resume_held_smp1_generate_smp2<'py>(
        &mut self, py: Python<'py>,
    ) -> PyResult<Py<PyBytes>> {
        self.inner.resume_held_smp1_generate_smp2()
            .map(|v| PyBytes::new(py, &v).unbind())
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn discard_held_smp1(&mut self) { self.inner.discard_held_smp1(); }
    fn destroy(&mut self)           { self.inner.destroy(); }
    fn restart_after_failure(&mut self) -> PyResult<()> {
        self.inner.restart_after_failure().map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }
    fn is_verified(&self)  -> bool  { self.inner.is_verified() }
    fn is_failed(&self)    -> bool  { self.inner.is_failed() }
    fn get_phase(&self)    -> &str  { self.inner.get_phase() }
    fn check_secret_set(&self) -> bool { self.inner.check_secret_set() }
    fn get_attempt_count(&self) -> u32 { self.inner.get_attempt_count() }
    fn get_elapsed_secs(&self)  -> u64 { self.inner.get_elapsed_secs() }
    fn is_expired(&self)        -> bool { self.inner.is_expired() }
}

// ─── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_exponents_are_in_range_and_distinct() {
        use num_bigint::BigUint;
        let two = BigUint::from(2u8);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let e = SmpState::random_exponent();
            assert_eq!(e.expose().len(), SMP_SCALAR_BYTES);
            let v = BigUint::from_bytes_be(e.expose());
            assert!(v >= two && v < *SMP_ORDER);
            assert!(seen.insert(e.expose().to_vec()), "a repeated exponent");
        }
    }

    // ── Review F2 (2026-11-11): the constant-time response is the old one ────
    /// The `num_bigint` formula `zkp_response` replaced, kept here as the
    /// reference the wire format must still match.
    fn old_response(r: &[u8], c: &[u8], x: &[u8]) -> Vec<u8> {
        use num_bigint::BigUint;
        let (r, c, x) = (BigUint::from_bytes_be(r), BigUint::from_bytes_be(c), BigUint::from_bytes_be(x));
        ((r + &*SMP_ORDER - (c * x) % &*SMP_ORDER) % &*SMP_ORDER).to_bytes_be()
    }

    #[test]
    fn constant_time_response_matches_the_old_one_byte_for_byte() {
        let q = SMP_ORDER.to_bytes_be();
        let q_minus_1 = (&*SMP_ORDER - 1u8).to_bytes_be();
        let ones = vec![0xFFu8; 384];
        let zero = vec![0u8; 1];
        let mut edge: Vec<Vec<u8>> = vec![zero.clone(), vec![1], q.clone(), q_minus_1.clone(), ones.clone(), vec![0u8; 384]];
        for _ in 0..60 {
            let mut v = vec![0u8; 384];
            crate::os_random::fill(&mut v);
            edge.push(v);
        }
        // c is a challenge: always reduced mod q.
        let challenges: Vec<Vec<u8>> = vec![zero.clone(), vec![1], q_minus_1.clone()]
            .into_iter()
            .chain((0..5).map(|_| {
                let mut h = [0u8; 64];
                crate::os_random::fill(&mut h);
                (num_bigint::BigUint::from_bytes_be(&h) % &*SMP_ORDER).to_bytes_be()
            }))
            .collect();
        for (i, r) in edge.iter().enumerate() {
            let x = &edge[(i * 7 + 3) % edge.len()];
            for c in &challenges {
                assert_eq!(zkp_response(r, c, x), old_response(r, c, x),
                           "response differs (r #{i})");
            }
        }
    }

    #[test]
    fn the_secret_scalar_is_the_padded_binding_as_before() {
        for _ in 0..50 {
            let mut binding = [0u8; 64];
            crate::os_random::fill(&mut binding);
            let old = SmpState::fixed_bytes(
                &(num_bigint::BigUint::from_bytes_be(&binding) % &*SMP_ORDER), SMP_SCALAR_BYTES);
            let mut new = vec![0u8; SMP_SCALAR_BYTES];
            new[SMP_SCALAR_BYTES - 64..].copy_from_slice(&binding);
            assert_eq!(new, old);
        }
        // 64 bytes is always below q, which is what makes the padding exact.
        assert!(num_bigint::BigUint::from_bytes_be(&[0xFF; 64]) < *SMP_ORDER);
    }

    // ── 1. SMP_PRIME_CT and SMP_PRIME must represent the same integer ─────────
    #[test]
    fn smp_prime_ct_matches_bigint() {
        let from_bigint = pad_be_384(&SMP_PRIME.to_bytes_be());
        let from_ct     = SMP_PRIME_CT.to_be_bytes();
        assert_eq!(from_bigint.as_slice(), from_ct.as_ref(),
            "SMP_PRIME_CT and SMP_PRIME disagree - modexp modulus is wrong");
    }

    // ── 2. Constant-time modexp known-answer: 2^10 mod p = 1024 ──────────────
    #[test]
    fn mod_exp_small_known_answer() {
        let base = num_bigint::BigUint::from(2u8);
        let exp  = num_bigint::BigUint::from(10u8);
        let got  = SmpState::mod_exp(&base, &exp.to_bytes_be(), &SMP_PRIME);
        assert_eq!(got, num_bigint::BigUint::from(1024u32));
    }

    // ── 3. Constant-time modexp agrees with num-bigint reference on 384-byte exp
    #[test]
    fn mod_exp_matches_reference_modpow() {
        let base      = num_bigint::BigUint::from(7u8);
        let exp_bytes = [0xABu8; 384];
        let got  = SmpState::mod_exp(&base, &exp_bytes, &SMP_PRIME);
        let want = base.modpow(
            &num_bigint::BigUint::from_bytes_be(&exp_bytes), &SMP_PRIME,
        );
        assert_eq!(got, want, "constant-time mod_exp diverged from reference");
    }

    // ── 3b. The same against the reference at the edges, so a change of the
    //    constant-time backend (RUSTSEC-2026-0387: crypto-bigint 0.5 -> 0.7)
    //    cannot change any SMP value on the wire.
    #[test]
    fn mod_exp_matches_reference_at_the_edges() {
        let p = &*SMP_PRIME;
        let one = num_bigint::BigUint::from(1u8);
        let bases = [num_bigint::BigUint::from(2u8), p - &one, p - 2u8,
                     num_bigint::BigUint::from_bytes_be(&[0x5Au8; 383])];
        let exps: [Vec<u8>; 5] = [vec![0u8], vec![1u8], SMP_ORDER.to_bytes_be(),
                                  (p - 2u8).to_bytes_be(), vec![0xFFu8; 384]];
        for b in &bases {
            for e in &exps {
                let want = b.modpow(&num_bigint::BigUint::from_bytes_be(e), p);
                assert_eq!(SmpState::mod_exp(b, e, p), want);
            }
        }
    }

    // ── 4. mod_inv: a · a^-1 ≡ 1 (mod p) ────────────────────────────────────
    #[test]
    fn mod_inv_roundtrip() {
        let a    = num_bigint::BigUint::from(123456789u64);
        let ainv = SmpState::mod_inv(&a);
        let one  = (&a * &ainv) % &*SMP_PRIME;
        assert_eq!(one, num_bigint::BigUint::from(1u8));
    }

    // ── 5. Classical SMP full roundtrip (matching secret) ─────────────────────
    #[test]
    fn classical_smp_matching_secret_verifies() {
        let sid    = b"test-session-id-classical-0001";
        let fp_a   = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b   = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let secret = b"correct horse battery staple";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.version = SMP_VERSION_CLASSICAL;
        b.version = SMP_VERSION_CLASSICAL;
        a.set_secret(secret, sid, fp_a, fp_b);
        b.set_secret(secret, sid, fp_b, fp_a);

        let m1 = a.generate_smp1(None).expect("smp1");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("smp2");
        let m3 = a.process_smp2_generate_smp3(&m2).expect("smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("smp4");
        let ok = a.process_smp4(&m4).expect("smp-final");

        assert!(ok, "matching secret must verify (classical)");
        assert!(a.is_verified());
        assert!(b.is_verified());
    }

    // ── 6. Classical SMP mismatched secret must fail ───────────────────────────
    #[test]
    fn classical_smp_mismatched_secret_fails() {
        let sid  = b"test-session-id-classical-0002";
        let fp_a = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.version = SMP_VERSION_CLASSICAL;
        b.version = SMP_VERSION_CLASSICAL;
        a.set_secret(b"secret-one",       sid, fp_a, fp_b);
        b.set_secret(b"secret-DIFFERENT", sid, fp_b, fp_a);

        let m1 = a.generate_smp1(None).expect("smp1");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("smp2");
        let m3 = a.process_smp2_generate_smp3(&m2).expect("smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("smp4");
        let ok = a.process_smp4(&m4).expect("smp-final");

        assert!(!ok, "mismatched secret must NOT verify");
        assert!(!a.is_verified());
    }

    // ── 6b. A failed run can be retried, from either side ────────────────────
    fn classical_pair() -> (SmpState, SmpState) {
        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.version = SMP_VERSION_CLASSICAL;
        b.version = SMP_VERSION_CLASSICAL;
        (a, b)
    }

    fn run(i: &mut SmpState, r: &mut SmpState) -> bool {
        let m1 = i.generate_smp1(None).expect("smp1");
        let m2 = r.process_smp1_generate_smp2(&m1).expect("smp2");
        let m3 = i.process_smp2_generate_smp3(&m2).expect("smp3");
        let m4 = r.process_smp3_generate_smp4(&m3).expect("smp4");
        i.process_smp4(&m4).expect("smp-final")
    }

    /// Stand in for the cooldown having elapsed, without sleeping 30 s.
    fn cool_down(s: &mut SmpState) {
        if let Some(t) = Instant::now().checked_sub(Duration::from_secs(RETRY_COOLDOWN_SECS + 1)) {
            s.lifecycle.last_failure = Some(t);
        }
    }

    /// H1 (audit 2026-11-29): a response is accepted as its value below q,
    /// in at most 384 bytes. `d + q` used to verify exactly as `d` does (g
    /// has order q, so g^(d+q) = g^d), and so did `d` behind 385 bytes of
    /// zero padding; both are refused. Leading zero bytes within 384 bytes
    /// are still accepted, as the same value (`check_scalar` reads the
    /// value): this test was called "exactly one accepted encoding" until
    /// the maths review of 2026-12-03 found that claim one step too strong.
    /// Nothing is gained by it: the value, and so the proof, is unchanged,
    /// and the peer signs what it sends. Asserted below, so a change to it
    /// is seen.
    #[test]
    fn a_proof_response_is_refused_above_q_or_past_384_bytes() {
        let (sid, fa, fb) = (b"sid-h1", b"fp-a", b"fp-b");
        let (mut a, _) = classical_pair();
        a.set_secret(b"same secret", sid, fa, fb);
        let m1 = a.generate_smp1(None).expect("smp1");
        let (fields, end) = SmpState::decode_group_elems(&m1[1..], 6).expect("decode");
        assert_eq!(end, m1.len() - 1, "a classical SMP1 is six fields");

        let rebuild = |d2: Vec<u8>| {
            let mut f: Vec<Vec<u8>> = fields.clone();
            f[2] = d2;
            let refs: Vec<&[u8]> = f.iter().map(|v| v.as_slice()).collect();
            let mut out = vec![m1[0]];
            out.extend_from_slice(&SmpState::encode_group_elems(&refs));
            out
        };
        let answer = |msg: &[u8]| {
            let (_, mut b) = classical_pair();
            b.set_secret(b"same secret", sid, fb, fa);
            b.process_smp1_generate_smp2(msg)
        };

        assert!(answer(&rebuild(fields[2].clone())).is_ok(), "the honest SMP1");
        let d2 = num_bigint::BigUint::from_bytes_be(&fields[2]);
        let plus_q = (d2 + &*SMP_ORDER).to_bytes_be();
        assert!(plus_q.len() <= SMP_SCALAR_BYTES);
        assert!(answer(&rebuild(plus_q)).is_err(), "d + q verified like d");
        let mut padded = vec![0u8; SMP_SCALAR_BYTES + 1 - fields[2].len()];
        padded.extend_from_slice(&fields[2]);
        assert!(answer(&rebuild(padded)).is_err(), "a padded d verified");
        // Residual, asserted: one leading zero byte, within 384 bytes, on the
        // challenge (64 bytes; a response is usually the full 384 already).
        let mut f: Vec<Vec<u8>> = fields.clone();
        f[1] = [&[0u8][..], &fields[1][..]].concat();
        let refs: Vec<&[u8]> = f.iter().map(|v| v.as_slice()).collect();
        let longer = [&[m1[0]][..], &SmpState::encode_group_elems(&refs)[..]].concat();
        assert!(answer(&longer).is_ok(), "the same challenge, one zero byte longer");
    }

    #[test]
    fn a_failed_run_forgets_its_secret_on_both_sides() {
        let (sid, fa, fb) = (b"sid-retry-0", b"fp-a", b"fp-b");
        let (mut a, mut b) = classical_pair();
        a.set_secret(b"secret-one", sid, fa, fb);
        b.set_secret(b"secret-TYPO", sid, fb, fa);
        assert!(!run(&mut a, &mut b));
        assert_eq!(a.get_phase(), "FAILED");
        assert_eq!(b.get_phase(), "FAILED");
        assert!(!a.check_secret_set() && !b.check_secret_set(),
                "a failed run's passphrase must not answer the next SMP1");
    }

    #[test]
    fn a_failed_run_can_be_retried_by_either_side() {
        let (sid, fa, fb) = (b"sid-retry-1", b"fp-a", b"fp-b");
        for responder_retries in [false, true] {
            let (mut a, mut b) = classical_pair();
            a.set_secret(b"secret-one", sid, fa, fb);
            b.set_secret(b"secret-TYPO", sid, fb, fa);
            assert!(!run(&mut a, &mut b));
            // Before this fix the responder refused: "SMP not Idle for SMP1".
            cool_down(&mut a);
            cool_down(&mut b);
            a.restart_after_failure().expect("restart a");
            b.restart_after_failure().expect("restart b");
            assert_eq!(a.get_phase(), "IDLE");
            a.set_secret(b"secret-one", sid, fa, fb);
            b.set_secret(b"secret-one", sid, fb, fa);
            let ok = if responder_retries {
                b.is_initiator = true; a.is_initiator = false;
                run(&mut b, &mut a)
            } else {
                run(&mut a, &mut b)
            };
            assert!(ok, "the corrected passphrase must verify (responder_retries={})",
                    responder_retries);
            assert!(a.is_verified() && b.is_verified());
        }
    }

    #[test]
    fn restarting_keeps_the_rate_limit() {
        let (sid, fa, fb) = (b"sid-retry-2", b"fp-a", b"fp-b");
        let (mut a, mut b) = classical_pair();
        a.set_secret(b"secret-one", sid, fa, fb);
        b.set_secret(b"secret-TYPO", sid, fb, fa);
        assert!(!run(&mut a, &mut b));
        a.restart_after_failure().expect("restart");
        a.set_secret(b"secret-one", sid, fa, fb);
        assert!(a.generate_smp1(None).is_err(), "the cooldown must survive a restart");
        assert_eq!(a.get_attempt_count(), 1);
    }

    #[test]
    fn a_cancelled_run_can_be_restarted_but_not_past_the_attempt_limit() {
        let mut a = SmpState::new(true);
        a.set_secret(b"a-shared-passphrase", b"sid", b"fp-a", b"fp-b");
        a.generate_smp1(None).expect("smp1");
        a.destroy();                                  // cancelled
        assert_eq!(a.get_phase(), "ABORTED");
        a.restart_after_failure().expect("a cancel is not the end");
        a.set_secret(b"a-shared-passphrase", b"sid", b"fp-a", b"fp-b");
        a.generate_smp1(None).expect("a new run starts");

        let mut spent = SmpState::new(true);
        spent.lifecycle.attempt_count = MAX_ATTEMPTS;
        spent.destroy();
        assert!(spent.restart_after_failure().is_err(),
                "the attempt limit must be final");
        assert_eq!(spent.get_phase(), "ABORTED");
    }

    #[test]
    fn three_real_wrong_answers_lock_the_run_for_good() {
        // Reached by failing, not by setting the counter: three complete
        // runs with a wrong secret, each after its cooldown.
        let (sid, fa, fb) = (b"sid-lock", b"fp-a", b"fp-b");
        let (mut a, mut b) = classical_pair();
        for attempt in 1..=MAX_ATTEMPTS {
            if attempt > 1 {
                cool_down(&mut a);
                cool_down(&mut b);
                a.restart_after_failure().expect("restart within the limit");
                b.restart_after_failure().expect("restart within the limit");
            }
            a.set_secret(b"secret-one", sid, fa, fb);
            b.set_secret(b"secret-TYPO", sid, fb, fa);
            assert!(!run(&mut a, &mut b), "attempt {attempt} verified with a wrong secret");
            assert_eq!(a.get_attempt_count(), attempt);
        }
        cool_down(&mut a);
        assert!(a.restart_after_failure().is_err(), "a fourth run was allowed");
        a.set_secret(b"secret-one", sid, fa, fb);
        assert!(a.generate_smp1(None).is_err(), "SMP1 after the lock");
        assert!(!a.is_verified());
    }

    #[test]
    fn only_a_failed_or_idle_run_restarts() {
        let mut a = SmpState::new(true);
        a.restart_after_failure().expect("idle is a no-op");
        a.set_secret(b"a-shared-passphrase", b"sid", b"fp-a", b"fp-b");
        a.generate_smp1(None).expect("smp1");
        assert!(a.restart_after_failure().is_err(), "a peer cannot reset a run under way");
        assert_eq!(a.get_phase(), "AWAITING_MSG2");
    }

    // ── 7. Hybrid PQ SMP full roundtrip (matching secret) ─────────────────────
    #[test]
    fn pq_smp_matching_secret_verifies() {
        let sid    = b"test-session-id-pq-0001";
        let fp_a   = b"fp-pq-aaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b   = b"fp-pq-bbbbbbbbbbbbbbbbbbbbbbbbb";
        let secret = b"hunter2";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        // Both default to SMP_VERSION_PROVEN (0x04).

        // Initiator sets secret first (mlkem_ek will be set in generate_smp1)
        a.set_secret(secret, sid, fp_a, fp_b);

        let m1 = a.generate_smp1(None).expect("pq smp1");

        // Responder receives SMP1, which stores peer mlkem_ek, then calls set_secret
        // The responder calls process_smp1_generate_smp2 which internally sets the
        // secret re-bind.  But we must set the secret BEFORE calling process_smp1
        // so the initial set_secret fires, then the KEM re-bind happens inside.
        b.set_secret(secret, sid, fp_b, fp_a);
        let m2 = b.process_smp1_generate_smp2(&m1).expect("pq smp2");

        let m3 = a.process_smp2_generate_smp3(&m2).expect("pq smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("pq smp4");
        let ok = a.process_smp4(&m4).expect("pq smp-final");

        assert!(ok, "matching secret must verify (PQ hybrid)");
        assert!(a.is_verified());
        assert!(b.is_verified());
    }

    /// SPEC §6.4, §6.7 and §6.10, rebuilt from the text alone: the 1:1
    /// session_id (ssid and 24 zero bytes), the transcript key (that
    /// session_id zero-padded to 64 bytes, not a hash of it), the 21-byte
    /// domain, KDF usage 0x20, and the signed input (4-byte length ||
    /// pq_binding_key || wire bytes, pure ML-DSA-87, empty FIPS 204 context).
    /// Review of 2026-12-03: the spec said a 12-byte domain and a
    /// SHA3-512(ssid) transcript key, which no build has ever used; an
    /// implementation written from it would not have interoperated.
    #[test]
    fn the_pq_binding_is_what_the_spec_says() {
        let mut sid = [0u8; 32];
        sid[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let (fp_a, fp_b) = ([0xAAu8; 57], [0xBBu8; 57]);
        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.set_secret(b"spec", &sid, &fp_a, &fp_b);
        b.set_secret(b"spec", &sid, &fp_b, &fp_a);
        let m1 = a.generate_smp1(None).expect("smp1");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("smp2");

        // transcript_tag = HMAC-SHA3-512(pad64(session_id), smp1_wire_bytes)
        let mut pad64 = [0u8; 64];
        pad64[..32].copy_from_slice(&sid);
        let mut mac = <Hmac<Sha3_512> as KeyInit>::new_from_slice(&pad64).expect("key");
        Update::update(&mut mac, &m1);
        let tag = mac.finalize().into_bytes();

        // kem_ss, as the initiator decapsulates it from SMP2's ct.
        let (_, end) = SmpState::decode_group_elems(&m2[1..], 11).expect("decode");
        let ct_at = 1 + end;
        let pk_at = ct_at + MLKEM_CT_SIZE;
        let sig_at = pk_at + MLDSA_PUB_SIZE;
        let dk = a.pq.mlkem_sk.as_ref().expect("initiator dk").expose().to_vec();
        let kem_ss = mlkem_decapsulate(&dk, &m2[ct_at..pk_at]).expect("decapsulate");

        // pq_binding_key = KDF_1(0x20, domain || kem_ss || transcript_tag, 32)
        let spec_key = |domain: &[u8], tag: &[u8]| {
            let mut ikm = domain.to_vec();
            ikm.extend_from_slice(kem_ss.expose());
            ikm.extend_from_slice(tag);
            kdf::kdf_1(0x20, &ikm, 32)
        };
        let domain = b"OTRv4+SMP-PQ-BIND-v1\x00";
        assert_eq!(domain.len() + 32 + 64, 117, "SPEC §6.7: the KDF input is 117 bytes");
        let binding = spec_key(domain, &tag);
        assert_eq!(
            binding.as_slice(),
            b.pq.pq_binding_key.as_ref().expect("responder key").expose_slice(),
        );

        // What the spec used to say gives another key.
        let old_tag = {
            let mut m = <Hmac<Sha3_512> as KeyInit>::new_from_slice(&Sha3_512::digest(&sid[..8]))
                .expect("key");
            Update::update(&mut m, &m1);
            m.finalize().into_bytes()
        };
        assert_ne!(spec_key(b"OTRv4+SMP-PQ", &old_tag), binding);

        // signed_input = INT(32) || pq_binding_key || wire_bytes
        let mut signed = 32u32.to_be_bytes().to_vec();
        signed.extend_from_slice(&binding);
        signed.extend_from_slice(&m2[..sig_at]);
        assert!(crate::mldsa::raw_verify(
            &m2[pk_at..sig_at], &signed, &m2[sig_at..sig_at + MLDSA_SIG_SIZE]));

        // The initiator derives the same key from the same SMP1-only tag.
        let m3 = a.process_smp2_generate_smp3(&m2).expect("smp3");
        assert_eq!(
            binding.as_slice(),
            a.pq.pq_binding_key.as_ref().expect("initiator key").expose_slice(),
        );
        let m4 = b.process_smp3_generate_smp4(&m3).expect("smp4");
        assert!(a.process_smp4(&m4).expect("final"));
    }

    // ── PQC_DECISIONS.md (e): SMP's ML-DSA-87 keys are made fresh for each
    //    run, on both sides, so its signatures attribute to no long-term key.
    #[test]
    fn pq_smp_each_run_signs_with_fresh_ml_dsa_keys() {
        let run = || {
            let (sid, fp_a, fp_b) = (b"sid-fresh-0001".as_slice(), b"fp-a".as_slice(), b"fp-b".as_slice());
            let mut a = SmpState::new(true);
            let mut b = SmpState::new(false);
            a.set_secret(b"same secret", sid, fp_a, fp_b);
            let m1 = a.generate_smp1(None).expect("smp1");
            let ka = a.pq.mldsa_pk.clone().expect("initiator key");
            b.set_secret(b"same secret", sid, fp_b, fp_a);
            b.process_smp1_generate_smp2(&m1).expect("smp2");
            let kb = b.pq.mldsa_pk.clone().expect("responder key");
            assert_eq!(b.pq.peer_mldsa_pk.as_deref(), Some(ka.as_slice()), "sent in SMP1");
            (ka, kb)
        };
        let (a1, b1) = run();
        let (a2, b2) = run();
        let all = [&a1, &b1, &a2, &b2];
        for (i, x) in all.iter().enumerate() {
            assert_eq!(x.len(), MLDSA_PUB_SIZE);
            for y in &all[i + 1..] {
                assert_ne!(x, y, "a key reused across runs or sides");
            }
        }
    }

    // ── 8. Hybrid PQ SMP mismatched secret must fail ──────────────────────────
    #[test]
    fn pq_smp_mismatched_secret_fails() {
        let sid  = b"test-session-id-pq-0002";
        let fp_a = b"fp-pq-aaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-pq-bbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);

        a.set_secret(b"secret-one",       sid, fp_a, fp_b);
        b.set_secret(b"secret-DIFFERENT", sid, fp_b, fp_a);

        let m1 = a.generate_smp1(None).expect("pq smp1");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("pq smp2");
        let m3 = a.process_smp2_generate_smp3(&m2).expect("pq smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("pq smp4");
        let ok = a.process_smp4(&m4).expect("pq smp-final");

        assert!(!ok, "mismatched secret must NOT verify (PQ hybrid)");
        assert!(!a.is_verified());
    }

    // ── 9. Version mismatch between peers must be detected ────────────────────
    #[test]
    fn smp_version_mismatch_rejected() {
        let sid    = b"test-session-id-version-mismatch";
        let fp_a   = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b   = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let secret = b"shared-secret-here";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.version = SMP_VERSION_PQ;
        b.version = SMP_VERSION_CLASSICAL; // mismatch
        a.set_secret(secret, sid, fp_a, fp_b);
        b.set_secret(secret, sid, fp_b, fp_a);

        let m1 = a.generate_smp1(None).expect("smp1 generates ok");
        let result = b.process_smp1_generate_smp2(&m1);
        assert!(result.is_err(), "version mismatch must be rejected");
    }

    // ── 10. ML-DSA-87 context signing roundtrip ───────────────────────────────
    #[test]
    fn mldsa_context_sign_verify_roundtrip() {
        let (pk_bytes, sk) = mldsa_keygen().expect("keygen");
        let msg     = b"test message for SMP step";
        let context = [0xABu8; 32];

        let sig = mldsa_sign_with_context(sk.expose(), msg, &context)
            .expect("sign");
        assert_eq!(sig.len(), MLDSA_SIG_SIZE);
        mldsa_verify_with_context(&pk_bytes, msg, &sig, &context)
            .expect("verify must succeed");
    }

    // ── 11. ML-DSA-87 different context rejects ───────────────────────────────
    #[test]
    fn mldsa_wrong_context_rejected() {
        let (pk_bytes, sk) = mldsa_keygen().expect("keygen");
        let msg       = b"test message";
        let context_a = [0x01u8; 32];
        let context_b = [0x02u8; 32];

        let sig = mldsa_sign_with_context(sk.expose(), msg, &context_a).expect("sign");
        let result = mldsa_verify_with_context(&pk_bytes, msg, &sig, &context_b);
        assert!(result.is_err(), "wrong context must be rejected");
    }

    // ── 12. ML-KEM-1024 encapsulate/decapsulate roundtrip ─────────────────────
    #[test]
    fn mlkem_encaps_decaps_roundtrip() {
        let (ek, sk_bytes) = mlkem_keygen().expect("keygen");
        let (ct, ss_enc)   = mlkem_encapsulate(&ek).expect("encaps");
        let ss_dec         = mlkem_decapsulate(&sk_bytes, &ct).expect("decaps");
        assert_eq!(ss_enc.expose(), ss_dec.expose(),
            "shared secrets must match");
    }

    // ── 13. PQ binding key derivation is deterministic ────────────────────────
    #[test]
    fn pq_binding_key_deterministic() {
        let kem_ss  = [0x42u8; 32];
        let tag     = [0xBBu8; 64];

        let mut bundle1 = PqBundle::none();
        let mut bundle2 = PqBundle::none();
        bundle1.derive_binding_key(&kem_ss, &tag);
        bundle2.derive_binding_key(&kem_ss, &tag);

        let k1 = bundle1.pq_binding_key.as_ref().unwrap().expose().to_vec();
        let k2 = bundle2.pq_binding_key.as_ref().unwrap().expose().to_vec();
        assert_eq!(k1, k2, "binding key derivation must be deterministic");
    }

    // ── 14. Different KEM shared secrets produce different binding keys ────────
    #[test]
    fn pq_binding_key_depends_on_kem_ss() {
        let tag = [0xBBu8; 64];
        let ss_a = [0x11u8; 32];
        let ss_b = [0x22u8; 32];

        let mut b1 = PqBundle::none();
        let mut b2 = PqBundle::none();
        b1.derive_binding_key(&ss_a, &tag);
        b2.derive_binding_key(&ss_b, &tag);

        let k1 = b1.pq_binding_key.as_ref().unwrap().expose().to_vec();
        let k2 = b2.pq_binding_key.as_ref().unwrap().expose().to_vec();
        assert_ne!(k1, k2, "different KEM secrets must give different binding keys");
    }

    // ── 15. PQ SMP with question field ────────────────────────────────────────
    #[test]
    fn pq_smp_with_question_verifies() {
        let sid    = b"test-session-id-pq-question";
        let fp_a   = b"fp-pq-aaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b   = b"fp-pq-bbbbbbbbbbbbbbbbbbbbbbbbb";
        let secret = b"what is the shared passphrase?";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);

        a.set_secret(secret, sid, fp_a, fp_b);
        b.set_secret(secret, sid, fp_b, fp_a);

        let m1 = a.generate_smp1(Some("What is the passphrase?".to_string()))
            .expect("smp1 with question");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("smp2");
        let m3 = a.process_smp2_generate_smp3(&m2).expect("smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("smp4");
        let ok = a.process_smp4(&m4).expect("smp-final");

        assert!(ok, "PQ SMP with question must verify on matching secret");
        assert!(a.is_verified());
        assert!(b.is_verified());
    }

    // Frozen output of the 0x02 stretch for b"hunter2", first 8 bytes.
    //
    // Cross-checked against an independent implementation rather than against
    // this one, so it pins the format and not merely the current code:
    //
    //   python3 -c "import hashlib
    //   st = hashlib.shake_256(b'OTRv4+SMP-v2\x00' + b'hunter2').digest(64)
    //   for i in range(50000-1):
    //       st = hashlib.shake_256(i.to_bytes(4,'big') + st).digest(64)
    //   print(st[:8].hex())"
    //
    // Regenerate only when the 0x02 wire format is deliberately retired.
    const LEGACY_STRETCH_HUNTER2_PREFIX: &str = "b4f960c30fcc03d3";

    // ── Argon2id SMP (wire version 0x03) ──────────────────────────────────────
    //
    // The point of 0x03 is that the expensive part of the derivation is bound
    // to the session and the peer pair.  A test that only checks "matching
    // passphrase verifies" would pass just as happily against the old unsalted
    // stretch, so most of these look at the derived scalar directly.

    fn scalar_for(version: u8, secret: &[u8], sid: &[u8], fp1: &[u8], fp2: &[u8]) -> Vec<u8> {
        let mut st = SmpState::new(true);
        st.version = version;
        st.set_secret(secret, sid, fp1, fp2);
        st.secret.expose().to_vec()
    }

    /// Every new run is 0x04 (Argon2id, hybrid PQ, the OTRv4 proofs): the
    /// version a forged SMP3 cannot pass. Nothing earlier is spoken.
    #[test]
    fn argon2_is_the_default_for_new_sessions() {
        for s in [SmpState::new(true), SmpState::new(false)] {
            assert_eq!(s.version, SMP_VERSION_PROVEN);
            assert!(uses_argon2(s.version) && is_pq(s.version));
        }
    }

    #[test]
    fn argon2_smp_matching_secret_verifies() {
        let sid    = b"test-session-id-argon2-0001";
        let fp_a   = b"fp-argon2-aaaaaaaaaaaaaaaaaaaaa";
        let fp_b   = b"fp-argon2-bbbbbbbbbbbbbbbbbbbbb";
        let secret = b"correct horse battery staple";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        assert_eq!(a.version, SMP_VERSION_PROVEN);

        a.set_secret(secret, sid, fp_a, fp_b);
        let m1 = a.generate_smp1(None).expect("argon2 smp1");
        b.set_secret(secret, sid, fp_b, fp_a);
        let m2 = b.process_smp1_generate_smp2(&m1).expect("argon2 smp2");
        let m3 = a.process_smp2_generate_smp3(&m2).expect("argon2 smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("argon2 smp4");
        let ok = a.process_smp4(&m4).expect("argon2 smp-final");

        assert!(ok, "matching secret must verify under 0x03");
        assert!(a.is_verified() && b.is_verified());
    }

    #[test]
    fn argon2_smp_mismatched_secret_fails() {
        let sid  = b"test-session-id-argon2-0002";
        let fp_a = b"fp-argon2-aaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-argon2-bbbbbbbbbbbbbbbbbbbbb";

        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.set_secret(b"passphrase-one",       sid, fp_a, fp_b);
        b.set_secret(b"passphrase-DIFFERENT", sid, fp_b, fp_a);

        let m1 = a.generate_smp1(None).expect("smp1");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("smp2");
        let m3 = a.process_smp2_generate_smp3(&m2).expect("smp3");
        let m4 = b.process_smp3_generate_smp4(&m3).expect("smp4");
        let ok = a.process_smp4(&m4).expect("smp-final");

        assert!(!ok, "mismatched secret must NOT verify under 0x03");
        assert!(!a.is_verified());
    }

    #[test]
    fn argon2_and_legacy_derive_different_scalars() {
        // If these ever agreed, 0x03 would not need a version byte -- and the
        // fact that they do not is precisely why a mixed-version pair fails.
        let sid  = b"sid-cross-version";
        let fp_a = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let legacy = scalar_for(SMP_VERSION_PQ,        b"same-pass", sid, fp_a, fp_b);
        let argon  = scalar_for(SMP_VERSION_PQ_ARGON2, b"same-pass", sid, fp_a, fp_b);
        assert_ne!(legacy, argon);
    }

    #[test]
    fn argon2_salt_binds_the_session_id() {
        // THE test for the precomputation fix.  Same passphrase, same peers,
        // different DAKE session => different scalar, so a dictionary ground
        // out against one transcript is worthless against the next.
        let fp_a = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let one = scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", b"session-one", fp_a, fp_b);
        let two = scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", b"session-two", fp_a, fp_b);
        assert_ne!(one, two, "session id must reach the Argon2 salt");
    }

    #[test]
    fn argon2_salt_binds_the_fingerprints() {
        let sid = b"sid-fixed";
        let fp_a = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let fp_c = b"fp-cccccccccccccccccccccccccccc";
        let ab = scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", sid, fp_a, fp_b);
        let ac = scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", sid, fp_a, fp_c);
        assert_ne!(ab, ac, "fingerprints must reach the Argon2 salt");
    }

    #[test]
    fn argon2_scalar_does_not_depend_on_role() {
        // Initiator passes (our_fp, peer_fp); responder passes them reversed.
        // If the lexicographic ordering were dropped they would derive
        // different scalars and every SMP would fail.
        let sid  = b"sid-role";
        let fp_a = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert_eq!(
            scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", sid, fp_a, fp_b),
            scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", sid, fp_b, fp_a),
        );
    }

    #[test]
    fn argon2_salt_is_unambiguous_across_field_boundaries() {
        // Length-prefixing in the salt hash.  Without it these two derivations
        // would concatenate to the same bytes and collide.
        let fp_x = b"XY";
        let fp_y = b"Z";
        let one = scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", b"AB", fp_x, fp_y);
        let two = scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", b"ABX", b"Y", fp_y);
        assert_ne!(one, two, "salt fields must be length-prefixed");
    }

    #[test]
    fn argon2_is_deterministic() {
        // Both peers must land on identical bytes; a random salt here would
        // break SMP outright rather than weaken it.
        let sid  = b"sid-determinism";
        let fp_a = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert_eq!(
            scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", sid, fp_a, fp_b),
            scalar_for(SMP_VERSION_PQ_ARGON2, b"pass", sid, fp_a, fp_b),
        );
    }

    #[test]
    fn legacy_stretch_is_byte_for_byte_unchanged() {
        // A frozen vector.  Any peer still speaking 0x02 depends on this, and
        // "I refactored the KDF" is not a thing that may quietly happen to it.
        let state = SmpState::stretch_shake_legacy(b"hunter2");
        let head: Vec<String> = state[..8].iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            head.join(""),
            LEGACY_STRETCH_HUNTER2_PREFIX,
            "the 0x02 stretch changed; every 0x02 peer now fails with a bare \
             'no match'"
        );
    }

    #[test]
    fn argon2_vs_legacy_peer_is_rejected_not_silently_wrong() {
        // The failure mode that matters in the field: one handset pulled, the
        // other did not.  It must abort loudly at the version check, not sail
        // on and report "passphrase does not match".
        let sid    = b"sid-mixed-version";
        let fp_a   = b"fp-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let fp_b   = b"fp-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let secret = b"same-passphrase-on-both";

        let mut a = SmpState::new(true);           // updated device: 0x03
        let mut b = SmpState::new(false);
        b.version = SMP_VERSION_PQ;                // stale device: 0x02

        a.set_secret(secret, sid, fp_a, fp_b);
        b.set_secret(secret, sid, fp_b, fp_a);

        let m1 = a.generate_smp1(None).expect("smp1");
        let err = b.process_smp1_generate_smp2(&m1)
            .expect_err("mixed versions must abort");
        let msg = format!("{}", err);
        assert!(msg.contains("version mismatch"), "unhelpful error: {}", msg);
        assert!(
            msg.contains("updated together"),
            "the error must tell the user what to actually do: {}",
            msg
        );
    }

    // ─── SECRET_REQUIRED: SMP1 held pending a local passphrase ──────────────

    fn full_smp1() -> Vec<u8> {
        let mut a = SmpState::new(true);
        a.set_secret(b"a-shared-passphrase", b"sid-0", b"fp-a", b"fp-b");
        a.generate_smp1(None).expect("smp1")
    }

    #[test]
    fn holding_smp1_reports_secret_required_rather_than_failing() {
        let mut b = SmpState::new(false);
        assert_eq!(b.get_phase(), "IDLE");
        b.hold_smp1(&full_smp1()).expect("hold");
        assert_eq!(b.get_phase(), "SECRET_REQUIRED");
        assert!(b.has_held_smp1());
        // Distinct from failure: this is a setup state, not a protocol error.
        assert!(!b.is_failed(), "SECRET_REQUIRED must not read as failed");
        assert!(!b.is_verified());
    }

    #[test]
    fn a_held_smp1_cannot_be_answered_without_a_secret() {
        let mut b = SmpState::new(false);
        b.hold_smp1(&full_smp1()).expect("hold");
        let err = b.resume_held_smp1_generate_smp2()
            .expect_err("must not answer without a secret");
        assert!(format!("{}", err).contains("secret"));
        // Fails closed: still held, still SECRET_REQUIRED, nothing consumed.
        assert!(b.has_held_smp1());
        assert_eq!(b.get_phase(), "SECRET_REQUIRED");
    }

    #[test]
    fn a_held_smp1_is_answered_once_the_secret_arrives() {
        let sid = b"sid-0";
        let m1 = {
            let mut a = SmpState::new(true);
            a.set_secret(b"a-shared-passphrase", sid, b"fp-a", b"fp-b");
            a.generate_smp1(None).expect("smp1")
        };
        let mut b = SmpState::new(false);
        b.hold_smp1(&m1).expect("hold");
        b.set_secret(b"a-shared-passphrase", sid, b"fp-b", b"fp-a");
        let m2 = b.resume_held_smp1_generate_smp2().expect("smp2");
        assert!(!m2.is_empty());
        assert_eq!(b.get_phase(), "AWAITING_MSG3");
        assert!(!b.has_held_smp1(), "the held message must be consumed once");
    }

    #[test]
    fn a_held_smp1_can_only_be_answered_once() {
        let mut b = SmpState::new(false);
        b.hold_smp1(&full_smp1()).expect("hold");
        b.set_secret(b"a-shared-passphrase", b"sid-0", b"fp-b", b"fp-a");
        b.resume_held_smp1_generate_smp2().expect("smp2");
        assert!(b.resume_held_smp1_generate_smp2().is_err(),
                "a replayed resume must not run the protocol twice");
    }

    #[test]
    fn discarding_returns_to_idle_and_keeps_nothing() {
        let mut b = SmpState::new(false);
        b.hold_smp1(&full_smp1()).expect("hold");
        b.discard_held_smp1();
        assert_eq!(b.get_phase(), "IDLE", "a decline is not a failure");
        assert!(!b.has_held_smp1());
        assert!(b.resume_held_smp1_generate_smp2().is_err());
    }

    #[test]
    fn holding_is_refused_when_a_secret_is_already_set() {
        let mut b = SmpState::new(false);
        b.set_secret(b"a-shared-passphrase", b"sid-0", b"fp-b", b"fp-a");
        assert!(b.hold_smp1(&full_smp1()).is_err(),
                "with a secret set the message should be processed, not held");
    }

    #[test]
    fn holding_is_refused_once_a_run_is_under_way() {
        // A peer must not be able to disturb a run in progress by sending an
        // SMP1 that would otherwise be parked.
        let mut a = SmpState::new(true);
        a.set_secret(b"a-shared-passphrase", b"sid-0", b"fp-a", b"fp-b");
        a.generate_smp1(None).expect("smp1");
        assert_eq!(a.get_phase(), "AWAITING_MSG2");
        assert!(a.hold_smp1(&full_smp1()).is_err());
        assert_eq!(a.get_phase(), "AWAITING_MSG2", "phase must be untouched");
    }

    #[test]
    fn an_empty_or_oversized_smp1_is_not_held() {
        let mut b = SmpState::new(false);
        assert!(b.hold_smp1(b"").is_err());
        assert!(b.hold_smp1(&vec![0u8; 16385]).is_err());
        assert_eq!(b.get_phase(), "IDLE");
        assert!(!b.has_held_smp1());
    }

    #[test]
    fn destroy_drops_a_held_smp1() {
        let mut b = SmpState::new(false);
        b.hold_smp1(&full_smp1()).expect("hold");
        b.destroy();
        assert!(!b.has_held_smp1());
        assert_eq!(b.get_phase(), "ABORTED");
    }

    #[test]
    fn secret_required_is_not_reachable_from_the_wire() {
        // The only way in is hold_smp1, which the local client calls after
        // deciding to pause.  No message parser sets the phase.
        let src = include_str!("smp.rs");
        let sets: Vec<&str> = src.lines()
            .filter(|l| l.contains("SmpPhase::SecretRequired")
                     && l.contains("self.phase =")
                     && !l.contains("self.phase =="))   // a comparison, not a write
            .collect();
        assert_eq!(sets.len(), 1,
                   "exactly one assignment into SECRET_REQUIRED expected, found {:?}",
                   sets);
    }

    #[test]
    fn argon2_cost_parameters_are_the_documented_ones() {
        // These are wire format.  Both peers must agree or SMP fails.
        assert_eq!(ARGON2_M_COST_KIB, 65_536);
        assert_eq!(ARGON2_T_COST, 3);
        assert_eq!(ARGON2_P_COST, 4);
    }
}

#[cfg(test)]
mod hostile_smp_tests {
    //! Review of 2026-11-30 (rc.216).
    //!
    //! First, the defect 0x04 fixes: under 0x03 an initiator who did not know
    //! the secret could make the responder verify. SMP3 carried no proof for
    //! Pa and Qa, and the proof for Ra did not tie it to g3a, so Mallory could
    //! send Qa = Qb g1^t, Pa = Pb g3^t and Ra = (Qa/Qb)^a3 = g3a^t, and the
    //! responder's Ra^b3 == Pa/Pb held.
    //!
    //! Then the checks a mutation run showed no test guarding: the group
    //! element range and subgroup checks and the zero-knowledge proofs. The
    //! classical wire (0x01) is used so that only the check under test
    //! stands in the way. On the PQ wire an outsider's change is caught by
    //! the ML-DSA signature too, but a peer signs whatever it sends, and
    //! against a peer these checks are all there is.
    use super::*;
    use num_bigint::BigUint;

    const SID: &[u8] = b"sid-hostile";
    const FA: &[u8] = b"fp-a";
    const FB: &[u8] = b"fp-b";

    /// (initiator, responder), classical wire; `alice` and `bob` are the
    /// passphrases each typed.
    fn pair_with(alice: &[u8], bob: &[u8]) -> (SmpState, SmpState) {
        let mut a = SmpState::new(true);
        let mut b = SmpState::new(false);
        a.version = SMP_VERSION_CLASSICAL;
        b.version = SMP_VERSION_CLASSICAL;
        a.set_secret(alice, SID, FA, FB);
        b.set_secret(bob, SID, FB, FA);
        (a, b)
    }

    fn pair() -> (SmpState, SmpState) { pair_with(b"the same secret", b"the same secret") }

    fn fields(msg: &[u8], n: usize) -> Vec<Vec<u8>> {
        let (f, end) = SmpState::decode_group_elems(&msg[1..], n).expect("decode");
        assert_eq!(end, msg.len() - 1, "a classical message of {n} fields");
        f
    }

    fn build(version: u8, f: &[Vec<u8>]) -> Vec<u8> {
        let refs: Vec<&[u8]> = f.iter().map(|v| v.as_slice()).collect();
        let mut out = vec![version];
        out.extend_from_slice(&SmpState::encode_group_elems(&refs));
        out
    }

    /// `msg` (of `n` fields) with field `i` replaced.
    fn with_field(msg: &[u8], n: usize, i: usize, value: Vec<u8>) -> Vec<u8> {
        let mut f = fields(msg, n);
        f[i] = value;
        build(msg[0], &f)
    }

    /// (x + 1) mod q: another value that is still a scalar.
    fn next_scalar(x: &[u8]) -> Vec<u8> {
        ((BigUint::from_bytes_be(x) + 1u8) % &*SMP_ORDER).to_bytes_be()
    }

    fn big(b: &[u8]) -> BigUint { BigUint::from_bytes_be(b) }

    fn smp_error(r: &Result<Vec<u8>>, text: &str) -> bool {
        matches!(r, Err(OtrError::Smp(m)) if m.contains(text))
    }

    // ── the forged verification ──────────────────────────────────────────

    /// Mallory, the initiator, has the wrong passphrase. She reads Bob's
    /// SMP2 as anyone would and builds SMP3 to pass his equality check.
    fn mallory_vs_bob() -> (SmpState, SmpState, Vec<u8>) {
        let (mut a, mut b) = pair_with(b"mallory does not know it", b"the real secret");
        let m1 = a.generate_smp1(None).expect("smp1");
        let m2 = b.process_smp1_generate_smp2(&m1).expect("smp2");
        (a, b, m2)
    }

    #[test]
    fn an_initiator_without_the_secret_cannot_make_the_responder_verify() {
        let (mut a, mut b, m2) = mallory_vs_bob();
        let honest = a.process_smp2_generate_smp3(&m2).expect("smp3");
        let f2 = fields(&m2, 11);
        let (g3b, pb, qb) = (big(&f2[3]), big(&f2[6]), big(&f2[7]));
        let p = &*SMP_PRIME;
        let a3 = a.a3.expose().to_vec();
        let g3 = SmpState::mod_exp(&g3b, &a3, p);
        let g2 = big(a.g2.as_ref().expect("g2"));
        let t = SmpState::random_exponent();
        let qa = (&qb * SmpState::mod_exp(&SMP_GEN, t.expose(), p)) % p;
        let pa = (&pb * SmpState::mod_exp(&g3, t.expose(), p)) % p;
        let base = (&qa * SmpState::mod_inv(&qb)) % p;
        let ra = SmpState::mod_exp(&base, &a3, p);
        let (pa_b, qa_b, ra_b) = (SmpState::fe_bytes(&pa), SmpState::fe_bytes(&qa),
                                  SmpState::fe_bytes(&ra));
        assert_eq!(SmpState::mod_exp(&ra, b.b3.expose(), p), (&pa * SmpState::mod_inv(&pb)) % p,
                   "the forged values pass the equality check: only the proofs stop them");
        // Ra's own proof is honest (Mallory knows a3); for Pa and Qa she has
        // no exponent, so her best is a proof made with her own values.
        let g3a = a.g3a.clone().expect("g3a");
        let (cr, d7) = SmpState::compute_eq_proof(
            7, SmpState::random_exponent().expose(), &a3, &g3a, &base, &ra_b);
        let (cp, d5, d6) = SmpState::compute_pq_proof(
            6, SmpState::random_exponent().expose(), SmpState::random_exponent().expose(),
            t.expose(), a.secret.expose(), &pa_b, &qa_b, &g2, &g3);
        let forged = build(honest[0], &[pa_b.clone(), qa_b.clone(), cp, d5, d6,
                                        ra_b.clone(), cr.clone(), d7.clone()]);
        let r = b.process_smp3_generate_smp4(&forged);
        assert!(smp_error(&r, "Pa/Qa"), "{:?}", r.as_ref().map(|_| ()));
        assert!(!b.is_verified());

        // 0x03's SMP3 shape, with no proof for Pa and Qa at all.
        let (_a, mut b, _) = mallory_vs_bob();
        let old_shape = build(honest[0], &[pa_b, qa_b, ra_b, cr, d7]);
        assert!(b.process_smp3_generate_smp4(&old_shape).is_err());
        assert!(!b.is_verified());
    }

    /// A run up to and including SMP `upto` (1 to 4): both states and the
    /// messages so far. A failed step fails the run, so each variant of a
    /// message is tried on a run of its own.
    struct Run { a: SmpState, b: SmpState, m: Vec<Vec<u8>> }

    fn run_to(upto: usize) -> Run {
        let (mut a, mut b) = pair();
        let mut m = vec![a.generate_smp1(None).expect("smp1")];
        if upto >= 2 { m.push(b.process_smp1_generate_smp2(&m[0]).expect("smp2")); }
        if upto >= 3 { m.push(a.process_smp2_generate_smp3(&m[1]).expect("smp3")); }
        if upto >= 4 { m.push(b.process_smp3_generate_smp4(&m[2]).expect("smp4")); }
        Run { a, b, m }
    }

    /// Ra must be (Qa/Qb) to the exponent in g3a, and Rb to the one in g3b.
    #[test]
    fn an_r_under_another_exponent_is_refused() {
        let p = &*SMP_PRIME;
        let other_exponent_r = |x: &Run, version: u8, g3x: Vec<u8>| {
            let qa = big(&fields(&x.m[2], 8)[1]);
            let qb = big(x.b.qb.as_ref().expect("qb"));
            let base = (qa * SmpState::mod_inv(&qb)) % p;
            let e = SmpState::random_exponent();
            let r = SmpState::fe_bytes(&SmpState::mod_exp(&base, e.expose(), p));
            let (c, d) = SmpState::compute_eq_proof(
                version, SmpState::random_exponent().expose(), e.expose(), &g3x, &base, &r);
            (r, c, d)
        };

        let mut x = run_to(3);
        let (ra, cr, d7) = other_exponent_r(&x, 7, x.a.g3a.clone().expect("g3a"));
        let mut f = fields(&x.m[2], 8);
        f[5] = ra; f[6] = cr; f[7] = d7;
        let r = x.b.process_smp3_generate_smp4(&build(x.m[2][0], &f));
        assert!(smp_error(&r, "R ZKP"), "Ra: {:?}", r.as_ref().map(|_| ()));
        assert!(!x.b.is_verified());

        let mut x = run_to(4);
        let (rb, cr2, d8) = other_exponent_r(&x, 8, x.b.g3b.clone().expect("g3b"));
        let forged = build(x.m[3][0], &[rb, cr2, d8]);
        assert!(matches!(x.a.process_smp4(&forged),
                         Err(OtrError::Smp(m)) if m.contains("R ZKP")), "Rb");
        assert!(!x.a.is_verified());
    }

    #[test]
    fn a_pa_qa_or_pb_qb_proof_that_does_not_verify_is_refused() {
        for i in [8usize, 9, 10] {                     // cP, D5, D6 of Pb/Qb
            let mut x = run_to(2);
            let bad = with_field(&x.m[1], 11, i, next_scalar(&fields(&x.m[1], 11)[i]));
            let r = x.a.process_smp2_generate_smp3(&bad);
            assert!(smp_error(&r, "Pb/Qb"), "SMP2 field {i}: {:?}", r.as_ref().map(|_| ()));
        }
        for i in [2usize, 3, 4] {                      // cP, D5, D6 of Pa/Qa
            let mut x = run_to(3);
            let bad = with_field(&x.m[2], 8, i, next_scalar(&fields(&x.m[2], 8)[i]));
            let r = x.b.process_smp3_generate_smp4(&bad);
            assert!(smp_error(&r, "Pa/Qa"), "SMP3 field {i}: {:?}", r.as_ref().map(|_| ()));
            assert!(!x.b.is_verified());
        }
        let mut x = run_to(3);
        x.b.process_smp3_generate_smp4(&x.m[2]).expect("the genuine SMP3");
        assert!(x.b.is_verified());
    }

    // ── element range, subgroup and the share proofs ──────────────────────

    /// 1 is in the subgroup (1^q = 1) and a "proof" for it needs no secret,
    /// so only the range check refuses it. p - 2 is in range but not in the
    /// subgroup (p = 7 mod 8: -1 is a non-residue, 2 a residue), so only the
    /// subgroup check refuses it.
    #[test]
    fn an_smp1_element_outside_the_group_is_refused_as_out_of_range() {
        let (mut a, _) = pair();
        let m1 = a.generate_smp1(None).expect("smp1");
        let (p, q) = (&*SMP_PRIME, SMP_ORDER.to_bytes_be());
        let one = BigUint::from(1u8);
        let minus_two = p - 2u8;
        assert_eq!(SmpState::mod_exp(&one, &q, p), one, "1 is in the subgroup");
        assert_ne!(SmpState::mod_exp(&minus_two, &q, p), one, "p - 2 is not");
        for (what, v) in [("1", one.to_bytes_be()), ("p-2", minus_two.to_bytes_be()),
                          ("0", vec![0u8]), ("p-1", (p - 1u8).to_bytes_be()),
                          ("p", p.to_bytes_be())] {
            for i in [0usize, 3] {                     // g2a, g3a
                let (_, mut b) = pair();
                let r = b.process_smp1_generate_smp2(&with_field(&m1, 6, i, v.clone()));
                assert!(matches!(r, Err(OtrError::SmpRange)), "{what} as field {i}");
            }
        }
        let (_, mut b) = pair();
        b.process_smp1_generate_smp2(&m1).expect("the genuine SMP1");
    }

    #[test]
    fn a_share_proof_that_does_not_verify_is_refused() {
        let (mut a, _) = pair();
        let m1 = a.generate_smp1(None).expect("smp1");
        for i in [1usize, 2, 4, 5] {                   // c2, d2, c3, d3
            let (_, mut b) = pair();
            let bad = with_field(&m1, 6, i, next_scalar(&fields(&m1, 6)[i]));
            let r = b.process_smp1_generate_smp2(&bad);
            assert!(smp_error(&r, "ZKP verification failed"), "field {i}: {:?}",
                    r.as_ref().map(|_| ()));
        }
    }
}
