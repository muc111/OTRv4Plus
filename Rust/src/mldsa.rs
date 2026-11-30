//! ML-DSA-87 (FIPS 204) PyO3 bindings.
//!
//! Exposes three functions to Python with byte-identical wire output to
//! the prior PQClean implementation (same FIPS 204 ML-DSA-87 parameter set,
//! same key/signature encodings):
//!
//! - `mldsa87_keygen() -> (bytes, bytearray)`
//!   Generates a fresh ML-DSA-87 keypair.  Returns `(pub_bytes, priv_bytearray)`.
//!   Public bytes as immutable `bytes`; private bytes as mutable `bytearray`
//!   so the caller can `_ossl.cleanse(priv)` it.
//!
//! - `mldsa87_sign(priv: bytes, msg: bytes) -> bytes`
//!   Signs `msg` with the ML-DSA-87 secret key.  Returns the 4627-byte
//!   detached signature (FIPS 204 §5.4).  Raises `ValueError` on invalid
//!   private key bytes.
//!
//! - `mldsa87_verify(pub: bytes, msg: bytes, sig: bytes) -> bool`
//!   Verifies a detached signature.  Returns `True` on success, `False`
//!   on any failure (parse error, signature mismatch).  Never raises.
//!
//! Byte sizes (FIPS 204 §4 - ML-DSA-87 parameter set):
//!   Public key: 2592 bytes
//!   Secret key: 4896 bytes  (the expanded signing key)
//!   Signature:  4627 bytes
//!
//! Implementation note (v10.32): the implementation is the pure-Rust
//! RustCrypto `ml-dsa` crate, replacing the unmaintained PQClean C bindings
//! (`pqcrypto-mldsa`). The byte encodings are identical (the secret key is
//! the 4896-byte expanded form, the public key 2592, the detached signature
//! 4627), cross-checked against PQClean in `Rust/audit`. Signing is the
//! FIPS 204 HEDGED variant (Algorithm 2, pure, empty context) with 32 bytes
//! of fresh OS randomness per signature, as PQClean signed: the deterministic
//! variant is the one exposed to single-fault key recovery and makes repeated
//! side-channel traces of one message line up. Signatures verify exactly as
//! before. No FFI: the crate keeps `#![forbid(unsafe_code)]`.

use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes};
use pyo3::exceptions::PyValueError;

use ml_dsa::{MlDsa87, VerifyingKey, Signature, EncodedVerifyingKey, ExpandedSigningKey,
             ExpandedSigningKeyBytes, B32};
use zeroize::Zeroizing;

// ─── raw byte helpers (one implementation; SMP is the caller in the core) ───

/// A fresh keypair as `(pk 2592, expanded sk 4896)`, the former PQClean
/// encoding.  Driven by a 32-byte FIPS 204 seed from the OS CSPRNG.
#[allow(deprecated)] // `to_expanded` gives the 4896-byte PQClean-compatible form
/// The secret key is returned in a wiped buffer; the seed and the encoded
/// key are wiped too.
pub(crate) fn raw_keypair() -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let mut seed = Zeroizing::new(B32::default());
    crate::os_random::try_fill(seed.as_mut_slice()).expect("OS CSPRNG for ML-DSA key generation");
    let esk = ExpandedSigningKey::<MlDsa87>::from_seed(&seed);
    let pk = esk.verifying_key().encode().as_slice().to_vec();
    let expanded = Zeroizing::new(esk.to_expanded());
    (pk, Zeroizing::new(expanded.as_slice().to_vec()))
}

/// FIPS 204 ML-DSA.Sign (Algorithm 2), hedged, pure, empty context:
/// `M' = 0 || 0 || M` through Sign_internal with a fresh 32-byte `rnd` from
/// the OS. (`sign_internal` takes M' as given; the two leading bytes are the
/// pure-mode domain separator and the context length.) `None` only if the
/// OS gives no randomness.
pub(crate) fn sign_hedged(esk: &ExpandedSigningKey<MlDsa87>, msg: &[u8])
    -> Option<Signature<MlDsa87>>
{
    let mut rnd = Zeroizing::new(B32::default());
    crate::os_random::try_fill(rnd.as_mut_slice()).ok()?;
    Some(esk.sign_internal(&[&[0u8], &[0u8], msg], &rnd))
}

/// A 4627-byte detached signature over `msg` under the expanded secret key
/// `sk` (4896), empty FIPS 204 context, hedged.  `None` on a malformed
/// secret key.
#[allow(deprecated)] // `from_expanded` consumes the 4896-byte PQClean-compatible form
pub(crate) fn raw_sign(sk: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let enc: Zeroizing<ExpandedSigningKeyBytes<MlDsa87>> = Zeroizing::new(sk.try_into().ok()?);
    let esk = ExpandedSigningKey::<MlDsa87>::from_expanded(&enc);
    let sig = sign_hedged(&esk, msg)?;
    Some(sig.encode().as_slice().to_vec())
}

/// Verify a detached signature.  `false` on any failure (bad key, bad
/// signature, or an invalid signature).  Empty FIPS 204 context.
pub(crate) fn raw_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let vk_enc: EncodedVerifyingKey<MlDsa87> = match pk.try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let vk = VerifyingKey::<MlDsa87>::decode(&vk_enc);
    let signature = match Signature::<MlDsa87>::try_from(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify_with_context(msg, b"", &signature)
}

/// Generate a fresh ML-DSA-87 keypair.
///
/// Returns `(pub_bytes, priv_bytearray)`.  Private bytes are a `bytearray`
/// (mutable) so the caller can `_ossl.cleanse` them on key destruction.
#[pyfunction]
pub fn mldsa87_keygen<'py>(py: Python<'py>) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyByteArray>)> {
    let (pk, sk) = raw_keypair();
    let pub_bytes  = PyBytes::new(py, &pk);
    let priv_array = PyByteArray::new(py, &sk);
    Ok((pub_bytes, priv_array))
}

/// Sign a message with the ML-DSA-87 secret key.
///
/// Returns a 4627-byte detached signature.  Raises `ValueError` if the
/// private key bytes are the wrong length or otherwise invalid.
#[pyfunction]
pub fn mldsa87_sign<'py>(py: Python<'py>, priv_bytes: &[u8], msg: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let sig = raw_sign(priv_bytes, msg).ok_or_else(|| {
        PyValueError::new_err("mldsa87_sign: invalid secret key bytes (expected 4896 bytes)")
    })?;
    Ok(PyBytes::new(py, &sig))
}

/// Verify an ML-DSA-87 detached signature.
///
/// Returns `True` on successful verification, `False` on any failure
/// (parse error in pub/sig, length mismatch, signature invalid).
/// Never raises.
#[pyfunction]
pub fn mldsa87_verify(pub_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> PyResult<bool> {
    Ok(raw_verify(pub_bytes, msg, sig_bytes))
}

// The long-term ML-DSA-87 identity key (`MlDsa87KeyHandle`, sealed under the
// identity DEK) was removed with protocol v3 (rc.215): the handshake has no
// long-term signature, so nothing made, sealed, opened or signed with one.
// SMP keeps its per-run keys, made and used inside smp.rs.

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip: keygen, sign, verify - known-good input.
    #[test]
    fn mldsa87_roundtrip_succeeds() {
        let (pk, sk) = raw_keypair();
        let msg = b"OTRv4+ mldsa87 round-trip";
        let sig = raw_sign(&sk, msg).expect("sign");
        assert!(raw_verify(&pk, msg, &sig), "fresh keypair should sign and verify cleanly");
    }

    /// Tampered message must fail to verify.
    #[test]
    fn mldsa87_tampered_msg_rejected() {
        let (pk, sk) = raw_keypair();
        let sig = raw_sign(&sk, b"original").expect("sign");
        assert!(!raw_verify(&pk, b"original!", &sig), "tampered message must not verify");
    }

    /// Hedged: the same key and message give a different signature each
    /// time (fresh rnd), and every one of them verifies.
    #[test]
    fn mldsa87_signing_is_hedged_not_deterministic() {
        let (pk, sk) = raw_keypair();
        let a = raw_sign(&sk, b"same message").expect("sign");
        let b = raw_sign(&sk, b"same message").expect("sign");
        assert_ne!(a, b, "two signatures of one message must differ (hedged)");
        assert!(raw_verify(&pk, b"same message", &a) && raw_verify(&pk, b"same message", &b));
    }

    /// FIPS 204 ML-DSA-87 byte sizes.
    #[test]
    fn mldsa87_byte_sizes_match_spec() {
        let (pk, sk) = raw_keypair();
        assert_eq!(pk.len(), 2592, "ML-DSA-87 pubkey must be 2592 bytes");
        assert_eq!(sk.len(), 4896, "ML-DSA-87 seckey must be 4896 bytes");
        let sig = raw_sign(&sk, b"x").expect("sign");
        assert_eq!(sig.len(), 4627, "ML-DSA-87 signature must be 4627 bytes");
    }
}
