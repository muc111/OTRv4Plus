//! AES-256-GCM PyO3 bindings.
//!
//! v10.6.19 (Phase 5.3h, part B): replaces the
//! `cryptography.hazmat.primitives.ciphers.aead.AESGCM` Python uses in the
//! `SMPAutoRespondStorage` and `SecureKeyStorage` classes.
//!
//! Wraps the `aes-gcm` crate (already a Rust dependency for the ratchet
//! message-key path).  Exposes a stateless API that exactly matches the
//! cryptography library's call shape so the Python edits are one-line
//! swaps:
//!
//! ```text
//!     # before
//!     AESGCM(key).encrypt(nonce, plaintext, aad)
//!     AESGCM(key).decrypt(nonce, ct_and_tag, aad)
//!
//!     # after
//!     otrv4_core.aes256gcm_encrypt(key, nonce, plaintext, aad)
//!     otrv4_core.aes256gcm_decrypt(key, nonce, ct_and_tag, aad)
//! ```
//!
//! Wire format (output of encrypt / input to decrypt) is `ciphertext || tag`,
//! with the 16-byte tag at the end.  This matches the cryptography library's
//! behaviour byte-for-byte — files written by the previous AESGCM code can
//! still be decrypted after the Python swap.
//!
//! Constraints:
//!   - key MUST be 32 bytes (AES-256).  ValueError on any other length.
//!   - nonce MUST be 12 bytes (96-bit, GCM-standard).  ValueError on any
//! ```text
//!     other length.
//! ```
//!   - aad MAY be empty.  Both peers must agree on the AAD or decrypt fails.
//!
//! Decrypt returns ValueError on any failure (length mismatch, tag
//! verification failure, malformed ciphertext) — never raises an opaque
//! Rust panic.  Matches the cryptography library's `InvalidTag` behaviour
//! generically enough that callers wrapping in `try / except Exception`
//! continue to work unchanged.

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use pyo3::exceptions::PyValueError;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

/// Encrypt with AES-256-GCM.
///
/// Returns `ciphertext || 16-byte tag`.  Wire-identical to
/// `cryptography.hazmat.primitives.ciphers.aead.AESGCM(key).encrypt(
/// ```text
///     nonce, plaintext, aad)`.
/// ```
#[pyfunction]
pub fn aes256gcm_encrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    if key.len() != 32 {
        return Err(PyValueError::new_err(
            "aes256gcm_encrypt: key must be exactly 32 bytes (AES-256)"
        ));
    }
    if nonce.len() != 12 {
        return Err(PyValueError::new_err(
            "aes256gcm_encrypt: nonce must be exactly 12 bytes (GCM 96-bit)"
        ));
    }

    // v10.7.4 (Phase 5.3i-D): non-deprecated key/nonce construction.
    // Aes256Gcm::new_from_slice (KeyInit trait) takes &[u8] and length-checks.
    // For the nonce, GenericArray has no TryFrom<&[u8]>; the non-deprecated
    // path is &[u8] -> &[u8; 12] (slice TryInto) then Nonce::from(&array).
    // Key and nonce lengths are already validated above, so both conversions
    // are infallible here; mapped to ValueError defensively.
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| PyValueError::new_err(
            "aes256gcm_encrypt: invalid key length"
        ))?;
    let nonce_arr: &[u8; 12] = nonce.try_into()
        .map_err(|_| PyValueError::new_err(
            "aes256gcm_encrypt: invalid nonce length"
        ))?;
    let n = Nonce::from(*nonce_arr);

    let ct_with_tag = cipher
        .encrypt(&n, Payload { msg: plaintext, aad })
        .map_err(|_| PyValueError::new_err(
            "aes256gcm_encrypt: internal encryption failure"
        ))?;

    Ok(PyBytes::new(py, &ct_with_tag))
}

/// Decrypt with AES-256-GCM.
///
/// Accepts `ciphertext || 16-byte tag`.  Wire-identical to the cryptography
/// library `decrypt`.  Returns plaintext on success; raises `ValueError` on
/// any authentication or input-format failure.
#[pyfunction]
pub fn aes256gcm_decrypt<'py>(
    py: Python<'py>,
    key: &[u8],
    nonce: &[u8],
    ct_and_tag: &[u8],
    aad: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    if key.len() != 32 {
        return Err(PyValueError::new_err(
            "aes256gcm_decrypt: key must be exactly 32 bytes (AES-256)"
        ));
    }
    if nonce.len() != 12 {
        return Err(PyValueError::new_err(
            "aes256gcm_decrypt: nonce must be exactly 12 bytes (GCM 96-bit)"
        ));
    }
    if ct_and_tag.len() < 16 {
        return Err(PyValueError::new_err(
            "aes256gcm_decrypt: ciphertext-with-tag must be at least 16 bytes"
        ));
    }

    // v10.7.4 (Phase 5.3i-D): non-deprecated key/nonce construction.
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| PyValueError::new_err(
            "aes256gcm_decrypt: invalid key length"
        ))?;
    let nonce_arr: &[u8; 12] = nonce.try_into()
        .map_err(|_| PyValueError::new_err(
            "aes256gcm_decrypt: invalid nonce length"
        ))?;
    let n = Nonce::from(*nonce_arr);

    let plaintext = cipher
        .decrypt(&n, Payload { msg: ct_and_tag, aad })
        .map_err(|_| PyValueError::new_err(
            "aes256gcm_decrypt: authentication failed (wrong key, nonce, aad, or tampered ciphertext)"
        ))?;

    Ok(PyBytes::new(py, &plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip: encrypt then decrypt with the same key/nonce/aad.
    #[test]
    fn aead_roundtrip_succeeds() {
        let key  = [0x11u8; 32];
        let n    = [0x22u8; 12];
        let pt   = b"OTRv4+ v10.6.19 aead round-trip";
        let aad  = b"smp_secrets_v1";

        let cipher = Aes256Gcm::new_from_slice(&key).expect("test key is 32 bytes");
        let ct = cipher.encrypt(&Nonce::from(n),
            Payload { msg: pt, aad }).expect("encrypt");
        let recovered = cipher.decrypt(&Nonce::from(n),
            Payload { msg: &ct, aad }).expect("decrypt");
        assert_eq!(&recovered[..], &pt[..]);
    }

    /// Wrong AAD must fail.
    #[test]
    fn aead_wrong_aad_rejected() {
        let key  = [0x33u8; 32];
        let n    = [0x44u8; 12];
        let pt   = b"hello";
        let cipher = Aes256Gcm::new_from_slice(&key).expect("test key is 32 bytes");
        let ct = cipher.encrypt(&Nonce::from(n),
            Payload { msg: pt, aad: b"aad1" }).expect("encrypt");
        let result = cipher.decrypt(&Nonce::from(n),
            Payload { msg: &ct, aad: b"aad2" });
        assert!(result.is_err(), "wrong aad must reject");
    }

    /// Known answers, not only a round trip: counter mode is symmetric, so
    /// a wrong but repeatable keystream would still round-trip, and the tag
    /// would still catch tampering. Test cases 13-16 of the GCM
    /// specification (McGrew and Viega; the AES-256 ones), and a 1000-byte
    /// message, long enough for the eight-block parallel path and a partial
    /// last block, whose answer was computed with OpenSSL (Python
    /// cryptography 51.0.1) on 2026-12-28. OpenSSL gives the specification's
    /// answers for the first four.
    #[test]
    fn aead_known_answers() {
        use sha2::{Digest, Sha256};
        let h = |s: &str| hex::decode(s).expect("test vector is hex");
        let check = |key: &[u8], iv: &[u8], pt: &[u8], aad: &[u8], ct_tag: &[u8]| {
            let cipher = Aes256Gcm::new_from_slice(key).expect("test key is 32 bytes");
            let iv: [u8; 12] = iv.try_into().expect("test nonce is 12 bytes");
            let out = cipher.encrypt(&Nonce::from(iv), Payload { msg: pt, aad }).expect("encrypt");
            assert_eq!(hex::encode(&out), hex::encode(ct_tag));
            let back = cipher.decrypt(&Nonce::from(iv), Payload { msg: ct_tag, aad }).expect("decrypt");
            assert_eq!(&back[..], pt);
        };
        let k0 = [0u8; 32];
        let iv0 = [0u8; 12];
        let k = h("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let iv = h("cafebabefacedbaddecaf888");
        let aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                    1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
        let ct = h("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                    8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad");
        // Test case 13: empty message.
        check(&k0, &iv0, b"", b"", &h("530f8afbc74536b9a963b4f1c4cb738b"));
        // Test case 14: one zero block.
        check(&k0, &iv0, &[0u8; 16], b"",
              &h("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"));
        // Test case 15: four blocks, no associated data.
        check(&k, &iv, &pt, b"", &[&ct[..], &h("b094dac5d93471bdec1a502270e3cc6c")[..]].concat());
        // Test case 16: 60 bytes (a partial last block) with associated data.
        check(&k, &iv, &pt[..60], &aad, &[&ct[..60], &h("76fc6ece0f4e1768cddf8853bb2d551b")[..]].concat());

        // 1000 bytes: 62 whole blocks and a half one.
        let long: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let cipher = Aes256Gcm::new_from_slice(&k).expect("test key is 32 bytes");
        let iv: [u8; 12] = iv[..].try_into().expect("test nonce is 12 bytes");
        let out = cipher.encrypt(&Nonce::from(iv), Payload { msg: &long, aad: &aad }).expect("encrypt");
        let (body, tag) = out.split_at(long.len());
        assert_eq!(hex::encode(tag), "984a889e20a1a5a2171abfea5040bee7");
        assert_eq!(hex::encode(Sha256::digest(body)),
                   "08cd861a8afa080499d3ac08d09038ebb767f3269eb2287a9229fb2ad555787a");
        let back = cipher.decrypt(&Nonce::from(iv), Payload { msg: &out, aad: &aad }).expect("decrypt");
        assert_eq!(back, long);
    }

    /// Tampered ciphertext must fail.
    #[test]
    fn aead_tampered_ct_rejected() {
        let key  = [0x55u8; 32];
        let n    = [0x66u8; 12];
        let pt   = b"original";
        let aad  = b"";
        let cipher = Aes256Gcm::new_from_slice(&key).expect("test key is 32 bytes");
        let mut ct = cipher.encrypt(&Nonce::from(n),
            Payload { msg: pt, aad }).expect("encrypt");
        // flip a byte in the ciphertext
        ct[0] ^= 0x01;
        let result = cipher.decrypt(&Nonce::from(n),
            Payload { msg: &ct, aad });
        assert!(result.is_err(), "tampered ct must reject");
    }
}
