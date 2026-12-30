#![cfg(feature = "pq-rust")]
#![allow(deprecated)]  // upstream generic-array 0.x deprecation in ed448-goldilocks-plus 0.16; see ring_sig.rs for full rationale
// src/dake.rs - OTRv4 Deniable Authenticated Key Exchange
//
// All secret material stays inside Rust.  Wire parsing of DAKE1/2 is handled
// natively so that optional ML‑DSA‑87 fields are processed correctly.

use pyo3::prelude::*;
use pyo3::types::PyBytes;
#[cfg(feature = "raw-key-test-api")]
use pyo3::types::PyByteArray;
use zeroize::{Zeroize, ZeroizeOnDrop};   // R8: Zeroize wipes the raw DH/KEM Vec<u8>s

use crate::error::{OtrError, Result};
use crate::kdf::{self, usage};
use crate::secure_mem::{SecretBytes, SecretVec, DakeSessionKeys};



const MSG_DAKE1: u8 = 0x35;
const MSG_DAKE2: u8 = 0x36;
const MSG_DAKE3: u8 = 0x37;

const ED448_PUB_SIZE: usize = 57;
const X448_PUB_SIZE:  usize = 56;
const MLKEM_EK_SIZE:  usize = 1568;
const MLKEM_CT_SIZE:  usize = 1568;

/// Capability byte in the signed ClientProfile version list: "this
/// handshake carries no long-term signature" (protocol v3, 2026-11-29).
///
/// DAKE1-3 hold no ML-DSA key or signature. The initiator authenticates with
/// the Ed448 ring signature in DAKE3 and the responder implicitly, through
/// its prekey (signed into its profile) in the DAKE2 MAC, which since
/// BOUND_MAC_VERSION also covers the DAKE1 it answers: either party could
/// have produced the whole transcript, so it proves to nobody else that the
/// two talked. ML-KEM-1024 stays in the key derivation, so what was said
/// stays post-quantum confidential; authentication is classical, as in
/// Signal's PQXDH. v2 (ML-DSA-87 signatures under long-term keys, byte 0x51)
/// is refused: its peers by the version policy (client/otrv4+.py,
/// `_refuse_old_protocol`), its messages by the exact lengths below.
pub const DENIABLE_VERSION: u8 = 0x52;

/// Capability byte in the signed ClientProfile version list: "my DAKE2 MAC
/// covers the DAKE1 it answers" (K1, fixed 2026-12-30; maths review of
/// 2026-12-03). Listed beside DENIABLE_VERSION, not in place of it: the
/// handshake is still v3's, only the MAC's input grew.
///
/// The MAC itself is what refuses a responder that was shown another DAKE1
/// (`dake2_mac`); the byte only lets a build name the reason when its peer
/// predates the fix (`old_protocol`: client/otrv4+.py, `_refuse_old_protocol`
/// and `_note_old_protocol_shape`). There is no fallback: a build with it
/// and one without never compute the same MAC, so they never talk.
pub const BOUND_MAC_VERSION: u8 = 0x53;
const MAC_SIZE:       usize = 64;

const RING_SIGMA_SIZE: usize = 228;

// ─────────────────────────────────────────────────────────────────────────────
//  Generic DAKE result (returned to Python)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
#[pyclass]
pub struct Dakeresult {
    #[pyo3(get, set)] pub success: bool,
    #[pyo3(get, set)] pub error: Option<String>,
    #[pyo3(get, set)] pub dake2_bytes: Option<Vec<u8>>,

    // Secret fields (read‑once, zeroised after consumption)
    pub root_key:    Option<Vec<u8>>,
    pub chain_key_a: Option<Vec<u8>>,
    pub chain_key_b: Option<Vec<u8>>,
    pub brace_key:   Option<Vec<u8>>,
    pub mac_key:     Option<Vec<u8>>,

    #[pyo3(get, set)] pub ssid: Option<Vec<u8>>,
    #[pyo3(get, set)] pub remote_identity_pub: Option<Vec<u8>>,
    #[pyo3(get, set)] pub remote_profile_bytes: Option<Vec<u8>>,

    pub consumed: bool,
}

#[pymethods]
impl Dakeresult {
    #[new] fn new() -> Self { Self { success: false, error: None, dake2_bytes: None, root_key: None, chain_key_a: None, chain_key_b: None, brace_key: None, mac_key: None, ssid: None, remote_identity_pub: None, remote_profile_bytes: None, consumed: false } }

    // ── Getters / setters with consumption guard ───────────────
    #[getter] fn consumed(&self) -> bool { self.consumed }

    // ── M3: legacy session-key surface, gated out of production ──────────────
    // These five getters hand root/chain/brace/MAC key material to Python as
    // PyBytes.  The live path does not use them: RustDAKEAdapter calls
    // generate_dake2_output / process_dake2_output, which move the keys
    // Rust-to-Rust into the ratchet via an opaque DakeOutput and never
    // materialise PyBytes.  _check_rust_requirements() hard-requires those
    // *_output methods at import time, so the Python fallback that reads these
    // getters is unreachable in any importable build.
    //
    // Compiled out unless `legacy-dake-keys` is enabled, so a production
    // artifact cannot expose them at all -- not merely undocumented, absent.
    // build.rs refuses to build with the feature unless the opt-in environment
    // variable is set, and tests/test_release_guard.py asserts the installed
    // artifact does not expose them.
    #[cfg(feature = "legacy-dake-keys")]
    #[getter] fn root_key<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        self.check_not_consumed()?; Ok(self.root_key.as_ref().map(|v| PyBytes::new(py, v)))
    }
    #[setter(root_key)] fn set_root_key(&mut self, v: Option<Vec<u8>>) -> PyResult<()> {
        self.check_not_consumed()?; self.root_key = v; Ok(())
    }

    #[cfg(feature = "legacy-dake-keys")]
    #[getter] fn chain_key_a<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        self.check_not_consumed()?; Ok(self.chain_key_a.as_ref().map(|v| PyBytes::new(py, v)))
    }
    #[setter(chain_key_a)] fn set_chain_key_a(&mut self, v: Option<Vec<u8>>) -> PyResult<()> {
        self.check_not_consumed()?; self.chain_key_a = v; Ok(())
    }

    #[cfg(feature = "legacy-dake-keys")]
    #[getter] fn chain_key_b<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        self.check_not_consumed()?; Ok(self.chain_key_b.as_ref().map(|v| PyBytes::new(py, v)))
    }
    #[setter(chain_key_b)] fn set_chain_key_b(&mut self, v: Option<Vec<u8>>) -> PyResult<()> {
        self.check_not_consumed()?; self.chain_key_b = v; Ok(())
    }

    #[cfg(feature = "legacy-dake-keys")]
    #[getter] fn brace_key<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        self.check_not_consumed()?; Ok(self.brace_key.as_ref().map(|v| PyBytes::new(py, v)))
    }
    #[setter(brace_key)] fn set_brace_key(&mut self, v: Option<Vec<u8>>) -> PyResult<()> {
        self.check_not_consumed()?; self.brace_key = v; Ok(())
    }

    #[cfg(feature = "legacy-dake-keys")]
    #[getter] fn mac_key<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        self.check_not_consumed()?; Ok(self.mac_key.as_ref().map(|v| PyBytes::new(py, v)))
    }
    #[setter(mac_key)] fn set_mac_key(&mut self, v: Option<Vec<u8>>) -> PyResult<()> {
        self.check_not_consumed()?; self.mac_key = v; Ok(())
    }
}

impl Dakeresult {
    fn check_not_consumed(&self) -> PyResult<()> {
        if self.consumed {
            Err(pyo3::exceptions::PyRuntimeError::new_err("Dakeresult has been consumed"))
        } else { Ok(()) }
    }

    #[cfg_attr(not(feature = "raw-key-test-api"), allow(dead_code))]
    fn aggressive_zero(v: &mut Option<Vec<u8>>) {
        if let Some(ref mut inner) = v {
            for b in inner.iter_mut() { *b = 0; } inner.clear(); inner.shrink_to_fit();
        }
        *v = None;
    }

    #[cfg_attr(not(feature = "raw-key-test-api"), allow(dead_code))]
    pub(crate) fn mark_consumed_and_zero(&mut self) {
        Self::aggressive_zero(&mut self.root_key);
        Self::aggressive_zero(&mut self.chain_key_a);
        Self::aggressive_zero(&mut self.chain_key_b);
        Self::aggressive_zero(&mut self.brace_key);
        Self::aggressive_zero(&mut self.mac_key);
        self.consumed = true;
    }

    /// Gated exactly as its callers are.
    ///
    /// Every use of this -- `generate_dake2`, `process_dake2` and
    /// `get_session_keys` -- is behind `legacy-dake-keys`, so in a normal
    /// build it is genuinely dead and rustc said so. `#[allow(dead_code)]`
    /// would have silenced that permanently, including on the day it becomes
    /// dead for real; matching the gate keeps the warning meaningful.
    #[cfg(feature = "legacy-dake-keys")]
    fn success() -> Self { Self { success: true, error: None, ..Self::new() } }
}

// ─────────────────────────────────────────────────────────────────────────────
//  DAKE state machine
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum DakePhase {
    Idle, SentDake1, ReceivedDake1, SentDake2,
    ReceivedDake2, Established, Failed,
}

// ─────────────────────────────────────────────────────────────────────────────
//  DakeOutput - Phase 4 opaque session-key handle
//
//  Replaces Dakeresult's `Vec<u8>` PyO3 getter-set fields with a private
//  Mutex<Option<DakeSessionKeys>>.  Python NEVER sees the secret key bytes
//  as PyBytes - they are moved directly into a RustDoubleRatchet via
//  consume_into_ratchet(), without crossing the FFI boundary.
//
//  This closes audit findings C2 and C3 (Critical Exposure Window) when the
//  caller uses generate_dake2_output / process_dake2_output instead of the
//  legacy generate_dake2 / process_dake2 PyO3 methods.
//
//  The legacy Dakeresult path remains available for backward compatibility
//  during the Python adapter migration; once the migration is complete in
//  v10.6.3+, Dakeresult and its associated PyO3 methods will be removed.
// ─────────────────────────────────────────────────────────────────────────────

use std::sync::Mutex;

// NOT unsendable. Created on the client's network thread and released on
// whichever thread tears the session down (shutdown, logout, Wipe & Exit);
// an unsendable class raised "DakeOutput is unsendable, but is being dropped
// on another thread" there and stopped the teardown part-way (desktop report,
// 2026-10-20). A Mutex makes every access safe from any thread.
#[pyclass]
pub struct DakeOutput {
    // Secret material - private, no PyO3 getter.  Consumed by
    // consume_into_ratchet().  Wrapped in Option so we can .take() it out
    // when consuming; wrapped in a Mutex so consume_into_ratchet can take
    // &self (PyO3 method receiver) rather than &mut self.
    inner: Mutex<Option<DakeSessionKeys>>,

    // Public material - exposed via #[pyo3(get)].  These are NOT secrets:
    //   ssid is a session identifier (8 bytes) public to both parties
    //   remote_identity_pub is the peer's Ed448 long-term identity key
    //   remote_profile_bytes is the peer's signed client profile blob
    //   dake2_bytes is the wire message to send (only populated on generate)
    #[pyo3(get)] pub ssid:                 [u8; 8],
    #[pyo3(get)] pub remote_identity_pub:  Vec<u8>,
    #[pyo3(get)] pub remote_profile_bytes: Vec<u8>,
    #[pyo3(get)] pub dake2_bytes:          Option<Vec<u8>>,
}

#[pymethods]
impl DakeOutput {
    /// True after consume_into_ratchet has moved the secret keys into a
    /// ratchet.  Subsequent calls to consume_into_ratchet will raise.
    #[getter]
    fn consumed(&self) -> bool { self.inner.lock().map(|g| g.is_none()).unwrap_or(true) }

    /// Destroy the session keys without building a ratchet from them.
    ///
    /// For a handshake abandoned between DAKE2 and DAKE3 -- a wipe, a
    /// logout, a peer that never answers. `DakeSessionKeys` zeroizes on drop,
    /// so taking it out of the cell and dropping it here is the wipe; doing it
    /// explicitly means it does not wait on the last Python reference going.
    ///
    /// Safe from any thread (the cell is a Mutex). Idempotent.
    fn discard(&self) {
        let taken = self.inner.lock().ok().and_then(|mut g| g.take());
        drop(taken);
    }

    /// Move the secret session keys into a new RustDoubleRatchet.
    /// The keys NEVER become PyBytes - they transit from the private
    /// Mutex<Option<DakeSessionKeys>> directly into the ratchet's owned
    /// SecretBytes fields via DoubleRatchet::new().
    ///
    /// Calling consume_into_ratchet a second time raises PyValueError.
    /// After a successful call, self.consumed becomes True and all secret
    /// material has either been moved into the returned ratchet or
    /// zeroized.
    ///
    /// Parameters:
    ///   - `ad`: associated-data bytes for AES-256-GCM in the ratchet
    ///     (e.g. b"OTRv4-DATA")
    ///   - `dh_pub_local`: 56-byte X448 public key for the ratchet's
    ///     local DH side.  The Python adapter generates the X448
    ///     keypair (via cryptography library) and supplies the public
    ///     bytes here.  Phase 5 moves X448 keypair generation into Rust
    ///     and removes this parameter.
    ///   - `is_initiator`: matches the caller's role from DAKE; the
    ///     ratchet swaps chain_key_send/recv internally based on this
    ///     flag.
    #[pyo3(signature = (ad, dh_pub_local, is_initiator))]
    fn consume_into_ratchet(
        &self,
        ad:           &[u8],
        dh_pub_local: &[u8],
        is_initiator: bool,
    ) -> PyResult<crate::ratchet::RustDoubleRatchet> {
        use pyo3::exceptions::PyValueError;

        if dh_pub_local.len() != 56 {
            return Err(PyValueError::new_err(format!(
                "dh_pub_local must be 56 bytes (X448 public key), got {}",
                dh_pub_local.len(),
            )));
        }
        let mut dh_pub_local_arr = [0u8; 56];
        dh_pub_local_arr.copy_from_slice(dh_pub_local);

        // Take the session keys out of the cell, consuming them.
        let keys = self.inner.lock().ok().and_then(|mut g| g.take()).ok_or_else(|| {
            PyValueError::new_err(
                "DakeOutput has already been consumed - cannot consume twice",
            )
        })?;

        // Move keys directly into a RustDoubleRatchet via the from_dake_keys
        // constructor (added in ratchet.rs).  This path NEVER allocates
        // PyBytes for the secret material.
        crate::ratchet::RustDoubleRatchet::from_dake_keys(
            keys, ad, &dh_pub_local_arr, is_initiator,
        ).map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

impl DakeOutput {
    /// Internal constructor - only the Rust DakeState may build a DakeOutput.
    /// Python cannot construct one directly (no `#[new]` method).
    pub(crate) fn from_keys_and_public(
        keys:                  DakeSessionKeys,
        remote_identity_pub:   Vec<u8>,
        remote_profile_bytes:  Vec<u8>,
        dake2_bytes:           Option<Vec<u8>>,
    ) -> Self {
        let ssid = *keys.ssid.expose();
        Self {
            inner: Mutex::new(Some(keys)),
            ssid,
            remote_identity_pub,
            remote_profile_bytes,
            dake2_bytes,
        }
    }
}

#[derive(ZeroizeOnDrop)]
pub struct DakeState {
    our_identity_priv: SecretBytes<57>,
    our_identity_pub:  [u8; ED448_PUB_SIZE],
    our_prekey_priv:   SecretBytes<56>,
    our_prekey_pub:    [u8; X448_PUB_SIZE],
    our_eph_x448_priv: SecretBytes<56>,
    our_eph_x448_pub:  [u8; X448_PUB_SIZE],

    our_mlkem_sk:      SecretVec,
    our_mlkem_ek:      [u8; MLKEM_EK_SIZE],

    peer_identity_pub: [u8; ED448_PUB_SIZE],
    peer_eph_x448_pub: [u8; X448_PUB_SIZE],
    peer_mlkem_ek:     [u8; MLKEM_EK_SIZE],
    peer_profile_bytes: Option<Vec<u8>>,

    #[zeroize(skip)] pub our_profile_bytes: Vec<u8>,
    session_keys:      Option<DakeSessionKeys>,
    transcript:        Vec<u8>,

    #[zeroize(skip)] pub phase:        DakePhase,
    #[zeroize(skip)] pub is_initiator: bool,
    #[zeroize(skip)] pub sender_tag:   u32,
    #[zeroize(skip)] pub receiver_tag: u32,
    /// Set by `wipe`. Checked by every step, including `process_dake1`,
    /// which has no phase guard of its own (glare needs it to accept a
    /// DAKE1 from any phase) -- so a wiped handshake cannot be re-entered
    /// and run on zeroed keys.
    #[zeroize(skip)] wiped: bool,
}

impl DakeState {
    /// Zeroize every secret field in place and move to `Failed`.
    ///
    /// The identity and prekey copies, the ephemeral X448 scalar, the ML-KEM
    /// decapsulation key, the transcript and any derived
    /// session keys. Public fields are left: they are public. A wiped
    /// handshake can go nowhere -- every phase check fails from `Failed`.
    pub fn wipe(&mut self) {
        self.our_identity_priv.zeroize();
        self.our_prekey_priv.zeroize();
        self.our_eph_x448_priv.zeroize();
        self.our_mlkem_sk.zeroize();
        self.session_keys = None;
        self.transcript.zeroize();
        self.phase = DakePhase::Failed;
        self.wiped = true;
    }

    fn refuse_if_wiped(&self) -> Result<()> {
        if self.wiped { return Err(OtrError::Dake("handshake was wiped")); }
        Ok(())
    }

    pub fn new(
        identity_priv: &[u8; 57], identity_pub: &[u8; ED448_PUB_SIZE],
        prekey_priv:   &[u8; 56], prekey_pub:   &[u8; X448_PUB_SIZE],
        sender_tag:    u32,
    ) -> Result<Self> {
        let (eph_priv, eph_pub) = Self::generate_x448_ephemeral()?;
        let (ek, sk) = Self::generate_mlkem_keypair()?;

        let mut ip   = [0u8; 57]; ip.copy_from_slice(identity_priv);
        let mut pp   = [0u8; 56]; pp.copy_from_slice(prekey_priv);
        let mut ipub = [0u8; ED448_PUB_SIZE]; ipub.copy_from_slice(identity_pub);
        let mut ppub = [0u8; X448_PUB_SIZE];  ppub.copy_from_slice(prekey_pub);
        let mut mlek = [0u8; MLKEM_EK_SIZE];  mlek.copy_from_slice(&ek);

        Ok(Self {
            our_identity_priv: SecretBytes::new(ip), our_identity_pub: ipub,
            our_prekey_priv: SecretBytes::new(pp), our_prekey_pub: ppub,
            our_eph_x448_priv: eph_priv, our_eph_x448_pub: eph_pub,
            our_mlkem_sk: SecretVec::from_slice(&sk), our_mlkem_ek: mlek,
            peer_identity_pub: [0u8; ED448_PUB_SIZE], peer_eph_x448_pub: [0u8; X448_PUB_SIZE],
            peer_mlkem_ek: [0u8; MLKEM_EK_SIZE], peer_profile_bytes: None,
            our_profile_bytes: Vec::new(),
            session_keys: None, transcript: Vec::new(),
            phase: DakePhase::Idle, is_initiator: false, sender_tag, receiver_tag: 0,
            wiped: false,
        })
    }

    // ── DAKE1 ────────────────────────────────────────────────
    pub fn generate_dake1(&mut self, client_profile: &[u8]) -> Result<Vec<u8>> {
        self.refuse_if_wiped()?;
        if self.phase != DakePhase::Idle { return Err(OtrError::Dake("wrong phase")); }
        self.is_initiator = true;
        if self.our_profile_bytes.is_empty() {
            self.our_profile_bytes = client_profile.to_vec();
        }
        let mut msg = vec![MSG_DAKE1];
        msg.extend_from_slice(&self.our_eph_x448_pub);
        msg.extend_from_slice(&self.our_mlkem_ek);
        msg.extend_from_slice(client_profile);
        self.transcript.extend_from_slice(&msg);
        self.phase = DakePhase::SentDake1;
        Ok(msg)
    }

    pub fn process_dake1(&mut self, data: &[u8]) -> Result<()> {
        self.refuse_if_wiped()?;
        // Wire: type | X448_pub(56) | MLKEM_ek(1568) | profile(var), nothing after
        // R9: derive the bound instead of hand-computing a +3 margin. The
        // profile's version count lives at DAKE1_FIXED_PREFIX + 1, and with
        // panic = "abort" in the release profile an off-by-one here is a
        // remote process kill, not an exception.
        const DAKE1_FIXED_PREFIX: usize = 1 + X448_PUB_SIZE + MLKEM_EK_SIZE;
        if data.len() < DAKE1_FIXED_PREFIX + 2 {
            return Err(OtrError::TooShort { need: DAKE1_FIXED_PREFIX + 2, got: data.len() });
        }
        if data[0] != MSG_DAKE1 { return Err(OtrError::WireFormat); }
        // Parsed into locals and written to the state only once the whole
        // message has been checked: a refused DAKE1 (a bad profile signature,
        // an expired profile, our own identity) leaves nothing behind. Writing
        // the peer's keys first let an injected DAKE1 that was then refused
        // replace the ephemeral and ML-KEM keys of a handshake in progress,
        // next to the real peer's identity, and break it.
        let mut off = 1;
        let mut peer_eph = [0u8; X448_PUB_SIZE];
        peer_eph.copy_from_slice(&data[off..off + X448_PUB_SIZE]);
        off += X448_PUB_SIZE;
        let peer_ek = &data[off..off + MLKEM_EK_SIZE];
        off += MLKEM_EK_SIZE;

        // parse profile
        let num_versions = *data.get(off + 1)
            .ok_or(OtrError::WireFormat)? as usize;
        if num_versions == 0 || num_versions > 8 { return Err(OtrError::WireFormat); }
        let prof_size = 1 + 1 + num_versions + ED448_PUB_SIZE + X448_PUB_SIZE + 8 + 114;
        if off + prof_size > data.len() { return Err(OtrError::WireFormat); }
        let profile_slice = &data[off..off + prof_size];
        off += prof_size;
        // Exactly the profile, nothing after it. DAKE1 carries no MAC, so a
        // trailing field would be anyone's to add (v2's ML-DSA key was one:
        // R7). A v2 initiator's DAKE1 fails here.
        if off != data.len() { return Err(OtrError::WireFormat); }

        let peer = Self::extract_identity_from_profile(profile_slice)?;
        Self::refuse_our_own_identity(&peer, &self.our_identity_pub)?;
        // Every check has passed: only now does the DAKE1 reach the state.
        self.peer_eph_x448_pub = peer_eph;
        self.peer_mlkem_ek.copy_from_slice(peer_ek);
        self.peer_identity_pub = peer;
        self.peer_profile_bytes = Some(profile_slice.to_vec());
        // The responder's transcript STARTS at the peer's DAKE1. On glare
        // this object may already have sent its own DAKE1; that message is
        // not part of the handshake we are now answering, and leaving it in
        // would make DAKE3 verification fail against a correct initiator.
        self.transcript.clear();
        self.transcript.extend_from_slice(data);
        self.phase = DakePhase::ReceivedDake1;
        Ok(())
    }

    // ── DAKE2 ────────────────────────────────────────────────
    /// DAKE2: the responder's ephemeral key, the ML-KEM ciphertext and its
    /// profile, under a MAC keyed from the shared secrets that covers the
    /// DAKE1 being answered as well (`dake2_mac`). No signature: the
    /// responder is authenticated by its prekey, which only it can use.
    pub fn generate_dake2(
        &mut self, client_profile: &[u8], our_prekey_priv: Option<&[u8]>,
    ) -> Result<(Vec<u8>, DakeSessionKeys)> {
        self.refuse_if_wiped()?;
        if self.phase != DakePhase::ReceivedDake1 { return Err(OtrError::Dake("wrong phase")); }
        if self.our_profile_bytes.is_empty() {
            self.our_profile_bytes = client_profile.to_vec();
        }
        let prekey_priv_bytes = our_prekey_priv.unwrap_or(self.our_prekey_priv.expose());


        let dh1 = Self::x448_dh(self.our_eph_x448_priv.expose(), &self.peer_eph_x448_pub)?;
        let dh2 = Self::x448_dh(self.our_eph_x448_priv.expose(), &self.peer_prekey_pub())?;
        let dh3 = Self::x448_dh(prekey_priv_bytes, &self.peer_eph_x448_pub)?;
        let (ct, mlkem_ss) = Self::mlkem_encapsulate(&self.peer_mlkem_ek)?;
        let brace_key = kdf::derive_brace_key(&[0u8; 32], &mlkem_ss);

        // R8: every raw shared secret this function holds is wiped before
        // it leaves scope. Zeroizing wraps the concatenation so it is cleared
        // on every exit path including `?` propagation. kdf.rs is meticulous
        // about this for its own heap copies; this was the one place holding
        // all four secrets at once and not doing it.
        let combined = zeroize::Zeroizing::new({
            let mut v = Vec::with_capacity(3 * X448_PUB_SIZE + 32);
            v.extend_from_slice(&dh1[..]); v.extend_from_slice(&dh2[..]);
            v.extend_from_slice(&dh3[..]); v.extend_from_slice(&mlkem_ss);
            v
        });
        let mixed_secret = zeroize::Zeroizing::new(kdf::kdf_1(usage::SHARED_SECRET, &combined, 64));
        let ssid = kdf::derive_ssid(&mixed_secret);
        let mac_key = zeroize::Zeroizing::new(kdf::kdf_1(usage::DAKE_MAC_KEY, &mixed_secret, 64));
        // dh1..dh3 and mlkem_ss are Zeroizing: wipe them now that they are
        // mixed; their wrappers (and mixed_secret's, mac_key's) also cover
        // every early `?` return below.
        drop((dh1, dh2, dh3, mlkem_ss));

        // Build the wire BEFORE computing MAC, so the MAC covers exactly what
        // will be sent.  The parser (process_dake2) MACs over data[..off]
        // where off is everything before the MAC - i.e. the full wire body.

        let mut wire_body = Vec::new();
        wire_body.push(MSG_DAKE2);
        wire_body.extend_from_slice(&self.our_eph_x448_pub);
        wire_body.extend_from_slice(&ct);
        wire_body.extend_from_slice(client_profile);

        // ── CRITICAL FIX (Patch-3.5): MAC over the actual wire body bytes ──
        // The previous version MACed over (transcript || eph_pub || ct ||
        // client_profile), excluding MSG_DAKE2.  The
        // parser MACs over data[..off] which IS the full wire body.  These
        // disagreed and caused MAC verification to fail.
        // K1 (2026-12-30): and over the DAKE1 answered, before that body.
        // The transcript holds exactly that DAKE1 here (process_dake1).
        let mac = Self::dake2_mac(&mac_key, &self.transcript, &wire_body)?;

        // Assemble final message = wire_body || MAC
        let mut msg = wire_body;
        msg.extend_from_slice(&mac);

        let session_keys = Self::derive_session_keys(&mixed_secret, &brace_key, &ssid)?;
        self.transcript.extend_from_slice(&msg);
        self.phase = DakePhase::SentDake2;
        Ok((msg, session_keys))
    }

    /// Process DAKE2 – all parsing done here.
    pub fn process_dake2(
        &mut self, data: &[u8], our_prekey_priv: Option<&[u8]>,
    ) -> Result<DakeSessionKeys> {
        self.refuse_if_wiped()?;
        if self.phase != DakePhase::SentDake1 {
            return Err(OtrError::Dake("wrong phase"));
        }
        if data.is_empty() {
            return Err(OtrError::WireFormat);
        }
        if data[0] != MSG_DAKE2 { return Err(OtrError::WireFormat); }

        // As in process_dake1: nothing of this message reaches the state
        // until its MAC and the responder's profile have both checked out.
        let mut off = 1;
        if off + X448_PUB_SIZE > data.len() {
            return Err(OtrError::WireFormat);
        }
        let mut peer_eph = [0u8; X448_PUB_SIZE];
        peer_eph.copy_from_slice(&data[off..off + X448_PUB_SIZE]);
        off += X448_PUB_SIZE;

        if off + MLKEM_CT_SIZE > data.len() {
            return Err(OtrError::TooShort { need: off + MLKEM_CT_SIZE, got: data.len() });
        }
        let mlkem_ct = data[off..off + MLKEM_CT_SIZE].to_vec();
        off += MLKEM_CT_SIZE;

        // ── Parse profile (deterministic length) ───────────────
        if off + 3 > data.len() {
            return Err(OtrError::TooShort { need: off + 3, got: data.len() });
        }
        let num_versions = *data.get(off + 1)
            .ok_or(OtrError::WireFormat)? as usize;
        if num_versions == 0 || num_versions > 8 {
            return Err(OtrError::WireFormat);
        }
        let prof_size = 1 + 1 + num_versions + ED448_PUB_SIZE + X448_PUB_SIZE + 8 + 114;
        if off + prof_size > data.len() {
            return Err(OtrError::WireFormat);
        }
        let profile_slice = &data[off..off + prof_size];
        off += prof_size;

        // Exactly the profile, then the MAC. A v2 responder's DAKE2 (its
        // ML-DSA key and signature before the MAC) fails here.
        if off + MAC_SIZE != data.len() {
            return Err(OtrError::WireFormat);
        }
        let mac_received = &data[off..];
        let message_body = &data[..off];

        // The responder's prekey is read from the profile in hand, not from
        // the state. (It used to be stored first so that peer_prekey_pub()
        // could read it, and reset on a MAC failure -- but an X448 or ML-KEM
        // error between the two returned early and left it behind.)
        let peer_prekey = Self::prekey_from_profile(profile_slice);

        // ── Cryptography (initiator side) ──────────────────────
        let prekey_priv_bytes = our_prekey_priv.unwrap_or(self.our_prekey_priv.expose());


        let dh1 = Self::x448_dh(self.our_eph_x448_priv.expose(), &peer_eph)?;
        let dh2 = Self::x448_dh(prekey_priv_bytes, &peer_eph)?;
        let dh3 = Self::x448_dh(self.our_eph_x448_priv.expose(), &peer_prekey)?;
        let mlkem_ss = Self::mlkem_decapsulate(self.our_mlkem_sk.expose(), &mlkem_ct)?;
        let brace_key = kdf::derive_brace_key(&[0u8; 32], &mlkem_ss);

        // R8: every raw shared secret this function holds is wiped before
        // it leaves scope. Zeroizing wraps the concatenation so it is cleared
        // on every exit path including `?` propagation. kdf.rs is meticulous
        // about this for its own heap copies; this was the one place holding
        // all four secrets at once and not doing it.
        let combined = zeroize::Zeroizing::new({
            let mut v = Vec::with_capacity(3 * X448_PUB_SIZE + 32);
            v.extend_from_slice(&dh1[..]); v.extend_from_slice(&dh2[..]);
            v.extend_from_slice(&dh3[..]); v.extend_from_slice(&mlkem_ss);
            v
        });
        let mixed_secret = zeroize::Zeroizing::new(kdf::kdf_1(usage::SHARED_SECRET, &combined, 64));
        let ssid = kdf::derive_ssid(&mixed_secret);
        let mac_key = zeroize::Zeroizing::new(kdf::kdf_1(usage::DAKE_MAC_KEY, &mixed_secret, 64));
        // dh1..dh3 and mlkem_ss are Zeroizing: wipe them now that they are
        // mixed; their wrappers (and mixed_secret's, mac_key's) also cover
        // every early `?` return below.
        drop((dh1, dh2, dh3, mlkem_ss));

        // K1: over the DAKE1 this side sent (the whole transcript so far,
        // from generate_dake1), then the DAKE2 body. A responder that was
        // shown another DAKE1 MACed that one, and is refused here.
        let expected_mac = Self::dake2_mac(&mac_key, &self.transcript, message_body)?;

        if !crate::secure_mem::ct_eq(mac_received, &expected_mac) {
            return Err(OtrError::AeadDecrypt);
        }

        // A profile that fails here (signature, expiry, a degenerate or our
        // own identity) is refused like one whose MAC failed: nothing of a
        // refused DAKE2 stays behind.
        let peer = Self::extract_identity_from_profile(profile_slice)
            .and_then(|peer| Self::refuse_our_own_identity(&peer, &self.our_identity_pub)
                .map(|()| peer))?;
        // Every check has passed: only now does the DAKE2 reach the state.
        self.peer_eph_x448_pub = peer_eph;
        self.peer_profile_bytes = Some(profile_slice.to_vec());
        self.peer_identity_pub = peer;
        self.transcript.extend_from_slice(data);
        let session_keys = Self::derive_session_keys(&mixed_secret, &brace_key, &ssid)?;
        self.phase = DakePhase::ReceivedDake2;
        Ok(session_keys)
    }

    /// The DAKE2 MAC (K1, fixed 2026-12-30): HMAC-SHA3-512 under the DAKE
    /// MAC key over the DAKE1 this handshake answers, then DAKE2 up to the
    /// MAC (SPEC §4.2.1).
    ///
    /// Both sides hold that DAKE1 as their whole transcript when the MAC is
    /// made or checked: the responder the one it received, the initiator the
    /// one it sent. Over DAKE2 alone, a responder shown a DAKE1 whose
    /// profile was swapped in transit (an attacker's own identity, signed by
    /// it, around the initiator's public prekey) derived the same keys and
    /// so the same MAC, and the initiator accepted it while the responder
    /// credited the session to the attacker. Now the two DAKE1s differ, so
    /// the MACs do. DAKE1's length follows from its own version count, so
    /// `dake1 || body` splits only one way. A transcript that does not start
    /// with a DAKE1 is refused rather than MACed.
    fn dake2_mac(mac_key: &[u8], dake1: &[u8], dake2_body: &[u8]) -> Result<[u8; MAC_SIZE]> {
        if dake1.first() != Some(&MSG_DAKE1) {
            return Err(OtrError::Dake("no DAKE1 to bind into the DAKE2 MAC"));
        }
        let mut covered = Vec::with_capacity(dake1.len() + dake2_body.len());
        covered.extend_from_slice(dake1);
        covered.extend_from_slice(dake2_body);
        Ok(kdf::hmac_sha3_512(mac_key, &covered))
    }

    // ── DAKE3 & helpers (unchanged) ───────────────────────────
    pub fn assemble_dake3(&self, sigma: &[u8]) -> Result<Vec<u8>> {
        if sigma.len() != RING_SIGMA_SIZE { return Err(OtrError::WireFormat); }
        let mut msg = vec![MSG_DAKE3]; msg.extend_from_slice(sigma);
        Ok(msg)
    }
    /// The Auth-I message both DAKE3 signatures cover:
    /// `KDF_1(AUTH_I_MSG, DAKE1 || DAKE2, 64)` (OTRv4 section 4.3.3), over
    /// the transcript this state recorded itself. This is the value every
    /// OTRv4+ client has signed since v10.6; computing it here is what lets
    /// Rust, not the caller, decide what is signed and what is verified.
    fn auth_i_msg(&self) -> Vec<u8> {
        kdf::kdf_1(usage::AUTH_I_MSG, &self.transcript, 64)
    }

    /// Initiator: sign and build DAKE3 from this handshake's own transcript.
    ///
    /// The ring signature uses the identity key this state already holds
    /// (A1 = ours, A2 = the responder's), so the responder could have made
    /// it too. It is the only signature in the handshake.
    pub fn generate_dake3(&mut self) -> Result<Vec<u8>> {
        self.refuse_if_wiped()?;
        if !self.is_initiator || self.phase != DakePhase::ReceivedDake2 {
            return Err(OtrError::Dake("wrong phase"));
        }
        let msg = self.auth_i_msg();
        let sigma = crate::ring_sig::ring_sign_bytes(
            self.our_identity_priv.expose(), &self.our_identity_pub,
            &self.peer_identity_pub, &msg,
        ).map_err(OtrError::Dake)?;
        let dake3 = self.assemble_dake3(&sigma)?;
        self.transcript.extend_from_slice(&dake3);
        self.phase = DakePhase::Established;
        Ok(dake3)
    }

    /// Responder: verify DAKE3 and, only if it verifies, become established.
    pub fn process_dake3(&mut self, data: &[u8]) -> Result<()> {
        self.refuse_if_wiped()?;
        if self.is_initiator || self.phase != DakePhase::SentDake2 {
            return Err(OtrError::Dake("wrong phase"));
        }
        verify_dake3(&self.transcript, data, &self.peer_identity_pub, &self.our_identity_pub)?;
        self.transcript.extend_from_slice(data);
        self.phase = DakePhase::Established;
        Ok(())
    }

    // ── utility functions ──────────────────────────────────────
    fn peer_prekey_pub(&self) -> [u8; X448_PUB_SIZE] {
        match self.peer_profile_bytes {
            Some(ref profile) => Self::prekey_from_profile(profile),
            None => [0u8; X448_PUB_SIZE],
        }
    }

    /// The X448 prekey a client profile carries, or all zeros when the
    /// profile is too short (refused later by x448_dh: an all-zero key gives
    /// an all-zero shared secret, which it rejects).
    fn prekey_from_profile(profile: &[u8]) -> [u8; X448_PUB_SIZE] {
        let vc = if profile.len() > 1 { profile[1] as usize } else { 0 };
        let hl = 2 + vc;
        let mut a = [0u8; X448_PUB_SIZE];
        if let Some(prekey) = profile.get(hl + ED448_PUB_SIZE..hl + ED448_PUB_SIZE + X448_PUB_SIZE) {
            a.copy_from_slice(prekey);
        }
        a
    }

    /// Extract the peer identity key from a client profile AND verify the
    /// profile's Ed448 self-signature (audit H3).
    ///
    /// The signature covers the profile body (version, version list, identity
    /// key, prekey, expiry), binding the prekey to the identity.  Without
    /// this check an attacker can present a profile carrying the victim's
    /// identity key but the attacker's prekey, complete the DAKE2 MAC with
    /// their own prekey private key, and spoof the responder's identity.
    ///
    /// `profile` is the full profile slice INCLUDING the trailing 114-byte
    /// signature (callers pass `profile_slice` whose `prof_size` includes it).
    fn extract_identity_from_profile(profile: &[u8]) -> Result<[u8; ED448_PUB_SIZE]> {
        use crate::error::SafeSlice;
        let vc = profile.try_byte(1).map_err(|_| OtrError::TooShort{need:2, got:profile.len()})? as usize;
        let hl = 2 + vc;
        // Body = everything up to the signature: hl + identity(57) + prekey(56) + expiry(8).
        let body_len = hl + ED448_PUB_SIZE + X448_PUB_SIZE + 8;
        let body = profile.try_slice(0..body_len)?;
        let sig  = profile.try_slice(body_len..body_len + 114)?;

        let id_slice = profile.try_slice(hl..hl + ED448_PUB_SIZE)?;
        let mut id = [0u8; ED448_PUB_SIZE];
        id.copy_from_slice(id_slice);

        // Audit 2026-09: the identity key is refused if degenerate (the
        // identity point has discrete log 0, so a profile and a ring
        // signature under it are forgeable by anyone), and the profile is
        // refused once expired. Both were previously enforced only by the
        // Python ClientProfile.decode; Rust is the authority for both.
        if !crate::ring_sig::is_acceptable_public_key(&id) {
            return Err(OtrError::SignatureInvalid);
        }
        let exp_off = hl + ED448_PUB_SIZE + X448_PUB_SIZE;
        let exp_bytes = profile.try_slice(exp_off..exp_off + 8)?;
        let mut exp = [0u8; 8];
        exp.copy_from_slice(exp_bytes);
        Self::check_profile_expiry(u64::from_be_bytes(exp), Self::unix_now())?;

        // Pure Ed448 (RFC 8032 §5.2, empty context) over the body. Same
        // framing as Ed448KeyHandle::sign / verify_ed448_sig.
        use ed448_goldilocks_plus::{VerifyingKey, Signature};
        use std::convert::TryFrom;
        let vk = VerifyingKey::from_bytes(&id).map_err(|_| OtrError::SignatureInvalid)?;
        let signature = Signature::try_from(sig).map_err(|_| OtrError::SignatureInvalid)?;
        vk.verify_raw(&signature, body).map_err(|_| OtrError::SignatureInvalid)?;
        Ok(id)
    }

    /// A handshake whose peer presents our own identity key is refused (rc.215
    /// review of v3). Nobody legitimate is us: it is a reflection of our own
    /// profile, and its DAKE3 ring would hold one key twice. The attacker
    /// who reflects could not finish the handshake anyway (it needs our
    /// prekey or identity secret); this stops it at the first message.
    fn refuse_our_own_identity(peer: &[u8; ED448_PUB_SIZE], ours: &[u8; ED448_PUB_SIZE]) -> Result<()> {
        if peer == ours { Err(OtrError::Dake("the peer presents our own identity key")) } else { Ok(()) }
    }

    /// A profile is valid strictly before its expiry second, as in
    /// `ClientProfile.decode` (`expires <= now` is refused).
    fn check_profile_expiry(expires: u64, now: u64) -> Result<()> {
        if expires <= now { Err(OtrError::ProfileExpired) } else { Ok(()) }
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn generate_x448_ephemeral() -> Result<(SecretBytes<56>, [u8; X448_PUB_SIZE])> {
        let mut bytes=[0u8;56]; crate::os_random::try_fill(&mut bytes).map_err(|_| OtrError::Internal)?;
        let public = crate::rfc7748::public_key(&bytes);
        let secret = SecretBytes::new(bytes);
        zeroize::Zeroize::zeroize(&mut bytes); // Copy: the move above left this copy behind
        Ok((secret, public))
    }
    fn generate_mlkem_keypair() -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> {
        // FIPS 203 ML-KEM-1024, the pure-Rust `ml-kem` crate (crate::mlkem).
        // Returns (ek 1568, expanded dk 3168).
        Ok(crate::mlkem::raw_keypair())
    }
    fn mlkem_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> {
        // Returns (ciphertext, shared secret) to match the caller's
        // destructuring `let (ct, mlkem_ss) = mlkem_encapsulate(...)`.
        crate::mlkem::raw_encapsulate(ek).ok_or(OtrError::MlKem)
    }
    fn mlkem_decapsulate(sk: &[u8], ct: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        crate::mlkem::raw_decapsulate(sk, ct).ok_or(OtrError::MlKem)
    }
    fn x448_dh(priv_bytes: &[u8], pub_bytes: &[u8;56]) -> Result<zeroize::Zeroizing<[u8;56]>> {
        // RFC 7748 X448; refuses a low-order peer key and an all-zero result.
        // The shared secret stays in its Zeroizing wrapper, so it is wiped on
        // every path out of the caller, `?` included.
        let sk = zeroize::Zeroizing::new(
            <[u8;56]>::try_from(priv_bytes).map_err(|_| OtrError::Internal)?);
        crate::rfc7748::diffie_hellman(&sk, pub_bytes).ok_or(OtrError::Internal)
    }
    fn derive_session_keys(mixed_secret: &[u8], brace_key: &SecretBytes<32>, ssid: &[u8;8]) -> Result<DakeSessionKeys> {
        // Audit M2: the heap outputs are Zeroizing and the keys go straight
        // into their SecretBytes, with no plain [u8; 32] copy left on the stack.
        let root_seed = zeroize::Zeroizing::new(kdf::kdf_1(usage::ROOT_KEY, mixed_secret, 96));
        let extra_raw = zeroize::Zeroizing::new(kdf::kdf_1(usage::EXTRA_SYM_KEY, mixed_secret, 32));
        let take32 = |b: &[u8]| SecretBytes::<32>::from_slice(b).ok_or(OtrError::Internal);
        Ok(DakeSessionKeys{
            root_key:       take32(&root_seed[..32])?,
            chain_key_send: take32(&root_seed[32..64])?,
            chain_key_recv: take32(&root_seed[64..96])?,
            brace_key:      take32(brace_key.expose())?,
            ssid:           SecretBytes::<8>::from_slice(ssid).ok_or(OtrError::Internal)?,
            extra_sym_key:  take32(&extra_raw)?,
        })
    }

    pub fn take_session_keys(&mut self) -> Option<DakeSessionKeys> { self.session_keys.take() }
    pub fn get_transcript(&self) -> &[u8] { &self.transcript }
    pub fn get_peer_identity_pub(&self) -> &[u8; ED448_PUB_SIZE] { &self.peer_identity_pub }
    pub fn get_our_identity_pub(&self)  -> &[u8; ED448_PUB_SIZE] { &self.our_identity_pub }
    pub fn get_peer_profile_bytes(&self) -> Option<&Vec<u8>> { self.peer_profile_bytes.as_ref() }
}

// ─────────────────────────────────────────────────────────────────────────────
//  PyO3 binding
// ─────────────────────────────────────────────────────────────────────────────

/// Verify a DAKE3 against the transcript it must sign (DAKE1 || DAKE2).
///
/// The one DAKE3 verifier. `initiator_pub` signed with A1 = itself and
/// A2 = `responder_pub`. A DAKE3 is the type byte and the ring signature,
/// exactly: a v2 DAKE3 (with its ML-DSA flag and signature) fails here.
pub fn verify_dake3(
    transcript: &[u8], data: &[u8],
    initiator_pub: &[u8; ED448_PUB_SIZE], responder_pub: &[u8; ED448_PUB_SIZE],
) -> Result<()> {
    if data.len() != 1 + RING_SIGMA_SIZE {
        return Err(OtrError::WireFormat);
    }
    if data[0] != MSG_DAKE3 { return Err(OtrError::WireFormat); }
    // A ring of one key repeated is no ring (refused on DAKE1 as well).
    if initiator_pub == responder_pub { return Err(OtrError::SignatureInvalid); }
    let sigma = &data[1..];
    let msg = kdf::kdf_1(usage::AUTH_I_MSG, transcript, 64);
    if !crate::ring_sig::ring_verify_bytes(initiator_pub, responder_pub, &msg, sigma) {
        return Err(OtrError::SignatureInvalid);
    }
    Ok(())
}

#[pyclass(name = "RustDAKE")]
pub struct PyDake { inner: DakeState }

#[pymethods]
impl PyDake {
    #[cfg(feature = "raw-key-test-api")]
    #[new]
    #[pyo3(signature = (is_initiator, our_profile_bytes, our_ik_bytes, our_prekey_bytes, sender_tag=0))]
    fn new(
        is_initiator: bool, our_profile_bytes: &[u8], our_ik_bytes: &[u8], our_prekey_bytes: &[u8],
        sender_tag: u32,
    ) -> PyResult<Self> {
        let vc = if our_profile_bytes.len() > 1 { our_profile_bytes[1] as usize } else { return Err(PyErr::from(OtrError::TooShort{need:2,got:our_profile_bytes.len()})) };
        let hl = 2 + vc;
        if our_profile_bytes.len() < hl + 57 + 56 { return Err(PyErr::from(OtrError::TooShort{need:hl+57+56,got:our_profile_bytes.len()})) }
        let ipub: &[u8;57] = our_profile_bytes[hl..hl+57].try_into().map_err(|_|PyErr::from(OtrError::TooShort{need:57,got:our_profile_bytes.len()-hl}))?;
        let ipriv: &[u8;57] = our_ik_bytes.try_into().map_err(|_|PyErr::from(OtrError::TooShort{need:57,got:our_ik_bytes.len()}))?;
        let ppriv: &[u8;56] = our_prekey_bytes.try_into().map_err(|_|PyErr::from(OtrError::TooShort{need:56,got:our_prekey_bytes.len()}))?;
        let ppub: &[u8;56] = our_profile_bytes[hl+57..hl+57+56].try_into().map_err(|_|PyErr::from(OtrError::TooShort{need:56,got:our_profile_bytes.len().saturating_sub(hl+57)}))?;
        let mut inner = DakeState::new(ipriv, ipub, ppriv, ppub, sender_tag).map_err(PyErr::from)?;
        inner.is_initiator = is_initiator;
        inner.our_profile_bytes = our_profile_bytes.to_vec();
        Ok(Self { inner })
    }

    /// Phase 5.2 (v10.6.5): construct a RustDAKE from bytearrays and wipe
    /// the source Python-side bytearrays in-place after copying into Rust
    /// SecretBytes.
    ///
    /// Differs from `new` in two ways:
    ///   1. `our_ik_bytes` and `our_prekey_bytes` are `&Bound<PyByteArray>`
    ///      (mutable Python buffers), not `&[u8]` (read-only bytes objects).
    ///      Rust grabs the bytes via PyByteArray::to_vec(), copies into
    ///      SecretBytes inside DakeState::new, then wipes the bytearray
    ///      in-place via the safe PyByteArray::set_item API.
    ///   2. The intermediate Vec<u8> we copy through is wrapped in
    ///      SecretVec so that even if anything goes wrong between the
    ///      to_vec() call and DakeState::new(), the temporary
    ///      heap-allocated copy is zeroized on drop.
    ///
    /// After this call returns successfully, the Python-side bytearrays
    /// referenced by `our_ik_bytes` and `our_prekey_bytes` contain
    /// all-zero bytes.  The caller does not need to wipe them again,
    /// though doing so is harmless.
    ///
    /// On error, the bytearrays MAY be partially wiped or unwiped
    /// depending on which step failed.  Callers should treat them as
    /// untrusted after a failed call and wipe defensively.
    ///
    /// Closes audit-adjacent finding for long-term identity key
    /// exposure: with this constructor, the only Python-side
    /// representation of the private bytes is the bytearray we wipe,
    /// not an immutable bytes object that lingers in the heap until
    /// GC.
    #[cfg(feature = "raw-key-test-api")]
    #[staticmethod]
    #[pyo3(signature = (is_initiator, our_profile_bytes, our_ik_bytes, our_prekey_bytes, sender_tag=0))]
    fn new_from_bytearrays<'py>(
        is_initiator: bool,
        our_profile_bytes: &[u8],
        our_ik_bytes: &Bound<'py, PyByteArray>,
        our_prekey_bytes: &Bound<'py, PyByteArray>,
        sender_tag: u32,
    ) -> PyResult<Self> {
        use pyo3::exceptions::PyValueError;

        // ── Length sanity (fail before copying) ──
        if our_ik_bytes.len() != 57 {
            return Err(PyValueError::new_err(format!(
                "our_ik_bytes must be a bytearray of length 57 (Ed448 private), got {}",
                our_ik_bytes.len()
            )));
        }
        if our_prekey_bytes.len() != 56 {
            return Err(PyValueError::new_err(format!(
                "our_prekey_bytes must be a bytearray of length 56 (X448 private), got {}",
                our_prekey_bytes.len()
            )));
        }

        // ── Parse the (public) profile ──
        let vc = if our_profile_bytes.len() > 1 {
            our_profile_bytes[1] as usize
        } else {
            return Err(PyErr::from(OtrError::TooShort{need:2, got:our_profile_bytes.len()}));
        };
        let hl = 2 + vc;
        if our_profile_bytes.len() < hl + 57 + 56 {
            return Err(PyErr::from(OtrError::TooShort{need:hl+57+56, got:our_profile_bytes.len()}));
        }
        let ipub: &[u8;57] = our_profile_bytes[hl..hl+57]
            .try_into()
            .map_err(|_| PyErr::from(OtrError::TooShort{need:57, got:our_profile_bytes.len()-hl}))?;
        let ppub: &[u8;56] = our_profile_bytes[hl+57..hl+57+56]
            .try_into()
            .map_err(|_| PyErr::from(OtrError::TooShort{need:56, got:our_profile_bytes.len().saturating_sub(hl+57)}))?;

        // ── Copy private bytes from bytearrays into SecretVec wrappers ──
        // SecretVec wraps the temporary heap allocation in ZeroizeOnDrop.
        // If anything between here and DakeState::new() panics or returns
        // early, the temporary copies still get wiped automatically.
        let ipriv_secret = crate::secure_mem::SecretVec::new(our_ik_bytes.to_vec());
        let ppriv_secret = crate::secure_mem::SecretVec::new(our_prekey_bytes.to_vec());

        let ipriv_arr: &[u8;57] = ipriv_secret.expose()
            .try_into()
            .map_err(|_| PyValueError::new_err("internal: identity copy wrong length"))?;
        let ppriv_arr: &[u8;56] = ppriv_secret.expose()
            .try_into()
            .map_err(|_| PyValueError::new_err("internal: prekey copy wrong length"))?;

        // ── Construct DakeState (copies bytes into SecretBytes<N>) ──
        let mut inner = DakeState::new(
            ipriv_arr, ipub, ppriv_arr, ppub,
            sender_tag,
        ).map_err(PyErr::from)?;
        inner.is_initiator = is_initiator;
        inner.our_profile_bytes = our_profile_bytes.to_vec();

        // ── Wipe the source bytearrays in-place ──
        // PyByteArray::set_item is the safe API; no unsafe needed.
        // After this loop, the Python-side bytearray that the caller
        // passed in contains all zeros - wherever Python is keeping that
        // memory, it is now zeroed.
        for i in 0..57 {
            our_ik_bytes.set_item(i, 0u8)?;
        }
        for i in 0..56 {
            our_prekey_bytes.set_item(i, 0u8)?;
        }

        // ipriv_secret and ppriv_secret drop here; ZeroizeOnDrop wipes them.

        Ok(Self { inner })
    }

    /// Phase 5.3a (v10.6.6, Option A2): construct a RustDAKE and ALSO
    /// produce the Ed448 signature over the unsigned profile body in
    /// one FFI call.
    ///
    /// This eliminates the `client_profile.identity_key.sign(...)` call
    /// in Python: the Ed448 identity private bytes go to Rust once,
    /// where (a) they're used to sign the unsigned profile body, (b)
    /// they're stored in DakeState's SecretBytes<57>, and (c) the
    /// source bytearrays are wiped in-place.
    ///
    /// The 114-byte Ed448 signature (RFC 8032 §5.2 pure Ed448, empty
    /// context) is returned to Python for appending to the unsigned
    /// profile body.  Output is byte-identical to what the Python
    /// `cryptography` library's `Ed448PrivateKey.sign(msg)` would
    /// produce for the same private bytes and the same message -
    /// callers MUST validate this with a startup self-check before
    /// trusting this path in production, because an implementation
    /// difference between `ed448-goldilocks-plus` and OpenSSL's Ed448
    /// would silently break compatibility with peers running v10.6.5
    /// or earlier.
    ///
    /// Returns: (RustDAKE, 114-byte Ed448 signature) as a Python tuple.
    /// The signature is a Py<PyBytes>.
    ///
    /// On any error (length mismatch, signing failure, etc.) returns
    /// PyValueError.  On error, the source bytearrays MAY be partially
    /// wiped; callers should treat them as untrusted and wipe
    /// defensively.
    #[cfg(feature = "raw-key-test-api")]
    #[staticmethod]
    #[pyo3(signature = (is_initiator, our_profile_bytes, unsigned_body, our_ik_bytes, our_prekey_bytes, sender_tag=0))]
    // Nine arguments, and clippy is right that seven is usually the limit.
    // They are not incidental here: each one is a distinct field of the
    // OTRv4 wire message this function constructs, and the alternative --
    // bundling them into a struct -- moves the compiler's arity check from
    // the call site into a struct literal, where a transposed pair of
    // same-typed byte slices stops being a type error. For a function whose
    // whole job is laying out an authenticated message in a fixed order,
    // that trade is the wrong way round.
    #[allow(clippy::too_many_arguments)]
    fn sign_profile_body_and_construct<'py>(
        py: Python<'py>,
        is_initiator: bool,
        our_profile_bytes: &[u8],
        unsigned_body: &[u8],
        our_ik_bytes: &Bound<'py, PyByteArray>,
        our_prekey_bytes: &Bound<'py, PyByteArray>,
        sender_tag: u32,
    ) -> PyResult<(Self, Py<PyBytes>)> {
        use pyo3::exceptions::PyValueError;
        use ed448_goldilocks_plus::SigningKey;
        use std::convert::TryFrom;

        // ── Length sanity ──
        if our_ik_bytes.len() != 57 {
            return Err(PyValueError::new_err(format!(
                "our_ik_bytes must be a bytearray of length 57 (Ed448 private), got {}",
                our_ik_bytes.len()
            )));
        }
        if our_prekey_bytes.len() != 56 {
            return Err(PyValueError::new_err(format!(
                "our_prekey_bytes must be a bytearray of length 56 (X448 private), got {}",
                our_prekey_bytes.len()
            )));
        }
        if unsigned_body.is_empty() {
            return Err(PyValueError::new_err("unsigned_body must not be empty"));
        }

        // ── Parse the (public) profile for ipub/ppub ──
        let vc = if our_profile_bytes.len() > 1 {
            our_profile_bytes[1] as usize
        } else {
            return Err(PyErr::from(OtrError::TooShort{need:2, got:our_profile_bytes.len()}));
        };
        let hl = 2 + vc;
        if our_profile_bytes.len() < hl + 57 + 56 {
            return Err(PyErr::from(OtrError::TooShort{need:hl+57+56, got:our_profile_bytes.len()}));
        }
        let ipub: &[u8;57] = our_profile_bytes[hl..hl+57]
            .try_into()
            .map_err(|_| PyErr::from(OtrError::TooShort{need:57, got:our_profile_bytes.len()-hl}))?;
        let ppub: &[u8;56] = our_profile_bytes[hl+57..hl+57+56]
            .try_into()
            .map_err(|_| PyErr::from(OtrError::TooShort{need:56, got:our_profile_bytes.len().saturating_sub(hl+57)}))?;

        // ── Copy private bytes from bytearrays into SecretVec wrappers ──
        let ipriv_secret = crate::secure_mem::SecretVec::new(our_ik_bytes.to_vec());
        let ppriv_secret = crate::secure_mem::SecretVec::new(our_prekey_bytes.to_vec());

        let ipriv_arr: &[u8;57] = ipriv_secret.expose()
            .try_into()
            .map_err(|_| PyValueError::new_err("internal: identity copy wrong length"))?;
        let ppriv_arr: &[u8;56] = ppriv_secret.expose()
            .try_into()
            .map_err(|_| PyValueError::new_err("internal: prekey copy wrong length"))?;

        // ── Ed448 sign the unsigned profile body ──
        // RFC 8032 §5.2 pure Ed448 (empty context).  Matches what
        // Python `cryptography` lib's Ed448PrivateKey.sign(msg) produces
        // - caller must verify with a startup self-check before
        // trusting this path in production.
        let signing_key = SigningKey::try_from(ipriv_secret.expose())
            .map_err(|e| PyValueError::new_err(format!("Ed448 SigningKey construction failed: {:?}", e)))?;
        let signature = signing_key.sign_raw(unsigned_body);
        let sig_bytes_arr: [u8; 114] = signature.to_bytes();
        let sig_py = PyBytes::new(py, &sig_bytes_arr).unbind();

        // ── Construct DakeState (copies bytes into SecretBytes<N>) ──
        let mut inner = DakeState::new(
            ipriv_arr, ipub, ppriv_arr, ppub,
            sender_tag,
        ).map_err(PyErr::from)?;
        inner.is_initiator = is_initiator;
        inner.our_profile_bytes = our_profile_bytes.to_vec();

        // ── Wipe source bytearrays in-place ──
        for i in 0..57 {
            our_ik_bytes.set_item(i, 0u8)?;
        }
        for i in 0..56 {
            our_prekey_bytes.set_item(i, 0u8)?;
        }

        // ipriv_secret, ppriv_secret, signing_key all drop here.
        // SecretVec wipes via ZeroizeOnDrop.  SigningKey's internal
        // SecretKey field SHOULD wipe on drop (the crate documents
        // zeroize on drop for keys), but we do not rely on this.
        // The key bytes will eventually be reclaimed by the allocator;
        // the most sensitive copies (in our SecretVec) are wiped.

        Ok((Self { inner }, sig_py))
    }

    /// Phase 5.3e (v10.6.12): construct a RustDAKE using `Ed448KeyHandle`
    /// and `X448KeyHandle` (Rust-owned long-term identity keys) instead
    /// of `Bound<PyByteArray>` for the private bytes.
    ///
    /// Eliminates the last code path that briefly extracts long-term
    /// private bytes into a Python-side bytearray.  The Rust handles
    /// already hold the bytes inside their own `SecretBytes` storage;
    /// this method reads from them once to construct `DakeState` and
    /// sign the profile, then returns.  Python never sees the bytes.
    ///
    /// Output: same as sign_profile_body_and_construct - a tuple
    /// `(RustDAKE, signature[114])`.
    ///
    /// Note that the handle objects passed in remain alive after this
    /// call.  Python is expected to keep them on the ClientProfile so
    /// later operations (e.g., ring signing) can use the same key
    /// material without re-extracting.
    #[staticmethod]
    #[pyo3(signature = (is_initiator, our_profile_bytes, unsigned_body, ed448_handle, x448_handle, sender_tag=0))]
    // Nine arguments, and clippy is right that seven is usually the limit.
    // They are not incidental here: each one is a distinct field of the
    // OTRv4 wire message this function constructs, and the alternative --
    // bundling them into a struct -- moves the compiler's arity check from
    // the call site into a struct literal, where a transposed pair of
    // same-typed byte slices stops being a type error. For a function whose
    // whole job is laying out an authenticated message in a fixed order,
    // that trade is the wrong way round.
    #[allow(clippy::too_many_arguments)]
    fn sign_profile_body_and_construct_with_handles<'py>(
        py: Python<'py>,
        is_initiator: bool,
        our_profile_bytes: &[u8],
        unsigned_body: &[u8],
        ed448_handle: &Bound<'py, crate::key_handles::Ed448KeyHandle>,
        x448_handle:  &Bound<'py, crate::key_handles::X448KeyHandle>,
        sender_tag: u32,
    ) -> PyResult<(Self, Py<PyBytes>)> {
        use pyo3::exceptions::PyValueError;
        use ed448_goldilocks_plus::SigningKey;
        use std::convert::TryFrom;

        // ── Parse the (public) profile for ipub/ppub ──
        // (Mirrors the validation in sign_profile_body_and_construct.)
        let vc = if our_profile_bytes.len() > 1 {
            our_profile_bytes[1] as usize
        } else {
            return Err(PyErr::from(OtrError::TooShort{need:2, got:our_profile_bytes.len()}));
        };
        let hl = 2 + vc;
        if our_profile_bytes.len() < hl + 57 + 56 {
            return Err(PyErr::from(OtrError::TooShort{need:hl+57+56, got:our_profile_bytes.len()}));
        }
        let ipub: &[u8;57] = our_profile_bytes[hl..hl+57]
            .try_into()
            .map_err(|_| PyErr::from(OtrError::TooShort{need:57, got:our_profile_bytes.len()-hl}))?;
        let ppub: &[u8;56] = our_profile_bytes[hl+57..hl+57+56]
            .try_into()
            .map_err(|_| PyErr::from(OtrError::TooShort{need:56, got:our_profile_bytes.len().saturating_sub(hl+57)}))?;

        if unsigned_body.is_empty() {
            return Err(PyValueError::new_err("unsigned_body must not be empty"));
        }

        // ── Borrow handles immutably and read the private bytes ──
        // The handles own SecretBytes (ZeroizeOnDrop).  We read from
        // them here without copying out of Rust; the bytes are then
        // passed to DakeState::new which copies them into its own
        // SecretBytes fields.
        let ed448_ref = ed448_handle.borrow();
        let x448_ref  = x448_handle.borrow();

        let ipriv_slice = ed448_ref.expose_seed_slice();
        let ppriv_slice = x448_ref.expose_priv_slice();

        if ipriv_slice.len() != 57 {
            return Err(PyValueError::new_err(format!(
                "Ed448 seed wrong length in handle: {}", ipriv_slice.len()
            )));
        }
        if ppriv_slice.len() != 56 {
            return Err(PyValueError::new_err(format!(
                "X448 private wrong length in handle: {}", ppriv_slice.len()
            )));
        }
        let ipriv_arr: &[u8;57] = ipriv_slice.try_into()
            .map_err(|_| PyValueError::new_err("Ed448 seed wrong length"))?;
        let ppriv_arr: &[u8;56] = ppriv_slice.try_into()
            .map_err(|_| PyValueError::new_err("X448 priv wrong length"))?;

        // ── Sign the unsigned profile body with Ed448 ──
        let signing_key = SigningKey::try_from(ipriv_slice)
            .map_err(|e| PyValueError::new_err(format!(
                "Ed448 SigningKey construction failed: {:?}", e
            )))?;
        let signature = signing_key.sign_raw(unsigned_body);
        let sig_bytes_arr: [u8; 114] = signature.to_bytes();
        let sig_py = PyBytes::new(py, &sig_bytes_arr).unbind();

        // ── Construct DakeState ──
        let mut inner = DakeState::new(
            ipriv_arr, ipub, ppriv_arr, ppub,
            sender_tag,
        ).map_err(PyErr::from)?;
        inner.is_initiator = is_initiator;
        inner.our_profile_bytes = our_profile_bytes.to_vec();

        // No bytearray to wipe - the source is Rust-owned SecretBytes
        // that remains in the handles for future operations.  The
        // handles are zeroized on drop when Python GC's them.

        Ok((Self { inner }, sig_py))
    }

    /// Phase 5.3a self-check helper: Ed448-sign a test message using
    /// the same code path as sign_profile_body_and_construct, so the
    /// Python adapter can verify byte-identical output with the
    /// `cryptography` library before trusting Rust signing in
    /// production.
    ///
    /// Inputs:
    ///   - test_priv: 57-byte Ed448 private key
    ///   - test_msg: arbitrary message
    /// Returns: 114-byte Ed448 signature
    ///
    /// Intended ONLY for startup compatibility verification.  Do not
    /// use this for production signing.
    #[cfg(feature = "raw-key-test-api")]
    #[staticmethod]
    fn ed448_sign_test<'py>(
        py: Python<'py>,
        test_priv: &[u8],
        test_msg: &[u8],
    ) -> PyResult<Py<PyBytes>> {
        use pyo3::exceptions::PyValueError;
        use ed448_goldilocks_plus::SigningKey;
        use std::convert::TryFrom;

        if test_priv.len() != 57 {
            return Err(PyValueError::new_err(format!(
                "test_priv must be 57 bytes (Ed448 private), got {}",
                test_priv.len()
            )));
        }
        let signing_key = SigningKey::try_from(test_priv)
            .map_err(|e| PyValueError::new_err(format!("Ed448 SigningKey construction failed: {:?}", e)))?;
        let signature = signing_key.sign_raw(test_msg);
        let sig_bytes_arr: [u8; 114] = signature.to_bytes();
        Ok(PyBytes::new(py, &sig_bytes_arr).unbind())
    }

    #[pyo3(signature = (our_profile_bytes = None))]
    fn generate_dake1<'py>(&mut self, py: Python<'py>, our_profile_bytes: Option<&[u8]>) -> PyResult<Bound<'py, PyBytes>> {
        let profile = match our_profile_bytes { Some(p) => p.to_vec(), None => self.inner.our_profile_bytes.clone() };
        if profile.is_empty() { return Err(PyErr::from(OtrError::Internal)); }
        Ok(PyBytes::new(py, &self.inner.generate_dake1(&profile).map_err(PyErr::from)?))
    }

    /// Process DAKE1 – no profile extraction needed in Python.
    fn process_dake1<'py>(&mut self, py: Python<'py>, data: &[u8]) -> PyResult<Py<PyAny>> {
        let robj = Py::new(py, Dakeresult::new())?; let rb = robj.bind(py);
        match self.inner.process_dake1(data) {
            Ok(()) => {
                rb.setattr("success", true)?;
                rb.setattr("remote_identity_pub", self.inner.get_peer_identity_pub().to_vec())?;
                rb.setattr("remote_profile_bytes", self.inner.get_peer_profile_bytes().cloned())?;
            }
            Err(e) => { rb.setattr("success", false)?; rb.setattr("error", e.to_string())?; }
        }
        Ok(robj.into_any())
    }

    #[cfg(feature = "legacy-dake-keys")]
    fn generate_dake2<'py>(&mut self, py: Python<'py>, our_prekey_priv_bytes: Option<&[u8]>) -> PyResult<Py<PyAny>> {
        if self.inner.our_profile_bytes.is_empty() { return Err(PyErr::from(OtrError::Internal)); }
        let profile = self.inner.our_profile_bytes.clone();
        let (msg, keys) = self.inner.generate_dake2(&profile, our_prekey_priv_bytes).map_err(PyErr::from)?;
        let robj = Py::new(py, Dakeresult::success())?; let rb = robj.bind(py);
        rb.setattr("dake2_bytes", msg)?;
        rb.setattr("root_key", keys.root_key.expose())?;
        rb.setattr("chain_key_a", keys.chain_key_send.expose())?;
        rb.setattr("chain_key_b", keys.chain_key_recv.expose())?;
        rb.setattr("brace_key", keys.brace_key.expose())?;
        rb.setattr("ssid", keys.ssid.expose())?;
        rb.setattr("mac_key", keys.extra_sym_key.expose())?;
        Ok(robj.into_any())
    }

    /// Phase 4: generate DAKE2 and return a DakeOutput opaque handle.
    /// Unlike generate_dake2, the secret session keys NEVER become PyBytes.
    /// Call output.consume_into_ratchet(ad, is_initiator) to move the keys
    /// into a RustDoubleRatchet.  This closes the Critical Exposure Window
    /// for callers that use this path instead of generate_dake2.
    #[pyo3(signature = (our_prekey_priv_bytes = None))]
    fn generate_dake2_output(
        &mut self,
        our_prekey_priv_bytes: Option<&[u8]>,
    ) -> PyResult<DakeOutput> {
        if self.inner.our_profile_bytes.is_empty() {
            return Err(PyErr::from(OtrError::Internal));
        }
        let profile = self.inner.our_profile_bytes.clone();
        let (msg, keys) = self.inner.generate_dake2(&profile, our_prekey_priv_bytes)
            .map_err(PyErr::from)?;
        // We do not have the peer's public material in generate_dake2 unless
        // it was set during process_dake1.  Pull what we have.
        let remote_identity_pub  = self.inner.get_peer_identity_pub().to_vec();
        let remote_profile_bytes = self.inner.get_peer_profile_bytes().cloned()
            .unwrap_or_default();
        Ok(DakeOutput::from_keys_and_public(
            keys, remote_identity_pub,
            remote_profile_bytes, Some(msg),
        ))
    }

    /// Process DAKE2 – parsing done in Rust, no profile bytes needed.
    #[cfg(feature = "legacy-dake-keys")]
    fn process_dake2<'py>(&mut self, py: Python<'py>, dake2_bytes: &[u8], our_prekey_priv_bytes: Option<&[u8]>) -> PyResult<Py<PyAny>> {
        let keys = self.inner.process_dake2(dake2_bytes, our_prekey_priv_bytes).map_err(PyErr::from)?;
        let robj = Py::new(py, Dakeresult::success())?; let rb = robj.bind(py);
        rb.setattr("root_key", keys.root_key.expose())?;
        rb.setattr("chain_key_a", keys.chain_key_send.expose())?;
        rb.setattr("chain_key_b", keys.chain_key_recv.expose())?;
        rb.setattr("brace_key", keys.brace_key.expose())?;
        rb.setattr("ssid", keys.ssid.expose())?;
        rb.setattr("mac_key", keys.extra_sym_key.expose())?;
        rb.setattr("remote_identity_pub", self.inner.get_peer_identity_pub().to_vec())?;
        rb.setattr("remote_profile_bytes", self.inner.get_peer_profile_bytes().cloned())?;
        Ok(robj.into_any())
    }

    /// Phase 4: process DAKE2 and return a DakeOutput opaque handle.
    /// Unlike process_dake2, the secret session keys NEVER become PyBytes.
    /// Call output.consume_into_ratchet(ad, is_initiator) to move the keys
    /// into a RustDoubleRatchet.  This closes the Critical Exposure Window
    /// for callers that use this path instead of process_dake2.
    fn process_dake2_output(
        &mut self,
        dake2_bytes:           &[u8],
        our_prekey_priv_bytes: Option<&[u8]>,
    ) -> PyResult<DakeOutput> {
        let keys = self.inner.process_dake2(
            dake2_bytes, our_prekey_priv_bytes,
        ).map_err(PyErr::from)?;
        let remote_identity_pub  = self.inner.get_peer_identity_pub().to_vec();
        let remote_profile_bytes = self.inner.get_peer_profile_bytes().cloned()
            .unwrap_or_default();
        Ok(DakeOutput::from_keys_and_public(
            keys, remote_identity_pub,
            remote_profile_bytes, None,  // process_dake2 doesn't generate wire
        ))
    }

    fn assemble_dake3<'py>(&self, py: Python<'py>, sigma_bytes: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.inner.assemble_dake3(sigma_bytes).map_err(PyErr::from)?))
    }
    /// Initiator: DAKE3, ring-signed inside Rust over this handshake's own
    /// transcript.
    fn generate_dake3<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let dake3 = self.inner.generate_dake3().map_err(PyErr::from)?;
        Ok(PyBytes::new(py, &dake3))
    }

    /// Responder: verify DAKE3; established only if it verifies.
    fn process_dake3(&mut self, data: &[u8]) -> PyResult<()> { self.inner.process_dake3(data).map_err(PyErr::from) }
    fn get_phase(&self) -> String {
        match self.inner.phase {
            DakePhase::Idle => "IDLE", DakePhase::SentDake1 => "SENT_DAKE1", DakePhase::ReceivedDake1 => "RECEIVED_DAKE1",
            DakePhase::SentDake2 => "SENT_DAKE2", DakePhase::ReceivedDake2 => "RECEIVED_DAKE2",
            DakePhase::Established => "ESTABLISHED", DakePhase::Failed => "FAILED",
        }.to_string()
    }
    fn is_established(&self) -> bool { self.inner.phase == DakePhase::Established }

    /// Destroy every secret this handshake holds, in place, and leave it
    /// failed. Idempotent. See `DakeState::wipe`.
    fn zeroize(&mut self) { self.inner.wipe(); }
    #[cfg(feature = "legacy-dake-keys")]
    fn get_session_keys(&mut self) -> Option<Py<PyAny>> {
        Python::attach(|py| {
            if let Some(keys) = self.inner.take_session_keys() {
                let robj = Py::new(py, Dakeresult::success()).ok()?; let rb = robj.bind(py);
                rb.setattr("root_key", keys.root_key.expose()).ok()?;
                rb.setattr("chain_key_a", keys.chain_key_send.expose()).ok()?;
                rb.setattr("chain_key_b", keys.chain_key_recv.expose()).ok()?;
                rb.setattr("brace_key", keys.brace_key.expose()).ok()?;
                rb.setattr("ssid", keys.ssid.expose()).ok()?;
                rb.setattr("extra_sym_key", keys.extra_sym_key.expose()).ok()?;
                Some(robj.into_any())
            } else { None }
        })
    }
}
#[cfg(test)]
mod wipe_tests {
    use super::*;

    fn state() -> DakeState {
        DakeState::new(&[7u8; 57], &[8u8; ED448_PUB_SIZE],
                       &[9u8; 56], &[10u8; X448_PUB_SIZE], 1)
            .expect("state")
    }

    /// Every secret field is zero afterwards, and the handshake is dead.
    #[test]
    fn wipe_zeroizes_every_secret_field() {
        let mut s = state();
        s.transcript = vec![1, 2, 3];
        s.wipe();
        assert!(s.our_identity_priv.expose().iter().all(|b| *b == 0));
        assert!(s.our_prekey_priv.expose().iter().all(|b| *b == 0));
        assert!(s.our_eph_x448_priv.expose().iter().all(|b| *b == 0));
        assert!(s.our_mlkem_sk.expose().iter().all(|b| *b == 0));
        assert!(s.session_keys.is_none());
        assert!(s.transcript.is_empty());
        assert!(s.phase == DakePhase::Failed);
    }

    /// `process_dake1` has no phase guard; the wiped flag is what stops a
    /// wiped handshake being re-entered on zeroed keys.
    #[test]
    fn a_wiped_handshake_cannot_be_reentered() {
        let mut s = state();
        s.wipe();
        assert!(s.process_dake1(&[0u8; 4000]).is_err());
        assert!(s.generate_dake1(&[0u8; 200]).is_err());
        assert!(s.process_dake3(&[0u8; 10]).is_err());
    }
}

#[cfg(test)]
mod dake3_tests {
    //! DAKE3 is verified in Rust over KDF_1(AUTH_I_MSG, DAKE1 || DAKE2).
    //! The fixture is a handshake recorded from a v2 build, whose DAKE3 adds
    //! an ML-DSA flag and signature after the ring signature. v3 refuses that
    //! message as sent (the clean break), while its ring signature, which
    //! covers the same transcript, still verifies: what is signed has not
    //! changed, only that nothing else is.
    use super::*;

    const FIXTURE: &str = include_str!("../../tests/fixtures/dake_recorded_v1.json");

    fn field(name: &str) -> Vec<u8> {
        let key = format!("\"{}\": \"", name);
        let start = FIXTURE.find(&key).expect("field") + key.len();
        let end = start + FIXTURE[start..].find('"').expect("end");
        let hex = &FIXTURE[start..end];
        hex.as_bytes().chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).expect("ascii"), 16).expect("hex"))
            .collect()
    }

    fn pub57(name: &str) -> [u8; ED448_PUB_SIZE] {
        field(name).try_into().expect("57 bytes")
    }

    /// (transcript, the v2 DAKE3 as sent, its ring-signed part, initiator
    /// identity, responder identity)
    type Recorded = (Vec<u8>, Vec<u8>, Vec<u8>, [u8; 57], [u8; 57]);

    fn recorded() -> Recorded {
        let mut transcript = field("dake1");
        transcript.extend_from_slice(&field("dake2"));
        let sent = field("dake3");
        let ring_part = sent[..1 + RING_SIGMA_SIZE].to_vec();
        (transcript, sent, ring_part, pub57("initiator_identity_pub"),
         pub57("responder_identity_pub"))
    }

    #[test]
    fn a_v2_dake3_is_refused_as_sent() {
        let (t, sent, _, i, r) = recorded();
        assert!(sent.len() > 1 + RING_SIGMA_SIZE, "the fixture carries ML-DSA");
        assert!(verify_dake3(&t, &sent, &i, &r).is_err());
    }

    #[test]
    fn its_ring_signature_still_verifies() {
        let (t, _, ring, i, r) = recorded();
        assert!(verify_dake3(&t, &ring, &i, &r).is_ok());
    }

    #[test]
    fn tampering_anywhere_is_refused() {
        let (t, _, ring, i, r) = recorded();
        for pos in [1, 100, ring.len() - 1] {
            let mut bad = ring.clone();
            bad[pos] ^= 0x01;
            assert!(verify_dake3(&t, &bad, &i, &r).is_err(), "byte {pos}");
        }
        let mut bad_t = t.clone();
        bad_t[10] ^= 0x01;
        assert!(verify_dake3(&bad_t, &ring, &i, &r).is_err(), "transcript");
    }

    #[test]
    fn the_roles_and_length_are_bound() {
        let (t, _, ring, i, r) = recorded();
        assert!(verify_dake3(&t, &ring, &r, &i).is_err(), "swapped roles");
        assert!(verify_dake3(&t, &ring, &i, &i).is_err(), "wrong responder");
        let mut long = ring.clone();
        long.push(0);
        assert!(verify_dake3(&t, &long, &i, &r).is_err(), "trailing byte");
        assert!(verify_dake3(&t, &ring[..ring.len() - 1], &i, &r).is_err(), "short");
    }

    #[test]
    fn dake3_needs_the_right_role_and_phase() {
        let mut s = DakeState::new(&[7u8; 57], &[8u8; ED448_PUB_SIZE],
                                   &[9u8; 56], &[10u8; X448_PUB_SIZE], 1)
            .expect("state");
        assert!(s.generate_dake3().is_err(), "idle initiator");
        assert!(s.process_dake3(&[0u8; 300]).is_err(), "idle responder");
        assert!(s.phase != DakePhase::Established);
    }
}

#[cfg(test)]
mod profile_tests {
    //! Audit 2026-09: Rust refuses an expired profile and a degenerate
    //! identity key itself, rather than relying on the Python decoder.
    use super::*;
    use ed448_goldilocks_plus::SigningKey;

    fn profile_signed_by(seed: &[u8; 57], id: &[u8; 57], expires: u64) -> Vec<u8> {
        let mut body = vec![4u8, 1, 4];
        body.extend_from_slice(id);
        body.extend_from_slice(&[9u8; X448_PUB_SIZE]);
        body.extend_from_slice(&expires.to_be_bytes());
        let sk = SigningKey::try_from(&seed[..]).expect("seed");
        let sig: [u8; 114] = sk.sign_raw(&body).to_bytes();
        body.extend_from_slice(&sig);
        body
    }

    fn honest(expires: u64) -> (Vec<u8>, [u8; 57]) {
        let seed = [0x42u8; 57];
        let sk = SigningKey::try_from(&seed[..]).expect("seed");
        let id: [u8; 57] = sk.verifying_key().to_bytes();
        (profile_signed_by(&seed, &id, expires), id)
    }

    fn now() -> u64 { DakeState::unix_now() }

    #[test]
    fn a_current_profile_yields_its_identity() {
        let (p, id) = honest(now() + 3600);
        assert_eq!(DakeState::extract_identity_from_profile(&p).unwrap(), id);
    }

    #[test]
    fn an_expired_profile_is_refused_even_with_a_good_signature() {
        let (p, _) = honest(now() - 1);
        assert!(matches!(DakeState::extract_identity_from_profile(&p),
                         Err(OtrError::ProfileExpired)));
    }

    #[test]
    fn expiry_boundary_matches_the_python_decoder() {
        // ClientProfile.decode refuses `expires <= now`.
        assert!(DakeState::check_profile_expiry(100, 100).is_err());
        assert!(DakeState::check_profile_expiry(99, 100).is_err());
        assert!(DakeState::check_profile_expiry(101, 100).is_ok());
    }

    #[test]
    fn a_profile_under_the_identity_point_is_refused() {
        // Pure Ed448 verification with A = identity reduces to [S]B == R,
        // which anyone can satisfy. The check refuses the key before that.
        use ed448_goldilocks_plus::{EdwardsPoint, Scalar,
            elliptic_curve::group::Group};
        let ident: [u8; 57] = EdwardsPoint::IDENTITY.compress().0;
        let mut body = vec![4u8, 1, 4];
        body.extend_from_slice(&ident);
        body.extend_from_slice(&[9u8; X448_PUB_SIZE]);
        body.extend_from_slice(&(now() + 3600).to_be_bytes());
        let s = Scalar::from(7u32);
        let r = EdwardsPoint::mul_by_generator(&s).compress().0;
        let mut sig = [0u8; 114];
        sig[..57].copy_from_slice(&r);
        sig[57..].copy_from_slice(&s.to_bytes_rfc_8032());
        // ed448-goldilocks-plus already refuses this at verify; pinned so a
        // dependency change cannot silently reopen it.
        let vk = ed448_goldilocks_plus::VerifyingKey::from_bytes(&ident);
        let primitive_accepts = vk.map(|vk| vk.verify_raw(
            &ed448_goldilocks_plus::Signature::try_from(&sig[..]).unwrap(), &body).is_ok())
            .unwrap_or(false);
        body.extend_from_slice(&sig);
        assert!(!primitive_accepts);
        assert!(DakeState::extract_identity_from_profile(&body).is_err());
    }
}

#[cfg(test)]
mod deniable_handshake_tests {
    //! Protocol v3 (2026-11-29): a whole handshake, and what is in it.
    use super::*;
    use ed448_goldilocks_plus::SigningKey;

    struct Party { s: DakeState, profile: Vec<u8> }

    fn party(seed: u8, tag: u32) -> Party {
        let seed = [seed; 57];
        let sk = SigningKey::try_from(&seed[..]).expect("seed");
        let id: [u8; 57] = sk.verifying_key().to_bytes();
        let (pre_priv, pre_pub) = DakeState::generate_x448_ephemeral().expect("prekey");
        let versions = [4u8, 0x50, DENIABLE_VERSION, BOUND_MAC_VERSION];
        let mut body = vec![4u8, versions.len() as u8];
        body.extend_from_slice(&versions);
        body.extend_from_slice(&id);
        body.extend_from_slice(&pre_pub);
        body.extend_from_slice(&(DakeState::unix_now() + 3600).to_be_bytes());
        let sig: [u8; 114] = sk.sign_raw(&body).to_bytes();
        body.extend_from_slice(&sig);
        let s = DakeState::new(&seed, &id, pre_priv.expose(), &pre_pub, tag).expect("state");
        Party { s, profile: body }
    }

    struct Run { i: Party, r: Party, d1: Vec<u8>, d2: Vec<u8>, d3: Vec<u8>,
                 ki: DakeSessionKeys, kr: DakeSessionKeys }

    fn run() -> Run {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        r.s.process_dake1(&d1).expect("process dake1");
        let (d2, kr) = r.s.generate_dake2(&r.profile.clone(), None).expect("dake2");
        let ki = i.s.process_dake2(&d2, None).expect("process dake2");
        let d3 = i.s.generate_dake3().expect("dake3");
        r.s.process_dake3(&d3).expect("process dake3");
        Run { i, r, d1, d2, d3, ki, kr }
    }

    #[test]
    fn the_handshake_establishes_the_same_keys_on_both_sides() {
        let x = run();
        assert!(x.i.s.phase == DakePhase::Established && x.r.s.phase == DakePhase::Established);
        assert_eq!(x.ki.root_key.expose(), x.kr.root_key.expose());
        assert_eq!(x.ki.ssid.expose(), x.kr.ssid.expose());
        assert_eq!(x.ki.brace_key.expose(), x.kr.brace_key.expose());
    }

    /// Byte for byte, nothing in the three messages but keys, the two signed
    /// profiles, a MAC and the ring signature: no room for a long-term
    /// signature anywhere.
    #[test]
    fn no_message_carries_a_long_term_signature() {
        let x = run();
        let (pi, pr) = (x.i.profile.len(), x.r.profile.len());
        assert_eq!(x.d1.len(), 1 + X448_PUB_SIZE + MLKEM_EK_SIZE + pi);
        assert_eq!(x.d2.len(), 1 + X448_PUB_SIZE + MLKEM_CT_SIZE + pr + MAC_SIZE);
        assert_eq!(x.d3.len(), 1 + RING_SIGMA_SIZE);
    }

    #[test]
    fn the_ml_kem_ciphertext_is_bound_into_the_keys() {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        r.s.process_dake1(&d1).expect("process dake1");
        let (mut d2, _) = r.s.generate_dake2(&r.profile.clone(), None).expect("dake2");
        d2[1 + X448_PUB_SIZE + 10] ^= 0x01;           // inside the ML-KEM ciphertext
        assert!(i.s.process_dake2(&d2, None).is_err(),
                "a changed ciphertext gives other keys, so the MAC fails");
    }

    /// A reflection of our own profile is refused at once, in either role,
    /// and a DAKE3 under a ring of one key twice never verifies.
    #[test]
    fn a_peer_presenting_our_own_identity_is_refused() {
        let (mut i, mut r) = (party(0x41, 1), party(0x41, 2));   // the same identity
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        assert!(r.s.process_dake1(&d1).is_err(), "our own profile in a DAKE1");

        // The initiator meets its own profile in a DAKE2 whose MAC is right:
        // a twin holding our identity and prekey answers our DAKE1 (its own
        // check is disabled here, so the DAKE2's check is what is tested).
        let (mut i2, mut twin) = (party(0x41, 3), party(0x41, 4));
        let d1 = i2.s.generate_dake1(&i2.profile.clone()).expect("dake1");
        twin.s.our_identity_pub = [0x77; ED448_PUB_SIZE];
        twin.s.process_dake1(&d1).expect("the twin answers");
        let (d2, _) = twin.s.generate_dake2(&twin.profile.clone(), None).expect("dake2");
        match i2.s.process_dake2(&d2, None) {
            Err(OtrError::Dake(m)) => assert!(m.contains("our own identity"), "{m}"),
            other => panic!("our own profile in a DAKE2 must be refused by name: {:?}",
                            other.map(|_| ())),
        }
        assert!(i2.s.peer_profile_bytes.is_none(), "nothing kept from it");

        let x = run();
        let t = [x.d1.clone(), x.d2.clone()].concat();
        let id = x.i.s.our_identity_pub;
        assert!(verify_dake3(&t, &x.d3, &id, &id).is_err(), "a ring of one key twice");
    }

    /// The clean break: each message in v2's shape is refused.
    #[test]
    fn a_v2_message_is_refused() {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let mut d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        d1.push(0x00);                                 // v2's "no ML-DSA key" byte
        assert!(r.s.process_dake1(&d1).is_err(), "v2 DAKE1");

        let x = run();
        let mut d2 = x.d2[..x.d2.len() - MAC_SIZE].to_vec();
        d2.extend_from_slice(&[0u8; 2592 + 4627]);     // v2's ML-DSA key and signature
        d2.extend_from_slice(&x.d2[x.d2.len() - MAC_SIZE..]);
        let (mut i2, mut r2) = (party(0x41, 1), party(0x52, 2));
        let d1b = i2.s.generate_dake1(&i2.profile.clone()).expect("dake1");
        r2.s.process_dake1(&d1b).expect("process dake1");
        assert!(i2.s.process_dake2(&d2, None).is_err(), "v2 DAKE2");

        let mut d3 = x.d3.clone();
        d3.push(0x00);                                 // v2's flag byte
        assert!(verify_dake3(&x.r.s.transcript[..x.d1.len() + x.d2.len()], &d3,
                             &x.i.s.our_identity_pub, &x.r.s.our_identity_pub).is_err(), "v2 DAKE3");
    }

    // ── Review of 2026-11-30 (rc.216). A mutation run took each check out in
    // turn; these are the ones no test noticed missing. Each test below fails
    // if its check is removed.

    /// Where the prekey sits in a profile from `party` (four versions).
    const PREKEY_AT: usize = 2 + 4 + ED448_PUB_SIZE;

    /// A profile signed by `signer` that names `id` and `prekey`.
    fn profile_naming(id: &[u8; 57], prekey: &[u8], signer: u8) -> Vec<u8> {
        let sk = SigningKey::try_from(&[signer; 57][..]).expect("seed");
        let versions = [4u8, 0x50, DENIABLE_VERSION, BOUND_MAC_VERSION];
        let mut body = vec![4u8, versions.len() as u8];
        body.extend_from_slice(&versions);
        body.extend_from_slice(id);
        body.extend_from_slice(prekey);
        body.extend_from_slice(&(DakeState::unix_now() + 3600).to_be_bytes());
        let sig: [u8; 114] = sk.sign_raw(&body).to_bytes();
        body.extend_from_slice(&sig);
        body
    }

    /// Both parties after the responder sent DAKE2, which the initiator has
    /// not yet read: (initiator, responder, DAKE1, DAKE2).
    fn to_dake2() -> (Party, Party, Vec<u8>, Vec<u8>) {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        r.s.process_dake1(&d1).expect("process dake1");
        let (d2, _) = r.s.generate_dake2(&r.profile.clone(), None).expect("dake2");
        (i, r, d1, d2)
    }

    /// Audit H3: the profile signature binds the prekey to the identity. A
    /// DAKE1 whose profile changed under it is refused, and nothing kept.
    #[test]
    fn a_dake1_whose_profile_was_changed_is_refused() {
        let mut i = party(0x41, 1);
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        let at = 1 + X448_PUB_SIZE + MLKEM_EK_SIZE;
        for (what, pos) in [("prekey", at + PREKEY_AT + 3), ("signature", d1.len() - 60)] {
            let mut bad = d1.clone();
            bad[pos] ^= 0x01;
            let mut r = party(0x52, 2);
            assert!(matches!(r.s.process_dake1(&bad), Err(OtrError::SignatureInvalid)), "{what}");
            assert!(r.s.peer_profile_bytes.is_none() && r.s.phase == DakePhase::Idle, "{what}");
        }
        party(0x52, 3).s.process_dake1(&d1).expect("the genuine DAKE1");
    }

    /// Audit H3 end to end: a responder answers under someone else's
    /// identity with its own prekey, so its DAKE2 MAC is right. It cannot
    /// sign that profile: refused, and nothing of it kept.
    #[test]
    fn a_responder_cannot_answer_under_another_identity() {
        let victim = party(0x56, 9);
        let (mut i, mut mallory) = (party(0x41, 1), party(0x4d, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        mallory.s.process_dake1(&d1).expect("mallory reads it");
        let prekey = mallory.profile[PREKEY_AT..PREKEY_AT + X448_PUB_SIZE].to_vec();
        let forged = profile_naming(&victim.s.our_identity_pub, &prekey, 0x4d);
        let (d2, _) = mallory.s.generate_dake2(&forged, None).expect("DAKE2 with a good MAC");
        assert!(matches!(i.s.process_dake2(&d2, None), Err(OtrError::SignatureInvalid)));
        assert!(i.s.phase == DakePhase::SentDake1 && i.s.peer_profile_bytes.is_none());
    }

    /// K1 (maths review of 2026-12-03; fixed 2026-12-30): an unknown key
    /// share against the responder. Mallory signs a profile of her own that
    /// carries the initiator's PUBLIC prekey and swaps it into the
    /// initiator's DAKE1. The key material is untouched (dh2 uses the same
    /// prekey), so while the DAKE2 MAC covered DAKE2 alone the initiator's
    /// check passed: the initiator held a session with the responder, the
    /// responder (after a DAKE3 Mallory signed herself) one with Mallory,
    /// under the same keys, and the responder credited the initiator's
    /// messages to her. The MAC now covers the DAKE1 the responder answered,
    /// which is not the one the initiator sent: refused, nothing kept, and no
    /// DAKE3 for Mallory to replace. This test asserted the attack until the
    /// fix (`residual_k1_...`); it is the fix's regression gate.
    #[test]
    fn k1_a_dake1_swapped_in_transit_is_refused_by_the_initiator() {
        let (mut i, mut r, mallory) = (party(0x41, 1), party(0x52, 2), party(0x4d, 3));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        let at = 1 + X448_PUB_SIZE + MLKEM_EK_SIZE;
        let prekey = &i.profile[PREKEY_AT..PREKEY_AT + X448_PUB_SIZE];
        let swapped = [&d1[..at],
                       &profile_naming(&mallory.s.our_identity_pub, prekey, 0x4d)[..]].concat();
        assert_eq!(swapped.len(), d1.len());

        r.s.process_dake1(&swapped).expect("a profile Mallory signed is a valid profile");
        assert!(r.s.peer_identity_pub == mallory.s.our_identity_pub);
        let (d2, _) = r.s.generate_dake2(&r.profile.clone(), None).expect("dake2");
        assert!(matches!(i.s.process_dake2(&d2, None), Err(OtrError::AeadDecrypt)),
                "the responder answered a DAKE1 the initiator did not send");
        assert!(i.s.phase == DakePhase::SentDake1, "nothing established");
        assert!(i.s.peer_profile_bytes.is_none(), "nothing kept from it");
        assert_eq!(i.s.transcript, d1, "the transcript is still the DAKE1 sent");
        assert!(i.s.generate_dake3().is_err(), "no DAKE3 for Mallory to replace");
    }

    /// The DAKE2 MAC key as the initiator derives it (SPEC §4.4), recomputed
    /// from its state and the DAKE2: a test oracle, kept apart from
    /// `process_dake2` so the MAC's input can be checked from outside it.
    fn initiator_mac_key(i: &DakeState, d2: &[u8]) -> Vec<u8> {
        let eph: [u8; X448_PUB_SIZE] = d2[1..1 + X448_PUB_SIZE].try_into().expect("eph");
        let ct = &d2[1 + X448_PUB_SIZE..1 + X448_PUB_SIZE + MLKEM_CT_SIZE];
        let profile = &d2[1 + X448_PUB_SIZE + MLKEM_CT_SIZE..d2.len() - MAC_SIZE];
        let prekey = DakeState::prekey_from_profile(profile);
        let dh1 = DakeState::x448_dh(i.our_eph_x448_priv.expose(), &eph).expect("dh1");
        let dh2 = DakeState::x448_dh(i.our_prekey_priv.expose(), &eph).expect("dh2");
        let dh3 = DakeState::x448_dh(i.our_eph_x448_priv.expose(), &prekey).expect("dh3");
        let ss = DakeState::mlkem_decapsulate(i.our_mlkem_sk.expose(), ct).expect("decaps");
        let mixed = kdf::kdf_1(usage::SHARED_SECRET,
                               &[&dh1[..], &dh2[..], &dh3[..], &ss[..]].concat(), 64);
        kdf::kdf_1(usage::DAKE_MAC_KEY, &mixed, 64)
    }

    /// K1: the DAKE2 MAC is HMAC-SHA3-512 over DAKE1 || DAKE2 up to the MAC
    /// (SPEC §4.2.1), recomputed by the oracle above. What a build before
    /// the fix sends, the same DAKE2 under a MAC over DAKE2 alone, is
    /// refused and nothing of it kept; the genuine one then goes through.
    #[test]
    fn the_dake2_mac_covers_the_dake1_it_answers() {
        let (mut i, _r, d1, d2) = to_dake2();
        let (body, mac) = d2.split_at(d2.len() - MAC_SIZE);
        let key = initiator_mac_key(&i.s, &d2);
        assert_eq!(mac, &kdf::hmac_sha3_512(&key, &[&d1[..], body].concat())[..]);
        assert_ne!(mac, &kdf::hmac_sha3_512(&key, body)[..]);

        let before_the_fix = [body, &kdf::hmac_sha3_512(&key, body)[..]].concat();
        assert!(matches!(i.s.process_dake2(&before_the_fix, None), Err(OtrError::AeadDecrypt)));
        assert!(i.s.phase == DakePhase::SentDake1 && i.s.peer_profile_bytes.is_none());
        i.s.process_dake2(&d2, None).expect("the genuine DAKE2");
    }

    /// The MAC is made and checked only over a transcript that starts with
    /// a DAKE1; anything else is refused, never MACed.
    #[test]
    fn the_dake2_mac_needs_a_dake1() {
        let key = [7u8; 64];
        for not_a_dake1 in [&[][..], &[MSG_DAKE2, 1, 2][..], &[0x00][..]] {
            assert!(matches!(DakeState::dake2_mac(&key, not_a_dake1, b"body"),
                             Err(OtrError::Dake(_))), "{not_a_dake1:?}");
        }
        assert!(DakeState::dake2_mac(&key, &[MSG_DAKE1, 1], b"body").is_ok());
    }

    /// Each message carries its own type byte, and only that one.
    #[test]
    fn a_message_under_another_type_is_refused() {
        let mut i = party(0x41, 1);
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        for t in [0x00, MSG_DAKE2, MSG_DAKE3, 0xff] {
            let mut bad = d1.clone();
            bad[0] = t;
            assert!(matches!(party(0x52, 2).s.process_dake1(&bad), Err(OtrError::WireFormat)),
                    "DAKE1 as {t:#04x}");
        }
        let (mut i, _r, _d1, d2) = to_dake2();
        let mut bad = d2.clone();
        bad[0] = MSG_DAKE1;
        assert!(matches!(i.s.process_dake2(&bad, None), Err(OtrError::WireFormat)), "DAKE2");
        i.s.process_dake2(&d2, None).expect("the genuine DAKE2");
    }

    /// The initiator takes one DAKE2. A copy of it, replayed, is refused
    /// and the transcript is not extended.
    #[test]
    fn a_dake2_is_taken_once() {
        let (mut i, mut r, _d1, d2) = to_dake2();
        i.s.process_dake2(&d2, None).expect("first");
        let t = i.s.transcript.clone();
        assert!(matches!(i.s.process_dake2(&d2, None), Err(OtrError::Dake(_))), "replayed");
        assert_eq!(i.s.transcript, t);
        assert!(r.s.process_dake2(&d2, None).is_err(), "a responder takes none");
    }

    /// DAKE3 is the only thing that authenticates the initiator, and
    /// `process_dake3` is where it is checked: changed anywhere, or from
    /// another handshake between the same two identities, it is refused and
    /// nothing is established.
    #[test]
    fn process_dake3_checks_the_ring_signature() {
        for pos in [1usize, 57, 114, RING_SIGMA_SIZE] {
            let (mut i, mut r, _d1, d2) = to_dake2();
            i.s.process_dake2(&d2, None).expect("dake2");
            let mut d3 = i.s.generate_dake3().expect("dake3");
            d3[pos] ^= 0x01;
            assert!(r.s.process_dake3(&d3).is_err(), "byte {pos}");
            assert!(r.s.phase == DakePhase::SentDake2, "byte {pos}: nothing established");
        }
        let other = run();
        let (_i, mut r, _d1, _d2) = to_dake2();
        assert!(matches!(r.s.process_dake3(&other.d3), Err(OtrError::SignatureInvalid)),
                "a DAKE3 from another handshake");
        assert!(r.s.phase == DakePhase::SentDake2);
    }

    /// Only a responder that has sent its DAKE2 takes a DAKE3. A correct
    /// ring signature over what the responder holds before that (DAKE1
    /// alone) establishes nothing; nor does one the responder makes itself
    /// over the initiator's transcript, sent to the initiator.
    #[test]
    fn a_dake3_out_of_turn_is_refused() {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        r.s.process_dake1(&d1).expect("process dake1");
        let (ip, rp) = (i.s.our_identity_pub, r.s.our_identity_pub);
        let msg = kdf::kdf_1(usage::AUTH_I_MSG, &d1, 64);
        let sigma = crate::ring_sig::ring_sign_bytes(&[0x41u8; 57], &ip, &rp, &msg).expect("sign");
        let early: Vec<u8> = [&[MSG_DAKE3][..], &sigma[..]].concat();
        assert!(verify_dake3(&d1, &early, &ip, &rp).is_ok(), "the signature itself is good");
        assert!(matches!(r.s.process_dake3(&early), Err(OtrError::Dake(_))), "before DAKE2");
        assert!(r.s.phase == DakePhase::ReceivedDake1);

        let (mut i, _r, d1, d2) = to_dake2();
        i.s.process_dake2(&d2, None).expect("dake2");
        let (ip, rp) = (i.s.our_identity_pub, i.s.peer_identity_pub);
        let msg = kdf::kdf_1(usage::AUTH_I_MSG, &[d1, d2].concat(), 64);
        let sigma = crate::ring_sig::ring_sign_bytes(&[0x52u8; 57], &rp, &ip, &msg).expect("sign");
        let back: Vec<u8> = [&[MSG_DAKE3][..], &sigma[..]].concat();
        assert!(verify_dake3(&i.s.transcript, &back, &rp, &ip).is_ok(), "good, as the ring sees it");
        assert!(matches!(i.s.process_dake3(&back), Err(OtrError::Dake(_))), "to the initiator");
        assert!(i.s.phase == DakePhase::ReceivedDake2);
    }

    /// A DAKE1 that is refused leaves the handshake in progress as it was
    /// (review of 2026-12-03). It used to write the peer's ephemeral and
    /// ML-KEM keys before checking the profile, so a refused DAKE1 injected
    /// while a responder had yet to answer left that responder holding the
    /// injector's keys beside the real initiator's identity.
    #[test]
    fn a_refused_dake1_changes_nothing() {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        r.s.process_dake1(&d1).expect("process dake1");
        let (eph, ek) = (r.s.peer_eph_x448_pub, r.s.peer_mlkem_ek);

        // A third party's DAKE1 whose profile signature does not verify.
        let mut m = party(0x63, 3);
        let mut bad = m.s.generate_dake1(&m.profile.clone()).expect("dake1");
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(r.s.process_dake1(&bad).is_err());
        assert!(r.s.peer_eph_x448_pub == eph, "the ephemeral key was replaced");
        assert!(r.s.peer_mlkem_ek == ek, "the ML-KEM key was replaced");
        assert!(r.s.phase == DakePhase::ReceivedDake1);

        // The real handshake still completes, to the same keys.
        let (d2, kr) = r.s.generate_dake2(&r.profile.clone(), None).expect("dake2");
        let ki = i.s.process_dake2(&d2, None).expect("process dake2");
        let d3 = i.s.generate_dake3().expect("dake3");
        r.s.process_dake3(&d3).expect("process dake3");
        assert_eq!(ki.root_key.expose(), kr.root_key.expose());
    }

    /// A DAKE2 refused before its MAC is checked (here X448 refuses a
    /// low-order ephemeral key) keeps nothing either. The profile used to be
    /// stored before the key agreement and cleared only on a MAC or profile
    /// failure; an error in between left the unverified profile behind.
    #[test]
    fn a_dake2_refused_before_its_mac_keeps_nothing() {
        let (mut i, mut r) = (party(0x41, 1), party(0x52, 2));
        let d1 = i.s.generate_dake1(&i.profile.clone()).expect("dake1");
        r.s.process_dake1(&d1).expect("process dake1");
        let (d2, _) = r.s.generate_dake2(&r.profile.clone(), None).expect("dake2");
        let eph_before = i.s.peer_eph_x448_pub;

        let mut bad = d2.clone();
        bad[1..1 + X448_PUB_SIZE].fill(0);          // a low-order point
        assert!(i.s.process_dake2(&bad, None).is_err());
        assert!(i.s.peer_profile_bytes.is_none(), "the unverified profile was kept");
        assert!(i.s.peer_eph_x448_pub == eph_before, "the unverified key was kept");
        assert!(i.s.phase == DakePhase::SentDake1);

        assert!(i.s.process_dake2(&d2, None).is_ok(), "the genuine DAKE2 still works");
    }
}
