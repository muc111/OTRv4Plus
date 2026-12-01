// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! `RustMlsClient`: OTRv4Plus group chat, for the Python transport.
//!
//! Wraps `otrv4_mls::MlsClient`. What crosses into Python is what the
//! transport and the screen need and nothing else:
//!
//!   * MLS wire bytes (KeyPackages, commits, Welcomes, ciphertext) -- public
//!     or encrypted, made to be sent;
//!   * a received message's plaintext and its sender's identity -- the text
//!     the user is about to read;
//!   * public facts: members, epoch, group ids, fingerprints (SHA-512 of a
//!     signature PUBLIC key);
//!   * a sealed blob of the whole state, AES-256-GCM under a key derived in
//!     Rust from a `FileDek` Python never sees the bytes of.
//!
//! No epoch secret, message key, HPKE private key or signing key has a
//! getter. The sealing key goes `FileDek` -> `MlsClient` Rust to Rust.

use std::sync::Mutex;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use otrv4_mls::group_voice::{GroupVoice, VoiceError};
use otrv4_mls::{Event, MlsClient, MlsError};

use crate::at_rest::FileDek;

fn err(e: MlsError) -> PyErr {
    match e {
        MlsError::Wiped => PyRuntimeError::new_err("mls: wiped"),
        MlsError::NoSuchGroup => PyValueError::new_err("mls: no such group"),
        MlsError::GroupExists => PyValueError::new_err("mls: group exists"),
        MlsError::CommitPending => PyValueError::new_err("mls: commit pending"),
        MlsError::NoSuchMember => PyValueError::new_err("mls: no such member"),
        MlsError::Malformed => PyValueError::new_err("mls: malformed"),
        MlsError::Refused(why) => PyValueError::new_err(format!("mls: refused: {why}")),
        MlsError::Failed(why) => PyRuntimeError::new_err(format!("mls: failed: {why}")),
    }
}

/// Bounds on what Python may hand in, so a hostile room cannot make this
/// allocate or parse without limit. Each input has its own: a key package
/// is ~15 KiB; a room message (application message or commit; an add is at
/// most 16 members) is well under 1 MiB; only a Welcome, which carries the
/// whole ratchet tree and arrives over an authenticated 1:1 session from
/// an inviter we accepted, needs megabytes. android_bridge/groups.py
/// decodes to the same bounds; tests/test_mls_size_limits.py pins the two.
const MAX_KEY_PACKAGE: usize = 64 << 10;
const MAX_ROOM_MESSAGE: usize = 1 << 20;
const MAX_WELCOME: usize = 4 << 20;
const MAX_ID: usize = 1024;
const MAX_PLAINTEXT: usize = 256 << 10;
const MAX_BATCH: usize = 64;

fn bounded(bytes: &[u8], max: usize, what: &str) -> PyResult<()> {
    if bytes.len() > max {
        return Err(PyValueError::new_err(format!("mls: {what} too large")));
    }
    Ok(())
}

#[pyclass(name = "RustMlsClient", module = "otrv4_core")]
pub struct RustMlsClient {
    inner: Mutex<MlsClient>,
}

impl RustMlsClient {
    fn with<T>(&self, f: impl FnOnce(&mut MlsClient) -> Result<T, MlsError>) -> PyResult<T> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard).map_err(err)
    }
}

#[pymethods]
impl RustMlsClient {
    /// A fresh MLS identity. `identity` is what other members see (the bare
    /// JID); the ML-DSA-87 signing key is generated inside and never leaves.
    #[new]
    fn new(identity: &[u8]) -> PyResult<Self> {
        bounded(identity, MAX_ID, "identity")?;
        if identity.is_empty() {
            return Err(PyValueError::new_err("mls: empty identity"));
        }
        Ok(Self { inner: Mutex::new(MlsClient::new(identity)) })
    }

    /// Reopen state sealed by `seal`. Refuses, undifferentiated, on a wrong
    /// key, a wrong account, or any alteration.
    #[staticmethod]
    fn open_sealed(dek: PyRef<'_, FileDek>, account: &[u8], blob: &[u8]) -> PyResult<Self> {
        bounded(account, MAX_ID, "account")?;
        let client = MlsClient::import_sealed(dek.expose()?, account, blob).map_err(err)?;
        Ok(Self { inner: Mutex::new(client) })
    }

    /// The whole state, sealed. `account` is bound as associated data.
    fn seal<'py>(&self, py: Python<'py>, dek: PyRef<'_, FileDek>, account: &[u8])
        -> PyResult<Bound<'py, PyBytes>>
    {
        bounded(account, MAX_ID, "account")?;
        let key = dek.expose()?;
        let blob = self.with(|c| c.export_sealed(key, account))?;
        Ok(PyBytes::new(py, &blob))
    }

    fn identity<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let id = self.with(|c| Ok(c.identity().to_vec()))?;
        Ok(PyBytes::new(py, &id))
    }

    /// Our fingerprint in `group_id`: each group has its own signing key,
    /// replaced by every self-update.
    fn own_fingerprint<'py>(&self, py: Python<'py>, group_id: &[u8])
        -> PyResult<Bound<'py, PyBytes>>
    {
        let fp = self.with(|c| c.own_fingerprint(group_id))?;
        Ok(PyBytes::new(py, &fp))
    }

    /// The caller's own state (bindings, work in progress), sealed with
    /// this client's by `seal`. Opaque here; at most 1 MiB.
    fn set_app_data(&self, data: &[u8]) -> PyResult<()> {
        self.with(|c| c.set_app_data(data))
    }

    fn app_data<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let data = self.with(|c| Ok(c.app_data().to_vec()))?;
        Ok(PyBytes::new(py, &data))
    }

    fn member_fingerprint<'py>(&self, py: Python<'py>, group_id: &[u8], identity: &[u8])
        -> PyResult<Bound<'py, PyBytes>>
    {
        let fp = self.with(|c| c.member_fingerprint(group_id, identity))?;
        Ok(PyBytes::new(py, &fp))
    }

    fn key_package<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let kp = self.with(|c| c.key_package())?;
        Ok(PyBytes::new(py, &kp))
    }

    fn create_group(&self, group_id: &[u8]) -> PyResult<()> {
        bounded(group_id, MAX_ID, "group id")?;
        self.with(|c| c.create_group(group_id))
    }

    fn has_group(&self, group_id: &[u8]) -> bool {
        self.inner.lock().map(|c| c.has_group(group_id)).unwrap_or(false)
    }

    fn group_ids<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let ids = self.with(|c| Ok(c.group_ids()))?;
        Ok(ids.iter().map(|i| PyBytes::new(py, i)).collect())
    }

    // TODO(0x0907, 2026-12-01): whether a 0x0907 group still loads on this
    // build is under investigation (CHANGELOG, dev after rc.216; the claim
    // is in android_bridge/groups.py `SecureGroups.suite`). The MLS
    // provider's list of served suites does not include 0x0907
    // (Rust/mls/src/provider.rs `served`). Not changed until it is settled.
    /// The group's MLS ciphersuite: 0xF0A1 (hybrid X448+ML-KEM-1024 /
    /// Ed448+ML-DSA-87, every new group) or 0x0907 (the earlier PQ-only
    /// suite).
    fn ciphersuite(&self, group_id: &[u8]) -> PyResult<u16> {
        self.with(|c| c.ciphersuite(group_id))
    }

    fn epoch(&self, group_id: &[u8]) -> PyResult<u64> {
        self.with(|c| c.epoch(group_id))
    }

    fn members<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let m = self.with(|c| c.members(group_id))?;
        Ok(m.iter().map(|i| PyBytes::new(py, i)).collect())
    }

    fn has_pending_commit(&self, group_id: &[u8]) -> bool {
        self.inner.lock().map(|c| c.has_pending_commit(group_id)).unwrap_or(false)
    }

    /// Add members. `identities` (one per KeyPackage): each KeyPackage's
    /// credential must name exactly that JID -- the one whose authenticated
    /// OTRv4+ session delivered it -- or nothing is added.
    #[pyo3(signature = (group_id, key_packages, identities=None))]
    fn add_members<'py>(&self, py: Python<'py>, group_id: &[u8], key_packages: Vec<Vec<u8>>,
                        identities: Option<Vec<Vec<u8>>>)
        -> PyResult<Bound<'py, PyBytes>>
    {
        if key_packages.is_empty() || key_packages.len() > MAX_BATCH {
            return Err(PyValueError::new_err("mls: bad number of key packages"));
        }
        for kp in &key_packages {
            bounded(kp, MAX_KEY_PACKAGE, "key package")?;
        }
        let commit = match identities {
            Some(ids) => self.with(|c| c.add_members_as(group_id, &key_packages, &ids))?,
            None => self.with(|c| c.add_members(group_id, &key_packages))?,
        };
        Ok(PyBytes::new(py, &commit))
    }

    /// The identity a KeyPackage's credential names (not yet validated).
    #[staticmethod]
    fn key_package_identity<'py>(py: Python<'py>, key_package: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        bounded(key_package, MAX_KEY_PACKAGE, "key package")?;
        let who = MlsClient::key_package_identity(key_package).map_err(err)?;
        Ok(PyBytes::new(py, &who))
    }

    fn remove_members<'py>(&self, py: Python<'py>, group_id: &[u8], identities: Vec<Vec<u8>>)
        -> PyResult<Bound<'py, PyBytes>>
    {
        if identities.is_empty() || identities.len() > MAX_BATCH {
            return Err(PyValueError::new_err("mls: bad number of members"));
        }
        let commit = self.with(|c| c.remove_members(group_id, &identities))?;
        Ok(PyBytes::new(py, &commit))
    }

    fn self_update<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let commit = self.with(|c| c.self_update(group_id))?;
        Ok(PyBytes::new(py, &commit))
    }

    fn join<'py>(&self, py: Python<'py>, welcome: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        bounded(welcome, MAX_WELCOME, "welcome")?;
        let gid = self.with(|c| c.join(welcome))?;
        Ok(PyBytes::new(py, &gid))
    }

    fn encrypt<'py>(&self, py: Python<'py>, group_id: &[u8], plaintext: &[u8])
        -> PyResult<Bound<'py, PyBytes>>
    {
        bounded(plaintext, MAX_PLAINTEXT, "message")?;
        let ct = self.with(|c| c.encrypt(group_id, plaintext))?;
        Ok(PyBytes::new(py, &ct))
    }

    /// Process one room message in room order. Returns a dict:
    ///   {"kind": "application", "sender": bytes, "plaintext": bytes}
    ///   {"kind": "commit", "epoch": int, "ours": bool, "welcome": bytes|None,
    ///    "removed_us": bool, "dropped_ours": bool, "committer": bytes,
    ///    "rekeyed": [(identity, old fingerprint, new fingerprint), ...]}
    ///   {"kind": "proposal"}
    ///   {"kind": "keys_revealed", "sender": bytes, "fingerprints": [bytes, ...]}
    ///    -- a member published retired signing keys (F4); only their
    ///    fingerprints, never the keys
    ///   {"kind": "acknowledged", "sender": bytes}
    ///    -- a member acknowledged the current epoch (F4); nothing to show
    fn process<'py>(&self, py: Python<'py>, group_id: &[u8], message: &[u8])
        -> PyResult<Bound<'py, PyDict>>
    {
        bounded(message, MAX_ROOM_MESSAGE, "message")?;
        let ev = self.with(|c| c.process(group_id, message))?;
        let d = PyDict::new(py);
        match ev {
            Event::Application { sender, plaintext } => {
                d.set_item("kind", "application")?;
                d.set_item("sender", PyBytes::new(py, &sender))?;
                d.set_item("plaintext", PyBytes::new(py, &plaintext))?;
            }
            Event::Commit { epoch, ours, welcome, removed_us, dropped_ours, committer,
                             rekeyed } => {
                d.set_item("kind", "commit")?;
                d.set_item("epoch", epoch)?;
                d.set_item("ours", ours)?;
                d.set_item("welcome", welcome.map(|w| PyBytes::new(py, &w)))?;
                d.set_item("removed_us", removed_us)?;
                d.set_item("dropped_ours", dropped_ours)?;
                d.set_item("committer", PyBytes::new(py, &committer))?;
                let rk: Vec<_> = rekeyed.iter().map(|(who, old, new)| (
                    PyBytes::new(py, who), PyBytes::new(py, old), PyBytes::new(py, new),
                )).collect();
                d.set_item("rekeyed", rk)?;
            }
            Event::Proposal => d.set_item("kind", "proposal")?,
            Event::KeysRevealed { sender, fingerprints } => {
                d.set_item("kind", "keys_revealed")?;
                d.set_item("sender", PyBytes::new(py, &sender))?;
                let fps: Vec<_> = fingerprints.iter().map(|f| PyBytes::new(py, f)).collect();
                d.set_item("fingerprints", fps)?;
            }
            Event::Acknowledged { sender } => {
                d.set_item("kind", "acknowledged")?;
                d.set_item("sender", PyBytes::new(py, &sender))?;
            }
        }
        Ok(d)
    }

    /// Publish our retired signing keys in this group (F4): a group message
    /// (MLS wire bytes) for the room, or None when there are none that every
    /// other member is past yet (`awaiting`). The keys stay in Rust until
    /// they are inside that encrypted message.
    fn reveal_retired<'py>(&self, py: Python<'py>, group_id: &[u8])
        -> PyResult<Option<Bound<'py, PyBytes>>>
    {
        let out = self.with(|c| c.reveal_retired(group_id))?;
        Ok(out.map(|m| PyBytes::new(py, &m)))
    }

    /// How many retired signing keys of ours wait to be published here.
    fn retired_count(&self, group_id: &[u8]) -> PyResult<usize> {
        self.with(|c| Ok(c.retired_count(group_id)))
    }

    /// The members our retired keys wait for (F4): identities not yet known
    /// to be past the rotation that retired them. Sorted; empty when none.
    fn awaiting<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let who = self.with(|c| Ok(c.awaiting(group_id)))?;
        Ok(who.iter().map(|w| PyBytes::new(py, w)).collect())
    }

    /// An acknowledgement of the epoch we are in (F4), MLS wire bytes for
    /// the room. Sent after a commit that rotated another member's key.
    fn acknowledge<'py>(&self, py: Python<'py>, group_id: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let out = self.with(|c| c.acknowledge(group_id))?;
        Ok(PyBytes::new(py, &out))
    }

    /// Media keys for call `call_id` in this group, from the current
    /// epoch's MLS exporter. The keys stay in Rust; Python gets an object
    /// that seals and opens frames.
    fn group_voice(&self, group_id: &[u8], call_id: &[u8]) -> PyResult<RustGroupVoice> {
        bounded(call_id, 64, "call id")?;
        let voice = self.with(|c| c.group_voice(group_id, call_id))?;
        Ok(RustGroupVoice { inner: Mutex::new(voice), call_id: call_id.to_vec() })
    }

    /// Move a call to the group's current epoch. True if it moved.
    fn group_voice_rekey(&self, group_id: &[u8], voice: PyRef<'_, RustGroupVoice>) -> PyResult<bool> {
        let mut v = voice.inner.lock().unwrap_or_else(|p| p.into_inner());
        let call_id = voice.call_id.clone();
        self.with(|c| c.group_voice_rekey(group_id, &call_id, &mut v))
    }

    /// The identity at a leaf index (who a voice frame is from).
    fn member_at<'py>(&self, py: Python<'py>, group_id: &[u8], leaf: u32)
        -> PyResult<Bound<'py, PyBytes>>
    {
        let id = self.with(|c| c.member_at(group_id, leaf))?;
        Ok(PyBytes::new(py, &id))
    }

    fn forget_group(&self, group_id: &[u8]) {
        if let Ok(mut c) = self.inner.lock() {
            c.forget_group(group_id);
        }
    }

    /// Wipe & Exit: every group, secret and signing key, destroyed.
    fn wipe(&self) {
        let mut c = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        c.wipe();
    }

    #[getter]
    fn wiped(&self) -> bool {
        self.inner.lock().map(|c| c.is_wiped()).unwrap_or(true)
    }

    fn stored_entries(&self) -> usize {
        self.inner.lock().map(|c| c.stored_entries()).unwrap_or(0)
    }

    fn __repr__(&self) -> &'static str {
        "<RustMlsClient [REDACTED]>"
    }
}

fn voice_err(e: VoiceError) -> PyErr {
    PyValueError::new_err(format!("group voice: {e:?}"))
}

/// One member's keys for one group call (`otrv4_mls::group_voice`): AES-256-GCM
/// frames under per-sender keys from the MLS exporter. No key has a getter.
#[pyclass(name = "RustGroupVoice", module = "otrv4_core")]
pub struct RustGroupVoice {
    inner: Mutex<GroupVoice>,
    call_id: Vec<u8>,
}

#[pymethods]
impl RustGroupVoice {
    fn seal<'py>(&self, py: Python<'py>, frame: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let mut v = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let out = v.seal(frame).map_err(voice_err)?;
        Ok(PyBytes::new(py, &out))
    }

    /// (sender leaf index, frame).
    fn open<'py>(&self, py: Python<'py>, packet: &[u8]) -> PyResult<(u32, Bound<'py, PyBytes>)> {
        let mut v = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (sender, frame) = v.open(packet).map_err(voice_err)?;
        Ok((sender, PyBytes::new(py, &frame)))
    }

    fn drop_previous(&self) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).drop_previous();
    }

    #[getter]
    fn epoch(&self) -> Option<u64> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).epoch()
    }

    #[getter]
    fn own_index(&self) -> u32 {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).own_index()
    }

    #[getter]
    fn has_previous(&self) -> bool {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).has_previous()
    }

    #[getter]
    fn send_counter(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).send_counter()
    }

    /// Hang up: every key destroyed.
    fn zeroize(&self) {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).zeroize();
    }

    #[getter]
    fn zeroized(&self) -> bool {
        self.inner.lock().map(|v| v.is_zeroized()).unwrap_or(true)
    }

    fn __repr__(&self) -> &'static str {
        "<RustGroupVoice [REDACTED]>"
    }
}
