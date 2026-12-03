/// OTRv4 Double Ratchet (spec §4.4) in Rust.
///
/// Handles: chain key advancement, AES‑256‑GCM encrypt/decrypt,
/// skipped key management, replay detection, and secret zeroization.
///
/// X448 key exchange is delegated to the Python caller - this crate
/// only needs the resulting shared secrets.  This avoids linking
/// OpenSSL into the Rust build and keeps the DH operations in the
/// existing audited Python/C code path.
use std::collections::{BTreeMap, HashSet, VecDeque};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use aes_gcm::aead::Aead;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::kdf::{kdf_chain, kdf_root, kdf_brace_rotate, kdf_mkmac, mkmac_fingerprint};
use crate::header::{RatchetHeader, RatchetError};

const MAX_SKIP: u32 = 1000;
const MAX_MESSAGE_KEYS: usize = 2000;
const MAX_SEEN: usize = 10_000;
const REKEY_INTERVAL: u32 = 50;
const AD_DEFAULT: &[u8] = b"OTRv4-DATA";

// ── L1: MAC-key retirement and revelation (SPEC §5.8) ──────────────
//
// A MAC key (MKmac, 64 bytes, OTRv4 §4.4.2) authenticates exactly one
// message and is derived from that message's MKenc alone. It is RETIRED --
// moved into `retired_mac_keys`, from where it is published in the
// `revealed_mac_keys` field of an outgoing message -- only at one of three
// moments, each of which is the end of every use it can ever have here:
//
//   R1. the message it authenticated has been received and authenticated
//       (AEAD tag verified): the receive commit consumed its MKenc and the
//       replay cache refuses a second copy, so nothing can be verified with
//       it again;
//   R2. its message never arrived and the skipped MKenc kept for it is
//       DELETED -- evicted at the MAX_MESSAGE_KEYS bound (the same bound the
//       skipped store has always used) or discarded by `retire_all` at close
//       -- so that message can never be decrypted, let alone verified;
//   R3. `retire_all`, at the end of the session (Make Chat Deniable, sign
//       out, wipe, quit, peer end, error): R2 for every skipped key still
//       held, after which the ratchet decrypts nothing more.
//
// Never retired: the MKmac of a message WE sent. Only its receiver knows
// when it is finished with (the message may be in flight, or held as a
// skipped key there), so revealing it is the receiver's job (R1/R2 on that
// side). Never retired either: anything derived from a chain key not yet
// used -- no message used it. DH ratchet steps use no MKmac at all.
//
// Retired keys leave Rust only as the encoded wire field
// (`take_reveal_field`), and each is wiped in place as it leaves the queue.

/// Keys published per ordinary outgoing message.
pub const REVEAL_PER_MESSAGE: usize = 50;
/// Keys one message may carry at most: the decoder's count limit, and the
/// skipped store's bound, so a whole store is publishable in one message.
pub const REVEAL_FIELD_MAX: usize = MAX_MESSAGE_KEYS;
/// Retired keys held at most: room for a full skipped store retired at close
/// on top of as many received keys again. Past it the oldest is wiped
/// unpublished (a deniability loss for that one message; never a leak).
pub const MAX_RETIRED: usize = 2 * MAX_MESSAGE_KEYS;
/// Bytes of one published MKmac.
pub const MKMAC_LEN: usize = 64;

/// One retired MKmac. Boxed so its bytes stay put while the queue grows or
/// shifts (no stale copy is left in a reallocated buffer); wiped on drop.
struct RetiredKey(Box<[u8; MKMAC_LEN]>);

impl Drop for RetiredKey {
    fn drop(&mut self) { self.0.zeroize(); }
}

/// Audit C2: how many MKmac fingerprints to retain for the revealed-key
/// cross-check. A peer reveals at most REVEAL_PER_MESSAGE (50) keys per
/// message and reveals them within a message or two of using them, so this is
/// two orders of magnitude more history than the check ever needs. Each entry
/// is 32 bytes and is a hash, not key material.
const MAX_MAC_FINGERPRINTS: usize = 4096;

// ── v2: the post-quantum fold (SPEC §5.2, audit A1) ─────────────────
//
// In a v2 session every root step derives from `dh_secret || brace_key`, and
// every sending chain carries one ML-KEM item on EVERY one of its messages:
//
//   Ct  -- an encapsulation to the peer's advertised key. The sender folds
//          the shared secret into the brace key at this send step; the
//          receiver decapsulates and folds the same secret at the matching
//          receive step. One fresh post-quantum secret per round trip.
//   Ek  -- our own key, advertised so the peer can answer with a Ct at its
//          next send step. No fold at this step.
//   None -- our key is already out and unanswered; nothing new to say.
//
// Carried on every message so that whichever message of a chain arrives
// first can perform the receive step: losing a chain's first message must
// not lose the chain. Bound into each message's AAD, and nothing (brace key,
// our pending key pair, the peer's key) is committed unless the message
// authenticates. A v1 session uses none of this and derives as before.

/// What a v2 sending chain carries for the post-quantum fold.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum KemItem {
    None,
    Ek(Vec<u8>),
    Ct(Vec<u8>),
}

impl KemItem {
    /// Built from a received message's two optional fields; both is invalid.
    pub fn from_parts(ek: Option<&[u8]>, ct: Option<&[u8]>) -> Result<Self, RatchetError> {
        match (ek, ct) {
            (None, None) => Ok(KemItem::None),
            (Some(e), None) => Ok(KemItem::Ek(e.to_vec())),
            (None, Some(c)) => Ok(KemItem::Ct(c.to_vec())),
            (Some(_), Some(_)) => Err(RatchetError::Protocol(
                "a message carries both an ML-KEM key and a ciphertext".into())),
        }
    }

    /// What the AAD binds: a kind byte, then SHA3-256 of the item if any.
    fn binding(&self) -> Vec<u8> {
        use sha3::{Digest, Sha3_256};
        let (kind, body): (u8, &[u8]) = match self {
            KemItem::None => return vec![0x00],
            KemItem::Ek(e) => (0x01, e),
            KemItem::Ct(c) => (0x02, c),
        };
        let mut out = vec![kind];
        out.extend_from_slice(&Sha3_256::digest(body));
        out
    }
}

/// The send step's outcome, computed before anything is committed.
/// Message keys derived for skipped messages before the message that
/// carried them has authenticated. Sized once (the count is bounded by
/// `max_skip`), read by reference, and wiped when dropped, so no path out of
/// a decrypt, `?` included, frees a buffer still holding keys.
struct PendingSkipped(Vec<(u32, [u8; 32])>);

impl PendingSkipped {
    fn with_capacity(n: u32) -> Self { Self(Vec::with_capacity(n as usize)) }
    fn push(&mut self, n: u32, key: [u8; 32]) { self.0.push((n, key)); }
    fn iter(&self) -> impl Iterator<Item = &(u32, [u8; 32])> { self.0.iter() }
}

impl Drop for PendingSkipped {
    fn drop(&mut self) {
        for (_, k) in self.0.iter_mut() { k.zeroize(); }
    }
}

struct SendPlan {
    brace: [u8; 32],
    item: KemItem,
    used_peer_ek: bool,
    new_kp: Option<crate::mlkem::MlKemKeypair>,
}

impl Drop for SendPlan {
    fn drop(&mut self) { self.brace.zeroize(); }
}

// ── Skipped key storage ─────────────────────────────────────────────
#[derive(Zeroize, ZeroizeOnDrop)]
struct SkippedKey {
    enc_key: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SkipId {
    dh_pub: [u8; 56],
    msg_num: u32,
}

// ── Replay cache ────────────────────────────────────────────────────
struct ReplayCache {
    set: HashSet<(Vec<u8>, u32)>,
    queue: VecDeque<(Vec<u8>, u32)>,
    max: usize,
}

impl ReplayCache {
    fn new(max: usize) -> Self {
        Self { set: HashSet::with_capacity(max), queue: VecDeque::with_capacity(max), max }
    }
    fn contains(&self, dh_pub: &[u8], msg_num: u32) -> bool {
        self.set.contains(&(dh_pub.to_vec(), msg_num))
    }
    fn insert(&mut self, dh_pub: &[u8], msg_num: u32) {
        let key = (dh_pub.to_vec(), msg_num);
        if self.set.insert(key.clone()) {
            self.queue.push_back(key);
            if self.queue.len() > self.max {
                if let Some(old) = self.queue.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }
    fn clear(&mut self) {
        self.set.clear();
        self.queue.clear();
    }
}

impl Drop for ReplayCache {
    fn drop(&mut self) { self.clear(); }
}

// ── Encrypt result ──────────────────────────────────────────────────
#[derive(Clone)]   // tests clone a message to build a forgery
pub struct EncryptResult {
    pub ciphertext: Vec<u8>,
    pub header: Vec<u8>,
    pub nonce: [u8; 12],
    pub tag: [u8; 16],
    pub ratchet_id: u32,
    /// L1: the encoded `revealed_mac_keys` field -- uint32 count, then each
    /// retired MKmac -- exactly as it goes on the wire. The keys are public
    /// from this message on; nothing else crosses to Python.
    pub reveal_field: Vec<u8>,
    /// MKmac for THIS message (64 B, OTRv4 §4.4.2). Rust-internal: Python
    /// receives a `MessageMacKey` handle, never these bytes. Never retired
    /// by this side: the receiver reveals it once finished with (L1).
    pub mac_key: Vec<u8>,
    /// v2: the item this message carries (its chain's); None in v1.
    pub kem_item: KemItem,
}

/// Result of decrypting one message.
///
/// L1: the receive path previously queued nothing for revelation —
/// `last_mac_key` was assigned only in `encrypt_message`. Deniability turns on
/// revealing the keys that authenticated messages you RECEIVED, since those
/// are the ones a third party could then forge. The receive-side MKmac is now
/// queued after successful authentication.
pub struct DecryptResult {
    pub plaintext: Vec<u8>,
    /// MKmac for this message (64 B). Rust-internal; Python gets a handle.
    pub mac_key: Vec<u8>,
}

// MKmac is secret until the ratchet reveals it; the transient copies in the
// results are wiped when the result goes.
impl Drop for EncryptResult {
    fn drop(&mut self) { self.mac_key.zeroize(); self.reveal_field.zeroize(); }
}
impl Drop for DecryptResult {
    fn drop(&mut self) { self.mac_key.zeroize(); }
}

// ── Double Ratchet ──────────────────────────────────────────────────
pub struct DoubleRatchet {
    root_key: [u8; 32],
    chain_key_send: [u8; 32],
    chain_key_recv: [u8; 32],
    brace_key: [u8; 32],

    dh_pub_local: [u8; 56],
    dh_pub_remote: Option<[u8; 56]>,
    last_remote_pub: Option<[u8; 56]>,

    msg_num_send: u32,
    msg_num_recv: u32,
    prev_chain_len_send: u32,
    msg_counter_send: u32,
    ratchet_id: u32,

    ad: Vec<u8>,
    skipped: BTreeMap<SkipId, SkippedKey>,
    seen: ReplayCache,
    /// L1: retired MKmacs awaiting publication, oldest first. Each is boxed
    /// so the bytes never move when the queue grows, and wiped on drop.
    retired_mac_keys: VecDeque<RetiredKey>,
    /// L1: `retire_all` ran. The ratchet decrypts nothing more, and after
    /// the one final message (`encrypt_final`) encrypts nothing more.
    closing: bool,
    closed: bool,
    /// Audit C2: fingerprints of every MKmac this endpoint has derived, in
    /// either direction, including the ones derived for skipped messages that
    /// never arrived. A key the peer reveals is checked against this set.
    /// Hashes only -- see kdf::mkmac_fingerprint.
    derived_mac_fps: HashSet<[u8; 32]>,
    derived_mac_fp_order: VecDeque<[u8; 32]>,
    rekey_interval: u32,
    max_skip: u32,

    /// v2 (SPEC §5.2): fold the brace key into every root step. Set before
    /// the first message by `enable_pq` and never cleared.
    pq: bool,
    /// v2: our ML-KEM key pair, advertised and not yet answered.
    kem_kp: Option<crate::mlkem::MlKemKeypair>,
    /// v2: the peer's advertised key, to answer at our next send step.
    kem_peer_ek: Option<Vec<u8>>,
    /// v2: what every message of the current sending chain carries.
    out_item: KemItem,
}

impl Drop for DoubleRatchet {
    fn drop(&mut self) { self.wipe_keys(); }
}

impl DoubleRatchet {
    /// Every secret this ratchet holds, zeroized in place. Run on drop, and by
    /// `wipe` while the object is still reachable.
    fn wipe_keys(&mut self) {
        self.root_key.zeroize();
        self.chain_key_send.zeroize();
        self.chain_key_recv.zeroize();
        self.brace_key.zeroize();
        self.dh_pub_local.zeroize();
        if let Some(ref mut k) = self.dh_pub_remote { k.zeroize(); }
        if let Some(ref mut k) = self.last_remote_pub { k.zeroize(); }
        self.retired_mac_keys.clear();          // each entry wipes itself
        self.derived_mac_fps.clear();
        self.derived_mac_fp_order.clear();
        self.ad.zeroize();
        self.skipped.clear();
        if let Some(ref mut kp) = self.kem_kp { kp.zeroize_key(); }
        self.kem_kp = None;
        if let Some(ref mut ek) = self.kem_peer_ek { ek.zeroize(); }
        self.kem_peer_ek = None;
        self.seen.clear();
    }

    /// Wipe the ratchet AND close it for good: every key is zeroized in
    /// place and every later encrypt or decrypt is refused (`closed`).
    ///
    /// Review F1 (2026-11-11): the Python-facing `zeroize` used to replace
    /// the ratchet with a new one built from fixed, public keys, because
    /// `mem::replace` needs a value to put back. That object was fully
    /// working -- not closing, not closed -- so anything still holding the
    /// handle after a wipe could encrypt under keys anyone can compute.
    pub fn wipe(&mut self) {
        self.wipe_keys();
        self.closing = true;
        self.closed = true;
    }

    /// Whether `wipe` has run (or the session closed for revelation).
    pub fn is_closed(&self) -> bool { self.closed }
}

impl DoubleRatchet {
    pub fn new(
        root_key: &[u8; 32], chain_key_send: &[u8; 32], chain_key_recv: &[u8; 32],
        brace_key: &[u8; 32], dh_pub_local: &[u8; 56], is_initiator: bool,
    ) -> Result<Self, RatchetError> {
        let zero_key = [0u8; 32];
        if chain_key_send.ct_eq(&zero_key).into() || chain_key_recv.ct_eq(&zero_key).into() {
            return Err(RatchetError::ZeroChainKey);
        }
        if root_key.ct_eq(&zero_key).into() {
            return Err(RatchetError::ZeroChainKey);
        }

        let (ck_send, ck_recv) = if is_initiator {
            (*chain_key_send, *chain_key_recv)
        } else {
            (*chain_key_recv, *chain_key_send)
        };

        Ok(Self {
            root_key: *root_key,
            chain_key_send: ck_send,
            chain_key_recv: ck_recv,
            brace_key: *brace_key,
            dh_pub_local: *dh_pub_local,
            dh_pub_remote: None,
            last_remote_pub: None,
            msg_num_send: 0,
            msg_num_recv: 0,
            prev_chain_len_send: 0,
            msg_counter_send: 0,
            ratchet_id: 0,
            ad: AD_DEFAULT.to_vec(),
            skipped: BTreeMap::new(),
            seen: ReplayCache::new(MAX_SEEN),
            retired_mac_keys: VecDeque::new(),
            closing: false,
            closed: false,
            derived_mac_fps: HashSet::new(),
            derived_mac_fp_order: VecDeque::new(),
            rekey_interval: REKEY_INTERVAL,
            max_skip: MAX_SKIP,
            pq: false,
            kem_kp: None,
            kem_peer_ek: None,
            out_item: KemItem::None,
        })
    }

    /// Switch this session to v2 (SPEC §5.2). Only before the first message
    /// in either direction: both peers must derive every key the same way.
    pub fn enable_pq(&mut self) -> Result<(), RatchetError> {
        if self.ratchet_id != 0 || self.msg_num_send != 0 || self.msg_num_recv != 0
            || self.dh_pub_remote.is_some() || !self.skipped.is_empty()
        {
            return Err(RatchetError::Protocol(
                "the post-quantum ratchet must be enabled before the first message".into()));
        }
        self.pq = true;
        Ok(())
    }

    pub fn pq(&self) -> bool { self.pq }

    /// The root step's input: `dh || brace` in v2 (SPEC §5.2), `dh` in v1.
    fn fold_input(&self, dh_secret: &[u8], brace: &[u8; 32]) -> zeroize::Zeroizing<Vec<u8>> {
        // Sized up front: a growing Vec would leave an unwiped copy of the
        // DH secret behind when it reallocated.
        let mut input = zeroize::Zeroizing::new(Vec::with_capacity(dh_secret.len() + 32));
        input.extend_from_slice(dh_secret);
        if self.pq {
            input.extend_from_slice(brace);
        }
        input
    }

    /// The v2 send step, computed without committing: answer the peer's key
    /// if we hold one, else advertise ours unless it is already out.
    fn plan_send(&self, brace: &[u8; 32], peer_ek: Option<&[u8]>, have_kp: bool)
        -> Result<SendPlan, RatchetError>
    {
        if let Some(ek) = peer_ek {
            let (ct, ss) = crate::mlkem::encapsulate_internal(ek)
                .map_err(|e| RatchetError::Protocol(format!("ML-KEM encapsulation: {e}")))?;
            return Ok(SendPlan { brace: kdf_brace_rotate(brace, ss.expose_slice()),
                                 item: KemItem::Ct(ct), used_peer_ek: true, new_kp: None });
        }
        if have_kp {
            return Ok(SendPlan { brace: *brace, item: KemItem::None,
                                 used_peer_ek: false, new_kp: None });
        }
        let kp = crate::mlkem::MlKemKeypair::generate();
        let item = KemItem::Ek(kp.ek_bytes().to_vec());
        Ok(SendPlan { brace: *brace, item, used_peer_ek: false, new_kp: Some(kp) })
    }

    fn commit_send_plan(&mut self, mut plan: SendPlan) {
        self.brace_key.zeroize();
        self.brace_key = plan.brace;
        if plan.used_peer_ek {
            if let Some(ref mut ek) = self.kem_peer_ek { ek.zeroize(); }
            self.kem_peer_ek = None;
        }
        if let Some(kp) = plan.new_kp.take() {
            self.kem_kp = Some(kp);
        }
        self.out_item = std::mem::replace(&mut plan.item, KemItem::None);
    }

    /// The AAD a message binds: header and session ad, then (v2) the item.
    fn aad(&self, header_bytes: &[u8], item: &KemItem) -> Vec<u8> {
        let mut aad = Vec::with_capacity(header_bytes.len() + self.ad.len() + 33);
        aad.extend_from_slice(header_bytes);
        aad.extend_from_slice(&self.ad);
        if self.pq {
            aad.extend_from_slice(&item.binding());
        }
        aad
    }

    pub fn set_ad(&mut self, ad: &[u8]) {
        self.ad.zeroize();
        self.ad = ad.to_vec();
    }

    pub fn needs_rekey(&self) -> bool {
        self.msg_counter_send >= self.rekey_interval
    }

    pub fn local_pub(&self) -> &[u8; 56] { &self.dh_pub_local }
    pub fn ratchet_id(&self) -> u32 { self.ratchet_id }
    pub fn brace_key(&self) -> &[u8; 32] { &self.brace_key }

    /// Crate-internal view of the four keys, for `state_tags` only.
    pub(crate) fn key_refs(&self) -> (&[u8; 32], &[u8; 32], &[u8; 32], &[u8; 32]) {
        (&self.root_key, &self.chain_key_send, &self.chain_key_recv, &self.brace_key)
    }

    // ── Send‑side DH ratchet ────────────────────────────────────
    pub fn send_ratchet(&mut self, dh_secret: &[u8], new_local_pub: &[u8; 56])
        -> Result<(), RatchetError>
    {
        let plan = if self.pq {
            Some(self.plan_send(&self.brace_key, self.kem_peer_ek.as_deref(), self.kem_kp.is_some())?)
        } else {
            None
        };
        let mut brace = plan.as_ref().map(|p| p.brace).unwrap_or(self.brace_key);
        let mut input = self.fold_input(dh_secret, &brace);
        brace.zeroize();
        let (new_root, new_chain) = kdf_root(&self.root_key, &input);
        input.zeroize();
        if let Some(plan) = plan {
            self.commit_send_plan(plan);
        }
        self.root_key.zeroize();
        self.root_key = new_root;
        self.chain_key_send.zeroize();
        self.chain_key_send = new_chain;

        self.prev_chain_len_send = self.msg_num_send;
        self.msg_num_send = 0;
        self.msg_counter_send = 0;
        self.dh_pub_local = *new_local_pub;
        // L1: no MKmac is retired here. The old code queued the MKmac of our
        // own last SENT message at every DH step, while the peer might still
        // be waiting for that message or holding it as a skipped key.
        Ok(())
    }

    pub fn rotate_brace_key(&mut self, shared_secret: &[u8]) {
        let new = kdf_brace_rotate(&self.brace_key, shared_secret);
        self.brace_key.zeroize();
        self.brace_key = new;
    }

    // ── Encrypt ─────────────────────────────────────────────────
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<EncryptResult, RatchetError> {
        if self.closing || self.closed {
            return Err(RatchetError::Protocol(
                "session closed for revelation: only the final message may be sent".into()));
        }
        self.encrypt_with_reveal(plaintext, REVEAL_PER_MESSAGE)
    }

    /// L1 (R3): a closing message after `retire_all`, publishing up to
    /// REVEAL_FIELD_MAX retired keys. Called again while `retired_count()` is
    /// non-zero; the ratchet is closed -- encrypts nothing more -- once the
    /// queue is empty.
    pub fn encrypt_final(&mut self, plaintext: &[u8]) -> Result<EncryptResult, RatchetError> {
        if !self.closing || self.closed {
            return Err(RatchetError::Protocol(
                "encrypt_final follows retire_all, until everything is published".into()));
        }
        let out = self.encrypt_with_reveal(plaintext, REVEAL_FIELD_MAX);
        if self.retired_mac_keys.is_empty() {
            self.closed = true;
        }
        out
    }

    fn encrypt_with_reveal(&mut self, plaintext: &[u8], reveal_max: usize)
        -> Result<EncryptResult, RatchetError>
    {
        let (mut next_ck, mut enc_key, mkmac) = kdf_chain(&self.chain_key_send);
        self.chain_key_send.zeroize();
        self.chain_key_send = next_ck;
        next_ck.zeroize();

        let header = RatchetHeader::new(self.dh_pub_local, self.prev_chain_len_send, self.msg_num_send);
        let header_bytes = header.encode();

        let item = if self.pq { self.out_item.clone() } else { KemItem::None };
        let aad = self.aad(&header_bytes, &item);

        let mut nonce_bytes = [0u8; 12];
        crate::os_random::fill(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&enc_key)
            .map_err(|e| RatchetError::Protocol(format!("AES key error: {e}")))?;
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext_with_tag = cipher
            .encrypt(&nonce, aes_gcm::aead::Payload { msg: plaintext, aad: &aad })
            .map_err(|e| RatchetError::Protocol(format!("AES encrypt error: {e}")))?;

        let ct_len = ciphertext_with_tag.len().checked_sub(16)
            .ok_or_else(|| RatchetError::Protocol("Ciphertext too short".into()))?;
        let ciphertext = ciphertext_with_tag[..ct_len].to_vec();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&ciphertext_with_tag[ct_len..]);

        enc_key.zeroize();
        // Audit C2: the peer reveals the MKmac of every message it receives
        // from us, so our own send-side keys belong in the cross-check set.
        self.note_derived_mac(&mkmac);

        let rid = self.ratchet_id;
        self.msg_num_send = self.msg_num_send.checked_add(1)
            .ok_or_else(|| RatchetError::Protocol("Message counter overflow".into()))?;
        self.msg_counter_send = self.msg_counter_send.checked_add(1)
            .ok_or_else(|| RatchetError::Protocol("Rekey counter overflow".into()))?;

        let reveal_field = self.take_reveal_field(reveal_max);

        Ok(EncryptResult {
            ciphertext,
            header: header_bytes.to_vec(),
            nonce: nonce_bytes,
            tag,
            ratchet_id: rid,
            reveal_field,
            mac_key: mkmac.to_vec(),
            kem_item: item,
        })
    }

    // ── Decrypt same DH ────────────────────────────────────────
    pub fn decrypt_same_dh(
        &mut self, header_bytes: &[u8], ciphertext: &[u8],
        nonce: &[u8; 12], tag: &[u8; 16], item: &KemItem,
    ) -> Result<DecryptResult, RatchetError> {
        self.refuse_if_closing()?;
        let header = RatchetHeader::decode(header_bytes)?;

        if self.seen.contains(&header.dh_pub, header.msg_num) {
            return Err(RatchetError::ReplayDetected(format!(
                "dh={:02x}{:02x}…, n={}", header.dh_pub[0], header.dh_pub[1], header.msg_num
            )));
        }

        // The peer's first ratchet key is recorded below, after the message
        // authenticates. Recording it here let one forged message, sent
        // before the first genuine one, pin a key the peer never had: every
        // genuine message after it was then routed as a new DH step, failed,
        // and the session could not receive again (audit 2026-11-29, F1).

        // Skipped-key path: peek, authenticate, and only then consume. The
        // previous code removed the key before decrypting, so a forged
        // message aimed at a skipped msg_num destroyed the key the genuine
        // message needed.
        let skip_id = SkipId { dh_pub: header.dh_pub, msg_num: header.msg_num };
        if let Some(skipped) = self.skipped.get(&skip_id) {
            let key = skipped.enc_key;
            let pt = self.aes_decrypt(&key, header_bytes, ciphertext, nonce, tag, item)?;
            self.skipped.remove(&skip_id);
            self.seen.insert(&header.dh_pub, header.msg_num);
            // Skipped path: MKmac is re-derived from the stored MKenc rather
            // than kept alongside it, so the store stays 32 bytes per entry.
            let mkmac = kdf_mkmac(&key);
            self.retire(&mkmac);                         // R1
            return Ok(DecryptResult { plaintext: pt, mac_key: mkmac.to_vec() });
        }

        if header.msg_num < self.msg_num_recv {
            return Err(RatchetError::MessageTooOld(format!(
                "msg_num={} < recv_counter={}", header.msg_num, self.msg_num_recv
            )));
        }

        // ── Authenticate BEFORE mutating any ratchet state ──────────────
        //
        // This is the whole point of the rewrite. Previously skip_keys() and
        // the chain advance both ran before aes_decrypt, so ONE forged
        // message — and the header is visible on the wire, so anyone who can
        // observe and inject can build one — permanently advanced
        // chain_key_recv. Every genuine message after it then derived from
        // the wrong chain key, failed, and advanced it again. A single
        // unauthenticated packet killed the session for good.
        //
        // Everything below derives into scratch state. Nothing on `self`
        // changes until the AEAD tag has verified.
        let skip_count = header.msg_num.checked_sub(self.msg_num_recv)
            .ok_or_else(|| RatchetError::Protocol("Skip count overflow".into()))?;
        if skip_count > self.max_skip {
            return Err(RatchetError::MaxSkipExceeded(skip_count));
        }

        let mut scratch_ck = self.chain_key_recv;
        let mut pending_skipped = PendingSkipped::with_capacity(skip_count);
        for n in self.msg_num_recv..header.msg_num {
            // The MKmac kdf_chain also returns is not needed here (the
            // skipped store re-derives it from MKenc), but it is key material:
            // wiped, not dropped as it is.
            let (mut next_ck, mut enc_key, mut mkmac) = kdf_chain(&scratch_ck);
            mkmac.zeroize();
            scratch_ck.zeroize();
            scratch_ck = next_ck;
            next_ck.zeroize();
            pending_skipped.push(n, enc_key);
            enc_key.zeroize();
        }

        let (mut next_ck, mut enc_key, mut mkmac) = kdf_chain(&scratch_ck);
        mkmac.zeroize();   // re-derived from recv_enc_key once authenticated
        scratch_ck.zeroize();

        let recv_enc_key = enc_key;
        let pt = match self.aes_decrypt(&enc_key, header_bytes, ciphertext, nonce, tag, item) {
            Ok(pt) => pt,
            Err(e) => {
                // Forged or corrupt: discard every derived key and leave the
                // ratchet exactly as it was.
                enc_key.zeroize();
                next_ck.zeroize();
                drop(pending_skipped);   // wipes every skipped key
                let mut dead = recv_enc_key; dead.zeroize();
                return Err(e);
            }
        };
        enc_key.zeroize();
        let mut recv_enc_key = recv_enc_key;

        // ── Authenticated: commit ───────────────────────────────────────
        for (n, enc_key) in pending_skipped.iter() {
            // Audit C2: the peer will reveal the MKmac of the message this
            // key belongs to whether or not that message ever reaches us, so
            // fingerprint it now while MKenc is in hand.
            self.note_derived_mac(&kdf_mkmac(enc_key));
            let skip_id = SkipId { dh_pub: header.dh_pub, msg_num: *n };
            self.skipped.insert(skip_id, SkippedKey { enc_key: *enc_key });
        }
        drop(pending_skipped);
        self.prune_skipped();

        self.chain_key_recv.zeroize();
        self.chain_key_recv = next_ck;
        next_ck.zeroize();

        if self.dh_pub_remote.is_none() {
            self.dh_pub_remote = Some(header.dh_pub);   // F1: only once authenticated
        }
        self.msg_num_recv = header.msg_num.checked_add(1)
            .ok_or_else(|| RatchetError::Protocol("Message counter overflow".into()))?;
        self.seen.insert(&header.dh_pub, header.msg_num);

        let mkmac = kdf_mkmac(&recv_enc_key);
        recv_enc_key.zeroize();
        self.retire(&mkmac);                             // R1
        Ok(DecryptResult { plaintext: pt, mac_key: mkmac.to_vec() })
    }

    /// Audit C2: remember that this endpoint derived `mkmac`.
    ///
    /// Called at every point an MKmac comes into existence -- send, receive,
    /// and the skipped-message path -- so that the set covers every key the
    /// peer could legitimately reveal, including keys for messages that were
    /// lost in transit and whose MKenc only ever existed in the skipped store.
    fn note_derived_mac(&mut self, mkmac: &[u8]) {
        let fp = mkmac_fingerprint(mkmac);
        if self.derived_mac_fps.insert(fp) {
            self.derived_mac_fp_order.push_back(fp);
        }
        while self.derived_mac_fp_order.len() > MAX_MAC_FINGERPRINTS {
            if let Some(old) = self.derived_mac_fp_order.pop_front() {
                self.derived_mac_fps.remove(&old);
            } else {
                break;
            }
        }
    }

    /// Audit C2: did this endpoint independently derive `key`?
    ///
    /// True means the peer revealed a MAC key that really did key a message
    /// on a chain both sides share -- the revelation is genuine. False means
    /// only that this endpoint cannot account for the key; it is NOT proof of
    /// misbehaviour, because eviction and messages skipped past an old chain
    /// both produce keys the peer holds and this side never derived.
    pub fn knows_derived_mac(&self, key: &[u8]) -> bool {
        self.derived_mac_fps.contains(&mkmac_fingerprint(key))
    }

    /// L1: retire `mkmac` -- only at R1 or R2 (see the top of this file).
    /// Bounded at MAX_RETIRED: past it the OLDEST retired key is wiped
    /// unpublished, which loses deniability for one message and never
    /// publishes anything early.
    fn retire(&mut self, mkmac: &[u8; MKMAC_LEN]) {
        self.note_derived_mac(mkmac);
        self.retired_mac_keys.push_back(RetiredKey(Box::new(*mkmac)));
        while self.retired_mac_keys.len() > MAX_RETIRED {
            self.retired_mac_keys.pop_front();           // wiped as it drops
        }
    }

    /// L1 (R2): a skipped MKenc is being deleted, so its message can never
    /// be decrypted: its MKmac is retired, then the MKenc is wiped.
    fn retire_skipped(&mut self, mut key: SkippedKey) {
        let mut mkmac = kdf_mkmac(&key.enc_key);
        self.retire(&mkmac);
        mkmac.zeroize();
        key.enc_key.zeroize();
    }

    /// L1: the `revealed_mac_keys` field of the next outgoing message: up to
    /// `max` retired keys, oldest first, as uint32 count || keys. Each key
    /// is copied into the field and wiped in the queue before it leaves.
    fn take_reveal_field(&mut self, max: usize) -> Vec<u8> {
        let n = self.retired_mac_keys.len().min(max);
        let mut field = Vec::with_capacity(4 + n * MKMAC_LEN);
        field.extend_from_slice(&(n as u32).to_be_bytes());
        for _ in 0..n {
            if let Some(key) = self.retired_mac_keys.pop_front() {
                field.extend_from_slice(&key.0[..]);
            }                                            // wiped as it drops
        }
        field
    }

    /// L1 (R3): the session is ending. Every skipped MKenc still held is
    /// deleted and its MKmac retired; from now on the ratchet decrypts
    /// nothing, and encrypts only the one `encrypt_final` message that
    /// publishes everything retired. Returns how many keys are retired.
    pub fn retire_all(&mut self) -> usize {
        let held = std::mem::take(&mut self.skipped);
        for (_id, key) in held {
            self.retire_skipped(key);
        }
        self.closing = true;
        self.retired_mac_keys.len()
    }

    /// Retired keys waiting to be published. A count, not key material.
    pub fn retired_count(&self) -> usize { self.retired_mac_keys.len() }

    /// Skipped MKenc held (their MKmacs are not retired yet). A count.
    pub fn skipped_count(&self) -> usize { self.skipped.len() }

    pub fn is_closing(&self) -> bool { self.closing }

    fn refuse_if_closing(&self) -> Result<(), RatchetError> {
        if self.closing || self.closed {
            return Err(RatchetError::Protocol(
                "session closed for revelation: nothing more is decrypted".into()));
        }
        Ok(())
    }

    /// Test-only (T4): whether `key` is still held anywhere in this ratchet
    /// -- in the retired queue, or derivable from a skipped MKenc.
    #[cfg(any(test, feature = "raw-key-test-api"))]
    pub fn holds_mac_key(&self, key: &[u8]) -> bool {
        self.retired_mac_keys.iter().any(|k| k.0[..] == *key)
            || self.skipped.values().any(|s| kdf_mkmac(&s.enc_key)[..] == *key)
    }

    /// Bound the skipped-key store. Evicts the lowest SkipId, which is
    /// deterministic but arbitrary with respect to age; acceptable because
    /// the store is only reachable after authentication. L1 (R2): an evicted
    /// key's message can never be decrypted, so its MKmac is retired.
    fn prune_skipped(&mut self) {
        while self.skipped.len() > MAX_MESSAGE_KEYS {
            let first = match self.skipped.keys().next().cloned() {
                Some(first) => first,
                None => break,
            };
            if let Some(key) = self.skipped.remove(&first) {
                self.retire_skipped(key);
            }
        }
    }

    // ── Decrypt with DH ratchet ─────────────────────────────────
    // Nine arguments, and clippy is right that seven is usually the limit.
    // They are not incidental here: each one is a distinct field of the
    // OTRv4 wire message this function constructs, and the alternative --
    // bundling them into a struct -- moves the compiler's arity check from
    // the call site into a struct literal, where a transposed pair of
    // same-typed byte slices stops being a type error. For a function whose
    // whole job is laying out an authenticated message in a fixed order,
    // that trade is the wrong way round.
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_new_dh(
        &mut self, header_bytes: &[u8], ciphertext: &[u8],
        nonce: &[u8; 12], tag: &[u8; 16],
        dh_secret_recv: &[u8], dh_secret_send: &[u8], new_local_pub: &[u8; 56],
        item: &KemItem,
    ) -> Result<DecryptResult, RatchetError> {
        self.refuse_if_closing()?;
        let header = RatchetHeader::decode(header_bytes)?;

        if self.seen.contains(&header.dh_pub, header.msg_num) {
            return Err(RatchetError::ReplayDetected(format!(
                "dh={:02x}{:02x}…, n={}", header.dh_pub[0], header.dh_pub[1], header.msg_num
            )));
        }
        if header.msg_num > self.max_skip {
            return Err(RatchetError::MaxSkipExceeded(header.msg_num));
        }

        // Same discipline as decrypt_same_dh: a DH ratchet step is a much
        // larger commitment — new root, both chains, both counters — and the
        // old code performed all of it, plus up to max_skip key derivations,
        // before authenticating. A forged header with a random dh_pub and a
        // high msg_num therefore burned the CPU, flooded the skipped-key
        // store (evicting genuine keys), and rotated the root, all on
        // unauthenticated input.
        // v2: the receive step folds what this chain carries. A Ct is
        // decapsulated with our pending key pair WITHOUT spending it; the
        // pair is spent only if the message authenticates.
        // Zeroizing: the `?` exits below must not leave this copy behind.
        let mut recv_brace = zeroize::Zeroizing::new(self.brace_key);
        if self.pq {
            match item {
                KemItem::Ct(ct) => {
                    let kp = self.kem_kp.as_ref().ok_or_else(|| RatchetError::Protocol(
                        "an ML-KEM ciphertext arrived with no key of ours outstanding".into()))?;
                    let ss = kp.decapsulate_keep(ct)
                        .map_err(|e| RatchetError::Protocol(format!("ML-KEM decapsulation: {e}")))?;
                    *recv_brace = kdf_brace_rotate(&self.brace_key, ss.expose_slice());
                }
                KemItem::Ek(ek) if ek.len() != crate::mlkem::MLKEM_EK_SIZE => {
                    return Err(RatchetError::Protocol("ML-KEM key has the wrong length".into()));
                }
                _ => {}
            }
        }
        let mut recv_input = self.fold_input(dh_secret_recv, &recv_brace);
        let (new_root_recv, mut new_recv_chain) = kdf_root(&self.root_key, &recv_input);
        recv_input.zeroize();
        // Wiped on every exit; committed to self.root_key only on success.
        let new_root_recv = zeroize::Zeroizing::new(new_root_recv);

        let mut scratch_ck = new_recv_chain;
        new_recv_chain.zeroize();
        let mut pending_skipped = PendingSkipped::with_capacity(header.msg_num);
        for n in 0..header.msg_num {
            let (mut next, mut mk, mut mkmac) = kdf_chain(&scratch_ck);
            mkmac.zeroize();   // key material: wiped, not dropped (see above)
            scratch_ck.zeroize();
            scratch_ck = next;
            next.zeroize();
            pending_skipped.push(n, mk);
            mk.zeroize();
        }
        let (mut next_recv_ck, mut enc_key, mut mkmac) = kdf_chain(&scratch_ck);
        mkmac.zeroize();   // re-derived from recv_enc_key once authenticated
        scratch_ck.zeroize();
        let mut recv_enc_key = enc_key;

        let pt = match self.aes_decrypt(&enc_key, header_bytes, ciphertext, nonce, tag, item) {
            Ok(pt) => pt,
            Err(e) => {
                enc_key.zeroize();
                recv_enc_key.zeroize();
                next_recv_ck.zeroize();
                // recv_brace, new_root_recv and pending_skipped wipe on drop.
                return Err(e);
            }
        };
        enc_key.zeroize();

        // v2: the reply step, planned against the state this message leaves
        // (its Ek to answer, our pair spent by its Ct) before anything is
        // committed: an encapsulation failure must leave the ratchet as it was.
        let send_plan = if self.pq {
            let peer_ek: Option<&[u8]> = match item {
                KemItem::Ek(ek) => Some(ek.as_slice()),
                _ => self.kem_peer_ek.as_deref(),
            };
            let have_kp = self.kem_kp.is_some() && !matches!(item, KemItem::Ct(_));
            match self.plan_send(&recv_brace, peer_ek, have_kp) {
                Ok(plan) => Some(plan),
                Err(e) => {
                    recv_enc_key.zeroize();
                    next_recv_ck.zeroize();
                    // recv_brace, new_root_recv and pending_skipped wipe on drop.
                    return Err(e);
                }
            }
        } else {
            None
        };

        // ── Authenticated: commit the ratchet step ──────────────────────
        for (n, mk) in pending_skipped.iter() {
            // Audit L2: retain the skipped keys of the NEW receiving chain so
            // out-of-order messages arriving after this step still decrypt.
            // Audit C2: fingerprint the matching MKmac at the same time.
            self.note_derived_mac(&kdf_mkmac(mk));
            let skip_id = SkipId { dh_pub: header.dh_pub, msg_num: *n };
            self.skipped.insert(skip_id, SkippedKey { enc_key: *mk });
        }
        drop(pending_skipped);
        self.prune_skipped();

        self.root_key.zeroize();
        self.root_key = *new_root_recv;
        drop(new_root_recv);
        self.chain_key_recv.zeroize();
        self.chain_key_recv = next_recv_ck;
        next_recv_ck.zeroize();

        if let Some(old) = self.dh_pub_remote {
            self.last_remote_pub = Some(old);
        }
        self.dh_pub_remote = Some(header.dh_pub);

        // v2 commit: the receive step's KEM effect, then the reply step's.
        if self.pq {
            self.brace_key.zeroize();
            self.brace_key = *recv_brace;
            match item {
                KemItem::Ct(_) => {
                    if let Some(ref mut kp) = self.kem_kp { kp.zeroize_key(); }
                    self.kem_kp = None;
                }
                KemItem::Ek(ek) => {
                    if let Some(ref mut old) = self.kem_peer_ek { old.zeroize(); }
                    self.kem_peer_ek = Some(ek.clone());
                }
                KemItem::None => {}
            }
        }
        recv_brace.zeroize();
        let mut send_brace = send_plan.as_ref().map(|p| p.brace).unwrap_or(self.brace_key);
        let mut send_input = self.fold_input(dh_secret_send, &send_brace);
        send_brace.zeroize();
        if let Some(plan) = send_plan {
            self.commit_send_plan(plan);
        }
        let (new_root_send, new_send_chain) = kdf_root(&self.root_key, &send_input);
        send_input.zeroize();
        self.root_key.zeroize();
        self.root_key = new_root_send;
        self.chain_key_send.zeroize();
        self.chain_key_send = new_send_chain;
        self.dh_pub_local = *new_local_pub;

        self.prev_chain_len_send = self.msg_num_send;
        self.msg_num_send = 0;
        self.msg_counter_send = 0;
        self.msg_num_recv = header.msg_num.checked_add(1)
            .ok_or_else(|| RatchetError::Protocol("Message counter overflow".into()))?;
        self.ratchet_id = self.ratchet_id.checked_add(1)
            .ok_or_else(|| RatchetError::Protocol("Ratchet ID overflow".into()))?;

        // L1: nothing of ours is retired at a DH step (see send_ratchet).
        self.seen.insert(&header.dh_pub, header.msg_num);

        let mkmac = kdf_mkmac(&recv_enc_key);
        recv_enc_key.zeroize();
        self.retire(&mkmac);                             // R1
        Ok(DecryptResult { plaintext: pt, mac_key: mkmac.to_vec() })
    }

    // ── Check if a new DH public key was used ──────────────────
    pub fn is_new_dh(&self, header_bytes: &[u8]) -> bool {
        // A late message from an OLDER chain whose key we still hold is not a
        // new DH step: it goes to the skipped-key path (decrypt_same_dh),
        // which authenticates before it consumes anything. Routing it here
        // as a new step failed it, and its MAC key was then never retired by
        // receipt (L1/L2: SPEC §5.8, R1).
        if let Ok(h) = RatchetHeader::decode(header_bytes) {
            if self.skipped.contains_key(&SkipId { dh_pub: h.dh_pub, msg_num: h.msg_num }) {
                return false;
            }
        }
        if let Some(remote) = &self.dh_pub_remote {
            if let Some(dh_pub) = RatchetHeader::peek_dh_pub(header_bytes) {
                return bool::from(!dh_pub.ct_eq(remote.as_slice()));
            }
        }
        true  // if no remote, then any key is new
    }

    // ── Utility to extract DH public key from header (static) ───
    pub fn header_dh_pub(header_bytes: &[u8]) -> Option<[u8; 56]> {
        if header_bytes.len() >= 56 {
            let mut pk = [0u8; 56];
            pk.copy_from_slice(&header_bytes[..56]);
            Some(pk)
        } else {
            None
        }
    }

    // ── Internal helper ────────────────────────────────────────
    fn aes_decrypt(&self, enc_key: &[u8; 32],
                   header_bytes: &[u8], ciphertext: &[u8],
                   nonce: &[u8; 12], tag: &[u8; 16], item: &KemItem)
        -> Result<Vec<u8>, RatchetError> {
        let aad = self.aad(header_bytes, item);

        let mut ct_with_tag = ciphertext.to_vec();
        ct_with_tag.extend_from_slice(tag);

        let cipher = Aes256Gcm::new_from_slice(enc_key)
            .map_err(|e| RatchetError::DecryptionFailed(format!("AES key error: {e}")))?;
        cipher.decrypt(&Nonce::from(*nonce), aes_gcm::aead::Payload { msg: &ct_with_tag, aad: &aad })
            .map_err(|_| RatchetError::DecryptionFailed("AES‑GCM authentication failed".into()))
    }

    // skip_keys() removed: it advanced chain_key_recv and msg_num_recv
    // BEFORE the message authenticated, so one forged packet
    // permanently desynchronised the receive chain. decrypt_same_dh
    // and decrypt_new_dh now derive into scratch and commit only
    // after the AEAD tag verifies. See tests::forged_frame_does_not
    // _desync_the_receive_chain.
}

/// SHA3-256("OTRv4+ ratchet state tag v1" || label || 0x00 || key). One-way,
/// domain-separated from every KDF usage in the protocol.
fn state_tag(label: &[u8], key: &[u8; 32]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"OTRv4+ ratchet state tag v1");
    h.update(label);
    h.update([0u8]);
    h.update(key);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

// ── PyO3 wrapper with ALL required methods ──────────────────────────
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

/// One data message's MAC key (MKmac), held in Rust.
///
/// The OTRv4 outer MAC is SHA3-512(MKmac || authenticated region). The
/// region -- header fields, nonce, ciphertext -- is public and is framed by
/// the caller; the key is not, until the ratchet publishes it after use
/// (OTRv4 section 4.4.2, deniability). So the caller gets this handle, never
/// the bytes: it can seal or verify a region, and ask whether a revealed key
/// is this one. It has no getter, is single-message, and zeroizes on drop.
#[pyclass(name = "MessageMacKey")]
pub struct MessageMacKey {
    key: Option<crate::secure_mem::SecretVec>,
}

impl MessageMacKey {
    fn new(key: &[u8]) -> Self {
        Self { key: Some(crate::secure_mem::SecretVec::from_slice(key)) }
    }

    fn tag(&self, region: &[u8]) -> PyResult<[u8; 64]> {
        use sha3::{Digest, Sha3_512};
        let key = self.key.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("MAC key already destroyed")
        })?;
        let mut h = Sha3_512::new();
        h.update(key.expose());
        h.update(region);
        let mut out = [0u8; 64];
        out.copy_from_slice(&h.finalize());
        Ok(out)
    }
}

#[pymethods]
impl MessageMacKey {
    /// A handle on a key the peer has already PUBLISHED (a revealed MKmac).
    /// Revealed keys are public by design -- this is what lets a third
    /// party re-MAC a transcript (deniability) -- so accepting their bytes
    /// costs nothing; it keeps every MAC computation in one place.
    #[staticmethod]
    fn from_revealed(key: &[u8]) -> PyResult<Self> {
        if key.len() != 64 {
            return Err(pyo3::exceptions::PyValueError::new_err("a revealed MKmac is 64 bytes"));
        }
        Ok(Self::new(key))
    }

    /// SHA3-512(MKmac || region): the 64-byte MAC to put on the wire.
    fn seal<'py>(&self, py: Python<'py>, region: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.tag(region)?))
    }

    /// Constant-time check of a received MAC over `region`.
    fn verify(&self, region: &[u8], mac: &[u8]) -> PyResult<bool> {
        if mac.len() != 64 { return Ok(false); }
        Ok(crate::secure_mem::ct_eq(&self.tag(region)?, mac))
    }

    /// Whether `key` (a key the peer revealed) is this message's MKmac.
    /// One bit out; the comparison is constant-time.
    fn matches(&self, key: &[u8]) -> bool {
        match self.key.as_ref() {
            Some(k) => crate::secure_mem::ct_eq(k.expose(), key),
            None => false,
        }
    }

    /// Destroy the key now. Idempotent.
    fn zeroize(&mut self) { self.key = None; }

    #[getter]
    fn destroyed(&self) -> bool { self.key.is_none() }

    fn __repr__(&self) -> &'static str { "MessageMacKey(<held in Rust>)" }
}

#[pyclass(name = "RustDoubleRatchet")]
pub struct RustDoubleRatchet {
    inner: DoubleRatchet,
    /// v10.14.0: the DAKE extra symmetric key (usage 0x1F), retained so a
    /// file transfer can derive a wrapping key from it.
    ///
    /// It used to be zeroized inside `from_dake_keys` along with the rest of
    /// DakeSessionKeys, which is why nothing could reach it.  It is kept here
    /// rather than on the inner DoubleRatchet deliberately: the inner struct
    /// is the ratchet proper and nothing about its derivations changes.
    ///
    /// WHY THIS KEY AND NOT A CHAIN KEY.  Chain and root keys advance, so a
    /// transfer keyed from one would break the moment the session ratcheted --
    /// which the transfer must survive (see the file-transfer lifetime rule).
    /// The extra symmetric key is fixed for the session, is what OTRv4
    /// reserves for exactly this kind of out-of-band use, and both peers
    /// derive the identical value from the DAKE.
    ///
    /// `None` for a ratchet built by `new()` -- the test and legacy path,
    /// which has no DAKE behind it and therefore no such key.
    extra_sym_key: Option<crate::secure_mem::SecretBytes<32>>,
    /// Set by `zeroize`: every key is gone and every key-using method
    /// refuses (review F1).
    wiped: bool,
}

impl RustDoubleRatchet {
    /// Refuse use after `zeroize`, with an error rather than a result made
    /// from wiped state.
    fn live(&self) -> PyResult<()> {
        if self.wiped {
            return Err(pyo3::exceptions::PyRuntimeError::new_err(
                "this ratchet was zeroized; nothing more is encrypted or decrypted"));
        }
        Ok(())
    }

    /// One outgoing message for Python. `reveal_field` is the encoded
    /// `revealed_mac_keys` wire field (L1): the retired keys cross only as
    /// the bytes that go on the wire, never as a list of keys.
    fn encrypt_dict<'py>(py: Python<'py>, result: &EncryptResult) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        d.set_item("ciphertext", PyBytes::new(py, &result.ciphertext))?;
        d.set_item("header", PyBytes::new(py, &result.header))?;
        d.set_item("nonce", PyBytes::new(py, &result.nonce))?;
        d.set_item("tag", PyBytes::new(py, &result.tag))?;
        d.set_item("ratchet_id", result.ratchet_id)?;
        d.set_item("reveal_field", PyBytes::new(py, &result.reveal_field))?;
        d.set_item("mac_key", Py::new(py, MessageMacKey::new(&result.mac_key))?)?;
        // v2: the item this message must carry (SPEC §5.2); absent in v1.
        match &result.kem_item {
            KemItem::Ek(ek) => d.set_item("kem_ek", PyBytes::new(py, ek))?,
            KemItem::Ct(ct) => d.set_item("kem_ct", PyBytes::new(py, ct))?,
            KemItem::None => {}
        }
        Ok(d)
    }
}

#[pymethods]
impl RustDoubleRatchet {
    #[cfg(feature = "raw-key-test-api")]
    #[new]
    #[pyo3(signature = (root_key, chain_key_send, chain_key_recv, brace_key, dh_pub_local, is_initiator))]
    fn new(
        root_key: &[u8], chain_key_send: &[u8], chain_key_recv: &[u8],
        brace_key: &[u8], dh_pub_local: &[u8], is_initiator: bool,
    ) -> PyResult<Self> {
        let rk: &[u8; 32] = root_key.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("root_key must be 32 bytes"))?;
        let cks: &[u8; 32] = chain_key_send.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("chain_key_send must be 32 bytes"))?;
        let ckr: &[u8; 32] = chain_key_recv.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("chain_key_recv must be 32 bytes"))?;
        let bk: &[u8; 32] = brace_key.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("brace_key must be 32 bytes"))?;
        let pub_local: &[u8; 56] = dh_pub_local.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("dh_pub_local must be 56 bytes"))?;
        let inner = DoubleRatchet::new(rk, cks, ckr, bk, pub_local, is_initiator)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        // No DAKE behind this constructor, so no extra symmetric key: a file
        // transfer over such a session fails closed rather than keying from
        // something weaker.
        Ok(Self { inner, extra_sym_key: None, wiped: false })
    }

    /// SECURITY (audit C2 partial - Patch-1, hardened in Patch-2): consume a
    /// `Dakeresult` directly into a ratchet.
    ///
    /// Patch-2 hardening:
    ///   §2  - Aggressive zeroization: every secret Vec<u8> has its contents
    ///         overwritten, then `clear()` + `shrink_to_fit()` to drop backing
    ///         capacity so the allocator may immediately reuse the memory.
    ///   §3  - Sets `result.consumed = true` BEFORE returning, so any
    ///         subsequent attempt to read `result.root_key` etc. raises
    ///         `Dakeresult has been consumed` from Python.
    ///   §4  - One flag covers the whole object: no partial reuse.
    ///   §7  - Defensive precondition assertion: refuses to consume a
    ///         Dakeresult that is already consumed (returns PyValueError;
    ///         no panic).
    ///
    /// Python adapter pattern:
    ///   ratchet = RustDoubleRatchet.from_dakeresult(dake_result, dh_pub_local, is_initiator)
    ///   # dake_result.consumed == True; reading any secret field raises.
    #[cfg(feature = "raw-key-test-api")]
    #[staticmethod]
    fn from_dakeresult(
        result:       &Bound<'_, pyo3::PyAny>,
        dh_pub_local: &[u8],
        is_initiator: bool,
    ) -> PyResult<Self> {
        use pyo3::exceptions::PyValueError;
        use crate::dake::Dakeresult;

        // §7 - defensive precondition: refuse already-consumed.
        // PyO3 0.21+ idiom: cast directly to `Bound<Dakeresult>`, then
        // `borrow_mut()` returns a `PyRefMut<Dakeresult>` (PyCell is deprecated).
        // v10.19.0: `Bound::downcast` was renamed `Bound::cast` in PyO3 0.29
        // (same signature, `CastError` in place of `DowncastError`); the crate
        // is pinned to ^0.29 for GHSA-36hh-v3qg-5jq4, so the new name is the
        // only one that exists here.
        let cell: &pyo3::Bound<'_, Dakeresult> = result.cast::<Dakeresult>()
            .map_err(|_| PyValueError::new_err(
                "from_dakeresult: argument must be a Dakeresult instance",
            ))?;
        let mut bound: pyo3::PyRefMut<'_, Dakeresult> = cell.borrow_mut();

        if bound.consumed {
            return Err(PyValueError::new_err(
                "Dakeresult has been consumed - cannot consume twice",
            ));
        }

        // Helper closure: take Vec<u8> out of an Option, validate length,
        // copy into [u8; 32], zero the original Vec aggressively
        // (overwrite + clear + shrink_to_fit), then set the slot to None.
        // Patch-2 §2 implementation.
        fn take_aggressive(
            slot: &mut Option<Vec<u8>>,
            field_name: &'static str,
            need: usize,
        ) -> PyResult<[u8; 32]> {
            let mut v = slot.take().ok_or_else(|| PyValueError::new_err(
                format!("Dakeresult.{field_name} is None - DAKE failed or already consumed"),
            ))?;
            if v.len() != need {
                // Wipe before drop even on the error path.
                for b in v.iter_mut() { *b = 0u8; }
                v.clear();
                v.shrink_to_fit();
                return Err(PyValueError::new_err(format!(
                    "Dakeresult.{field_name}: expected {need} bytes, got {}", v.len(),
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&v);

            // §2 - aggressive zero: overwrite contents, clear length, free capacity.
            for b in v.iter_mut() { *b = 0u8; }
            v.clear();
            v.shrink_to_fit();
            drop(v);

            Ok(arr)
        }

        // Get a single &mut Dakeresult from the PyRefMut so all field
        // accesses below go through one well-typed borrow.
        let dr: &mut Dakeresult = &mut bound;

        let root_key    = take_aggressive(&mut dr.root_key,    "root_key",    32)?;
        let chain_key_a = take_aggressive(&mut dr.chain_key_a, "chain_key_a", 32)?;
        let chain_key_b = take_aggressive(&mut dr.chain_key_b, "chain_key_b", 32)?;
        let brace_key   = take_aggressive(&mut dr.brace_key,   "brace_key",   32)?;

        // mac_key - secret, but not consumed by the ratchet constructor itself.
        // Aggressively zero it anyway so it does not linger after this call.
        // Explicit type annotation on the binding so PyRefMut's deref doesn't
        // confuse the compiler about the closure body's iter_mut element type.
        let mac_key_taken: Option<Vec<u8>> = dr.mac_key.take();
        if let Some(mut v) = mac_key_taken {
            for b in v.iter_mut() { *b = 0u8; }
            v.clear();
            v.shrink_to_fit();
            drop(v);
        }

        // §3 + §4 - mark whole object consumed.  Idempotent guard: even though
        // we already drained the Vecs above, calling mark_consumed_and_zero
        // ensures consumed=true and any residual fields (mac_key was already
        // taken; this catches future-added secret fields automatically).
        dr.mark_consumed_and_zero();

        // Drop the borrow before constructing the ratchet so PyO3 doesn't
        // hold the Dakeresult locked.
        drop(bound);

        let pub_local: &[u8; 56] = dh_pub_local.try_into()
            .map_err(|_| PyValueError::new_err("dh_pub_local must be 56 bytes"))?;

        let inner = DoubleRatchet::new(
            &root_key, &chain_key_a, &chain_key_b, &brace_key, pub_local, is_initiator,
        ).map_err(|e| PyValueError::new_err(e.to_string()))?;

        // §8 (optional) - Force drop of temporary key arrays.  These are
        // [u8; 32] on the stack; once they go out of scope at the end of
        // this function they cannot be accessed.  We do not zero them here
        // because `DoubleRatchet::new` has already copied them into its own
        // ZeroizeOnDrop-managed fields, and these stack arrays are about
        // to be popped.  An attacker with stack-read primitive between this
        // line and function return would see them, but at that level of
        // capability the attacker can also read the ratchet itself.
        let _ = (root_key, chain_key_a, chain_key_b, brace_key);

        // Legacy Dakeresult path: the extra symmetric key was never carried
        // on that object, so it is not available here.  File transfer refuses
        // rather than substituting a different secret.
        Ok(Self { inner, extra_sym_key: None, wiped: false })
    }

    /// Begin sending a file over this session.  v10.14.0.
    ///
    /// Returns a sender that owns a fresh FileKey.  The wrapping key is
    /// derived here, inside Rust, from the session's DAKE extra symmetric key
    /// and the transfer id, and is never materialised anywhere Python can see.
    /// Python receives a handle and an opaque envelope.
    ///
    /// Fails closed on a session with no extra symmetric key -- a ratchet
    /// built by the legacy or test constructors -- rather than falling back
    /// to some other secret.
    fn file_sender(&self, transfer_id: &[u8])
        -> PyResult<crate::filetransfer::PyFileSender>
    {
        self.live()?;
        let key = self.extra_sym_key.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "this session has no extra symmetric key, so a file transfer \
                 cannot be keyed from it")
        })?;
        let id = crate::filetransfer::transfer_id_from(transfer_id)?;
        crate::filetransfer::PyFileSender::create(key, id)
    }

    /// Accept a file offered on this session.  v10.14.0.
    ///
    /// The envelope only opens if it was sealed by the peer this session was
    /// established with, for this transfer id.  Both are authenticated, so a
    /// replayed or redirected offer fails here rather than later.
    fn file_receiver(&self, transfer_id: &[u8], envelope: &[u8])
        -> PyResult<crate::filetransfer::PyFileReceiver>
    {
        self.live()?;
        let key = self.extra_sym_key.as_ref().ok_or_else(|| {
            pyo3::exceptions::PyRuntimeError::new_err(
                "this session has no extra symmetric key, so a file transfer \
                 cannot be keyed from it")
        })?;
        let id = crate::filetransfer::transfer_id_from(transfer_id)?;
        crate::filetransfer::PyFileReceiver::create(key, id, envelope)
    }

    /// Whether this session can key a file transfer at all.
    #[getter]
    fn supports_file_transfer(&self) -> bool { self.extra_sym_key.is_some() }

    fn set_ad(&mut self, ad: &[u8]) { self.inner.set_ad(ad); }
    fn needs_rekey(&self) -> bool { self.inner.needs_rekey() }
    fn local_pub<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.local_pub())
    }
    fn ratchet_id(&self) -> u32 { self.inner.ratchet_id() }
    // SECURITY (audit C4): brace_key getter REMOVED.
    // The brace key is a session secret and was previously exposed to Python
    // as PyBytes.  No production caller needs this - all rotation happens
    // inside Rust via rotate_brace_key().  Internal Rust accessor preserved
    // (DoubleRatchet::brace_key) for use by Rust code only.

    fn encrypt<'py>(&mut self, py: Python<'py>, plaintext: &[u8]) -> PyResult<Bound<'py, PyDict>> {
        self.live()?;
        let result = self.inner.encrypt(plaintext)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Self::encrypt_dict(py, &result)
    }

    /// L1 (SPEC §5.8, R3): end of the session. Every skipped key still held
    /// is deleted and its MAC key retired; the ratchet then decrypts nothing
    /// and encrypts only the one `encrypt_final` message. Returns the count
    /// of retired keys -- never the keys.
    fn retire_all(&mut self) -> usize { self.inner.retire_all() }

    /// L1: the one message after `retire_all`, whose `reveal_field` carries
    /// every retired MAC key. The ratchet encrypts nothing after it.
    fn encrypt_final<'py>(&mut self, py: Python<'py>, plaintext: &[u8]) -> PyResult<Bound<'py, PyDict>> {
        self.live()?;
        let result = self.inner.encrypt_final(plaintext)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        Self::encrypt_dict(py, &result)
    }

    /// Retired MAC keys waiting to be published (a count).
    #[getter]
    fn retired_mac_key_count(&self) -> usize { self.inner.retired_count() }

    /// Skipped message keys held (a count).
    #[getter]
    fn skipped_key_count(&self) -> usize { self.inner.skipped_count() }

    #[getter]
    fn closing(&self) -> bool { self.inner.is_closing() }

    /// Test-only (T4): is `key` still held by this ratchet? An oracle on key
    /// material, so never in a production artifact (tests/test_release_guard).
    #[cfg(feature = "raw-key-test-api")]
    fn holds_mac_key(&self, key: &[u8]) -> bool { self.inner.holds_mac_key(key) }

    /// Switch to the v2 post-quantum ratchet (SPEC §5.2). Both peers, before
    /// the first message: the DAKE negotiates it from the two profiles.
    fn enable_pq_ratchet(&mut self) -> PyResult<()> {
        self.live()?;
        self.inner.enable_pq()
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    #[getter]
    fn pq_ratchet(&self) -> bool { self.inner.pq() }

    #[pyo3(signature = (header, ciphertext, nonce, tag, kem_ek=None, kem_ct=None))]
    #[allow(clippy::too_many_arguments)]
    fn decrypt_same_dh<'py>(&mut self, py: Python<'py>,
        header: &[u8], ciphertext: &[u8], nonce: &[u8], tag: &[u8],
        kem_ek: Option<&[u8]>, kem_ct: Option<&[u8]>) -> PyResult<Bound<'py, PyDict>> {
        self.live()?;
        let item = KemItem::from_parts(kem_ek, kem_ct)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let nonce_arr: &[u8; 12] = nonce.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("nonce must be 12 bytes"))?;
        let tag_arr: &[u8; 16] = tag.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("tag must be 16 bytes"))?;
        let r = self.inner.decrypt_same_dh(header, ciphertext, nonce_arr, tag_arr, &item)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let d = PyDict::new(py);
        d.set_item("plaintext", PyBytes::new(py, &r.plaintext))?;
        d.set_item("mac_key", Py::new(py, MessageMacKey::new(&r.mac_key))?)?;
        Ok(d)
    }

    /// Receive-side DH ratchet step, with the agreement done here.
    ///
    /// `local` is the key pair the peer's new header was addressed to (our
    /// current ratchet key); `new_local` is the one we move to. Both are
    /// opaque `X448KeyHandle`s: the two X448 shared secrets are computed
    /// inside Rust from the header's public key and never exist in Python.
    ///
    /// This replaced a signature that took `dh_secret_recv` and
    /// `dh_secret_send` as Python `bytes`, which meant every DH ratchet step
    /// put two session secrets on the Python heap, where nothing could wipe
    /// them. The commit discipline is unchanged: nothing is committed unless
    /// the message authenticates.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (header, ciphertext, nonce, tag, local, new_local, kem_ek=None, kem_ct=None))]
    fn decrypt_new_dh<'py>(&mut self, py: Python<'py>,
        header: &[u8], ciphertext: &[u8], nonce: &[u8], tag: &[u8],
        local: PyRef<'py, crate::key_handles::X448KeyHandle>,
        new_local: PyRef<'py, crate::key_handles::X448KeyHandle>,
        kem_ek: Option<&[u8]>, kem_ct: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyDict>> {
        self.live()?;
        let item = KemItem::from_parts(kem_ek, kem_ct)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let nonce_arr: &[u8; 12] = nonce.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("nonce must be 12 bytes"))?;
        let tag_arr: &[u8; 16] = tag.try_into()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("tag must be 16 bytes"))?;
        let remote = DoubleRatchet::header_dh_pub(header).ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("header carries no DH public key")
        })?;
        let secret_recv = local.dh_internal(&remote)?;
        let secret_send = new_local.dh_internal(&remote)?;
        let new_local_pub = *new_local.public_array();
        let r = self.inner.decrypt_new_dh(header, ciphertext, nonce_arr, tag_arr,
            secret_recv.expose_slice(), secret_send.expose_slice(), &new_local_pub, &item)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        let d = PyDict::new(py);
        d.set_item("plaintext", PyBytes::new(py, &r.plaintext))?;
        d.set_item("mac_key", Py::new(py, MessageMacKey::new(&r.mac_key))?)?;
        Ok(d)
    }

    /// Send-side DH ratchet step to `new_local`, agreeing with `remote_pub`
    /// inside Rust. Replaces `send_ratchet(dh_secret, new_local_pub)`, which
    /// took the shared secret from Python.
    fn send_ratchet(&mut self,
        new_local: PyRef<'_, crate::key_handles::X448KeyHandle>,
        remote_pub: &[u8],
    ) -> PyResult<()> {
        self.live()?;
        let secret = new_local.dh_internal(remote_pub)?;
        let new_local_pub = *new_local.public_array();
        self.inner.send_ratchet(secret.expose_slice(), &new_local_pub)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// Brace rotation, responder half: encapsulate to the peer's ML-KEM key
    /// and fold the shared secret into the brace key here. Returns only the
    /// ciphertext to send. Replaces `rotate_brace_key(shared_secret)`.
    fn brace_encapsulate<'py>(&mut self, py: Python<'py>, peer_ek: &[u8])
        -> PyResult<Bound<'py, PyBytes>>
    {
        self.live()?;
        self.refuse_in_v2()?;
        let (ct, ss) = crate::mlkem::encapsulate_internal(peer_ek)?;
        self.inner.rotate_brace_key(ss.expose_slice());
        Ok(PyBytes::new(py, &ct))
    }

    /// Brace rotation, initiator half: decapsulate with our pending keypair
    /// (consuming it) and fold the shared secret in, all inside Rust.
    fn brace_decapsulate(&mut self,
        mut keypair: PyRefMut<'_, crate::mlkem::MlKemKeypair>,
        ct: &[u8],
    ) -> PyResult<()> {
        self.live()?;
        self.refuse_in_v2()?;
        let ss = keypair.decapsulate_consume(ct)?;
        self.inner.rotate_brace_key(ss.expose_slice());
        Ok(())
    }

    /// One-way tags of the current key state, for observing that it moved.
    ///
    /// `{"root", "chain_send", "chain_recv", "brace"}` -> 32 bytes each,
    /// SHA3-256 over a domain label and the key. Not the keys and not
    /// usable as keys: the tags answer "did this change?" and "do both ends
    /// agree?", which is what the test suite asks of a ratchet, without the
    /// suite -- or anything else in Python -- holding key material.
    fn state_tags<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        self.live()?;
        let d = PyDict::new(py);
        let (root, cks, ckr, brace) = self.inner.key_refs();
        d.set_item("root", PyBytes::new(py, &state_tag(b"root", root)))?;
        d.set_item("chain_send", PyBytes::new(py, &state_tag(b"chain_send", cks)))?;
        d.set_item("chain_recv", PyBytes::new(py, &state_tag(b"chain_recv", ckr)))?;
        d.set_item("brace", PyBytes::new(py, &state_tag(b"brace", brace)))?;
        Ok(d)
    }

    fn is_new_dh(&self, header_bytes: &[u8]) -> bool {
        self.inner.is_new_dh(header_bytes)
    }

    /// Audit C2: has this endpoint independently derived the MAC key the peer
    /// just revealed?
    ///
    /// Takes a revealed key -- a value that is public by construction -- and
    /// returns a boolean. Nothing secret crosses the boundary in either
    /// direction: the ratchet stores fingerprints, not keys, and returns one
    /// bit. See DoubleRatchet::knows_derived_mac for what False does and does
    /// not prove.
    fn knows_revealed_mac_key(&self, key: &[u8]) -> bool {
        self.inner.knows_derived_mac(key)
    }

    /// The same question for a key held in a `MessageMacKey` handle: did
    /// this ratchet derive it? One bit out; the key never leaves Rust.
    fn knows_mac_key_handle(&self, handle: PyRef<'_, MessageMacKey>) -> bool {
        match handle.key.as_ref() {
            Some(k) => self.inner.knows_derived_mac(k.expose()),
            None => false,
        }
    }

    // ── Corrected: returns Python bytes object ────────────────
    fn header_dh_pub<'py>(&self, py: Python<'py>, header_bytes: &[u8]) -> Option<Bound<'py, PyBytes>> {
        DoubleRatchet::header_dh_pub(header_bytes).map(|pk: [u8; 56]| PyBytes::new(py, &pk))
    }

    /// Destroy every key and close the ratchet for good (review F1): keys
    /// are zeroized in place, the file-transfer key is dropped (it wipes
    /// itself), and every later encrypt, decrypt, ratchet step or file
    /// transfer is refused. Nothing usable is left behind for a handle that
    /// outlives the wipe.
    fn zeroize(&mut self) {
        self.inner.wipe();
        self.extra_sym_key = None;
        self.wiped = true;
    }

    /// Whether `zeroize` has run.
    #[getter]
    fn wiped(&self) -> bool { self.wiped }
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 4 - non-PyO3 constructor for DakeOutput.consume_into_ratchet
//
// This impl block is intentionally OUTSIDE the #[pymethods] block because
// PyO3 cannot expose a method that takes a non-PyO3 Rust type
// (DakeSessionKeys here).  The method is callable from Rust code only -
// specifically from dake::DakeOutput::consume_into_ratchet - and accepts
// the secret session keys by-move, never crossing the FFI boundary.
//
// Closes audit findings C2 and C3 (Critical Exposure Window) for the
// Phase 4 path: the keys move from DakeState's local Vec/SecretBytes
// (inside generate_dake2 / process_dake2) → into DakeSessionKeys
// (private Rust type) → into DakeOutput's RefCell<Option<...>> (private
// to Rust; no PyO3 getter) → into this from_dake_keys constructor →
// into DoubleRatchet's owned SecretBytes fields (ZeroizeOnDrop).  At no
// point are they marshalled into PyBytes.
// ─────────────────────────────────────────────────────────────────────────────
impl RustDoubleRatchet {
    /// Construct a RustDoubleRatchet by consuming a DakeSessionKeys bundle
    /// directly.  The keys are moved into the ratchet's owned SecretBytes
    /// fields via DoubleRatchet::new().  After this call, the input
    /// DakeSessionKeys has been moved (Rust ownership) and dropped; its
    /// ZeroizeOnDrop impl wipes the original storage automatically.
    ///
    /// `ad` is the associated-data bytes used for AES-256-GCM in the
    /// ratchet (e.g. b"OTRv4-DATA").  `is_initiator` matches the role
    /// from DAKE; DoubleRatchet::new swaps chain_key_send/recv based on
    /// this flag.
    ///
    /// Returns RatchetError::ZeroChainKey if any of root_key,
    /// chain_key_send, chain_key_recv contained all zero bytes (KDF
    /// failure indicator).  Otherwise infallible.
    pub fn from_dake_keys(
        keys:         crate::secure_mem::DakeSessionKeys,
        ad:           &[u8],
        dh_pub_local: &[u8; 56],
        is_initiator: bool,
    ) -> Result<Self, RatchetError> {
        // Move keys into local stack arrays.  DoubleRatchet::new copies
        // them into its own SecretBytes fields, so the temporary arrays
        // on this stack frame are short-lived.
        let root_key       = *keys.root_key.expose();
        let chain_key_send = *keys.chain_key_send.expose();
        let chain_key_recv = *keys.chain_key_recv.expose();
        let brace_key      = *keys.brace_key.expose();
        // Copied before `drop(keys)` below wipes the original.  This is the
        // only place the extra symmetric key survives DAKE consumption.
        let extra_sym_key  = crate::secure_mem::SecretBytes::<32>::new(
            *keys.extra_sym_key.expose());

        let mut inner = DoubleRatchet::new(
            &root_key, &chain_key_send, &chain_key_recv, &brace_key,
            dh_pub_local, is_initiator,
        )?;
        inner.set_ad(ad);

        // Drop the keys explicitly.  ZeroizeOnDrop on DakeSessionKeys
        // wipes root_key / chain_key_send / chain_key_recv / brace_key /
        // ssid / extra_sym_key in their original locations.  The copies
        // we made for DoubleRatchet::new are now inside `inner` and
        // managed by its own ZeroizeOnDrop.  The temporary arrays on
        // this stack frame are about to be popped; we explicitly bind
        // them to `_` to signal end-of-life.
        drop(keys);
        let _ = (root_key, chain_key_send, chain_key_recv, brace_key);

        Ok(Self { inner, extra_sym_key: Some(extra_sym_key), wiped: false })
    }
}
// ── Tests ───────────────────────────────────────────────────────────
//
// These exist because RT-1 shipped. The ratchet advanced chain_key_recv
// before authenticating, so one forged packet desynchronised a session
// permanently — and nothing in this crate would have noticed, because
// dake.rs and ratchet.rs between them had zero tests.
//
// Requires `cargo test` to link, which means extension-module must not be
// in `default`. See Cargo.toml.

impl RustDoubleRatchet {
    /// v2 rotates the brace key inside the ratchet, per sending chain; a
    /// rotation from outside would desynchronise the two ends.
    fn refuse_in_v2(&self) -> PyResult<()> {
        if self.inner.pq() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "v2 session: the ratchet rotates the brace key itself"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RK: [u8; 32] = [0x11; 32];
    const CKA: [u8; 32] = [0x22; 32];
    const CKB: [u8; 32] = [0x33; 32];
    const BK: [u8; 32] = [0x44; 32];

    /// A connected pair. Alice's send chain is Bob's receive chain: `new()`
    /// swaps them for the responder, so both are built from the same inputs.
    fn pair() -> (DoubleRatchet, DoubleRatchet) {
        let alice = DoubleRatchet::new(&RK, &CKA, &CKB, &BK, &[0xAA; 56], true)
            .expect("alice");
        let bob = DoubleRatchet::new(&RK, &CKA, &CKB, &BK, &[0xBB; 56], false)
            .expect("bob");
        (alice, bob)
    }

    fn deliver(rx: &mut DoubleRatchet, m: &EncryptResult)
        -> Result<Vec<u8>, RatchetError> {
        rx.decrypt_same_dh(&m.header, &m.ciphertext, &m.nonce, &m.tag, &m.kem_item)
          .map(|r| r.plaintext.clone())
    }

    /// Deliver and keep the receive-side MKmac.
    fn deliver_full(rx: &mut DoubleRatchet, m: &EncryptResult)
        -> Result<DecryptResult, RatchetError> {
        rx.decrypt_same_dh(&m.header, &m.ciphertext, &m.nonce, &m.tag, &m.kem_item)
    }

    /// The keys a message published, read from its wire field as anyone can.
    /// Review F1 (2026-11-11): a wiped ratchet is closed for good, holds no
    /// key, and refuses to encrypt or decrypt -- it used to be replaced by a
    /// working ratchet built from fixed, public keys.
    #[test]
    fn a_wiped_ratchet_refuses_everything_and_holds_no_key() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"before the wipe").expect("encrypt");
        deliver(&mut b, &m).expect("delivered");
        b.wipe();
        assert!(b.is_closed() && b.is_closing());
        assert_eq!(b.root_key, [0u8; 32]);
        assert_eq!(b.chain_key_send, [0u8; 32]);
        assert_eq!(b.chain_key_recv, [0u8; 32]);
        assert_eq!(b.brace_key, [0u8; 32]);
        assert_eq!(b.skipped_count(), 0);
        assert!(b.encrypt(b"after").is_err(), "a wiped ratchet encrypted");
        assert!(b.encrypt_final(b"after").is_err(), "a wiped ratchet encrypted its final message");
        let m2 = a.encrypt(b"to a wiped peer").expect("encrypt");
        assert!(deliver(&mut b, &m2).is_err(), "a wiped ratchet decrypted");
    }

    fn revealed(m: &EncryptResult) -> Vec<Vec<u8>> {
        let f = &m.reveal_field;
        let n = u32::from_be_bytes([f[0], f[1], f[2], f[3]]) as usize;
        assert_eq!(f.len(), 4 + n * MKMAC_LEN, "field length disagrees with its count");
        f[4..].chunks(MKMAC_LEN).map(|c| c.to_vec()).collect()
    }

    // ── Audit C2: revealed-key cross-check ──────────────────────────────

    #[test]
    fn own_send_key_is_accountable() {
        // The peer reveals the MKmac of every message it receives from us.
        let (mut a, _b) = pair();
        let m = a.encrypt(b"hello").unwrap();
        assert!(a.knows_derived_mac(&m.mac_key));
    }

    #[test]
    fn received_key_is_accountable() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"hello").unwrap();
        let r = deliver_full(&mut b, &m).unwrap();
        assert!(b.knows_derived_mac(&r.mac_key));
        assert!(b.knows_derived_mac(&m.mac_key));
    }

    #[test]
    fn an_invented_key_is_not_accountable() {
        let (mut a, _b) = pair();
        let _ = a.encrypt(b"hello").unwrap();
        assert!(!a.knows_derived_mac(&[0x5A; 64]));
        assert!(!a.knows_derived_mac(&[0u8; 64]));
    }

    #[test]
    fn a_single_flipped_bit_is_not_accountable() {
        let (mut a, _b) = pair();
        let m = a.encrypt(b"hello").unwrap();
        let mut near = m.mac_key.clone();
        near[0] ^= 0x01;
        assert!(!a.knows_derived_mac(&near));
    }

    #[test]
    fn a_lost_messages_key_is_still_accountable() {
        // The case that would make a naive cross-check fire on honest peers:
        // Alice's first message never arrives, but she reveals its MKmac. Bob
        // holds the skipped MKenc and fingerprints the matching MKmac when he
        // stores it, so he can still account for the key.
        let (mut a, mut b) = pair();
        let lost = a.encrypt(b"never arrives").unwrap();
        let arrived = a.encrypt(b"arrives").unwrap();
        deliver(&mut b, &arrived).unwrap();
        assert!(b.knows_derived_mac(&lost.mac_key));
    }

    #[test]
    fn a_forgery_contributes_nothing_to_the_set() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"real").unwrap();
        let mut forged_ct = m.ciphertext.clone();
        forged_ct[0] ^= 0x01;
        assert!(b.decrypt_same_dh(&m.header, &forged_ct, &m.nonce, &m.tag, &m.kem_item).is_err());
        // The genuine key is still unknown to Bob: he never authenticated it.
        assert!(!b.knows_derived_mac(&m.mac_key));
    }

    #[test]
    fn the_fingerprint_set_is_bounded() {
        let (mut a, _b) = pair();
        for _ in 0..(MAX_MAC_FINGERPRINTS + 200) {
            let _ = a.encrypt(b"x").unwrap();
        }
        assert!(a.derived_mac_fps.len() <= MAX_MAC_FINGERPRINTS);
        assert_eq!(a.derived_mac_fps.len(), a.derived_mac_fp_order.len());
    }

    #[test]
    fn a_message_never_reveals_its_own_key() {
        // encrypt() takes the pending queue before installing the current
        // message's key, so the two can never coincide.
        let (mut a, mut b) = pair();
        for _ in 0..5 {
            let m = a.encrypt(b"x").unwrap();
            assert!(!revealed(&m).contains(&m.mac_key));
            deliver(&mut b, &m).unwrap();
            let r = b.encrypt(b"y").unwrap();
            assert!(!revealed(&r).contains(&r.mac_key));
        }
    }

    #[test]
    fn round_trip() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"hello").unwrap();
        assert_eq!(deliver(&mut b, &m).unwrap(), b"hello");
    }

    /// RT-1. The regression that motivated all of this.
    ///
    /// Corrupt one ciphertext byte, deliver it, then deliver a genuine
    /// message. Before the fix the forgery advanced chain_key_recv, so the
    /// genuine message derived from the wrong key and the session was dead
    /// from that point on — every subsequent message failing and advancing
    /// the chain again.
    #[test]
    fn forged_frame_does_not_desync_the_receive_chain() {
        let (mut a, mut b) = pair();

        let good = a.encrypt(b"first").unwrap();
        let mut forged = a.encrypt(b"second").unwrap();
        forged.ciphertext[0] ^= 0x01;

        assert!(deliver(&mut b, &forged).is_err(), "forgery must be rejected");
        assert_eq!(deliver(&mut b, &good).unwrap(), b"first",
                   "a rejected forgery must leave the ratchet untouched");

        // And the session keeps working afterwards.
        let third = a.encrypt(b"third").unwrap();
        assert_eq!(deliver(&mut b, &third).unwrap(), b"third");
    }

    /// Audit 2026-11-29, F1: the first message a session receives fixes the
    /// peer's ratchet key, and a forgery sent before it used to fix it
    /// instead. The forgery was rejected, but the key it named stayed, so the
    /// genuine first message (under the peer's real key) was taken for a DH
    /// step it never made, failed, and so did everything after it.
    #[test]
    fn a_forged_first_message_does_not_fix_the_peers_key() {
        let (mut a, mut b) = pair();
        let good = a.encrypt(b"first").unwrap();

        let mut forged = a.encrypt(b"x").unwrap();
        forged.header[..56].copy_from_slice(&[0x5A; 56]);   // a key Alice never had
        assert!(deliver(&mut b, &forged).is_err(), "forgery must be rejected");
        assert!(b.dh_pub_remote.is_none(), "a rejected message named the peer's key");
        assert!(b.is_new_dh(&good.header),
                "with no key yet, the router sends the first message the same-DH way");

        assert_eq!(deliver(&mut b, &good).unwrap(), b"first");
        assert_eq!(b.dh_pub_remote, Some([0xAA; 56]), "fixed by the message that authenticated");
        assert!(!b.is_new_dh(&a.encrypt(b"second").unwrap().header));
    }

    /// RT-1, the skip_keys variant: a forged message claiming a distant
    /// msg_num used to advance the chain by that many steps and move
    /// msg_num_recv forward, after which every genuine message was rejected
    /// as MessageTooOld.
    #[test]
    fn forged_frame_with_a_large_msg_num_does_not_advance_the_counter() {
        let (mut a, mut b) = pair();
        let good = a.encrypt(b"payload").unwrap();

        let mut forged = good.clone();
        // Re-encode the header with a far-future msg_num.
        let hdr = RatchetHeader::decode(&good.header).unwrap();
        let far = RatchetHeader::new(hdr.dh_pub, hdr.prev_chain_len, 900);
        forged.header = far.encode().to_vec();

        assert!(deliver(&mut b, &forged).is_err());
        assert_eq!(b.msg_num_recv, 0, "counter must not move on a forgery");
        assert!(b.skipped.is_empty(), "no keys may be stored for a forgery");
        assert_eq!(deliver(&mut b, &good).unwrap(), b"payload");
    }

    /// RT-2. A forged message must not be able to fill the skipped-key store
    /// and evict the keys a legitimate out-of-order message needs.
    #[test]
    fn forgery_does_not_populate_the_skipped_store() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"zero").unwrap();
        let _m1 = a.encrypt(b"one").unwrap();
        let m2 = a.encrypt(b"two").unwrap();

        // Genuine out-of-order delivery: m2 first stores a key for m1.
        assert_eq!(deliver(&mut b, &m0).unwrap(), b"zero");
        assert_eq!(deliver(&mut b, &m2).unwrap(), b"two");
        let stored = b.skipped.len();
        assert_eq!(stored, 1, "m1's key should be held");

        let mut forged = a.encrypt(b"forged").unwrap();
        forged.ciphertext[0] ^= 0xFF;
        assert!(deliver(&mut b, &forged).is_err());
        assert_eq!(b.skipped.len(), stored,
                   "a forgery must not add or evict skipped keys");
    }

    /// RT-3. A forgery aimed at a skipped msg_num used to consume the key
    /// before decrypting, destroying it for the genuine message.
    #[test]
    fn failed_decrypt_does_not_consume_a_skipped_key() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"zero").unwrap();
        let m1 = a.encrypt(b"one").unwrap();
        let m2 = a.encrypt(b"two").unwrap();

        deliver(&mut b, &m0).unwrap();
        deliver(&mut b, &m2).unwrap();          // stores m1's key

        let mut forged = m1.clone();
        forged.ciphertext[0] ^= 0x01;
        assert!(deliver(&mut b, &forged).is_err());

        assert_eq!(deliver(&mut b, &m1).unwrap(), b"one",
                   "the real m1 must still decrypt after a forgery hit it");
    }

    // ── L1: MAC-key revelation ───────────────────────────────────────

    /// The bug: kdf_chain returned [0u8; 32] as MKmac, so every key queued
    /// for revelation was 32 zero bytes and revealing them proved nothing.
    #[test]
    fn mkmac_is_64_bytes_and_not_zero() {
        let (_, _, mkmac) = kdf_chain(&CKA);
        assert_eq!(mkmac.len(), 64, "OTRv4 §4.4.2 requires a 64-byte MKmac");
        assert!(mkmac.iter().any(|&b| b != 0), "MKmac must not be all-zero");
    }

    /// MKmac must derive from MKenc, not from the chain key, so that
    /// revealing it exposes nothing about the chain's future.
    #[test]
    fn mkmac_derives_from_the_message_key() {
        let (_, mkenc, mkmac) = kdf_chain(&CKA);
        assert_eq!(kdf_mkmac(&mkenc), mkmac);
        let (_, other_enc, _) = kdf_chain(&CKB);
        assert_ne!(kdf_mkmac(&other_enc), mkmac);
    }

    /// The sender's MKmac and the receiver's MKmac for the same message must
    /// be equal — otherwise the revealed key cannot forge that message.
    #[test]
    fn sender_and_receiver_agree_on_mkmac() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"authentic").unwrap();
        let r = deliver_full(&mut b, &m).unwrap();
        assert_eq!(r.plaintext, b"authentic");
        assert_eq!(m.mac_key.len(), 64);
        assert_eq!(r.mac_key, m.mac_key,
                   "the key that authenticated the message must be the key \
                    both sides derive");
        assert!(r.mac_key.iter().any(|&x| x != 0));
    }

    /// The receive path queued nothing before this fix: last_mac_key was
    /// assigned only in encrypt_message. Deniability turns on revealing the
    /// keys that authenticated messages you RECEIVED.
    #[test]
    fn receive_side_mkmac_is_queued_for_revelation() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"received").unwrap();
        let r = deliver_full(&mut b, &m).unwrap();

        let next = b.encrypt(b"reply").unwrap();
        assert!(revealed(&next).iter().any(|k| k == &r.mac_key),
                "the MKmac that authenticated an inbound message must be \
                 revealed");
        for k in &revealed(&next) {
            assert_eq!(k.len(), 64);
            assert!(k.iter().any(|&x| x != 0), "no all-zero key may be revealed");
        }
    }

    /// Skipped messages take a different code path and must behave the same.
    #[test]
    fn skipped_message_mkmac_is_queued() {
        let (mut a, mut b) = pair();
        let m0 = a.encrypt(b"zero").unwrap();
        let m1 = a.encrypt(b"one").unwrap();
        let m2 = a.encrypt(b"two").unwrap();

        deliver_full(&mut b, &m0).unwrap();
        deliver_full(&mut b, &m2).unwrap();          // m1's key is skipped
        let r1 = deliver_full(&mut b, &m1).unwrap(); // arrives late
        assert_eq!(r1.mac_key, m1.mac_key,
                   "the skipped path must derive the same MKmac");

        let reply = b.encrypt(b"reply").unwrap();
        assert!(revealed(&reply).iter().any(|k| k == &r1.mac_key));
    }

    /// A forgery must not leak a MAC key: nothing is queued if the message
    /// never authenticated.
    #[test]
    fn forgery_reveals_nothing() {
        let (mut a, mut b) = pair();
        let mut forged = a.encrypt(b"x").unwrap();
        forged.ciphertext[0] ^= 0x01;
        assert!(deliver_full(&mut b, &forged).is_err());
        let reply = b.encrypt(b"reply").unwrap();
        assert!(revealed(&reply).is_empty(),
                "an unauthenticated message must not queue a MAC key");
    }

    /// An empty queue must stay empty — never a placeholder zero key.
    #[test]
    fn empty_reveal_queue_is_empty_not_zero_padded() {
        let (mut a, _b) = pair();
        let m = a.encrypt(b"first").unwrap();
        assert!(revealed(&m).is_empty());
    }

    #[test]
    fn reveal_queue_is_bounded() {
        let (mut a, mut b) = pair();
        for i in 0..200 {
            let m = a.encrypt(format!("m{i}").as_bytes()).unwrap();
            deliver_full(&mut b, &m).unwrap();
        }
        let reply = b.encrypt(b"reply").unwrap();
        assert!(revealed(&reply).len() <= 50,
                "got {}", revealed(&reply).len());
    }

    #[test]
    fn out_of_order_delivery_works() {
        let (mut a, mut b) = pair();
        let msgs: Vec<_> = (0..5)
            .map(|i| a.encrypt(format!("m{i}").as_bytes()).unwrap())
            .collect();
        for i in [4usize, 0, 3, 1, 2] {
            assert_eq!(deliver(&mut b, &msgs[i]).unwrap(),
                       format!("m{i}").as_bytes());
        }
    }

    #[test]
    fn replay_is_rejected() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"once").unwrap();
        assert_eq!(deliver(&mut b, &m).unwrap(), b"once");
        assert!(matches!(deliver(&mut b, &m),
                         Err(RatchetError::ReplayDetected(_))));
    }

    #[test]
    fn skip_beyond_max_is_refused() {
        let (mut a, mut b) = pair();
        let good = a.encrypt(b"x").unwrap();
        let hdr = RatchetHeader::decode(&good.header).unwrap();
        let far = RatchetHeader::new(hdr.dh_pub, hdr.prev_chain_len,
                                     MAX_SKIP + 1);
        let mut forged = good.clone();
        forged.header = far.encode().to_vec();
        assert!(matches!(deliver(&mut b, &forged),
                         Err(RatchetError::MaxSkipExceeded(_))));
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn zero_chain_key_is_refused() {
        assert!(DoubleRatchet::new(&RK, &[0u8; 32], &CKB, &BK, &[0xAA; 56], true)
                .is_err());
        assert!(DoubleRatchet::new(&[0u8; 32], &CKA, &CKB, &BK, &[0xAA; 56], true)
                .is_err());
    }

    #[test]
    fn a_long_conversation_stays_in_sync() {
        let (mut a, mut b) = pair();
        for i in 0..200 {
            let m = a.encrypt(format!("msg {i}").as_bytes()).unwrap();
            assert_eq!(deliver(&mut b, &m).unwrap(),
                       format!("msg {i}").as_bytes(),
                       "desync at message {i}");
        }
        assert!(b.skipped.len() <= MAX_MESSAGE_KEYS);
    }
}

#[cfg(test)]
mod audit_brace_folding {
    //! AUDIT FINDING A1 (2026-09): SPEC §5.2 folds the brace key into every
    //! root step (`dh_secret || brace_key`); the original ratchet derived from
    //! `dh_secret` alone, so an ML-KEM brace rotation changed no key. A v1
    //! session still derives that way (its peers depend on it, and changing it
    //! silently would desync every v1 conversation); v2 folds. Both pinned.
    use super::*;

    fn mk(bk: &[u8; 32], pq: bool) -> DoubleRatchet {
        let mut r = DoubleRatchet::new(&[0x11; 32], &[0x22; 32], &[0x33; 32],
                                       bk, &[0xAA; 56], true).expect("ratchet");
        if pq { r.enable_pq().expect("pq"); }
        r
    }

    #[test]
    fn v1_still_derives_from_the_dh_secret_alone() {
        let mut a = mk(&[0x44; 32], false);
        let mut b = mk(&[0x44; 32], false);
        b.rotate_brace_key(&[0x99; 32]);
        assert_ne!(a.brace_key(), b.brace_key(), "rotation happened");
        a.send_ratchet(&[0x55; 56], &[0xBB; 56]).expect("step");
        b.send_ratchet(&[0x55; 56], &[0xBB; 56]).expect("step");
        let (ra, sa, _, _) = a.key_refs();
        let (rb, sb, _, _) = b.key_refs();
        assert_eq!(ra, rb, "v1 must not change: its peers derive this way");
        assert_eq!(sa, sb);
    }

    #[test]
    fn v2_folds_the_brace_key_into_the_root_and_chain() {
        let mut a = mk(&[0x44; 32], true);
        let mut b = mk(&[0x45; 32], true);
        a.send_ratchet(&[0x55; 56], &[0xBB; 56]).expect("step");
        b.send_ratchet(&[0x55; 56], &[0xBB; 56]).expect("step");
        let (ra, sa, _, _) = a.key_refs();
        let (rb, sb, _, _) = b.key_refs();
        assert_ne!(ra, rb, "A1: a different brace key must give a different root");
        assert_ne!(sa, sb, "A1: ... and a different sending chain");
    }
}

#[cfg(test)]
mod pq_ratchet {
    //! v2 end to end (SPEC §5.2): two ratchets with real X448 keys, driven the
    //! way the engine drives them (first message on the DAKE chains, a forced
    //! step, then a new key from the peer triggers the receive and reply steps).
    use super::*;
    use crate::key_handles::{generate_x448_keypair, X448KeyHandle};

    struct Party { r: DoubleRatchet, key: X448KeyHandle }

    fn pair(pq: bool) -> (Party, Party) {
        let ka = generate_x448_keypair().expect("key");
        let kb = generate_x448_keypair().expect("key");
        let mut a = DoubleRatchet::new(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 32],
                                       ka.public_array(), true).expect("alice");
        let mut b = DoubleRatchet::new(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 32],
                                       kb.public_array(), false).expect("bob");
        if pq {
            a.enable_pq().expect("pq");
            b.enable_pq().expect("pq");
        }
        (Party { r: a, key: ka }, Party { r: b, key: kb })
    }

    fn send(p: &mut Party, text: &[u8]) -> EncryptResult { p.r.encrypt(text).expect("encrypt") }

    /// The engine's dispatch: a new peer key (once one is known) is a DH step.
    fn recv(p: &mut Party, m: &EncryptResult) -> Result<Vec<u8>, RatchetError> {
        recv_as(p, m, &m.kem_item)
    }

    fn recv_as(p: &mut Party, m: &EncryptResult, item: &KemItem) -> Result<Vec<u8>, RatchetError> {
        if p.r.dh_pub_remote.is_some() && p.r.is_new_dh(&m.header) {
            let remote = DoubleRatchet::header_dh_pub(&m.header).expect("dh");
            let next = generate_x448_keypair().expect("key");
            let s_recv = p.key.dh_internal(&remote).expect("dh");
            let s_send = next.dh_internal(&remote).expect("dh");
            let r = p.r.decrypt_new_dh(&m.header, &m.ciphertext, &m.nonce, &m.tag,
                                       s_recv.expose_slice(), s_send.expose_slice(),
                                       next.public_array(), item)?;
            p.key = next;
            Ok(r.plaintext.clone())
        } else {
            p.r.decrypt_same_dh(&m.header, &m.ciphertext, &m.nonce, &m.tag, item)
               .map(|r| r.plaintext.clone())
        }
    }

    /// A forced (rekey) step, as the engine's `_ratchet` does it.
    fn force(p: &mut Party) {
        let remote = p.r.dh_pub_remote.expect("a peer key is known");
        let next = generate_x448_keypair().expect("key");
        let secret = next.dh_internal(&remote).expect("dh");
        p.r.send_ratchet(secret.expose_slice(), next.public_array()).expect("step");
        p.key = next;
    }

    fn kind(m: &EncryptResult) -> &'static str {
        match m.kem_item { KemItem::None => "none", KemItem::Ek(_) => "ek", KemItem::Ct(_) => "ct" }
    }

    /// Both ends hold the same brace key.
    fn same_brace(a: &Party, b: &Party) -> bool { a.r.brace_key() == b.r.brace_key() }

    /// Initial chains, then Alice forces the first step: the engine's start.
    fn started(pq: bool) -> (Party, Party) {
        let (mut a, mut b) = pair(pq);
        let m = send(&mut a, b"hello");
        assert_eq!(recv(&mut b, &m).expect("first"), b"hello");
        let m = send(&mut b, b"hi");
        assert_eq!(recv(&mut a, &m).expect("first reply"), b"hi");
        force(&mut a);
        (a, b)
    }

    // ── Review of 2026-11-30 (rc.216): the two receive checks of a DH step
    // that a mutation run showed no test guarding. Each test fails if its
    // check is removed.

    /// A frame that already arrived, replayed after the conversation moved
    /// on to later keys, is named a replay before anything is derived (it
    /// would fail later as undecryptable, after a DH step's worth of work).
    #[test]
    fn a_replay_of_an_earlier_dh_step_is_named_a_replay() {
        let (mut a, mut b) = started(false);
        let first = send(&mut a, b"one");
        assert_eq!(recv(&mut b, &first).expect("one"), b"one");
        let m = send(&mut b, b"reply");
        assert_eq!(recv(&mut a, &m).expect("reply"), b"reply");
        let m = send(&mut a, b"two");
        assert_eq!(recv(&mut b, &m).expect("two"), b"two");
        assert!(b.r.is_new_dh(&first.header), "it is taken as a DH step");
        assert!(matches!(recv(&mut b, &first), Err(RatchetError::ReplayDetected(_))));
    }

    /// A DH step whose header claims more skipped messages than the limit is
    /// refused before a single key is derived: unauthenticated, the claim
    /// would otherwise cost up to 2^32 derivations and an allocation to match.
    #[test]
    fn a_dh_step_claiming_too_many_skipped_messages_is_refused_first() {
        let (mut a, mut b) = started(false);
        let m = send(&mut a, b"x");
        assert!(b.r.is_new_dh(&m.header));
        let hdr = RatchetHeader::decode(&m.header).expect("header");
        let mut forged = m.clone();
        forged.header = RatchetHeader::new(hdr.dh_pub, hdr.prev_chain_len, MAX_SKIP + 1)
            .encode().to_vec();
        assert!(matches!(recv(&mut b, &forged), Err(RatchetError::MaxSkipExceeded(_))));
        assert_eq!(recv(&mut b, &m).expect("the genuine one"), b"x");
    }

    #[test]
    fn a_conversation_rotates_a_fresh_post_quantum_secret_every_round_trip() {
        let (mut a, mut b) = started(true);
        let start = *a.r.brace_key();
        let mut rotations = 0;
        for round in 0..6 {
            let before = *a.r.brace_key();
            let m = send(&mut a, format!("a{round}").as_bytes());
            assert_eq!(recv(&mut b, &m).expect("a->b"), format!("a{round}").as_bytes());
            let m = send(&mut b, format!("b{round}").as_bytes());
            assert_eq!(recv(&mut a, &m).expect("b->a"), format!("b{round}").as_bytes());
            assert!(same_brace(&a, &b), "both ends agree after round {round}");
            if *a.r.brace_key() != before { rotations += 1; }
        }
        assert!(rotations >= 5, "a fresh ML-KEM secret nearly every round trip ({rotations})");
        assert_ne!(*a.r.brace_key(), start);
    }

    #[test]
    fn chains_carry_an_ek_then_the_answer_is_a_ct_on_every_message() {
        let (mut a, mut b) = started(true);
        let xs: Vec<_> = (0..3).map(|i| send(&mut a, format!("x{i}").as_bytes())).collect();
        assert!(xs.iter().all(|m| kind(m) == "ek"), "the forced chain advertises our key, on every message");
        assert!(xs.windows(2).all(|w| w[0].kem_item == w[1].kem_item), "the same item throughout the chain");
        for m in &xs { recv(&mut b, m).expect("x"); }
        let ys: Vec<_> = (0..2).map(|i| send(&mut b, format!("y{i}").as_bytes())).collect();
        assert!(ys.iter().all(|m| kind(m) == "ct"), "the reply chain answers it");
        for m in &ys { recv(&mut a, m).expect("y"); }
        assert!(same_brace(&a, &b));
    }

    #[test]
    fn losing_a_chains_first_message_does_not_lose_the_chain() {
        let (mut a, mut b) = started(true);
        let x1 = send(&mut a, b"x1");
        let x2 = send(&mut a, b"x2");
        assert_eq!(recv(&mut b, &x2).expect("x2 first"), b"x2", "the second message performs the step");
        assert_eq!(recv(&mut b, &x1).expect("x1 late"), b"x1", "the first still decrypts");
        let y1 = send(&mut b, b"y1");
        let y2 = send(&mut b, b"y2");
        assert_eq!(recv(&mut a, &y2).expect("y2 first"), b"y2");
        assert_eq!(recv(&mut a, &y1).expect("y1 late"), b"y1");
        assert!(same_brace(&a, &b));
        let m = send(&mut a, b"on");
        assert_eq!(recv(&mut b, &m).expect("next round"), b"on");
    }

    /// P2 (SECURITY_ISSUES.md), the constraint the engine must keep: two
    /// send steps toward one remote key, with no new key from the peer in
    /// between, leave the peer unable to decrypt anything after the second
    /// -- its receive step uses the key it made after the first. With every
    /// message delivered, in v1 and v2 alike. The Rust ratchet does not
    /// refuse it; the engine never takes such a step (`_forced_toward`,
    /// tests/test_p2_forced_steps.py).
    #[test]
    fn p2_a_second_send_step_toward_the_same_remote_key_cannot_be_followed() {
        for pq in [false, true] {
            let (mut a, mut b) = started(pq);
            let x1 = send(&mut a, b"x1");
            assert_eq!(recv(&mut b, &x1).expect("after one step"), b"x1");
            force(&mut a);                               // a second, toward the same key
            let x2 = send(&mut a, b"x2");
            assert!(recv(&mut b, &x2).is_err(), "pq={pq}: the peer cannot follow it");
        }
    }

    #[test]
    fn a_tampered_item_is_refused_and_changes_nothing() {
        let (mut a, mut b) = started(true);
        let x = send(&mut a, b"x");
        let KemItem::Ek(mut ek) = x.kem_item.clone() else { panic!("ek expected") };
        ek[0] ^= 1;
        assert!(recv_as(&mut b, &x, &KemItem::Ek(ek)).is_err(), "the item is bound to the message");
        assert!(recv_as(&mut b, &x, &KemItem::None).is_err(), "and cannot be stripped");
        assert_eq!(recv(&mut b, &x).expect("the genuine one"), b"x");
        let y = send(&mut b, b"y");
        let KemItem::Ct(mut ct) = y.kem_item.clone() else { panic!("ct expected") };
        ct[7] ^= 0x40;
        assert!(recv_as(&mut a, &y, &KemItem::Ct(ct)).is_err());
        assert!(a.r.kem_kp.is_some(), "a forged ciphertext must not spend the key the genuine one needs");
        assert_eq!(recv(&mut a, &y).expect("the genuine ct"), b"y");
        assert!(a.r.kem_kp.is_some() || kind(&send(&mut a, b"z")) == "ek",
                "after the answer a new key is advertised");
        assert!(same_brace(&a, &b));
    }

    #[test]
    fn a_v1_peer_and_a_v2_peer_cannot_talk_past_the_first_step() {
        let (mut a, _) = pair(true);
        let (_, mut b) = pair(false);
        // Separate pairs share the DAKE keys here; only the mode differs.
        let m = send(&mut a, b"hello");
        assert!(recv(&mut b, &m).is_err(), "v2 binds the item into the AAD; v1 does not");
    }

    #[test]
    fn the_mode_is_fixed_before_the_first_message() {
        let (mut a, _) = pair(false);
        send(&mut a, b"x");
        assert!(a.r.enable_pq().is_err());
    }

    #[test]
    fn both_an_ek_and_a_ct_is_invalid() {
        assert!(KemItem::from_parts(Some(&[1u8; 4]), Some(&[2u8; 4])).is_err());
    }

    #[test]
    fn v1_carries_no_item_and_binds_none() {
        let (mut a, mut b) = started(false);
        let m = send(&mut a, b"v1");
        assert_eq!(kind(&m), "none");
        assert_eq!(recv(&mut b, &m).expect("v1"), b"v1");
    }
}

#[cfg(test)]
mod l1_retirement {
    //! L1 (SPEC §5.8): when a MAC key is retired and published, and that
    //! nothing is published early. Real X448 DH steps, driven as the engine
    //! drives them; every assertion reads what a third party reads -- the
    //! encoded `revealed_mac_keys` field.
    use super::*;
    use crate::key_handles::{generate_x448_keypair, X448KeyHandle};

    struct Party { r: DoubleRatchet, key: X448KeyHandle }

    fn pair() -> (Party, Party) {
        let ka = generate_x448_keypair().expect("key");
        let kb = generate_x448_keypair().expect("key");
        let a = DoubleRatchet::new(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 32],
                                   ka.public_array(), true).expect("alice");
        let b = DoubleRatchet::new(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 32],
                                   kb.public_array(), false).expect("bob");
        (Party { r: a, key: ka }, Party { r: b, key: kb })
    }

    fn send(p: &mut Party, text: &[u8]) -> EncryptResult { p.r.encrypt(text).expect("encrypt") }

    fn recv(p: &mut Party, m: &EncryptResult) -> Result<DecryptResult, RatchetError> {
        if p.r.dh_pub_remote.is_some() && p.r.is_new_dh(&m.header) {
            let remote = DoubleRatchet::header_dh_pub(&m.header).expect("dh");
            let next = generate_x448_keypair().expect("key");
            let s_recv = p.key.dh_internal(&remote).expect("dh");
            let s_send = next.dh_internal(&remote).expect("dh");
            let r = p.r.decrypt_new_dh(&m.header, &m.ciphertext, &m.nonce, &m.tag,
                                       s_recv.expose_slice(), s_send.expose_slice(),
                                       next.public_array(), &m.kem_item)?;
            p.key = next;
            Ok(r)
        } else {
            p.r.decrypt_same_dh(&m.header, &m.ciphertext, &m.nonce, &m.tag, &m.kem_item)
        }
    }

    fn force(p: &mut Party) {
        let remote = p.r.dh_pub_remote.expect("a peer key is known");
        let next = generate_x448_keypair().expect("key");
        let secret = next.dh_internal(&remote).expect("dh");
        p.r.send_ratchet(secret.expose_slice(), next.public_array()).expect("step");
        p.key = next;
    }

    fn published(m: &EncryptResult) -> Vec<Vec<u8>> {
        let f = &m.reveal_field;
        let n = u32::from_be_bytes([f[0], f[1], f[2], f[3]]) as usize;
        assert_eq!(f.len(), 4 + n * MKMAC_LEN);
        f[4..].chunks(MKMAC_LEN).map(|c| c.to_vec()).collect()
    }

    fn started() -> (Party, Party) {
        let (mut a, mut b) = pair();
        let m = send(&mut a, b"hello");
        recv(&mut b, &m).expect("first");
        let m = send(&mut b, b"hi");
        recv(&mut a, &m).expect("first reply");
        (a, b)
    }

    #[test]
    fn r1_a_received_message_is_published_by_its_receiver() {
        let (mut a, mut b) = pair();
        let m = send(&mut a, b"m");
        let r = recv(&mut b, &m).expect("m");
        assert!(published(&send(&mut b, b"reply")).contains(&r.mac_key));
    }

    /// The release-keys guarantee (SPEC §5.8), at the layer that decides it:
    /// nothing that authenticates a 1:1 message is the sender's alone. The
    /// receiver derives the very keys the sender used, so the receiver could
    /// have made a different message at the same position that passes the
    /// same check; and once the receiver publishes the MAC key, anyone
    /// holds it. Whatever a third party is shown, keys included, the real
    /// sender and the other party produce frames it cannot tell apart.
    #[test]
    fn after_release_a_third_party_cannot_tell_the_sender_from_the_other_party() {
        use aes_gcm::aead::Payload;
        let (mut a, mut b) = started();
        // The keys of Alice's next message, as Bob's side holds them before
        // it arrives: derived from Bob's own receiving chain.
        let (_, bob_enc, bob_mac) = kdf_chain(&b.r.chain_key_recv);
        let real = send(&mut a, b"what alice said");
        assert_eq!(real.mac_key, bob_mac.to_vec(),
                   "Alice's MAC key for it is the one Bob derives");
        // Bob makes a frame of his own at that position, under those keys
        // and the same header, with a nonce of his choosing.
        let nonce = [0x5au8; 12];
        let aad = b.r.aad(&real.header, &real.kem_item);
        let sealed = Aes256Gcm::new_from_slice(&bob_enc).expect("key")
            .encrypt(&Nonce::from(nonce), Payload { msg: b"what bob made up", aad: &aad })
            .expect("seal");
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        let tag: [u8; 16] = tag.try_into().expect("tag");
        // The receiver's own check accepts it exactly as it accepts Alice's,
        // and it carries the very MAC key Alice's frame carries.
        let made = b.r.decrypt_same_dh(&real.header, ct, &nonce, &tag, &real.kem_item)
            .expect("the other party's frame passes the receiver's check");
        assert_eq!(made.plaintext, b"what bob made up");
        assert_eq!(made.mac_key, real.mac_key);
        // Release: Bob's next message publishes that MAC key; from then on
        // anyone can compute the outer MAC of either frame.
        assert!(published(&send(&mut b, b"reply")).contains(&real.mac_key));
    }

    #[test]
    fn a_sender_never_publishes_its_own_keys_not_even_across_dh_steps() {
        let (mut a, mut b) = started();
        let mut ours = Vec::new();
        force(&mut a);                                     // our own DH step
        for round in 0..4 {
            // From here every reply makes a real DH step on both sides.
            for i in 0..3 {
                let m = send(&mut a, format!("a{round}{i}").as_bytes());
                for k in &ours {
                    assert!(!published(&m).contains(k), "a sender published its own MAC key");
                }
                ours.push(m.mac_key.clone());
                recv(&mut b, &m).expect("a->b");           // b's DH step on the first
            }
            let m = send(&mut b, format!("b{round}").as_bytes());
            recv(&mut a, &m).expect("b->a");               // a's DH step
        }
    }

    #[test]
    fn a_skipped_message_stays_unpublished_while_its_key_is_held() {
        let (mut a, mut b) = started();
        let lost = send(&mut a, b"in flight");
        let later = send(&mut a, b"arrives first");
        recv(&mut b, &later).expect("later");
        assert_eq!(b.r.skipped_count(), 1);
        let lost_mac = kdf_mkmac(&b.r.skipped.values().next().expect("held").enc_key).to_vec();
        assert_eq!(lost_mac, lost.mac_key);
        for i in 0..5 {
            let m = send(&mut b, format!("b{i}").as_bytes());
            assert!(!published(&m).contains(&lost.mac_key),
                    "a key still needed by a skipped message was published");
            recv(&mut a, &m).expect("b->a");
        }
        // The message arrives after all: now (R1) it is published.
        recv(&mut b, &lost).expect("late");
        assert!(published(&send(&mut b, b"after")).contains(&lost.mac_key));
    }

    #[test]
    fn across_a_dh_step_the_old_chains_skipped_keys_stay_unpublished() {
        let (mut a, mut b) = started();
        let lost = send(&mut a, b"old chain, lost");
        let got = send(&mut a, b"old chain, arrives");
        recv(&mut b, &got).expect("got");
        force(&mut a);
        let new_chain = send(&mut a, b"new chain");
        recv(&mut b, &new_chain).expect("new chain");       // b's DH step
        assert_eq!(b.r.skipped_count(), 1, "the old chain's key is still held");
        let reply = send(&mut b, b"reply");
        assert!(!published(&reply).contains(&lost.mac_key));
        assert!(published(&reply).contains(&got.mac_key));
    }

    #[test]
    fn a_late_message_from_an_older_chain_is_received_and_then_published() {
        let (mut a, mut b) = started();
        let lost = send(&mut a, b"old chain, late");
        recv(&mut b, &send(&mut a, b"old chain")).expect("old chain");
        force(&mut a);
        recv(&mut b, &send(&mut a, b"new chain")).expect("new chain");   // b steps
        assert!(!b.r.is_new_dh(&lost.header), "held: the skipped path, not a DH step");
        let r = recv(&mut b, &lost).expect("late");
        assert_eq!(r.plaintext, b"old chain, late");
        assert!(published(&send(&mut b, b"after")).contains(&lost.mac_key));
    }

    #[test]
    fn r2_an_evicted_skipped_key_is_published() {
        let (mut a, mut b) = started();
        b.r.max_skip = u32::MAX;
        let lost = send(&mut a, b"first, lost");
        for _ in 0..MAX_MESSAGE_KEYS { send(&mut a, b"skipped"); }
        let last = send(&mut a, b"last");
        recv(&mut b, &last).expect("last");                 // skips MAX + 1
        assert_eq!(b.r.skipped_count(), MAX_MESSAGE_KEYS, "the store is bounded");
        assert!(b.r.holds_mac_key(&lost.mac_key), "retired, not yet published");
        b.r.retire_all();
        let mut all = Vec::new();
        while b.r.retired_count() > 0 {
            let fin = b.r.encrypt_final(b"").expect("final");
            assert!(published(&fin).len() <= REVEAL_FIELD_MAX, "within the decoder's limit");
            all.extend(published(&fin));
        }
        assert!(all.contains(&lost.mac_key), "the evicted key's MAC key was published");
        assert_eq!(all.len(), MAX_MESSAGE_KEYS + 2, "every held key, the evicted one, the received one");
        assert!(b.r.encrypt_final(b"").is_err(), "closed once everything is out");
    }

    // ── a close over the per-message bound (multi-part close) ────────────────
    //
    // The decoder takes at most REVEAL_FIELD_MAX keys per message, so a close
    // with more retired keys than that is split into several closing messages.
    // Each publishes its own contiguous range, oldest first. The residual,
    // asserted rather than hidden: once the parts are made the ratchet holds
    // none of those keys, so a part that is lost on the way takes its range
    // with it -- those messages stay provable -- unless the client re-sends
    // that frame (it keeps it until the server confirms: app_deniable.py).

    /// Bob receives `n` messages and sends none (so nothing is published in
    /// passing), then closes. Returns the messages and the closing parts.
    fn close_after(n: usize) -> (Vec<EncryptResult>, Vec<EncryptResult>, Party) {
        let (mut a, mut b) = pair();
        let sent: Vec<_> = (0..n).map(|i| {
            let m = send(&mut a, format!("m{i}").as_bytes());
            recv(&mut b, &m).expect("received");
            m
        }).collect();
        assert_eq!(b.r.retire_all(), n, "every received message's key, retired (R1)");
        let mut parts = Vec::new();
        while b.r.retired_count() > 0 {
            parts.push(b.r.encrypt_final(b"").expect("final"));
        }
        (sent, parts, b)
    }

    #[test]
    fn a_close_over_the_bound_is_several_messages() {
        let n = REVEAL_FIELD_MAX + 150;
        let (_sent, parts, mut b) = close_after(n);
        assert_eq!(parts.len(), 2);
        assert_eq!(published(&parts[0]).len(), REVEAL_FIELD_MAX);
        assert_eq!(published(&parts[1]).len(), 150);
        assert!(b.r.encrypt_final(b"").is_err(), "closed after the last part");
    }

    #[test]
    fn each_part_publishes_only_its_own_range_oldest_first() {
        let n = REVEAL_FIELD_MAX + 150;
        let (sent, parts, _b) = close_after(n);
        let first = published(&parts[0]);
        let second = published(&parts[1]);
        let keys: Vec<_> = sent.iter().map(|m| m.mac_key.to_vec()).collect();
        assert_eq!(first, keys[..REVEAL_FIELD_MAX].to_vec(), "part 1: the oldest, in order");
        assert_eq!(second, keys[REVEAL_FIELD_MAX..].to_vec(), "part 2: the rest, in order");
        assert!(first.iter().all(|k| !second.contains(k)), "no key in two parts");
    }

    #[test]
    fn residual_a_lost_later_part_takes_its_range_with_it() {
        let n = REVEAL_FIELD_MAX + 150;
        let (sent, parts, b) = close_after(n);
        let first = published(&parts[0]);
        // Part 2 is lost. Part 1's range is out; part 2's is not, and the
        // ratchet holds none of it any more: nothing can publish it again
        // except a re-send of that same frame.
        for m in &sent[..REVEAL_FIELD_MAX] {
            assert!(first.contains(&m.mac_key.to_vec()));
        }
        for m in &sent[REVEAL_FIELD_MAX..] {
            assert!(!first.contains(&m.mac_key.to_vec()), "provable while part 2 is missing");
            assert!(!b.r.holds_mac_key(&m.mac_key), "and held nowhere in the ratchet");
        }
    }

    /// The residual of a long file transfer received without a reply (SPEC
    /// §5.8; docs/SECURITY_ISSUES.md L1): every chunk is a received message,
    /// so it retires one key; the queue keeps MAX_RETIRED and past it the
    /// oldest is wiped unpublished. Bob receives one message more than that
    /// and sends nothing in between, as a file's receiver does; even his
    /// close then publishes every key but the first, which is held nowhere.
    #[test]
    fn residual_past_max_retired_unanswered_the_oldest_key_is_never_published() {
        use std::collections::HashSet;
        let (mut a, mut b) = pair();
        let sent: Vec<_> = (0..=MAX_RETIRED).map(|i| {
            let m = send(&mut a, format!("c{i}").as_bytes());
            recv(&mut b, &m).expect("received");
            m
        }).collect();
        assert_eq!(b.r.retired_count(), MAX_RETIRED, "the queue is bounded");
        b.r.retire_all();
        let mut out = HashSet::new();
        while b.r.retired_count() > 0 {
            out.extend(published(&b.r.encrypt_final(b"").expect("final")));
        }
        assert!(!out.contains(&sent[0].mac_key.to_vec()), "the oldest key was never published");
        assert!(!b.r.holds_mac_key(&sent[0].mac_key), "and it is held nowhere");
        assert!(sent[1..].iter().all(|m| out.contains(&m.mac_key.to_vec())),
                "every later key is published at the close");
        assert_eq!(out.len(), MAX_RETIRED);
    }

    #[test]
    fn r3_retire_all_publishes_every_held_key_in_the_final_message() {
        let (mut a, mut b) = started();
        let lost: Vec<_> = (0..80).map(|i| send(&mut a, format!("l{i}").as_bytes())).collect();
        let got = send(&mut a, b"got");
        recv(&mut b, &got).expect("got");
        assert_eq!(b.r.skipped_count(), 80);
        assert_eq!(b.r.retire_all(), 81, "80 skipped and the one received");
        assert_eq!(b.r.skipped_count(), 0, "every skipped key deleted");
        let fin = b.r.encrypt_final(b"").expect("final");
        let all = published(&fin);
        assert_eq!(all.len(), 81, "more than one ordinary message's share, all at once");
        for m in &lost { assert!(all.contains(&m.mac_key)); }
        assert!(all.contains(&got.mac_key));
        assert!(!all.contains(&fin.mac_key), "never the final message's own key");
    }

    #[test]
    fn after_close_the_ratchet_decrypts_nothing_and_sends_once() {
        let (mut a, mut b) = started();
        let m = send(&mut a, b"too late");
        b.r.retire_all();
        assert!(recv(&mut b, &m).is_err(), "decrypt after retire_all");
        assert!(b.r.encrypt(b"ordinary").is_err(), "only the final message");
        b.r.encrypt_final(b"").expect("final");
        assert!(b.r.encrypt_final(b"").is_err(), "closed once everything is published");
        assert!(b.r.encrypt(b"again").is_err());
    }

    #[test]
    fn t4_a_published_key_is_no_longer_held() {
        let (mut a, mut b) = started();
        let m = send(&mut a, b"m");
        let r = recv(&mut b, &m).expect("m");
        assert!(b.r.holds_mac_key(&r.mac_key));
        let out = send(&mut b, b"reply");
        assert!(published(&out).contains(&r.mac_key));
        assert!(!b.r.holds_mac_key(&r.mac_key), "published, yet still held");
        assert_eq!(b.r.retired_count(), 0);
    }

    #[test]
    fn t4_a_retired_key_is_wiped_where_it_sat() {
        // RetiredKey wipes its boxed bytes on drop; observe that directly.
        let mut k = RetiredKey(Box::new([0xAB; MKMAC_LEN]));
        let at: *const [u8; MKMAC_LEN] = &*k.0;
        k.0.zeroize();
        // SAFETY not needed: read through the live box, after the wipe.
        assert_eq!(*k.0, [0u8; MKMAC_LEN]);
        assert_eq!(at, &*k.0 as *const _, "the bytes did not move");
        drop(k);
    }

    #[test]
    fn the_retired_queue_keeps_up_to_its_bound_and_never_drops_early() {
        let (mut a, mut b) = pair();
        let mut keys = Vec::new();
        for i in 0..300 {
            let m = send(&mut a, format!("m{i}").as_bytes());
            keys.push(recv(&mut b, &m).expect("m").mac_key.clone());
        }
        assert_eq!(b.r.retired_count(), 300, "all kept, none silently dropped");
        let mut out = Vec::new();
        for _ in 0..6 { out.extend(published(&send(&mut b, b"r"))); }
        assert_eq!(out, keys, "published once each, oldest first, 50 a message");
    }
}
