// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
//! One user's MLS state: identity, signing keys, groups, storage.
//!
//! SIGNING KEYS: ONE PER GROUP, ROTATED
//! ====================================
//! MLS signs every message with the sender leaf's signature key, and a
//! signature is evidence anyone can check (docs/MLS_SECURITY_HARDENING.md §1). To
//! keep that evidence as narrow as RFC 9420 allows:
//!   * every group gets its own signing key -- made for the KeyPackage that
//!     brought us in, or when we created the group -- so a member cannot be
//!     linked across groups by key. The group signing key is an Ed448 +
//!     ML-DSA-87 composite; both halves must verify; either half is
//!     attributable to a third party (`provider::composite_verify`);
//!   * every self-update replaces it (`self_update_with_new_signer`), so a
//!     key signs only until our next rekey; the old private key is retired
//!     once the new one is in the group, and later published (below);
//!   * forgetting a group drops its key.
//!
//! A rotation is authenticated by the OLD key (the commit is signed with it),
//! so a member that had bound our old key over OTRv4+ carries the binding to
//! the new one: `Event::Commit::rekeyed`.
//!
//! RETIRED KEYS ARE PUBLISHED (F4, epochal signatures)
//! ===================================================
//! Rotation alone leaves every signature verifiable for ever: a transcript
//! someone keeps still proves who wrote what. So a key a rotation retires is
//! not dropped at once. It is kept, sealed with the rest of this state, until
//! `reveal_retired` publishes its private half to the group in one group
//! message -- after which any member could have produced any signature it
//! made, while the keys in use now stay secret.
//!
//! A published key must be dead for every member, not only for most. A
//! member that has not yet processed the rotating commit is still in the old
//! epoch and would accept a message signed with the old key (and encrypted
//! under that epoch's secrets, which members hold). So a retired key is
//! published only after EVERY other member has shown it is past the
//! rotation: a message from that member, in the rotation's epoch or later,
//! authenticated by MLS (`acknowledge` sends one; any message counts).
//! Members who joined after the rotation never held the old epoch and need
//! not show anything. Neither do we keep a past epoch: both configurations
//! set `max_past_epochs(0)`, so after the commit no member accepts a
//! message of the old epoch, and the old key signs nothing anyone accepts
//! (SPEC §10, requirement 11). A publication received is checked (each private half must sign for its
//! public half, and none may be a key the sender uses now) and reported as
//! `Event::KeysRevealed` with fingerprints only; the private halves are
//! wiped here, never handed out.
//!
//! This is the whole security surface of OTRv4Plus group chat. Callers --
//! the Python transport, via `otrv4_core` -- hand in wire bytes and a group
//! id and get back wire bytes, plaintext and public facts (members, epoch).
//! No key, secret, tree or storage entry leaves this struct.
//!
//! COMMIT ORDER: THE ROOM DECIDES
//! ==============================
//! Two members may commit in the same epoch; if each merged its own at once
//! the group would fork. So a commit is never merged when it is made. It is
//! held as pending and sent to the room; the XMPP room relays messages to
//! every occupant, the sender included, in one order. When a commit for our
//! epoch arrives:
//!   * if it is byte-for-byte our pending commit, ours came first: merge it;
//!   * otherwise someone else's came first: drop ours and apply theirs.
//!
//! Every member sees the same first commit, so every member ends in the same
//! epoch. A dropped commit is reported so the caller can retry.
//!
//! What this does NOT decide: application messages sent in an epoch that a
//! commit then closes are unreadable after it (OpenMLS keeps no past-epoch
//! secrets), and messages are only as available as the room delivers them.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use openmls::prelude::{tls_codec::*, *};

use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::provider::{CoreProvider, SignatureKeyPair, CIPHERSUITE};

/// Sealed-state header: magic, then format version.
const STATE_MAGIC: &[u8; 4] = b"OMLS";
const STATE_VERSION: u8 = 2;
/// The format before per-group signing keys; still opened (and migrated).
const STATE_VERSION_1: u8 = 1;
/// KeyPackages we made and nobody has used yet: each holds its own key.
/// Older ones are forgotten (an invitation that old has expired anyway).
const MAX_KP_SIGNERS: usize = 16;
/// Retired signing keys kept per group until published (F4). Older ones go
/// unpublished, wiped, if a member stays offline through more rotations.
const MAX_RETIRED: usize = 16;
/// Retired keys per publication: one message stays a few room pieces long.
const MAX_REVEAL_PER_MESSAGE: usize = 4;
/// The start of a publication of retired signing keys (F4). Never shown:
/// `process` reports it as `Event::KeysRevealed`. Behind the group
/// verification control prefix (`\x00OTRv4GV1:`) on purpose: a client from
/// before F4 hands such a message to its verification handler, which drops
/// anything that is not its JSON, rather than showing it as a line of text.
pub const REVEAL_MAGIC: &[u8] = b"\x00OTRv4GV1:OTRv4+ MLS retired signing keys v1\x00";
/// An acknowledgement (F4): "I am in this epoch", so past any rotation
/// before it. Its content says nothing more; that it decrypted and verified
/// in this epoch is the proof. Never shown: `process` reports it as
/// `Event::Acknowledged`. Same control prefix as REVEAL_MAGIC, for the same
/// reason.
pub const ACK_MAGIC: &[u8] = b"\x00OTRv4GV1:OTRv4+ MLS epoch acknowledged v1\x00";
/// The caller's own state sealed alongside ours (bindings, pending work).
pub const MAX_APP_DATA: usize = 1 << 20;
const STATE_KDF_INFO: &[u8] = b"OTRv4Plus MLS sealed state v1";
/// Upper bound on a sealed blob we will try to open (64 MiB).
const STATE_MAX: usize = 64 << 20;

type SignerOut<'a> = (&'a serde_bytes::Bytes, &'a serde_bytes::Bytes);
type SignerIn = (serde_bytes::ByteBuf, serde_bytes::ByteBuf);

#[derive(serde::Serialize)]
struct StateOut<'a> {
    identity: &'a serde_bytes::Bytes,
    groups: Vec<&'a serde_bytes::Bytes>,
    /// (group, its signing key public, private)
    signers: Vec<(&'a serde_bytes::Bytes, &'a serde_bytes::Bytes, &'a serde_bytes::Bytes)>,
    kp_signers: Vec<SignerOut<'a>>,
    /// (group, commit, welcome, the key that commit rotates to)
    #[allow(clippy::type_complexity)]
    pending: Vec<(&'a serde_bytes::Bytes, &'a serde_bytes::Bytes,
                  Option<&'a serde_bytes::Bytes>, Option<SignerOut<'a>>)>,
    storage: &'a serde_bytes::Bytes,
    app_data: &'a serde_bytes::Bytes,
    /// (group, a retired signing key's public, private): F4.
    retired: Vec<(&'a serde_bytes::Bytes, &'a serde_bytes::Bytes, &'a serde_bytes::Bytes)>,
    /// The epoch each of `retired` was retired in, in the same order.
    retired_epochs: Vec<u64>,
    /// (group, member leaf, the latest epoch that member is known in): F4.
    seen: Vec<(&'a serde_bytes::Bytes, u32, u64)>,
}

#[derive(serde::Deserialize)]
struct StateIn {
    identity: serde_bytes::ByteBuf,
    groups: Vec<serde_bytes::ByteBuf>,
    signers: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf, serde_bytes::ByteBuf)>,
    kp_signers: Vec<SignerIn>,
    #[allow(clippy::type_complexity)]
    pending: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf, Option<serde_bytes::ByteBuf>,
                  Option<SignerIn>)>,
    storage: serde_bytes::ByteBuf,
    app_data: serde_bytes::ByteBuf,
    /// Absent in state sealed before F4.
    #[serde(default)]
    retired: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf, serde_bytes::ByteBuf)>,
    /// Absent before acknowledgements: each such key is taken as retired in
    /// its group's current epoch, so it waits for every member again.
    #[serde(default)]
    retired_epochs: Vec<u64>,
    /// Absent before acknowledgements: no member is known past any epoch.
    #[serde(default)]
    seen: Vec<(serde_bytes::ByteBuf, u32, u64)>,
}

/// Version 1: one signing key for the whole client.
#[derive(serde::Deserialize)]
struct StateInV1 {
    identity: serde_bytes::ByteBuf,
    sig_pub: serde_bytes::ByteBuf,
    sig_sk: serde_bytes::ByteBuf,
    groups: Vec<serde_bytes::ByteBuf>,
    pending: Vec<(serde_bytes::ByteBuf, serde_bytes::ByteBuf, Option<serde_bytes::ByteBuf>)>,
    storage: serde_bytes::ByteBuf,
}

fn signer_out(s: &SignatureKeyPair) -> SignerOut<'_> {
    (serde_bytes::Bytes::new(s.public()), serde_bytes::Bytes::new(s.secret()))
}

fn signer_from(public: serde_bytes::ByteBuf, secret: serde_bytes::ByteBuf)
    -> Result<SignatureKeyPair>
{
    let secret = Zeroizing::new(secret.into_vec());
    SignatureKeyPair::from_parts(public.into_vec(), secret)
        .ok_or(MlsError::Refused("sealed MLS state has a bad signing key"))
}

/// The sealing key for MLS state, derived from the caller's data-encryption
/// key so that key is never used directly for two purposes.
fn state_key(dek: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if dek.len() != 32 {
        return Err(MlsError::Failed("sealing key must be 32 bytes"));
    }
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(None, dek);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(STATE_KDF_INFO, &mut out[..]).map_err(|_| MlsError::Failed("kdf"))?;
    Ok(out)
}

fn state_aad(context: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(5 + context.len());
    aad.extend_from_slice(STATE_MAGIC);
    aad.push(STATE_VERSION);
    aad.extend_from_slice(context);
    aad
}

/// SHA-512 of a group signing public key (the Ed448 + ML-DSA-87 composite,
/// both halves: 57 + 2592 bytes): what a member's MLS identity is compared
/// by. Public, so it may be shown and sent.
pub fn fingerprint(signature_public_key: &[u8]) -> Vec<u8> {
    Sha512::digest(signature_public_key).to_vec()
}

/// The fingerprints of the keys in a publication of retired signing keys
/// (F4) that check out: each private half signs for its public half, and none
/// is [current], the key the sender uses now. Anything malformed yields none.
/// Every private half read is wiped when this returns.
fn revealed_fingerprints(body: &[u8], current: Option<&[u8]>) -> Vec<Vec<u8>> {
    fn take<'b>(body: &'b [u8], at: &mut usize, n: usize) -> Option<&'b [u8]> {
        let end = at.checked_add(n)?;
        let out = body.get(*at..end)?;
        *at = end;
        Some(out)
    }
    fn length(body: &[u8], at: &mut usize) -> Option<usize> {
        let raw = take(body, at, 4)?;
        let n = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        (n <= 16 << 10).then_some(n)
    }
    let mut at = 0usize;
    let Some(raw) = take(body, &mut at, 2) else { return Vec::new() };
    let count = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if count == 0 || count > MAX_REVEAL_PER_MESSAGE {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(n) = length(body, &mut at) else { return Vec::new() };
        let Some(public) = take(body, &mut at, n) else { return Vec::new() };
        let public = public.to_vec();
        let Some(n) = length(body, &mut at) else { return Vec::new() };
        let Some(secret) = take(body, &mut at, n) else { return Vec::new() };
        let secret = Zeroizing::new(secret.to_vec());
        if current == Some(public.as_slice()) {
            continue;                    // a key in use now is not retired
        }
        let fp = fingerprint(&public);
        match SignatureKeyPair::from_parts(public, secret) {
            Some(key) if key.is_consistent() => out.push(fp),
            _ => {}
        }
    }
    if at != body.len() {
        return Vec::new();
    }
    out
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MlsError {
    #[error("this MLS state was wiped")]
    Wiped,
    #[error("no such group")]
    NoSuchGroup,
    #[error("a group with that id already exists")]
    GroupExists,
    #[error("a commit is already pending in this group")]
    CommitPending,
    #[error("no member with that identity")]
    NoSuchMember,
    #[error("malformed message")]
    Malformed,
    #[error("message refused: {0}")]
    Refused(&'static str),
    #[error("MLS operation failed: {0}")]
    Failed(&'static str),
}

pub type Result<T> = std::result::Result<T, MlsError>;

/// What a processed message was.
#[derive(Debug)]
pub enum Event {
    /// A group message: the sender's identity (their credential) and text.
    Application { sender: Vec<u8>, plaintext: Zeroizing<Vec<u8>> },
    /// A commit moved the group to `epoch`. `welcome` is set when it was our
    /// own add-commit that won: the caller now delivers it to the invitees.
    ///
    /// `committer` is the identity of the member whose commit it was (ours
    /// when `ours`). `rekeyed` lists members whose signature key this commit
    /// replaced by their own update -- authenticated by their old key -- as
    /// (identity, old fingerprint, new fingerprint). A leaf replaced any
    /// other way (removed, then someone added under the same name) is never
    /// listed: that is a new member, not a rotation.
    Commit { epoch: u64, ours: bool, welcome: Option<Vec<u8>>, removed_us: bool,
             dropped_ours: bool, committer: Vec<u8>,
             rekeyed: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> },
    /// A standalone proposal was queued (not used by this client, accepted).
    Proposal,
    /// A member published retired signing keys (F4): the fingerprints of
    /// those that checked out. The private halves are wiped, never returned.
    KeysRevealed { sender: Vec<u8>, fingerprints: Vec<Vec<u8>> },
    /// A member acknowledged the current epoch (F4, `acknowledge`). Nothing
    /// to show; recorded here, it may let our retired keys be published.
    Acknowledged { sender: Vec<u8> },
}

struct Pending {
    commit: Vec<u8>,
    welcome: Option<Vec<u8>>,
    /// A self-update's new signing key: ours once the commit lands.
    new_signer: Option<SignatureKeyPair>,
}

pub struct MlsClient {
    identity: Vec<u8>,
    provider: CoreProvider,
    /// group -> our leaf's signing key in it.
    signers: HashMap<Vec<u8>, SignatureKeyPair>,
    /// Keys of KeyPackages not yet used, oldest first.
    kp_signers: Vec<SignatureKeyPair>,
    groups: HashMap<Vec<u8>, MlsGroup>,
    pending: HashMap<Vec<u8>, Pending>,
    /// group -> our signing keys a rotation retired, oldest first, until
    /// `reveal_retired` publishes them (F4).
    retired: HashMap<Vec<u8>, Vec<SignatureKeyPair>>,
    /// group -> the epoch each of `retired` was retired in (same order).
    retired_epochs: HashMap<Vec<u8>, Vec<u64>>,
    /// group -> member leaf -> the latest epoch we know that member is in:
    /// a message from it verified in that epoch, or the epoch it joined in.
    /// A leaf with no entry is known in no epoch.
    seen: HashMap<Vec<u8>, HashMap<u32, u64>>,
    /// group -> (epoch, call ids whose media keys were handed out in it).
    /// A group call's sending key and nonces come from (epoch, call id, our
    /// leaf) alone and its counter starts at 0, so keys handed out twice for
    /// one call in one epoch would encrypt different audio under the same
    /// AES-GCM key and nonce. Refused instead (`group_voice`). Not persisted:
    /// the app makes one call's keys once (android_bridge/group_call.py
    /// `join`), and this is the guard for any other caller.
    voice_issued: HashMap<Vec<u8>, (u64, Vec<Vec<u8>>)>,
    app_data: Zeroizing<Vec<u8>>,
    wiped: bool,
}

/// Calls whose keys one group can hand out within one epoch.
const MAX_CALLS_PER_EPOCH: usize = 64;

/// What our leaves say they support: the hybrid suite, and only it. It is a
/// private code point, so it is not in OpenMLS's default list and must be
/// declared, or OpenMLS refuses a leaf that does not list its own group's
/// suite. No non-hybrid suite is offered, so none can be negotiated.
fn capabilities() -> Capabilities {
    Capabilities::new(None, Some(&[CIPHERSUITE]), None, None, None)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        // Handshake messages are encrypted too: the room sees ciphertext only.
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        // No past epoch is kept (F4): after a commit, nothing of the epoch
        // before it is accepted. Stated here, not left to the default.
        .max_past_epochs(0)
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(0)                     // as create_config (F4)
        .build()
}

fn out_bytes(msg: &MlsMessageOut) -> Result<Vec<u8>> {
    msg.to_bytes().map_err(|_| MlsError::Failed("serialise"))
}

fn credential_for(identity: &[u8], signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(identity.to_vec()).into(),
        signature_key: signer.public().to_vec().into(),
    }
}

fn identity_of(credential: &Credential) -> Vec<u8> {
    BasicCredential::try_from(credential.clone())
        .map(|c| c.identity().to_vec())
        .unwrap_or_default()
}

impl MlsClient {
    /// A fresh MLS identity: `identity` is what other members see (the bare
    /// JID). Signing keys (ML-DSA-87, one per group) are generated here and
    /// never leave.
    pub fn new(identity: &[u8]) -> Self {
        Self {
            identity: identity.to_vec(),
            provider: CoreProvider::default(),
            signers: HashMap::new(),
            kp_signers: Vec::new(),
            groups: HashMap::new(),
            pending: HashMap::new(),
            retired: HashMap::new(),
            retired_epochs: HashMap::new(),
            seen: HashMap::new(),
            voice_issued: HashMap::new(),
            app_data: Zeroizing::new(Vec::new()),
            wiped: false,
        }
    }

    /// Keep a key a rotation retired in [epoch], for `reveal_retired` (F4).
    fn retire(&mut self, group_id: &[u8], key: SignatureKeyPair, epoch: u64) {
        let list = self.retired.entry(group_id.to_vec()).or_default();
        let epochs = self.retired_epochs.entry(group_id.to_vec()).or_default();
        list.push(key);
        epochs.push(epoch);
        if list.len() > MAX_RETIRED {
            let excess = list.len() - MAX_RETIRED;
            list.drain(..excess);                      // dropped: zeroized
            epochs.drain(..excess);
        }
    }

    /// Every member's leaf and identity in [group], ours excluded.
    fn others(group: &MlsGroup) -> HashMap<u32, Vec<u8>> {
        let own = group.own_leaf_index();
        group.members().filter(|m| m.index != own)
            .map(|m| (m.index.u32(), identity_of(&m.credential))).collect()
    }

    /// After a commit took [group] to [epoch]: a leaf that is new, or now
    /// holds someone else, joined in [epoch] and never held an earlier one;
    /// a leaf that left is forgotten. [before] is `others` before the commit.
    fn after_commit(&mut self, group_id: &[u8], before: &HashMap<u32, Vec<u8>>, epoch: u64) {
        let Some(group) = self.groups.get(group_id) else { return };
        let now = Self::others(group);
        let seen = self.seen.entry(group_id.to_vec()).or_default();
        seen.retain(|leaf, _| now.contains_key(leaf));
        for (leaf, who) in &now {
            if before.get(leaf) != Some(who) {
                seen.insert(*leaf, epoch);
            }
        }
    }

    /// The lowest epoch every other member is known to be in, or None when
    /// we are alone.
    fn all_seen_in(&self, group_id: &[u8]) -> Option<u64> {
        let group = self.groups.get(group_id)?;
        let seen = self.seen.get(group_id);
        Self::others(group).keys()
            .map(|leaf| seen.and_then(|s| s.get(leaf)).copied().unwrap_or(0))
            .min()
    }

    /// How many retired signing keys of ours wait to be published here.
    pub fn retired_count(&self, group_id: &[u8]) -> usize {
        self.retired.get(group_id).map_or(0, |l| l.len())
    }

    /// How many of those every other member is known to be past, so that
    /// `reveal_retired` may publish them now.
    pub fn publishable_count(&self, group_id: &[u8]) -> usize {
        let Some(epochs) = self.retired_epochs.get(group_id) else { return 0 };
        match self.all_seen_in(group_id) {
            None => epochs.len(),                      // alone: nobody to wait for
            Some(min) => epochs.iter().take_while(|&&e| e <= min).count(),
        }
    }

    /// The members our retired keys wait for: those not yet known to be in
    /// the epoch the newest was retired in, so holding up at least one.
    /// Empty when nothing is waiting.
    pub fn awaiting(&self, group_id: &[u8]) -> Vec<Vec<u8>> {
        let (Some(epochs), Some(group)) = (self.retired_epochs.get(group_id),
                                           self.groups.get(group_id)) else { return vec![] };
        let Some(&newest) = epochs.last() else { return vec![] };
        let seen = self.seen.get(group_id);
        let mut out: Vec<Vec<u8>> = Self::others(group).into_iter()
            .filter(|(leaf, _)| seen.and_then(|s| s.get(leaf)).copied().unwrap_or(0) < newest)
            .map(|(_, who)| who).collect();
        out.sort();
        out.dedup();
        out
    }

    /// An acknowledgement of the epoch we are in (F4, ACK_MAGIC), to post to
    /// the room after a commit that retired someone's key. Refused while one
    /// of our commits is pending (as `encrypt`).
    pub fn acknowledge(&mut self, group_id: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(group_id, ACK_MAGIC)
    }

    /// Publish our retired signing keys in this group (F4): one group
    /// message, signed with the key in use now and encrypted to the members,
    /// carrying the oldest MAX_REVEAL_PER_MESSAGE retired keys' public and
    /// private halves -- only keys every other member is known to be past
    /// (`publishable_count`). None when there are none, including while
    /// keys wait for members (`awaiting`). Refused while one of our commits
    /// is pending (as `encrypt`). The keys published are dropped here; the
    /// caller posts the message to the room.
    pub fn reveal_retired(&mut self, group_id: &[u8]) -> Result<Option<Vec<u8>>> {
        self.live()?;
        self.refuse_if_pending(group_id)?;
        let count = self.publishable_count(group_id).min(MAX_REVEAL_PER_MESSAGE);
        if count == 0 {
            return Ok(None);
        }
        let keys = &self.retired[group_id][..count];
        let need = REVEAL_MAGIC.len() + 2
            + keys.iter().map(|k| 8 + k.public().len() + k.secret().len()).sum::<usize>();
        let mut plain = Zeroizing::new(Vec::with_capacity(need));
        plain.extend_from_slice(REVEAL_MAGIC);
        plain.extend_from_slice(&(count as u16).to_be_bytes());
        for key in keys {
            plain.extend_from_slice(&(key.public().len() as u32).to_be_bytes());
            plain.extend_from_slice(key.public());
            plain.extend_from_slice(&(key.secret().len() as u32).to_be_bytes());
            plain.extend_from_slice(key.secret());
        }
        let (provider, signer, group) = self.group_and_signer(group_id)?;
        let msg = group.create_message(provider, signer, &plain)
            .map_err(|_| MlsError::Failed("encrypt"))?;
        let out = out_bytes(&msg)?;
        if let Some(list) = self.retired.get_mut(group_id) {
            list.drain(..count);                       // dropped: zeroized
        }
        if let Some(epochs) = self.retired_epochs.get_mut(group_id) {
            epochs.drain(..count);
        }
        Ok(Some(out))
    }

    fn live(&self) -> Result<()> {
        if self.wiped { Err(MlsError::Wiped) } else { Ok(()) }
    }

    fn group(&mut self, id: &[u8]) -> Result<&mut MlsGroup> {
        self.live()?;
        self.groups.get_mut(id).ok_or(MlsError::NoSuchGroup)
    }

    pub fn identity(&self) -> &[u8] { &self.identity }

    /// Our group and our signing key in it, together (disjoint borrows).
    fn group_and_signer(&mut self, group_id: &[u8])
        -> Result<(&CoreProvider, &SignatureKeyPair, &mut MlsGroup)>
    {
        self.live()?;
        let group = self.groups.get_mut(group_id).ok_or(MlsError::NoSuchGroup)?;
        let signer = self.signers.get(group_id).ok_or(MlsError::Failed("no signing key"))?;
        Ok((&self.provider, signer, group))
    }

    /// A KeyPackage (public: lets someone add us to a group), as MLS wire
    /// bytes. It carries a signing key of its own, which becomes our key in
    /// the group it brings us into. Private halves stay in this client.
    pub fn key_package(&mut self) -> Result<Vec<u8>> {
        self.live()?;
        let signer = SignatureKeyPair::generate();
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(CIPHERSUITE, &self.provider, &signer,
                   credential_for(&self.identity, &signer))
            .map_err(|_| MlsError::Failed("key package"))?;
        let msg: MlsMessageOut = bundle.key_package().clone().into();
        let out = out_bytes(&msg)?;
        self.kp_signers.push(signer);
        if self.kp_signers.len() > MAX_KP_SIGNERS {
            let excess = self.kp_signers.len() - MAX_KP_SIGNERS;
            self.kp_signers.drain(..excess);       // dropped: zeroized
        }
        Ok(out)
    }

    pub fn create_group(&mut self, group_id: &[u8]) -> Result<()> {
        self.live()?;
        if self.groups.contains_key(group_id) {
            return Err(MlsError::GroupExists);
        }
        let signer = SignatureKeyPair::generate();
        let group = MlsGroup::new_with_group_id(
            &self.provider, &signer, &create_config(),
            GroupId::from_slice(group_id), credential_for(&self.identity, &signer),
        ).map_err(|_| MlsError::Failed("create group"))?;
        self.groups.insert(group_id.to_vec(), group);
        self.signers.insert(group_id.to_vec(), signer);
        Ok(())
    }

    pub fn has_group(&self, group_id: &[u8]) -> bool {
        !self.wiped && self.groups.contains_key(group_id)
    }

    pub fn group_ids(&self) -> Vec<Vec<u8>> {
        if self.wiped { return vec![]; }
        let mut ids: Vec<_> = self.groups.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// The group's ciphersuite code point: always 0xF0A1 (hybrid); the
    /// client creates and joins no other.
    pub fn ciphersuite(&mut self, group_id: &[u8]) -> Result<u16> {
        Ok(u16::from(self.group(group_id)?.ciphersuite()))
    }

    pub fn epoch(&mut self, group_id: &[u8]) -> Result<u64> {
        Ok(self.group(group_id)?.epoch().as_u64())
    }

    /// Members' identities, sorted.
    pub fn members(&mut self, group_id: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut out: Vec<_> = self.group(group_id)?.members()
            .map(|m| identity_of(&m.credential)).collect();
        out.sort();
        Ok(out)
    }

    pub fn has_pending_commit(&self, group_id: &[u8]) -> bool {
        self.pending.contains_key(group_id)
    }

    fn hold(&mut self, group_id: &[u8], commit: Vec<u8>, welcome: Option<Vec<u8>>,
            new_signer: Option<SignatureKeyPair>) -> Result<Vec<u8>>
    {
        self.pending.insert(group_id.to_vec(),
                            Pending { commit: commit.clone(), welcome, new_signer });
        Ok(commit)
    }

    fn refuse_if_pending(&self, group_id: &[u8]) -> Result<()> {
        if self.pending.contains_key(group_id) { Err(MlsError::CommitPending) } else { Ok(()) }
    }

    /// Commit adding the members whose KeyPackages (MLS wire bytes) are
    /// given. Returns the commit to send to the room; the Welcome is released
    /// by `process` once the room shows our commit won.
    pub fn add_members(&mut self, group_id: &[u8], key_packages: &[Vec<u8>]) -> Result<Vec<u8>> {
        self.live()?;
        self.refuse_if_pending(group_id)?;
        let suite = self.groups.get(group_id).ok_or(MlsError::NoSuchGroup)?.ciphersuite();
        let mut kps = Vec::with_capacity(key_packages.len());
        for bytes in key_packages {
            let msg = MlsMessageIn::tls_deserialize_exact(bytes.as_slice())
                .map_err(|_| MlsError::Malformed)?;
            let kp_in = match msg.extract() {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                _ => return Err(MlsError::Malformed),
            };
            let kp = kp_in.validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| MlsError::Refused("invalid key package"))?;
            if kp.ciphersuite() != suite {
                // Every group and every KeyPackage is hybrid; anything
                // else is refused, never mixed in.
                return Err(MlsError::Refused("key package for another ciphersuite"));
            }
            kps.push(kp);
        }
        let own = self.identity.clone();
        let (provider, signer, group) = self.group_and_signer(group_id)?;
        // A member who lost their state (a wipe, a new device) comes back
        // with a new KeyPackage under the same identity. Their old leaf can
        // never read again: it is removed in the same commit (RFC 9420
        // allows Remove and Add together), so the group never holds two
        // leaves for one person.
        let mut stale = Vec::new();
        for kp in &kps {
            let who = identity_of(kp.leaf_node().credential());
            if who == own {
                return Err(MlsError::Refused("key package with our own identity"));
            }
            stale.extend(group.members()
                .filter(|m| identity_of(&m.credential) == who)
                .map(|m| m.index));
        }
        let (c, w) = if stale.is_empty() {
            let (commit, welcome, _) = group.add_members(provider, signer, &kps)
                .map_err(|_| MlsError::Failed("add members"))?;
            (out_bytes(&commit)?, out_bytes(&welcome)?)
        } else {
            let bundle = group.commit_builder()
                .propose_removals(stale)
                .propose_adds(kps)
                .load_psks(provider.storage())
                .map_err(|_| MlsError::Failed("re-add members"))?
                .build(provider.rand(), provider.crypto(), signer, |_| true)
                .map_err(|_| MlsError::Failed("re-add members"))?
                .stage_commit(provider)
                .map_err(|_| MlsError::Failed("re-add members"))?;
            let (commit, welcome, _) = bundle.into_messages();
            let welcome = welcome.ok_or(MlsError::Failed("re-add members"))?;
            (out_bytes(&commit)?, out_bytes(&welcome)?)
        };
        self.hold(group_id, c, Some(w), None)
    }

    /// The identity a KeyPackage's credential names. Only parsed here; it is
    /// validated (signature, lifetime, suite) by `add_members`.
    pub fn key_package_identity(bytes: &[u8]) -> Result<Vec<u8>> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| MlsError::Malformed)?;
        match msg.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => Ok(identity_of(&kp.unverified_credential().credential)),
            _ => Err(MlsError::Malformed),
        }
    }

    /// `add_members`, BOUND: each KeyPackage's credential must name exactly
    /// the identity given for it -- the JID whose authenticated OTRv4+
    /// session delivered it. Without this an invitee could hand over a
    /// KeyPackage naming someone else ("alice@server"); `add_members` would
    /// then remove Alice's real leaf as stale and add the impostor under
    /// her name, and every "who sent this" check after it would be wrong.
    /// JIDs compare without ASCII case (RFC 7622 local and domain parts).
    pub fn add_members_as(&mut self, group_id: &[u8], key_packages: &[Vec<u8>],
                          identities: &[Vec<u8>]) -> Result<Vec<u8>> {
        if identities.len() != key_packages.len() {
            return Err(MlsError::Refused("one identity per key package"));
        }
        for (bytes, want) in key_packages.iter().zip(identities) {
            let who = Self::key_package_identity(bytes)?;
            if want.is_empty() || !who.eq_ignore_ascii_case(want) {
                return Err(MlsError::Refused("key package names someone else"));
            }
        }
        self.add_members(group_id, key_packages)
    }

    /// Commit removing the members with these identities.
    pub fn remove_members(&mut self, group_id: &[u8], identities: &[Vec<u8>]) -> Result<Vec<u8>> {
        self.live()?;
        self.refuse_if_pending(group_id)?;
        let (provider, signer, group) = self.group_and_signer(group_id)?;
        let mut leaves = Vec::new();
        for id in identities {
            let leaf = group.members()
                .find(|m| &identity_of(&m.credential) == id)
                .ok_or(MlsError::NoSuchMember)?.index;
            leaves.push(leaf);
        }
        let (commit, _, _) = group.remove_members(provider, signer, &leaves)
            .map_err(|_| MlsError::Failed("remove members"))?;
        let c = out_bytes(&commit)?;
        self.hold(group_id, c, None, None)
    }

    /// Commit a fresh leaf for ourselves (post-compromise security): new
    /// encryption keys along the path AND a new signing key. The commit is
    /// signed with the old key, which authenticates the new one to every
    /// member; the old key is dropped when the commit lands.
    pub fn self_update(&mut self, group_id: &[u8]) -> Result<Vec<u8>> {
        self.live()?;
        self.refuse_if_pending(group_id)?;
        let identity = self.identity.clone();
        let scheme = self.groups.get(group_id).ok_or(MlsError::NoSuchGroup)?
            .ciphersuite().signature_algorithm();
        let new_signer = SignatureKeyPair::generate_for(scheme)
            .map_err(|_| MlsError::Failed("signing key"))?;
        let (provider, signer, group) = self.group_and_signer(group_id)?;
        let bundle = NewSignerBundle {
            signer: &new_signer,
            credential_with_key: credential_for(&identity, &new_signer),
        };
        let (commit, _, _) = group
            .self_update_with_new_signer(provider, signer, bundle,
                                         LeafNodeParameters::default())
            .map_err(|_| MlsError::Failed("self update"))?
            .into_contents();
        let c = out_bytes(&commit)?;
        self.hold(group_id, c, None, Some(new_signer))
    }

    /// Join from a Welcome (MLS wire bytes). Returns the group id.
    pub fn join(&mut self, welcome: &[u8]) -> Result<Vec<u8>> {
        self.live()?;
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| MlsError::Malformed)?;
        let welcome = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(MlsError::Malformed),
        };
        let group = StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None)
            .map_err(|_| MlsError::Refused("welcome not for us or invalid"))?
            .into_group(&self.provider)
            .map_err(|_| MlsError::Failed("join"))?;
        if group.ciphersuite() != CIPHERSUITE {
            return Err(MlsError::Refused("group uses another ciphersuite"));
        }
        let id = group.group_id().as_slice().to_vec();
        if self.groups.contains_key(&id) {
            return Err(MlsError::GroupExists);
        }
        // Our leaf carries the key of the KeyPackage it was made from.
        let ours = group.own_leaf_node().map(|l| l.signature_key().as_slice().to_vec());
        let at = ours.and_then(|pk| self.kp_signers.iter().position(|s| s.public() == pk));
        let Some(at) = at else {
            let mut group = group;
            let _ = group.delete(self.provider.storage());
            return Err(MlsError::Refused("welcome for a key package we no longer hold"));
        };
        let signer = self.kp_signers.remove(at);
        self.groups.insert(id.clone(), group);
        self.signers.insert(id.clone(), signer);
        self.seen.remove(&id);                 // no member is known past any epoch
        Ok(id)
    }

    /// Encrypt a group message. Refused while one of our commits is pending:
    /// if it wins, the message would be in a closed epoch.
    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.live()?;
        self.refuse_if_pending(group_id)?;
        let (provider, signer, group) = self.group_and_signer(group_id)?;
        let msg = group.create_message(provider, signer, plaintext)
            .map_err(|_| MlsError::Failed("encrypt"))?;
        out_bytes(&msg)
    }

    /// Process one message received from the room, in room order.
    pub fn process(&mut self, group_id: &[u8], message: &[u8]) -> Result<Event> {
        self.live()?;
        if !self.groups.contains_key(group_id) {
            return Err(MlsError::NoSuchGroup);
        }
        // Our own commit, relayed back first: it won the epoch.
        if let Some(p) = self.pending.get(group_id) {
            if p.commit.as_slice() == message {
                let p = self.pending.remove(group_id).expect("present");
                let provider = &self.provider;
                let group = self.groups.get_mut(group_id).expect("present");
                let before = Self::others(group);
                group.merge_pending_commit(provider)
                    .map_err(|_| MlsError::Failed("merge own commit"))?;
                let epoch = group.epoch().as_u64();
                self.after_commit(group_id, &before, epoch);
                let mut rekeyed = Vec::new();
                if let Some(new_signer) = p.new_signer {
                    // The new key is in the group. The old one is retired:
                    // kept until `reveal_retired` publishes it (F4).
                    let old = self.signers.insert(group_id.to_vec(), new_signer);
                    if let Some(old) = old {
                        if let Some(new) = self.signers.get(group_id) {
                            rekeyed.push((self.identity.clone(), fingerprint(old.public()),
                                          fingerprint(new.public())));
                        }
                        self.retire(group_id, old, epoch);
                    }
                }
                return Ok(Event::Commit { epoch, ours: true, welcome: p.welcome,
                                          removed_us: false, dropped_ours: false,
                                          committer: self.identity.clone(), rekeyed });
            }
        }

        let msg = MlsMessageIn::tls_deserialize_exact(message).map_err(|_| MlsError::Malformed)?;
        let protocol = msg.try_into_protocol_message().map_err(|_| MlsError::Malformed)?;
        if protocol.group_id().as_slice() != group_id {
            return Err(MlsError::Refused("message for another group"));
        }
        let provider = &self.provider;
        let group = self.groups.get_mut(group_id).expect("present");
        let processed = group.process_message(provider, protocol)
            .map_err(|_| MlsError::Refused("did not authenticate, replayed, or wrong epoch"))?;
        let sender = identity_of(processed.credential());
        let sender_leaf = match processed.sender() {
            Sender::Member(index) => Some(*index),
            _ => None,
        };
        // It verified in the epoch it carries: its sender is in that one (F4).
        let in_epoch = processed.epoch().as_u64();
        let before = Self::others(group);
        if let Some(leaf) = sender_leaf {
            let at = self.seen.entry(group_id.to_vec()).or_default()
                .entry(leaf.u32()).or_insert(0);
            *at = (*at).max(in_epoch);
        }
        let group = self.groups.get_mut(group_id).expect("present");
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                let plaintext = Zeroizing::new(m.into_bytes());
                if plaintext.starts_with(REVEAL_MAGIC) {
                    let current = sender_leaf.and_then(|i| group.member_at(i))
                        .map(|member| member.signature_key);
                    let fingerprints = revealed_fingerprints(
                        &plaintext[REVEAL_MAGIC.len()..], current.as_deref());
                    return Ok(Event::KeysRevealed { sender, fingerprints });
                }
                if plaintext.as_slice() == ACK_MAGIC {
                    return Ok(Event::Acknowledged { sender });
                }
                Ok(Event::Application { sender, plaintext })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let removed_us = staged.self_removed();
                // Signature keys replaced by their owner's own update: the
                // committer's update path, and Update proposals it carries.
                let mut updates: Vec<(LeafNodeIndex, Vec<u8>, Vec<u8>)> = Vec::new();
                if let (Some(leaf), Some(index)) = (staged.update_path_leaf_node(), sender_leaf) {
                    updates.push((index, identity_of(leaf.credential()),
                                  leaf.signature_key().as_slice().to_vec()));
                }
                for queued in staged.update_proposals() {
                    if let Sender::Member(index) = queued.sender() {
                        let leaf = queued.update_proposal().leaf_node();
                        updates.push((*index, identity_of(leaf.credential()),
                                      leaf.signature_key().as_slice().to_vec()));
                    }
                }
                let removed: Vec<LeafNodeIndex> =
                    staged.remove_proposals().map(|r| r.remove_proposal().removed()).collect();
                let mut rekeyed = Vec::new();
                for (index, new_identity, new_key) in updates {
                    if removed.contains(&index) {
                        continue;
                    }
                    let Some(before) = group.member_at(index) else { continue };
                    if identity_of(&before.credential) == new_identity
                        && before.signature_key != new_key
                    {
                        rekeyed.push((new_identity, fingerprint(&before.signature_key),
                                      fingerprint(&new_key)));
                    }
                }
                // Someone else's commit came first: ours can never apply.
                let dropped_ours = self.pending.remove(group_id).is_some();
                if dropped_ours {
                    group.clear_pending_commit(provider.storage())
                        .map_err(|_| MlsError::Failed("clear pending commit"))?;
                }
                group.merge_staged_commit(provider, *staged)
                    .map_err(|_| MlsError::Failed("merge commit"))?;
                let epoch = group.epoch().as_u64();
                if removed_us {
                    self.forget_group(group_id);
                } else {
                    self.after_commit(group_id, &before, epoch);
                }
                Ok(Event::Commit { epoch, ours: false, welcome: None, removed_us, dropped_ours,
                                   committer: sender, rekeyed })
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                group.store_pending_proposal(provider.storage(), *p)
                    .map_err(|_| MlsError::Failed("store proposal"))?;
                Ok(Event::Proposal)
            }
            _ => Err(MlsError::Refused("unsupported message")),
        }
    }

    /// Media keys for a call in this group, from the MLS exporter of the
    /// current epoch (`crate::group_voice`). Nothing secret leaves: the
    /// returned object seals and opens frames itself.
    pub fn group_voice(&mut self, group_id: &[u8], call_id: &[u8])
        -> Result<crate::group_voice::GroupVoice>
    {
        let (root, epoch, own) = self.voice_root(group_id, call_id)?;
        self.voice_keys_free(group_id, call_id, epoch)?;
        let voice = crate::group_voice::GroupVoice::new(&root[..], call_id, epoch, own)
            .map_err(|_| MlsError::Refused("bad call id"))?;
        self.record_voice_keys(group_id, call_id, epoch);
        Ok(voice)
    }

    /// Whether this call's media keys for `epoch` may be handed out: refused
    /// if they already are in use (see `voice_issued`).
    fn voice_keys_free(&self, group_id: &[u8], call_id: &[u8], epoch: u64) -> Result<()> {
        if let Some((at, calls)) = self.voice_issued.get(group_id) {
            if *at == epoch {
                if calls.iter().any(|c| c.as_slice() == call_id) {
                    return Err(MlsError::Refused(
                        "this call's keys are already in use in this epoch"));
                }
                if calls.len() >= MAX_CALLS_PER_EPOCH {
                    return Err(MlsError::Refused("too many calls in one epoch"));
                }
            }
        }
        Ok(())
    }

    /// Record that this call's media keys for `epoch` are now in use.
    fn record_voice_keys(&mut self, group_id: &[u8], call_id: &[u8], epoch: u64) {
        let entry = self.voice_issued.entry(group_id.to_vec())
            .or_insert_with(|| (epoch, Vec::new()));
        if entry.0 != epoch {
            *entry = (epoch, Vec::new());
        }
        entry.1.push(call_id.to_vec());
    }

    /// Move a call's keys to the group's current epoch (after a commit).
    /// A no-op if the call is already there.
    pub fn group_voice_rekey(&mut self, group_id: &[u8], call_id: &[u8],
                             voice: &mut crate::group_voice::GroupVoice) -> Result<bool>
    {
        let epoch = self.group(group_id)?.epoch().as_u64();
        if voice.epoch() == Some(epoch) {
            return Ok(false);
        }
        let (root, epoch, own) = self.voice_root(group_id, call_id)?;
        // If this call's keys for the new epoch are already in use elsewhere,
        // the call stays where it was rather than share them.
        self.voice_keys_free(group_id, call_id, epoch)?;
        voice.rekey(&root[..], epoch, own).map_err(|_| MlsError::Refused("call epoch"))?;
        self.record_voice_keys(group_id, call_id, epoch);
        Ok(true)
    }

    fn voice_root(&mut self, group_id: &[u8], call_id: &[u8])
        -> Result<(Zeroizing<Vec<u8>>, u64, u32)>
    {
        self.live()?;
        let crypto_provider = &self.provider;
        let group = self.groups.get(group_id).ok_or(MlsError::NoSuchGroup)?;
        let root = group
            .export_secret(crypto_provider.crypto(), crate::group_voice::EXPORT_LABEL,
                           call_id, crate::group_voice::ROOT_LEN)
            .map_err(|_| MlsError::Failed("exporter"))?;
        Ok((Zeroizing::new(root), group.epoch().as_u64(), group.own_leaf_index().u32()))
    }

    /// The identity of the member at a leaf index (who a voice frame is from).
    pub fn member_at(&mut self, group_id: &[u8], leaf: u32) -> Result<Vec<u8>> {
        let group = self.group(group_id)?;
        group.member_at(LeafNodeIndex::new(leaf))
            .map(|m| identity_of(&m.credential))
            .ok_or(MlsError::NoSuchMember)
    }

    /// Drop a group and every secret it holds (we left, or were removed).
    pub fn forget_group(&mut self, group_id: &[u8]) {
        self.pending.remove(group_id);
        self.signers.remove(group_id);           // dropped: zeroized
        self.retired.remove(group_id);           // unpublished: zeroized
        self.retired_epochs.remove(group_id);
        self.seen.remove(group_id);
        self.voice_issued.remove(group_id);
        if let Some(mut group) = self.groups.remove(group_id) {
            let _ = group.delete(self.provider.storage());
        }
    }

    /// Wipe & Exit: destroy every group, pending commit, secret and the
    /// signing key. The client refuses all further use.
    pub fn wipe(&mut self) {
        self.pending.clear();
        self.groups.clear();          // OpenMLS secrets zeroize on drop
        self.provider.wipe();         // every stored entry, zeroized
        self.signers.clear();         // signing keys zeroize on drop
        self.retired.clear();
        self.retired_epochs.clear();
        self.seen.clear();
        self.voice_issued.clear();
        self.kp_signers.clear();
        self.app_data = Zeroizing::new(Vec::new());
        self.wiped = true;
    }

    pub fn is_wiped(&self) -> bool { self.wiped }

    /// Our MLS fingerprint in a group (SHA-512 of our signature public key
    /// there). Different in every group, and new after each self-update.
    pub fn own_fingerprint(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        self.live()?;
        self.signers.get(group_id).map(|s| fingerprint(s.public()))
            .ok_or(MlsError::NoSuchGroup)
    }

    /// The caller's own state, sealed with ours by `export_sealed` (it is
    /// opaque here). Bounded by MAX_APP_DATA.
    pub fn set_app_data(&mut self, data: &[u8]) -> Result<()> {
        self.live()?;
        if data.len() > MAX_APP_DATA {
            return Err(MlsError::Refused("app data too large"));
        }
        self.app_data = Zeroizing::new(data.to_vec());
        Ok(())
    }

    pub fn app_data(&self) -> &[u8] { &self.app_data }

    /// The fingerprint a group holds for the member with this identity.
    ///
    /// Identity binding is deliberately NOT membership: MLS says this key
    /// belongs to a leaf, not that the leaf is who its credential names. The
    /// caller compares this against a fingerprint it learned over a channel
    /// that authenticates the person -- an SMP-verified OTRv4+ session.
    pub fn member_fingerprint(&mut self, group_id: &[u8], identity: &[u8]) -> Result<Vec<u8>> {
        let group = self.group(group_id)?;
        let member = group.members()
            .find(|m| identity_of(&m.credential) == identity)
            .ok_or(MlsError::NoSuchMember)?;
        Ok(fingerprint(member.signature_key.as_slice()))
    }

    /// Seal the whole client -- identity, signing key, every group and its
    /// secrets, and any commit still waiting for the room -- under a key
    /// derived from `dek`. `context` is bound as associated data (the owning
    /// account), so a blob cannot be opened as another account's.
    ///
    /// AES-256-GCM, random 96-bit nonce. The plaintext exists only in
    /// zeroizing buffers inside this function.
    pub fn export_sealed(&self, dek: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        self.live()?;
        let storage = self.provider.secure_storage().snapshot()
            .map_err(|_| MlsError::Failed("snapshot"))?;
        let group_ids: Vec<Vec<u8>> = self.group_ids();
        let b = serde_bytes::Bytes::new;
        let state = StateOut {
            identity: b(&self.identity),
            groups: group_ids.iter().map(|g| b(g)).collect(),
            signers: self.signers.iter()
                .map(|(g, s)| (b(g), b(s.public()), b(s.secret()))).collect(),
            kp_signers: self.kp_signers.iter().map(signer_out).collect(),
            pending: self.pending.iter().map(|(g, p)| (
                b(g),
                b(&p.commit),
                p.welcome.as_deref().map(b),
                p.new_signer.as_ref().map(signer_out),
            )).collect(),
            storage: b(&storage),
            app_data: b(&self.app_data),
            retired: self.retired.iter()
                .flat_map(|(g, keys)| keys.iter().map(move |s| (b(g), b(s.public()), b(s.secret()))))
                .collect(),
            retired_epochs: self.retired.keys()
                .flat_map(|g| self.retired_epochs.get(g).into_iter().flatten().copied())
                .collect(),
            seen: self.seen.iter()
                .flat_map(|(g, m)| m.iter().map(move |(leaf, e)| (b(g), *leaf, *e)))
                .collect(),
        };
        let key_bytes = |s: &SignatureKeyPair| s.public().len() + s.secret().len() + 16;
        let need = storage.len() + self.identity.len() + self.app_data.len()
            + group_ids.iter().map(|g| g.len() + 16).sum::<usize>()
            + self.signers.iter().map(|(g, s)| g.len() + key_bytes(s)).sum::<usize>()
            + self.kp_signers.iter().map(key_bytes).sum::<usize>()
            + self.pending.values().map(|p| p.commit.len()
                + p.welcome.as_ref().map_or(0, |w| w.len())
                + p.new_signer.as_ref().map_or(0, key_bytes) + 32).sum::<usize>()
            + self.retired.iter().map(|(g, keys)| keys.iter()
                .map(|s| g.len() + key_bytes(s) + 9).sum::<usize>()).sum::<usize>()
            + self.seen.iter().map(|(g, m)| m.len() * (g.len() + 16)).sum::<usize>()
            + 256;
        let mut plain = Zeroizing::new(Vec::with_capacity(need));
        ciborium::ser::into_writer(&state, &mut *plain).map_err(|_| MlsError::Failed("encode"))?;

        let key = state_key(dek)?;
        let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| MlsError::Failed("key"))?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| MlsError::Failed("randomness"))?;
        let aad = state_aad(context);
        let ct = cipher.encrypt(&Nonce::try_from(&nonce[..]).expect("a 12-byte AES-GCM nonce"), Payload { msg: &plain, aad: &aad })
            .map_err(|_| MlsError::Failed("seal"))?;
        let mut out = Vec::with_capacity(5 + 12 + ct.len());
        out.extend_from_slice(STATE_MAGIC);
        out.push(STATE_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open a blob from `export_sealed` into a working client.
    ///
    /// Fails closed and undifferentiated: a wrong key, a wrong context, a
    /// truncated or altered blob and an unknown version all refuse, and
    /// nothing partial is returned.
    pub fn import_sealed(dek: &[u8], context: &[u8], blob: &[u8]) -> Result<Self> {
        if blob.len() > STATE_MAX || blob.len() < 5 + 12 + 16
            || &blob[..4] != STATE_MAGIC
            || !(blob[4] == STATE_VERSION || blob[4] == STATE_VERSION_1)
        {
            return Err(MlsError::Refused("not a sealed MLS state this build can open"));
        }
        let version = blob[4];
        let key = state_key(dek)?;
        let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| MlsError::Failed("key"))?;
        let mut aad = state_aad(context);
        aad[4] = version;
        let plain = Zeroizing::new(
            cipher.decrypt(&Nonce::try_from(&blob[5..17]).expect("a 12-byte AES-GCM nonce"), Payload { msg: &blob[17..], aad: &aad })
                .map_err(|_| MlsError::Refused("sealed MLS state did not open"))?,
        );
        let state: StateIn = if version == STATE_VERSION_1 {
            Self::migrate_v1(&plain)?
        } else {
            ciborium::de::from_reader(plain.as_slice())
                .map_err(|_| MlsError::Refused("sealed MLS state is malformed"))?
        };
        let storage_bytes = Zeroizing::new(state.storage.into_vec());
        if state.app_data.len() > MAX_APP_DATA {
            return Err(MlsError::Refused("sealed MLS state is malformed"));
        }
        let app_data = Zeroizing::new(state.app_data.into_vec());
        let identity = state.identity.into_vec();
        let provider = CoreProvider::default();
        provider.secure_storage().restore(&storage_bytes)
            .map_err(|_| MlsError::Refused("sealed MLS state has bad storage"))?;
        let mut groups = HashMap::new();
        for gid in state.groups {
            let gid = gid.into_vec();
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&gid))
                .map_err(|_| MlsError::Refused("sealed MLS group did not load"))?
                .ok_or(MlsError::Refused("sealed MLS group missing"))?;
            groups.insert(gid, group);
        }
        let mut signers = HashMap::new();
        for (gid, public, secret) in state.signers {
            let gid = gid.into_vec();
            if !groups.contains_key(&gid) {
                return Err(MlsError::Refused("signing key for an unknown group"));
            }
            signers.insert(gid, signer_from(public, secret)?);
        }
        if groups.keys().any(|g| !signers.contains_key(g)) {
            return Err(MlsError::Refused("sealed MLS group has no signing key"));
        }
        let mut kp_signers = Vec::new();
        for (public, secret) in state.kp_signers.into_iter().take(MAX_KP_SIGNERS) {
            kp_signers.push(signer_from(public, secret)?);
        }
        let mut pending = HashMap::new();
        for (gid, commit, welcome, new_signer) in state.pending {
            let gid = gid.into_vec();
            if !groups.contains_key(&gid) {
                return Err(MlsError::Refused("pending commit for an unknown group"));
            }
            let new_signer = match new_signer {
                Some((public, secret)) => Some(signer_from(public, secret)?),
                None => None,
            };
            pending.insert(gid, Pending { commit: commit.into_vec(),
                                          welcome: welcome.map(|w| w.into_vec()),
                                          new_signer });
        }
        let mut retired: HashMap<Vec<u8>, Vec<SignatureKeyPair>> = HashMap::new();
        let mut retired_epochs: HashMap<Vec<u8>, Vec<u64>> = HashMap::new();
        // Epochs from before acknowledgements, or that do not line up, are
        // taken as the group's current epoch: those keys wait for everyone.
        let epochs_known = state.retired_epochs.len() == state.retired.len();
        for (i, (gid, public, secret)) in state.retired.into_iter().enumerate() {
            let gid = gid.into_vec();
            let Some(group) = groups.get(&gid) else {
                return Err(MlsError::Refused("retired signing key for an unknown group"));
            };
            let now = group.epoch().as_u64();
            let epoch = if epochs_known { state.retired_epochs[i].min(now) } else { now };
            let list = retired.entry(gid.clone()).or_default();
            if list.len() < MAX_RETIRED {
                list.push(signer_from(public, secret)?);
                retired_epochs.entry(gid).or_default().push(epoch);
            }
        }
        let mut seen: HashMap<Vec<u8>, HashMap<u32, u64>> = HashMap::new();
        for (gid, leaf, epoch) in state.seen {
            let gid = gid.into_vec();
            if groups.contains_key(&gid) {
                seen.entry(gid).or_default().insert(leaf, epoch);
            }
        }
        Ok(Self { identity, provider, signers, kp_signers, groups, pending, retired,
                  retired_epochs, seen, voice_issued: HashMap::new(), app_data,
                  wiped: false })
    }

    /// A version-1 state (one signing key for everything) in today's shape:
    /// that key becomes every group's key -- the next self-update in each
    /// group replaces it -- and stays usable for a KeyPackage already sent.
    fn migrate_v1(plain: &[u8]) -> Result<StateIn> {
        let old: StateInV1 = ciborium::de::from_reader(plain)
            .map_err(|_| MlsError::Refused("sealed MLS state is malformed"))?;
        let key = (old.sig_pub, old.sig_sk);
        Ok(StateIn {
            identity: old.identity,
            signers: old.groups.iter()
                .map(|g| (g.clone(), key.0.clone(), key.1.clone())).collect(),
            groups: old.groups,
            kp_signers: vec![key],
            pending: old.pending.into_iter().map(|(g, c, w)| (g, c, w, None)).collect(),
            storage: old.storage,
            app_data: serde_bytes::ByteBuf::new(),
            retired: Vec::new(),
            retired_epochs: Vec::new(),
            seen: Vec::new(),
        })
    }

    /// Entries in storage (tests: proves the wipe emptied it).
    pub fn stored_entries(&self) -> usize { self.provider.stored_entries() }
}

impl Drop for MlsClient {
    fn drop(&mut self) { self.wipe(); }
}

#[cfg(test)]
mod storage_tests {
    use super::*;

    /// The store OpenMLS writes group secrets into holds CBOR, never JSON,
    /// and the wipe leaves nothing.
    #[test]
    fn stored_state_is_binary_and_wiped() {
        let mut a = MlsClient::new(b"alice");
        let mut b = MlsClient::new(b"bob");
        a.create_group(b"g").unwrap();
        let c = a.add_members(b"g", &[b.key_package().unwrap()]).unwrap();
        a.process(b"g", &c).unwrap();
        let _ = a.encrypt(b"g", b"x").unwrap();
        let values = a.provider.storage_values_for_test();
        assert!(values.len() > 5, "expected group state in storage");
        for v in &values {
            let first = v.first().copied().unwrap_or(0);
            assert!(!matches!(first, b'{' | b'[' | b'"'), "JSON-looking value in storage");
            assert!(std::str::from_utf8(v).map(|t| !t.contains("\"secret\"")).unwrap_or(true));
        }
        a.wipe();
        assert!(a.provider.storage_values_for_test().is_empty());
    }

    /// A state sealed by the previous format (one signing key for the
    /// client) opens, and that key becomes the group's key.
    #[test]
    fn a_version_1_state_is_migrated() {
        #[derive(serde::Serialize)]
        struct V1<'a> {
            identity: &'a serde_bytes::Bytes,
            sig_pub: &'a serde_bytes::Bytes,
            sig_sk: &'a serde_bytes::Bytes,
            groups: Vec<&'a serde_bytes::Bytes>,
            pending: Vec<(&'a serde_bytes::Bytes, &'a serde_bytes::Bytes,
                          Option<&'a serde_bytes::Bytes>)>,
            storage: &'a serde_bytes::Bytes,
        }
        let mut a = MlsClient::new(b"alice");
        let mut b = MlsClient::new(b"bob");
        a.create_group(b"g").unwrap();
        let add = a.add_members(b"g", &[b.key_package().unwrap()]).unwrap();
        let w = match a.process(b"g", &add).unwrap() {
            Event::Commit { welcome: Some(w), .. } => w,
            other => panic!("{other:?}"),
        };
        b.join(&w).unwrap();
        let key = a.signers.get(b"g".as_slice()).unwrap();
        let storage = a.provider.secure_storage().snapshot().unwrap();
        let bb = serde_bytes::Bytes::new;
        let v1 = V1 { identity: bb(b"alice"), sig_pub: bb(key.public()),
                      sig_sk: bb(key.secret()), groups: vec![bb(b"g")], pending: vec![],
                      storage: bb(&storage) };
        let mut plain = Vec::new();
        ciborium::ser::into_writer(&v1, &mut plain).unwrap();
        let dek = [9u8; 32];
        let k = state_key(&dek).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&k[..]).unwrap();
        let mut aad = state_aad(b"ctx");
        aad[4] = STATE_VERSION_1;
        let nonce = [1u8; 12];
        let ct = cipher.encrypt(&Nonce::try_from(&nonce[..]).expect("a 12-byte AES-GCM nonce"),
                                Payload { msg: &plain, aad: &aad }).unwrap();
        let mut blob = STATE_MAGIC.to_vec();
        blob.push(STATE_VERSION_1);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);

        let mut opened = MlsClient::import_sealed(&dek, b"ctx", &blob).unwrap();
        assert_eq!(opened.own_fingerprint(b"g").unwrap(), a.own_fingerprint(b"g").unwrap());
        let m = opened.encrypt(b"g", b"after migration").unwrap();
        assert!(matches!(b.process(b"g", &m).unwrap(), Event::Application { .. }));
        // Saved again, it is the current format.
        assert_eq!(opened.export_sealed(&dek, b"ctx").unwrap()[4], STATE_VERSION);
    }

    /// A STANDALONE proposal (RFC 9420 §12.1), which no OTRv4Plus client
    /// sends -- they commit their proposals inline -- but which a member may
    /// receive. It must authenticate, be queued rather than shown, refuse a
    /// tampered or replayed copy, and be folded in by the next commit without
    /// breaking the group.
    #[test]
    fn a_standalone_proposal_is_queued_then_committed() {
        let mut a = MlsClient::new(b"alice");
        let mut b = MlsClient::new(b"bob");
        a.create_group(b"g").unwrap();
        let add = a.add_members(b"g", &[b.key_package().unwrap()]).unwrap();
        let welcome = match a.process(b"g", &add).unwrap() {
            Event::Commit { welcome: Some(w), .. } => w,
            _ => panic!("expected our add to land with a Welcome"),
        };
        b.join(&welcome).unwrap();

        // Bob proposes a fresh leaf for himself, without committing it.
        let proposal = {
            let (provider, signer) = (&b.provider, b.signers.get(b"g".as_slice()).unwrap());
            let group = b.groups.get_mut(b"g".as_slice()).unwrap();
            let (out, _ref) = group
                .propose_self_update(provider, signer, LeafNodeParameters::default())
                .unwrap();
            out.to_bytes().unwrap()
        };

        assert!(matches!(a.process(b"g", &proposal).unwrap(), Event::Proposal));
        assert!(a.process(b"g", &proposal).is_err(), "a replayed proposal was accepted");
        let epoch = a.epoch(b"g").unwrap();

        // Alice's next commit folds the queued proposal in; both move on.
        let commit = a.self_update(b"g").unwrap();
        assert!(matches!(a.process(b"g", &commit).unwrap(), Event::Commit { ours: true, .. }));
        assert!(matches!(b.process(b"g", &commit).unwrap(), Event::Commit { .. }));
        assert_eq!(a.epoch(b"g").unwrap(), epoch + 1);
        assert_eq!(b.epoch(b"g").unwrap(), epoch + 1);

        let ct = b.encrypt(b"g", b"after the proposal").unwrap();
        match a.process(b"g", &ct).unwrap() {
            Event::Application { plaintext, .. } => assert_eq!(&plaintext[..], b"after the proposal"),
            _ => panic!("expected an application message"),
        }
    }

    /// A tampered copy is refused, and the GENUINE message arriving after it
    /// is still delivered. Up to openmls 0.9.1 the rejected copy spent the
    /// generation's key, so the genuine message was refused too
    /// (GHSA-p276-g3f3-wwgh: "Rejected private messages can advance the
    /// sender ratchet and block later messages from that sender"), and this
    /// test recorded that. 0.9.2 fixes it; the change is deliberate.
    #[test]
    fn a_tampered_copy_is_refused_and_the_genuine_one_still_arrives() {
        let mut a = MlsClient::new(b"alice");
        let mut b = MlsClient::new(b"bob");
        a.create_group(b"g").unwrap();
        let add = a.add_members(b"g", &[b.key_package().unwrap()]).unwrap();
        let welcome = match a.process(b"g", &add).unwrap() {
            Event::Commit { welcome: Some(w), .. } => w,
            _ => panic!("expected a Welcome"),
        };
        b.join(&welcome).unwrap();

        let genuine = b.encrypt(b"g", b"first").unwrap();
        let mut tampered = genuine.clone();
        let i = tampered.len() - 10;
        tampered[i] ^= 0x01;
        assert!(a.process(b"g", &tampered).is_err(), "a tampered message was accepted");
        match a.process(b"g", &genuine).unwrap() {
            Event::Application { plaintext, .. } => assert_eq!(&plaintext[..], b"first"),
            _ => panic!("expected the genuine application message"),
        }

        // The group is unharmed: the next message decrypts.
        let next = b.encrypt(b"g", b"second").unwrap();
        match a.process(b"g", &next).unwrap() {
            Event::Application { plaintext, .. } => assert_eq!(&plaintext[..], b"second"),
            _ => panic!("expected an application message"),
        }
    }
}

#[cfg(test)]
mod retired_key_tests {
    //! F4: retired signing keys are published (epochal signatures). A key a
    //! rotation retired is kept, then published to the group; members learn
    //! it can no longer prove anything it signed, and it cannot sign into the
    //! group any more.
    use super::*;
    use crate::provider::composite_verify;
    use openmls_traits::signatures::Signer;

    const G: &[u8] = b"team@conference.example.i2p";

    fn pair() -> (MlsClient, MlsClient) {
        let mut a = MlsClient::new(b"alice");
        let mut b = MlsClient::new(b"bob");
        a.create_group(G).unwrap();
        let commit = a.add_members(G, &[b.key_package().unwrap()]).unwrap();
        let welcome = match a.process(G, &commit).unwrap() {
            Event::Commit { welcome: Some(w), .. } => w,
            other => panic!("{other:?}"),
        };
        b.join(&welcome).unwrap();
        (a, b)
    }

    /// Alice rotates; both process the commit, in room order, and Bob
    /// acknowledges it (F4: nothing is published before he has).
    fn rotate(a: &mut MlsClient, b: &mut MlsClient) {
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        b.process(G, &commit).unwrap();
        let ack = b.acknowledge(G).unwrap();
        assert!(matches!(a.process(G, &ack).unwrap(), Event::Acknowledged { .. }));
    }

    fn copy_of(key: &SignatureKeyPair) -> SignatureKeyPair {
        SignatureKeyPair::from_parts(key.public().to_vec(),
                                     Zeroizing::new(key.secret().to_vec())).unwrap()
    }

    #[test]
    fn a_rotation_retires_the_old_key_and_its_publication_reaches_the_members() {
        let (mut a, mut b) = pair();
        let old = a.own_fingerprint(G).unwrap();
        rotate(&mut a, &mut b);
        assert_eq!(a.retired_count(G), 1);
        let wire = a.reveal_retired(G).unwrap().expect("one key to publish");
        assert_eq!(a.retired_count(G), 0, "published keys are dropped here");
        match b.process(G, &wire).unwrap() {
            Event::KeysRevealed { sender, fingerprints } => {
                assert_eq!(sender, b"alice");
                assert_eq!(fingerprints, vec![old]);
            }
            other => panic!("{other:?}"),
        }
        assert!(a.reveal_retired(G).unwrap().is_none(), "nothing left to publish");
    }

    #[test]
    fn the_published_key_forges_old_signatures_but_cannot_sign_into_the_group() {
        let (mut a, mut b) = pair();
        rotate(&mut a, &mut b);
        let published = copy_of(&a.retired[G][0]);
        // Anyone holding it can now make a signature its public key accepts:
        // that is what makes what it signed deniable.
        let forged = Signer::sign(&published, b"a line alice never wrote").unwrap();
        assert!(composite_verify(published.public(), b"a line alice never wrote", &forged).is_ok());
        // But not into the group: the tree holds alice's new key.
        let (provider, group) = (&a.provider, a.groups.get_mut(G).unwrap());
        let msg = group.create_message(provider, &published, b"forged into the group").unwrap();
        let wire = out_bytes(&msg).unwrap();
        assert!(b.process(G, &wire).is_err());
    }

    /// The F4 residual, asserted (MLS_SECURITY_HARDENING §1): release does
    /// not reach back. A signature someone checked while the key was secret
    /// checks exactly as well after the key is published; what changes is
    /// only that others can now make ones that check too.
    #[test]
    fn residual_a_signature_checked_before_release_still_checks_after_it() {
        let (mut a, mut b) = pair();
        let before = copy_of(&a.signers[G]);
        let captured = Signer::sign(&before, b"said while the key was secret").unwrap();
        assert!(composite_verify(before.public(), b"said while the key was secret", &captured).is_ok());
        rotate(&mut a, &mut b);
        let wire = a.reveal_retired(G).unwrap().expect("published");
        assert!(matches!(b.process(G, &wire).unwrap(), Event::KeysRevealed { .. }));
        assert!(composite_verify(before.public(), b"said while the key was secret", &captured).is_ok(),
                "the capture verifies as it did; release cannot undo that");
    }

    /// The F4 residual, asserted: the publication is a group message,
    /// encrypted to the members, so the set that can forge is the members
    /// who received it. A client outside the group cannot read it.
    #[test]
    fn residual_only_the_groups_members_receive_the_published_key() {
        let (mut a, mut b) = pair();
        let mut outsider = MlsClient::new(b"mallory");
        outsider.create_group(b"elsewhere@conference.example.i2p").unwrap();
        rotate(&mut a, &mut b);
        let wire = a.reveal_retired(G).unwrap().expect("published");
        assert!(outsider.process(G, &wire).is_err(), "not a member: nothing to read");
        assert!(matches!(b.process(G, &wire).unwrap(), Event::KeysRevealed { .. }));
    }

    #[test]
    fn a_key_in_use_or_a_mismatched_pair_is_not_accepted() {
        let (mut a, mut b) = pair();
        let current = copy_of(&a.signers[G]);
        let other = SignatureKeyPair::generate();
        let body = |pairs: &[(&[u8], &[u8])]| {
            let mut out = (pairs.len() as u16).to_be_bytes().to_vec();
            for (public, secret) in pairs {
                out.extend_from_slice(&(public.len() as u32).to_be_bytes());
                out.extend_from_slice(public);
                out.extend_from_slice(&(secret.len() as u32).to_be_bytes());
                out.extend_from_slice(secret);
            }
            out
        };
        let now = Some(current.public());
        assert!(revealed_fingerprints(&body(&[(current.public(), current.secret())]), now).is_empty(),
                "the sender's current key is never accepted as retired");
        assert!(revealed_fingerprints(&body(&[(current.public(), other.secret())]), None).is_empty(),
                "a private half that does not sign for the public half");
        // The Ed448 half right, the ML-DSA-87 half another key's: `from_parts`
        // checks only the Ed448 half, so this is `is_consistent`'s case
        // (audit 2026-10-26: removing that check failed no test before).
        let ed = crate::provider::ED448_SEED_BYTES;
        let spliced = [&current.secret()[..ed], &other.secret()[ed..]].concat();
        assert!(revealed_fingerprints(&body(&[(current.public(), &spliced)]), None).is_empty(),
                "an ML-DSA half that does not sign for its public half");
        // An ML-DSA half that `from_expanded` would abort on (panic=abort):
        // the Ed448 half matches its seed, so only the decodability check
        // catches it. It must be dropped, never reach from_expanded.
        let ed = crate::provider::ED448_SEED_BYTES;
        let mut undecodable = other.secret().to_vec();
        for b in &mut undecodable[ed..] { *b = 0xff; }
        let ed_pub = &other.public()[..crate::provider::ED448_PUBLIC_KEY_BYTES];
        let mut mixed_pub = ed_pub.to_vec();
        mixed_pub.extend_from_slice(&other.public()[crate::provider::ED448_PUBLIC_KEY_BYTES..]);
        assert!(revealed_fingerprints(&body(&[(&mixed_pub, &undecodable)]), None).is_empty(),
                "an undecodable ML-DSA half is dropped, not decoded");
        let good = body(&[(other.public(), other.secret())]);
        assert_eq!(revealed_fingerprints(&good, now), vec![fingerprint(other.public())]);
        assert!(revealed_fingerprints(&good[..good.len() - 1], now).is_empty(), "truncated");
        let mut long = good.clone();
        long.push(0);
        assert!(revealed_fingerprints(&long, now).is_empty(), "trailing bytes");
        assert!(revealed_fingerprints(&body(&[]), now).is_empty(), "none");
        let five: Vec<(&[u8], &[u8])> = (0..5).map(|_| (other.public(), other.secret())).collect();
        assert!(revealed_fingerprints(&body(&five), now).is_empty(), "too many");
        // And through the group: a publication of the current key is empty.
        let mut plain = REVEAL_MAGIC.to_vec();
        plain.extend_from_slice(&body(&[(current.public(), current.secret())]));
        let wire = a.encrypt(G, &plain).unwrap();
        match b.process(G, &wire).unwrap() {
            Event::KeysRevealed { fingerprints, .. } => assert!(fingerprints.is_empty()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn retired_keys_survive_a_restart_and_go_with_the_group() {
        let (mut a, mut b) = pair();
        rotate(&mut a, &mut b);
        rotate(&mut a, &mut b);
        let dek = [7u8; 32];
        let sealed = a.export_sealed(&dek, b"alice").unwrap();
        let mut again = MlsClient::import_sealed(&dek, b"alice", &sealed).unwrap();
        assert_eq!(again.retired_count(G), 2);
        again.forget_group(G);
        assert_eq!(again.retired_count(G), 0);
        a.wipe();
        assert!(a.retired.is_empty());
    }

    #[test]
    fn retired_keys_are_bounded_and_published_in_batches() {
        let (mut a, mut b) = pair();
        for _ in 0..(MAX_RETIRED + 3) {
            rotate(&mut a, &mut b);
        }
        assert_eq!(a.retired_count(G), MAX_RETIRED);
        let mut published = 0;
        while let Some(wire) = a.reveal_retired(G).unwrap() {
            match b.process(G, &wire).unwrap() {
                Event::KeysRevealed { fingerprints, .. } => {
                    assert!(fingerprints.len() <= MAX_REVEAL_PER_MESSAGE);
                    published += fingerprints.len();
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(published, MAX_RETIRED);
    }

    /// PQC_DECISIONS (c): the composite key is released as a unit. A forgery
    /// from the publication satisfies BOTH halves of "both must verify", and
    /// either half alone would not do: corrupting either half of a forged
    /// signature fails the composite check.
    #[test]
    fn a_publication_carries_both_halves_of_the_composite_key() {
        use crate::provider::{COMPOSITE_PUBLIC_KEY_BYTES, COMPOSITE_SECRET_KEY_BYTES,
                              ED448_SIGNATURE_BYTES};
        let (mut a, mut b) = pair();
        rotate(&mut a, &mut b);
        let published = copy_of(&a.retired[G][0]);
        assert_eq!(published.public().len(), COMPOSITE_PUBLIC_KEY_BYTES);
        assert_eq!(published.secret().len(), COMPOSITE_SECRET_KEY_BYTES,
                   "the Ed448 seed and the ML-DSA-87 key, together");
        let forged = Signer::sign(&published, b"forged").unwrap();
        assert!(composite_verify(published.public(), b"forged", &forged).is_ok());
        for at in [0, ED448_SIGNATURE_BYTES + 10] {           // Ed448 half, ML-DSA half
            let mut bad = forged.clone();
            bad[at] ^= 1;
            assert!(composite_verify(published.public(), b"forged", &bad).is_err(),
                    "the composite rule still checks each half");
        }
        // Only the ML-DSA half, offered as if it were the key, is not the
        // member's key: its fingerprint is another key's.
        let ml_pk = published.public()[crate::provider::ED448_PUBLIC_KEY_BYTES..].to_vec();
        assert_ne!(fingerprint(&ml_pk), fingerprint(published.public()));
    }

    #[test]
    fn nothing_is_published_while_a_commit_is_pending() {
        let (mut a, mut b) = pair();
        rotate(&mut a, &mut b);
        let _pending = a.self_update(G).unwrap();
        assert_eq!(a.reveal_retired(G), Err(MlsError::CommitPending));
    }
}

#[cfg(test)]
mod f4_containment_tests {
    //! F4 CONTAINMENT. What these check, in the code's own terms: F4
    //! publishes a member's retired LEAF signing key -- one per member per
    //! group, made at that member's self-update, replaced at its next one.
    //! ("Epoch N key" in the names below is this key; it may span several
    //! epochs, because other members' commits advance the epoch without
    //! rotating it.)
    //!
    //! INVARIANT. A published key can produce only signatures that verify
    //! under its own retired public key -- forgeries for a transcript of what
    //! it signed. It cannot sign anything a member accepts after its
    //! retirement; no later key is derived from it; a message it signed for
    //! an epoch now closed is refused by a member in a later epoch; and it is
    //! no key in any other group.
    //!
    //! WHY, AND WHEN. MLS checks no "epoch authenticator" on application
    //! messages. A member refuses an old-epoch message because OpenMLS's
    //! `process_message` takes only the epoch it is in, under that epoch's
    //! secrets, against the sender's leaf in its current tree, and because
    //! both configurations keep no past epoch (`max_past_epochs(0)`, stated
    //! in the code). A member that has not yet processed the rotation is
    //! still in the old epoch and would accept such a message
    //! (`residual_...accepts_the_retired_key_until_it_does`). So the key is
    //! published only once every other member has acknowledged an epoch at
    //! or after the rotation (`publication_waits_...`).
    use super::*;
    use crate::provider::composite_verify;
    use openmls_traits::signatures::Signer;

    const G: &[u8] = b"team@conference.example.i2p";
    const H: &[u8] = b"other@conference.example.i2p";

    fn copy_of(key: &SignatureKeyPair) -> SignatureKeyPair {
        SignatureKeyPair::from_parts(key.public().to_vec(),
                                     Zeroizing::new(key.secret().to_vec())).unwrap()
    }

    /// Alice creates [group] and adds each of [others], in room order.
    fn group_of(group: &[u8], a: &mut MlsClient, others: &mut [&mut MlsClient]) {
        a.create_group(group).unwrap();
        for i in 0..others.len() {
            let commit = a.add_members(group, &[others[i].key_package().unwrap()]).unwrap();
            let welcome = match a.process(group, &commit).unwrap() {
                Event::Commit { welcome: Some(w), .. } => w,
                other => panic!("{other:?}"),
            };
            // Members already in process the add (all before the new one).
            for m in others[..i].iter_mut() { m.process(group, &commit).unwrap(); }
            others[i].join(&welcome).unwrap();
        }
    }

    /// [member] acknowledges the epoch it is in, and Alice receives it.
    fn ack(group: &[u8], a: &mut MlsClient, member: &mut MlsClient) {
        let wire = member.acknowledge(group).unwrap();
        assert!(matches!(a.process(group, &wire).unwrap(), Event::Acknowledged { .. }));
    }

    /// Alice rotates her leaf key; [members] process the commit and
    /// acknowledge it. Returns the key F4 then publishes.
    fn rotate(group: &[u8], a: &mut MlsClient, members: &mut [&mut MlsClient]) -> SignatureKeyPair {
        let commit = a.self_update(group).unwrap();
        a.process(group, &commit).unwrap();
        for m in members.iter_mut() { m.process(group, &commit).unwrap(); }
        for m in members.iter_mut() { ack(group, a, m); }
        assert_eq!(a.publishable_count(group), a.retired_count(group));
        copy_of(&a.retired[group][0])
    }

    fn is_application(e: &Result<Event>) -> bool {
        matches!(e, Ok(Event::Application { .. }))
    }

    /// Test 1: Positive control first: the published key forges a transcript
    /// signature that verifies under its own public key (the deniability
    /// mechanism). Then: a message it signs in the next epoch is refused.
    #[test]
    #[allow(non_snake_case)]
    fn releasing_epoch_N_key_cannot_sign_for_epoch_N_plus_1() {
        let (mut a, mut b) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"));
        group_of(G, &mut a, &mut [&mut b]);
        let epoch_n = a.groups[G].epoch().as_u64();
        let published = rotate(G, &mut a, &mut [&mut b]);
        assert_eq!(b.groups[G].epoch().as_u64(), epoch_n + 1);
        let forged = Signer::sign(&published, b"a line alice never wrote in epoch N").unwrap();
        assert!(composite_verify(published.public(), b"a line alice never wrote in epoch N",
                                 &forged).is_ok(), "positive control: transcript forgery");
        let (provider, group) = (&a.provider, a.groups.get_mut(G).unwrap());
        let msg = group.create_message(provider, &published, b"forged into epoch N+1").unwrap();
        let got = b.process(G, &out_bytes(&msg).unwrap());
        assert!(got.is_err() && !is_application(&got), "{got:?}");
    }

    /// Test 2: Derivation tree: every leaf key is `SignatureKeyPair::generate_for`
    /// (`generate()` is `generate_for(COMPOSITE)`) -- ML-DSA-87 from its
    /// keygen and an Ed448 seed from `getrandom`, fresh each time -- at
    /// create_group, at each KeyPackage, and at each self_update. No key is
    /// computed from another; the old key only SIGNS the commit that brings
    /// in the new one. So K(N+1) is independent of K(N), and releasing K(N)
    /// reveals nothing about K(N+1).
    #[test]
    #[allow(non_snake_case)]
    fn epoch_N_plus_1_key_cannot_be_derived_from_epoch_N_key() {
        let src = include_str!("client.rs");
        let body = &src[src.find("pub fn self_update(").unwrap()..];
        let body = &body[..body.find("\n    }\n").unwrap()];
        assert!(body.contains("SignatureKeyPair::generate_for(scheme)"), "fresh keygen");
        for derive in ["secret()", "from_parts", "Sha512", "hkdf", "derive"] {
            assert!(!body.contains(derive), "the new key must not be computed from the old ({derive})");
        }
        let prov = include_str!("provider.rs");
        let gen = &prov[prov.find("pub fn generate_for(").unwrap()..];
        let gen = &gen[..gen.find("\n    }\n").unwrap()];
        assert!(gen.contains("mldsa87_keypair()") && gen.contains("getrandom::fill"));
        // And behaviourally: three rotations, four unrelated keys.
        let (mut a, mut b) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"));
        group_of(G, &mut a, &mut [&mut b]);
        let mut seen = vec![a.signers[G].public().to_vec()];
        for _ in 0..3 {
            rotate(G, &mut a, &mut [&mut b]);
            seen.push(a.signers[G].public().to_vec());
        }
        let ed: Vec<_> = seen.iter().map(|k| k[..57].to_vec()).collect();
        for i in 0..ed.len() { for j in i + 1..ed.len() { assert_ne!(ed[i], ed[j]); } }
    }

    /// Test 3: The strongest old-epoch message there is: one Alice really signed
    /// with the key in epoch N and really encrypted under epoch N, held back,
    /// then presented after the key is published. Carol takes it in epoch N
    /// (the positive control: the bytes are good), then processes the
    /// rotation. After publication, Bob and Carol, both in epoch N+1, refuse
    /// it and surface nothing. Also covers the configuration: with a past
    /// epoch kept, Bob accepts it (the `max_past_epochs(1)` mutant).
    #[test]
    fn a_message_signed_with_a_released_epoch_key_is_rejected_by_a_client_in_a_later_epoch() {
        let (mut a, mut b, mut c) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"),
                                     MlsClient::new(b"carol"));
        group_of(G, &mut a, &mut [&mut b, &mut c]);
        let held = a.encrypt(G, b"signed with the key that will be published").unwrap();
        let control = c.process(G, &held);
        assert!(is_application(&control), "positive control in epoch N: {control:?}");
        rotate(G, &mut a, &mut [&mut b, &mut c]);
        let _published = a.reveal_retired(G).unwrap().expect("the key is published");
        for m in [&mut b, &mut c] {
            let epoch_before = m.groups[G].epoch().as_u64();
            let got = m.process(G, &held);
            assert!(got.is_err(), "accepted in a later epoch: {got:?}");
            assert!(!is_application(&got), "no plaintext reached the application");
            assert_eq!(m.groups[G].epoch().as_u64(), epoch_before, "state untouched");
        }
    }

    /// Test 4: Source check only (renamed 2026-10-27: under its earlier name it
    /// claimed a behavioural check test 3 already makes). Both group
    /// configurations state `max_past_epochs(0)`, and nothing else about
    /// past epochs: containment does not rest on OpenMLS's default.
    #[test]
    fn max_past_epochs_is_zero_in_every_group_config() {
        let src = include_str!("client.rs");
        for config in ["fn create_config()", "fn join_config()"] {
            let body = &src[src.find(config).unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            assert_eq!(body.matches("max_past_epochs(").count(), 1, "{config}");
            assert!(body.contains(".max_past_epochs(0)"), "{config}: zero, stated");
            for keep in ["past_epoch_deletion_policy", "KeepAll"] {
                assert!(!body.contains(keep), "{config}: {keep}");
            }
        }
    }

    /// Test 5: Alice is in two groups at the same epoch. Her published G key is
    /// not her H key; it forges nothing that H's key accepts; signed into H
    /// it is refused; her genuine H messages still verify.
    #[test]
    fn epoch_keys_are_not_shared_between_groups() {
        let (mut a, mut b) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"));
        group_of(G, &mut a, &mut [&mut b]);
        group_of(H, &mut a, &mut [&mut b]);
        assert_eq!(a.groups[G].epoch(), a.groups[H].epoch(), "same epoch number");
        let published = rotate(G, &mut a, &mut [&mut b]);
        let h_key = a.signers[H].public().to_vec();
        assert_ne!(published.public(), h_key.as_slice());
        let forged = Signer::sign(&published, b"in group H").unwrap();
        assert!(composite_verify(&h_key, b"in group H", &forged).is_err());
        let (provider, group) = (&a.provider, a.groups.get_mut(H).unwrap());
        let msg = group.create_message(provider, &published, b"forged into H").unwrap();
        assert!(b.process(H, &out_bytes(&msg).unwrap()).is_err());
        let genuine = a.encrypt(H, b"really alice, in H").unwrap();
        assert!(is_application(&b.process(H, &genuine)), "H unforged and still verifying");
    }

    /// THE GAP, demonstrated. Carol has not processed Alice's rotation, so
    /// she is still in epoch N. A message signed with Alice's retired key and
    /// encrypted under epoch N is accepted by her as Alice's -- an
    /// impersonation, not a transcript forgery. After she processes the
    /// commit, the same kind of message is refused. The forger is a copy of
    /// Alice's state at epoch N, standing in for any member who kept epoch
    /// N's secrets: MLS derives every leaf's message keys from the epoch
    /// secret all members share, so a member could build these bytes, though
    /// OpenMLS gives no call to send as another leaf. Publication is what
    /// would hand that member the key; so it waits (next test).
    #[test]
    fn residual_a_member_that_has_not_processed_the_rotation_accepts_the_retired_key_until_it_does() {
        let (mut a, mut b, mut c) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"),
                                     MlsClient::new(b"carol"));
        group_of(G, &mut a, &mut [&mut b, &mut c]);
        let dek = [9u8; 32];
        let mut forger = MlsClient::import_sealed(&dek, b"x", &a.export_sealed(&dek, b"x").unwrap())
            .unwrap();                                          // epoch N's secrets
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        b.process(G, &commit).unwrap();
        ack(G, &mut a, &mut b);
        let retired = copy_of(&a.retired[G][0]);
        let forge = |forger: &mut MlsClient, text: &[u8]| {
            let (provider, group) = (&forger.provider, forger.groups.get_mut(G).unwrap());
            out_bytes(&group.create_message(provider, &retired, text).unwrap()).unwrap()
        };
        let first = forge(&mut forger, b"alice did not write this");
        match c.process(G, &first) {
            Ok(Event::Application { sender, plaintext }) => {
                assert_eq!(sender, b"alice");
                assert_eq!(plaintext.as_slice(), b"alice did not write this");
            }
            other => panic!("the gap is not where this test says it is: {other:?}"),
        }
        assert_eq!(a.reveal_retired(G).unwrap(), None, "so nothing is published to Bob yet");
        assert_eq!(a.awaiting(G), vec![b"carol".to_vec()]);
        c.process(G, &commit).unwrap();
        let second = forge(&mut forger, b"nor this");
        assert!(c.process(G, &second).is_err(), "past the rotation, refused");
    }

    /// Option A, firing. The key waits for every other member: Bob's
    /// acknowledgement alone publishes nothing while Carol is behind; once
    /// Carol is past the rotation, it goes. Any message of hers in that
    /// epoch counts, not only an acknowledgement. A member added after the
    /// rotation never held epoch N and is not waited for; a member removed
    /// is no longer waited for.
    #[test]
    fn publication_waits_until_every_member_has_acknowledged_the_rotation() {
        let (mut a, mut b, mut c) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"),
                                     MlsClient::new(b"carol"));
        group_of(G, &mut a, &mut [&mut b, &mut c]);
        // Carol speaks in epoch N, before the rotation: that proves epoch N,
        // not the one after it.
        let said = c.encrypt(G, b"before").unwrap();
        assert!(is_application(&a.process(G, &said)));
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        assert_eq!(a.awaiting(G), vec![b"bob".to_vec(), b"carol".to_vec()]);
        b.process(G, &commit).unwrap();
        ack(G, &mut a, &mut b);
        assert_eq!(a.awaiting(G), vec![b"carol".to_vec()]);
        assert_eq!(a.reveal_retired(G).unwrap(), None, "Carol is still in epoch N");
        assert_eq!(a.retired_count(G), 1, "kept, not dropped");
        c.process(G, &commit).unwrap();
        let said = c.encrypt(G, b"hello").unwrap();             // a message counts too
        assert!(is_application(&a.process(G, &said)));
        assert!(a.awaiting(G).is_empty());
        let wire = a.reveal_retired(G).unwrap().expect("everyone is past it");
        assert!(matches!(b.process(G, &wire).unwrap(), Event::KeysRevealed { .. }));

        // A newcomer after a rotation is not waited for.
        let mut d = MlsClient::new(b"dave");
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        for m in [&mut b, &mut c] { m.process(G, &commit).unwrap(); ack(G, &mut a, m); }
        let add = a.add_members(G, &[d.key_package().unwrap()]).unwrap();
        let welcome = match a.process(G, &add).unwrap() {
            Event::Commit { welcome: Some(w), .. } => w,
            other => panic!("{other:?}"),
        };
        d.join(&welcome).unwrap();
        assert!(a.awaiting(G).is_empty(), "dave joined after it: {:?}", a.awaiting(G));
        // A removed member is not waited for: Bob is behind on a new rotation,
        // then removed.
        for m in [&mut b, &mut c] { m.process(G, &add).unwrap(); }
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        for m in [&mut c, &mut d] { m.process(G, &commit).unwrap(); ack(G, &mut a, m); }
        assert_eq!(a.awaiting(G), vec![b"bob".to_vec()]);
        let rm = a.remove_members(G, &[b"bob".to_vec()]).unwrap();
        a.process(G, &rm).unwrap();
        assert!(a.awaiting(G).is_empty());
        assert!(a.reveal_retired(G).unwrap().is_some());
    }

    /// The waiting survives a restart: the retirement epochs and what each
    /// member is known to be in are sealed with the rest.
    #[test]
    fn what_a_retired_key_waits_for_survives_a_restart() {
        let (mut a, mut b, mut c) = (MlsClient::new(b"alice"), MlsClient::new(b"bob"),
                                     MlsClient::new(b"carol"));
        group_of(G, &mut a, &mut [&mut b, &mut c]);
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        b.process(G, &commit).unwrap();
        ack(G, &mut a, &mut b);
        let dek = [7u8; 32];
        let mut again = MlsClient::import_sealed(&dek, b"alice", &a.export_sealed(&dek, b"alice")
            .unwrap()).unwrap();
        assert_eq!(again.awaiting(G), vec![b"carol".to_vec()]);
        assert_eq!(again.reveal_retired(G).unwrap(), None);
        c.process(G, &commit).unwrap();
        ack(G, &mut again, &mut c);
        assert!(again.reveal_retired(G).unwrap().is_some());
    }
}

#[cfg(test)]
mod voice_key_reuse_tests {
    //! A group call's media keys are handed out once per call per epoch
    //! (review of 2026-12-03). The sending key and the nonces come from
    //! (epoch, call id, our leaf) alone and the counter starts at 0, so a
    //! second set for the same call in the same epoch would reuse AES-GCM
    //! nonces under one key: the XOR of two frames, and the authentication
    //! key, given away.
    use super::*;
    use crate::group_voice::GroupVoice;

    const G: &[u8] = b"room@conference.example.i2p";

    fn pair() -> (MlsClient, MlsClient) {
        let mut a = MlsClient::new(b"alice");
        let mut b = MlsClient::new(b"bob");
        a.create_group(G).unwrap();
        let commit = a.add_members(G, &[b.key_package().unwrap()]).unwrap();
        let welcome = match a.process(G, &commit).unwrap() {
            Event::Commit { welcome: Some(w), .. } => w,
            other => panic!("{other:?}"),
        };
        b.join(&welcome).unwrap();
        (a, b)
    }

    /// The hazard itself: two senders for one (root, call, epoch, leaf)
    /// encrypt with the same keystream.
    #[test]
    fn two_sets_of_keys_for_one_call_and_epoch_share_a_keystream() {
        let root = [7u8; 64];
        let mut one = GroupVoice::new(&root, b"call", 3, 1).unwrap();
        let mut two = GroupVoice::new(&root, b"call", 3, 1).unwrap();
        let (p, q) = (b"first frame of audio", b"other frame of audio");
        let (x, y) = (one.seal(p).unwrap(), two.seal(q).unwrap());
        let body = 16..16 + p.len();                 // after the frame header
        let xor: Vec<u8> = x[body.clone()].iter().zip(&y[body]).map(|(a, b)| a ^ b).collect();
        let plain: Vec<u8> = p.iter().zip(q.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(xor, plain, "the ciphertexts' XOR is the plaintexts' XOR");
    }

    #[test]
    fn a_calls_keys_are_handed_out_once_per_epoch() {
        let (mut a, mut b) = pair();
        let mut va = a.group_voice(G, b"call-1").expect("first");
        assert!(matches!(a.group_voice(G, b"call-1"), Err(MlsError::Refused(_))),
                "a second set of keys for the same call in the same epoch");
        assert!(a.group_voice(G, b"call-2").is_ok(), "another call has other keys");
        assert!(b.group_voice(G, b"call-1").is_ok(), "another member has other keys");

        // A commit moves the call on; in the new epoch its keys are the
        // moved call's, and are not handed out again either.
        let commit = a.self_update(G).unwrap();
        a.process(G, &commit).unwrap();
        b.process(G, &commit).unwrap();
        assert!(a.group_voice_rekey(G, b"call-1", &mut va).unwrap());
        assert!(matches!(a.group_voice(G, b"call-1"), Err(MlsError::Refused(_))));
        assert!(!a.group_voice_rekey(G, b"call-1", &mut va).unwrap(), "already there");
    }

    #[test]
    fn forgetting_the_group_forgets_its_calls() {
        let (mut a, _b) = pair();
        let _v = a.group_voice(G, b"call").unwrap();
        a.forget_group(G);
        assert!(a.voice_issued.is_empty());
        a.wipe();
        assert!(a.voice_issued.is_empty());
    }
}
