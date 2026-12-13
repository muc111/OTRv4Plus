# MLS + audio: hardening against the OTRv4+ security posture

Owner's specification of 2026-10-03, checked against the code as it stood
(rc.25, core 0.11.0), and updated as each step lands. **Status at rc.28
(core 0.13.0): M1-M4 done; M5 (group calls) done in the core, the bridge
and the Termux client -- the Android call screen is the part still open.** Each requirement is marked **MET**, **PARTIAL** or
**NOT MET**, with where in the code it is decided, what is missing, and the
commit that closes it. "Flag" marks a place where a library forces something
weaker than the specification; those need an owner decision.

Documentation licence: CC BY-SA 4.0 (see LICENSING.md).

---

## 1. Deniability / non-provable sender identity — PARTIAL

**What MLS forces (Flag D1).** RFC 9420 §6.1 signs every handshake and every
application message (`FramedContent` signature) with the sender leaf's
signature key, and the signature travels inside the encrypted
`PrivateMessage`. No conforming configuration turns this off. So any group
member who receives a message holds a signature that a third party can
check against that leaf's key. This is a transferable proof that the holder
of key K wrote the message. OpenMLS 0.9 implements RFC 9420 faithfully, so
the property comes from the protocol, not from a library bug.

**What we do today** (`Rust/mls/src/client.rs`):

- The credential is a `BasicCredential` carrying the bare JID as a label.
  It is not signed by any long-term identity key, so it proves nothing: a
  leaf can claim any JID.
- The group signing key (the leaf signature key) is an Ed448 + ML-DSA-87
  composite; both halves must verify; either half is attributable to a
  third party (`Rust/mls/src/provider.rs`: `SignatureKeyPair::generate`,
  `composite_verify`). Removing one half would not make a message deniable:
  the other half is a signature anyone can check. The MLS client generates
  the key itself. It is **not** the OTRv4+ long-term identity key and is
  never certified by it.
- The only link between "leaf key K" and "this person" is the inviter's
  fingerprint, sent **inside the OTRv4+ session** (deniable DAKE, deniable
  MACs) when inviting, and checked against the group
  (`android_bridge/groups.py` `_on_welcome`, the binding check).
- **Gap (closed in M2, rc.27):** one signature key per client, reused
  across every group and never rotated. That made a member linkable across
  groups, and kept the proof valid for as long as the key lived.

**What gets the closest to OTRv4+ within RFC 9420** (commit M2):

1. **A fresh signature key per group**, never reused in another group.
2. **Rotation of the leaf signature key on every self-update**
   (`self_update_with_new_signer`). Each key signs only one epoch window.
3. **Optional key publication (owner decision).** After rotation, the old
   private key (since M4, both halves of the composite) could be sent to
   the group inside an MLS message,
   the way OTRv4 reveals old MAC keys. From then on anyone in the group
   could have produced signatures under it, so old signatures stop being
   evidence. This is an extension outside RFC 9420. It only helps against
   a judge who believes the leaked key was published. It costs about 4.9 KB
   per rotation.

**Done in M2 (rc.27):** 1 and 2. Each KeyPackage carries its own key, which
becomes our key in the group it brings us into; creating a group makes a
fresh one; every self-update (manual, after 50 messages, or 30 minutes,
whichever first) replaces it, and (until F4, below) the old private key was
dropped when the commit landed (`Rust/mls/src/client.rs`). The commit is signed with the old
key, so the core reports `rekeyed: (identity, old fp, new fp)` only for a
key replaced by its owner's own update -- never for a new leaf under an
old name -- and the bridge carries an SMP binding across exactly those.
The inviter's current fingerprint also travels with the Welcome over
OTRv4+, so a rotation between invite and Welcome does not fail the join.
3 (publication) was deferred (decision D1) until the owner decided it on
2026-10-26. It is now done: see **Done in F4** below.

**Done in F4 (2026-10-26): retired signing keys are published (epochal
signatures).** A key a self-update retires is no longer dropped when the
commit lands. Rust keeps it, sealed with the MLS state, and publishes it to
the group, never before every other member has acknowledged the rotation
(below):
- automatically, no sooner than `REVEAL_DELAY_SECONDS` (10 minutes) after
  the rekey landed, from `maintain`.

Until rc.213 it was also published as soon as the acknowledgements were in
after "Publish Group Keys…", which rekeyed first. That action was removed in
rc.214 (owner, 2026-11-29): group chats are not offered as deniable, and the
apps say a group's messages are signed. A member on an older build can still
press it; its history clearing is honoured as before.

The publication is one MLS application message built and encrypted in Rust.
It carries the public and private halves of up to four retired keys. A
receiver's Rust checks each pair before reporting it as `keys_revealed`,
with fingerprints only:
- the private half must sign for its public half;
- none may be the sender's current key.

The private halves never reach Python or Kotlin. A published key cannot sign
into the group any more, for two reasons that are both needed (SPEC §10,
requirement 11):
- no past epoch is kept (`max_past_epochs(0)`, stated in both group
  configurations), so a member past the rotation refuses any message of
  the old epoch;
- the key is published only after every other current member has shown it
  is past the rotation, by a message that verified in the rotation's epoch
  or later. Each member sends an acknowledgement after another member's
  rotation; any message counts. Until 2026-10-27 the reason given here was
  room order alone ("every member replaced the key before the publication
  reached them"). That did not cover a member that had not processed the
  rotation: it accepts a message signed with the old key and encrypted
  under the old epoch, which every member can build
  (`f4_containment_tests::residual_a_member_that_has_not_processed_the_rotation_accepts_the_retired_key_until_it_does`).

The current key is never published. The message sits behind the group-verification control
prefix, so a client from before F4 drops it without showing it. Gate:
- `retired_key_tests` in `Rust/mls/src/client.rs` (publication reaches the
  members; the published key forges a signature its public key accepts but
  cannot sign into the group; a current or mismatched key is refused;
  survives a restart, bounded, published in batches);
- `f4_containment_tests` (the invariant, the gap, publication waiting for
  every member, and the configuration);
- `tests/test_f4_group_key_publication.py`.

**What release does, and what it cannot do (the F4 residual, stated
exactly).** Release makes the epoch's signatures **forgeable from the moment
of release on**: a transcript produced or shown after it cannot prove who
signed any message of that epoch, because any member could have made it.
It does **not** reach back. A signature that someone captured and verified
while the key was still private was valid evidence at that moment, and stays
attributable for ever to anyone who trusts that capture. Release cannot undo
a verification already made. This residual is cryptographic and permanent;
no later mechanism removes it. How long a key stays secret, and so how long
a capture of its signatures can be made and checked against a secret key,
is the rekey period (at most 50 messages or 30 minutes) plus the delay (10
minutes), or longer until every member has acknowledged the rotation.
It does nothing for a capture already made. The forgers after release are
the group's members who received the publication, not anyone: it is an
MLS message encrypted to them
(`retired_key_tests::residual_only_the_groups_members_receive_the_published_key`,
`::residual_a_signature_checked_before_release_still_checks_after_it`).
Publication needs the app running and every member to come online after
the rotation; a member on a client from before acknowledgements holds it up
until that member updates or is removed. Past 16 retired keys per group the
oldest are wiped unpublished.

**The server's record joins the two residuals.** Residual (a) is a capture
made before the release; residual (b) is that containment relies on every
member's client deleting past epochs (`max_past_epochs(0)` is what an honest
client does; nobody can check another's). The room's server joins them. It
relays every group message and sees the ciphertext and who posted it
(`android_bridge/groups.py`, module docstring), the room's history keeps
messages for members who come back (`SecureGroups.send_bulk`'s docstring),
and any server can log what it relays (SPEC §10.1). So a capture before the
release does not need anyone to have made it at the time. A member whose
client kept a past epoch (b) can, after the publication, decrypt a message
from the server's dated record. Its signature still verifies under K, and
the server's date puts it before the release, when only K's holder could
sign: residual (a), obtained after the fact from the server and one member
whose client did not delete. This changes nothing today: group chats are
not offered as deniable (SPEC §10.1). Any future claim that group content
is deniable has to answer it.

**UI copy constraint.** No text in any client may say "past messages are
deniable", or anything equivalent. Group copy may say only that earlier keys
are published, so a transcript shown afterwards proves nothing, and that
anything copied before the publication stays signed. Pinned by
`DeniableChatTest`. The construction has not been independently reviewed,
and the app says so.

The composite key is released as a unit, the Ed448 seed and the ML-DSA-87
key together, so "both halves must verify" is unaffected: a forgery from the
publication satisfies both, and neither half is released alone
(docs/PQC_DECISIONS.md (c);
`retired_key_tests::a_publication_carries_both_halves_of_the_composite_key`).

Even with all three, a member who records traffic **before** rotation holds
signatures made by a key that was then private. Full OTRv4-style
deniability inside MLS (ring-signature or designated-verifier
authentication of leaves) is current research, for example the "deniable
MLS" constructions. It is not implementable in RFC 9420 or OpenMLS without
forking the protocol. (The recommendation of 2026-10-03, "do 1 and 2 now,
and decide on 3", was settled on 2026-10-26: 3 is done, as F4.)

## 2. Ciphersuite: AES-256-GCM + hybrid PQ — MET (M4, rc.27)

**Since rc.27 (M4):** every new group uses
`MLS_256_X448MLKEM1024_AES256GCM_SHA384_ED448MLDSA87` (private code point
0xF0A1), served by our own provider (`Rust/mls/src/provider.rs`, which
refuses everything else). The code point's name keeps the historical
`SHA384` token, but the suite hashes and HKDFs with **SHA-512** (the
vendored table binds 0xF0A1 to `Sha2_512` / `HkdfSha512`). The provider
also serves one non-hybrid suite,
`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` (0x0906, ML-KEM-1024 alone,
also SHA-512): it is a standard code point, so the reference OpenMLS
provider understands it, which is what `Rust/mls/tests/interop.rs` cross-checks
against (the private hybrid code point no other client understands). The
earlier SHA-384 code point 0x0907 is no longer served.

| requirement | since rc.27 | status |
|---|---|---|
| AEAD AES-256-GCM only | AES-256-GCM (HPKE and MLS) | **MET** |
| KEM X448 + ML-KEM-1024, binding combiner | `Rust/mls/src/hpke.rs`, KEM 0xF0A1 | **MET** |
| Signature Ed448 + ML-DSA-87 | composite, both must verify, 0xFEA1 | **MET** |
| Hash/KDF | SHA-512 / HKDF-SHA512 | fine |

Measured (4-member group): a KeyPackage is 15.4 KB, adding one member
31.0 KB (Welcome 26.5 KB), adding two 49.8 KB, a self-update 22.3 KB, a
two-letter message 4.8 KB (6.4 K characters in the room). The classical
halves add about 2-3 % to the PQ-only sizes.

As built, versus the design below: the signature code point is 0xFEA1 (the
TLS SignatureScheme private range is 0xFE00-0xFFFF, unlike MLS's), the
composite message is `"OTRv4+MLS/CompositeSig/v2" || SHA-512(pk) || m`
(MLS already labels and length-prefixes what it signs, so no separate
context field; the SHA-512 of the composite public key binds both halves),
and the HPKE secret key is `sk_x448 || sk_mlkem` (the ML-KEM public key is
inside the FIPS 203 decapsulation key, the X448 one is derived). Only
`openmls_traits` is patched (`Rust/vendor/VENDORED.md`); `openmls` takes
the suite through each leaf's declared capabilities.

**Flag C1: OpenMLS's ciphersuite list is a closed enum.** OpenMLS 0.9 /
openmls_traits 0.6 define `Ciphersuite`, `HpkeKemType` and
`SignatureScheme` as fixed enums. They contain X-Wing (X25519+ML-KEM-768)
but no X448+ML-KEM-1024 KEM and no composite signature. A new suite cannot
be added without patching both crates. Options:

- **(a) Vendor and patch** openmls_traits and openmls (`[patch.crates-io]`)
  to add private-use code points: ciphersuite `0xF0A1`
  `MLS_256_X448MLKEM1024_AES256GCM_SHA384_ED448MLDSA87`, KEM `0xF0A1`,
  signature `0xF0A1`. This is clean and honest on the wire, but we then
  maintain a fork. **Recommended.**
- (b) Put the hybrid inside the existing ML-KEM-1024 / ML-DSA-87 code points.
  OpenMLS treats keys and signatures as opaque bytes, so it would work, but
  the wire would claim an algorithm it does not use. Rejected.

**Design for (a)** (commit M4):

- **KEM (binding, X-Wing-style, at X448/ML-KEM-1024 strength):**
  `ss = SHA3-256("OTRv4+MLS/HybridKEM/v1" || ss_mlkem || ss_x448 || ct_x448 || pk_x448 || ct_mlkem || pk_mlkem)`,
  where `ct_x448` is the ephemeral X448 public key. The encapsulation key is
  `pk_x448 || pk_mlkem` (56 + 1568 bytes) and the ciphertext is
  `ct_x448 || ct_mlkem` (56 + 1568). HPKE `DeriveKeyPair` derives both halves
  from one seed with labels `"…/x448"` and `"…/mlkem"`.
- **Signature (composite):**
  `sig = Ed448(m') || ML-DSA-87(m')` with
  `m' = "OTRv4+MLS/CompositeSig/v2" || SHA-512(pk) || m` and
  `pk = pk_ed448 || pk_mldsa`. Verification requires **both** to pass;
  `SHA-512(pk)` binds both component public keys, so neither half verifies
  when paired with another key's half.
- Both halves come from crates the core already uses
  (`ed448-goldilocks-plus` for Ed448 and its RFC 7748 X448, the pure-Rust
  `ml-dsa` / `ml-kem`), with no new primitive implementation.
- Existing groups cannot survive the change (a new suite means new groups).
  The core version bumps and Termux needs `build.sh`.

## 3. Strong entropy — MET (one improvement)

- Every MLS random value comes from `getrandom` (OS CSPRNG;
  `provider.rs` `random_array` / `random_vec`). A failure returns an error,
  so the operation fails closed and never falls back. On Linux/Android,
  `getrandom(2)` blocks until the kernel pool is initialised (≥ 256 bits).
- The voice and OTR paths use the core's OS-backed RNG likewise.
- Secrets: OpenMLS keeps group state in our `SecureStorage` (zeroizing,
  `Rust/mls/src/storage.rs`). Key material types are `Zeroizing` and
  sealed at rest with a DEK. Nothing secret crosses into Python or
  Kotlin: Python sees ciphertext, public keys and plaintext it is shown.
- *Done (M2):* per-group signing keys are `Zeroizing` and dropped when
  replaced, when the group is forgotten, and on Wipe & Exit. Unused
  KeyPackage keys are capped at 16.
- The bridge's own bookkeeping (SMP bindings, invitations in flight, an
  unconfirmed commit, key-refresh times) is sealed inside the same
  AES-256-GCM state blob, bound to the account (rc.27).

## 4. Rekeying, FS and PCS — PARTIAL → mostly MET with M1

| requirement | status |
|---|---|
| Automatic Update+Commit every N messages or T minutes | **MET in M1**: defaults 50 messages / 30 min, set by `OTRV4PLUS_MLS_REKEY_MESSAGES` / `OTRV4PLUS_MLS_REKEY_SECONDS` (`android_bridge/groups.py`). Never while one of our commits is pending; a lost commit is re-sent (rc.24) |
| Commit with path on every membership change | **MET**: OpenMLS add and remove commits always carry a path when the committer's leaf is updated |
| Delete previous-epoch secrets at once | **MET**: `max_past_epochs` is left at OpenMLS's default of 0, so no past epoch is kept for decryption |
| Single-use message keys, deleted after use | **MET**: OpenMLS secret tree, default sender-ratchet window (5 out of order, 1000 forward). Each key is deleted once used |
| Heal after compromise with one Update+Commit, or Remove | **MET**: `/group rekey` (Termux), automatic self-update, `/group remove` |
| Idle leaf (no Update/Commit for > 24 h) proposed for removal by the next honest member | **MET in M3 (rc.27)** with the owner's 72 h default (U1), `OTRV4PLUS_MLS_IDLE_REMOVE_HOURS` (0 = off). Every online member self-updates at least every 30 min even when silent (`SecureGroups.maintain`, every 5 min), so only a member away for 72 h is affected; nothing is judged for 10 min after a (re)connect |

**Idle-leaf removal: a usability flag (U1).** A phone that is off
overnight sends no Update for 24 h and would be removed every morning. It
would then need a re-invite over OTRv4+ before it could read the group
again. Proposed: implement it with the timeout configurable
(`OTRV4PLUS_MLS_IDLE_REMOVE_HOURS`) and a **default of 72 h**, the removal
announced in the group. Or keep 24 h if the stricter posture is worth the
friction.

## 5. Audio calls — 1:1 MET; group calls MET on Termux (rc.28), Android screen open

1:1 voice (`Rust/src/voice.rs`, `otrv4plus_voice.py`) already matches the
specification, on Android and Termux:

- media root from **X448 + ML-KEM-1024**, both mandatory (`take_shared`
  of both), HKDF with domain labels `OTRv4+Voice/*/v1`;
- **AES-256-GCM** frames; nonce `u32(epoch) || u64(counter)`, derived and
  never transmitted;
- **rekey every 120 s** (`VOICE_REKEY_SECONDS`), two-phase with
  confirmation tags (`LABEL_CONFIRM`), bounded catch-up;
- call set-up **gated on SMP verification** (`_smp_verified`, checked in
  `_on_invite` before a session exists);
- media over **I2P datagrams** (SAM); no PSTN, no phone numbers, no clearnet.

**Group (MLS) calls, as built (M5, rc.28):**

- keys: `Rust/mls/src/group_voice.rs`, exposed as `RustGroupVoice`
  (no key getter). root = MLS exporter `("OTRv4+GroupVoice/v1", call_id,
  64)`; sender key = HKDF-SHA512(root, salt call_id, "…/Sender/v1" ||
  LP(call_id) || u64(epoch) || u32(leaf)); AES-256-GCM; nonce u32(epoch) ||
  u64(counter); ratchet every 500 frames (old key dropped); 256-frame
  replay window per sender; a forged frame never moves a chain; at most
  16 senders; the previous epoch kept for frames in flight (rotation).
- rotation: every commit moves the call to the new epoch's keys; the
  member who started the call forces a self-update every 120 s while it
  is up, and the commit landing is the confirmation. A commit that adds,
  removes or replaces a member is strict: frames go under the new epoch
  at once and the previous one is kept 2 s (`GRACE_SECONDS`). A routine
  one -- the same members, each changed key its owner's own update signed
  by the old key (`SecureGroups.rotated`) -- is received at once, sent
  under 15 s later (`SEND_DELAY_SECONDS`; at once when someone joins the
  call, since a joiner holds the new epoch alone), and its previous epoch kept
  45 s (`ROUTINE_KEEP_SECONDS`): members take a commit seconds apart over
  I2P, and with 2 s for every commit a three-way call lost ~10 s of audio
  at each self-update (device test of 2026-12-13). The cost: a
  self-update heals 15 s later, and the previous epoch's frames, which
  only its members can make, are taken 45 s instead of 2 s. Each epoch's
  keys are made once per call (Rust refuses a second export for the same
  call and epoch), so no frame counter starts over.
- who: only members we hold an SMP-verified binding for; control messages
  (ring / join / here / pause / line / leave, with each member's I2P datagram
  destination)
  are MLS application messages, never shown as chat; an unverified joiner
  is refused and reported, gets nothing and is not heard.
  Since 2026-12-03 (docs/GROUP_CALL_ADMISSION_2026-12-03.md) this holds in
  both directions and over time: a device answers a ring only from a caller
  it holds verified (`GroupCalls.join` refuses otherwise, and `ringing`
  does not offer it), so an unverified member never derives the call's
  keys or opens its microphone through an honest client; every admitted
  participant is checked again on each commit and each tick, so one who is
  removed, re-keyed by a new leaf (re-invite, new device) or no longer
  verified leaves the call at once; a member takes the creator's vouch only
  once it has verified the creator itself. "Verified" is one member's one
  key in one group (`SecureGroups.members`), the same test the screens
  count.
- ending: a call ends when hung up, when its group is gone, when its keys
  cannot follow the group's epoch, when nobody has been admitted for 90 s
  (`ALONE_SECONDS`), or when everyone it had moved to a newer call in the
  same group (that ring is then offered); two calls rung at once settle on
  the lower call id everywhere. The app releases microphone, speaker and
  I2P session on every one of these (`GroupCallBridge`).
- line reports (2026-12-12): every 10 s each participant says, as a call
  control message ("line"), how many frames of each other participant
  reached it in the last window. Like the other control messages they are
  MLS application messages, counted only from verified participants and
  refused whole if out of shape; they carry frame counts and member
  identities, nothing the group does not already know. From them a
  participant learns whether it is heard, and the side whose path failed
  rebuilds its destination (`GroupCalls.LINE_GAP`,
  `GroupCallBridge.line_due`); a participant whose reports and audio both
  stopped is off the server, and nobody spends a rebuild on it.
- transport: one SAM DATAGRAM session per call (TRANSIENT destination,
  the 1:1 tunnel options), full mesh, at most 5 participants
  (`android_bridge/group_call.py`, `otrv4plus_groupcall.py`); Opus frames
  padded to one size as in 1:1; one decoder and a short queue per sender,
  mixed with clipping.
- Termux: `/group call`, `/group answer`, `/group hangup`, `/group calls`.
- limit: every member of the epoch can derive every sender's key, so a
  member (not an outsider, not the server, not a removed member) could
  forge another member's audio -- as with SRTP/SFrame group keys. Frames
  are not signed: a 4.7 KB composite signature per 60 ms frame is not
  viable.
- open: the Android call screen and its audio path, and a test on real
  phones over I2P.

The original design, for reference:

- the media root comes from the MLS exporter
  (`exporter("OTRv4+GroupVoice/v1", call_id, 64)`), which is hybrid once
  M4 lands. There is one key per sender
  (`HKDF(root, "…/sender" || leaf_index)`), the same AES-256-GCM framing and
  nonce rule as 1:1, and the root rotates with every epoch plus a 120 s
  timer that forces a self-update;
- transport is I2P datagrams, a full mesh for up to ~5 members (each sends
  to each). A larger call needs a relay, which is a separate design;
- set-up is gated on every participant being a verified group member
  (bound over SMP-verified OTRv4+, as invitations are today).

This is the largest item: transport, mixing and UI on two clients.

## 6. Threat model notes

- **Forward secrecy:** OTRv4+ (double ratchet) and MLS (epoch deletion,
  single-use keys) both delete keys after use. Voice deletes the old root
  after a confirmed rekey.
- **Post-compromise security:** MLS heals at the next commit from the
  compromised member. M1 makes that automatic (≤ 50 messages / 30 min).
  OTRv4+ heals at the next DH ratchet step.
- **Deniability:** no deniability property is claimed for either
  (docs/SECURITY_ISSUES.md L1, F4: RESOLVED-CODE). OTRv4+ authenticates
  messages with keys both sides hold and publishes the MAC keys at close
  (L1), but its v2 handshake signs with attributable ML-DSA-87 keys, so
  taking part is provable (SPEC §10.1). MLS can only approach it (§1):
  leaf keys are tied to identity only through OTRv4+ sessions, rotated per
  group and epoch after M2, and published after rotation (F4).
- **PQ resistance:** hybrid everywhere since rc.27: OTRv4+, voice, and MLS
  (X448+ML-KEM-1024, Ed448+ML-DSA-87), so a break of either half alone does
  not break confidentiality or authentication. Groups made before rc.27
  remain PQ-only until re-created.
- **Metadata:** the room (server) sees member nicknames, timing and sizes.
  Content and the group roster in the tree are encrypted
  (`PURE_CIPHERTEXT` wire format), and KeyPackages and Welcomes travel
  inside OTRv4+ sessions, so the design gives the server no JID–key link.
  No test checks that end to end (docs/AUDIT_CLAIM_MATRIX.md 2.9).

## 7. Owner decisions (2026-10-03)

- **C1 → patch OpenMLS** (vendored openmls + openmls_traits, private-use
  code points for the hybrid KEM, composite signature and suite).
- **U1 → idle-leaf removal after 72 h**, configurable
  (`OTRV4PLUS_MLS_IDLE_REMOVE_HOURS`).
- **D1 → rotate only** (per-group leaf keys, rotated on every
  self-update); publishing old keys is deferred. *Superseded on
  2026-10-26: publication is done (F4, §1).*

Found while planning M3: the core's commit event does not say **who**
committed, which idle tracking needs. M2 adds the committer's leaf identity
to the commit event (one core change for both).

## 8. Commit plan

| | commit | needs a core rebuild |
|---|---|---|
| M1 | rekey defaults 50 msgs / 30 min, env knobs; this document | no |
| M2 | per-group signature keys, rotated on self-update; zeroized on forget — **done, rc.27 / core 0.12.0** | yes |
| M3 | idle-leaf removal, 72 h default, needs M2's committer field — **done, rc.27** | no |
| M4 | hybrid ciphersuite via patched OpenMLS (decision C1) — **done, rc.27** | yes; new groups |
| M5 | group audio calls over MLS exporter keys and I2P — **done for Termux, rc.28 / core 0.13.0; Android screen open** | yes |
| M2b | publish rotated signature keys (decision D1-3) — **done as F4, 2026-10-26** | yes |

## 9. Proposal (v2, not implemented): epoch-rotated signing keys

**Status: a proposal for discussion. Nothing here is built or scheduled.**
Group chats stay non-deniable: every message carries its sender's Ed448 +
ML-DSA-87 signature, and anyone shown one can check that the holder of that
group key signed it (§1; SPEC §10.1).

**The goal.** Signatures made in one epoch should not be linkable to a
long-term identity, or to the same member's signatures in other epochs.

**Where it starts from (what is built today).** Much of the goal is met at
the key level already, so a v2 has to be judged against this, not against a
long-term key:

- The group signing key is never a long-term key and is never certified by
  one. Each group, and each KeyPackage, gets a fresh Ed448 + ML-DSA-87 key
  (`Rust/mls/src/client.rs` `key_package`, `create_group`).
- It rotates on every self-update, at most every 50 messages or 30 minutes
  (§4; `client.rs` `self_update`), and the retired key is published to the
  group once every member is past it (F4, §1).
- What ties a key to a person is outside the signature: the OTRv4+ session
  that carried the KeyPackage, the self-asserted JID label, and the server's
  view of who posts (§1, and "The server's record joins the two residuals").

**The proposal.** Rotate every member's signing key with every epoch (every
commit), not only on that member's own self-update, and publish each epoch's
keys when the epoch closes, so a key never signs across an epoch boundary.

**Open questions.**

1. **Epoch keying.** Only its owner can replace a leaf's key (its own
   commit's update path, or an Update proposal). Rotating every key at every
   epoch means an Update from every member per epoch: O(n) proposals and
   about 2.6 KB of composite public key per member per epoch. Fresh random
   keys, or a one-way chain (as in `research/epochal-mldsa`), whose seed must
   then be erased on time? Who publishes a member's old key if that member is
   offline when the epoch closes (§1, residual c)?
2. **Cross-epoch verification.** No past epoch is kept
   (`max_past_epochs(0)`), so live traffic never needs a closed epoch's key.
   But a rotation is authenticated by the old key (the commit is signed with
   it; `client.rs` module notes), and that chain of signatures links all of a
   member's epoch keys together, which is the linking this proposal wants to
   remove. Binding each new key over the OTRv4+ session instead costs a
   message per member pair per epoch. Which, if either, is acceptable?
3. **Within-epoch deniability, and the ring signature.** MLS+ has no Ed448
   ring signature. The leaf signature is the composite Ed448 + ML-DSA-87:
   both halves must verify, and either half alone is a signature a third
   party can check. Shorter epochs shorten the window in which a signature
   is attributable; they create no deniability inside it. Deniability within
   an epoch needs ring or designated-verifier signatures in place of the
   leaf signature, which RFC 9420 and OpenMLS do not offer without forking
   (§1, "Full OTRv4-style deniability inside MLS").
4. **The residuals stay.** A signature captured before its key is published
   stays attributable, and the room server's dated record lets one member
   whose client kept an epoch recover such a capture later (§1). Epoch
   rotation changes neither.
