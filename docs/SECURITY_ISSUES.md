# Tracked security issues

Open issues carried by the OTRv4+ codebase, with current behaviour, impact, and
what would resolve each. This file exists so that known gaps stay visible
instead of being rediscovered, and so that no gap is described as fixed until a
regression test demonstrates it.

Status vocabulary:

- **OPEN** — present in the shipped code, not remediated.
- **MITIGATED** — cannot currently be reached, but the underlying code remains.
- **RESOLVED** — a defect fixed, with a regression test named here. Used for
  bugs; it asserts no security property beyond the fix.
- **RESOLVED-CODE** — a security mechanism is implemented and its behaviour
  is tested, but **no property is claimed** for it. It waits for review, or
  its residuals are too large for a defensible sentence. The tests show what
  the code does, not that it achieves the property.
- **RESOLVED-CLAIM** — the mechanism is tested **and** a worded claim is
  defensible: a regression gate demonstrates the claim and names its
  residual. Only these may be described to users as providing the property.

## Shared residual: unauthenticated first contact (TOFU)

The fingerprint pin, L1 (deniability) and X1 (server identity) all rest on
the first contact being genuine:
- **Fingerprints:** the peer's Ed448 identity is pinned on the first handshake
  (until rc.213, also its ML-DSA-87 key: A2).
- **L1:** the session whose keys are published is with whoever that first
  handshake reached.
- **X1:** a server's I2P destination is pinned on first successful use.

An active adversary at that first contact is pinned as the genuine party.
Later checks then protect the adversary's position: they catch a change, not
a substitute that was there from the start. Fixing TOFU fixes all three.

No primitive can close it. Authenticating a party with whom nothing is
shared needs a trusted third party or a pre-shared secret
(docs/PQC_DECISIONS.md (e)). The mitigation is out-of-band verification:
the hybrid SMP, or comparing fingerprints. Each issue below refers here
instead of restating it.

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| L1 | MAC-key revelation reveals all-zeros; deniability not achieved | Design | **RESOLVED-CODE** (2026-10-26). No property is claimed: the app describes the mechanism and its residuals; no deniability property is stated (audit 2026-10-26; the earlier "deniability pending external audit" wording is withdrawn from every surface). Mechanism: an exact retirement rule in the Rust ratchet (SPEC §5.8: R1 received, R2 skipped key deleted, R3 close; never a sender's own key), publication only as the encoded wire field, closing publication on End chat & publish keys, sign-out, Wipe & Exit, quit, the peer's end and errors, for every session. Gate: `tests/test_l1_revelation_gate.py` (T1-T8), `ratchet::l1_retirement`, `tests/test_mac_revelation_end_to_end.py`, `tests/test_deniability_wire_audit.py` (an outsider re-MACs every line from the wire alone), `tests/test_deniable_confirmation.py` (the server confirms the closing messages before the new session), `TestMultiPartClose`, `TestCrashDuringClose`, `tests/test_deniable_wording.py`, and the asserted residuals `test_residual_the_receiver_refuses_a_frame_only_the_outer_mac_was_forged_for`, `test_residual_a_peer_that_never_closes_leaves_our_lines_provable`, `test_residual_unconfirmed_the_new_session_starts_anyway_and_the_app_says_so`, `test_every_line_is_covered_across_dh_steps`. Both copies of the chat go (owner, 2026-10-27), on the button only: the presser's app sends a "keys published" message inside the session before closing it, and each side's app removes the chat's earlier messages once its own closing messages are confirmed by its own server; sign-out, quit and the contact ending the session clear nothing (`tests/test_keys_published_clears_history.py`, `DeniableChatTest`, `TestKeysPublishedReachTheTerminal`). Residuals: expert review of the rule; a lost closing part (partial close); the kill-to-confirmation window; an unanswered confirmation (the new session starts anyway); a peer that never closes; a file of more than about 62.5 MiB received without a reply (L1 section); TOFU (shared residual) |
| U1 | Signed out, About -> back reached the signed-in chat list, and the device's identity fingerprint could be read before any login | Medium (privacy: device-account binding) | **RESOLVED** (2026-10-26) -- the bridge withholds the fingerprint until a login succeeds (`OtrApp.local_fingerprint`, security details, the desktop host's start-up message); Android shows only public screens while signed out and About goes back to sign-in; sign-out keeps nothing to navigate back to; the desktop and terminal show no fingerprint before login. `tests/test_u1_signed_out_surfaces.py`, `AuthGateTest`. Its residual (one identity shared by accounts) is resolved by F2 |
| F2 | Two accounts used one after the other in one app process (Android, desktop) or on one machine (terminal) presented the same long-term identity key, which every DAKE1 carries past the server: the accounts could be linked | Medium (privacy) | **RESOLVED** (2026-10-26) -- one identity per account (SPEC §3.1): a non-persisted identity is replaced, old handles zeroized in Rust, when a connection is prepared for a different account, before any byte is sent as it; the terminal keeps one sealed record per account, named by a hash. Key generation and sealing unchanged. `tests/test_f2_per_account_identity.py` |
| F3 | After F2, every sign-in on Android and the desktop showed a new fingerprint (identity per process): contacts were warned of a key change at each restart and verification had to be redone | Medium (usability of TOFU) | **RESOLVED** (2026-10-26) -- each account's random identity is kept per install, sealed in Rust, on Android also in the Keystore vault (SPEC §3.1): the same account on the same install keeps its fingerprint; accounts stay unlinkable. `tests/test_f3_stable_account_identity.py`. Residual: kept on the phone between runs, so code running as the app on an unlocked phone can use it |
| F4 | Secure-group (MLS) signatures were evidence for ever: every member's message carries a signature a third party can check, and a rekey only stopped the key signing more (docs/MLS_SECURITY_HARDENING.md §1, D1) | Medium (deniability) | **RESOLVED-CODE** (2026-10-26), not reviewed, no claim. **Containment conditional on acknowledgement before publication** (option A, 2026-10-27). Retired signing keys are published to the group (epochal signatures), after a delay, built and checked in Rust (the "Publish Group Keys" action was removed in rc.214: group chats are not offered as deniable); the keys never reach Python. `retired_key_tests` (incl. `a_publication_carries_both_halves_of_the_composite_key` and the asserted residuals `residual_a_signature_checked_before_release_still_checks_after_it`, `residual_only_the_groups_members_receive_the_published_key`), `tests/test_f4_group_key_publication.py`, `DeniableChatTest`, `tests/test_deniable_wording.py`.<br>**Containment.** The invariant, in the code's terms: a published key (one member's retired leaf key in one group, made at that member's self-update and in use until the next one, so possibly several epochs; there is no per-epoch key) can produce only signatures that verify under its own retired public key, i.e. forgeries for a transcript of what it signed. It signs nothing a member accepts after its retirement, no other key is derived from it, a message it signed in a closed epoch is refused by a member in a later epoch, and it is no key in any other group. **The condition, stated:** a member that has not processed the rotation is still in the old epoch and accepts a message signed with the old key and encrypted under that epoch's secrets, which every member holds (`residual_a_member_that_has_not_processed_the_rotation_accepts_the_retired_key_until_it_does`, the gap demonstrated). On `dev` from 2026-10-26 to this fix the key was published anyway, and a lagging member accepted such a message as the publisher's (run on the `5231cbc` code, docs/AUDIT_CLAIM_MATRIX.md row 2.5); F4 was never in a release. So a key is published only after every other current member has shown it is past the rotation: a message from it that verified in the rotation's epoch or later. Each member sends an acknowledgement after another member's rotation; any message counts; members who joined later need not, members removed are not waited for (`publication_waits_until_every_member_has_acknowledged_the_rotation`, `what_a_retired_key_waits_for_survives_a_restart`; in the apps `test_publication_waits_for_a_member_who_is_offline`, `test_the_delay_does_not_publish_past_a_member_who_is_offline`, `test_each_member_acknowledges_another_members_rotation_and_shows_nothing`, `test_an_acknowledgement_that_could_not_go_is_sent_by_maintain`, `test_the_apps_show_who_the_keys_wait_for`, and in `DeniableChatTest` `while earlier keys wait for members the button is not offered and says why`). Until rc.213 the "Publish Group Keys" button was disabled while keys waited and said for how many members; the button is gone since rc.214. **Containment is enforced by** SPEC §10 requirement 11, which is implemented as two things: (1) acknowledgement before publication; (2) `max_past_epochs(0)`, stated in both group configurations. The library default is not load-bearing after option A: the setting is explicit, and a test checks it (`max_past_epochs_is_zero_in_every_group_config`). Tests 1-5 (`client::f4_containment_tests`): `releasing_epoch_N_key_cannot_sign_for_epoch_N_plus_1`, `epoch_N_plus_1_key_cannot_be_derived_from_epoch_N_key`, `a_message_signed_with_a_released_epoch_key_is_rejected_by_a_client_in_a_later_epoch` (behaviour, and the configuration's effect), `max_past_epochs_is_zero_in_every_group_config` (source check only: renamed 2026-10-27 from `the_epoch_authenticator_is_checked_before_any_group_message_is_accepted`, which named a check MLS does not make and a behaviour only test 3 shows), `epoch_keys_are_not_shared_between_groups`. **Mutations** (2026-10-27; Rust 8 run, 7 killed, 1 equivalent; Python 4 run, 4 killed, docs/AUDIT_TEST_INTEGRITY.md round 6): self-update keeps the old key, killed by tests 1 and 2; `max_past_epochs(1)` in both configurations, killed by tests 3 and 4 and by the gap test; a group reuses another group's key, killed by test 5; publication does not wait, killed by the two waiting tests and the gap test; a commit counts as everyone's acknowledgement, killed by the same three; a message counts for the epoch after its own, killed by `publication_waits_...`; the waiting state is not sealed faithfully, killed by `what_a_retired_key_waits_for_survives_a_restart`; a departed leaf's record is kept, equivalent (only current leaves are consulted, and a leaf filled again is overwritten at the join). Residuals: (cryptographic, permanent) a signature captured and verified before the release stays attributable for ever; release only makes the key's signatures forgeable from then on; the forgers are the group's members who received the publication, not anyone. (Containment) it relies on every member's client deleting past epochs, which no member can verify of another; a modified client that keeps them can forge only toward members still in the old epoch, and publication waits until there are none. (Combination, 2026-12-01) The room server's dated record joins the two: a member whose client kept a past epoch can decrypt a message from that record after the release, and it still verifies under the key, dated before the release (docs/MLS_SECURITY_HARDENING.md §1, "The server's record joins the two residuals"). No change while group chats are not offered as deniable; any future deniability claim for groups must answer it. (Availability) publication needs every member to come online after the rotation, and the publisher's app to be running; a member on a client from before acknowledgements never sends one, so nothing is published in that group until that member updates or is removed; an acknowledgement sent in an epoch that a later commit closes before it arrives is lost, and the member's next message or acknowledgement stands in for it. Past 16 retired keys per group the oldest are wiped unpublished (`retired_keys_are_bounded_and_published_in_batches`). (Cost) each acknowledgement is an ordinary group message, about 6.5 KB in two room pieces (the composite signature), so one per member per rotation. Every member's copy of the group goes on Publish Group Keys (owner, 2026-10-27): once the presser's keys are out, its app posts a group message saying so and each member's app removes the group's earlier messages; automatic publications clear nothing (`test_an_older_builds_key_release_still_clears_every_members_copy`, `test_the_members_copies_wait_until_the_keys_are_published`, `test_an_automatic_publication_clears_nothing`). |
| N1 | The route chosen from the server name (route.py) was followed by the code written to follow it, but not enforced on the process: a library, a mistyped flag or a new feature could open another socket or resolve a name | Medium (anonymity) | **RESOLVED for the app's own code** (2026-10-26) -- a process-wide audit hook (`otrv4plus_egress`) enforces the route from the gate every sign-in, account creation and server test passes first: on I2P and Tor only loopback and the configured bridge are reachable and nothing is resolved; no `.i2p` or `.onion` name reaches DNS on any route. `tests/test_n1_network_isolation.py`. Residual: the bundled i2pd is a separate process with its own reseed and router links; not yet confirmed by a device packet capture |
| M3 | Legacy DAKE path can hand session keys to Python as PyBytes | Medium | **RESOLVED** |
| G1 | `RustDAKEAdapter.is_expired()` is a stub; DAKE handshake timeout absent | Low | **RESOLVED** (2026-10-24) -- `tests/test_dake_timeout.py`; `test_08_dake_timeout` no longer an expected failure |
| G2 | Two divergent copies of `otrv4_testlib.py`; which loads depends on collection order | Low | **RESOLVED** (2026-10-24) -- one copy, `tests/otrv4_testlib.py`; `tests/test_dake_timeout.py::test_there_is_one_test_library` |
| B1-seed | Persisting an identity requires the seed to exist in Python | Design | **RESOLVED** |
| A1 | Ratchet brace key is never folded into root/chain keys (SPEC §5.2 not implemented): no post-quantum post-compromise recovery | Design / High (spec divergence) | **MITIGATED** (2026-10-24) -- mitigated by the new v2 ratchet, which rotates ML-KEM secrets about every round trip once the first DH ratchet step has happened (after 100 messages in one direction or 24 hours; before it the handshake's ML-KEM secret protects the keys) and folds each into the root (SPEC §5.1-5.2; `ratchet::pq_ratchet`, `tests/test_pq_ratchet_v2.py`). A peer without v2 is refused by default (`require_current_protocol`, code `pq_v2_required`), so the v1 derivation is no longer reached; its code remains for that switch and stays pinned by `ratchet::audit_brace_folding`. Kept listed as a known limitation: the combiner and its interleaving with loss want expert review (CRYPTO_AUDIT §7 item 3), and SPEC §5.1 states a residual |
| K1 | The responder could be wrong about who the initiator is (unknown key share): the DAKE2 MAC covered DAKE2 alone, so an attacker who rewrites the traffic and has an identity of its own could put a profile naming itself and the initiator's public prekey into DAKE1 and answer with its own DAKE3; the initiator's MAC check still passed | Medium (authentication: misattribution) | **RESOLVED** (found 2026-12-03, maths review; fixed 2026-12-30, the owner choosing the fix). The DAKE2 MAC covers `DAKE1 || DAKE2 body` (SPEC §4.2.1), each side over the DAKE1 it holds, so a responder shown a swapped DAKE1 is refused by the initiator before anything is established. Profiles list `0x53` (`BOUND_MAC_VERSION`); a build without it is refused (`old_protocol`), a clean break as v3's: every device updates together. Regression: `dake::deniable_handshake_tests::k1_a_dake1_swapped_in_transit_is_refused_by_the_initiator`, `::the_dake2_mac_covers_the_dake1_it_answers`, `tests/test_k1_dake2_mac_binds_dake1.py` (mutation-checked against the core before the fix). Not yet tested on devices. Detail below |
| GC1 | Group calls: any member could answer any ring -- derive the call's keys, open its microphone and announce its destination -- without having verified the caller; an admitted participant was never checked again, so a member re-keyed by a new leaf (re-invite, new device) kept receiving the call's audio; a key arriving over an unverified 1:1 session undid a passphrase verification; an SMP finishing after the member's leaf was replaced verified the new key; a member took the creator's vouch without having verified the creator | High (admission: unverified members in group calls) | **RESOLVED** (2026-12-03, device reports; docs/GROUP_CALL_ADMISSION_2026-12-03.md). A device joins only a caller it holds verified; participants are re-checked on every commit and tick; no downgrade; SMP results bound to the key they were run over; vouches only from a verified creator. Regression: `tests/test_group_call_admission.py` (the newcomers, membership-change and side-path classes). Residual, inherent to MLS: any member can compute a call's keys from the epoch; an unverified one gets no audio because no verified member sends to it and its frames are refused. Not yet tested on devices |
| A2 | DAKE post-quantum authentication is initiator-only and strippable by an active quantum adversary | Design / Medium | **OPEN, by decision** (rc.214, owner, 2026-11-29: "clean break is fine", choosing participation deniability). Protocol v3 has no post-quantum authentication at all: the handshake is authenticated by the Ed448 ring signature, the DAKE2 MAC and prekey X448 (SPEC §4.3), so an adversary who breaks Ed448 or X448 *during* a handshake can impersonate, as with Signal's PQXDH. ML-KEM-1024 still keys the session against recording now and decrypting later. History: v2 (2026-10-24 to rc.213) resolved this with long-term ML-DSA-87 signatures both ways, pinned per contact (`pq_downgrade`, `pq_key_changed`); those made a transcript prove that two identities talked (SPEC §10.1) and are removed, with the pins, the `.mldsa` identity records (left in place, not read; Wipe & Exit removes them) and the refusal codes. Every build before v3 is refused (`old_protocol`). The route to deniable post-quantum authentication is KEM-based, and needs review. `dake::deniable_handshake_tests`, `tests/test_deniable_handshake_v3.py`. Residual: TOFU (shared residual) |
| A3 | Crafted `.otrv` header overflowed `8 * p` before bounding p: process abort (overflow-checks + panic=abort) | Medium (DoS) | **RESOLVED** -- `container::tests::a_huge_lane_count_is_refused_not_an_overflow`; found by `fuzz/container_header` |
| A4 | Ring verifier accepted the identity point as a ring member (signable by anyone) | Low | **RESOLVED** -- `ring_sig::audit_identity_point` |
| A5 | Profile expiry and degenerate identity key enforced only in Python | Low | **RESOLVED** -- `dake::profile_tests` |
| A6 | Ring signature scalars reduced mod Q, so every signature had malleable re-encodings | Low / Info | **RESOLVED** -- `ring_sig::audit_identity_point::a_non_canonical_scalar_is_refused` |
| P1 | On Android and the desktop the contact pins were never checked, and lived in memory: a contact under a new identity was accepted in any run, and after a restart any changed key was a first contact, without a warning | High (authentication) | **RESOLVED** (found 2026-10-26, fixed 2026-10-27; widened 2026-12-12 to a handshake over a live session) -- the bridge checks the pin when a session comes up (`_check_contact_pin`): a changed key is FINGERPRINT_MISMATCH, `FingerprintChanged`, the pin kept, nothing queued sent. Each account's pins are kept sealed (`android_bridge.account_trust`): Android in the Keystore vault's own trust section, the desktop in 0600 files; apart from identities, server pins and history; destroyed by Wipe & Exit; a record that will not open is refused (`trust_unavailable`), retried, never replaced. `tests/test_p1_trust_pins_per_run.py` (24 tests; 14 mutants killed). Residuals: no working Keystore on Android, pins for one run; the terminal's pins are one record per install (P1 section). Follow-up the same day: the terminal client's pins sealed too, and refused when they will not open (`tests/test_terminal_trust_sealed.py`) |
| W1 | Wipe & Exit did not check its own file wipe: a file left behind, or one that could only be unlinked, was reported the same as a clean wipe, and the desktop closed with "Wiped." whatever happened. The overwrite was also untested | Medium (data at rest) | **RESOLVED-CODE** (2026-10-30). `_secure_file_destroy` overwrites once with CSPRNG bytes on flash and three times (zeros, ones, random, each fsync'd) on a disk Linux reports as rotational; anything not known to spin counts as flash. It raises if the file survives its unlink. `android_bridge.wipe.verify` looks under every state root afterwards; `verified` is true only with nothing left and no unlink-only file. Android fails the STOP_SUBSYSTEMS step on an unverified wipe (`WipeReport.ok`); the desktop exits only on a verified wipe and otherwise stays open and says what is left. `tests/test_secure_file_destroy.py` (bytes read at each fsync; 17 mutants killed), `WipedMessageTest`. Residuals: flash wear levelling can keep the old block whatever the overwrite does -- no file-level method reaches it, so the purge-grade guarantee is the Android vault's cryptographic erase, not this; the desktop's key files were plain 0600 files beside the data -- since 2026-10-30 they are wrapped by a key-wrapping key kept in the platform key store and deleted first at Wipe & Exit (crypto-erase; `tests/test_key_custody.py`, Rust `at_rest` KEK tests; 11 mutants killed); the server pins file, plaintext JSON until then, is sealed under its own wrapped key file (`TestThePinsFileIsSealed`; 5 mutants killed); a 1:1 file arriving in the apps is sealed chunk by chunk under a per-run RunKey (256 random bits made in Rust, never written) and resealed straight into its container, so its `.part` is never plaintext and one left by a crash opens under no key (`tests/test_partial_file_sealed.py`; 4 mutants killed); group files the same, pieces in any order, each record bound to its index (`TestAGroupFileIsNeverPlaintextOnDisk`; 4 mutants killed) -- the desktop viewer's temporary copy is still plaintext while it is open, but on Linux it is in RAM ($XDG_RUNTIME_DIR, else /dev/shm; `ViewDirectoryTest`), never on the disk unless swapped; on macOS and Windows it is beside the received files until closed, but only where a keyring is reachable (Secret Service, macOS login Keychain), whose own file is encrypted under the login password; hardware stores (TPM 2.0, Secure Enclave, Windows CNG) and Windows are not implemented yet |
| P2 | A forced DH step toward a remote key already stepped toward could not be followed by the peer: every later message failed to decrypt, silently. Reached by the 101st message from one side after a DH round trip (measured; up to the 200th with no DH step yet), or by a chat open across two 24-hour boundaries | High (availability; silent message loss) | **RESOLVED** (2026-10-26) -- one send step per remote key (`RustBackedDoubleRatchet._forced_toward`). `tests/test_p2_forced_steps.py` (every test fails on the old engine), Rust `pq_ratchet::p2_a_second_send_step_toward_the_same_remote_key_cannot_be_followed`. Residual: a peer on an older build can still take the double step |
| P3 | Two forced DH steps crossing in flight -- both sides at the rekey boundary, each stepping toward the key the other had just replaced -- could be followed by neither side: both receive steps failed AES-GCM, and every later message both ways. Only the first step of a session could cross | High (availability; fails closed, the session is dead) | **RESOLVED** (2026-12-11) -- only the DAKE initiator forces a step; the responder's boundary is taken by the initiator's next message once the responder's chain is past it. `tests/test_p3_crossing_rekey.py`. Residual: a responder on an older build can still cross an initiator's step |
| X1 | With TLS certificate checks off (I2P, .onion), a server reached by a human-readable `.i2p` NAME is bound only by the router's address book; a substituted server can offer only SASL PLAIN and capture the XMPP account password | Medium | **RESOLVED-CLAIM** (Android and the terminal client; claim: a changed destination receives no byte, and no password is sent where certificate checks are off) -- both options, combined: the resolved destination is pinned per server name and a changed one is refused before STREAM CONNECT (nothing reaches it; explicit, confirmed re-approval of exactly that destination), and SASL is SCRAM-only wherever certificate checks are off. `tests/test_x1_destination_pinning.py`, `tests/test_x1_terminal_client.py`. Residuals: TOFU (shared residual); SCRAM guessing and first registration (X1 section). An unreadable pins file is refused, never read as empty (residual 5, fixed 2026-10-27; `TestAnUnreadablePinsFileIsRefused`). NOT yet confirmed by a handset login |

---

## S1 — An SMP verification could be forged by the side that started it

**RESOLVED** (rc.216, SMP wire `0x04`).

### What was wrong

SMP is the out-of-band check the TOFU residual above relies on. Under wire
`0x03` its third message carried no proof that Pa and Qa were built from one
exponent and the initiator's secret, and the proofs for Ra and Rb were not
bound to the exponents in `g3a` and `g3b`. The responder's final comparison
reads values the initiator chose, so an initiator who did not know the secret
could choose them to pass it (docs/SPEC.md §6.5). Anyone holding a session
under the contact's address could start a check; the victim who answered it
was shown that party as verified, and on Android a key-change block on calls,
files and groups was cleared. A check the victim started was sound.

### The fix

The proofs the OTRv4 specification's SMP has (SPEC §6.6.2, §6.6.3), in wire `0x04`, the
only version a build sends or accepts. A peer on `0x03` is refused as a version
mismatch, shown in words (`smp_version_mismatch`), never as a wrong answer.

### Regression gate

`Rust/src/smp.rs`, `hostile_smp_tests`: the forged SMP3, with and without a
guessed proof (it verified before the fix); an Ra and an Rb under another
exponent; tampered Pa/Qa and Pb/Qb proofs. Each check was also removed in turn
and a test failed (docs/SECURITY_AUDIT_2026-11-29.md, addendum 2).
`tests/test_smp_version_mismatch_reported.py` holds the mismatch report.

### Residual

A verification made by *answering* a check under `0x03` (rc.215 or earlier)
proves nothing about the other side: verify again with rc.216.

## L1 — MAC-key revelation reveals all-zeros

The action is **End chat & publish keys…** (Android, desktop) and `/deniable` (the
terminal). It was called "Make Chat Deniable…" until 2026-10-27, and the code
keeps that name in its identifiers (`make_chat_deniable`, `made_deniable`).
It was renamed because a label that names a property the code does not
demonstrate is a claim (docs/AUDIT_CLAIM_MATRIX.md 1.10).
`DeniableChatTest` and `tests/test_deniable_wording.py` pin the new labels.

**Status: RESOLVED-CODE, 2026-10-26.** The mechanism is implemented and
tested end to end; this file claims no property for it until the external
review of the retirement rule (SPEC §5.8; docs/CRYPTOGRAPHER_QUESTIONS.md
Q1, Q2). The app describes the mechanism and its residuals; no deniability
property is stated. The audit of 2026-10-26 withdrew the earlier
"deniability pending external audit" from the Android and desktop dialog
and the terminal's `/help`; `DeniableChatTest` and
`tests/test_deniable_wording.py` hold every surface to that. See
docs/DENIABILITY_LAYERS.md and docs/AUDIT_CLAIM_MATRIX.md §1.

### What the mechanism does, and what it does not cover

What it is for: a copy of a closed chat held by someone else -- the
contact's, or a recording of the traffic -- should not prove who wrote
what. Whether it achieves that is the review question. What the tests show
rests on four things:

1. **Symmetric authentication.** Every message is authenticated with keys
   both sides hold (SPEC §10.1), so either party could have produced any
   message in the transcript.
2. **Every line's MAC key goes on the wire.** It is sent in the
   `revealed_mac_keys` field, after the MAC and outside the ciphertext, so
   anyone can read it without a key. `tests/test_deniability_wire_audit.py`
   is an outsider holding only the frames two real apps sent. For every line,
   in both directions, it finds a revealed key that re-MACs it. That
   includes a line lost on the way and one delivered out of order, whichever
   side pressed the button. No key is on the wire before its message was
   delivered. Nothing revealed authenticates the new session. A negative
   control shows the last lines stay provable if the closing messages are
   lost.
3. **Whether the closing messages arrived is asked, not assumed.** Publish
   Chat Keys asks our server to confirm it received them, then starts
   the new session whatever the answer (within 15 s); the result says
   whether the server confirmed. The server answers a XEP-0199 ping only
   after reading everything before it. Wipe & Exit and sign-out end the
   stream and wait for the server's end. Unconfirmed closing messages are
   kept in memory only -- never written to disk -- and sent again, up to
   40 times while the app runs
   (Android, desktop; the terminal 5 times). Gate:
   `tests/test_deniable_confirmation.py` (real slixmpp against a scripted
   server, including
   `test_residual_unconfirmed_the_new_session_starts_anyway_and_the_app_says_so`
   and `test_a_closing_message_is_given_up_after_its_tries`),
   `tests/test_closing_messages_arrive.py`.
4. **The rule itself** (SPEC §5.8): `tests/test_l1_revelation_gate.py`
   (T1-T8) and `ratchet::l1_retirement`.

**Not covered, and said so in the app:**
- **Having talked.** The v2 handshake's ML-DSA-87 signatures are
  attributable under long-term keys (SPEC §10.1), so a transcript shows that
  both took part. The confirmation text says "It does not hide that you two
  talked".
- **Delivery to the contact.** The server's confirmation is the furthest the
  app can know. A contact who never comes back online may never receive
  their copy of the keys. The keys are on our server and on the wire either
  way.
- **The second closing.** Each side publishes the keys of what it received,
  so complete coverage needs the contact's app to close too. It does as soon
  as it reads our closing message (the audit covers both sides). A contact
  whose app never closes keeps the MAC keys of what we sent unrevealed:
  exactly the lines it received after it last sent anything
  (`test_residual_a_peer_that_never_closes_leaves_our_lines_provable`).
  That copy is still not proof against us, by point 1; a recording of the
  traffic still shows those lines came from one of the two of us.
- **Residual: the kill-to-confirmation window.** The re-sending lives in
  memory only. If the process dies between `retire_all` and the server's
  confirmation, the keys are retired and wiped, never published, and that
  close's transcript stays provable. Exactly the lines the lost closing
  messages would have covered, as `TestCrashDuringClose`
  (`tests/test_l1_crash_during_close.py`) shows with a real process killed by
  SIGKILL. Persisting the closing messages so they could be sent on the next
  launch was considered and rejected: it would leave a record on the device
  of whom the chat was just made deniable with. The app reports such a close
  as unconfirmed before the window opens (`made_deniable_unconfirmed`).
- **Residual: a partial close.** A close with more than 2000 retired keys
  goes out in several closing messages, each publishing its own range,
  oldest first. A lost part leaves exactly its range provable until the
  client re-sends it; it keeps every part until the server confirms. Gate:
  Rust `ratchet::l1_retirement::a_close_over_the_bound_is_several_messages`,
  `::each_part_publishes_only_its_own_range_oldest_first`,
  `::residual_a_lost_later_part_takes_its_range_with_it`, and
  `TestMultiPartClose` in `tests/test_deniability_wire_audit.py`. There, the
  outsider's audit rejects a transcript whose second part is missing, and
  accepts it once the part is re-sent.
- **Forgery cuts both ways.** Once the keys are public, anyone holding the
  traffic can produce lines whose MAC verifies for that closed session,
  including someone fabricating "evidence" against you. The transcript then
  proves neither your authorship nor that a fabrication is not yours. That is
  the property; the remaining risk is a reader who does not know the keys
  were published. MAC release does not touch the handshake's ML-DSA
  signature, which is why "that you talked" stays provable. The research
  prototype `research/epochal-mldsa` (not in the app) tests whether epochal
  ML-DSA keys can close that gap; see its ANALYSIS.md.

### What was wrong, last

The all-zeros placeholder was fixed on 2026-09-28: the receiver's MAC key
(MKmac, OTRv4 §4.4.2) was revealed in its next message. Three things still
stood between that and a claim this file can mark resolved:

1. **Premature revelation.** At every DH ratchet step the ratchet also queued
   the MAC key of the last message it had SENT. The peer could still be waiting
   for that message, or holding it as a skipped key.
2. **No retirement on deletion or close.** A message that never arrived had
   its MAC key published by nobody, even after its skipped key was evicted;
   and nothing was published when a session ended. Past 50 queued keys the
   oldest were wiped without ever being published.
3. **The boundary.** Retired keys crossed to Python as a list of `bytes`.

### The rule (SPEC §5.8)

A MAC key is retired only when nothing can be verified with it any more:

- **R1** its message was received and authenticated (the replay cache then
  refuses a second copy);
- **R2** its message never arrived and the skipped message key is deleted:
  evicted at `MAX_MESSAGE_KEYS` (2000, the existing bound), or at close;
- **R3** close (`retire_all`): R2 for every skipped key still held, after which
  the ratchet decrypts nothing.

A sender never retires the key of a message it sent: only the receiver knows
when that message is finished with. DH steps use no MAC key, and no key from a
chain position not yet used is ever retired. This is the four-part predicate
the issue asked for: not a current receiving key; no skipped key depends on
it (each MAC key depends only on its own message key); the peer's one message
that used it has been received (R1) or can never be (R2, R3); and no DH step
depends on it.

### What ships

- `Rust/src/ratchet.rs`: a private retired queue (each key boxed, wiped in
  place as it is written into the field, wiped on drop); `retire_all`;
  `encrypt_final` (closing messages of up to 2000 keys, repeated until the
  queue is empty, then the ratchet is closed). The Python result carries only
  `reveal_field`, the encoded wire field; MKmac stays a `MessageMacKey` handle.
- A late message from an older chain whose skipped key is still held is
  decrypted on the skipped path instead of failing as a DH step (it used to
  be refused, so its key was never retired by receipt).
- The engine: `close_with_revelation` runs in `_cleanup_resources`, so every
  path that destroys a ratchet publishes first; `make_deniable`; sign-out,
  quit and Wipe & Exit close every session with DISCONNECTED;
  `take_final_revelations` hands the closing messages to the client; an ended
  session is never reused by a new handshake.
- The clients send them: Android and desktop (`app_deniable.py`; after each
  inbound frame, at sign-out, at Wipe & Exit before the transport closes) and
  the terminal client (`/deniable`, `/quit`). "End chat & publish keys…" in every
  established 1:1 chat on Android and desktop, `/deniable [jid]` in the
  terminal. Offline, the closing messages are kept in memory only and sent
  when the connection is back; they are never written to disk (see "the
  kill-to-confirmation window": a closing message on disk would record whom
  the chat was made deniable with), so if the app ends first they are lost.
  The keys are retired and wiped in Rust all the same. Gate:
  `TestCrashDuringClose::test_no_mac_key_is_on_disk_after_the_kill`,
  `::test_the_next_launch_holds_no_key_and_re_sends_nothing`.

### Regression gate

`tests/test_l1_revelation_gate.py`:

| | Test |
|-|------|
| T1 | `TestT1PositiveDeniability::test_a_published_key_lets_anyone_mac_an_altered_copy_of_an_observed_message` (renamed by the audit: it forges the outer MAC only), `::test_residual_the_receiver_refuses_a_frame_only_the_outer_mac_was_forged_for` |
| T2 | `TestT2NoPrematureRevelation::test_a_long_conversation_with_loss_and_dh_steps_publishes_nothing_early`, `::test_a_sender_never_publishes_the_key_of_its_own_message`, `::test_the_check_catches_a_transcript_that_reveals_early` (mutation) |
| T3 | `TestT3SkippedMessages::test_unpublished_while_held_across_a_dh_step_then_published_late`, `::test_a_skipped_key_deleted_at_close_is_published` |
| T4 | `TestT4PublishedKeysAreNotHeld::test_a_published_key_is_no_longer_held`, `::test_close_leaves_nothing_retired_nothing_skipped_and_no_ratchet` (renamed from `TestT4Zeroization` by the audit: it shows the key is not held; the overwrite is zeroize-on-drop, not observable) |
| T5 | `TestT5PublishChatKeys::test_final_publication_disconnect_and_a_fresh_session_sharing_no_key` (renamed by the audit from `..._fresh_unlinked_session`), `::test_no_session_no_action` |
| Residuals | `TestL1Residuals::test_residual_an_altered_outer_mac_costs_the_message_and_its_key_is_published` |
| T6 | `TestT6SignOutWipeQuit::test_every_session_publishes_before_its_keys_go[sign_out]`, `[wipe]`, `::test_the_peers_closing_message_after_our_end_starts_no_handshake`, `::test_offline_the_keys_are_still_retired_and_wiped`, `::test_the_bridge_sends_them_before_the_transport_goes`, `::test_the_bridge_sends_each_closing_message_once` (renamed by the audit: it never tested an offline transport) |
| T7 | `TestT7WireCompatibility::test_a_peer_reading_the_field_by_shape_only_accepts_real_keys`, `::test_the_field_is_outside_what_the_mac_covers`, `::test_a_peer_implementing_it_accounts_for_every_key_it_is_shown` |
| T8 | `TestT8NoMacKeyBytesInPython::test_the_ratchet_hands_over_the_field_and_handles_only`, `::test_a_mac_key_handle_has_no_bytes`, `::test_no_production_path_unpacks_the_field_into_keys`, `::test_the_deniable_paths_move_wire_text_only` |

Rust: `ratchet::l1_retirement` (R1, no sender reveal across DH steps, skipped
keys held across a DH step, late old-chain message, R2 eviction, R3 close,
closed ratchet, T4 wipe, queue bound). The T4 accessor `holds_mac_key` exists
only in test builds; `tests/test_release_guard.py` asserts a release wheel has
none. Also `tests/test_mac_revelation_end_to_end.py`, `test_reveal_ordering.py`,
`test_revealed_mac_crosscheck.py`, and `DeniableChatTest` (the UI words).

### Residuals

- **Expert review of the retirement rule** (SPEC §5.8) before any claim of
  deniable messaging; the dialog and `/help` describe the mechanism, say it
  has not been independently reviewed, and name the copy made before the
  publication and the close that does not finish.
- The MAC key of the outer OTRv4 MAC is published; AES-GCM, the primary
  authenticator, is keyed by the message key, which is never published. A
  third party with a published key can forge the outer MAC of a transcript
  entry, which is the OTR sense of transcript deniability; it cannot produce a
  ciphertext the receiver would have decrypted
  (`test_residual_the_receiver_refuses_a_frame_only_the_outer_mac_was_forged_for`).
- A message whose outer MAC fails after its AEAD tag verified has its MAC key
  retired anyway (R1 commits at the AEAD); the replay cache refuses any second
  copy, so nothing can be verified with it. An attacker who alters one outer
  MAC therefore costs that one message, silently, and its key is published
  (`TestL1Residuals::test_residual_an_altered_outer_mac_costs_the_message_and_its_key_is_published`;
  docs/CRYPTOGRAPHER_QUESTIONS.md Q1).
- TOFU: see "Shared residual" above. v2's ML-DSA handshake signatures are
  attributable (SPEC §10.1): participation is not deniable, independently of
  this item (docs/DENIABILITY_LAYERS.md).
- **A file of more than about 62.5 MiB received without a reply**
  (2026-12-01, audit finding 2; SPEC §5.8). Each chunk is a data message
  whose MAC key is retired on receipt, the receiver sends nothing until it
  has checked the file, and the queue keeps 4000 keys (`Rust/src/ratchet.rs`
  `MAX_RETIRED`, `retire`). Past that the oldest are wiped unpublished: first
  those of chat received just before the transfer and not yet answered,
  then the earliest chunks'. End chat & publish keys does not cover those
  messages. A reply sent during the transfer publishes up to 50 waiting
  keys. Asserted: `ratchet::l1_retirement::residual_past_max_retired_unanswered_the_oldest_key_is_never_published`.
  Not fixed; the mitigation proposed is for the receiving client to send an
  empty data message (the OTRv4 heartbeat, which every peer already accepts)
  for each 50 chunks it receives.

### The closing messages leave before the connection does (2026-10-26)

Owner: on Wipe & Exit every chat must publish its MAC keys before the wipe.
The engine already did the cryptographic part. Every MAC key is retired and
each session's closing message is made before anything is destroyed, and the
closing messages are sent while the connection is still up. What was **not**
ensured is that they left the device. `send` only queues a stanza in slixmpp,
and the teardown then **aborted** the client (Wipe & Exit) or closed the I2P
tunnel right after slixmpp's non-blocking `disconnect()` (sign-out). With real
slixmpp, an abort drops a queued stanza.

Now sign-out and Wipe & Exit end the stream properly
(`XmppTransport._end_stream`):
1. slixmpp's send queue is drained;
2. our `</stream:stream>` goes after it;
3. the server's end is awaited, bounded by `END_OF_STREAM_TIMEOUT`.

An XMPP server answers the end of a stream only after reading everything
before it, and TCP and I2P streams are ordered. So its answer confirms that
every closing message reached the server. Wipe & Exit reports this as
`closing_confirmed`. Gate: `tests/test_closing_messages_arrive.py`, using real
slixmpp against a scripted server on loopback:
- an abort drops the message (the old behaviour);
- the new end of stream delivers it before the end, and waits for a slow
  server;
- a server that never answers costs the bound, not a hang;
- the wipe ends the stream before closing.

Limits:
- Confirmed **to the server**, not to the peer. A peer who is offline, or
  whose server does not store messages, may never receive its closing
  message. Offline at the press, the closing messages wait in memory and go
  when the connection is back (`test_offline_at_the_press_they_go_when_it_is_back`);
  if the app ends first, the keys are retired and wiped but published
  nowhere.
- If the server does not answer within the bound, the wipe carries on.
  Nothing waits longer than that, and the report says the closing was not
  confirmed.

---

## U1 — Signed-out navigation reached signed-in screens and the device fingerprint

**Status: RESOLVED, 2026-10-26.**

### What happened

Device report: signed out (credentials cleared, not wiped), the next launch on
the sign-in screen, overflow -> About & licences, then back: the app landed on
the empty chat list, a signed-in surface, and from there the device's identity
fingerprint could be read. The About screen's back always went to the chat
list. The desktop sign-in screen also showed the fingerprint, and the desktop
host announced it in its start-up message, before any login.

Why it matters: the fingerprint is the device's long-term identity key. Read
before a login, it can later be matched with the server's record of a login
from this device -- "this device was used by that account".

### The fix

- **The bridge is the gate.** `OtrApp.local_fingerprint()` -- and the
  `local_fingerprint` of security details, and the desktop host's `ready`
  message -- is "" until `note_signed_in(account)`, which the connection
  controller calls only after the server accepted the login. `shutdown`
  (sign-out), `disconnect`, and Wipe & Exit clear it first.
- **Android navigation.** Every screen goes through `AuthGate.shown`: while
  signed out only Sign in, About & licences and Debug render; anything else
  shows Sign in. About's back (button and swipe) goes to Sign in while signed
  out. The service's `signedIn` is set only when a connection succeeds and
  cleared at the account boundary (another account, sign-out, wipe); the
  view-model clears it at once on Sign out. When sign-out lands, the open
  chat, the profile shown, the tab and the identity read for the profile are
  dropped (`SignedOutReset`, `ChatViewModel.forgetIdentity`).
- **Desktop.** No fingerprint on the sign-in screen; it is read after a login
  succeeds and cleared before disconnect.
- **Terminal.** `/identity` withholds the fingerprint until the XMPP session
  has started (authenticated) and again from `/quit`.

Sign-out remains distinct from Wipe & Exit, which is unchanged.

### Regression gate

`tests/test_u1_signed_out_surfaces.py`:

| | Test |
|-|------|
| U1-T1 | `test_u1_t1_about_goes_back_to_sign_in_while_signed_out`; `AuthGateTest` `U1-T1 back from About while signed out is sign-in` |
| U1-T2 | `test_u1_t2_only_public_screens_render_while_signed_out`, `test_u1_t2_sign_out_keeps_nothing_to_navigate_back_to`, `test_u1_t2_signed_in_means_a_login_succeeded_for_this_account`; `AuthGateTest` `U1-T2 no signed-in screen can be shown while signed out` |
| U1-T3 | `test_u1_t3_the_bridge_gives_no_fingerprint_while_signed_out`, `test_u1_t3_no_public_screen_reads_a_fingerprint`, `test_u1_t3_the_profile_forgets_what_it_showed` |
| U1-T4 | `test_u1_t4_the_desktop_host_announces_no_fingerprint_before_login`, `test_u1_t4_the_desktop_screens_show_none_before_login`, `test_u1_t4_the_terminal_withholds_it_until_signed_in` |
| U1-T5 | `test_u1_t5_a_successful_login_brings_it_back`, `test_u1_t5_only_a_successful_connect_signs_in`, `test_u1_t5_an_address_that_is_not_an_account_signs_nobody_in`; `AuthGateTest` `U1-T5 signed in everything is reachable` |
| U1-T6 | `test_u1_t6_sign_out_then_another_account`, `test_u1_t6_shutdown_and_wipe_sign_out_first`, `test_u1_t6_the_engine_holds_no_previous_session_for_the_next_account` |

The navigation tests pin the Compose wiring at source level and run the rule
on the JVM; there is no instrumented (on-device) test of the back stack in
this repository. A device check is listed in the release notes.

### Residual

Resolved by F2. (As first written, this said the identity was per device. It
was per app process on Android and desktop -- `OTRConfig()` does not persist
it -- and per machine in the terminal client; either way two accounts could
share one.)

---

## F2 — One identity per account

**Status: RESOLVED, 2026-10-26.**

### What was wrong

The fingerprint is `SHA3-512(Ed448 identity public key)`, and that public key,
with the pinned ML-DSA key, travels in the ClientProfile of every DAKE1 -- an
`?OTRv4` message body the XMPP server relays and can read (on I2P there is no
TLS at all). On Android and the desktop the engine's identity is not persisted
and lives as long as the process; the terminal client keeps one sealed
identity for the machine. Two accounts used one after the other therefore
presented one key, linking them for the server and for any peer of both.

### Why not a derived fingerprint

Proposed first: show `KDF(device key || username)` as the fingerprint. It was
not done: it would change only the string people compare, while the server and
every peer still see the same raw key in DAKE1. A residual marked resolved by
it would have been a false claim.

### The fix (SPEC §3.1)

- **Android, desktop** (identity per process): `OtrApp.bind_identity_account`
  runs in `controller_for`, which every sign-in and account creation calls,
  before anything is sent. The first account takes the start-up identity,
  which nobody has seen; another account gets new Ed448 and ML-DSA identities
  (`EnhancedSessionManager.rotate_identity`, the same generation code), the old
  handles zeroized in Rust, every session and handshake of the old identity
  ended deniably (L1), in-memory pins discarded. The fingerprint stays dark
  until the new account's own login (U1).
- **Terminal** (persistent identity): one sealed record per account,
  `identity.<h>.sealed`, `h` a domain-separated SHA3-256 of the bare JID, so
  the JID is not in the file name. The record from before is kept by the
  first account to sign in afterwards, so its contacts see no key change.

Key generation and sealing are unchanged; only which account an identity
belongs to is. The fingerprint is a hash of a public key: no private or
seed material crosses from Rust.

### Regression gate

`tests/test_f2_per_account_identity.py`: rotation gives a new key and zeroizes
the old handles; the old identity's sessions and pins go; a persisted identity
is never rotated; **two accounts in one process present different keys in
DAKE1, as the peer sees them**; the same account on two devices has two keys;
the same account again keeps its key; a switch hides the old fingerprint until
the new login; junk never rotates; every connection binds before anything is
sent; the terminal's records are per account, named by hash, the old record
claimed once, and two accounts load two real identities while one account
keeps its own across runs. Also `VerificationTest` (the About text says each
account has its own identity).

---

## F3 — The same account on the same install keeps its identity

**Status: RESOLVED, 2026-10-26.**

### What was wrong

F2 gave each account its own identity, but on Android and the desktop that
identity still lived only as long as the process. A handset test confirmed it:
two accounts, both with a new fingerprint at every sign-in. Every contact saw a
key-change warning after each restart, which trains people to dismiss the
warning TOFU depends on.

### Why not a key computed from the username and the device

Asked for first: compute the identity so it is the same for username + device.
A key computed from inputs that are not secret (a device ID, a serial, the
username) is a key anyone who learns them can compute. It would also need a
production entry point that takes raw seed material, which the release guard
forbids. Not done.

### The fix (SPEC §3.1)

Each account's identity is random, made by Rust on its first sign-in on this
install, sealed and opened inside Rust under the install's 0600 key file
(the existing `create_sealed_identity_under` / `seal_mldsa_identity_under`
path the terminal client uses), and kept:

- **Android:** in the Keystore vault, sealed again under a key in the
  AndroidKeyStore, in a vault directory of its own (clearing chat history
  cannot reach it). Kotlin sees only Rust-sealed ciphertext.
- **Desktop:** as 0600 files under `~/.otrv4plus/identity`.

`OtrApp.bind_identity_account` opens the account's identity before anything
is sent as it (`EnhancedSessionManager.adopt_identity`). The identity presented
until then is zeroized, its sessions end and in-memory pins go. A record that
will not open is refused (`identity_unavailable`), never replaced.
Wipe & Exit deletes the Keystore key and destroys `~/.otrv4plus`, so the
next sign-in creates a new identity.

### Regression gate

`tests/test_f3_stable_account_identity.py`:
- every sign-in to the same account on one install shows the same
  fingerprint, on Android and the desktop;
- the peer sees the same key after a restart;
- switching back to an account brings its identity back, and case or
  resource do not make another;
- two accounts present different keys on the wire; the same account on
  another install has another key; a reinstall or wipe gives a new one;
- the vault holds two records per account, named by hash, not containing the
  public key, and they will not open without this install's key file;
- the desktop records are 0600 files under the wiped root;
- a tampered record is refused and nothing is replaced;
- the identity presented before is zeroized;
- the desktop host and the Android core install the store; the identity vault
  is separate from chat history and destroyed by Wipe & Exit;
- without a store, F2's behaviour remains;
- the terminal's record names are unchanged.

Also `VerificationTest` (About says the identity is kept per account on this
install, and that reinstalling, Wipe & Exit or an unusable keystore change it).

### Residuals

- The identity now stays on the phone between runs. A powered-off phone, a
  copy of its files or a backup (backups are off) holds only ciphertext under
  the Keystore key. Code running as the app on an unlocked phone can use the
  identity, as it can use the saved password: background reconnect needs both
  without the user present (KeystoreVault).
- The desktop has no keystore: the records and the key file are protected by
  the user account's file permissions only, like the terminal client's.
- The verified mark is still not saved; a verification lasts until the app
  closes, and the app says so.
- A record that will not open shows as a connection failure and is retried.
  It is not replaced; Wipe & Exit starts over.

---

## N1 — The route is enforced on the whole process

**Status: RESOLVED for the app's own code, 2026-10-26.**

### The rules

| Server name | Route | May reach | Name resolution |
|-------------|-------|-----------|-----------------|
| `*.i2p`, `*.b32.i2p` | I2P over SAM | loopback and the configured SAM bridge only | none (the router resolves `.i2p` names, inside I2P) |
| `*.onion` | Tor SOCKS5 | loopback and the configured SOCKS port only | none (the name travels inside SOCKS CONNECT) |
| anything else | TLS, certificate and hostname checked | any | DNS (SRV first) |
| every route | | never a `.i2p` / `.onion` name directly | never a `.i2p` / `.onion` name |

`android_bridge.route` chose this from the name before; nothing enforced it.
Now `otrv4plus_egress` installs a CPython audit hook (PEP 578) that refuses
`socket.connect`, `sendto`, `sendmsg` and every resolver call (forward and
reverse) that the active route does not allow. A refusal is an `OSError`; it
cannot be bypassed from Python, libraries included. slixmpp's aiodns (c-ares,
which resolves outside Python's socket layer) is switched off on the I2P and
Tor routes, and the APK does not ship it at all. The rule is entered in the
route gate that sign-in, account creation and the server test all pass first,
so no authentication or registration byte goes out before it; sign-out leaves
it. The terminal client enters it before opening any tunnel, and refuses
`--no-i2p` for an `.i2p` server rather than sending the name to a resolver.

**Router choice stays localhost-only.** The bundled router, whose SAM
listens on 127.0.0.1 only, on a random port; since rc.233 always, when the APK
carries one (N2). Until then a local I2P app's SAM bridge on 127.0.0.1:7656
was preferred. No LAN address, scan or discovery is tried. A SAM bridge elsewhere is used only when typed into the
desktop's connection settings, must be an IP address (a name would need DNS),
and the screen warns that SAM has no authentication.

### Regression gate

`tests/test_n1_network_isolation.py`: the rule's table for every route;
hidden names refused on every route; an explicit bridge elsewhere must be an IP
and is the only exception; real `connect`, `sendto`, `getaddrinfo`,
`gethostbyname`, `gethostbyaddr` and asyncio lookups refused on I2P and Tor;
`.i2p` lookups refused on clearnet; aiodns off on hidden routes; the rule in
force before the bridge is even probed, for `.i2p`, `.b32.i2p` and `.onion`;
a hostname bridge refused before any lookup; sign-in, account creation and the
server test all pass the gate first; **the whole SAM path, through the Android
transport and the real forwarder against a scripted SAM bridge, touches only
loopback and resolves nothing**; the Kotlin probe asks only 127.0.0.1:7656,
with no LAN or discovery code; the bundled router listens on loopback with its
HTTP, proxy, control and UPnP interfaces off; sign-out stops it and leaves the
route; the APK carries the rule and no networking library beyond slixmpp and
PySocks. Also `test_i2p_naming_no_dns.py`, `test_tor_transport.py`,
`test_tls_follows_transport.py`, `test_route_parity.py`.

### Scope and residuals

- **The bundled router is its own process.** i2pd reseeds over HTTPS on its
  first start (resolving the reseed hosts through the system resolver) and
  then talks to other I2P routers over UDP/TCP: that is I2P working, and it
  never carries the server's name. None of it happens when a local I2P app on
  127.0.0.1:7656 is used. The rule above binds the app's own code.
- **Not yet confirmed by a device capture.** A PCAPdroid capture of an `.i2p`
  account should show only the router's peer traffic (and its reseed, on a
  first start) and no port 53 from the app. Listed in the release notes.
- Android's own services (for example the location provider behind a shared
  position) are the system's, not the app's.

---

## M3 — Legacy DAKE path can hand session keys to Python

**Status: RESOLVED. Compiled out of production builds.**

Regression tests: `tests/test_release_guard.py::test_production_artifact_exposes_no_legacy_dake_session_keys`
and `::test_production_dakeresult_exposes_no_secret_getters`.

The five `Dakeresult` secret getters and `PyDake::generate_dake2` /
`process_dake2` / `get_session_keys` are behind the `legacy-dake-keys` Cargo
feature, OFF by default. They are **absent from a production artifact**, not
merely undocumented. `Rust/build.rs` refuses to build with the feature unless
`OTRV4PLUS_ALLOW_LEGACY_DAKE_KEYS=1` is set explicitly. The live DAKE
implementation is unchanged — `generate_dake2_output` / `process_dake2_output`
use a different internal path and were not touched.

Verified across three wheels: production (guard passes), legacy without opt-in
(guard **fails**, catching the surface), legacy with opt-in (passes).

The original analysis, retained for the record:

### What exists

`Rust/src/dake.rs` exposes `PyDakeSessionKeys` with PyBytes getters for
`root_key`, `chain_key_a`, `chain_key_b`, `brace_key` and `mac_key`, reachable
through `PyDake.get_session_keys()` and the legacy `generate_dake2` /
`process_dake2`. The safe path — `generate_dake2_output` / `process_dake2_output`
— returns an opaque `DakeOutput` whose keys move Rust-to-Rust via
`consume_into_ratchet()` and never become PyBytes.

### Every caller, checked

Production Python calls `RustDAKEAdapter.generate_dake2` / `process_dake2`
(`otrv4+.py`), each of which runtime-feature-detects:

```python
use_output_api = hasattr(self._rust, "generate_dake2_output")
if use_output_api:
    ...                      # opaque DakeOutput; no key bytes
else:
    result = self._rust.generate_dake2(...)
    self._session_keys = self._unpack_session_keys(result, ...)   # PyBytes
```

`_unpack_session_keys` is the only code that reads those getters. The
`hasattr` check that guards it **cannot be false in any importable build**:
`_check_rust_requirements()` (`otrv4+.py:70`) raises `ImportError` at import
time unless both `generate_dake2_output` and `process_dake2_output` are present
on `RustDAKE`. A build missing them cannot get far enough to reach the fallback.

The legacy branch is therefore **dead code on the live path**, confirmed by
reading the gate rather than inferred.

Outside production, the only callers were `tests/test_attacks.py` and
`tests/test_otrv4_integration.py`, both of which have been migrated (see
`tests/test_otrv4_integration.py::test_04/05/06`, which now assert the opposite
property: that `brace_key`, `root_key`, `chain_key_*` and `mac_key` are *absent*
from the session-keys dict).

### Does Android require it?

No. `android_bridge/app.py` never touches session keys; the bridge's contract
is that no secret crosses into Kotlin, and a test asserts `OtrApp` exposes no
key-shaped accessor.

### Does it expose secrets across the boundary?

Only if executed, which it cannot be. The hazard is latent rather than live: a
future refactor that relaxed the import gate, or added a caller, would silently
re-open a PyBytes path for root and chain keys.

### Disposition

**Recommend (B): gate the legacy entry points behind an explicit test-only
Cargo feature**, reusing the `test-only-kdf` mechanism now enforced by
`Rust/build.rs`, so a production build cannot compile them at all.

Rationale for B over the alternatives:

- **(A) remove outright** — cleanest, but `generate_dake2`/`process_dake2` are
  also the only DAKE entry points some Rust-side tests use, and deleting them
  is a larger change than Phase 2 should make to the crypto core.
- **(C) replace with opaque handles** — already done; `*_output` is that
  replacement. Nothing further to build.

Not executed in Phase 2 because it touches `dake.rs`, and the phase brief
requires the disposition to be documented and agreed rather than applied
unilaterally. It is a small, self-contained change once approved.

---

## G1 — DAKE handshake timeout is a stub

**Status: RESOLVED (2026-10-24).** `is_expired()` now counts from the
handshake's first move out of IDLE (DAKE1 sent or received), on the monotonic
clock, against `timeout` (default `UIConstants.DAKE_TIMEOUT`, 120 s). IDLE,
ESTABLISHED and FAILED never expire: an established session's age remains
`is_session_expired()`'s question. Tests: `tests/test_dake_timeout.py` (in
flight, not started, over, wall clock ignored); `test_08_dake_timeout` passes
and is no longer marked as an expected failure. Removing the check fails both.

The original analysis, retained for the record:

`RustDAKEAdapter.is_expired()` unconditionally returns `False`. The `timeout`
attribute callers may set is never read, and `UIConstants.DAKE_TIMEOUT = 120.0`
is defined but referenced nowhere in the codebase. The pure-Python `OTRv4DAKE`
that carried this mechanism was deleted at v10.7 and the behaviour was not
carried over.

**Impact today is nil**: `is_expired()` has no production callers. The separate
`is_session_expired()` — age of an *established* session — is implemented
correctly and is called (`otrv4+.py:5825`).

The hazard is that a future caller gets a silent "never expired". A half-open
DAKE would then be retained indefinitely, which on a mobile client is a
resource-exhaustion concern rather than a confidentiality one.

Tracked visibly as an expected failure:
`tests/test_otrv4_integration.py::test_08_dake_timeout`. It is marked
`@unittest.expectedFailure` with the reasoning inline, so the gap shows up in
every test run instead of being deleted.

Implementing it is a behaviour change and needs sign-off; it was deliberately
not done as part of a test repair.

---

## G2 — Two divergent copies of `otrv4_testlib.py`

**Status: RESOLVED (2026-10-24).** When the root-level tests moved into
`tests/` (code tidy-up, phase 2), the root copy went with them: there is one
`otrv4_testlib.py`, in `tests/`, and
`tests/test_dake_timeout.py::test_there_is_one_test_library` fails if a
second appears anywhere in the tree.

The original analysis, retained for the record:

`otrv4_testlib.py` exists in both the project root and `tests/`, with
substantially different implementations (~286 differing lines; the root version
uses `_SMPMathStub` classes patched into the namespace, the `tests/` version
defines `SMPMath` directly).

Which one a test imports **depends on collection order**: `tests/conftest.py`
puts the project root ahead of `tests/` on `sys.path`, but
`tests/test_attacks.py` front-loads `tests/` at import time. So a single-file
run and a full-suite run can load different code.

This was found because a repair applied to one copy appeared to work in
isolation and failed in the full suite. It is a correctness hazard for the test
suite rather than for the product.

**Interim mitigation:** the v10.7 migration helper block is kept byte-identical
in both copies, so the suite is deterministic either way.

**Proposed fix:** make one canonical and have the other re-export it, or delete
the unused copy after confirming which symbols each provides. Deferred because
unifying them is a larger change than a test repair should carry, and the two
implementations are not trivially interchangeable.

---

## B1-seed — Persisting an identity requires the seed in Python

**Status: RESOLVED. Option B implemented — sealing happens inside Rust.**

**Now in use beyond Android (v10.12.0).** The XMPP client persists its
identity through this same mechanism via `otrv4plus_identity.py`, so the
seed stays inside Rust on Termux too. What differs from the Android design
is key custody: the DEK is a 0600 file rather than a Keystore-wrapped key,
so the at-rest protection there is filesystem permissions. IRC persists no
identity at all and is unaffected.

Regression tests: `tests/test_rust_identity_sealing.py` (35 tests covering all
nine required proofs).

`Rust/src/identity.rs` seals and unseals the identity using the crate-internal
accessors, so only ciphertext crosses into Python. No `get_seed()` accessor was
added. Writing the proofs found that PyO3 keeps a `#[staticmethod]`
Python-visible regardless of `pub(crate)`, so `from_seed_bytes` was still a seed
*injection* path; it and `from_priv_bytes` are now behind `test-only-kdf`, and
`identity.rs` uses `from_seed_internal` / `from_priv_internal`, which are not
PyO3 methods at all.

Residual, recorded rather than glossed: the DEK itself is still a Python `bytes`
because the provider hands it down to Rust. The **seed** is not, which is what
the decision required. Phase 4 should shorten that path by passing the unwrapped
DEK straight from Kotlin into Rust over JNI.

**That residual is closed (0.7.0).** The DEK is an `otrv4_core.FileDek`, read
from (or created in) its 0600 file by Rust, so it is not a Python object either
(`client/otrv4plus_identity.py` `TermuxFileDekProvider`, `Rust/src/at_rest.rs`).
On Android the sealed record is sealed again in the Keystore vault
(`android_bridge/account_identity.py`). A provider that can only hand over raw
bytes is still accepted, for tests; none ships.

The original analysis, retained for the record:

Decision B1 (persistent identity) is approved, but there is a boundary in the
way:

`generate_ed448_keypair()` creates the seed **inside Rust** and there is no
PyO3 accessor that returns it — `expose_seed_slice()` is `pub(crate)`. An
identity generated the production way therefore cannot be persisted at all. The
only reconstruction path is `Ed448KeyHandle.from_seed_bytes(seed)`, whose own
docstring describes itself as "test/internal use; production calls
`generate_ed448_keypair` instead so the seed is never observed from Python at
all."

**Option A — generate the seed in Python**, seal it, reconstruct via
`from_seed_bytes`. No Rust change; works today. Costs the documented property
that private key bytes never appear on the Python heap: the seed is a Python
object at creation and again at every load, and CPython offers no reliable
zeroization for it.

**Option B — seal and unseal inside Rust.** An additive `storage.rs` exposing
`seal_ed448_handle(handle, dek) -> bytes` and
`unseal_ed448_handle(blob, dek) -> Ed448KeyHandle`. Only ciphertext crosses the
boundary; the seed never enters Python. Uses the existing AES-256-GCM and
`SecretBytes` — no new primitive. This is what the Phase 1 report proposed.

**Recommendation: B.** It preserves the boundary that is the codebase's main
structural security claim, and the additional work is small and additive.

`android_bridge/identity.py` is written so this is a swap: `IdentityKeyStore`
is the interface, and the package ships no concrete implementation.
(Update 2026-11-11: Option B was adopted as `RustSealedIdentityKeyStore`, and
`tests/test_android_identity.py` now runs against it; its Option A test
double, which never ran because B1 gated out seed injection, is deleted.)

---

## S1 — The APK's Python packages were pinned by version, not by content

**Status: RESOLVED, 2026-10-30** (owner's question on Python's exposure to
poisoned packages).

### What was wrong

The APK's four third-party packages (PySocks, slixmpp, pyasn1,
pyasn1-modules) were pinned by version only, and Chaquopy's pip fetched them,
and slixmpp's build tools, from the index on each build. An index serving a
different file under the same version would have reached the APK unnoticed.
The Qubes build already checked its wheels by SHA-256.

### The fix

`android/app/python-lock.txt` names every third-party file by SHA-256: the
four that ship and the tools slixmpp's sdist is built with.
`tools/fetch-apk-python.sh` downloads them with `pip --require-hashes` into
`android/app/wheels`, and every CI job that builds runs it first. The Gradle
pip block sets `--no-index`, so Chaquopy installs only from that directory.
Versions are at least two weeks old when pinned, with one exception (owner,
2026-10-30): a release that fixes a published advisory (CVE, GHSA, RUSTSEC)
or replaces a yanked release is taken at once. The same rule applies to the
Rust lockfiles.

### Regression gate

`tests/test_apk_python_hashes.py`: `TestTheLock` (each shipped package locked
at the installed version, every entry a full SHA-256, the build tools locked),
`TestNothingElseCanBeInstalled` (`--no-index`, `--require-hashes`, the fetch
before Gradle in every building job, the Rust core checked by name), and
`test_a_file_that_does_not_match_the_lock_is_refused` (with
`OTR_NETWORK_TESTS=1`: pip refuses a mismatching file).

### Residuals

- A hash only proves the file is the one pinned; a release that was already
  malicious when pinned is not caught. The two-week age rule narrows this,
  except for security fixes, which are taken at once.
- otrv4_core is built in CI from this repository and is not in the lock; the
  Rust crates it uses are pinned by Cargo.lock checksums.
- The desktop's and Termux's Python packages are separate (the Qubes build is
  locked; a Termux install uses pip as the user runs it).

## P1 — Contact pins: never checked by the apps, and kept only for one run

**Status: RESOLVED, 2026-10-27** (found by the audit of 2026-10-26,
docs/AUDIT_THREAT_MODEL.md §4; widened while fixing it).

### What was wrong

`TrustDatabase` keeps two pins per contact:
- the Ed448 fingerprint (`check_or_pin`: a change raises
  `FingerprintMismatchError`);
- the ML-DSA key under that identity (`check_or_pin_pq`: `pq_downgrade`,
  `pq_key_changed`; A2).

Two things were wrong on Android and the desktop:
1. **The fingerprint pin was never checked.** Found writing the fix: only
   the terminal client calls `check_or_pin`. The bridge never did, its
   `note_fingerprint_mismatch` had no caller, and the engine has no
   mismatch security level. So the app's FINGERPRINT_MISMATCH state, its
   "Their key has changed" text and `FingerprintAlertDialog` could not be
   reached. A contact under a whole new identity was accepted, in any run:
   A2's ML-DSA pin is keyed by the Ed448 identity, so a new identity was
   "the ordinary fingerprint change".
2. **The pins lived in memory.** The engines were built with `OTRConfig()`,
   whose `persist_trust` is False, so after a restart every contact was a
   first contact again.

The audit's first P1 test checked `TrustDatabase` directly and missed (1):
it showed the database refusing a change, not the app consulting it.

### The fix

**The check.** `OtrApp._check_contact_pin` runs when a session first comes
up (`_session_settled`), as the terminal's does:
- first contact: pinned;
- the same key: nothing;
- another key: the pin is **not** replaced; the contact shows as
  FINGERPRINT_MISMATCH; `FingerprintChanged` is emitted (the existing
  blocking warning); nothing queued is sent. Calls and files are refused
  (`fingerprint_changed`), even after a shared-secret check in that
  session, until Reset trust. The call gate already had that case,
  unreachable until now; the file gate read only the SMP result and now
  checks the mismatch too, so the two cannot drift.

The session stays up, so the new key can be checked with SMP. The user
accepts a new key only through Reset trust, after checking with the
contact. If the open session is the one whose key changed, Reset trust
pins that session's keys, the ones the user checked: the fingerprint, and
the ML-DSA key its handshake pinned under the new identity
(`TrustDatabase.accept_new_key`). Then it sends what was queued. Neither
half is left empty for the next handshake to fill. With no such session,
Reset trust forgets the pins as before (the way past an A2 refusal). A pin that cannot be kept ends the session (`trust_unavailable`):
the next start would otherwise be a first contact again.

**The store** (`android_bridge.account_trust`; owner's design, 2026-10-27):
- **Apart.** A trust store of its own: not the identity vault (F3), not
  the X1 server pins, not chat history. On Android it is the Keystore
  vault's `trust-vault` section, its own directory under the same Keystore
  key. On the desktop it is 0600 files under `~/.otrv4plus/trust`.
- **The F3 sealing path, not the F3 directory.** Records are AES-256-GCM
  in Rust under a 0600 key file Rust creates (`TermuxFileDekProvider`,
  `AesGcmSealedStore`), with their own key file `trust/trust.dek`. Each
  record is bound to its name, a domain-separated hash of the account, so
  one account's pins cannot be replayed into another's slot. The pins are
  public values but show whom the user talks to, so they are sealed.
- **Per account.** `bind_identity_account` opens the account's record
  first, before anything about the identity changes. Switching account
  detaches the old record and attaches the new one.
- **Wipe & Exit destroys it.** On Android, `KeystoreVault.destroy` deletes
  the key, then every section, `trust-vault` included. On both platforms
  `~/.otrv4plus` (the key file, the markers, the desktop records) is under
  `wipe.python_state_roots`.
- **A record that will not open is refused, retried, never replaced**
  (`trust_unavailable`), as F3's identity is. On Android the vault answers
  None both for "never written" and for "will not open", so an empty
  marker per record (`trust/<name>.present`) says one was written. Only a
  real KeystoreVault gets a trust store. On the in-memory fallback a device
  whose Keystore does not work keeps pins for one run instead of being
  refused at every start.
- **Kept, then answered.** A pin that could not be written fails the check
  (`TrustDatabase.StoreFailed`) and is written again before the next
  check.
- **What is kept:** the fingerprint, the ML-DSA key hash, and the user's
  "They match" confirmation. The SMP verified mark still belongs to the
  session (`Verification.VERIFIED_UNTIL`).

### Gate

`tests/test_p1_trust_pins_per_run.py`, 24 tests:
- after a restart (Android, desktop) a changed fingerprint is
  FINGERPRINT_MISMATCH, with `FingerprintChanged`, and nothing queued goes
  to it (`test_after_a_restart_a_changed_fingerprint_is_refused`);
- after a restart a changed or dropped ML-DSA key is refused;
- the same contact is still accepted;
- a new identity is caught within one run;
- Reset trust pins the key that was checked, both halves, and only that
  one, and sends what waited; the dialog says so (`ProfileIdentityTest`);
- calls and files are refused during a mismatch, even after SMP
  (`test_calls_and_files_are_refused_while_the_key_does_not_match`);
- "They match" is kept;
- pins are per account;
- the store is apart from identities, server pins and history, with its
  own key file;
- the record is sealed, names no JID, and is bound to its account;
- an unopenable record (tampered, or a vault that cannot open it) is
  refused, twice, and nothing is replaced;
- a pin that cannot be kept fails and is retried;
- **Wipe & Exit destroys the trust store**
  (`test_wipe_and_exit_destroys_the_trust_store`,
  `test_android_destroys_the_trust_section_with_the_key`);
- the wiring on both platforms;
- the Keystore-fallback residual, asserted;
- the terminal unchanged.

Mutation: 14 mutants of the fix, each killed (docs/AUDIT_TEST_INTEGRITY.md).

### Found on a handset (2026-10-27): refused, with no way out

Create account for `hen@otrv4plus.i2p` on the owner's phone answered "This
account's saved contact keys on this device would not open" (before the
fix below, a bare "PyException"). The state behind it: an Android marker
naming a record the vault no longer opens. Two ways in, both now closed:
- **a Wipe & Exit cut short.** The vault and its key go at DESTROY_VAULT;
  the markers lived in Python's home until WIPE_APP_DATA, after the
  engine's teardown. A process ended in between left markers behind. The
  markers, the trust key file and the desktop records are now removed in
  `wipe_crypto`, before the vault is destroyed
  (`test_wipe_crypto_removes_the_trust_markers_before_the_vault_is_destroyed`);
- **two Keystore keys.** The default, identity and trust sections open from
  different threads at start-up, and `loadOrCreateKey` was not
  synchronized: two openers finding no key could each make one, the second
  replacing the first. It is now `@Synchronized`.

Which of the two happened on that phone is not known; the diagnostic trace
now records the cause (`identity trust_unavailable`, with `reason`
`marker_without_record` or `unseal_failed`).

**Create account is not stopped by it** (owner's second report, the same
day). Registration is a username and a password sent to the server; it
signs nothing with the account's OTR identity and checks no contact pin, so
a bind refusal does not apply to it
(`test_a_refused_bind_does_not_stop_create_account`). Sign-in, where the
identity and the pins are used, stays refused.

**After a successful Create account the stale keys go by themselves**
(owner's decision, 2026-10-27). The server's yes confirms the username was
free, so contact keys saved under it on this device belong to an earlier,
different account and serve no one. They are discarded at that moment,
opening or not, with a notice ("An old account's contact keys were found
and cleared."), and the sign-in that follows goes ahead. Only there:
`ConnectionController._register` calls `discard_stale_account_trust` after
the server's success and nowhere else; a refused registration discards
nothing (`test_create_account_clears_stale_unopenable_keys_and_signs_in`,
`test_create_account_clears_stale_readable_keys_too`,
`test_a_refused_create_account_discards_nothing_and_sign_in_stays_refused`,
`test_the_stale_discard_runs_only_after_a_confirmed_create_account`).

The rule still holds for sign-in: a record that will not open is refused,
every time, and never replaced by itself. On a phone nobody can move a file aside, so
the refusal now offers **Forget saved contact keys…**: two presses, and the
dialog says what it costs (every contact of the account is a first contact
again, to be compared once more). It is the phone's equivalent of the
terminal's "move the file aside" (`OtrApp.forget_account_trust`;
`test_a_marker_whose_record_is_gone_is_refused_until_the_user_forgets_it`).

### Follow-up: the terminal client (2026-10-27)

The terminal client kept its pins in plaintext in
`~/.otrv4plus/xmpp/trust.json`, and a file that would not parse loaded as
empty. That is P1's failure in the third client: every pinned contact a
first contact, with no warning. It now meets the same rules:
- **Fails closed.** A plaintext trust file that is there and will not open
  (not JSON, empty, not a table) is refused (`TrustDatabase.StoreUnavailable`),
  never read as empty, and the client does not start, as for an identity.
  This holds for any persistent trust database.
- **Sealed.** The XMPP config names a trust key file
  (`trust_dek_path`, `~/.otrv4plus/xmpp/trust/trust.dek`). The pins are
  then one sealed record beside it, on the apps' sealing path
  (`android_bridge.account_trust.for_terminal`), in a directory apart from
  the identity's. `persist_trust` keeps its meaning; IRC still keeps its
  pins in memory and writes nothing.
- **Moved in once.** On the first start, a plaintext `trust.json` is read
  (one that will not open is refused and left as it is), sealed, read
  back, and only then removed. If both files exist and say the same, the
  plaintext one is removed; if they differ, neither is touched and the
  client refuses to start, saying which file to move aside.
- `/trust` says where the pins are (`TrustDatabase.where`).

Gate: `tests/test_terminal_trust_sealed.py` (18 tests).
`test_a_plaintext_trust_file_that_will_not_open_is_refused_not_emptied`
fails on the old code. A terminal started from `client/` alone opens its
sealed pins (`test_a_terminal_started_from_client_alone_opens_its_sealed_pins`;
the engine now imports `otrv4plus_repo`, which the guard
`tests/test_client_finds_the_bridge.py` required). 8 mutants of the
follow-up, each killed.

### Residuals

- **No working Keystore (Android).** The vault falls back to memory, so
  there is no trust store and the pins last one run, as before
  (`test_residual_without_a_working_keystore_the_pins_last_one_run`).
- **The terminal client's pins are one record for the install**, as its
  `trust.json` was, not one per account. Kept that way so that moving the
  file in loses no account's pins.
- **Going back to a build before the follow-up** finds no `trust.json`, and
  that build reads a missing file as a first run: every contact is a first
  contact there. The next start of a current build then finds both files
  differing and refuses (above). Nothing in the current build can prevent
  what an older build does.
- **The record's name is a hash of the account.** No file or vault entry
  names the JID, but the name is an unkeyed hash, so whoever holds the
  files can confirm a guessed account. F3's identity records are named the
  same way (`account_tag`).
- **A record on the device of whom the user talks to.** Sealed, but code
  running as the app on an unlocked phone can read it, as it can the chat
  history. Wipe & Exit removes it.
- TOFU at the very first contact: the shared residual.

### Widened 2026-12-12: a handshake over a live session

Found reading two phones' logs of 2026-12-12. The check ran only when a
chat went from plaintext to encrypted (`_session_settled`), and the
terminal client's only the first time a contact's session became
encrypted (`_check_dake_complete`). The engine accepts a new handshake over
a live session and swaps the new session in once it completes, so a
handshake from anyone able to send as the contact -- a hostile server
included -- replaced the key under a running chat: a pinned chat stayed
ENCRYPTED with no warning, and an SMP-verified one dropped to ENCRYPTED
with no warning. Calls and files stayed refused (they need SMP in the
session), but text went on to the new key.

Now a handshake that installs a new session over a live one is checked
against the pin like a first one: in the bridge's receive path (both reply
branches: a DAKE3 received, and a DAKE2 answered with a DAKE3), and in the
terminal client whenever the engine's session changes
(`_session_mark`). tests/test_p1_pin_on_rehandshake.py; the same contact
handshaking again, same key, is still accepted. tests/test_dake_recovery.py
modelled a peer's restart as a new identity, which passed only because of
this gap; its restart now keeps the identity (F3), as a device's does.

---

## P2 — A forced DH step the peer could not follow

**Status: RESOLVED, 2026-10-26** (found by the audit, writing a residual
test for SPEC §5.1; docs/AUDIT_THREAT_MODEL.md §7).

### What happened

At every rekey boundary (`REKEY_INTERVAL`, 100 messages in one direction,
or `REKEY_TIMEOUT`, 24 hours), the engine forced a send-side DH step
toward the peer's current key, even when it had already stepped toward
that key:
- by an earlier forced step;
- or by the receive step that answers a new key from the peer, which also
  makes our sending chain.

The peer cannot follow a second step toward its own unchanged key. Its
receive step uses the key it made after our first step. From then on every
message failed to decrypt: `handle_incoming_message` returned None, the
session still showed as up, and nothing told either user.

Two ordinary ways in (measured with real engines at the production
interval, 2026-10-27; `test_the_boundary_is_the_101st_message_after_a_dh_round_trip`):
- **a one-way run.** `message_counter_send` counts every message a side
  sends and resets only at a forced step, so a side forces a step when
  the counter reaches 100 (measured: its 101st message, then every 100
  after it). After
  a DH round trip (the peer's reply carried a new key, which follows a
  rekey), the 101st message from one side with no reply was the first
  that failed. With no DH step yet in the session, the first forced step
  is harmless and the second one fails: the 200th one-way message after a
  single exchange (199 after two, 198 after three: the earlier messages
  count). Earlier wording ("100 messages from one side after a round
  trip") was off by one and did not say the round trip had to be a DH one;
- a chat left open across two 24-hour boundaries with an exchange between
  them (the timer step, the peer's reply with a new key, then the next
  timer step).

Reproduced with real engines: a two-day session failed on day three in
both directions, and a randomised burst test lost 235 messages. A network
adversary that drops one direction reaches it too.

### The fix

`RustBackedDoubleRatchet._forced_toward` (`client/otrv4+.py`, used by
Android, the desktop and the terminal) remembers the remote key our last
send step went toward. It is set by a forced step and by the receive step
(`_decrypt_new_dh`). A forced step toward that same key is not taken; the
next step comes from the peer's reply, as in the double ratchet. The Rust
core is unchanged.

### Gate

- `tests/test_p2_forced_steps.py`:
  - bursts both ways across many boundaries all decrypt;
  - one way past two boundaries after a round trip;
  - a chat open for two days;
  - one forced step per remote key.

  Each fails on the old engine.
- Rust `pq_ratchet::p2_a_second_send_step_toward_the_same_remote_key_cannot_be_followed`
  pins the constraint: the Rust ratchet does not refuse such a step, so the
  engine must never take it.

### Residuals

- A peer on an older build still takes the double step, and our side cannot
  follow it either. "Older" means any v2 build before this fix, the
  released rc.184 included: it lists 0x50 and 0x51, so `pq_v2_required`
  does not refuse it (v1 peers are refused already). The residual is real,
  reached by ordinary use, and transient: it ends when the peer updates.
  Accepting the step would need the Rust receive path to try the previous
  local key. Not done: the owner decided (2026-10-27) to leave the crypto
  core alone. Matrix row 3.10.
- SPEC §5.1's "lost encapsulation-key chain, then a forced step" residual
  described this double step. With the fix it is no longer reachable, and
  the residual is reworded there.

---

## P3 — Two forced key changes crossing in flight

**Status: RESOLVED, 2026-12-11** (found by CI: the random-seed run
`test_torture_50k_random_seed` in tests/test_ratchet_torture.py, "DECRYPT
FAILED at op 20004", 2026-12-10).

### What happened

Each side forced a DH step toward the other's current key at its rekey
boundary (P2 limits that to one step per remote key, so after the first
exchange every step answers the peer's new key and only the FIRST step of a
session is forced). When both sides reached the boundary and sent before
either received the other's new key, the two steps crossed: Alice stepped
from (A0, B0) to A1, Bob from (A0, B0) to B1. Each receive step then
combined its own new key with the other's new key, but each sender had used
the OTHER's old key. Neither receive chain matched its sender's chain. Both
messages failed AES-GCM, and every later message failed with them, in both
directions. Nothing was decrypted wrongly (the ratchet fails closed), but
the session could not carry another message. Reached by ordinary use: two
people both past 100 messages in a session, writing at the same moment, or
the 24-hour timer on both sides.

### The fix

A tie-break by role (`RustBackedDoubleRatchet.encrypt_message`):

- Only the DAKE initiator forces a step. The responder steps only on
  receiving a new key (`_decrypt_new_dh`), as every later step does.
- With one side forcing, a forced step can only meet the answer to itself.
- The responder's boundary still counts. Once its current chain has carried
  MORE than the interval, the initiator's next message carries the step for
  both. Without this, a talkative responder and a quiet initiator would never
  start the DH ratchet.
- "More than", not "at": a responder on an older build forces at the
  boundary itself and never gets past it, so this trigger cannot cross an
  older build's step.

The Rust core, the ratchet's maths and the wire format are unchanged. P2's
one step per remote key still holds.

### Gate

- `tests/test_p3_crossing_rekey.py`:
  - both sides at the boundary in the same tick, at intervals 1, 5 and 100:
    the crossing decrypts both ways, each receiver derives the sender's MAC
    key, and they keep talking;
  - messages in flight both ways across the crossing;
  - the same through the whole engine (DAKE, sessions, wire);
  - the non-crossing order;
  - the responder never forces;
  - a talkative responder still gets its key change;
  - exactly at the boundary, it waits;
  - an older responder's own step does not cross ours;
  - 12 seeds of random traffic delivered late.
- Under the rule before the fix, 16 of these 27 tests fail, including 8 of
  the 12 random seeds. Mutations of each part of the condition are caught.

### Residual

- A responder on an older build still forces at its boundary. If our
  initiator reaches its own boundary in the same window, the steps can still
  cross. Transient: it ends when the peer updates. Recovering from a
  crossing would need the Rust receive path to try the previous local key;
  the core is left alone, as for P2.

---

## X1 — Password to a substituted `.i2p` server

**Status: RESOLVED-CLAIM on Android (2026-09-28) and the terminal client
(2026-10-24). The claim: a changed destination receives no byte, and no
password is sent where certificate checks are off. It is demonstrated by
the tests below, which mutation-check both layers, with the residuals
named. Not yet exercised by a handset login (PHYSICAL_TEST_PLAN.md §0).**

### The defect

A short `.i2p` name is bound to a destination by the router's address book,
which a subscription feed, a jump service or a first registrant can
influence. Over I2P the transport turns TLS certificate checks off, because
there is no CA for `.i2p`. The client then authenticated with whatever SASL
mechanism the server offered -- including PLAIN, which is the password
itself. A substituted destination therefore collected the account password.
Message content was never exposed (DAKE-authenticated, TOFU-pinned end to end).

### The fix: both options, combined

**B. Destination pinning** (`android_bridge/server_pins.py`). The identity of
an I2P server is its destination -- the `.b32.i2p` hash of the full
destination the router returned -- never its name.

* The first destination a name resolves to is pinned when that connection
  (or registration) succeeds: trust on first use.
* Every later attempt is checked inside the SAM connect, between `NAMING
  LOOKUP` and `SESSION CREATE` (`I2PSAMConnection.connect(verify_destination=)`).
  A different destination raises before any session or stream exists, so
  **not one byte -- no credential -- reaches it**. The failure is
  `i2p_destination_changed` (registration: `server_identity_changed`) and
  names both addresses.
* Nothing retries it in the background (`ReconnectPolicy.NEEDS_THE_USER`).
  The connect screen shows a security warning with both addresses; "Trust new
  address" needs a second confirmation, approves only the destination that
  was refused, and does not connect -- the user logs in again, and the new
  destination becomes the pin only if that succeeds.
* A typed `.b32.i2p` is checked against the destination the router returns
  for it. `.onion` v3 names are self-authenticating and not pinned.
* Pins are public data (names and hashes), stored at
  `~/.otrv4plus/server_pins.json` (0600) and destroyed by Wipe & Exit.
* The transport refuses a forwarder that cannot run the check.

**A. SCRAM only where certificate checks are off**
(`transport._restrict_to_scram`). slixmpp's `feature_mechanisms` is limited to
SCRAM-SHA-512/256/1 (with and without -PLUS); `encrypted_plain` and
`unencrypted_plain` are off. Verified on the wire against the real slixmpp
1.17 plugin: a server offering only PLAIN (or LOGIN, DIGEST-MD5) gets no
`<auth>` at all and the attempt fails as `no_safe_auth_mechanism`; with SCRAM
offered, the first message carries `n=<user>,r=<nonce>` and never the
password. slixmpp also refuses SCRAM on a stream without TLS, so an I2P
server that skips STARTTLS gets nothing. SCRAM is mutual: a server that does
not hold the credential cannot complete it.

Clearnet (`clearnet_tls`) keeps slixmpp's default: CA-verified certificate,
hostname checked; PLAIN is allowed only inside that verified TLS, and the
transport refuses to send a password or a registration form if TLS was not
negotiated (`tls_required`).

### Residual risks, stated

1. **TOFU:** see "Shared residual" above. If the very first resolution is
   already substituted, layer A still keeps the password off the wire, but:
2. **A SCRAM exchange with an impostor permits an offline guessing attack**
   on a weak password: the impostor picks the salt and iteration count and
   receives the client proof, against which it can test guesses offline. It
   never receives the password itself. Use a strong, unique password.
3. **Registration over I2P on first contact** sends the NEW account's
   password inside the XEP-0077 form over TLS to an unpinned destination.
   After the first success the destination is pinned and later
   registrations are protected.
4. ~~The terminal client accepts whatever the server offers.~~ Resolved
   2026-10-24: `otrv4plus_xmpp.py` restricts SASL to SCRAM wherever certificate
   checks are off (I2P, .onion, `--insecure-tls`), and checks every resolved
   I2P destination with the same rule as the app
   (`android_bridge.server_pins.check_destination`), on start-up and on every
   reconnect. A changed destination is shown with both addresses; only typing
   the new address in full approves it, and a reconnect never retries one.
   Residuals 1-3 apply to it as to the app.
5. ~~A pins file that will not open is read as empty.~~ **Fixed
   2026-10-27, with regression tests named below.** Found the same day,
   checking P1's neighbours: `ServerPins._load` kept nothing, so the next
   connection to a changed destination was a first visit, not a refused
   change (the password stayed protected by SCRAM-only; the destination
   check did not hold for that connection). Now P1's rule applies, refused,
   never replaced:
   - a missing file is a first run, and the connection proceeds;
   - a file that will not open, will not parse, or is not the shape pins
     have (a table of name -> `{"b32": a .b32.i2p address, "since": an
     integer}`; one malformed entry refuses the file) is refused
     (`server_pins.PinsUnreadable`). The connection stops before the
     forwarder starts, so before HELLO, SESSION CREATE and NAMING LOOKUP,
     and before any byte reaches the router (`i2p_server_pins_unreadable`).
     The file is named, and never rewritten, replaced or backed up: nothing
     is pinned or approved over it. It is read again at the next attempt,
     after the user has moved it aside or restored it;
   - the app shows the X1 warning in this form: it names the file and
     offers nothing to approve, since approving would rewrite it. The
     reconnect loop does not retry it (`ConnectProblem.NEEDS_YOU`);
   - the terminal applies the same rule through `check_destination`, at
     start (`_server_identity`, before the SAM forwarder) and on every
     reconnect (its `preflight`), and stops with the file named;
   - a shipped server address and a typed `.b32.i2p` never consult the
     pins (their check is the address itself), so they still connect;
   - Wipe & Exit still destroys the file.

   Server pins are public data (names and destination hashes). They are not
   sealed, by decision.

   Tests: `TestAnUnreadablePinsFileIsRefused` in
   `tests/test_x1_destination_pinning.py`:
   `test_a_corrupt_pins_file_refuses_the_connection_and_names_the_file`,
   `test_a_missing_pins_file_is_a_first_run_and_proceeds`,
   `test_a_structurally_invalid_pins_file_refuses` (seven shapes),
   `test_the_refusal_fires_before_naming_lookup_and_session_create`,
   `test_the_file_is_read_again_once_it_is_moved_aside_and_never_rewritten`,
   `test_a_shipped_or_typed_b32_server_does_not_consult_the_pins`,
   `test_the_warning_names_the_file_and_offers_nothing_to_approve`,
   `test_registration_is_refused_too`,
   `test_wipe_still_destroys_a_pins_file_that_would_not_open`. In
   `tests/test_x1_terminal_client.py`:
   `test_the_terminal_applies_the_same_rule_via_check_destination`,
   `test_the_terminal_refuses_an_unreadable_pins_file_before_the_router_is_asked`,
   `test_a_terminal_reconnect_stops_at_an_unreadable_pins_file`,
   `test_a_missing_pins_file_is_a_first_run_for_the_terminal`. Kotlin:
   `ConnectProblemTest` (`an unreadable server pins file is an error at
   once and says nothing was sent`) and `ReconnectPolicyTest` (`an
   unreadable server pins file stops the retry loop`).

   Mutation: disabling the refusal (the file read as empty again) fails 15
   of these tests. 12 mutants of the fix: 8 killed, 4 equivalent (the
   second guards against writing, pinning or approving over an unreadable
   file, and Wipe & Exit's reset, which no public path reaches;
   docs/AUDIT_TEST_INTEGRITY.md round 5). The test that asserted the
   residual, `test_residual_an_unreadable_pins_file_makes_the_next_connection_first_use`,
   is removed with it.

### Tests

`tests/test_x1_destination_pinning.py` runs the real forwarder and the real
`I2PSAMConnection` against a scripted SAM bridge that plays the XMPP server
at each destination and records every byte: first use pins A; reconnect to
A is allowed; after the name is re-pointed at B the attempt is refused, no
`SESSION CREATE` or `STREAM CONNECT` follows the lookup, B receives zero
bytes and the password never reaches it; registration is blocked the same
way; approval is only for the refused destination and does not re-pin until
a successful connect; the SCRAM restriction is checked on the real slixmpp
plugin. Disabling either layer fails 15 of those tests (checked by mutation
on 2026-09-28). `ReconnectPolicyTest` pins that the refusal is not retried.

`tests/test_x1_terminal_client.py` covers the terminal client: SCRAM-only on
the real slixmpp plugin for I2P, .onion and `--insecure-tls` (and not for a
verified clearnet server); the shared rule agreeing with the app's own check
in every case; first use pinned only after sign-in, a change refused, and
approval only by typing the new address; reconnects using the same check.
Removing the SCRAM restriction or the change check each fails 3 of them
(checked by mutation on 2026-10-24).


## D1 — ml-kem 0.3.8 and keccak 0.2.3 bring `unsafe` SIMD code: held

**Status: DECIDED (2026-12-29; the owner delegated the decision on 2026-12-29: 'select most secure options for answers and proceed'): held. The build pins ml-kem
to exactly 0.3.7 (`Rust/Cargo.toml`, `Rust/mls/Cargo.toml`, and the audit
crate's `=0.3.7`). keccak, which the SHA-3 crate uses and so ML-KEM, ML-DSA
and every SHAKE in the core, stays at 0.2.2 in every lockfile (round 2): it
is not a direct dependency, so it is the lockfiles that hold it, and
Dependabot may propose it.**

### What changed upstream

ml-kem 0.3.8 (2026-12-12) adds AVX2 code for the NTTs and NTT-domain
products, chosen at run time on x86 and x86-64, and NEON code on
little-endian AArch64, which is every phone the APK supports. Its source has
20 `unsafe` blocks, for the intrinsics. 0.3.7 and every earlier release have
none, and neither do ml-dsa 0.1.3 and module-lattice 0.2.7, which ship. The
fix in 0.3.8 (all 12 bits of compressed coefficients kept) applies to custom
parameter sets only, not to ML-KEM-1024.

keccak 0.2.3 (2026-12-10), which ml-kem 0.3.8 requires, adds AVX2 and
AVX-512 code for the Keccak permutation, chosen at run time on x86-64 (the
desktop, the terminal clients, the x86_64 emulator APK), and reworks the
AArch64 code that uses the SHA-3 instructions. 0.2.4 unrolls the portable
code. Its `unsafe` and `asm!` lines go from 10 to 38.

### What already ships

keccak 0.2.2 already uses the ARMv8 SHA-3 instructions, through `unsafe`
intrinsics, on a phone whose CPU reports them (cpufeatures' `sha3` group:
NEON, SHA-1, SHA-2, SHA-3 and SHA-512; from cpufeatures 0.3.2 all must be
reported, and none past NEON, CRC, AES and SHA-2 is trusted on an Exynos
9810). So "no platform-specific code" is true of ml-kem 0.3.7 and ml-dsa
0.1.3 themselves, not of the SHA-3 under them. Whether CI's ARM64 vectors
ran that path depends on the runner's CPU: since round 2 the ACVP job
prints the CPU features that pick the Keccak and AES code. On rc.222's run
(aa5c846) the ARM64 runner reported aes, pmull, sha1, sha2, sha3 and
sha512, so the NIST vectors there went through the SHA-3-instruction code
the phones take. The x86-64 runner reported aes, avx2, sha_ni and vaes: no
AVX-512, so keccak 0.2.3's AVX-512 code would not be checked on that
runner. `RUSTFLAGS='--cfg keccak_backend="soft"'` would build the portable
code on every target.

### Why it is held

- The phones would run the NEON path, and until 2026-12-28 CI ran the NIST
  vectors on x86-64 only. Since 74e3b38 `acvp.yml` also runs them, and the
  PQClean differential tests, on ARM64.
- It is new code (two weeks old at review) on decapsulation's secret path,
  and no backend switch was found in the crate to fall back to the portable
  code for comparison.
- `docs/DEVELOPMENT.md` describes the post-quantum crates as Rust with no
  platform-specific code. At 0.3.7 that is still true.

Nothing is lost by holding: the timing fixes of 0.3.5 and 0.3.7 (Cortex-M3,
RV32I) are in 0.3.7.

### What would resolve it

Keep 0.3.7 until a later release is reviewed. Or take 0.3.8 or later once
the ARM64 vectors and the differential tests pass on it (`acvp.yml`), a
timing check of decapsulation has been run on both paths
(`Rust/audit/tests/timing_dudect.rs` has the harness), and the docs say the
crate has platform-specific code. Then lift the exact pin. keccak 0.2.3 or
later goes with it, on the same evidence, with the ACVP job's log showing
the SHA-3 instructions on its ARM64 runner. Or, if the owner wants no
SIMD or assembly under SHA-3 at all, build with `keccak_backend="soft"`:
slower SHAKE everywhere, and a change to what the phones run.

### Decision (2026-12-29)

Held: ml-kem stays at exactly 0.3.7 and keccak at 0.2.2, so no new `unsafe`
code enters the cryptographic path unreviewed. Each later release is reviewed
in the maintenance rounds, and is taken only when its NIST vectors and the
PQClean differential tests pass on x86-64 and ARM64 (`acvp.yml`), a timing
check of the changed code is clean, and the docs say what platform-specific
code it adds. Dependabot keeps proposing them, as a reminder; its pull
requests that carry them are not merged.

### Evidence (2026-12-30, maintenance round 8)

The checks above now run against the held releases on every ACVP run
(`acvp.yml`, "Held releases (D1)"), in a copy of the tree that is thrown
away; the lockfiles that ship are untouched. Decapsulation is timed
(`Rust/audit/tests/timing_dudect.rs`: accepted vs rejected ciphertext, zero
vs random message, and a control with an early-exit ciphertext comparison
that must show). The first run (95e9883), max |t|:

| Runner | CPU features | ml-kem 0.3.7 (ships) | ml-kem 0.3.8 + keccak 0.2.4 (held) |
|---|---|---|---|
| x86-64 | aes avx2 avx512f avx512vl sha_ni vaes | 1.6 and 1.6; control 356.4 | vectors and differential pass; 1.5 and 3.3; control 362.7 |
| ARM64 | aes pmull sha1 sha2 sha3 sha512 | 2.1 and 1.0; control 555.7 | vectors and differential pass; 1.6 and 1.7; control 625.2 |

keccak 0.2.4 chooses its code at run time, and that x86-64 runner took the
AVX-512 code. Its AVX2 code (x86-64 without AVX-512, as on many desktops) and
its portable code were checked locally by forcing them at build time
(`--cfg keccak_backend="avx2"` and `"soft"`): the vectors and the
differential tests pass on both.

keccak 0.2.4, reviewed in this round: it unrolls the portable code's rounds
(#142), after 0.2.3 added the x86-64 code. There, the AVX2 backend's
single-state permutation is the portable code compiled with BMI1 and BMI2;
the AVX-512 backend's is new SIMD code, with each word in the low lane of a
256-bit vector; the four-state code, which ml-kem 0.3.8 uses to sample its
matrix, loads and stores within each state's 25 words. On ARM64 the
single-state code no longer runs a zero second state through the two-state
function: it packs the state into the low lanes and runs the same rounds.
No security fix.

### Still held (2026-12-30)

The evidence the decision names is in, apart from the docs. Held all the
same, as the more secure option: neither release fixes anything for
ML-KEM-1024 (0.3.8's fix is for custom parameter sets; keccak 0.2.3 and
0.2.4 are for speed), both add new `unsafe` SIMD code on decapsulation's
secret path, the phones would run ml-kem's new NEON code, and the owner
can test on devices only from 2027-01-06. They are taken when one of them
carries a fix that applies here, or after a device test of 1:1 sessions and
secure groups on the new code, with `docs/DEVELOPMENT.md` saying what
platform-specific code they add. The CI step keeps the evidence current
until then.

## D2 — The release profile's overflow checks reach the constant-time crates

**Status: DECIDED (2026-12-29; the owner delegated the decision on 2026-12-29: 'select most secure options for answers and proceed'): overflow checks stay on everywhere.**

### What it is

`Rust/Cargo.toml` sets `overflow-checks = true`, with `panic = "abort"`, for
release builds, deliberately: an overflow in the core's own arithmetic on
attacker-influenced input aborts rather than wraps (the comment there says
why). Cargo applies a profile to every crate in the build, so
crypto-bigint (SMP's 3072-bit arithmetic), ml-kem, ml-dsa, module-lattice,
ed448-goldilocks-plus and the rest are compiled with overflow checks too.
The MLS crate, built as the core's dependency, is too.

crypto-bigint 0.7.12 (2026-12-06) documents that its constant-time
behaviour assumes an optimized build with `debug-assertions = false` and
`overflow-checks = false`. The APK, the desktop engine and the Termux client
therefore build it outside that assumption.

### Impact

Theoretical, as far as is known. An overflow check adds a branch on whether
an addition or multiplication overflowed. In correct code that never
happens, so the branch goes the same way for every secret, and its timing
does not depend on one. The crates use explicit wrapping operations where
they mean to wrap. What is lost is the authors' statement covering this
build, and the compiler's freedom to emit the code they analysed.

### What would resolve it

A per-package override, which Cargo allows for `overflow-checks` and
`debug-assertions` (not for `panic` or `lto`):

```toml
[profile.release.package.crypto-bigint]
overflow-checks = false
# and the same for ml-kem, ml-dsa, module-lattice, ed448-goldilocks-plus, ...
```

`otrv4_core` itself would keep `overflow-checks = true`. It narrows a
fail-closed setting the owner chose, so it is the owner's call. The dudect
harness could measure SMP's exponentiation both ways first.

### Decision (2026-12-29)

Overflow checks stay on in every crate. An arithmetic overflow anywhere in the
cryptographic stack then aborts instead of silently computing a wrong value,
which fails closed. A check on an overflow that never happens costs the same
time for every input, so it is not expected to leak, and that expectation is
to be measured: SMP's modular exponentiation under the release profile with
the dudect harness (`Rust/audit/tests/timing_dudect.rs`). If the measurement
shows a leak, the per-package override above is the remedy.

### Measured (2026-12-30, round 8)

`smp_mod_exp_fixed_vs_random_exponent` in `Rust/audit/tests/timing_dudect.rs`
times crypto-bigint's `FixedMontyForm::pow` over the SMP prime, the call
`mod_exp` makes, with a zero exponent against random ones (3000 samples, max
|t| over dudect's crops; above about 4.5 would suggest a dependence on the
exponent). Its control, textbook square-and-multiply timed the same way,
must show. On x86-64, built as the core is (overflow checks on, LTO, one
codegen unit): max |t| = 2.1 and 1.3 in two runs; with overflow checks off,
0.6; the control 103.5 and 185.8. No sign that the time depends on the
secret exponent, in either build. Evidence, not proof.

The ACVP job runs the same step on both architectures, as the core is built.
Its first run (rc.227, 2e89391): on the ARM64 runner, the phones'
architecture (it reports aes, pmull, sha1, sha2, sha3, sha512), max |t| =
2.1, with the control separating the classes completely (|t| infinite); on
the x86-64 runner, 0.5, the control 186.1. So no exponent dependence is
seen on ARM64 either. D2 stands as decided: overflow checks stay on.

## D3 — The MLS suite's ML-KEM DeriveKeyPair is not draft-ietf-hpke-pq's

**Status: DECIDED (2026-12-29; the owner delegated the decision on 2026-12-29: 'select most secure options for answers and proceed'): the construction is kept. Interoperability
only; no weakness is known.**

### What it is

`Rust/mls/src/hpke.rs` derives an ML-KEM-1024 key pair from `ikm` as
`KeyGen_internal(SHAKE256(ikm, 64))`, the construction hpke-rs 0.7.0
implements. hpke-rs 0.8 (2026-10-07) labels the ikm first,
`SHAKE256(ikm || "HPKE-v1" || "KEM" || kem_id || I2OSP(13, 2) ||
"DeriveKeyPair" || I2OSP(64, 2), 64)`. Its source says that is
draft-ietf-hpke-pq's `LabeledDerive`, and its changelog says the
implementation passes draft-ietf-hpke-pq-04's test vectors. The unlabelled
form is now its deprecated `draft-connolly-cfrg-hpke-mlkem` feature. The
draft itself could not be read from the development environment
(datatracker.ietf.org is not reachable from it), so this rests on hpke-rs's
statement.

The rest of the construction is unchanged. With hpke-rs 0.8.3 built
without that feature, sealing, opening and both exports still match
`Rust/mls/src/hpke.rs` byte for byte, and only
`derive_key_pair_matches_for_many_inputs` fails ("public key differs for
ikm #0", checked 2026-12-28). `Rust/mls/tests/hpke_cross.rs` therefore
builds hpke-rs 0.8.3 with the feature, so it still checks what ships.

### Impact

None known for security. MLS derives every `ikm` it passes to DeriveKeyPair
(path, node and leaf secrets) with its own labelled `ExpandWithLabel`, so
the HPKE label adds domain separation that MLS already gives, and the suite
has one KEM. It matters only if OTRv4+ groups are meant to interoperate
with another MLS implementation of a post-quantum suite: those would derive
different node keys from the same path secret.

### What would resolve it

Keep the construction, and say in the MLS docs that it is
draft-connolly-cfrg-hpke-mlkem's derivation. Or move to the labelled one.
That changes every derived MLS key: a group protocol change that every
member must make together, with a version or ciphersuite marker so that
mixed groups fail clearly, not silently. That is a wire change, so it is
the owner's call.

### Decision (2026-12-29)

Kept. The labelled derivation adds domain separation that MLS already gives,
so changing it would buy no security, and it would break every existing
group: members on either side of the change would derive different keys from
the same path secret. `Rust/mls/src/hpke.rs` says which derivation it is.

## D4 — gradle/actions v6 puts a closed-source component in the CI jobs

**Status: DECIDED (2026-12-29; the owner delegated the decision on 2026-12-29: 'select most secure options for answers and proceed'): refused. CI stays on `gradle/actions` 4,
pinned to a commit (C1).**

### What it is

Dependabot #24 moves seven actions to new major versions. Six are GitHub's
own (checkout, setup-python, cache, setup-java, upload-artifact,
download-artifact). The seventh is `gradle/actions` 4 to 6. Its v6.0.0
release notes, quoted in the pull request, say that its caching was
extracted into `gradle-actions-caching`, "a proprietary commercial
component that is not covered by the MIT License", and that "by upgrading
to v6, you accept the Terms of Use" for it. They also say it is not
loaded when caching is disabled.

`setup-gradle` runs with caching in six jobs: five in `android.yml`
(configure, apk, apk-release, kotlin-tests, screens) and the desktop build.
`apk-release` is the job that decodes the release keystore from the
repository secrets once they are set (OTRV4PLUS_RELEASE_KEYSTORE_B64 and
the rest). A component nobody here can read would run beside the signing
key.

### Impact

Accepting third-party licence terms is the owner's decision, not a
maintenance round's. The supply-chain cost is closed code in the job that
signs the APK. The pull request's checks otherwise passed. One job failed
to resolve the Chaquopy plugin while four other Gradle jobs in the same
run resolved it: by that evidence, a passing network failure, not the
upgrade.

### What would resolve it

Any of:
- Take the six GitHub actions, and keep `gradle/actions` at 4, or 5.0.2,
  the last release under the MIT licence alone (a Dependabot `ignore` for
  its major version 6 stops the proposal).
- Take v6 with `cache-disabled: true` in every `setup-gradle` step, so the
  component is never loaded. CI is slower.
- Take v6 as it is, accepting the terms.

Whichever is chosen, the `apk-release` job should not run code that cannot
be reviewed.

### Decision (2026-12-29)

Refused: no closed component in the jobs that build and sign the APK. CI
stays on the open-source `gradle/actions` 4 (4.4.3), pinned to its commit,
and `.github/dependabot.yml` ignores its versions 5 and later, so the
proposal does not come back. GitHub's own six actions are a separate matter:
they may move to their new major versions, pinned to commits, once each
change is checked in CI (done 2026-12-30, C1).

Dependabot reads its configuration from the default branch, `main`, and the
ignore is on `dev` only, so until the next merge to `main` it keeps proposing
6.5.0 (#36, #37). Those pull requests are not merged. #37 also shows that it
cannot follow `dtolnay/rust-toolchain`'s branch pins (it moved the nightly
pin onto the stable branch's commit), so that action is ignored too and
updated by hand from the run logs.

## D5 — openmls 0.10.0 not taken: an API migration with a re-vendored patch

**Status: DECIDED (2026-12-29; the owner delegated the decision on 2026-12-29: 'select most secure options for answers and proceed'): openmls stays at exactly 0.9.2 until
0.10.0's changes are reviewed. Dependabot #35, which also carries ml-kem
0.3.8 (D1), is not merged.**

### What it would take

openmls 0.10.0 and openmls_traits 0.7.0 were released on 2026-12-22. No
RustSec advisory names 0.9.2 (cargo audit, 2026-12-28). The crate ships no
changelog, and the project's own release notes are on a site this
environment cannot read, so the reason for the release is not recorded
here. What the source shows:
- openmls_traits 0.7.0 changes its crypto, storage and public-storage
  traits and its types. `Rust/mls/src/provider.rs` and
  `Rust/mls/src/storage.rs` implement those traits, so both need porting.
- The private code points of the hybrid suite (`Rust/vendor/VENDORED.md`)
  are a patch to openmls_traits. The recorded diff does not apply to 0.7.0
  (one hunk in `src/types.rs` fails), so the crate has to be vendored
  again and the change made by hand.
- Both need Rust 1.94; the minimum here is 1.91, which openmls 0.9.2 set.

### Impact

None known: this is not a security fix that anyone has stated. But a
maintenance round must not migrate the API of a crate on the group
protocol's path while no device test can follow it.

### What would resolve it

A planned change: vendor openmls_traits 0.7.0 again with the three code
points, port the provider and the storage, raise `rust-version`, run the
MLS suite, the five-way group tests and the HPKE cross-check, then test
secure groups and group calls on devices before release.

### Decision (2026-12-29)

openmls stays at 0.9.2, which no advisory names, for now. A large change to
the group protocol's library, with the patch for the hybrid suite to redo,
is not taken while no device test can follow it and without knowing what it
fixes. The next step is a review of 0.9.2 -> 0.10.0's source changes for
security fixes. If one bears on this build, the migration is planned as its
own change, with the MLS suite, the five-way group tests and the HPKE
cross-check, and a CHANGELOG note for a device test of secure groups.

### Reviewed (2026-12-30)

openmls 0.9.2 against 0.10.0, from the crates.io sources: about 17,000
changed lines in 134 files, most of them new features (virtual clients,
branch and reinit, external PSK proposals, commit AAD). OpenMLS marks each
RFC 9420 check it makes with its validation reference (valnNNNN), so the
review compared those:
- 0.10.0 references four checks that 0.9.2 does not. valn0309 and valn0901
  constrain a commit that carries a ReInit proposal, and valn1412 and
  valn1413 reinit and branch PSKs: all four belong to 0.10.0's new reinit
  and branch support. 0.9.2 drops a ReInit proposal without acting on it
  (`proposal_store.rs`, TODO #751), and this build creates no branches.
- The welcome check that the ratchet tree's hash matches the signed
  GroupInfo (valn1405, which 0.10.0 adds a test for) is in 0.9.2 already
  (`PublicGroup::from_ratchet_tree`), on the path a Welcome takes.
- The framing, commit and join checks compared (valn1302, valn1304,
  valn1205, valn1210, valn1407, valn0111) are the same logic, moved or given
  new parameters for the new features.
- Both versions compare a PublicMessage's membership tag with `!=`, not in
  constant time (TODO #133). Unreachable here: every group is built with
  PURE_CIPHERTEXT_WIRE_FORMAT_POLICY and refuses plaintext handshake
  messages, now held by `tests/test_mls_pure_ciphertext.py`.

No security fix was found in 0.10.0 that this build needs. D5 stands: 0.9.2
stays, and the next release or any advisory is reviewed the same way.

## C1 — Third-party CI actions ran on movable tags and branches

**Status: RESOLVED (2026-12-29). Its residual, GitHub's own actions on
major-version tags, resolved 2026-12-30 (maintenance round 8): every action
runs at a fixed commit.**

### What was wrong

`dtolnay/rust-toolchain` ran on its `stable` and `nightly` branches (10
steps) and `gradle/actions/setup-gradle` on its `v4` tag (6 steps,
`apk-release` among them). A tag or branch can be moved to new code by
whoever controls the action's repository, and the next run executes it. In
`android.yml` that includes the jobs that build the APK, the job that would
sign it with the release key once that is configured, and, two steps
later, the one that publishes it.

### The fix

Each is pinned to the commit its ref resolved to in this repository's own
runs (every job log names it), with the ref in a comment:
`dtolnay/rust-toolchain@e3de266d…` (stable), `@433b3478…` (nightly),
`gradle/actions/setup-gradle@ed408507…` (v4). The toolchains themselves
still come from rustup's channels, as before.

### Regression gate

`tests/test_ci_third_party_actions_pinned.py`: every action, GitHub's own
included since round 8, must be referenced by a 40-character commit with a
comment. Checked by mutation: putting `@stable` back fails it, and so does
`actions/checkout@v7`.

### Residual, resolved (2026-12-30)

`actions/checkout`, `setup-python`, `cache`, `setup-java`, `upload-artifact`
and `download-artifact` were on major tags (v4 and v5), so GitHub could
change the code under them. With D4 decided (gradle/actions stays at 4.4.3),
they moved to their current majors and were pinned the same way, to the
commits GitHub's runners resolved the tags to in this repository's runs of
Dependabot #36 (each job log names them):

| Action | Major | Commit |
|---|---|---|
| actions/checkout | v7 | 3d3c42e5aac5ba805825da76410c181273ba90b1 |
| actions/setup-python | v7 | 6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 |
| actions/cache (and cache/save, cache/restore) | v6 | 55cc8345863c7cc4c66a329aec7e433d2d1c52a9 |
| actions/setup-java | v6 | d1374f8ac74474200d16ef8ecee22c7ae7a51880 |
| actions/upload-artifact | v7 | cf430e030ddbb5b0abf93d22962f4752f3646cd9 |
| actions/download-artifact | v8 | 9000827ccba6bdab643e8b6fd33ac0654aef8333 |

Their release notes (in Dependabot #36) list no change to an input these
workflows use. The majors move the actions to Node.js 24 (Node.js 20 is
end-of-life) and to ES modules. `download-artifact` 8 now fails a download
whose digest does not match what the server recorded, where 4 only warned:
stricter, which is wanted. `checkout` 7 refuses to check out a pull
request's code in a `pull_request_target` workflow unless told to; none
here is one. Dependabot keeps proposing updates; it rewrites the commit and
the comment together.

## C2 — The Android build verified none of its Gradle dependencies

**Status: RESOLVED (2026-12-29, maintenance round 5): every Android Gradle
run verifies strictly against the committed
`android/gradle/verification-metadata.xml`. Residuals below.**

### What was wrong

The desktop build verifies every artifact Gradle downloads against
`desktop/gradle/verification-metadata.xml` (`--dependency-verification
strict`), and the offline Qubes build refuses to run without it. The
Android build had no such file. AGP, AndroidX, Kotlin and the Chaquopy
plugin were trusted as served by their repositories, in the jobs that
build and sign the APK.

### The fix, in two steps

1. Every Android Gradle step runs through `.github/scripts/gradle.sh`.
   While no `android/gradle/verification-metadata.xml` is committed, it adds
   `--write-verification-metadata sha256`, and each of the five Gradle jobs
   (configure, apk, apk-release, kotlin-tests, screens) uploads what it
   wrote as an `android-verification-metadata-<job>` artifact. The build is
   otherwise unchanged. Once the file is committed, the script adds
   `--dependency-verification strict`. A file git reports as untracked was
   written by an earlier run in the same job and keeps the writing mode;
   any other file that is there is verified against, also when git cannot
   say (fail closed). Regression gate:
   `tests/test_android_gradle_dependency_verification.py`.
2. Merge the five files, review them, and commit
   `android/gradle/verification-metadata.xml`. The development environment
   cannot download workflow artifacts (their storage host is outside its
   network policy), so since round 4 (2026-12-29) a `checksums` job in
   `android.yml` merges them on the runner with
   `.github/scripts/merge-verification-metadata.py` and prints the result
   in its log. The script keeps Gradle's layout byte for byte and refuses
   two different checksums for one artifact
   (`tests/test_merge_verification_metadata.py`). rc.224's run merged the
   five jobs' files without a conflict: 456 components, 852 SHA-256
   checksums, all written by Gradle, from the publishers an AGP 8.7,
   Kotlin, Compose, Robolectric and Chaquopy build uses (JetBrains, Android
   and Google, AndroidX, Apache, Netty and gRPC, ASM, Chaquopy, Bouncy
   Castle). The file read back from the log had the SHA-256 the runner
   printed (e9d8f39d…933e). Committed in round 5.

### Residual and cost

A checksum file proves that later builds get what the first one got, not
that the first one was right. Each Gradle dependency upgrade, Dependabot's
included, then needs the file refreshed, as the desktop's already does.
Robolectric's Android jars, which it downloads itself at test time, are
outside Gradle's verification.

## I1 — The IRC client's debug log named peers, hosts and destinations

**Status: RESOLVED (2026-12-29).**

### What was wrong

The session transcript has been an allowlist since INV-03
(`tests/test_log_boundary.py`), and a tracer line naming a peer reaches it
only as `<unlogged line: N chars>`. The IRC client also writes
`~/.otrv4/logs/otrv4plus.log` through `OTRLogger`
(`client/otrv4plus_logging.py`), outside that boundary. With `--debug` it
wrote `PEER=<nick>` on every protocol step, every incoming line's IRC prefix
(`nick!user@host`, which can carry a host, an IP address or an I2P
destination) and the server's name, and the engine's debug lines named the
peer whose SMP secret failed to load, with the exception's text. The file
rotates up to 60 MB and outlives the run. Without `--debug` none of these
were written. The Android app, the desktop and the XMPP terminal client give
the engine no logger, so its lines went nowhere there.

### The fix

`OTRLogger` writes `peer_label(peer)` in place of any peer or server name
(the literal `SERVER` excepted): the same label for the same peer within a
run, so a debug log can still be followed, from a keyed hash under a random
key that is never stored, so it cannot be turned back into a name or matched
across runs. The engine's two lines name the exception's class only.

### Regression gate

`tests/test_log_identities.py`: `OTRLogger` at DEBUG is given a nick, a
hostmask with an IP address, a JID, an I2P destination and a server name,
and none may reach the file. A source scan fails on any logging call in
`client/`, `android_bridge/` or `desktop_bridge/` that formats a bare
identity-shaped value (peer, jid, nick, host, password, body, ...).
Checked by mutation: the raw peer back in `OTRLogger`, or in the engine's
line, fails it.

### Residual

With `--debug` the on-screen debug panel still shows `[OTR:<peer>]` lines,
which is what it is for; they are not written to a file. The scan reads
logging calls only: a `print()` is covered by the transcript boundary, not
by it.

## I2 — Terminal output kept Unicode's bidirectional controls

**Status: RESOLVED (2026-12-30, maintenance round 8; client 10.33.4).**

### What was wrong

Everything a peer or a server controls (nicks, JIDs, topics, quit reasons,
decrypted bodies) reaches a terminal through
`client/otrv4plus_sanitise.sanitise`, which removed escape sequences, C0
and C1 controls and line breaks, but not Unicode's explicit bidirectional
controls: the embeddings and overrides U+202A to U+202E and the isolates
U+2066 to U+2069. On a terminal that lays text out by direction (Konsole,
mlterm, VTE with bidi on), one in a nick or a message reverses or moves the
rest of the printed line, the client's own words included, so a line can
read differently from what it says ("Trojan Source", CVE-2021-42574).

### The fix

`sanitise` removes those nine characters. Right-to-left script needs none
of them and is untouched, as are the left-to-right and right-to-left marks
(U+200E, U+200F), which only settle neutral characters.

### Regression gate

`tests/test_terminal_sanitise.py`: each of the nine is removed and nothing
else is; Hebrew, Arabic and the two marks pass unchanged. The test source
writes them as escapes, so it holds no invisible characters. Checked by
mutation: without the removal all nine fail.

### Residual

Zero-width characters stay (U+200D joins emoji sequences), so two nicks can
still look alike. The Android and desktop interfaces do not print through
this function; they show a message inside its own bubble, where a control
in it cannot reach the app's own words. File names were already reduced to
an ASCII allow-list (`sanitise_filename`).

## C3 — The Qubes build's locks named a pyasn1 its fetcher never downloaded

**Status: RESOLVED (2026-12-30, maintenance round 8).**

### What was wrong

`qubes/packaging/fetch-sources.sh` downloads pyasn1 0.6.5, the version the
APK ships, then checks the downloads with `sha256sum --strict --check`
against `lock-cp313.sha256`, which, like `lock-cp312.sha256`, named pyasn1
0.6.4. The file the lock listed was never downloaded, so the check failed
and the Qubes offline build stopped at its first step. It failed closed:
nothing unverified was built. Nothing compared the places that pin a Python
package, so the drift went unseen.

### The fix

Both locks name `pyasn1-0.6.5-py3-none-any.whl` with the SHA-256 the APK's
lock already pins for it (4017b0fc...), which is also the hash of the file
PyPI serves. With the fetcher's own pip commands for Python 3.13 and 3.12,
every entry of both locks verifies.

### Regression gate

`tests/test_python_pins_agree.py`: the APK's lock, the Qubes fetcher, both
Qubes locks and `Rust/build.sh` (its `MATURIN_VERSION` included) name the
same version of each package; each Qubes lock lists exactly what the
fetcher downloads; a pure-Python wheel shared with the APK carries the
APK's pinned hash. Against the old locks, three of its four tests fail.

## C4 — The Python dependencies had no advisory audit

**Status: RESOLVED (2026-12-30, maintenance round 8).**

### What was wrong

Every Rust lock is audited against RustSec on each change and weekly
(`rust-audit.yml`). The Python packages the apps are built from were
audited by nothing, though `android/app/python-lock.txt` says a version
moves early when a newer one fixes a published advisory: nothing would
have said there was one.

### The fix

`.github/workflows/python-audit.yml` runs PyPA's pip-audit against the
advisories PyPI publishes (the Python Packaging Advisory Database and OSV):
the APK's lock, by hash, and every version the Qubes fetcher pins (the same
packages plus opuslib and maturin, which `Rust/build.sh` pins too). An
advisory against any of them fails the job. It runs on a change to a pin
and weekly on `main` and `dev`. First run: no known vulnerabilities in
either list. Its sensitivity was checked: requests 2.19.0 is reported
(PYSEC-2018-28).

### Residual

pip-audit's own dependencies are installed unpinned in that job, which
has no secrets and read-only access. The Gradle dependencies (AndroidX,
Kotlin, Compose) have no advisory audit: GitHub's Dependabot alerts would
give one, and turning them on is a repository setting only the owner can
change.

## C5 — The MLS crate's own tests ran without the shipped overflow checks

**Status: RESOLVED (2026-12-30, maintenance round 8).**

### What was wrong

The apps build the MLS crate as a dependency of the core, under the core's
release profile: overflow checks on, and a panic aborts the app. CI tests
the crate on its own (`cargo test --release` in `Rust/mls`), under the
crate's own profile, which had none. An integer overflow that bytes from a
peer could reach would have passed CI and aborted the app. The core's own
parsers are fuzzed weekly (`Rust/fuzz`); the MLS client's entry points had
no hostile-input test.

### The fix

`Rust/mls/Cargo.toml` sets `overflow-checks = true` for its release
profile, which the apps' builds ignore (a dependency's profile is not
used), so nothing shipped changes. `Rust/mls/tests/hostile_input.rs` sends
mutated room messages and commits, Welcomes and key packages, from a real
group, to `process`, `join`, `key_package_identity` and `add_members`, and
a member's publications of retired signing keys (F4) with well-formed but
arbitrary ML-DSA-87 and Ed448+ML-DSA-87 keys, keys `ml-dsa` would abort on,
and mutated publications. No fault was found.

### Regression gate

The tests above, with overflow checks on, in `python.yml`'s MLS step;
`rust.yml` lints them as `Rust/build.sh` does. Checked by mutation: with `from_parts`'s decodability check disabled,
ml-dsa 0.1.3 panics (`encode.rs:76`), so the check is still needed and the
test holds it; with the probe-signature check always passing, the test
fails on its first round.

## P4 — The Android app approves every presence subscription by default

**Status: RESOLVED (recorded 2026-12-30 in maintenance round 8 as the
owner's choice; fixed the same day, the owner answering "Fix" to the open
decision). Not yet tested on devices.**

### What it was

Presence is metadata: approving a subscription tells that account when you
are online, from which device and how idle you are, for as long as it keeps
the subscription. The Android app and the desktop built their transport with
`SubscriptionPolicy.ACCEPT` (`android_bridge/transport.py`): slixmpp approved
any request and asked for the requester's presence back, and the app then
told the user with a banner. Anyone who knew the account's JID, and whose
server could reach the user's, learned when the user was online until the
user declined. No message was readable because of it: a subscription grants
presence, not content, and nothing is trusted until a DAKE and SMP have run.
The XMPP terminal client already refused requests (`auto_authorize = False`,
`client/otrv4plus_xmpp.py`). (J11 later found that refusal itself told the
requester the user was online; the client now leaves requests to the user.)

### The fix

- The shipped default is `SubscriptionPolicy.ASK`, and a policy value the
  transport does not know falls back to ASK instead of ACCEPT: nothing is
  approved unless the user says so (`XmppTransport`, `SubscriptionPolicy.apply`,
  `ConnectionController.subscription_policy`).
- A request from someone the user has asked to see (our request to them
  pending, or theirs granted: roster `pending_out`, or subscription "to" or
  "both") is approved at once and reported as granted (`policy` "accept"), so
  the screen says "can now see when you are online" and offers Revoke. Adding
  a contact is that choice. The roster is read with `has_jid`, because
  slixmpp's roster adds a JID it is indexed with, and a check must not put a
  stranger on the roster.
- The user's Allow approves and also asks for theirs, unless already asked,
  as ACCEPT's auto_subscribe did: adding a contact still ends with presence
  both ways, after one tap by the person added.
- The desktop's request card now tells a question (Accept, Refuse) from a
  grant (Revoke, OK), as the Android banner does (`isQuestion`).

### Regression gate

`tests/test_p4_presence_is_asked.py`: the default and the unknown-value
fallback are ASK; a stranger is asked about, nothing is sent and the roster
is untouched; someone we asked (pending or granted) is approved and reported
as granted; a roster entry we never asked to see is asked about; Allow sends
subscribed and subscribe, or only subscribed when already asked; decline
sends unsubscribed; ACCEPT, when chosen, is unchanged; the controller passes
the per-request policy on. Checked by mutation: without the approval of
contacts we asked, two tests fail; without Allow's request back, one fails.
The older transport and controller tests now assert ASK.

### Device test

Add a contact from one phone: the other phone shows "wants to see when you
are online" with Allow, Decline, Not now. Allow: both should then show each
other's presence, and the first phone a "can now see" banner, without a
second question. A stranger who adds you is a question, never approved
without you.

## C6 — The Android Gradle wrapper does not check the Gradle it downloads

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 8).**

### What it was

`android/gradle/wrapper/gradle-wrapper.properties` named
`gradle-8.14.3-bin.zip` on services.gradle.org with no
`distributionSha256Sum`, so the wrapper runs whatever Gradle that URL
serves, checked by HTTPS alone, in the jobs that build and will sign the
APK. Everything Gradle then downloads is verified (C2), and CI validates the
committed `gradle-wrapper.jar` against Gradle's published list
(setup-gradle: "All Gradle Wrapper jars are valid"); the distribution itself
is the gap.

### The fix

`distributionSha256Sum=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531`,
the SHA-256 Gradle publishes beside `gradle-8.14.3-bin.zip`. This session's
network refuses downloads.gradle.org, so the value was read in CI, by the
workflow that now checks it (`.github/workflows/gradle-wrapper.yml`, run
52663751672), not written from memory or computed from a download alone.
The wrapper refuses any other file.

### Regression gate

`.github/workflows/gradle-wrapper.yml` fails, on any change to the wrapper,
unless the pin is the value Gradle publishes for the named release.
`tests/test_android_gradle_wrapper_pinned.py` fails if the pin is removed or
malformed, if the distribution is not Gradle's own over HTTPS, or if that
workflow goes. Checked by mutation: the properties file without the pin
fails it.

## N2 — Any app on the phone could pose as the I2P router

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 8;
rc.233). Not yet tested on devices.**

### What was wrong

The app chose its I2P router automatically (owner, 2026-10-14: "it should
just be automatically handled"): an I2P app already running on the phone was
used first, whenever something answered a SAM HELLO on 127.0.0.1:7656, and
the bundled router was then stopped. Android gives apps no loopback of their
own: any app holding the network permission, which needs no prompt, can
listen on that port and answer HELLO. Such an app would have carried the
whole connection: every stanza's metadata (who, when, how much), and, since
certificate checks are off for `.i2p`, the XMPP stream itself, so it could
have stood in the middle of a first contact's handshake (TOFU) and relayed
the SCRAM sign-in to use the account. 1:1 and group messages stay end-to-end
encrypted either way, and an existing contact's pinned key still catches a
substituted one.

### The fix

`RouterChoice.decide` returns the bundled router whenever the APK carries
one, whatever answers on 7656, and an outside router only for an APK that
carries none. The rule still has no setting, as the owner asked. The bundled
router listens on a random port from a CSPRNG, chosen each time it starts,
and is used only while its own process is alive (`BundledRouter.running`).
The default port is still probed, for the trace only.

### Regression gate

`RouterChoiceTest`: a router answering on the phone, slow or not, seen
before or not, never displaces ours (`a router already on the phone is not
used when ours is there`, `nothing on the default port keeps the built-in
router from starting`, `ours always wins, and no built-in router means the
phone's`); with no bundled router, the phone's is used.

### Residuals

- Someone who runs i2pd or the I2P app on the phone now also runs the
  built-in router, which costs its first-start warm-up and some battery.
- The bundled router's port is random but on the shared loopback: an app
  that took that exact port before i2pd bound it would answer in its place.
  It would have to guess one port in 40,000, chosen at that start, or hold
  most of them open at once.
- An APK built without a router still uses whatever answers on 7656, as
  before.

## V1 — Other apps on the phone could read what FLAG_SECURE only blanks

**Status: RESOLVED-CODE (2026-12-30, maintenance round 8; rc.233). Not yet
tested on devices; no property is claimed beyond what each control does.**

### What was wrong

`FLAG_SECURE` was set on the app's window from the first screen, so
screenshots, screen recordings, casting and the recents thumbnail show it
blank. That hides pixels, not content. Three routes past it remained for an
app on the same phone (owner, 2026-12-30: "obscure end user device scanning
our app or screen recording"):
- an accessibility service reads every screen node by node, text included,
  and can tap: the usual way stalkerware reads a messenger;
- another app's floating window can sit over this one, to draw a fake
  prompt or to catch taps;
- the keyboard, another app, sees every character typed (messages,
  passphrases, SMP answers, the app-lock code), and most keyboards keep a
  learned dictionary of it.

### The fix

In `MainActivity.onCreate`, before any screen is drawn:
- Android 14+: the decor view, the root of every screen, is marked
  accessibility-data-sensitive (a dialog, sheet or menu marks its own
  window: the follow-up below). Only services that declare themselves
  assistive tools (`isAccessibilityTool`: TalkBack, Switch Access, Voice
  Access, Braille) can read or act on it; any other service sees nothing.
- Android 12+: `Window.setHideOverlayWindows(true)`, with the normal
  permission `HIDE_OVERLAY_WINDOWS`: other apps' overlays are hidden while
  the app is shown.
- Every screen is wrapped in `PrivateKeyboard`
  (`android/app/src/main/java/org/otrv4plus/android/ui/PrivateKeyboard.kt`),
  which sets `IME_FLAG_NO_PERSONALIZED_LEARNING` on every text field through
  Compose's text-input interceptor: the keyboard is asked to learn and keep
  nothing (Gboard's incognito mode).

### Follow-up: dialogs, sheets and menus (2026-12-31)

The decor view's mark reaches only the activity's own window. A dialog, a
bottom sheet and a dropdown menu are windows of their own: they take
FLAG_SECURE from the activity (Compose's `SecureFlagPolicy.Inherit`, the
default) and overlays stay hidden while the activity's window is shown, but
the data-sensitive mark did not reach them. A service that is not an
assistive tool could read what they show and what is typed into them: the
SMP question and answer, a shared place's coordinates, a contact's address
in "Add contact", the account's password on the connect screen, the names
in a group invitation. Android offers no hook that reaches every window an
app opens (a dialog's window must keep the window manager the system gave
it), so each marks its own: `SensitiveWindow()`
(`android/app/src/main/java/org/otrv4plus/android/ui/SensitiveWindow.kt`)
marks the root of the window it is composed in, on Android 14+, before the
window's first frame. It is called first in the content of every
`AlertDialog`, `Dialog`, `ModalBottomSheet` and `DropdownMenu` in the app,
48 of them. TalkBack and the other assistive tools still read them.

### Follow-up: taps through an overlay on Android 8 to 11 (2026-12-31)

`setHideOverlayWindows` exists from Android 12; the app runs from Android
8 (minSdk 26). On 8 to 11 another app with "Display over other apps" could
lay a fake screen over this one, transparent to touch, and pass the user's
taps to the real buttons beneath -- Accept, Trust, Delete, Send
(tapjacking). There the activity's window and each dialog's
(`SensitiveWindow`) now set `filterTouchesWhenObscured`: a touch that
reached the window through another app's window is dropped. On Android 12
and later nothing changes: overlays are hidden while the app is shown.
Cost on 8 to 11: with a screen-dimming or blue-light app's overlay on,
taps are ignored until it is turned off, as in banking apps.

### Regression gate

`tests/test_android_screen_privacy.py`: the three window controls are set
before the first screen, each behind the Android version that has it; the
permission is declared; every `setContent` in the app wraps
`PrivateKeyboard`, which sets the flag; no other activity draws a screen.
Checked by mutation: one screen unwrapped fails it, and so do overlays left
shown. The follow-up adds: every call in the app that opens a window of its
own (`AlertDialog`, `Dialog`, `ModalBottomSheet`, `DropdownMenu`,
`BasicAlertDialog`, the picker dialogs, `Popup`) contains
`SensitiveWindow()`, found by a scanner that skips comments and strings;
and `SensitiveWindow` marks the window's root, not its own view, behind
Android 14. Removing one call, marking the view instead of the root, or
dropping the version gate fails one each. The tapjacking follow-up: the
activity's decor view and SensitiveWindow's root filter obscured touches
below Android 12, before the first screen; removing either, or gating it
the other way, fails it.

### Residuals

- `isAccessibilityTool` is declared by the service itself. Google Play
  allows it only for real assistive apps, but a sideloaded app can claim it,
  and would then read the screen. Android 13+ makes a sideloaded app's
  accessibility access harder to switch on (restricted settings), not
  impossible.
- The keyboard flag is a request: a keyboard written to spy can ignore it.
  Only the keyboard the user chooses decides that.
- Android 11 and older have neither the data-sensitive mark nor overlay
  hiding; Android 12 and 13 have overlay hiding only.
- Nothing an app sets defeats a camera pointed at the screen, a rooted or
  compromised phone, or malware with system privileges. Visual "noise" was
  considered and not used: what a person can read, a capture can read, and
  noise would make the app harder for its user, not for the capture.

## V2 — Another account on a shared machine could have the desktop delete the user's files

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 9; desktop
0.17.3).**

### What was wrong

The desktop viewer decrypts a received file into a transient copy in
`$XDG_RUNTIME_DIR/otrv4plus-view`, or, where there is no login session
directory (no logind: some minimal systems, a `su` or ssh session), in
`/dev/shm/otrv4plus-view-<user>`. `/dev/shm` is writable by every account
on the machine and the name is predictable, so another account could create
it first, as a symbolic link to one of the user's own folders. The viewer then
"emptied" it before and after each file (`listFiles().forEach { delete() }`)
and changed its permissions (`setReadable`/`setWritable` follow the link), and
Wipe & Exit removed it with `java.io.File.deleteRecursively()`, which follows
a link to a directory: the files in the folder the link pointed to were
deleted, on Wipe & Exit the whole tree. Shown, not assumed: in a local run,
`File.deleteRecursively()` through such a link deleted the target's file.
Reading the plaintext was not possible: the engine writes it with
`O_CREAT|O_EXCL`, mode 0600, then renames it.

### The fix

`desktop/src/main/kotlin/org/otrv4plus/desktop/ui/PrivateDirectory.kt`. The
viewer uses its directory only when it is a real directory (never a link)
owned by this user, made owner-only (0700) before anything is written to it
or deleted from it; otherwise nothing is, and the file "could not be opened".
Emptying deletes the entries only, never following a link out. Wipe & Exit
uses `kotlin.io.path.deleteRecursively`, which removes a link itself and
never what it points to.

### Regression gate

`desktop/src/test/kotlin/org/otrv4plus/desktop/PrivateDirectoryTest.kt`: a
new directory is made 0700 and an existing one of ours is tightened; a link
planted where the directory goes is refused, emptying through it deletes
nothing and changes no permissions, and the wipe removes the link and leaves
its target's files; a link inside the directory is removed without being
followed; the real directory is wiped with its files. The same checks were
run locally against the new code, compiled with Kotlin 2.0.21.

### Residuals

- Where `/dev/shm` is used, another account that creates the name first can
  stop the viewer from opening files (it refuses rather than writes), not
  read or delete anything.
- The ownership check compares the directory's owner with `user.name`, which
  the JVM takes from the account running it.

## I3 — In the released APK, call lines naming peers and key fingerprints went to logcat

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 9). Not yet
tested on devices.**

### What was wrong

Chaquopy sends Python's stdout to logcat, which `adb logcat` reads and so
does any app holding READ_LOGS (system and privileged apps, and anything a
user grants it to over adb). The Android bridge never prints, but the
engine's terminal-client modules that the APK carries do, and the voice
engine reports a call's progress only by printing: `[voice-bind] role=...
x448=... mlkem=...` (12 hex digits of SHA-256 over each half of the call's
key agreement, the transcript and the call id), and in its debug lines the
peer's address. `android_bridge.voice.traced_call_print` took each line's
code for the diagnostic trace and then forwarded the line itself to logcat,
in release builds too.

### The fix

`OtrApp.set_debug_logging`, which the app calls once at start with
`BuildConfig.DEBUG`, now also sets stdout: in a release build on the phone it
keeps nothing (`android_bridge.app_calls._quiet_stdout`). The trace keeps
what a report needs, as codes, as before. stderr is left alone, so a crash's
traceback still shows. A debug build keeps stdout, and with it logcat, for
diagnosis. Nothing changes off the phone: the desktop's stdout is the engine
host's channel to the app, and Termux's terminal clients print to their user.

### Regression gate

`tests/test_android_stdout_quiet.py`, with the phone simulated
(`sys.getandroidapilevel`): a release build prints nothing; a debug build
keeps stdout, and turning debug on again puts it back; the desktop, Termux
and a machine that is not a phone keep theirs. Checked by mutation: without
the call, two tests fail.

### Residuals

- stderr still reaches logcat: a traceback names code and exception
  messages, which carry codes rather than addresses, but it is not scrubbed.
  (Logging's share of stderr, which did carry addresses, writes templates
  only since I10; and "nothing changes off the phone" was wrong for the
  desktop, whose engine host sent Python's stdout to the journal: I10.)
- What Android itself logs (connection state, the bundled router's own
  output, which the app keeps in its directory) is outside Python's stdout.

## K1 — The responder could be wrong about who the initiator is

**Status: RESOLVED (found 2026-12-03 by the maths review; fixed 2026-12-30,
the owner answering "Fix" to the open decision). Not yet tested on devices.
A wire change: builds before and after it cannot complete a handshake with
each other.**

### What was wrong

The DAKE2 MAC covered DAKE2 alone. Someone able to rewrite the traffic
between two parties (a malicious server, for instance) and holding an
identity of its own signed a profile naming that identity around the
initiator's *public* prekey, put it in place of the initiator's profile in
DAKE1, and answered the responder's DAKE2 with a DAKE3 it ring-signed
itself. The key material was the initiator's (`dh2` uses the same prekey),
so the initiator's MAC check passed. The initiator then held a session with
the responder and the responder one with the attacker, both under the same
keys: the attacker read nothing, but the responder credited the initiator's
messages to the attacker, and what it sent the attacker the initiator read.
SMP and calls between the two failed (each binds the identities it sees),
and out-of-band verification caught it; nothing else did.

### The fix

The DAKE2 MAC is HMAC-SHA3-512 over `DAKE1 || DAKE2 body`
(`dake::DakeState::dake2_mac`, SPEC §4.2.1): the responder over the DAKE1
it received, the initiator over the one it sent. A swapped DAKE1 makes the
two differ, so the initiator refuses the DAKE2 (`AeadDecrypt`) and keeps
nothing, and there is no DAKE3 for the attacker to replace. This is what
OTRv4's Auth-R signature achieves by covering both profiles. Nothing else in
the handshake changed: the keys, the ssid, the ring signature and every
message's layout are as before; profiles grow by one byte.

Profiles list a new capability, `0x53` (`BOUND_MAC_VERSION`, beside
`0x52`). A build without it computes the old MAC, so the two never agree;
the byte lets the newer build say why (`old_protocol`): as responder it
refuses such a DAKE1 before answering, as initiator it names the reason
when such a DAKE2 fails its MAC (advisory only, from the unauthenticated
profile). There is no fallback: `require_current_protocol = False` does not
bring back the old MAC.

### Regression gates

- `dake::deniable_handshake_tests::k1_a_dake1_swapped_in_transit_is_refused_by_the_initiator`
  (the former residual test, which asserted the attack until the fix);
  `::the_dake2_mac_covers_the_dake1_it_answers` (the MAC recomputed by a
  test oracle; a MAC over DAKE2 alone is refused); `::the_dake2_mac_needs_a_dake1`.
- `tests/test_k1_dake2_mac_binds_dake1.py`: the attack through the engine
  both apps and both terminal clients use, as a server would mount it;
  the advisory for a build before the fix, and no reason given for a broken
  DAKE2 from a current build.
- `tests/test_dake_from_spec.py`: an initiator written from the spec alone
  recomputes the MAC over `DAKE1 || DAKE2`.
- Checked by mutation: with DAKE1 taken out of the MAC, the two Rust tests
  fail; against the core as it was before the fix, the attack test and the
  spec test fail.

### Residuals

- First contact is still trust on first use (shared residual): an attacker
  who replaces the *whole* exchange with its own handshakes is caught only
  by verifying fingerprints or SMP, as before.
- On the devices: every phone and computer must run rc.235 / client 10.34.0
  or later to talk to each other.

## C7 — A build that wrote its dependency checksums could be published

**Status: RESOLVED (found and fixed 2026-12-30, preparing the toolchain
upgrades the owner approved that day).**

### What was wrong

android.yml's Gradle jobs verify every downloaded artifact against
`android/gradle/verification-metadata.xml` (C2) and run a Gradle pinned by its
SHA-256 (C6). But the documented way to take a dependency upgrade was to
remove the list, so that the jobs wrote it afresh, trusting whatever they
downloaded; and the release job, which publishes the APK on every push to
dev and main, did not look at any of that. The run that wrote the checksums
would have published its APK, built from dependencies nobody had checked,
as the next rc; a Gradle upgrade pushed without its pin likewise.

### The fix

- The release job publishes only when the checksum list is committed, no
  refresh marker is committed and `distributionSha256Sum` is pinned; any
  other run builds and tests as before and says why it was not published.
- An upgrade no longer removes the list: a committed
  `gradle/verification-metadata.refresh` makes the jobs add the new
  artifacts' checksums to it (`.github/scripts/gradle.sh`; the desktop
  workflow likewise), so the review is of the additions, and every checksum
  already there stays in place.
- `gradle-wrapper.yml` reads the SHA-256 Gradle publishes for a candidate
  version when dispatched, so a Gradle upgrade is pushed already pinned.
- docs/DEVELOPMENT.md describes the two pushes.

### Regression gate

`tests/test_c7_only_verified_builds_are_published.py` (the gate checks all
three conditions; every step after it is conditional on it; the desktop
honours the marker; the candidate step reads the published value and checks
its input) and
`tests/test_android_gradle_dependency_verification.py::test_a_refresh_marker_adds_to_the_committed_list`.
Checked by mutation: with the publish step unconditional, or the marker
ignored, a test fails.

## D6 — The toolchain majors (Dependabot #25, #27, #28, #29, #31, #32)

**Status: DECIDED 2026-12-30 (the owner: "Fix"): taken once CI has built and
tested them, through C7's refresh runs (never published) and then a verified
run that is. #25, #27 and #28 TAKEN in rc.236; #31 held until rc.236 has
been tested on devices; #29 and #32 held. Not yet tested on devices.**

Each of these Dependabot pull requests failed only at dependency
verification: their new artifacts had no checksums yet. None was a fix for a
known vulnerability in this build, except as noted.

- **#25, #27 and #28: taken together** (rc.236). Kotlin 2.5.0's Gradle plugin
  refuses AGP below 8.8.2, so Kotlin 2.5.0 (and its Compose compiler plugin),
  AGP 9.5.3 and Gradle 9.9.4 moved at once. Three refresh runs found what
  AGP 9 needed: the app no longer applies `org.jetbrains.kotlin.android` (AGP
  9 compiles Kotlin itself; the root declares it `apply false` only to pin the
  Kotlin Gradle plugin), the NOTICE asset directory is given to the source set
  as a directory rather than a Provider, and the screenshot sources are added
  as a Kotlin directory. Gradle 9.9.4 is pinned to the SHA-256 Gradle
  publishes. 178 components were added to the checksum list, all "Generated
  by Gradle", and no existing checksum changed; strict verification then
  also read `groovy-bom-4.0.29.pom` (lint's tool classpath), which the
  writing runs had not recorded, so its SHA-256 was added by hand, from
  Maven Central and checked against Maven Central's published SHA-1 and MD5
  (the module beside it hashed to the value CI recorded), as in round 5.
  Nothing in the app's code
  changed; R8, the Kotlin compiler and the standard library did, so the
  device test is what shows it behaves as rc.235 did.
- **#29 and #32, the desktop's Kotlin and Compose: held.** Kotlin 2.4 and
  later refuse `ComposeFeatureFlag.StrongSkipping.disabled()`, and the desktop
  UI depends on it: it is redrawn through `AppModel.revision` with strong
  skipping off, and with it on, typed text never appeared (device report,
  2026-10-20; desktop/README.md, Versions). The way out is a UI change (every
  model read observes the revision, as Android's ChatViewModel does) and a
  desktop test. Meanwhile CVE-2026-53914, in the Kotlin Gradle plugin's
  build cache and fixed in 2.4.20, is out of reach: no desktop build turns on
  Gradle's build cache, which `tests/test_desktop_build_cache_off.py` holds
  for as long as the desktop's Kotlin is older than the fix.
- **#31, AndroidX (Compose BOM 2026.12.00, core 1.20.0, navigation 2.10.2):
  held until the owner has tested rc.236 on devices** (decided 2026-12-30,
  round 10). Its refresh run (a78d7f4, reverted) showed what it brings:
  sixteen libraries that refuse compileSdk 36 (twelve need 37, eight of
  them 37.1), and with the BOM, Compose UI 1.7.8 -> 1.13.1, Material 3 1.3.1
  -> 1.5.0 and Lifecycle 2.8.7 -> 2.11.0. That changes how the screens
  behave, which no CI job can judge, and the Releases page keeps one APK:
  publishing it would remove rc.236, the build the owner is to test K1, P4
  and the toolchain with, and leave no easy way back if a screen
  misbehaved. No security fix rides on it. Once rc.236 has been tried, it
  goes the same way as #25/#27/#28, with compileSdk 37.1 (targetSdk 35)
  and its own CHANGELOG note to compare the screens with rc.236.
  Chaquopy 17.2.0 runs under AGP 9 (its maintainer reports 17.0 works with
  AGP 9.0.0 and Gradle 9.1.0; chaquo/chaquopy issue 1096), and the app's
  top-level `kotlin { compilerOptions }` block holds. The app uses none of
  the variant API AGP 9's new DSL hides.

## P5 — A flood of subscription requests filled the screen and the event queue

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 10, looking
at P4's fix as an attacker would). Not yet tested on devices.**

### What was wrong

A presence subscription request costs its sender nothing, and a hostile
server can send them from any number of addresses. Since P4 each one is a
question on screen (it was a notice before), and every one became an event
in the bridge's event queue, which holds 512 and drops the oldest when full
(`android_bridge/eventlog.py`). The chat state lists one request per address
with no overall limit. So a flood of requests from distinct addresses grew
the list of questions without bound, and a burst between two reads of the
queue could push other events, messages and calls among them, out of it
before the screen saw them.

### The fix

`XmppTransport._on_subscribe` reports each address once per connection (a
server resends a pending request) and at most `SUBSCRIPTION_REPORT_LIMIT`
(64) addresses per connection. Past the limit a request is not reported: it
stays pending on the server, which delivers it again at the next sign-in
(RFC 6121 section 3.1.3), so nothing the user could answer is lost. A
contact the user asked to see is still approved during a flood (only the
notice is held back), and the flood is traced once, not once per stanza.

### Regression gate

`tests/test_p5_subscription_flood.py`: 1,000 distinct requests reach the app
as 64, with nothing approved; one report per address; a contact we asked is
approved in a flood; a new connection starts afresh; one trace entry.
Checked by mutation: without the limit, four of the five fail.

### Across reconnections (round 11)

A sender could bring 64 new addresses with each reconnection, and the chat
state held every distinct one. It now holds at most
`ChatState.MAX_PENDING_SUBSCRIPTIONS` (64, the engine's own limit; shared by
the Android app and the desktop): past it a request is not recorded, stays
pending on the server, and answering one makes room.
`SubscriptionRequestTest`'s `a flood of askers is held bounded` (Android
unit tests in CI); checked here against the shared sources compiled with
the bundled Kotlin compiler: 1,000 askers held as 64, the 65th refused, room
after an answer, and 1,000 held with the cap taken out.

## V3 — Another app could place its own screen in this app's task

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 11,
auditing the Android app as an outsider). Not yet tested on devices.**

### What was wrong

The launcher activity runs `singleTask` with the default task affinity, the
package name. An app on the same phone can declare that same affinity for
one of its own activities and, through Android's task reparenting (task
hijacking, "StrandHogg"; the minimum here is Android 8, where unpatched
phones exist), have it shown in this app's task: the user taps this app's
icon and sees the other app's look-alike screen, a sign-in asking for the
account password, say. FLAG_SECURE, the overlay and accessibility
protections (V1) do not reach a screen drawn by another app.

### The fix

`android:taskAffinity=""` on the application: no task carries this app's
affinity, so there is none to join. The app has one activity and never
shares a task with another app; Android still finds this app's task for the
launcher and for notifications by the activity itself.

### Regression gate

`tests/test_android_screen_privacy.py::test_no_other_app_can_join_this_apps_task`:
the application's affinity is empty, and no activity sets one back or
allows task reparenting. Checked by mutation: without the attribute it
fails.

### Device test

Open the app from the launcher, from Recents and from a message
notification: each returns to the one app, never a second copy of it.

## J1 — Fifty abandoned handshakes locked every new contact out

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12,
auditing what strangers' stanzas can make the engine do). Not yet tested on
devices.**

### What was wrong

Anyone who can get a stanza to the account can send a DAKE1, and the engine
answers it (the per-peer rate limit allows five a minute per address). Each
answered DAKE1 leaves a session behind, and `_handle_dake1` refused any
peer it did not already hold once `MAX_SESSIONS` (50) sessions existed. That
count included established and ended sessions, and nothing in production
ever removed one (`cleanup_expired_sessions` had no caller). So fifty
throwaway addresses, one DAKE1 each and never a DAKE3, filled the table for
good: from then on a real contact's DAKE1 was dropped without a word, and the
user could reach a new contact only by starting the chat themselves. Ordinary
use reached the same state after fifty contacts in one run of the app.
Reproduced through the engine before the fix: after sixty abandoned
handshakes Alice's DAKE1 got no answer, and with fifty-five established
sessions the fifty-first newcomer's handshake failed.

### The fix

`ManagerDakeMixin._make_room_for_handshake` (client/otrv4plus_manager_dake.py),
run just before a new responder handshake starts: only answered handshakes
still waiting for their DAKE3 count (`_answering_dake1`; the responder's
session stays PLAINTEXT until DAKE3, so its state cannot say); one that has
waited longer than the DAKE timeout (120 s) gives way, and if
`MAX_PENDING_HANDSHAKES` (32) are still waiting the oldest does. Giving way
zeroizes the handshake and removes its session, which was never established
(it holds no keys anyone is owed, and the apps keep their own outboxes).
Established sessions never count, so a contact list of any length leaves
room for one more. When each was answered is kept beside it (`_answered_at`)
and cleared wherever the handshake is: a verified DAKE3, a reset,
`end_session`, wipe and sign-out.

### Regression gate

`tests/test_j1_handshake_slots.py`: after sixty abandoned handshakes a real
contact's DAKE1 is answered; fifty-five established sessions do not stop a
fifty-sixth handshake; a flood leaves exactly 32 waiting, the newest kept and
the oldest gone, with no session left behind for those; ten stale handshakes
are forgotten once the timeout has passed; a genuine handshake completes and
leaves nothing waiting. Checked by mutation: without the eviction, without
the expiry, and (before the fix) with the old cap, a test fails. The 840
handshake, session, manager and SMP tests pass.

### Residual

- A sustained flood (more than 32 new handshakes within one round trip of a
  real one) can still make a newcomer's handshake give way before its DAKE3;
  the attacker must keep sending, from fresh addresses, for as long as it
  wants the effect, instead of 50 messages once. A contact whose key is
  pinned is not told apart: any peer that finishes one handshake is pinned.
- Established sessions are not capped: each costs its sender a whole
  handshake, and a crowd of them is a spam problem the user sees.

## J2 — One stranger's messages could stop the app from starting

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12).
Android and desktop (the shared chat code). Not yet tested on devices.**

### What was wrong

A message from anybody, contact or not, was kept: up to 500 per
conversation, each as large as the transport accepts (64 Ki characters), and
anybody could start a conversation, from as many addresses as they liked.
`PersistentMessageStore` rewrites a conversation whole on every message and
reads every conversation back at sign-in. Measured on the JVM with the
shipped store code and a phone-sized heap (256 MB), messages of 64 Ki
characters from ONE sender:

| messages | before | after |
|---|---|---|
| 200 | stored; restart loads them | stored; restart loads the newest 15 |
| 300 | stored; **restart runs out of memory** | stored; restart loads the newest 15 |
| 368 | **out of memory as they arrive** | stored; restart loads the newest 15 |
| 500 | (never reached) | stored in 4.0 s, heap 43 MB; restart loads the newest 15 |

(The "after" column is the store's own bound alone, as for a contact; from a
stranger only the first 64 Ki characters are kept at all.)

Out of memory at restart is out of memory at EVERY restart: the app could
not start again until its data was cleared, which also deletes its keys. Each
message also cost a rewrite of the whole conversation (over 200 ms each on
this machine at 300 messages, more on a phone), and the number of
conversations had no bound at all.

### The fix

* `InMemoryMessageStore` (and so `PersistentMessageStore`, which keeps its
  history there) holds at most `MAX_CONVERSATION_CHARS` (1 Mi) characters
  per conversation, counting every stored field, oldest going first: the
  rule the 500-message count already had. Edits are counted too. One
  conversation's sender can push out only that conversation's history;
  ordinary chat never reaches it (500 messages of 2 Ki characters each).
* `ChatState.receive` keeps a message from somebody the user has not chosen
  -- not on the roster, not saved, not a room, never written to here -- only
  while their conversation holds fewer than 100 messages and at most 64 Ki
  characters, and starts a new one only while fewer than 64 such
  conversations exist. Past that the message is not kept and the banner says
  so once; nothing already kept is removed. Saving them, adding them or
  replying lifts the limit.

### Regression gate

`android/app/src/test/java/org/otrv4plus/android/chat/StrangerLimitsTest.kt`
(14 tests): the message, character and conversation limits; a largest-size
message still arrives; nothing kept is removed; one banner; contacts are not
limited; replying, adding and saving lift it; the store's bound, edits
included, touches no other conversation; a flood of the largest messages
leaves history that loads again. Mutation-checked: without the stranger
limits 9 fail, without the store's bound 3. The 511 other chat tests pass.

### Follow-up (2026-12-30, the same evening)

A roster entry counts as somebody the user chose only with a relationship:
our request pending, "to", "from" or "both" -- as J7 and J8 decide it. An
entry with none, which no compliant server shows for a request nobody
answered (RFC 6121) but a careless one might, no longer lifts the stranger
limits; saving or writing to them still does.
`StrangerLimitsTest.kt`: a "none" entry is limited, a pending one is not
(the old rule fails the first).

### Residual

* A contact can still make the app rewrite up to 1 Mi characters per
  message they send: bounded, and the user chose them.
* A conversation stored before this change is read back whole once, before
  the bound trims it; only one already past the old crash size cannot load.
* A stranger who completes a handshake and ends it adds one note to a
  conversation (`keysPublished`); that path deletes history by design and
  is left as it is.

## J3 — Anybody could make the app fetch and decode pictures

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12).
Android and desktop (the engine host's transport). Not yet tested on
devices.**

### What was wrong

`AvatarMixin._on_avatar_metadata` acted on every avatar notice (XEP-0084
metadata). A contact's notices reach us because the user subscribed to that
contact; anybody else can put the same notice in a message of their own, and
it was taken all the same:

* each notice from a new address was a fetch through the server (an IQ to
  wherever the sender says, and a background task waiting for the answer)
  and, when answered, a PNG decoded in pure Python;
* each address added an entry to the table of avatars wanted, which only a
  successful fetch emptied -- a sender who never answers leaves every entry
  there, and fresh addresses cost nothing;
* up to 512 decoded pictures (256 x 256 RGBA, 256 KB each) were kept, so a
  crowd of strangers could hold over 100 MB of the phone's memory;
* a stranger could show any face beside their name in the conversation
  list.

### The fix

A notice is acted on only if it comes from this account or from somebody the
user asked to see: our subscription request pending, or granted ("to",
"both") -- the same test P4 uses (`_asked_to_see`), which reads the roster
without adding anyone to it. Anything else is dropped before it is looked
at further.

### Regression gate

`tests/test_j3_avatars_only_from_contacts.py` (8 tests): a stranger's notice
fetches nothing and leaves nothing behind; checking does not put the
stranger on the roster; a contact we see ("to", "both") or asked to see
(pending) is fetched; somebody who only sees us ("from") is not; our own
account is; 2000 notices from fresh addresses fetch nothing and leave the
table empty. Mutation-checked: without the gate 3 fail. The older transport
tests in `tests/test_avatar_safety.py` now announce from a contact. The 774
avatar, transport, presence and bridge tests pass.

## J4 — The terminal client told any stranger when the user was online

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12).
Terminal XMPP client only: the Android app and the desktop already answered
receipts only to contacts with a presence subscription from us
(`android_bridge/sync.py`).**

### What was wrong

The terminal client never approves a presence subscription by itself
(`auto_authorize` and `auto_subscribe` are False), so a stranger cannot see
when the user is online. (So it was thought: J11 found that False makes
slixmpp refuse at once, from the full address, which told them just that.) But it registered XEP-0184 with `{"auto": True}`, a
key the plugin does not have: slixmpp's `auto_ack` stayed on, and it answers a
receipt request from ANYONE. A stranger who sent a body-less message asking
for a receipt got an answer from the full JID whenever the client was
online -- presence, its timing and the resource, which then answers
XEP-0199 pings and XEP-0030 queries addressed to it. Reproduced through the
client's own stanza handlers: a receipt went to a sender not on the roster.

### The fix

`auto_ack` is off, and `_answer_receipt_request` (registered for
`message/request_receipt`) answers only somebody who may see our presence
already -- roster subscription "from" or "both", read with `has_jid` first so
the check never adds anyone to the roster -- and, as slixmpp did, only for
normal, chat and headline messages and never for a receipt. Receipts are
still not requested (`auto_request` was never on either; now it says so).

### Regression gate

`tests/test_j4_receipts_only_to_presence_subscribers.py` (6 tests, through
the stream's handler table): slixmpp does not answer by itself; a stranger
gets none and is not put on the roster; "from" and "both" get exactly one;
"to" gets none; a groupchat message, a receipt and a room's private message
get none. Against the old client 4 fail; with a gate that answers any roster
entry 1 fails. 762 terminal-client, presence and docs tests pass.

## J5 — The terminal client kept every subscription request

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12).
Terminal XMPP client only: the apps have had this limit since P5.**

### What was wrong

`PresenceMixin._on_subscribe` stored every subscription request in
`_pending_subscriptions` and printed two lines for it. Anybody can send these,
from as many addresses as they like, and a server re-sends pending ones at
every sign-in: a flood grew the table without end and buried the terminal
under prompts. The command hint also printed the address unsanitised.

### The fix

One entry and one notice per address (a repeat replaces the stored stanza
and says nothing). Past `PENDING_SUBSCRIPTION_LIMIT` (64, the apps'
`SUBSCRIPTION_REPORT_LIMIT`) addresses a request is left pending on the
server and one line says so, once, until an answer makes room. Both printed
lines are sanitised.

### Regression gate

`tests/test_j5_terminal_subscription_flood.py` (4 tests): the limit equals
the apps'; 1000 requests leave 64 held and 129 lines; fifty repeats from one
address print once; answering one makes room, and the note comes once per
fill. Against the old handler 3 fail. 526 terminal-client and subscription
tests pass.

## J6 — Anybody could take a member's place in a secure group with one tap

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12). The
shared group code (`android_bridge/groups.py`): Android, desktop and the
terminal client. Not yet tested on devices.**

### What was wrong

An invitation to a secure group we already hold is a re-invite: "invited
back", for a member whose copy fell behind, and accepting it REPLACES our
copy of the group with the inviter's (`_on_welcome`, `inv.rejoin`).
`_on_invite` accepted a re-invite from anybody with an OTRv4+ session with
us -- and anybody can start one (see J1) -- without asking whether they were
in the group. The Welcome's binding check only proves the new group holds
the inviter's own key, which it always does when the inviter made it.

Reproduced with the project's secure-group test world: Alice and Bob in a
group; Mallory, in neither the group nor Bob's contacts, creates her own
group under the room's name and invites Bob; Bob is shown "invited back"
and accepts; his copy is now Mallory's two-member group, and the next thing
he writes ("the plan is at noon") is read by Mallory and not by Alice. An
SMP-verified session did not stop it either: being somebody the user
verified is not being in the group.

### The fix

`_on_invite` refuses a re-invite unless the inviter is a member of our copy
of the group (`_has_member`), with `GroupChanged(change="refused",
detail="reinvite_from_non_member")`; nothing is offered to accept and our
copy is untouched. A member's re-invite -- what the feature is for -- works
as before. An invitation to a group we do not hold is unchanged: it names
the inviter, and joining is the user's choice as always.

### Regression gate

`tests/test_j6_reinvite_only_from_a_member.py` (4 tests, end to end): a
non-member's re-invite is refused with nothing to accept; after it, what
the member writes reaches the group and not the stranger, even if they try
to accept; a verified stranger is refused too; a member whose copy fell
behind is still invited back. Against the old code 3 fail. The 1160 group,
MLS, room and invite tests pass.

### Residual

A member of the group can still invite us back into a copy of their own;
they can already read what the group says, and the change is shown.

## J7 — A stranger could learn when the user was online, from a handshake

**Status: RESOLVED (found 2026-12-30 in maintenance round 12, fixed the same
evening). Android, desktop and the terminal XMPP client; IRC unchanged (on
IRC who is online is public). Not yet tested on devices.**

### What was wrong

P4 made presence something the user grants, and J4 and `android_bridge/sync.py`
answer receipts, read markers and typing notices only to somebody who sees
our presence already. But every client answered a DAKE1 by itself, from its
full JID (`_handle_dake1`): anybody could send one, and the DAKE2 that came
back said the account was online now, from which resource -- five times a
minute per address, from as many addresses as they liked. The terminal
client also started a recovery handshake (a DAKE1) for anybody who sent it a
frame of junk it could not decrypt (`_recover_if_orphaned`).

### The fix

* The engine asks the app before answering (`dake1_gate`,
  `ManagerDakeMixin._may_answer_dake1`): a DAKE1 is answered at once from
  anybody we hold a session with -- we wrote to them, answered them before,
  or it is their re-key -- and otherwise only if the gate says so. Anybody
  else gets nothing back and no session is made; the app is told
  (`on_handshake_request`) at most once per peer in ten minutes, for at most
  64 peers at a time. A gate that fails answers nobody. Without a gate (IRC,
  tests) everybody is answered, as before.
* Android and desktop: the gate is `XmppTransport.sees_our_presence` --
  roster "from" or "both", read without adding anyone. A held DAKE1 becomes
  `HandshakeRequested`, and the chat puts one line in that person's
  conversation ("Wants to start an encrypted chat. It starts when you
  reply."), within the stranger limits (J2); the device alerts ("Encrypted
  chat requested", the kind only) only when that line was kept
  (`ChatState.attentionFor`). Replying starts our handshake (the outbox),
  and theirs then completes.
* Terminal client: the same gate (`_may_see_our_presence`, J4's), a line
  that says how to start it (`/otr <address>`), and a recovery handshake
  only for somebody we hold a session with or who sees our presence.

### Regression gate

`tests/test_j7_handshake_from_strangers.py` (14 tests): a stranger's DAKE1
gets nothing back, makes no session and is told once; a contact who sees
our presence is answered at once; no gate answers everybody; a failing gate
nobody; one notice per window and at most 64 at a time, again after the
window; writing to them starts a handshake that completes on both sides; a
session we hold is answered whatever the gate says; the bridge holds a
stranger's and says so, answers a contact, and a transport that cannot say
answers everybody; `sees_our_presence` answers for each relationship and
adds nobody; the terminal client, through its real engine setup, holds a
stranger's handshake with the /otr hint, answers a contact, and starts no
recovery handshake for a stranger's junk. Without the engine's gate 4
fail; without the terminal's wiring or its recovery gate, 1 each.
`HandshakeRequestTest.kt` (5): one line, one alert; asking again adds
nothing; past the stranger limits nothing is kept or alerted (an alert that
ignored the line fails 3); the event alone never alerts. The 535 chat tests
and the full suite pass.

### Residual

* A first chat with somebody who is not a contact now waits for the user to
  reply; their client shows its message as waiting until then.
* A contact we see but who does not see us ("to") is treated like a
  stranger until the user writes to them.

## J8 — A flood of typing notices could push a message out before it was read

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12).
Android and desktop. Not yet tested on devices.**

### What was wrong

Events cross from the engine to the app through `EventQueue`, which held 512
and, when full, let the OLDEST go. In the background Android drains it every
2 s (`DrainPace.BACKGROUND_MS`). Anybody can send the stanzas behind most
events -- a typing notice, a receipt or a read marker needs no body, no
session and nobody's consent -- from any number of addresses, as fast as
their server lets them. A few hundred a second (about 35 KB/s) filled the
queue between two drains, and what went first was whatever came before the
flood: a contact's message, already decrypted, its OTR keys already gone --
lost for good, shown only as a gap. The same flood also grew two tables
without end in the shared chat code: a typing state per address, kept until
that address sent a message, and (through the J2 check) a "conversation
read" mark per address in `PersistentMessageStore`.

### The fix

* `EventQueue` ranks what it holds and, when full, lets go the oldest event
  of the LOWEST rank: typing, delivered and read states first (rank 0, at
  most 64 held at all, and losing one is no gap), then anything about
  somebody the user never chose (rank 1), and only then the oldest of the
  rest. A new event below everything queued is the one refused. "Chose" is
  `XmppTransport.knows`: this account, a room we are in, or a roster
  relationship ("to", "from", "both", or our request pending), read without
  adding anyone to the roster; with no transport, or an error, everybody
  counts as chosen, so nothing is made cheaper by mistake.
* `ChatState` keeps a typing state only for a contact or a conversation
  here, at most 256, the stalest going first; and the J2 check decides that
  an address with no conversation is a stranger without reading anything
  for it.

### Regression gate

`tests/test_j8_event_queue_under_flood.py` (10 tests): 10 000 typing
notices from 700 addresses leave a contact's message in place, with at most
64 states held and no gap counted; receipts and read markers likewise; 2000
messages from strangers leave the contact's (and count the strangers' as
lost); a stranger's event is refused rather than a contact's evicted; equal
ranks still lose the oldest; with nobody to ask, or a failing check, it is
the old FIFO; nothing of the rank reaches Kotlin; the controller asks the
live transport; `knows` answers for each relationship and adds nobody.
Giving every event one rank fails 4. `TypingAndStrangersTest.kt` (5 tests):
contacts and conversations show typing, others do not, at most 256 are
kept (unbounded fails 2), and 500 refused strangers cost the store no reads
(the old check read 500). 2272 bridge, transport and app tests and the 530
chat tests pass.

### Residual

Messages from strangers still pass through the queue before J2 decides; a
flood of them can still push out OTHER strangers' events (a stranger's
event is a stranger's to lose) and, past 512 between two drains, is counted
as a gap. Contacts' events are not touched by it.

## M1 — A developer script ran whatever compiler it found in /tmp

**Status: RESOLVED (found and fixed 2026-12-30, the CI and supply-chain
audit). Developer tooling only: nothing ships or runs in CI from it.**

### What was wrong

`android/verify-security-layer.sh` downloads a Kotlin compiler and the test
libraries from Maven Central and RUNS them, to test the app-lock code without
the Android SDK. It kept them in `${TMPDIR:-/tmp}/otrv4plus-kotlin` and
used any file already there, unchecked. On a machine shared with another
account, that account could create the directory first and leave a
`kotlin-compiler.jar` of its own in it, which the script then ran as the
developer. Nothing checked even a fresh download.

### The fix

The cache is the user's own (`${XDG_CACHE_HOME:-$HOME/.cache}/otrv4plus-kotlin`,
made with `umask 077` and `chmod 700`), and the script refuses one that
belongs to somebody else or that others can still write. Every jar is
checked against a pinned SHA-256 before anything uses it, a fresh download
or not; a mismatch is removed and the script stops. The nine SHA-256s were
taken on 2026-12-30 from downloads that matched Maven Central's published
SHA-1 and MD5; the five also in a Gradle cache here matched those copies
byte for byte. Downloads are HTTPS only. The script had also stopped
working (two sources it compiled now use Android APIs); it compiles only
the plain-Kotlin part again, and runs end to end: all nine pins checked, 43
tests pass.

### Regression gate

`tests/test_m1_security_layer_script_pins_its_jars.py` (4 tests, two of them
running the real script with a stand-in `curl` and `java`): every jar on a
classpath is pinned; the default cache is the user's own; a planted jar is
refused, removed, and nothing is downloaded or run; a cache others could
write is made private. All four fail on the old script.

## M2 — The release signing key was given to builds of any branch

**Status: RESOLVED (found and fixed 2026-12-30, the CI and supply-chain
audit). No key is configured yet (the APKs are debug-signed), so nothing
was exposed; this protects the key the owner may add.**

### What was wrong

`android.yml`'s release-APK job passed the release keystore and its three
passwords (repository secrets) to every run that built it: a push to any
`claude/**` branch, which the workflow also builds, and a pull request
from a branch of this repository. Those runs execute that branch's Gradle
scripts, which could read the decoded keystore and the passwords -- the
key that would sign every release, which no later fix could take back. The
release job also still published from an old session branch besides main
and dev, so a push there would have replaced the APK the owner is testing.

### The fix

Each secret is passed only when the run's ref is main or dev
(`(github.ref == 'refs/heads/main' || github.ref == 'refs/heads/dev') &&
secrets.X || ''`); a pull request's ref is `refs/pull/...`, so it never
gets one, and every other build is debug-signed, as it is without the
secrets. The release job runs only for main and dev; a manual dispatch on
dev still publishes.

### Regression gate

`tests/test_m2_release_only_from_main_and_dev.py`: the release job's
condition is main or dev only and the old branch is gone; each of the four
secrets in the workflow is behind that guard. Both fail on the old
workflow. The 329 tests that read `android.yml` pass.

### Residual

A GitHub environment with required reviewers for the signing secrets would
also stop a push to dev by anybody with write access from using the key
unseen; that is a repository setting, the owner's to make.

## M3 — The Qubes fetcher trusted the servers it downloaded from

**Status: RESOLVED (found and fixed 2026-12-30, the CI and supply-chain
audit). The Qubes desktop build only.**

### What was wrong

`qubes/packaging/fetch-sources.sh` fetched the Rust signing key from the
same server as the Rust toolchain and accepted a signature by whatever key
that was; it printed a short key ID for a person to compare, and went on
regardless. It fetched Gradle's SHA-256 from the same server as Gradle,
which only shows the download was not cut short. Whoever could serve a
different toolchain or Gradle from those hosts could serve a matching key
or checksum with it -- and that toolchain builds the desktop app.

### The fix

The Rust release key is pinned by its whole fingerprint,
`108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE` (as the Rust project publishes
it), and the toolchain must carry a valid signature by exactly that key
(`gpg --status-fd` `VALIDSIG`, primary-key fingerprint). Gradle 8.14.3's
SHA-256 is pinned in the script, read by `gradle-wrapper.yml`'s `candidate`
input (run 52829738403), the CI read the rules ask for when this session
cannot reach a host.

### Regression gate

`tests/test_m3_qubes_fetcher_trust_anchors.py`: the full fingerprint is
pinned and the signature check names it (no short key ID); Gradle's
SHA-256 is pinned and no checksum is fetched from the server. Checked by
hand against a real signature: Rust's signed release manifest
(`channel-rust-stable.toml`) passes the new check, and a tampered copy is
refused.

## J9 — A message rebuilt from fragments got past the size limit

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 12).
Android, desktop and the terminal XMPP client. Not yet tested on devices.**

### What was wrong

The transports drop a stanza body over `MAX_DIRECT_BODY` (64 Ki characters),
but they checked each fragment, not what the fragments rebuilt. Reproduced
through the Android transport: a stranger's 2 MB of plain text, sent as 350
fragments of at most 6025 characters, was rebuilt and handed to the engine
whole -- and a set may hold 4096 fragments, about 24 MB. Not being an OTR
frame, it went on as a plaintext message (the terminal client would have
printed it). Decrypted messages had no cap at all, and the chat store kept
the newest message "however large", so one such message could make a
conversation too big to write or load again -- the failure J2 fixed for
many messages, by one.

### The fix

* Both transports drop a payload rebuilt from fragments unless it is an
  OTR frame (`?OTRv4 `): both clients fragment nothing else.
* The bridge shows no received message over `OtrApp.MAX_RECEIVED_CHARS`
  (256 Ki characters, four times the plaintext cap and a quarter of what a
  conversation keeps); the screen says one was not kept (`message_too_large`).
  A correction (edit) is held to the same cap: it is a message's new text,
  and it reached the screen before the check (found the same evening).
* The chat store refuses one message, or one edit, heavier than a whole
  conversation may hold, instead of keeping it as the newest.

### Regression gate

`tests/test_j9_rebuilt_messages_are_bounded.py` (6 tests): 2 MB of non-frame
fragments are dropped; a 200 K OTR frame rebuilt from fragments still
arrives; a message over the cap is not shown and says so, one at the cap is
shown; the screen has words for it; the terminal client drops a rebuilt
non-frame; an edit over the cap is not applied, a short one is. With each
layer's check removed, its test fails.
`StrangerLimitsTest.kt`: one message or edit heavier than the conversation
budget is refused. 1208 fragment, transport, bridge and terminal tests and
the 538 chat tests pass.

### Follow-up: what a message at the cap costs to draw (bounded 2026-12-31)

The conversation screen drew a message's whole body in one `Text`
(`ConversationScreen.kt`, and the desktop's `ConversationPane.kt`), so one
at the cap -- 256 Ki characters from a contact, 64 Ki from a stranger (J2)
-- was laid out on the UI thread when it scrolled into view. Text built to
be costly to lay out (stacked combining marks, alternating directions: the
class of WhatsApp's "black dot") could stall that thread long enough for
Android to report the app as not responding, at every opening of the
conversation. It could not be measured here (no Android runtime, no Skia
native library), so the remedy chosen in advance was taken without
waiting: a body longer than `LongMessage.PREVIEW_CHARS` (4,000) is drawn as
its first 4,000 characters, cut where no surrogate pair is split, with a
"Show all (N characters)" button that draws the rest when the user asks
(both apps; the chat list's preview was already 120). What arrives unasked
is bounded; "Show all" is the user's choice. `LongMessageTest` (5, shared,
run here with the local Kotlin harness); the desktop compiles here with
it. To check on a device: a message of 64 Ki combining marks opens as a
preview at once; "Show all" draws it, however long that takes.

## I4 — The IRC client kept a fragment buffer for every nick that sent one

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 13).
The terminal IRC client only.**

### What was wrong

`_dispatch_otr_fragment` made one reassembly buffer per sender nick and
kept it until the client reconnected. On IRC anybody can send, and one
connection can cycle through nicks: each nick that sent a single fragment
was one more entry, for as long as the client stayed up. (Each buffer is
itself bounded; the table of them was not.)

### The fix

At most `MAX_FRAGMENT_SENDERS` (256) buffers. When a new sender would pass
it, buffers with nothing pending go first, then the oldest made; a sender
mid-way through a frame keeps theirs while idle ones are dropped.

### Regression gate

`tests/test_i4_irc_fragment_buffers_bounded.py`: a thousand nicks leave at
most 256 buffers and the newest keeps its own; idle buffers go before one
still rebuilding a frame. Without the bound the first fails. The IRC and
fragment tests pass.

### Residual

On IRC any nick can also complete a handshake (the IRC client answers every
DAKE1, J7), so established sessions and their tabs grow with the number of
nicks that bother; each costs the sender a whole handshake. Evicting idle
sessions would change when session keys are destroyed, which the owner's
rules leave to the owner; it stays open.

## J10 — Presence from anybody was answered from our full address

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 13).
Both clients: the apps' engine (android_bridge, which the desktop runs too)
and the terminal XMPP client.**

### What was wrong

Anybody can send presence to an address: a directed presence needs no
subscription, and nor does a subscription request. From a stranger:

1. slixmpp's own XEP-0115 handler, in both clients, asked the sender's FULL
   address what it supports (disco#info) whenever the presence carried
   capabilities with a version string it had not seen -- and the sender
   picks a new one each time. That IQ goes from OUR full address: the
   stranger learned that the user was online, when, and which resource to
   send pings and disco queries to -- what P4 keeps from them, and what J4
   and J7 closed for receipts and handshakes. The apps' own capability book
   (`_track_caps`) asked again, and kept an entry per address and resource.
2. The terminal client printed a "[presence]" line for them, took their caps
   node as proof that they speak OTRv4+, and -- when their address sorted
   after ours -- started an OTR handshake with them (`_presence_ready`):
   another message from our full address, and a session that let them past
   J7.

Both clients also sent their first presence before asking for the roster.
The server delivers contacts' presence and offline messages once it has our
presence, so these could be read before the roster said who anybody was;
with checks that ask the roster (J4's receipts, J7's handshakes, and now
J10), a contact could be taken for a stranger at sign-in.

### The fix

- An available presence counts only from this account or somebody the user
  asked to see: roster "to" or "both", or our request pending; in the
  terminal client also the peer it was started for. `XmppTransport.
  _presence_wanted` and `OTRv4PlusXMPP._asked_to_see`, which never add
  anybody to the roster. "Gone" presence is still read: it only removes.
- slixmpp's "Entity Capabilities" handler is replaced, in both clients, by
  one that hands on only those presences (`XmppTransport._gate_caps`,
  `OTRv4PlusXMPP._caps_if_asked`). Neither client used slixmpp's caps cache
  for anything else.
- Both clients request the roster BEFORE their first presence (RFC 6121
  2.2), without waiting for it. The server handles a client's stanzas in
  order (RFC 6120 10.1) and answers a roster get at once, so the reply is
  on the wire ahead of any contact's presence or offline message, and
  slixmpp applies it before it reads the next stanza. The first presence
  waits for no round trip.

### Regression gate

`tests/test_j10_presence_only_from_people_we_asked_to_see.py` (12). The
terminal client, driven through slixmpp's own dispatch (`recv_stanza`): a
stranger's presence with caps asks, starts and prints nothing; a contact's
works as before (slixmpp still asks, OTR still starts); our pending request
counts, "from" alone does not, the peer the client was started for does;
the roster is requested before the first presence. The apps: a stranger is
not queried, reported or kept, and the check puts nobody on the roster; a
contact is tracked; "gone" is read from anybody; on a real slixmpp client
the caps handler is replaced, a stranger's caps reach no query and a
contact's do; the gate is wired at connect. `tests/
test_android_presence_and_keepalive.py`: the roster is requested before the
first presence, and a refused roster still lets presence go out. Each part
of the fix, undone, fails at least one of these. Fixtures whose presence
came from somebody not on the roster now make them a contact.

### Residual

- slixmpp itself still files any presence sender into its in-memory roster,
  with no subscription, before our handler runs; each entry costs the
  sender a real address, and the list goes at sign-out. A room the user has
  joined is the exception: its service can invent occupant names without
  any account, and each stays in slixmpp's list of the room's occupants
  until it leaves or the user leaves the room or signs out (the roster stops
  filing a joined room's presences after the first: the MUC plugin marks the
  room `ignore_updates`). Bounding that means changing slixmpp's own tables;
  the user's remedy is to leave a room that does it.
- A server that refuses the roster leaves the clients with nobody to count:
  presence is then ignored from everybody -- the safe direction -- until a
  roster arrives.

## J11 — The terminal client refused a stranger's subscription request at once, from its full address

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 13).
The terminal XMPP client only; the apps were not affected.**

### What was wrong

The client set slixmpp's `auto_authorize = False`, meaning "never approve a
subscription by itself" -- its own header comment says requests queue for
`/accept` or `/deny`. In slixmpp False means REFUSE AT ONCE
(`RosterItem.unauthorize`): "unsubscribed", and then a directed
"unavailable" presence, which goes from our FULL address. Anybody could send
one subscription request and learn that the user was online -- or, if the
user was offline, the moment they signed in, when the server delivered the
stored request -- and which resource to send pings and disco queries to:
what P4, J4, J7 and J10 keep from them. The apps hand requests to the user
(`None`, SubscriptionPolicy.ASK), which slixmpp leaves alone; a probe of the
apps' transport on a real slixmpp client answered none of the same stanzas.

The client also answered an approval it had never asked for
(`_on_subscribed`) with our presence, from our full address. A server
should drop such an approval (RFC 6121 3.1.5); a hostile or broken one need
not.

### The fix

`auto_authorize = None`: slixmpp answers nothing, and the request waits in
`_pending_subscriptions` (J5's 64 at most) for `/accept` -- which approves
and asks back, as before -- or `/deny`, which sends the refusal and nothing
else. `_on_subscribed` answers only an approval of our own request: one the
roster shows as pending, or as "to" once the server's push has come (either
order works; slixmpp itself changes no roster state for an approval).

### Regression gate

`tests/test_j11_terminal_never_answers_subscriptions_itself.py` (7), through
slixmpp's own dispatch with everything the client sends captured: slixmpp
is told to leave requests alone; a stranger's request gets no answer and is
queued for the user; `/deny` sends only "unsubscribed"; `/accept` sends
"subscribed", "subscribe" and our presence; an approval we never asked for
gets nothing; an approval of our own request gets our presence, whether it
comes before or after the roster push. With False back, four fail; without
the approval check, one.

### How it was found

By probing both clients' real slixmpp stacks with a stranger's stanzas --
subscription presences, malformed MUC, pubsub, forms, receipts, markers,
carbons and archive results, OTR frames and fragments -- and capturing
everything sent back. slixmpp's own parsing raised on none of them (which
would have sent its "got into trouble" error from our full address); the
apps answered none.

## J12 — A bug in any handler would have answered a stranger from our full address

**Status: RESOLVED (hardened 2026-12-30, maintenance round 13). Both
clients.**

### What was wrong

When a stanza handler raises, slixmpp answers the stanza by itself with an
error ("Slixmpp got into trouble.", `RootStanza.exception`) -- back to the
sender, from our full address. From a stranger, one stanza that tripped any
bug in any handler, ours or a plugin's, would have told them that the user
was online and which resource to probe: what P4, J4, J7, J10 and J11 keep
from them. In a room, an error sent back to a groupchat message is also
something room services may remove the sender for. The J11 probes found no
stanza that made slixmpp's own handlers raise, but every handler added
later would have carried the same consequence.

### The fix

Both clients install an outgoing filter (`_no_error_replies`, in
client/otrv4plus_xmpp.py and android_bridge/transport.py) that withholds any
message or presence of type "error". Neither client sends one on purpose.
IQ errors still go: an IQ must be answered, and reaches us only at our full
address. The filter is an 'out' one, so it runs before XEP-0198 counts what
is sent ('out_sync'), and a withheld error never skews stream management.
The apps trace each one withheld (no address).

### Regression gate

`tests/test_j12_no_error_replies_to_messages_or_presence.py` (6), through
slixmpp's own send path (session started, `run_filters` running, what
reaches `send_raw` captured), for each client: a handler that raises sends
a stranger's message or presence nothing back; an unknown IQ is still
answered with an error; what the client sends itself still goes. Without
the filters the first fails for both.

## I5 — The terminal client's --debug transcript was readable by other users of the machine

**Status: RESOLVED (found and fixed 2026-12-30, maintenance round 13). The
terminal XMPP client, with --debug only.**

### What was wrong

`--debug` writes a transcript of what the terminal shows to
`~/.otrv4plus/logs/session-<time>.log` (or `--log-file`). Message bodies are
redacted (INV-03: "<message body redacted: N chars>"), but who the user
talked to and when, presence, and the identity, trust, I2P and XMPP
diagnostics are written as shown. It is kept for the whole session (and after it with
`--keep-log`, or a crash). It was opened with the umask's modes: under the
usual 022 the file was 0644, and `os.makedirs` made the `logs` directory,
and `~/.otrv4plus` itself when it was new, 0755. On a machine where other
users can enter the home directory -- the default on Debian -- any of them
could read it while the session ran. (The engine's own data directories
are made 0700; this one was created separately.)

### The fix

The default `logs` directory is created 0700, and set to 0700 if it
already exists. The transcript is opened 0600 and, if it already existed,
set to 0600. A directory chosen with `--log-file` is left as it is.

### Regression gate

`tests/test_i5_session_log_is_private.py` (3), under umask 022 and a
scratch home: the default transcript is 0600 in a 0700 directory; an
existing 0755 `logs` directory is closed; a chosen, existing 0644 file is
made 0600 and appended to, its directory untouched. All three fail with
the old opener.

## I6 — Without android_bridge, the terminal client connected with neither stream guard

**Status: RESOLVED (hardened 2026-12-31, maintenance round 13). The
terminal XMPP client.**

### What was wrong

The client takes its two stream guards from android_bridge: a DTD or an
endless stanza refused before the XML parser reads it
(`android_bridge/xmlguard.py`), and SCRAM that insists on the server's proof
(`sasl_hardening.py`). When that package could not be imported, it fell back
silently to neither, and connected. Every layout the docs describe ships
android_bridge -- a clone (client/otrv4plus_repo.py puts the root on the
path), the APK and the Qubes package -- so this was reachable only from a
copy of client/ on its own; but it failed open, without a word.

### The fix

The import fallback stays, so a module that only borrows helpers from the
client still imports; `main()` now refuses to connect without the guards,
before it asks for a password, and says why.

### Regression gate

`tests/test_i6_terminal_refuses_to_connect_unguarded.py` (2): in this
layout both guards are in place (`GuardedStream` is in the client's MRO);
without them, `main()` exits naming android_bridge and never prompts for the
password. Without the check the second fails.

## M4 — The terminal clients' Python modules were installed unpinned

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 13).
Rust/build.sh (the terminal clients, and the desktop installer, which runs
it) and the Termux set-up (client/otrv4plus_termux.py). The APK and the
Qubes package already installed from hashed locks and were not affected.**

### What was wrong

`build.sh` pinned PySocks and slixmpp by version and left slixmpp's own
dependencies -- aiodns, pycares, cffi, pycparser, pyasn1, pyasn1-modules
-- to resolve to whatever PyPI held that day: a new release of any of them,
or of anything they come to depend on, was installed the next time anybody
built, with nothing to compare it against. The Termux set-up was looser
still: `pip install slixmpp aiodns cryptography opuslib pysocks`, no
versions at all, into Termux's system Python -- so a phone set up after
2026-11-28 got slixmpp 1.18.0 rather than the 1.17.0 the client is tested
with (J10 and J12 depend on 1.17's handler names and filters), and
`cryptography`, which nothing imports. And neither checked hashes, so a
file added to one of those releases later could have been installed in
place of the one the project was built with.

### The fix

Two locks in client/: `requirements-terminal.txt` (PySocks, slixmpp and
slixmpp's whole dependency closure) and `requirements-voice.txt` (opuslib,
apart because the clients still chat without it). Every version is at least
two weeks old and agrees with the APK's and the Qubes package's where they
share one; every file PyPI publishes for each version is listed by its
SHA-256, so any platform and Python finds the file it uses. `build.sh` and
the Termux set-up install only with `pip --require-hashes -r` these files,
and reinstall a module that is importable but at another version (on Termux
the virtualenv also sees the system's packages). The Termux set-up no
longer installs `cryptography`, and its bootstrap version is 6, so a phone
set up earlier runs it once more and moves to the locked versions.

### Regression gate

`tests/test_m4_terminal_installs_are_locked.py` (8): every lock entry is
pinned and hashed; the chat lock holds its whole dependency closure (read
from the installed packages' metadata); `build.sh` installs the modules
only from the locks and reinstalls one at another version; the Termux
set-up installs only from the locks, one pip run per lock, counts another
version as missing, no longer installs `cryptography`, and runs once more on
phones set up before. `tests/test_python_pins_agree.py` reads both locks:
their versions agree with every other pin, and every hash the APK's and the
Qubes locks pin is among theirs. Undoing each part fails one of these. By
hand: the chat lock installed with --require-hashes into a fresh venv
(Python 3.12, x86-64; `pip check` clean), and a venv holding slixmpp 1.18.0
went to 1.17.0 through build.sh's own check. CI's terminal job builds it on
a clean Termux and Ubuntu.

### Residual

pip does not hash-check the build dependencies it fetches into an isolated
build environment: on Termux, where cffi, pycares and opuslib are built from
source, setuptools and the like come unhashed (the APK's
tools/fetch-apk-python.sh avoids this with --no-build-isolation and hashed
build dependencies). maturin is still installed by version, not by hash.

## M5 — build.sh fetched maturin, which builds the key-holding module, by version only

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 13).
Rust/build.sh: the terminal clients, the desktop installer, and Termux.**

### What was wrong

maturin compiles the Rust core into the Python module that holds the
user's keys. `build.sh` fetched it as `pip install maturin==1.13.3` on Linux
and `pip wheel maturin==1.13.3` (built from the sdist) on Termux: by
version, never by hash. PyPI does not let a file be replaced, but it does
let a new one be added to an existing release -- a wheel for another
platform -- and pip takes the best match it finds; nothing compared what was
downloaded with what the project was built and tested with. (Cargo does
check the crates maturin itself is built from, against maturin's own
Cargo.lock.) M4's residual named it; it is fixed here.

### The fix

`Rust/requirements-maturin.txt` lists every file PyPI publishes for
maturin 1.13.3 by SHA-256, and both paths read it with `--require-hashes`:
`pip install --require-hashes -r` on Linux, `pip wheel --require-hashes -r`
on Termux. `MATURIN_VERSION` stays the one place the version is chosen;
the tests hold the lock to it.

### Regression gate

`tests/test_m5_maturin_by_hash.py` (3): the lock names build.sh's
`MATURIN_VERSION` with its hashes; both ways build.sh gets maturin read the
lock with --require-hashes; no pip call names maturin by version alone.
`tests/test_python_pins_agree.py` reads the lock as one more pin. Undoing
either path, or moving the lock to another version, fails them. By hand:
a fresh venv installs maturin 1.13.3 from the lock with --require-hashes
(`pip check` clean); CI's terminal job builds it from the sdist on a clean
Termux.

### Residual

As M4: pip does not hash-check the build dependencies it fetches to build
maturin from source on Termux.

### Follow-up: the APK's own build (2026-12-31)

The same held for the builds CI runs: android.yml's two steps that build
the APK's Rust core -- the shipped artifact -- and python.yml's test build
installed `maturin==1.13.3` by version. All three now run `pip install
--require-hashes -r requirements-maturin.txt`, and
tests/test_python_pins_agree.py requires exactly that of any workflow
that installs maturin (a reverted line fails it).

## M6 — The test job installed its tools, and pip itself, unpinned

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 13). CI
only: .github/workflows/python.yml's test job. Nothing it installs ships.**

### What was wrong

The job whose verdict every fix here rests on began with `pip install
--upgrade pip`, installed the APK's closure by version with slixmpp's own
dependencies unpinned, then `pip install segno hypothesis cryptography
pytest pytest-timeout pyyaml pillow lupa` and argon2-cffi with no versions
at all. A compromised release of any of them -- pytest above all -- could
have made the suite pass whatever the code did.

### The fix

The job installs `--require-hashes -r client/requirements-terminal.txt -r
tests/requirements-ci.txt` and nothing else from PyPI; pip is not upgraded.
`tests/requirements-ci.txt` pins the test tools' whole closure, every PyPI
file of each version by hash, each version two weeks old or more
(hypothesis 6.177.0, lupa 2.8 and Pygments 2.21.0 rather than the newest),
and packaging at the APK lock's 26.3. pillow 13.0.0 carries
GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940, ImageMath's integer division on a
crafted TIFF) with no fixed release yet; it does not apply -- pillow here
only decodes this suite's own scrubbed photos and ships in nothing -- and
the lock says so. Installed together with hashes on Python 3.12 (the job's
version): `pip check` clean, every tool imports.

### Regression gate

`tests/test_python_pins_agree.py`: the test job installs from both locks
by hash, and every other pip install in that job installs a wheel the job
built; the CI lock is one more pin source, so its versions agree with every
other. `tests/test_prosody_moderation_module.py` finds lupa in the lock.

### Follow-up: the lint job (2026-12-31)

python.yml's lint job installed reuse 6.3.0 and ruff 0.17.6 by version
only. Both steps now read `tests/requirements-lint.txt` with
--require-hashes: their whole closure, every PyPI file by hash, each
version two weeks old or more (python-debian 1.1.1 rather than the
newest); installed with hashes on Python 3.12, `pip check` clean. The test
of python.yml now covers every pip install in the file.

### Follow-up: the audit audits every lock, with an auditor by hash (2026-12-31)

python-audit.yml installed pip-audit 2.10.1 by version with its
dependencies unpinned -- a compromised auditor could report every lock
clean -- and read only the APK's lock and the Qubes pins: the terminal,
voice, maturin and CI locks were checked by hand against PyPI's records.
It now installs `--require-hashes -r tests/requirements-audit.txt` (the
closure, every file by hash, each version two weeks old or more:
platformdirs 4.15.1, filelock 4.6.1, Pygments 2.21.0), audits every hashed
lock one at a time, and runs when any of them changes, as well as weekly
on main and dev. The test job's lock is allowed exactly one advisory --
pillow 13.0.0's GHSA-rr9w-vmjp-9cg9 -- and only while no release fixes it:
any other advisory, a fix for that one, a package pip-audit could not
check, or an exit status that disagrees with the report fails the step.

`tests/test_m6_every_lock_is_audited.py` finds every tracked requirements
file that pins by hash and fails if python-audit.yml does not audit it or
a change to it does not start the audit, requires the auditor by hash,
and runs the allowance on crafted reports (allowed, fixed, another
advisory, another version, not audited, no report, a disagreeing exit
status); seven mutations of the workflow each fail it. Run here with the
hashed pip-audit: every lock clean but that one advisory.

### Follow-up: the research job (2026-12-31)

research.yml installed cryptography 50.0.2 by version only. It now
installs `--require-hashes -r research/epochal-mldsa/requirements.txt`:
cryptography 51.0.1 -- the version every other lock pins, its bundled
OpenSSL 4.1.1 signs and verifies ML-DSA-87 -- with cffi and pycparser, by
hash. The audit reads that lock too. With this, every pip install in the
workflows reads a hashed lock or installs a wheel the same run built; the
build tools pip fetches to build an sdist (opuslib on Ubuntu; cffi,
pycares, opuslib and maturin on Termux) are still not hash-checked, the
residual M4 and M5 record.

### Residual: the clean-system jobs take their images by tag (2026-12-31)

Every action the workflows use is pinned to a full commit (106 of 106).
The jobs that install on a clean system -- desktop/install.sh on Ubuntu,
Debian, Arch, Fedora, openSUSE and Void, and the README's commands on
Ubuntu and in termux/termux-docker -- take their images by tag
(`archlinux:latest`, `termux/termux-docker:x86_64`), not by digest, on
purpose: they test what a user who installs today gets, which a pinned
image would stop doing. They hold no secret and a read-only token, and
publish nothing, so a replaced image could make one of these tests pass or
fail falsely but could not reach a release or its signing key (M2).

## M7 — Reading an sdist ran the newest build tools from PyPI, unhashed

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 13),
in four steps; the client's by-hand advice is left (below). Build paths
only: nothing the app does at run time changes.**

### What was wrong

To read an sdist's metadata -- even for `pip download --no-deps` -- pip
creates a build environment of its own, fills it from the index with
whatever the sdist's `build-system.requires` resolves to *at that moment*
(no pins, no hashes), and runs it. `--require-hashes` checks the
requirements it is given, not these. Seen directly: downloading slixmpp
1.17.0's sdist installed setuptools 84.2.1, setuptools-rust 1.14.0 (the
lock pins 1.13.0), setuptools-scm 10.3.4, vcs-versioning, packaging and
semantic_version from the index, and ran them. A malicious release of any
of them would have run with access to everything that job or machine
holds. It happens in three places:

1. **The APK's Python** (`tools/fetch-apk-python.sh`, run by every
   android.yml job that builds): slixmpp's sdist, in the job whose
   downloads become the APK's Python. The lock already pinned slixmpp's
   build tools by hash, but only for the offline wheel build that follows.
2. **The Qubes fetch qube** (`qubes/packaging/fetch-sources.sh`): opuslib's
   sdist, before the `sha256sum` check and after the source was cloned.
3. **Users' machines** (`Rust/build.sh`, the Termux set-up): every sdist the
   locks install -- opuslib on Linux; cffi, pycares, slixmpp, opuslib and
   maturin on Termux, where no wheel fits.

### The fix, step 1: the APK fetcher

The fetcher installs the build tools the lock pins -- every package but
slixmpp -- by hash and as wheels only into a throwaway virtualenv, and
downloads in it with `--no-build-isolation`: slixmpp's metadata is read
with the locked tools, and nothing comes from the index unchecked. The
offline wheel build after it was already locked. The output is the same
eleven files; the fetcher ran here end to end. android.yml did not watch
the fetcher at all -- a change to it ran no Android build -- and now does.

### Regression gate

`tests/test_apk_python_hashes.py`: the locked tools are installed by hash
into the virtualenv before the only `pip download`, which runs in it
without build isolation; the fetcher's own awk line, run on the real lock,
yields every package and hash but slixmpp's. `tests/test_android_ci_paths.py`
requires the watch. Four mutations of the fetcher and the dropped watch
each fail them.

### The fix, step 2: the Qubes fetcher

opuslib's sdist comes by PyPI's own URL for the pinned version's file,
with curl (https only), into the directory the lock checks; build-deb.sh
only unpacks it, so pip never reads it and nothing of it runs where the
source is fetched. The fetcher still names `"opuslib==3.0.1"`, which the
audit and tests/test_python_pins_agree.py read, and refuses to start the
download when the URL is not that version's sdist on files.pythonhosted.org.
Every other `pip download` there was already wheels only.
`tests/test_m7_qubes_fetches_no_sdist_through_pip.py` runs the fetcher's
opuslib block with a stand-in curl (the pinned file; a pin the URL does not
carry and a URL on another host or over http, each refused before any
download) and requires wheels only of every pip download; five mutations
each fail it. The block ran here against PyPI: the file matches the lock.

### The fix, step 3: the terminal installs (Rust/build.sh)

`client/requirements-build.txt` pins the tools the sdists name --
setuptools 84.2.1, setuptools-rust 1.13.0, setuptools-scm 10.3.4 with
vcs-versioning, packaging and semantic-version (the APK lock's versions,
hash for hash), and wheel 0.48.0 for pycares -- every PyPI file by hash.
build.sh installs it into the virtualenv first, as wheels only and once
per run, before any install that can build, and every such install --
the chat lock, the voice lock, maturin's wheel on Termux and its install
elsewhere -- runs with `--no-build-isolation`. cffi and pycparser go in
before the rest of the chat lock, because pycares builds against cffi
where both come as source. Run here in a fresh Python 3.12 virtualenv: no
build environment from the index, opuslib built with the locked
setuptools, every module importing; CI's terminal job builds it on a clean
Termux, where cffi, pycares, slixmpp and maturin build too, and Ubuntu.
The audit reads the new lock, and tests/test_python_pins_agree.py holds it
to the APK lock's versions and hashes.

`tests/test_m7_terminal_builds_use_the_locked_tools.py`: the lock pins
every tool the sdists name, by hash; the tools go in by hash and as wheels,
once; every other pip call builds without isolation after
`ensure_build_tools`, except the two that install a wheel the script
built; build.sh's own awk line, run on the real chat lock, yields exactly
cffi and pycparser with all their hashes, installed first. Six mutations
of build.sh each fail it.

### The fix, step 4: the Termux set-up's fallback

`client/otrv4plus_termux.py` `_pip_install` (when the client runs outside
build.sh's virtualenv and a module is missing) installs into the running
Python -- Termux's own -- where installing the build tools would replace
or downgrade the setuptools Termux's packages may hold. So for one set-up
they go into a private `--target` directory, by hash and as wheels, put
on `PYTHONPATH` for pip's builds; every install runs with
`--no-build-isolation`, cffi and pycparser before the chat lock, and the
directory is removed afterwards. CI never runs this path, so it was run
here for real (the unmocked function, a fresh Python 3.12 environment
without setuptools): four installs, no build environment from the index,
no setuptools left in the target Python, every module importing.
`tests/test_m7_terminal_builds_use_the_locked_tools.py` checks the
private directory, PYTHONPATH, the order, the cffi entries and the
clean-up; four mutations each fail it.

### Left open

The client's advice for a missing module (`_import_failure_advice`) names
`pip install --require-hashes -r client/requirements-terminal.txt`, which
checks every package by hash but lets pip build an sdist with isolation;
where no wheel fits (Termux) build.sh is the way, and the advice names it
too.

### Follow-up: the client's advice (2026-12-31)

Two lines still advised a bare `pip install`: the group call's "NO AUDIO"
fix (`opuslib==3.0.1`, an sdist pip would build with the newest
setuptools) and `/tip` without a QR code (`segno`, in no lock the client
installs from). The first now sends the user to Rust/build.sh, which
installs opuslib by hash with the locked build tools; the second says the
optional package is not installed. `_import_failure_advice`'s plain
fallback is left: it names only packages the engine no longer imports
(argon2-cffi, pycryptodome). tests/test_tip_address_relay.py checks no
install advice is given.

## J13 — A stranger's deeply nested IQ killed the app

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 13). Both
clients: the stream guard both take (android_bridge/xmlguard.py).**

### What was wrong

slixmpp's `reply()` -- behind every answer to an IQ, every receipt and
every error reply -- starts with `copy.copy(stanza)`, a deep copy of the
stanza's whole element tree, and CPython's C implementation of that copy
recurses once per level without a recursion check. Expat parses any depth
iteratively and the guard bounded only a stanza's bytes (16 MiB), so
nothing bounded its depth. On a thread with a 1 MiB stack -- Android's --
an IQ sent to our full address with a child 30,000 levels deep (`<a>`
nested: 210 KB, under the 256 KiB a Prosody server accepts from a client
and the 512 KiB it relays from another server) overflowed the stack:
the apps' real slixmpp stack, driven by the probe, died of SIGSEGV, which
no `except` can catch. A disco#info query or any unknown IQ did it; so
would a receipt request from a contact. Who can do it: anyone who knows
our full address (a contact, or anyone a contact's client reveals it to),
and our own server.

### The fix

The guard measures each complete stanza's depth with an explicit list,
not recursion, before slixmpp builds it (`GuardedStream._spawn_event`),
and drops one deeper than `MAX_STANZA_DEPTH` = 128 -- unanswered and
unhandled. The stream stays up: refusing it would let a stranger, or a
deep message held offline and delivered at every sign-in, keep the
account off its server. A drop is counted and traced (`stanza_too_deep`)
with the limit and the count only. Real stanzas nest a few levels; a
forwarded carbon or archive result is about eight.

### Regression gate

`tests/test_j13_deep_stanzas_are_dropped.py`: the crash itself in a child
process (the apps' real client, a 1 MiB thread stack, a 30,000-level IQ:
exit 0 now, SIGSEGV without the guard); depth measured without recursion
at 200,000 levels and across 10,000 siblings; a stanza one level past the
limit never reaches slixmpp and the stream is not refused, one at the
limit is handled; a real carbon is far inside the limit; the trace holds
no address or content; the terminal client takes the same `_spawn_event`.
Turning the check off fails three of them, an off-by-one two.

### Follow-up: a wide stanza (resolved 2026-12-31)

The depth check runs on a complete stanza, and the guard let one grow to
16 MiB (`MAX_OPEN_STANZA_BYTES`) before refusing the stream: a 15.3 MiB
stanza of four million empty elements grew the process by about 663 MiB
while it was parsed -- enough for Android to kill the app. Only the
user's own server could send that much (servers' relay limits hold a
stranger to about 512 KiB). Lowering the byte cap would have squeezed a
secure group's largest message (about 1.4 MB of base64 in its stanza).
Markup is what builds a tree, and every raw `<` opens markup (a `<` in
text is written `&lt;`), so the guard now also counts `<` in the stanza
still open and refuses the stream past `MAX_OPEN_STANZA_MARKUP` = 200,000
-- refused, not dropped, because a stanza still open cannot be dropped
alone. Base64 has none: a 1,000-contact roster holds 4,000, the 1.4 MB
group welcome six, a public room directory one per room. Measured through
the real guard: 16 MiB of empty elements is refused (`stanza_too_wide`,
with a line in the server report) after about 19 MiB of growth.
`tests/test_stream_guard.py`: too many elements cut off, a 1.4 MB payload
not, many complete stanzas never counted together; leaving out the count
or its reset at each complete stanza fails one each.

## J14 — A group member's deeply nested JSON killed the app

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 13). The
apps and the terminal clients (client/otrv4plus_actions.py, android_bridge).**

### What was wrong

CPython's `json` parser recurses in C once per level of nesting. Its own
recursion limit (about 10,000 levels here) assumes a main thread's 8 MiB
stack; on a thread with a 1 MiB stack -- Android's -- 9,000 levels, an
18 KB string of brackets, overflowed the stack first: SIGSEGV, measured
here on Python 3.12. Several parsers took JSON another party wrote with a
cap far above that and caught only `ValueError` (a `RecursionError` is not
one, and a stack overflow is not an exception at all): a group member's
typed message (`decode_group_message`, up to 62 KiB, decoded after MLS had
consumed the message, with no `try` around it), a group file offer or
piece and a group verification message (64 KiB each), and the room list
the server returns. Any authenticated member of a secure group could
crash every other member's app, and the server could crash its users'.

### The fix

`otrv4plus_actions.loads_bounded` counts arrays and objects outside
strings, one pass and no recursion, and raises `ValueError` -- what the
callers already treat as malformed -- past `MAX_JSON_DEPTH` = 32; only
then does `json.loads` run. Text with no more than 32 brackets in all
skips the count. Every parser of a peer's or the server's JSON uses it:
`decode_group_message`, `decode_meta`, the group file, verification and
call controls (the call control's 2 KiB cap was already safe) and the
server's room list. Everything the clients exchange nests a few levels.
The tip feature (2 KiB) and the app's own profile editor were already
safe.

### Regression gate

`tests/test_j14_peer_json_depth_is_bounded.py`: the crash itself in a
child process (a 50 KB group message decoded on a 1 MiB thread stack:
exit 0 now, SIGSEGV without the bound); the bounded parser agrees with
`json.loads`, brackets inside strings and escapes included, and refuses
depth 33 of arrays, objects or both; the group controls return on a deep
payload; no peer- or server-facing module calls `json.loads` directly and
the envelope decoders call the bound. Three mutations each fail it.

### Defence in depth: the transport thread's stack (J13 and J14)

Both crashes needed a small stack. The transport's event-loop thread, on
which every stanza, MLS message and group control is handled, was a plain
`threading.Thread`, and on Android a new thread gets 1 MiB: measured with
the transport's real loop, a 9,500-level parse there killed the process.
`android_bridge/transport.py` now starts that one thread with a main
thread's 8 MiB (`TRANSPORT_STACK_BYTES`) and puts the process's setting
back once it exists. On it a 20,000-level parse raises `RecursionError`
-- CPython's own limit, about 10,000 levels, now comes first -- which
the handlers around it catch. So whatever recursion in C is not yet
found ends as an exception, not a crash. (Reading the setting with
`threading.stack_size()` and no argument resets it to the platform's
default; the code passes a value both times.)
`tests/test_transport_thread_has_a_main_thread_stack.py` runs it in a
child process with every new thread at 1 MiB, as on Android: the loop
thread's stack is 8 MiB, the parse raises, the setting is restored; left
out or not restored, it fails. A Python that cannot size its threads
(`RuntimeError`; Android's libc can, `_POSIX_THREAD_ATTR_STACKSIZE`, but
CI never runs this on a phone) starts the loop on the default stack with
a `thread_stack_default` trace rather than not at all; a test makes
`stack_size` refuse and checks the loop still runs.


## J15 — Any occupant of a room could slip a line into that room's conversation

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 19;
rc.267, client 10.34.17, desktop 0.18.20). Both apps and the terminal XMPP
client.**

### What was wrong

An occupant of a room can send a private message through it: a message of
type chat from `room@service/nick`. Both clients took the sender's BARE
address -- the room's -- as the peer of a 1:1 conversation:
- in the apps it went to the engine as a 1:1 message from the room, and the
  app filed it in the room's own conversation (one conversation per
  address), as a line from nobody. A room is no stranger, so the stranger
  limits (J2) did not apply. In a secure group that put plaintext in the
  encrypted group's history, on this device only, from any member; in a
  plain room, from anybody who joined. A line such as "the group's admin
  says: re-verify at ..." needed no key;
- an OTR handshake sent that way was filed under the room's address, so an
  occupant could hold an encrypted 1:1 session that the user's device
  called the room;
- the terminal client did the same with its own 1:1 handling.
Neither client sends private messages through rooms; the archive and
carbon path already skipped rooms (`on_sync`), the live path did not.

### The fix

- The apps' transport (`XmppTransport._on_message`) drops a 1:1 message
  that comes from a room: one carrying the room service's
  `<x xmlns='http://jabber.org/protocol/muc#user'/>` (every service adds
  it to a private message), from a room this session joined, or from the
  Welcome room -- the test the transport already used for a room's
  presences, now `_from_room`.
- The engine (`OtrApp.receive_message`) refuses a frame whose peer is one
  of its rooms (`_refuse_room_peer`), whatever the transport did.
- The terminal client's `_on_message` drops the same, with its own
  `_from_room`: the service's mark, a secure group it holds, or a room it
  joined.
- The apps' sync handler (`SyncMixin._on_any_message`), which reads a 1:1
  message's receipt, read marker, typing state, deletion and reaction
  apart from the message handler, drops one through a room too (round 21):
  without it any occupant could tick our room messages "delivered" or
  "read", or show "typing", filed under the room.

### Regression gate

`tests/test_j15_private_messages_through_rooms.py` (11): the apps'
transport drops a private message through a joined room and one the room
service marked from any room, and still delivers a contact's; the engine
refuses a frame from one of its rooms and still shows a contact's
plaintext; the terminal client drops both kinds and still prints a
contact's plaintext; both recognise a joined room however its address is
spelled (compared folded, as the engine's canonical_peer folds it); the
sync handler drops a receipt, read marker, typing state or deletion
through a room and still reports a contact's. Removing the transport's,
the sync handler's, the engine's or the terminal client's check, or
either fold, fails it.

## J16 — The Welcome room's occupant list had no bound

**Status: RESOLVED (hardened 2026-12-31, maintenance round 20; rc.268,
desktop 0.18.21). Both apps (android_bridge/welcome.py).**

The Welcome room's directory kept every occupant presence it was sent
until that occupant left, with no limit: the room's server, or everyone
who joined the room, decided how much the app held, and the People screen
listed it all. `WelcomeDirectory.MAX_OCCUPANTS` (2,000) now bounds it:
past it a new occupant is not added, those already listed stay (and still
update), and one leaving makes room. Low: only the user's own server, or
real accounts joining a room it hosts, can fill it.
`tests/test_android_welcome_room.py`: past the bound a new one is not
kept, one leaving makes room, one already here updates; removing the
bound fails it.

## J38 — Anyone could make the apps say the administrator had restricted the account

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 27;
rc.277, desktop 0.18.28). Android and desktop.**

When the server's administrator restricts an account (muted, or file
transfers stopped), the server refuses what it sends with a `cancel /
not-allowed` error saying so, and the apps tell the user: the message is
marked not sent, whatever the conversation still holds unsent is dropped
and marked too, a line in the conversation says why, and a banner says it
wherever the user is (`restrictions.of_stanza_error`,
`OtrApp.note_restricted`, `ChatState.markBlocked`). Such a bounce comes
back from the address we wrote to -- and nothing checked that we had
written to it. Anybody could send a message error with that wording: the
banner announced a restriction the administrator never made, a contact's
unsent messages were failed, and every address it came from got a
conversation of its own with a system line -- around the limits J2 puts
on what strangers can store.

The transport now remembers who it wrote to (`SyncMixin._note_sent`, the
last 512 addresses, five minutes each) and believes a restriction only
from one of them or from a room it is in (whose address no stranger can
send from); anything else is traced and dropped.
`tests/test_account_restrictions.py`; without the check, two of its cases
fail.

## J37 — The WeeChat plugin took a changed key for a nick without a word

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 26; the
WeeChat plugin `client/weechat_otrv4plus.py`, script version 1.6. Not in
the APK.)**

The IRC client pins the first key it sees for a nick for the run and
reports a different one -- "FINGERPRINT CHANGED: a different person using
the nick, or someone in the middle" -- never re-pinning it (INV-10,
INV-11). The plugin pinned nothing: each new session printed the same
"Encrypted session established", whoever's key it was, so someone who
took a contact's nick, or sat in the middle, was not told apart from the
contact.

When a session comes up the plugin now checks the key against the run's
pin (`TrustDatabase.check_or_pin`, the trust database kept in memory as for
IRC): the first key is pinned, with a line saying how to compare and
verify it; a different key later is reported in red and the old pin kept.
`tests/test_weechat_no_plaintext_after_otr.py`; the old plugin fails it.

## J36 — The WeeChat plugin showed fingerprints no other client could match

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 26; the
WeeChat plugin `client/weechat_otrv4plus.py`, script version 1.5. Not in
the APK.)**

`/otr fingerprint` hashed the keys itself, with SHA-256 cut to 160 bits.
The engine, the IRC and XMPP clients and the apps all show the OTRv4
fingerprint, SHA3-512 of the Ed448 key. So a WeeChat user reading their
fingerprint to a contact -- the out-of-band check fingerprints exist for --
could never match what the contact's client showed for them, and the
other way round: verification could only fail, or be skipped. `/otr
trust` stored the same non-standard value, which the engine's own check
(`is_peer_trusted`, SHA3-512) never matched either.

Both now use the engine: `get_fingerprint` and `get_peer_fingerprint`
for what is shown (in groups of eight, as elsewhere), and
`trust_fingerprint` -- which checks the fingerprint against the session's
-- for `/otr trust`, whose confirmation shows the fingerprint trusted.
`tests/test_weechat_no_plaintext_after_otr.py`; the old plugin fails two.

## J35 — In the IRC client, a plaintext line wore its conversation's security icon

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 26;
client 10.34.26, rc.276). The terminal IRC client.**

Every private line the IRC client prints starts with its conversation's
icon (🔴 plaintext, 🟡 encrypted, 🟢 fingerprint trusted, 🔵 SMP verified),
read from the session when the line is shown -- for a plaintext PRIVMSG as
for a decrypted one. So a plaintext line "from" a verified contact showed
🔵. Who a PRIVMSG is from is the server's to say: the IRC server, any server
linked to it, or anyone on a link without TLS could put a plaintext line
into a verified conversation and have it look encrypted and verified. (The
XMPP engine drops plaintext while a session is encrypted; the IRC client
never passes plaintext through the engine.)

A plaintext private line now carries 🔴 whatever the session is, leaves the
conversation's state alone, and in a conversation with an encrypted session
is followed by a line saying it came outside it and the server could have
written it. `tests/test_irc_plaintext_never_wears_the_session_icon.py`; the
old client fails five of its six.

## J34 — A message that came unencrypted could be labelled encrypted

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 26;
rc.276, desktop 0.18.27). Android and desktop.**

The apps label a live 1:1 message by the session's state at the moment the
chat stores it (`ChatState.receive`). The engine lets plaintext through only
while no session is encrypted, and drops it once one is (a possible
downgrade, traced) -- but the label was read on the UI's side of the event
queue, a moment after the engine's decision. A handshake completing in
between made that plaintext "encrypted" on screen: the server, or the
contact, could time a plaintext message to arrive just before a handshake
finished.

The bridge now says how each message came: `source` "live" only when it was
decrypted from OTR, "plain" when it was not; and the chat, which reads the
session's state for "live" alone, labels a "plain" message "not encrypted",
as it does a carbon or an archived copy. `tests/test_plaintext_never_labelled_encrypted.py`
(3); the old bridge fails one.

## J33 — /open handed the OS a received file under its sender's name

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 25;
client 10.34.25, rc.275). The terminal XMPP client.**

The terminal cannot draw a picture or play a sound, so `/open` and `/play`
give a received file to the OS: `xdg-open` on Linux, `termux-open` or
`termux-media-player` on Termux. Those pick the program by the file's NAME,
and the copy handed over kept the name the sender chose. Only a verified
contact can send a file, but one who meant harm could send `invoice.exe`
or `notes.jar`: on a desktop with Wine or Java installed, `/open` ran it.

The copy is named by its content now -- `<id>.<type>`, the type read from
its first bytes (`sniff_extension`; "text" only without control bytes, as
a program's header can be valid UTF-8) -- and only a picture, sound, video
or PDF is handed over. Text is shown in the terminal, each line cleaned and
capped: a desktop that guesses a file's type by its content can take text
for a web page or an SVG and open a browser that fetches from the network,
naming the user's address to whoever wrote it. Anything else (a program, an
archive, the unknown) is refused with a line naming `/export`, which writes
a copy to a path the user chooses.
`tests/test_terminal_open_names_files_by_content.py` (7); the old client
fails five.

## J32 — The terminal client's call notification named the caller by default

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 25;
client 10.34.25, rc.275). The terminal clients on Termux.**

On Termux an incoming encrypted call posts a notification with Answer and
Decline buttons (`otrv4plus_audio.Ringer`). Its text was the caller's
address unless the user had set `OTRV4PLUS_RING_PRIVACY=1` -- on the lock
screen, where anyone holding the phone can read it. Every other
notification of the project names nobody (the apps, the XMPP client's
alerts, and since J30 the IRC client's).

The default is now "Open Termux to answer"; `OTRV4PLUS_RING_PRIVACY=0`
shows the address for a user who wants it. `tests/test_call_notification.py`
runs `_post_notification` for each setting; the old ringer fails two.

## J31 — In WeeChat, a plaintext line could pass for an encrypted one

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 25; the
WeeChat plugin `client/weechat_otrv4plus.py`, script version 1.4. Not in
the APK.)**

The plugin printed a decrypted line as `nick | 🔒 text`: the lock was in
the message text. WeeChat prints a plaintext private message from the same
nick as `nick | text`, so a plaintext message whose text starts with
`🔒 ` -- from the contact, or from whoever holds their nick now -- looked
exactly like an encrypted one. The IRC client is not open to this: each
of its lines begins with the conversation's security icon (🔴 for
plaintext), which no text can put in front of itself.

The lock is in the nick column now, which a sender cannot write: a
decrypted line, and our own encrypted line, print as `🔒 nick | text`. The
plugin's header says so: a line whose TEXT starts with 🔒 was not
encrypted. `tests/test_weechat_no_plaintext_after_otr.py`; the old plugin
fails four of its cases.

## J30 — The IRC client's Termux notifications named who was writing

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 25; the
terminal IRC client, with the next client version).**

A notification is on the lock screen, in the notification shade and in
Android's notification history. The XMPP client and the apps post
content-free ones -- "New message", never who or what
(`otrv4plus_alerts`). The IRC client named the nick or the channel in
every one: "New encrypted message from alice", "alice is requesting an
encrypted session", "Encrypted session with alice established", "alice -
SMP shared secret confirmed", and a channel's name for channel messages --
who the user talks to, readable by anyone who picks the phone up.

None of them names anyone now ("New encrypted message", "Someone is
requesting an encrypted session", "An encrypted session started", "SMP
shared secret confirmed"); only the `--id`, which is never shown, still
keeps one notification per tab. `tests/test_irc_notifications_name_nobody.py`
(6); the old client fails all six.

## J29 — The WeeChat plugin printed a peer's decrypted text as it came

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 24; the
WeeChat plugin `client/weechat_otrv4plus.py`, script version 1.3. Not in
the APK.)**

The IRC client cleans a decrypted message before it reaches the terminal
(`_sanitise`), and so do the XMPP client and the apps (J18, J27). The
WeeChat plugin printed it raw with `weechat.prnt`, which reads a line
break as a new line and the text before a tab on it as that line's
speaker. One encrypted message could therefore print lines "from" the user
or from the plugin itself -- a fake `✅ SMP verified`, a fake key change --
and its WeeChat colour codes and terminal escapes went through too. An
error's text, which can carry the peer's bytes, was printed raw as well.

The decrypted text now goes through the client's shared sanitiser (no
escapes or controls, line breaks as spaces) and tabs become spaces, so a
message is one line under its sender's name; the error text is cleaned
and capped. `tests/test_weechat_no_plaintext_after_otr.py` runs the
plugin's own decrypt path; the old plugin fails three of its cases.

## J28 — The IRC client sent its login passwords over a connection without TLS

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 24;
client 10.34.24). The terminal IRC client.**

On clearnet the IRC client uses TLS unless the user turns it off
(`--no-tls`, or port 6667 without `--tls`). Then `--sasl` sent SASL PLAIN
-- the password in base64 -- and `--login` / `--register` sent `NickServ
IDENTIFY` / `REGISTER` with the password in the clear: to every network on
the way, not only the server. And the client answered any `AUTHENTICATE +`
with the SASL password, whether or not it had started SASL, so an attacker
on such a link could ask for it even when the server offered no SASL.

Now `connect()` records whether the link keeps a password private (TLS, or
a tunnel to an `.onion` or `.i2p` server), and a password goes out only
over such a link: otherwise SASL is skipped (registration goes on), NickServ
is not sent to, the password is dropped unsent, and a line says why and
how to connect with TLS. An `AUTHENTICATE +` is answered only once our own
`AUTHENTICATE PLAIN` has gone out. `tests/test_irc_password_needs_an_encrypted_link.py`
(8); the old client fails 6.

## J27 — The apps showed bidirectional overrides in 1:1, secure-group and corrected text

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 24;
rc.274, desktop 0.18.26).**

A plain room's text lost its control characters and bidirectional
overrides where it arrived (`transport_rooms._clean`), and the terminal
clients print nobody's text raw (J18, J19). The apps' other routes kept
them: a 1:1 message, decrypted from OTR; a secure group's, decrypted from
MLS (the room cleaner only ever saw the ciphertext); and every correction
and reaction. So a contact could send `pay U+202E 001 U+202C now`, shown
as "pay 100 now", or a name that reads "invoice.pdf" but is not, and an
override left open ran on past its bubble.

The three events every route ends in -- `MessageReceived`,
`RoomMessageReceived`, `MessageChanged` (its body and its reactions) --
now drop, as they are made, C0 controls but newline and tab, DEL, and the
embeddings, overrides and isolates U+202A-202E and U+2066-2069 (the room
cleaner's set). Right-to-left text itself is untouched, and so are joiners:
emoji are built from them. `tests/test_peer_text_reaches_the_screen_clean.py`
(15); the old events fail 14.

## J26 — In a plain room, whoever takes a nickname can edit that nickname's old messages

**Status: OPEN, low (found 2026-12-31, maintenance round 24).** Plain
(non-MLS) rooms only; secure groups are not affected.

`ChatState.applyChange` keeps the author rule (a correction or deletion
applies only to a message by the same author), and in a secure group the
author is the exact address MLS authenticated. In a plain room the only
author there is to compare is the NICKNAME, which the room hands out: once
a member leaves, anybody who joins under their nickname can send a
correction or a deletion naming one of their earlier messages, and the app
applies it -- the bubble shows the new text marked "edited", or "Message
deleted". Nothing new is possible in the room itself (a plain room is
unauthenticated by design: whoever holds a nickname already speaks as it,
and the room's service can say anything), but it rewrites what the earlier
holder said, on our screen.

The fix is the room's XEP-0421 occupant id: a stable, opaque id the room
gives each real account, kept with each message and required to match for
a change. It is trustworthy only from a room that advertises
`urn:xmpp:occupant-id:0` (a room without it passes a sender's own id
through), so it needs the room's features at join, a new field in the
stored message, and a device test of rooms: not something to land
unattended. Until then: use a secure group for anything that matters.

## J25 — The WeeChat plugin sent in the clear during a handshake and after it

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 23; the
WeeChat plugin `client/weechat_otrv4plus.py`, script version 1.2. Not in
the APK.)**

The plugin's outgoing hook encrypted a line only when the session was
already encrypted, and otherwise sent it as typed: a line typed right
after `/otr start`, while the handshake was still running, went out in the
clear, as did every line after the session ended. And any CTCP passed
through untouched, so `/me` was always a plaintext ACTION, encrypted
session or not -- the J22 problems, in the third terminal client.

It now keeps the same rule (`otrv4plus_mode.OtrMode`): `/otr start`
(before anything can fail) and the peer's own OTR frame mark a
conversation, `/otr end` clears it, and while it is marked with no
encrypted session a typed line or `/me` is held back with a line saying
why. With a session, `/me` goes encrypted. Conversations that never asked,
and channels, are as before. `tests/test_weechat_no_plaintext_after_otr.py`
(7) loads the real plugin against a stand-in `weechat` module; the old
plugin fails six.

## J24 — A contact could pile up unanswered file offers

**Status: RESOLVED (hardened 2026-12-31, maintenance round 23; client
10.34.23, desktop 0.18.25). Both apps and the terminal client
(`client/otrv4plus_filetransfer.py`).**

Group files cap what is in flight at 16 (`MAX_INCOMING`), but a 1:1 offer
was kept with no limit: each one a table entry and an "X wants to send"
prompt until the user answered it. Only an SMP-verified contact can offer
a file, so this was a contact (or their compromised account) piling up
offers, not a stranger. `FileTransferManager.MAX_WAITING_OFFERS` (8)
bounds the offers from one contact that are still waiting for an answer:
past it one is ignored with a line saying so, and accepting, declining or
cancelling one makes room. Accepted transfers are the user's own choice
and do not count. `tests/test_file_transfer_boundary.py`
`test_a_contact_cannot_pile_up_unanswered_offers`; the old code fails it.

## J23 — The peer being tipped set the amount the wallet was pre-filled with

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 23;
client 10.34.22). The terminal XMPP client's tips (`client/otrv4plus_tip.py`).**

`/tip <amount>` asks an SMP-verified contact where to send a Monero tip;
their answer is shown with a QR code and a `monero:` URI a wallet pre-fills
from. Four things in that answer were the payee's to decide:

- **The amount.** The QR and URI carried the amount from the *answer* when
  it was a plain decimal, not the one asked about, and nothing kept what
  was asked. Asked about 0.5 XMR, the payee could answer 50, and a scanned
  QR pre-filled 50.
- **Whether it was asked for.** An answer with no request was shown exactly
  as an answer is: "bob's Monero address", amount and all.
- **URI parameters.** The address is deliberately never validated as a
  Monero address, but it went into the URI and QR by concatenation as if it
  were base58: `4AB?tx_amount=999` is a parameter in waiting.
- **What it looks like.** `_clean` removed C0 controls and DEL but not C1
  controls or bidirectional overrides, so the address on screen could read
  differently from the one kept.

Now the manager remembers the amount it asked each peer about (`asked`,
used once) and the QR and URI carry that amount and no other; an answer
that names a different one says so, and one nobody asked for carries no
amount and says it came on its own. Only an address of ASCII letters and
digits -- as every wallet address is -- goes into a QR or URI; any other is
shown as text with a warning. `_clean` also drops what is not printable
(C1, bidirectional and other format characters). The address is still
opaque otherwise and round-trips unaltered. The payee is SMP-verified
(the feature requires it), so this is a contact, or their compromised
account, trying it on.
`tests/test_tip_address_relay.py` `TestJ23TheAnswerCannotSetWhatIsPaid`
(5 tests, 8 cases) and the updated `TestTheThreeWaysToPay`; the old module
fails eight.

The trade courier (`client/otrv4plus_trade.py`) had the same cleaning gap
in `_clean_text`, where it matters more: a trade's terms are the trade, and
a bidirectional override could make the terms on screen read differently
from the terms that are hashed and agreed ("Trojan Source"). It drops what
is not printable too; both sides clean before hashing, so a trade still
agrees, and terms from an older client that carry such a character no
longer match and are refused. `tests/test_trade_courier.py`
`test_bidirectional_and_c1_controls_in_terms_are_stripped`; the old module
fails it.

And in both apps' room browser: a public room's name, from the service's
disco#items, is whatever its creator typed, and it was passed on as it came
-- no length cap, no cleaning -- so a bidirectional override could make one
room show as another. It goes through the transport's `_clean` (as
nicknames and room bodies do) and is capped at `MAX_ROOM_NAME` (128).
`tests/test_android_rooms.py` `test_a_room_name_is_cleaned_and_capped`; the
old code fails it.

## J22 — The IRC client sent in the clear after an encrypted session ended, and /me always

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 22;
client 10.34.21). The terminal IRC client.**

Two ways what the user typed in an encrypted IRC conversation went out
unencrypted:

- When the peer QUIT, their session was torn down (`_on_peer_disconnected`)
  and the conversation's next typed line went out as a plaintext PRIVMSG --
  to whoever then held the nick, which on IRC anyone can take the moment
  it is free. A red line said the session had ended; nothing stopped the
  next one.
- `/me` in a private conversation was always sent as a plaintext CTCP
  ACTION, encrypted session or not, and shown in the encrypted panel as if
  it were part of it.

The IRC client now keeps the XMPP client's rule (`otrv4plus_mode.OtrMode`,
which both are meant to share): a conversation is marked as OTR when the
user runs `/otr` (before anything can fail) or the peer sends an OTR frame
in a private message; the mark follows a peer's nick change and stays on
the old nick too; only `/endotr` clears it. While it is marked and no
session is up, a typed line or `/me` is not sent, and the conversation
says why: `/otr <nick>` starts a new session, `/msg <nick> <text>` sends in
the clear on purpose. With a session, `/me` goes encrypted like any line. A
conversation that never asked for OTR, and channels, are as before.
`tests/test_irc_no_plaintext_after_otr.py` (9); the old code of each of the
three files fails its tests.

## J21 — After a restart a server could downgrade a pinned contact to plaintext

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 21;
client 10.34.20). The terminal XMPP client. The apps were not affected: they
never send a 1:1 message in the clear (owner, 2026-10-24).**

The terminal client writes to a contact in the clear only when nobody has
asked for OTR on the conversation (`otrv4plus_mode.OtrMode`) and their
presence does not advertise OTRv4+. `OtrMode` lives in memory on purpose,
so after a restart a contact we had made OTR sessions with -- their key
pinned -- counted as never having asked until a protocol frame came. A
server on the path (ours, theirs, or one between) that stripped the OTRv4+
capability from their presence therefore had the first lines the user
typed to them sent unencrypted, labelled "[plain]" only after the fact.

A pinned fingerprint is a claim the client can back up: it is kept, shown
by `/identity`, and exists only because a session with that key was made.
At start-up every pinned contact is now marked as OTR
(`_seed_otr_mode_from_pins`, from the new read-only
`TrustDatabase.pinned()`): confirmed pins -- a first contact is pinned and
confirmed at once -- and unconfirmed ones too, which `list_trusted()`
leaves out (a key accepted after a change, P1, stays unconfirmed; so does a
pin that could not be confirmed): a session with that key was made all the
same. (The commit that landed this, 620d812, said first-contact pins were
unconfirmed; they are confirmed at once -- `pinned()` is still the right
source for the reason above.) A line to them waits for
the session, and the waiting line says `/otr` starts it when their
presence does not advertise OTRv4+. A contact never pinned is treated as
before. Someone who really left OTRv4+ can be written to in the clear after
`/trust-reset <jid>` removes the pin (and a restart), or with `/msg`.
`tests/test_termux_outbox.py` (now 9): a pinned contact online without the
capability waits, an unpinned one still gets plaintext, an unconfirmed pin
counts, and `_init_engine` seeds the mode; removing the seeding or its call
fails them.

## J20 — A NickServ password goes to whoever holds the nick NickServ

**Status: MITIGATED (2026-12-31, maintenance round 21; client 10.34.20):
the user is told before the password is asked for, and SASL is the
recommended login. The terminal IRC client.**

`--login` and `--register` send the password as `PRIVMSG NickServ
:IDENTIFY ...` (or `REGISTER`). On a network whose services hold the nick
"NickServ" that reaches NickServ; while the services are down, or on a
network without them, anybody can take the nick and receive the password.
`--sasl` sends it to the server alone (SASL PLAIN inside the connection).
Changing the login itself -- `NICKSERV IDENTIFY`, `nick@services.server`,
or checking that NickServ is a network service before sending -- depends
on what the network's server and services support, and cannot be tried on
Irc2P from here; so the login is unchanged and the user is told, before
the password is asked for (`NICKSERV_WARNING`) and in `--help`, where it
goes and that `--sasl` does not have the problem.
`tests/test_irc_nickserv_login_warns.py` (4); removing the warning fails
it.

## J19 — Anyone in an IRC channel could write to the user's terminal

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 21;
client 10.34.19). The terminal IRC client.**

The base IRC handler sanitised a message before showing it, but the
client's own handler (`EnhancedOTRv4IRCClient.handle_message`) shows a
channel or private PRIVMSG itself and returned before reaching it, and the
topic (332) and some server replies were shown as they came. IRC has no
XML layer in the way: a raw ESC byte arrives as sent. So anyone in a
channel could send escape sequences to the user's terminal -- OSC 52
writes the clipboard on terminals that allow it (kitty, WezTerm, iTerm2,
xterm when allowed): the next paste is theirs -- clear the screen, move
the cursor or overwrite a line with a bare CR to fake one, or reverse the
text with a bidirectional override. The receive loop (`_recv_loop`) now
removes, once, from every line before anything reads it: ESC, the C1
controls (U+0080-U+009F), DEL, every other C0 control but CTCP's `\x01`,
tab and IRC's formatting codes (which the display strips), and the
bidirectional controls (`_TERMINAL_UNSAFE`). An OTR frame is untouched.
`tests/test_irc_lines_carry_no_terminal_controls.py` (4), one of them
through the real receive loop and handler to what is shown; the old code
fails two. The XMPP clients were not affected: XML cannot carry ESC, and
the C1 controls it can carry are J18.

## J18 — The terminal client printed some of others' text raw

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 21;
client 10.34.19). The terminal XMPP client.**

The 1:1 path always sanitised a peer's decrypted text before printing it,
but three places did not:

- the secure-group module (`client/otrv4plus_groups.py`): a member's
  decrypted message and identity, a plain room occupant's message, an
  invitation's room name (`_ROOM_RE` excludes whitespace, not C1
  controls), member identities in its status lines;
- a delivery receipt's id (`_on_delivery_receipt`), which any stranger
  writes -- and which was the receipt stanza's own id, not the id of our
  message the receipt names;
- an OTR error's text, which may quote what the peer sent.

An XML character reference (`&#10;`, `&#x9b;`) is a real line break or
control character once parsed. So one message could start a line of its
own -- a fake `[group ...] alice (verified): ...` under the room's
"(NOT end-to-end encrypted)" line, or a fake `[plain] alice: ...` from a
receipt -- or put a C1 control sequence (CSI, U+009B) on the terminal.
Now every line the group module prints is sanitised whole
(`otrv4plus_sanitise`: none of its own lines has a line break or a colour,
so nothing of ours is lost), and the receipt's id (now the one it names)
and the error text go through `_sanitise`.
`tests/test_terminal_prints_others_text_sanitised.py` (4); the old code of
each of the three files fails its tests.

The same afternoon: the server's administration forms (`/admin`,
`client/otrv4plus_admin.py`) showed their title and instructions
sanitised but their field labels, descriptions, options, result values and
command names raw. Only the user's own server writes them, and only when
the user runs `/admin`, but they are cleaned now too, where the field is
built (what is shown; a field's variable and what is sent back are the
server's own). `tests/test_xmpp_admin_forms.py`
`TestTheServersTextIsShownClean` (2); the old code fails both.

And a 1:1 file offer's name: every line that announces an offer showed it
through `sanitise_filename`, but `/file` (the list) and `/file accept`
printed the name as the peer wrote it. That name travels base64-encoded
inside the session, so unlike anything in XML it can hold ESC itself: a
contact could offer a file whose announced name looked harmless and have
an escape sequence (OSC 52, the clipboard) written to the terminal when
the user listed or accepted it. Both go through `sanitise_filename` now;
the apps already received the sanitised name (`android_bridge/files.py`).
`tests/test_terminal_prints_others_text_sanitised.py` (now 5); the old
code fails the new test.

And a contact's presence `<show>`: the `[presence]` line sanitised the
status text but printed `<show>` as sent, and RFC 6121 gives it only four
values (away, chat, dnd, xa). Anything else now reads "available".
(Only from a contact the user asked to see: J10.) The same test file (now
6); the old code fails the new test.

And at the source, for both apps and the terminal: a secure group's room
address (`android_bridge/groups.py` `_ROOM_RE`, which every invitation and
fingerprint announcement passes) refused whitespace, `@`, `/` and `|` but
not C1 controls or bidirectional controls -- a right-to-left override in an
invitation's room could make one room's address read as another's in the
invitation dialog. No valid address holds one, and such an invitation is
now refused as malformed. `tests/test_group_room_address_has_no_controls.py`
(7); the old pattern fails five.

## J17 — One line in an IRC channel made every OTRv4+ client there start a handshake

**Status: RESOLVED (found and fixed 2026-12-31, maintenance round 20;
client 10.34.18). The terminal IRC client.**

The IRC client handed any PRIVMSG holding `?OTRv4` to OTR, whoever it was
addressed to. A handshake or a query posted to a channel reached every
OTRv4+ client in it, and each answered privately: one line, and the whole
channel -- on irc.postman.i2p's #otr, most of it -- started post-quantum
handshakes with the poster at once, an amplification of CPU and I2P
traffic. Nothing was disclosed (an answer is what a private message would
have drawn), but OTR is between two people. A frame sent to a channel (a
target starting `#`, `&`, `+` or `!`, which no nickname does: RFC 2811,
`IRC_CHANNEL_PREFIXES`) is now ignored; one sent to us goes to OTR as
before, and ordinary channel text is shown as before.
`tests/test_irc_otr_only_in_private.py` (6); the old code fails four.

Follow-up (2026-12-31, round 24): the WeeChat plugin
(`client/weechat_otrv4plus.py`, script version 1.3) skipped only targets
starting `#`, so a frame posted to an `&`, `+` or `!` channel still drew an
answer from every plugin user there, and (since J25) marked the poster as
OTR. It now skips all four prefixes;
`tests/test_weechat_no_plaintext_after_otr.py` covers each, and the old
plugin fails three.

## I7 — The desktop let the image tools decide how to read the user's chosen picture

**Status: RESOLVED (hardened 2026-12-31, maintenance round 15). The desktop
app's own-picture choice.**

### What was wrong

A picture ImageIO cannot read (WebP, HEIC, AVIF, JPEG XL) is converted by
an image tool already on the computer: ImageMagick (`magick`, `convert`),
`dwebp` or `ffmpeg`. Each was handed the file as it was, and the chooser
takes any file. ImageMagick and ffmpeg choose a reader from a file's
contents or name, and some readers follow instructions: ImageMagick's SVG
and MVG can draw other files into the picture (`text:`, other images),
PostScript runs in Ghostscript, an ffmpeg playlist (HLS, concat) reads
other files. The result is the user's picture, published to every contact
who sees their presence. A picture somebody sent, saved and chosen as one's
own is exactly such a file.

How far it reached depends on the tools' versions and their policy files.
Tried on Ubuntu 24.04's ImageMagick 6.9.12 and ffmpeg 6.1.1: MVG is read
only when named explicitly (`MVG:` drew the other file; a `.mvg` or a
`.webp` name did not), ffmpeg refuses a playlist without its own
extension, and SVG went to `rsvg-convert`. Other builds differ (ImageMagick
7 ships an open policy, and SVG is read by name or content everywhere), and
the decoders themselves -- libwebp's CVE-2023-4863 among them -- are what a
crafted file attacks first. Not reached: a contact's picture, which the
engine's bounded decoder reads and the desktop builds from pixels.

### The fix

`desktop/.../ConvertibleImage.kt`: only WebP (`RIFF....WEBP`), HEIF/HEIC
and AVIF (an `ftyp` box whose brands say so, read within the box's own
size) and JPEG XL (its codestream or container signature) go to a tool,
told by their first bytes, never their name. Every command names its
reader: ImageMagick's coder prefix (`WEBP:`, `HEIC:`, `AVIF:`, `JXL:`),
`dwebp` for WebP alone, ffmpeg's demuxer with `-protocol_whitelist file`
and a `file:` input. Anything else (SVG, MVG, PostScript, playlists,
video) is refused before a tool runs; the user sees "That picture could
not be read." The result is still squared, scaled to 96 px and re-encoded
from pixels, as before.

Run for real here: a WebP, an AVIF, a HEIC (libheif with libde265) and a
JPEG XL convert through the new commands (`convert` for the first three,
ffmpeg for WebP, AVIF and JPEG XL); MVG, SVG and a disguised `.heic` are
refused before any tool.

### Regression gate

`desktop/src/test/kotlin/org/otrv4plus/desktop/ConvertibleImageTest.kt`
(4): each format told by its first bytes; drawing instructions, SVG,
PostScript, playlists, MP4, AVI and nothing at all refused whatever they
are called; brands past the `ftyp` box not read; every command names its
reader, ffmpeg's as input options before `-i`.
`tests/test_i7_desktop_converters_name_their_reader.py`: `Avatars` reaches
a tool only through `ConvertibleImage`.

## I8 — The desktop decoded a server's CAPTCHA and received PNGs with an old libpng

**Status: RESOLVED (hardened 2026-12-31: PNG and GIF in maintenance round
15; JPEG and WebP in round 18, desktop 0.18.18). The desktop app.**

### What was wrong

The desktop decodes pictures with Skia, which Compose bundles (Skiko
0.8.18, held with Compose: D6 #29/#32), in its own process: a registration
CAPTCHA (PNG, JPEG or GIF, at most 256 KiB, from a server that has proved
nothing yet), a received picture opened in the viewer (JPEG, PNG, GIF or
WebP, from an SMP-verified contact), and that picture's header for the
Metadata tab. Android decodes all of these in ImageDecodeService's
isolated process; the desktop has no such process. Skiko 0.8.18's Skia is
a 2024 build, so its libpng is older than 1.6.56, which fixed a
use-after-free in png_set_tRNS and png_set_PLTE (CVE-2026-33416, High),
code every decoder runs on a palette or transparency chunk. (CVE-2026-33636,
in the ARM Neon palette code, does not apply: the desktop ships for x86-64
only. CVE-2026-25646, in png_set_quantize, is not code Skia calls.) The
exact libpng inside Skiko 0.8.18 could not be read here: Maven Central
refuses this session.

### The fix

`desktop/.../JavaImage.kt`: PNG and GIF, told by their first bytes, are
decoded by the JDK's own readers (`com.sun.imageio.plugins.png` and
`.gif`, written in Java; a plugin on the class path is never chosen),
the size read from the header alone and refused past the limit unread,
subsampled to at most 16 MP, and kept in memory (ImageIO's default stream
for an InputStream caches it in a temporary file, which a received picture
must never reach). The CAPTCHA (refused past 4 MP), the viewer and the
Metadata tab's size take this path first; JPEG and WebP still go to Skia.

### Checked: the JDK's reader and compressed chunks

libpng caps what a compressed text chunk may inflate to (about 8 MB); the
JDK's reader has no such setting, so it was tried: on OpenJDK 21.0.13, an
8x8 PNG carrying a zTXt, a compressed iTXt or an iCCP chunk that inflates
to 400 MiB, RGB and palette both, decodes through JavaImage in
milliseconds with a few MiB of heap -- none is inflated on decode.

### Follow-up: JPEG and WebP in a separate, sandboxed process (desktop 0.18.18)

Until this, JPEG (libjpeg-turbo) and WebP (libwebp) inside Skiko 0.8.18,
as old as its libpng, decoded a JPEG CAPTCHA and any JPEG or WebP a
verified contact or a group member sent and the user opened, in the
desktop's own process. The JDK's own JPEG reader is native code too, so
moving JPEG to it would not have taken native code out of the path.

Now `ExternalImage`
(`desktop/src/main/kotlin/org/otrv4plus/desktop/ExternalImage.kt`) hands
them to the system's `djpeg -pnm` and `dwebp -pam`: the distribution's
libjpeg-turbo and libwebp, with its security updates, in a process of
their own. The picture goes in on stdin; the pixels come back on stdout as
PNM or PAM, read strictly in Kotlin (8 bits, grey, RGB or RGBA, exactly as
many bytes as the header says); the width and height are read here first,
from the header, in Kotlin, and a picture past the limit is refused before
anything runs. A larger one is scaled down by the tool while decoding
(djpeg's M/8, dwebp's -scale). A tool that is slow (10 s), fails, or
writes more than the pixels asked for shows nothing. The environment is
empty, stderr discarded, the working directory `/`.

Where bubblewrap works -- installed, user namespaces allowed, the tool
under /usr -- the tool runs in its sandbox: every namespace new (no
network), a new session (no TIOCSTI into a terminal), no capabilities,
`/usr` read-only and nothing else of the system or the home directory, an
empty environment. That is found once per format by decoding a 2 x 1
probe; where it fails the tool still runs, as a separate process. So a
decoder bug reaches neither the conversations in the app's memory nor,
sandboxed, the user's files or the network.

Nothing falls back to Skia: without `djpeg` or `dwebp` the preview says
which tool is missing and from which library, and the other tabs still
work. The CAPTCHA is decoded off the window's thread
(`captchaBitmap`, in `produceState`), so a slow tool cannot freeze the
window. The installer brings the tools and bubblewrap on every system it
installs for (apt: libjpeg-turbo-progs webp bubblewrap; pacman:
libjpeg-turbo libwebp-utils bubblewrap; dnf: libjpeg-turbo-utils libwebp-tools
bubblewrap; zypper: libjpeg-turbo libwebp-tools bubblewrap; xbps:
libjpeg-turbo-tools libwebp-tools bubblewrap), and CI checks each; on
Qubes the chat template installs them and the desktop package recommends
them.

Skia now decodes only the app's own icon, from its own jar.

Residuals: without bubblewrap, or where user namespaces are refused, a
decoder bug runs as the user, in a process of its own: it cannot read the
app's memory where ptrace is limited to descendants (Yama's default on
Ubuntu, Debian, Fedora and Arch), but it can read the user's files and
reach the network. Some pictures Skia showed are not shown: an animated
WebP (dwebp reads no animation), a CMYK or 12-bit JPEG (djpeg writes no
8-bit RGB of them); the preview says it could not be decoded.

### Regression gate

`desktop/src/test/kotlin/org/otrv4plus/desktop/JavaImageTest.kt` (5):
PNG and GIF read in Java; the JDK's readers are the ones registered; JPEG,
WebP and anything else are not taken; a 100,000 x 100,000 claim and a real
picture past the limit refused; subsampling within the limit at the
smallest step. Leaving out the refusal, the subsampling or GIF fails it.
`tests/test_i8_desktop_decodes_png_and_gif_in_java.py`: no Skia decode of
outside data remains (the app's own icon is the one), the viewer and the
CAPTCHA take the Java path first, and JavaImage keeps to the JDK's readers
and memory.

The follow-up: `desktop/src/test/kotlin/org/otrv4plus/desktop/ExternalImageTest.kt`
(7): formats told by their first bytes; JPEG and WebP sizes from every
kind of header (baseline and progressive JPEG, lossy, lossless and
extended WebP) and none from a cut or broken one; PNM and PAM read
strictly (short, long, 16-bit, the wrong tuple type, a field twice, too
many pixels, an oversized number all refused); djpeg's and dwebp's scaling
within the limit; a 60,000 x 60,000 claim refused before any tool runs;
and real pictures decoded by the system's tools, scaled when asked, in the
sandbox (CI installs the tools and sets OTRV4PLUS_EXPECT_SANDBOX).
`tests/test_i8_desktop_jpeg_and_webp_out_of_process.py` (6): Skia decodes
only the icon; the viewer, its facts and the CAPTCHA go to Java or the
tools, the CAPTCHA off the window's thread; the tools run by path with an
empty environment, a timeout and no shell; the sandbox's arguments are
whole, and RUN HERE they leave only the loopback interface, no connection
out, no environment, no home directory, a read-only /usr and a session of
its own; the installer brings the tools on all five families and CI checks
them. Dropping `--unshare-all`, `--new-session` or `--clearenv` fails two
tests each.

## I9 — On the desktop, a copied message went into the clipboard history in plain text

**Status: RESOLVED (hardened 2026-12-31, maintenance round 15). The desktop
app.**

### What was wrong

Copy in a bubble's menu, Ctrl+C on selected text and cut from a text field
put the plain text on the system clipboard with nothing else. A clipboard
manager keeps what is copied: KDE's Klipper, Plasma's default and so
CachyOS's, writes its history to a file that outlives the session, so a
message copied out of a private chat reached the disk in plain text.
Android marks the same copy sensitive (`SensitiveClipboard`); the desktop
did not mark it at all.

### The fix

`desktop/.../SecretClipboard.kt` puts the text on the clipboard together
with `x-kde-passwordManagerHint: secret`, the mark password managers use,
which Klipper, CopyQ and others honour by keeping no history of it (AWT's
flavor map registers the native name; pasting is unchanged). Compose 1.7.3
copies only through `ClipboardManager.setText` (its selection, text-field
and context-menu code were read in the bytecode: nothing calls `setClip`),
so `SecretClipboardManager`, provided by `OtrTheme` around the whole app
(dialogs take the caller's composition locals), marks every copy. Nothing
else writes to the system clipboard. A manager that ignores the mark keeps
the text as before; GNOME has no such convention.

Run for real here under Xvfb: after a copy, `xclip -t TARGETS` lists
`x-kde-passwordManagerHint`, which reads `secret`, and the text pastes as
before; a plain `StringSelection` offers no mark. The whole desktop app
(98 sources, Compose 1.7.3, Kotlin 2.0.21 with the Compose compiler from
the local Gradle cache) compiles here with no error or warning.

### Follow-up: Android's selection copy (2026-12-31)

Android's Copy in a bubble's menu marked the clip sensitive
(`copySensitive`), but message bodies are selectable, and the text
toolbar's Copy over a selection went through Compose's `ClipboardManager`,
which writes a plain ClipData: the system's preview (Android 13+) showed
it outside FLAG_SECURE, and a keyboard's clipboard history could keep it.
`SensitiveClipboardManager` (ui/SensitiveClipboard.kt), provided by
Android's `OtrTheme`, sends every Compose copy through `copySensitive`;
paste is unchanged. It implements only `setText`, `getText` and `hasText`
(Compose 1.7's selection and text-field code copy through `setText` alone,
read in the 1.7.3 bytecode); it was type-checked here against Compose
1.7's interface, and CI builds the app. `setPrimaryClip` is called nowhere
else.

### Regression gate

`desktop/src/test/kotlin/org/otrv4plus/desktop/SecretClipboardTest.kt`
(2): the offer holds the text and the mark, and the mark goes out under
the name the managers read; leaving either out fails it.
`tests/test_i9_desktop_clipboard_marks_copies_secret.py` (4): the theme
provides the marking clipboard to the whole app, nothing else writes to
the system clipboard, both Copy actions use Compose's clipboard, and on
Android the theme provides the sensitive one and nothing else calls
`setPrimaryClip`.

## I10 — The apps' logs carried what the server sent, and the desktop's journal what the engine printed

**Status: RESOLVED (hardened 2026-12-31, maintenance round 15). Android
release builds and the desktop app.**

### What was wrong

Nothing in the apps configured Python's logging, so WARNING and worse from
any module went to stderr through logging's last-resort handler: logcat on
the phone (I3 quieted stdout there, not stderr), the system journal on the
desktop, kept on disk. slixmpp's records carry data: `Parse error: %r` is
the raw bytes the server sent when its XML does not parse -- addresses,
presence text, a stranger's plain-text message -- a timed-out request is
logged whole with its address, an unhandled error with the text the other
side wrote, and some plugins build the data into the message itself
(XEP-0050's "Error deleting adhoc command session: %s" % e).

And on the desktop, `desktop_bridge/host.py` pointed Python's stdout at
stderr to keep prints out of the protocol, so the journal also got what the
engine's terminal-client modules print -- the voice engine's "[voice]
calling <peer> -- waiting for an answer", "no answer from <peer>",
"identity of <peer> is not SMP-verified". I3 had assumed stdout was the
desktop's protocol channel; the host gives the protocol its own copy.

### The fix

`android_bridge/log_hygiene.py`: a handler on the root logger, which also
takes the place of logging's last resort, writes each record as its
template alone -- the format string without its arguments; for another
package's logger, a message that had no arguments (it may have been built
from data) is withheld; an exception by its type, without message or
traceback. It formats a copy, leaving the shared record to other handlers,
and needs nothing newer than Python 3.8. The phone's release build installs
it from `set_debug_logging(False)` (`app_calls._quiet_logging`, the gate of
`_quiet_stdout`); a debug build logs as before. The desktop's engine host
installs it at start, and its Python stdout now goes to /dev/null, as a
release phone's goes nowhere; native code writing to fd 1 still reaches
stderr, never the protocol. A crash that is not caught still prints its
traceback (not through logging), and the diagnostic trace keeps what a
report needs, as codes.

### Regression gate

`tests/test_i10_app_logging_writes_templates_only.py` (10): a template
keeps its wording and loses its data, and the shared record is untouched;
another package's message without arguments, or an object as the message,
is withheld; this project's fixed messages stay; an exception is named by
its type; installed, real log calls -- with arguments, with an exception,
on a logger with no handler that does not propagate -- write no data, and
removing it restores logging's last resort; the apps' real slixmpp stack fed
malformed XML logs "Parse error: %r" without the server's bytes; a release
phone installs it and a debug one removes it, the desktop and Termux are
left alone by the switch; and the desktop host, started for real in a
child process, prints nowhere and logs templates. Keeping the arguments,
leaving the last resort, the host's stdout on stderr, or the phone switch
without it fails one each.

## I11 — The desktop window could be written out in a crash dump, or read through Java's attach API

**Status: RESOLVED (hardened 2026-12-31, maintenance round 19; desktop
0.18.19). The desktop app.**

### What was wrong

The window -- the Compose app in its own JVM -- holds the conversations on
screen and the pictures open in the viewer, and starts the programs that
read others' JPEG and WebP (I8). The engine host already keeps itself out
of core dumps (RLIMIT_CORE 0; `desktop_bridge/host.py`); the window did
not:
- a crash left a core dump of it where the system keeps one (a core file;
  systemd-coredump on Fedora and Arch keeps one unless the core limit is
  0), and the JVM aborts on a fatal error, which is what makes the core
  (and what Ubuntu's apport collects whatever the limit);
- the JVM's crash report (`hs_err_pid<N>.log`, which holds raw bytes from
  the stack) was written to its working directory, the repository folder,
  and stayed there;
- the installer's launcher did not turn off Java's attach API, so any
  other program of the user's could load an agent into the running JVM
  (`jcmd`, `jattach`) and read everything in it. Yama's ptrace limit,
  which stops one process reading another's memory, does not stop this:
  the JVM opens the door itself when asked. The Qubes package's launcher
  already had `-XX:+DisableAttachMechanism`.

### The fix

Both launchers (desktop/install.sh's and the Qubes package's) now run the
JVM with:
- `ulimit -c 0`: no core file of it or of anything it starts (the decoders
  included), and systemd-coredump keeps none;
- `-XX:-CreateCoredumpOnCrash`: a fatal error ends the JVM without an
  abort, so there is no core at all for any collector, apport included;
- `-XX:ErrorFile` in the session's RAM runtime directory
  (`$XDG_RUNTIME_DIR/otrv4plus-desktop-crash-<pid>.log`, private to the
  user, gone at logout), or `/dev/null` when there is none;
- `-XX:+DisableAttachMechanism` (the installer's launcher too now).

Debugging a crash keeps the crash report while the session lasts; a core
needs the launcher's lines changed by hand.

### Regression gate

`tests/test_desktop_launcher_keeps_crash_dumps_out.py` (6) renders each
launcher as it is installed and runs it, started with core files allowed,
with a stand-in java that reports what it got: the core limit 0, the
attach API off, no abort's core, the crash report in the runtime
directory or `/dev/null`, the app's own arguments passed on; and checks
that CI still reads the JDK from the launcher's exec line, and that a JDK
takes the flags. Removing the `ulimit` from either launcher, or the crash
flags from the Qubes one, fails it; so does leaving the attach API on.

## X2 — Another account on the computer could pose as the I2P router

**Status: RESOLVED (hardened 2026-12-31, maintenance round 16). The desktop
app and the terminal clients on Linux.**

### What was wrong

The desktop app and the terminal clients reach I2P through the router's
SAM bridge, by default at 127.0.0.1:7656. On a computer with more than one
login account, any of them can listen there while the router is down --
after a reboot, before i2pd starts, or once it has stopped -- and the
clients connected to whatever answered. That program can answer NAMING
LOOKUP with the server's real destination, so X1's pin matches, open the
stream to the server itself and relay it: it reads every stanza the server
would (who the user talks to, presence, room traffic; messages stay
end-to-end encrypted), sees the SCRAM exchange to guess the password
offline, and can change what passes. Android's built-in router has its own
random port and a 128-bit session name (R7); an external router on Android
is one app among others, each its own account.

### The fix

`client/otrv4plus_samguard.py`: right after connect() and before a byte is
sent, the far end of that very connection is looked up in the kernel's
socket table (/proc/net/tcp and tcp6 list every socket with its owner's
uid; an accepted socket carries the uid of whoever opened the listening
one), and a bridge belonging to another login account is refused, with
what to do. Root, system accounts (below UID_MIN in /etc/login.defs: a
packaged router's service user), nobody and the user's own account are
accepted. Checked at the four places a SAM connection opens: the client's
bridge socket (the apps' and the terminal's sign-in), its availability
probe, the tunnels' sam_open (calls, group calls, the warm path) and the
apps' probe, which reports `foreign_bridge`. Not checked off Linux, on
Android (every app is its own uid, and apps may not read the table), for a
bridge on another machine, or when the table cannot be read -- as before.
A router run under a dedicated account made as an ordinary user (useradd
without -r) is refused too; the user who set it up can accept it by naming
its uid in `OTRV4PLUS_TRUSTED_BRIDGE_UID`, which the refusal mentions and
only their own environment can set.

Tried for real here: a fake bridge run by a second, unprivileged account
(uid 1501) on 127.0.0.1 is refused; one run by the user's own account is
accepted.

### Follow-up: the SAM datagram port (2026-12-31)

Calls send their media as SAM datagrams to the router's UDP port
(127.0.0.1:7655), and every datagram names our SAM session -- R7's
128-bit secret: a program there would learn it and could then use our
session through the real bridge. i2pd binds both ports together, so this
needs a router that binds them separately (Java I2P) or a UDP port taken
before the router started. `check_datagram` reads the owners of every
socket bound where those datagrams go (that address, or every address)
from /proc/net/udp and udp6, and refuses another login account's, once
when a call's media starts and when a group call's session opens or is
rebuilt -- never per datagram. Both look after their SAM datagram session
exists and before its first datagram (the group call looked before
creating its session until rc.265): Java I2P binds the port with its first
datagram session, so before that nobody may hold it, and another account
could take it between an early look and the router's bind. A refused
group call session is closed; a refused rebuild keeps the session it would
have replaced.

### Residual: an external router on Android

On Android every app is its own account and apps may not read the socket
table, so nothing is checked there. The built-in router (the default)
listens on a port chosen at random when it starts, with a 128-bit session
name (R7), so no other app can be waiting where the app connects. An
external router -- i2pd in Termux, the I2P app, Orbot for Tor -- is
reached at its fixed loopback port, and while it is not running another
app can listen there and relay the connection as above. Use the built-in
router where that matters; the terminal client in Termux is the same case.

### Follow-up: Tor's SOCKS port (2026-12-31)

The same holds for a .onion server reached through Tor's SOCKS port
(127.0.0.1:9050): a program in Tor's place can run its own Tor, relay the
stream to the onion service and read it. `socks5_connect` (both clients'
Tor route) checks the far end before the SOCKS greeting, and the apps'
Tor probe reports `foreign_bridge`; a system Tor runs as its own system
account and is accepted. The message names the port and how to start Tor.

### Regression gate

`tests/test_x2_sam_bridge_of_another_account_is_refused.py` (23): the
owner of a real local connection read from the kernel's real table; another
account simulated by a copy of that table with the bridge's uid changed
(CI cannot make a second account); the owner read from this connection's
own row when another client's row says otherwise; root, a system account
and nobody accepted; another machine, Android and an unreadable table not
checked; IPv6 and mapped addresses; each of the four SAM connection points
refusing before HELLO; the SOCKS connect refusing before its greeting, the
apps' Tor probe, and the owner read through asyncio's socket; the datagram
port's owners read for a real UDP socket, on its address and on every
address, a foreign owner refused, the group call checking once its
session exists (closing a refused one, keeping the old one on a refused
rebuild, never per datagram) and the call before its first datagram.
Accepting a foreign owner, matching the wrong row, sam_open, the SOCKS
connect or the group call without the check fails one each.
