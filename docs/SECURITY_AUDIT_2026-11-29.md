<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- Copyright (C) 2025-2026 muc111 -->

# Security audit, 2026-11-29

The two passes before this one ([AUDIT_2026-11.md](AUDIT_2026-11.md),
[RED_TEAM_2026-11.md](RED_TEAM_2026-11.md)) covered the whole app and the
network around it. This one goes deeper on four things: the encryption
itself (double ratchet, SMP, the handshake and deniability), crashes and
memory corruption reachable by a peer, known CVEs in everything the app is
built from, and native code a sender's bytes reach. It describes the code at
`rc.212` and the fixes in `rc.213`.

Like every audit here it is the developer's, AI-assisted, and not an
independent one.

## How it was done

- **Dependencies.** Every pinned version (904 crate versions in the five
  `Cargo.lock` files, the APK's Python lock, the desktop's 136 Maven
  artifacts, the Android app's direct dependencies) checked against OSV's
  published database. The OSV API is unreachable from the audit environment;
  its bulk export is not, so the check ran offline against the same data.
- **Hostile input against the shipped core.** `tests/hostile_core.py`
  mutates real messages and sends them, with junk and boundary values, to
  every entry point of the Rust core that a peer's bytes reach: ratchet
  decryption (both paths), file chunks, SMP (all four messages), ML-DSA,
  Ed448, ring signature and ML-KEM checks, call media, group-chat (MLS)
  messages and Welcomes, the Opus decoder, and the `.otrv` container. It
  runs against a release build, where a Rust panic aborts the process.
  About 160 million calls during the audit; each CI run now repeats a short
  pass (`tests/test_core_hostile_input.py`).
- **Hostile input above the core.** About 190,000 mutated handshake, data,
  SMP and fragment messages into `EnhancedSessionManager.handle_incoming_message`,
  the entry point for everything a peer sends, watching for an exception
  escaping, a slow call, or memory growth.
- **Reading the code** of the double ratchet, SMP, the DAKE and the ring
  signature with an attacker's questions, and reproducing anything that
  looked wrong before calling it a finding.

## Found and fixed

| | Attack | Who can do it | Fixed by |
|---|---|---|---|
| F1 | One forged message, sent before a session's first genuine one, stops the session receiving | The server, or anyone it lets claim the contact's address | `Rust/src/ratchet.rs`, `client/otrv4+.py` |
| F2 | Unlimited online guesses at a stored auto-respond SMP passphrase | Anyone holding a session under the contact's address with their own key: the server, or an impostor at first contact or after a key change | `client/otrv4+.py` (SMPAutoRespondStorage), `client/otrv4plus_session_smp.py` |
| F3 | A crafted picture reaches the phone's native image decoders in the app's own process | A contact who sends a picture the user opens; the server, at sign-up (CAPTCHA) | `ui/ImageDecodeService.kt` (isolated process) |
| H1 | (hardening) an SMP proof was accepted in more than one encoding | Anyone in an SMP run | `Rust/src/smp.rs` |
| D1 | (dependency) RUSTSEC-2026-0620, curve25519-dalek, published the day of the audit | n/a: not built into the app | `Rust/Cargo.lock`, `.cargo/audit.toml` |

### F1. A forged first message ended the conversation

The first message a session receives fixes the contact's ratchet key. The
Rust core and the Python adapter both took that key from the message's
header before checking the message. A forgery that arrived first was
rejected, as it should be, but the key it named stayed. The genuine first
message, under the contact's real key, was then taken for a DH step it never
made and failed, and so did every message after it. One packet, and the
conversation could not be read until OTR was restarted. Reproduced before
fixing: the genuine message and every later one failed.

The rest of the receive path already followed the rule this broke
("authenticate before changing anything"). The key is now recorded only once
a message authenticates, in both layers; either fix alone left the session
broken, because the other layer still held the forged key.
Tests: `ratchet::tests::a_forged_first_message_does_not_fix_the_peers_key`,
`tests/test_ratchet_first_message_forgery.py`.

### F2. An auto-answered SMP is a guess for whoever asked

On the terminal clients a passphrase can be stored for auto-respond, so that
SMP is answered while the user is away. Each SMP run tells the side that
started it whether its passphrase matched. The Rust engine allows three
failed runs, but each new session brings a new engine, and the stored
passphrase was bound into every session. Someone holding sessions under the
contact's address with a key of their own could open session after session
and have every guess answered: up to 15 a minute at the app's own handshake
limit (five a minute per sender), until one matched and the client marked
them verified.

The store now counts the runs it answered for each contact. After three
"no match" results in a row it stops answering for that contact, says why,
and the next SMP waits for the user. Storing the passphrase again (the
user's own act) turns it back on; a match resets the count; runs the user
answers by hand are not counted. The Android app never auto-responds and is
unaffected. Tests: `tests/test_smp_auto_respond_budget.py` (fails on the
previous code).

### F3. Received pictures were decoded next to the keys

RED_TEAM_2026-11 listed this as known and not fixed (item 7). JPEG, PNG, GIF
and WebP are parsed by native code a sender reaches: CVE-2023-4863, a heap
overflow in libwebp, was exploited through images sent over messengers
(BLASTPASS), and Android's BitmapFactory decodes WebP with that library.
Received PDFs were already rendered in an isolated process; pictures, and
the sign-up CAPTCHA a server sends before it has proved anything, were
decoded in the app's own process, next to the decrypted messages and keys.

They now go to `ImageDecodeService`, declared `isolatedProcess` like the PDF
renderer: no permissions, no access to the app's files, no network. It reads
at most 64 MB, decodes at most 2048 pixels a side, and hands back raw pixels,
which the app reads with fixed bounds and never decodes. The size the
Metadata tab shows is read there too. Tests: `tests/test_image_isolation.py`,
which also fails the build if image decoding reappears anywhere in the app's
process, apart from the two cases below.

**Needs a phone test before release:** open a received JPEG, PNG, GIF and
WebP; sign up on a server that sends a CAPTCHA.

### H1. One SMP proof, one encoding

A proof response longer than 384 bytes was cut to its low 384 bytes, and a
response `d + q` verified exactly as `d` (the generator has order q). That
gave an attacker nothing they could not send directly, but SMP should accept
only what it would send, as libotr requires. Challenges and responses must
now be values in [0, q) in at most 384 bytes. Test:
`smp::tests::a_proof_response_has_exactly_one_accepted_encoding`.

### D1. curve25519-dalek, RUSTSEC-2026-0620

Published at noon on the day of the audit: on the AVX-512 backend, a scalar
multiplication with an attacker's point can be wrong. The app is X448/Ed448
and does not build this crate; it is in the lock files only through
OpenMLS's optional reference providers, and the bug needs a nightly compiler
or an explicit build flag besides. The 5.x lock moved to the fixed 5.1.0;
4.1.3 stays because the crates that pull it require 4.x. It is listed with
its reasons in both `.cargo/audit.toml` files, and CI's check that ignored
advisories are not in the shipped build now covers it.

## Tried, and held

**Panics and memory safety.** No panic from any of the ~160 million hostile
calls. The core, the group-chat crate and the codec wrapper forbid or confine
`unsafe`; the core's parsers use checked slicing; counters use checked
arithmetic; lengths from the wire are capped before allocation. No exception
escaped `handle_incoming_message` in ~190,000 hostile messages; the slowest
took 27 ms.

**Double ratchet.** Every path authenticates before it changes state (apart
from F1). Skipped keys are capped at 1000 per message and 2000 held; replays
are refused; a skipped key is used only after its message authenticates; the
header is in the AEAD's associated data; X448 refuses low-order points and
all-zero results; an ML-KEM ciphertext is decapsulated without spending the
key until the message authenticates; nonces are random per message under a
key used once; keys are wiped on every exit path.

**SMP.** Every group element is checked to be in [2, p-2] and in the
prime-order subgroup; every zero-knowledge proof is verified and compared in
constant time; the secret's exponents are drawn without modulo bias; the
modular exponentiation and the proof responses are constant-time; a run
expires after 45 minutes; three failures per engine with a 30-second wait.
**Corrected in rc.216:** every proof SMP carried was verified, but two that
OTRv4 requires were not carried, and a verification could be forged
(addendum 2).

**Handshake and deniability.** Profiles are signature-checked and refused
once expired; X448 keys are validated; the ring signature accepts only
canonical scalars and refuses small-order and torsion keys. Message content
is deniable by MAC-key revelation; at rc.212 that two identities talked was
not (the ML-DSA-87 signature in the handshake, accepted for post-quantum
authentication). Both are stated in [DENIABILITY_LAYERS.md](DENIABILITY_LAYERS.md),
and the app's wording claims no more (`tests/test_deniable_wording.py`).
**Changed after this audit, in rc.214:** the owner chose deniability over
post-quantum authentication, and protocol v3 removes the ML-DSA-87
signatures from the handshake (item 1 below).

**Dependencies.** No advisory against anything the app builds, other than
those already decided in the `audit.toml` files (each checked again to be
outside the shipped build). The APK's Python packages and the Android app's
direct dependencies: none.

## Addendum: the v3 handshake (rc.214), reviewed for rc.215

rc.214 removed the ML-DSA-87 signatures from the 1:1 handshake (SPEC §4.3).
This pass asks of the new handshake what an attacker would.

- **Who authenticates whom.** The responder: the DAKE2 MAC is keyed from
  `dh3`, which needs the private half of the prekey in the responder's
  profile, and the profile's Ed448 signature (checked in Rust) binds that
  prekey to the identity. The initiator: the ring signature over
  `KDF_1(0x05, DAKE1 || DAKE2)`, under the two identity keys.
- **Unknown key share / misbinding.** Swapping the initiator's profile in
  DAKE1 changes `dh2` on one side only, so the initiator's MAC check fails;
  the ring signature covers both profiles. Held.
  *Correction, 2026-12-03 (maths review): not held.* The swap above used the
  attacker's own prekey. An attacker who signs a profile naming its own
  identity and the initiator's public prekey changes no key material, so
  the MAC check passes, and it answers with a DAKE3 of its own: the
  responder then holds the initiator's session under the attacker's
  identity. Open as docs/SECURITY_ISSUES.md K1, with an asserted test;
  fixed 2026-12-30 (the DAKE2 MAC covers DAKE1).
- **Replay.** Every message is bound to the other side's fresh ephemeral
  X448 and ML-KEM keys. A DAKE3 from another handshake is refused
  (`tests/test_dake3_rust_authority.py`). Held.
- **Key-compromise impersonation.** With the responder's identity key, an
  attacker can make a ring signature the responder accepts (the price of a
  2-member ring) but cannot compute the session keys without the initiator's
  prekey or the responder's ephemeral, so the session is unusable to them.
  With the responder's prekey, an attacker can pose as the responder; the
  prekey is sealed in the same record as the identity key, so this is the
  same event as losing the identity. Stated, not changed.
- **Reflection (fixed).** A DAKE1 or DAKE2 carrying our own identity key was
  processed. The attacker could not finish the handshake, but nothing
  legitimate is us and a ring of one key twice is no ring: both are now
  refused, and `verify_dake3` refuses such a ring.
  Test: `dake::deniable_handshake_tests::a_peer_presenting_our_own_identity_is_refused`
  (fails without the check).
- **Hostile input.** `tests/hostile_core.py` gains a `dake` target: mutated
  real DAKE1, DAKE2 and DAKE3 against the Rust state machines, with a check
  that no DAKE3 but the genuine one verifies. About 1.9 million calls here (four 10-minute runs against a release build): no panic, and no forged DAKE3 verified. CI repeats a
  short pass. The advisory `old_protocol` hint, which reads an
  unauthenticated message, never raises
  (`tests/test_deniable_handshake_v3.py`).
- **Not post-quantum.** Authentication is classical (SPEC §10.1). That is
  the decision of rc.214, not a finding.

## Addendum 2: what the SMP review missed, and a mutation check (rc.216)

**The SMP paragraph under "Tried, and held" was wrong.** It checked that each
proof SMP carried was verified; it did not check SMP against the list of
proofs the OTRv4 specification's SMP requires. Two were missing. SMP3 carried no proof that Pa
and Qa were built from one exponent and the initiator's secret (cP, D5, D6),
and the proofs for Ra and Rb showed knowledge of *an* exponent for the base
Qa/Qb, not that it was the one in `g3a` or `g3b`. The responder's final
comparison reads Pa, Qa and Ra, all chosen by the initiator, so an initiator
who did not know the secret could send `Qa = Qb·g^t`, `Pa = Pb·g3^t` and
`Ra = g3a^t` for any t: `Ra^b3 = g3^t = Pa/Pb`, and the responder reported
the run as verified. The ML-DSA-87 layer does not help: the initiator signs
its own SMP3.

- **Who could:** anyone holding a session under the contact's address (the
  server, or an impostor at first contact or after a key change) who started
  a check that the victim answered. A check the victim started was not
  affected: the initiator's own Pa and Qa are honest, and it computes the
  comparison itself.
- **What it gave them:** the verified state, which on Android also clears a
  key-change block on calls, files and groups (`_accept_key_after_smp`).
- **Fixed, wire 0x04** (docs/SPEC.md §6.5, §6.6.2, §6.6.3): SMP3 carries the
  Pa/Qa proof, Ra and Rb carry two-base proofs bound to `g3a` and `g3b`, and
  every challenge also hashes its statement. 0x04 is the only version sent or
  accepted, so a peer still on 0x03 is refused as a version mismatch, which
  Android now says in words (`smp_version_mismatch`) rather than as a failed
  answer. Tests: `Rust/src/smp.rs`, `hostile_smp_tests` (the forged SMP3 with
  and without a guessed proof, an Ra and an Rb under another exponent,
  tampered Pa/Qa and Pb/Qb proofs). Before the fix the forged SMP3 verified.

**How it was found: by removing checks.** Each security check in the DAKE,
the ring signature, SMP and the double ratchet was taken out in turn and the
crate's tests run; a check whose removal no test noticed is a check nothing
guards. 27 checks, 15 noticed. The 12 that were not:

| Check | Where | Now |
|---|---|---|
| D4 profile signature (audit H3) | `dake.rs` `extract_identity_from_profile` | killed: a changed DAKE1 profile, and a responder answering under another identity with a correct MAC |
| D6 degenerate identity key | same | equivalent: the Ed448 library refuses the identity key at verification and torsion at decoding; kept as the second layer `a_profile_under_the_identity_point_is_refused` pins |
| D7 `verify_dake3` in `process_dake3` | `dake.rs` | killed: a changed DAKE3, and one from another handshake |
| D8 DAKE3 role and phase | `dake.rs` | killed: a correctly signed DAKE3 before DAKE2, and one sent to the initiator |
| D11 DAKE2 phase | `dake.rs` | killed: a replayed DAKE2 |
| D15 DAKE1 type byte | `dake.rs` | killed: DAKE1 under four other type bytes |
| S1, S2 element range and subgroup | `smp.rs` | killed: 1 (in the subgroup, out of range) and p-2 (in range, not in the subgroup) |
| S4 share proofs | `smp.rs` | killed: each of c2, d2, c3, d3 changed |
| S5 Pb/Qb proof | `smp.rs` | killed: each of cP, D5, D6 changed |
| RT2 replay at a DH step | `ratchet.rs` `decrypt_new_dh` | killed: an earlier step's first message replayed |
| RT3 skip limit at a DH step | same | killed: a header claiming one more than the limit (unchecked, up to 2^32 derivations before authentication) |

The new checks (the Pa/Qa proof in SMP3, the Ra and Rb proofs and their
binding to `g3a`, `g3b`) were run the same way, and so were the Python fixes
of this release (a ratchet that will not start fails the handshake; a line
typed after a session ended is held): every one noticed. MLS: accepting a
composite signature on either half alone (Ed448 or ML-DSA-87), and joining
from a Welcome for a key package we do not hold, each failed a test. One
did not: the hybrid KEM's combiner (`Rust/mls/src/hpke.rs`) could leave out
the X448 or the ML-KEM shared secret while still hashing that half's
ciphertext, and all 77 MLS tests passed, the tamper tests included, while
group keys rested on one KEM. A test now recomputes the combiner from both
secrets (`hybrid_secret_is_the_documented_combiner_of_both_halves`); without
either secret it fails.

## Not fixed, or not covered

1. **That two identities talked was provable** (above). Closed in rc.214 by
   protocol v3, at a stated price: the handshake carries no long-term
   signature, and its authentication is classical (SPEC §4.3, §10.1).
   Post-quantum authentication that stays deniable (KEM-based) still needs
   review. In the same release group chats stopped being offered as
   deniable.
2. **The auto-respond count was kept in memory.** Restarting the terminal
   client started it again, so an attacker got three more guesses each time
   the user restarted. **Fixed in rc.215:** the count is sealed in the
   passphrase store with the passphrase (store format v3; v2 files still
   open). Tests: `at_rest::tests::a_v2_store_opens_and_the_v3_count_survives_a_reopen`,
   `tests/test_smp_auto_respond_budget.py::test_a_restart_keeps_auto_respond_paused`.
3. **Your own profile picture** was decoded in the app's process when you
   picked it (`OwnAvatar.kt`). You chose the file, but it may be a picture
   someone sent that you saved. **Fixed in rc.215:** it goes to the isolated
   decoder too (`ImageDecodeService`, `DECODE_ANY`), which reads any format
   the phone can and turns it upright; the app only crops and re-encodes
   pixels. Contacts' pictures never reach a native decoder (a bounded PNG
   decoder in Python). Test: `tests/test_image_isolation.py`. Needs a phone
   test: set a JPEG, a HEIC and a portrait photo as your picture.
4. **libopus** (C) decodes call audio. Only a contact can reach it: frames
   are authenticated before they are decoded. It took millions of hostile
   frames here without a crash, and is fuzzed continuously upstream; this is
   not proof of no memory bug.
5. **Not in the CVE check:** the CPython and OpenSSL that Chaquopy puts in the
   APK, i2pd, and Android's own libraries. Keep Chaquopy current; the phone's
   own updates cover the rest.
6. **Desktop build-time Kotlin 2.0.21** (CVE-2026-53914), as AUDIT_2026-11 O4.
7. **Not independently audited.**
