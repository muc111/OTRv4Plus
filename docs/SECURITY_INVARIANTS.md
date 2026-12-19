# Security Invariants

The rules OTRv4+ development must not break, and the test that fails when one
does.

This document is generated from `tests/security_invariants.py`, which is the
authoritative list. `tests/test_invariant_registry.py` fails if the two
disagree, if an invariant names no enforcing test, or if a named test module
does not exist. That last check exists because `VERSIONING.md` once claimed
the SMP wire byte was pinned by a test for a whole release before it actually
was, and nothing noticed: prose cannot be executed.

## How to read the status column

| Status | Meaning |
|---|---|
| `ENFORCED` | A test fails if the property is broken. |
| `PARTIAL` | Tested, but the test cannot cover the whole property. The limit is stated. |
| `INHERENT` | Guaranteed by a language or library mechanism rather than by our code, and pinned by a test asserting the mechanism is still declared. |
| `ACCEPTED` | A known limitation that cannot be fixed at this layer. The test pins the DOCUMENTATION, so the claim cannot silently strengthen. |

A `PARTIAL` or `ACCEPTED` entry with no stated limit is an `ENFORCED` claim in
disguise, and the registry test rejects it.

## The invariants

### INV-01 — SMP secrets are never at rest in plaintext.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_secret_at_rest.py`

Sealed with AES-256-GCM under an Argon2id-derived key, AAD b'smp_secrets_v1', written 0600 via atomic replace.

### INV-02 — Account passwords are never written to disk.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_secret_at_rest.py`, `tests/test_reconnect_reliability.py`

Collected with getpass, held only for the connection attempt, dropped afterwards.

**The desktop's reconnect copy** (2026-12-11, kept on the owner's conditions;
`android_bridge/reconnect.py`). To sign in again by itself after a drop, the
desktop engine keeps one more copy between the drop and the reconnect:

- **Storage.** A `bytearray` that is overwritten with zeros, not just
  dropped. That happens on Disconnect, Wipe, another account, closing the
  app, a refusal only the user can answer, and after 12 failed attempts in a
  row.
- **Refusals.** A refusal clears it before the status can show the refusal,
  so the prompt can never be answered from a stale copy.
- **Giving up.** After 12 failed attempts the controller is also
  disconnected, which releases the transport's and slixmpp's copies.
- **No other copies.** It cannot be printed, pickled, copied or put in JSON.
  No status, event, trace or report carries it. An attempt that raises is
  recorded by exception type only, and the exception is not kept.

**Crash dumps.** The engine sets its core limit to 0 before anything else
(`desktop_bridge/host.py` `_no_core_dumps`). Read from the Ubuntu 24.04
packages on 2026-12-11:

- At that limit the kernel writes no core file.
- systemd-coredump 255 keeps none ("the core dump will only be processed
  when the related resource limits are sufficient").
- **apport 2.28 does not honour it.** It puts the core into its crash report
  in `/var/crash` whatever the limit; the limit only governs a core file in
  the working directory. The engine runs as `python -m desktop_bridge.host`,
  which apport cannot resolve, so it files the crash under the packaged
  `/usr/bin/python3.x` and does report it. The report is readable by the
  user and root.

So where apport is enabled (Ubuntu's default), an engine crash can write the
engine's memory to disk: its keys, and the password while it reconnects. To
prevent it, disable apport (`sudo systemctl disable --now apport`), or delete
`/var/crash/_usr_bin_python3*` after a crash.

**The non-dumpable engine: a TEST SWITCH for now** (the owner, 2026-12-11).
Start the desktop with `OTRV4PLUS_NON_DUMPABLE=1 otrv4plus-desktop`; the GUI
passes its environment to the engine.

How it works:

- At start, before any key or password exists in the process, the engine
  calls `prctl(PR_SET_DUMPABLE, 0)` (`_no_core_dumps`).
- It fails soft. If the call is refused, the engine starts anyway, and the
  diagnostic report's device facts say so: `dumpable_restriction: off
  (prctl failed: EPERM)`, or `off (test switch ... not set)` when the switch
  is off. `core_limit` is reported the same way.
- It is off by default until desktop calls and voice notes have been checked
  with it on. Then the default flips and this paragraph changes.

What it closes:

- **Every crash collector.** The kernel checks the flag before it picks a
  collector, so no core goes to a file, systemd-coredump or apport, whatever
  `fs.suid_dumpable` says.
  - Shown on 2026-12-11 (kernel 6.18), first with a plain core file: a
    dumpable crash left a 5.4 MB core, a non-dumpable one none
    (`test_the_kernel_hands_no_core_of_a_non_dumpable_process`).
  - Then with a pipe helper standing in for apport, at `fs.suid_dumpable` 0
    and 2: the helper got the full core of every dumpable crash, including
    one with the core limit at 0, and was never called for a non-dumpable
    one.
- **Other processes of the same user.** They cannot ptrace the engine or
  read `/proc/<pid>/mem`, `maps` or `environ`.

What it does not close:

- Anything with root or `CAP_SYS_PTRACE`.
- kdump and other whole-memory kernel crash dumps.
- Swap and hibernation, which can write any page to disk.
- **Programs the engine starts.** The kernel makes them dumpable again at
  `exec`, and a third-party binary cannot be made to call `prctl`. They do
  inherit the core limit, which apport ignores. Two of them matter:
  - `secret-tool` receives the key-wrapping key on stdin when it is stored
    or looked up (`android_bridge/key_custody.py`).
  - `parec`/`pacat` carry call audio.

The audio caveat: the sound server checks the process that connects to it.
On the desktop those are the `parec`/`pacat` helpers, which are dumpable
again, so audio should be unaffected. That is to be shown on a desktop, with
a group call and a voice note, before the default flips.

To check on Ubuntu with the switch on:

1. The report says `dumpable_restriction: on`.
2. `cat /proc/sys/kernel/core_pattern` starts with `|/usr/share/apport`,
   which means apport is live.
3. `pkill -ABRT -f desktop_bridge.host` leaves nothing new in `/var/crash`
   (or in `coredumpctl list`).

Do not run step 3 without the switch except on a throwaway account: the
report it writes contains that engine's keys.

**Limit:** Dropping a Python str releases the reference but cannot overwrite the buffer.  Unfixable while credential handling is Python-side -- slixmpp for XMPP, otrv4+.py for IRC -- and not merely by moving storage into Rust, since getpass returns a str.  See INV-08.  Each reconnect attempt hands the controller a `str` too (slixmpp's SASL needs one), released when the attempt and its transport are done.

### INV-03 — No secret value reaches any log sink.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_log_boundary.py`

The session log is an allowlist of line shapes, not a denylist of patterns: a line is written only if it matches a known-safe form.

### INV-04 — No secret value is printed to the terminal or UI.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_secret_never_echoes.py`, `tests/test_log_boundary.py`

### INV-05 — Secret input does not echo, and the client never promises secrecy it did not achieve.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_secret_never_echoes.py`

termios ECHO is cleared with TCSANOW; the masking helper returns whether it took effect and the prompt wording follows that return value.

### INV-06 — Remote SMP messages may request local user interaction but can never capture arbitrary local input.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_no_remote_input_capture.py`, `tests/test_smp_guided_flow.py`, `tests/test_irc_guided_smp.py`, `tests/test_irc_smp_command_routing.py`, `tests/test_irc_smp_responder_resume.py`, `tests/test_irc_reconnect_preserves_otr.py`

A peer's SMP1 moves otrv4plus_smpflow.SmpFlow to AWAITING_LOCAL_CONSENT and no further.  The only edges into AWAITING_SECRET -- the state in which a typed line is read as a passphrase -- are local_secret_needed (the user typed /smp) and local_consent (the user typed y).  A chat message typed at a consent prompt is not y, so it is sent as a message.  BOTH clients since v10.23.0: the IRC client now uses the same SmpFlow rather than a second implementation, and test_irc_guided_smp.py walks otrv4+.py's inbound call graph for any path reaching _arm_secret_prompt -- the coverage SMP_UX_AUDIT.md asked for and which was missing while otrv4plus_xmpp.py alone was walked.  Since v10.23.2 the coverage also enters through handle_command on the class the program actually instantiates: v10.23.0 put the guided flow in a base-class dispatcher that the subclass shadows, so the masked prompt was unreachable for a whole release while every stub-level assertion about it passed.  Since v10.24.0 the responder path is driven against the real otrv4_core.RustSMP rather than a stubbed manager, and the other half of the property is covered too: an armed passphrase prompt does not outlive the transport it was armed for, because a prompt surviving a reconnect would make the user's next line a passphrase for a session that no longer exists.

### INV-07 — Rust-owned secret material zeroizes on drop.

**Status:** `INHERENT`  
**Enforced by:** `tests/test_rust_zeroization.py`

SecretBytes<N> and SecretVec derive ZeroizeOnDrop; their Debug impls print [REDACTED].

### INV-08 — Python does not receive long-lived private key material that Rust can own instead.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_release_guard.py`, `tests/test_rust_zeroization.py`, `tests/test_voice_rust_parity.py`, `tests/test_rust_owns_secrets.py`, `tests/test_secret_at_rest.py`, `tests/test_harness_audit.py`

Ed448 seeds, ratchet root/chain/brace keys, SMP scalars, voice media keys and the voice epoch root never cross the PyO3 boundary; the legacy getters are compiled out.

Android 0.6.0 closed the four that still did. The X448 shared secret of every DH ratchet step was returned by `X448KeyHandle.dh` and passed back to Rust; the method is gone and the ratchet agrees from key handles. The brace rotation's ML-KEM decapsulation key and shared secret were a Python `bytearray` and `bytes`; they live in `MlKem1024Keypair` and `brace_encapsulate`/`brace_decapsulate`. Both voice shared secrets and the voice decapsulation key were Python buffers; the exchange returns a `RustVoiceAgreement` that can only become a root. The ML-DSA-87 DAKE signing key was a `bytearray` for the life of the session; it is an `MlDsa87KeyHandle`.

The 0.6.0 production audit then removed the dead paths that still handled keys in Python: voice's Python ML-KEM fallback and HKDF derivations, the `MLKEM1024BraceKEM` key wrapper, the legacy DAKE branches and `_unpack_session_keys`, and the Python-key ratchet fallback. An Android SMP answer is bound into the Rust vault only (`bind_smp_secret`) and no longer persisted.

0.7.0 finished it for what lives on disk. The terminal clients' SMP auto-respond store used to decrypt into a Python dict of passphrases under a key derived in Python (argon2-cffi, or scrypt); it is now `otrv4_core.SmpSecretStore`, which reads the seed, derives the key, holds the passphrases and binds one into a session's vault entirely in Rust -- there is no getter. The Termux identity DEK is an `otrv4_core.FileDek`, read from its file by Rust. The unused Python key store and its `.device_seed` are gone, and argon2-cffi with them.

**Limit:** What is still a Python or JVM object is what Rust cannot own under this design, and none of it is key material Rust derives. (1) A passphrase or password the user types is a Python `str` (getpass, a prompt) or a JVM `String` (a Compose text field) before anything can copy it, and neither can be wiped. It is copied into Rust at once (SMP) or dropped when the connection ends (the XMPP password, which slixmpp's SASL needs on every reconnect and keeps in its own credentials dict, cleared with the client). (2) The per-message MAC key is returned to verify the outer MAC; OTRv4 publishes it after use by design, so its secrecy is short-lived, and it is not retained. (3) A Termux store written by the old scrypt fallback cannot be read and is moved aside, not migrated through Python.

### INV-09 — XMPP persistent identity and IRC ephemeral identity are separate stores.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_identity_and_tofu.py`, `tests/test_transport_isolation.py`

### INV-10 — An IRC run never writes identity, trust or fingerprint state to disk.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_transport_isolation.py`

OTRConfig.persist_identity and .persist_trust default False; TrustDatabase._save returns early when not persistent.

### INV-11 — TOFU never silently re-pins a changed fingerprint.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_identity_and_tofu.py`, `tests/test_irc_nick_session_diagnostic.py`

The mismatch branch keeps the old pin, offers no y/n, refuses voice, and requires an explicit /trust-reset.  Since v10.24.1 the nick-versus-identity boundary is asserted too: an OTR session is never re-keyed onto a new IRC nick, not even when the server authoritatively reports the rename.  Following a rename would mean encrypting to whoever holds a name now, and with sessions surviving a transport reconnect since v10.24.0 that is the one mistake that would turn a preserved session into a leak.  The old nick keeps the session, the new nick needs a new DAKE, and the user is told rather than left with a silent plaintext tab.

### INV-12 — Voice is authorised by cryptographic SMP verification alone.  Display or trust state cannot unlock it.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_voice_authorization.py`

_smp_verified reads only the engine's published predicates; both the outbound and inbound call paths consult it.

### INV-13 — Rejected media is classified by cause.  A missing key, a retired epoch, a replay and a failed AEAD tag are distinguishable.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_media_reject_classification.py`

Diagnosing rekey divergence requires telling 'we have no key for this epoch' apart from 'this packet is forged'.

### INV-14 — No home-grown cryptographic construction exists where the Rust core already supplies the primitive.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_no_parallel_crypto.py`

The hand-rolled SHAKE-256 stream cipher in otrv4plus_log.py was deleted at v10.13.1.

### INV-15 — Production builds expose no debug secret getters.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_release_guard.py`

legacy-dake-keys and test-only-kdf are off by default and build.rs refuses them without an explicit env opt-in.

### INV-16 — A rekey never leaves the two peers on media key states that cannot reach each other.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_rekey_divergence.py`

A receive key is retired only once the peer has demonstrably stopped sending under it.

**Limit:** Proven against the modelled message sequences, not against live I2P.  See the rekey analysis in SECURITY.md.

### INV-17 — A transport failure or degradation never selects a less private transport.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_transport_failclosed.py`, `tests/test_transport_policy.py`

Selection is by address suffix or explicit flag, checked before connecting, and contradictory flags exit rather than guess.  There is no fallback ladder and no latency-triggered switch: I2P that cannot carry a call means no call.

### INV-18 — The transport class is fixed for the lifetime of a call.  An endpoint may change within a class if the change is authenticated; a class change requires ending the call.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_transport_policy.py`

MEDIAPATH moves the media endpoint within the I2P class, authenticated from the committed epoch root -- which is what recovered the Wi-Fi-to-mobile transition.  The forbidden transitions are I2P->TLS, Tor->TLS and TLS->I2P; the matrix is an allowlist.

**Limit:** Enforced today by there being exactly one media transport class, so no cross-class transition is reachable.  The structural guarantee -- binding TransportClass into the voice transcript so a mismatched pair never keys -- is specified in TRANSPORT_POLICY.md section 5 and deferred until the I2P voice and rekey work completes live-device validation.

### INV-19 — A proxy route is never presented as anonymity, and a clearnet transport is never described as weak encryption.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_transport_policy.py`

Encryption, anonymity and routing are three properties, not three points on one scale.  A proxy is routing: the operator can log, identify, inject or be compromised.  Clearnet TLS 1.3 is strong encryption with no anonymity, and calling it 'less secure' teaches the wrong lesson.

### INV-20 — OTRv4+ client identification is display metadata.  It never authenticates, confers trust, or unlocks a capability.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_irc_names_list.py`

The blue /names marker comes from the realname (gecos) the peer's own client sent at registration and the server relayed in RPL_WHOREPLY.  Nobody checks it and nobody can: any user may put that string in their own gecos.  It answers 'is this peer likely to understand /otr' and nothing else.  The DAKE authenticates, TOFU pins identity, SMP authorises voice; the renderer is a pure function with no client to promote anything on.

### INV-21 — A /sendfile FileKey is generated, used and destroyed inside Rust.  Python never receives it.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_file_transfer_crypto.py`, `tests/test_file_transfer_boundary.py`

RustFileSender owns a fresh SecretBytes<32> per transfer with no getter; the wrapping key is derived inside Rust from the session's DAKE extra symmetric key and never materialises outside it.  Python holds a handle, an opaque 60-byte envelope and ciphertext.  The offer's wire form is checked for a serialised key, and the orchestration module is checked for any key-shaped name.

### INV-22 — A remote peer never chooses where a received file is written, and an unverified file is never placed.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_file_transfer_storage.py`, `tests/test_file_transfer_boundary.py`

The output directory is fixed locally and only a sanitised basename comes from the offer, so there is no peer-supplied path to traverse out of.  Placement happens by atomic rename only after the chunk tags, both hashes and the on-disk size all verify; any failure deletes the temporary file and drops the transfer.

### INV-23 — Every Rust dependency on the Python/Rust boundary is checked against known advisories, and the compiled artifact is what gets verified.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_dependency_advisories.py`, `tests/test_pyo3_boundary.py`

PyO3 is the boundary itself, so an advisory against it is an advisory against the boundary.  Cargo.lock is asserted at or above the fixed release AND the vulnerable code is asserted unreachable, because either alone rots: a version check hides that the reachability analysis has expired, and a reachability check leaves us on a known-vulnerable release.  test_pyo3_boundary.py then drives the installed extension module, not the source tree, so a conversion regression introduced by an upgrade is caught in the artifact that ships.

**Limit:** The advisory list is not fetched automatically; GHSA-36hh-v3qg-5jq4 is pinned by name and a new advisory needs a human to add it.  What the tests do enforce is that a remediated advisory cannot silently regress.

### INV-24 — No IRC message survives the connection it arrived on.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_irc_history_privacy.py`, `tests/test_irc_reconnect_preserves_otr.py`

Panel history is capped at 1000 messages and emptied at every boundary between one connection and the next -- disconnect, reconnect, /quit, process exit -- along with the unread counters, the recent-user sets and the terminal's own saved scrollback.  On I2P the point of a new session is that it is not linkable to the previous one; replaying the old conversation into the new one links them on screen whatever the transport did.

Since v10.24.0 this covers the DISPLAY only.  The reconnect path no longer zeroizes the ratchet or clears session_manager.sessions: an I2P SAM tunnel dropping is a transport event, not a security boundary, and treating it as one meant a blip destroyed every encrypted conversation and forced a restart.  The cryptographic state now survives a reconnect exactly as it always has in the XMPP client; the conversation on screen still does not.  /quit, shutdown and process exit remain real boundaries and still tear everything down.

**Limit:** A Python str is immutable and may be interned, so the purge drops the last reference rather than overwriting the characters: the bytes remain in freed heap until the allocator reuses them.  Unfixable for chat text while the UI is Python-side.  Material that must actually be destroyed is not kept here at all -- it lives in Rust behind zeroize().  See INV-02 for the same limit on passwords.

### INV-25 — The Monero-facing features are couriers, not wallets: no Monero key material exists in the client process, and no peer's data is written to disk.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_trade_courier.py`, `tests/test_tip_address_relay.py`

otrv4plus_trade.py relays opaque base64 between two wallets it does not run.  It opens no wallet file, reads no seed or spend or view key, derives no address and signs nothing -- a blob is checked for base64 alphabet and length and passed through verbatim, never parsed.  Its import list is asserted exactly (base64, hashlib, re, secrets, time, typing), so it cannot reach a daemon or a wallet at all, and its identifiers are walked for any key-, network- or wallet-shaped name.  State is in memory only and cleared on disconnect, /quit and process exit.  This is INV-08 in its strongest form: the keys do not cross the PyO3 boundary because they never enter the process.  otrv4plus_tip.py carries the same properties for a single address string: its import list is asserted exactly (json, os, re, tempfile, time, typing), it never validates the address -- an opinion about Monero's address format is one that starts rejecting valid addresses at a hard fork -- and a peer's address is held in memory only, never written to the store that holds your own.
### INV-26 — No Monero-facing exchange happens with an unverified or changed peer, in either direction.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_trade_courier.py`, `tests/test_tip_address_relay.py`

is_smp_verified(peer) is checked on EVERY trade message in both directions, not once when the trade opens -- otherwise a trade agreed at 09:00 and still running at 14:00 spans five hours in which a session teardown goes unnoticed while blobs keep flowing.  Fail-closed like INV-12: a predicate that raises counts as unverified.  The peer's fingerprint is bound when the trade opens and re-checked with it; a change cancels the trade and never re-pins, matching INV-11.  Binding is to the fingerprint and never to the I2P destination, which is TRANSIENT and changes every session by design.  /tip applies the same gate before either branch of its TLV handler: a RESPONSE matters at least as much as a request, because it is a string the client is about to show the user as somewhere to send money.
### INV-27 — Per-peer security state is reachable under exactly one key, whatever spelling of the JID is used.

**Status:** `ENFORCED`  
**Enforced by:** `tests/test_jid_canonicalisation.py`, `tests/test_presence_state.py`, `tests/test_removing_a_contact.py`

RFC 6122 makes the localpart and domain case-insensitive and the resource no part of an identity, so the same person arrives spelled several ways: typed into Add Contact, normalised by slixmpp on the server's echo, and carried per-device on a stanza.  `OtrMode` -- which decides whether a conversation may send in the clear -- was keyed by whatever string the caller passed, so a conversation that had asked for OTR reported that plaintext was permitted under three other spellings of the same peer:

    may_send_plaintext(bob@x.test       ) = False
    may_send_plaintext(Bob@X.test       ) = True   <-- LEAK
    may_send_plaintext(bob@x.test/phone ) = True   <-- LEAK

`OtrApp.canonical_peer` folds at the boundary and every public per-peer method applies it; `ChatState.bare`, `AccountScope.normalise` and `otrv4plus_presence._bare` fold identically.  Folding is one-way safe: it can merge two spellings of one account and can never split one or join two, and the tests hold both directions.

**Scope:** canonicalisation decides which BUCKET a peer's state lives in.  It is not consulted by the engine, does not touch key material, and never decides trust -- a fingerprint comparison is still byte-for-byte.  That is the boundary of the claim rather than a gap in it.

### INV-28 — Wipe & Exit destroys every session secret in Rust, and nothing it destroyed can be used or rebuilt afterwards.

**Status:** `PARTIAL`  
**Enforced by:** `tests/test_wipe_and_exit.py`, `tests/test_rust_owns_secrets.py`

Every Rust object holding a secret is told to zeroize before its Python reference is dropped -- ratchets, the ratchet DH handle, the pending brace keypair, SMP state and vault, in-flight DAKE state and any unconsumed `DakeOutput`, the identity and prekey handles, voice key schedules, file-transfer keys -- so the wipe does not depend on garbage collection; the tests hold references and check each object reports itself destroyed. The engine is wiped on the transport's loop thread, where unsendable DAKE outputs are created. A wiped engine, facade and controller refuse every entry point and emit nothing. On Android the vault's AndroidKeyStore key is deleted, which is cryptographic erasure of every sealed record. See [ANDROID_WIPE_AND_EXIT.md](ANDROID_WIPE_AND_EXIT.md).

**Limit:** Files the Python side wrote (the device seed, received files) are overwritten (one pass on flash, three on a rotational disk), unlinked, and the wipe verifies nothing is left (`tests/test_secure_file_destroy.py`); on flash that overwrite is best effort, because wear levelling may leave the old block until the controller erases it. No test can show that no copy of a key survives elsewhere in process memory; that is the Rust core's `ZeroizeOnDrop` contract, and the process exits after the wipe.

## Where secrets live

Updated on 2026-12-18. It was last updated at Android 0.6.0, when the ratchet
DH, the brace KEM, the voice agreement and the ML-DSA key moved, and had fallen
behind INV-08: 0.7.0 moved the at-rest keys into Rust, and the group (MLS)
rows were missing.

| Material | Owner | Representation | Wipeable |
|---|---|---|---|
| Ratchet root / chain keys | Rust | `SecretBytes<32>` | yes, on drop |
| DAKE session keys | Rust | opaque `DakeOutput` | yes, on drop |
| SMP secret scalar | Rust | `SecretVec` | yes, on drop |
| Ed448 identity seed | Rust | `SecretBytes<57>` | yes, on drop |
| Voice epoch root | Rust | `SecretBytes<64>` | yes, on drop |
| Voice media keys | Rust | `SecretBytes<32>` | yes, on drop |
| Voice X448 private scalar | Rust | `SecretBytes<56>` | yes, on drop |
| Ratchet DH shared secrets | Rust | computed from `X448KeyHandle`s inside the ratchet | yes, on drop |
| Brace ML-KEM decapsulation key and shared secret | Rust | `MlKem1024Keypair` / `SecretBytes<32>` | yes, on drop |
| Voice X448 / ML-KEM shared secrets | Rust | `RustVoiceAgreement` | yes, on drop |
| ML-DSA-87 SMP signing key (per run; the DAKE's long-term key was removed with v3) | Rust | inside `smp.rs` (`Zeroizing`) | yes, on drop |
| MLS group state (epoch secrets, the leaf's signature and HPKE keys) | Rust (`Rust/mls`, OpenMLS) | `SecureStorage`, sealed by `MlsClient` when persisted | yes, on wipe and on drop |
| Group call keys | Rust | `RustGroupVoice`, from the group's MLS exporter; no getter | yes, at hang-up and on drop |
| Identity sealing key (DEK) | Rust | `FileDek`, read from its 0600 file by Rust (0.7.0) | yes, on drop |
| Termux SMP auto-respond passphrases | Rust | `SmpSecretStore`; no getter (0.7.0) | yes, on drop |
| Per-message MAC key | Rust → Python | `bytes`, published after use by OTRv4 design | no, and not secret for long |
| SMP passphrase (typed) | Python → Rust | `str` → `bytearray` → Rust | the `str` cannot be |
| Account password | Python | `str` | **no** |
| Account password, desktop reconnect copy | Python | `bytearray` (`reconnect._Secret`) | yes: Disconnect, Wipe, another account, closing, a refusal, giving up |

The remaining Python rows are not oversights. The account password must be a
`str` because slixmpp's SASL path requires one, and the typed passphrase is a
`str` before anything else can touch it. Everything *derived* from them is
Rust-owned, and
`tests/test_secret_at_rest.py` pins those statements so they cannot quietly
become claims.

The account-password row is scoped, not permanent. It is unfixable **while
credential handling is Python-side** — slixmpp for XMPP, `otrv4+.py` for IRC —
rather than unfixable in principle. Note what a fix would actually take:
moving the *storage* into Rust is not enough, because `getpass.getpass()`
returns a `str` and the credential exists in that buffer before anything else
can touch it. The capture has to move too. slixmpp is a test dependency and
the production XMPP client is planned to be Rust-hardened; until that lands
this is a limitation, not a plan.

## Rules that follow from these

**Before changing a security-sensitive subsystem**, search the repository for
existing implementations, tests and documentation. Afterwards, search again
for duplicates and contradictions. Both halves matter: the Argon2id-in-the-core
claim survived a documentation-synchronisation pass because the table was read
and not checked against the source.

**Do not add a cryptographic construction** where the Rust core already
supplies the primitive (INV-14). The last one to try was a SHAKE-256 keystream
cipher in `otrv4plus_log.py`; it was deleted rather than re-based, because the
module did not need to encrypt anything.

**Do not let remote input decide what local input means** (INV-06). A peer
choosing when a prompt appears is a peer choosing what the user's next
keystroke does.

**A differential test must not compare an implementation with itself.** When
`VoiceFrameCrypto` began delegating to Rust, the parity test that had caught a
wrong length prefix started comparing Rust against Rust and a reintroduced bug
passed clean. Reference implementations in tests are built from primitives,
not imported from the module under test.

**Prove a secret changed without reading it.** Tests that used to compare
epoch roots byte for byte now compare the confirmation pair, which is a
deterministic function of the root and travels on the wire anyway. Where that
is not possible, assert the observable consequence — two calls that share a
media key produce identical ciphertext for identical plaintext.

**Encryption, anonymity and routing are three properties** (INV-19). A proxy
is routing: it moves who-sees-what, it does not remove it, and the operator can
log, identify, inject or be compromised. Clearnet TLS 1.3 is strong encryption
with no anonymity — calling it "less secure" is wrong and teaches the wrong
lesson. [TRANSPORT_POLICY.md](TRANSPORT_POLICY.md) holds the full policy,
including the transition matrix and the two fallback sequences that must never
exist.

**Identification is not authentication** (INV-20). The blue OTRv4+ marker in
`/names` is the realname the peer's own client sent at registration; the server
relays it and nobody checks it. It says "this peer probably understands /otr".
The DAKE authenticates, TOFU pins identity, SMP authorises voice. Wiring a
marker into any of those would make a self-asserted string a security decision.

**A file transfer keys from the session, not from a new handshake** (INV-21).
The transfer key derives from the DAKE extra symmetric key, which comes from
the DAKE mixed secret and so already includes the DAKE's ML-KEM-1024 secret:
it is already post-quantum and already DAKE-authenticated. (Not because of
the ratchet's brace key -- that is not folded into any key; SPEC §5.2.) Running a second KEM to reach a level the session has
would be the second cryptographic system this project keeps refusing to build.

**Fail closed.** A failure to determine SMP state does not authorise a call
(INV-12). An unrecognised log line is not written (INV-03). A rekey that
cannot complete leaves the committed epoch alone (INV-16). A missing
`RustVoiceCipher` means no voice rather than a Python fallback.

**Do not claim more than the implementation provides.** At-rest protection for
the identity, the SMP secrets and the device seeds is filesystem permissions,
not cryptography: an attacker who can read the home directory can read all of
them. Rust ownership does not defend against a compromised kernel, root-level
malware, or an unlocked device — it stops keys outliving their use and being
reachable by ordinary introspection, which is a narrower and real thing.
