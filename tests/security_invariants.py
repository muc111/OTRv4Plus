#!/usr/bin/env python3
"""The security invariants of OTRv4+, as data.

Why this file exists
--------------------
Security properties in this project have twice been true in the code and
wrong in the documentation, and once been documented as enforced by a test
that did not exist (the SMP wire byte, docs/VERSIONING.md).  Prose cannot be
executed, so it drifts.

This registry is the single machine-readable list.  Every invariant names
the test module that enforces it, and ``test_invariant_registry.py`` fails
if an invariant has no enforcing test or if a named test module is missing.
That makes "we have a rule about this" and "something checks the rule"
the same statement.

Status values
-------------
``ENFORCED``   a test fails if the property is broken.
``PARTIAL``    tested, but the test cannot cover the whole property; the
               ``limits`` field says what is uncovered.
``INHERENT``   guaranteed by a language or library mechanism rather than by
               our code (a Rust Drop impl), and pinned by a test that
               asserts the mechanism is still declared.
``ACCEPTED``   a known limitation that cannot be fixed at this layer; the
               test pins the DOCUMENTATION so the claim cannot silently
               strengthen.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Tuple


@dataclass(frozen=True)
class Invariant:
    id: str
    statement: str
    status: str
    tests: Tuple[str, ...]
    rationale: str = ""
    limits: str = ""


INVARIANTS: Tuple[Invariant, ...] = (
    Invariant(
        id="INV-01",
        statement="SMP secrets are never at rest in plaintext.",
        status="ENFORCED",
        tests=("test_secret_at_rest.py",),
        rationale="Sealed with AES-256-GCM under an Argon2id-derived key, "
                  "AAD b'smp_secrets_v1', written 0600 via atomic replace.",
    ),
    Invariant(
        id="INV-02",
        statement="Account passwords are never written to disk.",
        status="PARTIAL",
        tests=("test_secret_at_rest.py", "test_reconnect_reliability.py"),
        rationale="Collected with getpass, held only for the connection "
                  "attempt, dropped afterwards.  The desktop's automatic "
                  "reconnect keeps one more copy between a drop and the "
                  "reconnect: a bytearray overwritten on Disconnect, Wipe, "
                  "another account, shutdown, a refusal (before it is "
                  "shown) and after 12 failed attempts; never printed, "
                  "serialised or copied.  The engine sets its core limit "
                  "to 0, and with the test switch OTRV4PLUS_NON_DUMPABLE=1 "
                  "makes itself non-dumpable (prctl), which no crash "
                  "collector gets past.",
        limits="Dropping a Python str releases the reference but cannot "
               "overwrite the buffer.  Unfixable while credential "
               "handling is Python-side -- slixmpp for XMPP, "
               "otrv4+.py for IRC -- and not merely by moving storage "
               "into Rust, since getpass returns a str.  See INV-08.  "
               "Each reconnect attempt hands the controller a str too.  "
               "Ubuntu's apport ignores the core limit: where it is "
               "enabled and the test switch is off, an engine crash can "
               "write its memory to /var/crash.  Programs the engine "
               "starts are dumpable again after exec (secret-tool sees "
               "the key-wrapping key).",
    ),
    Invariant(
        id="INV-03",
        statement="No secret value reaches any log sink.",
        status="ENFORCED",
        tests=("test_log_boundary.py",),
        rationale="The session log is an allowlist of line shapes, not a "
                  "denylist of patterns: a line is written only if it "
                  "matches a known-safe form.",
    ),
    Invariant(
        id="INV-04",
        statement="No secret value is printed to the terminal or UI.",
        status="ENFORCED",
        tests=("test_secret_never_echoes.py", "test_log_boundary.py"),
    ),
    Invariant(
        id="INV-05",
        statement="Secret input does not echo, and the client never promises "
                  "secrecy it did not achieve.",
        status="ENFORCED",
        tests=("test_secret_never_echoes.py",),
        rationale="termios ECHO is cleared with TCSANOW; the masking helper "
                  "returns whether it took effect and the prompt wording "
                  "follows that return value.",
    ),
    Invariant(
        id="INV-06",
        statement="Remote SMP messages may request local user interaction "
                  "but can never capture arbitrary local input.",
        status="ENFORCED",
        tests=("test_no_remote_input_capture.py",
               "test_smp_guided_flow.py",
               "test_irc_guided_smp.py",
               "test_irc_smp_command_routing.py"),
        rationale="A peer's SMP1 moves otrv4plus_smpflow.SmpFlow to "
                  "AWAITING_LOCAL_CONSENT and no further.  The only edges "
                  "into AWAITING_SECRET -- the state in which a typed line "
                  "is read as a passphrase -- are local_secret_needed (the "
                  "user typed /smp) and local_consent (the user typed y).  "
                  "A chat message typed at a consent prompt is not y, so it "
                  "is sent as a message.  BOTH clients since v10.23.0: the "
                  "IRC client now uses the same SmpFlow rather than a second "
                  "implementation, and test_irc_guided_smp.py walks "
                  "otrv4+.py's inbound call graph for any path reaching "
                  "_arm_secret_prompt -- the coverage docs/SMP_UX_AUDIT.md asked "
                  "for and which was missing while otrv4plus_xmpp.py alone "
                  "was walked.  Since v10.23.2 the coverage also enters "
                  "through handle_command on the class the program actually "
                  "instantiates: v10.23.0 put the guided flow in a base-class "
                  "dispatcher that the subclass shadows, so the masked prompt "
                  "was unreachable for a whole release while every stub-level "
                  "assertion about it passed.",
    ),
    Invariant(
        id="INV-07",
        statement="Rust-owned secret material zeroizes on drop.",
        status="INHERENT",
        tests=("test_rust_zeroization.py",),
        rationale="SecretBytes<N> and SecretVec derive ZeroizeOnDrop; their "
                  "Debug impls print [REDACTED].",
    ),
    Invariant(
        id="INV-08",
        statement="Python does not receive long-lived private key material "
                  "that Rust can own instead.",
        status="PARTIAL",
        tests=("test_release_guard.py", "test_rust_zeroization.py",
               "test_secret_at_rest.py", "test_harness_audit.py",
               "test_voice_rust_parity.py", "test_rust_owns_secrets.py"),
        rationale="Ed448 seeds, ratchet root/chain/brace keys, SMP scalars, "
                  "voice media keys and the voice epoch root never cross the "
                  "PyO3 boundary; the legacy getters are compiled out.  "
                  "Android 0.6.0 closed the four that still did: the X448 "
                  "shared secret of every DH ratchet step "
                  "(X448KeyHandle.dh is gone; the ratchet agrees from "
                  "handles), the brace ML-KEM decapsulation key and shared "
                  "secret (MlKem1024Keypair + brace_encapsulate/decapsulate), "
                  "both voice shared secrets and the voice decapsulation key "
                  "(RustVoiceAgreement), and the ML-DSA-87 DAKE signing key "
                  "(MlDsa87KeyHandle).  The production audit then removed "
                  "the dead paths that still handled keys in Python: voice's "
                  "Python ML-KEM fallback and HKDF derivations, the "
                  "MLKEM1024BraceKEM key wrapper, the legacy DAKE branches "
                  "and _unpack_session_keys, and the Python-key ratchet "
                  "fallback.  An Android SMP answer is bound into the Rust "
                  "vault only and no longer persisted.",
        limits="What is still a Python or JVM object is what Rust cannot own "
               "under this design, and none of it is key material Rust "
               "derives.  (1) A passphrase or password the user types is a "
               "Python `str` (from getpass or a prompt) or a JVM `String` "
               "(from a Compose text field) before anything can copy it; "
               "neither can be wiped.  It is copied into Rust at once (SMP) or "
               "dropped when the connection ends (the XMPP password, which "
               "slixmpp's SASL needs on every reconnect and keeps in its own "
               "credentials dict, cleared with the client).  (2) The "
               "per-message MAC key is returned to verify the outer MAC; "
               "OTRv4 publishes it after use by design, so its secrecy is "
               "short-lived and it is not retained.  (3) A Termux store written "
               "by the old scrypt fallback cannot be read and is moved aside, "
               "not migrated through Python.  Since 0.7.0 the SMP auto-respond "
               "store, its seed and the Termux identity DEK are read, held and "
               "written by Rust (`at_rest.rs`), and the retired Python key "
               "store no longer creates a seed at all.",
    ),
    Invariant(
        id="INV-09",
        statement="XMPP persistent identity and IRC ephemeral identity are "
                  "separate stores.",
        status="ENFORCED",
        tests=("test_identity_and_tofu.py", "test_transport_isolation.py"),
    ),
    Invariant(
        id="INV-10",
        statement="An IRC run never writes identity, trust or fingerprint "
                  "state to disk.",
        status="ENFORCED",
        tests=("test_transport_isolation.py",),
        rationale="OTRConfig.persist_identity and .persist_trust default "
                  "False; TrustDatabase._save returns early when not "
                  "persistent.",
    ),
    Invariant(
        id="INV-11",
        statement="TOFU never silently re-pins a changed fingerprint.",
        status="ENFORCED",
        tests=("test_identity_and_tofu.py",
               "test_irc_nick_session_diagnostic.py"),
        rationale="The mismatch branch keeps the old pin, offers no y/n, "
                  "refuses voice, and requires an explicit /trust-reset.  "
                  'Since v10.24.1 the nick-versus-identity boundary is asserted too: an OTR session is never re-keyed onto a new IRC nick, not even when the server authoritatively reports the rename.  Following a rename would mean encrypting to whoever holds a name now, and with sessions surviving a transport reconnect since v10.24.0 that is the one mistake that would turn a preserved session into a leak.  The old nick keeps the session, the new nick needs a new DAKE, and the user is told rather than left with a silent plaintext tab.',
    ),
    Invariant(
        id="INV-12",
        statement="Voice is authorised by cryptographic SMP verification "
                  "alone.  Display or trust state cannot unlock it.",
        status="ENFORCED",
        tests=("test_voice_authorization.py",),
        rationale="_smp_verified reads only the engine's published "
                  "predicates; both the outbound and inbound call paths "
                  "consult it.",
    ),
    Invariant(
        id="INV-13",
        statement="Rejected media is classified by cause.  A missing key, a "
                  "retired epoch, a replay and a failed AEAD tag are "
                  "distinguishable.",
        status="ENFORCED",
        tests=("test_media_reject_classification.py",),
        rationale="Diagnosing rekey divergence requires telling 'we have no "
                  "key for this epoch' apart from 'this packet is forged'.",
    ),
    Invariant(
        id="INV-14",
        statement="No home-grown cryptographic construction exists where the "
                  "Rust core already supplies the primitive.",
        status="ENFORCED",
        tests=("test_no_parallel_crypto.py",),
        rationale="The hand-rolled SHAKE-256 stream cipher in "
                  "otrv4plus_log.py was deleted at v10.13.1.",
    ),
    Invariant(
        id="INV-15",
        statement="Production builds expose no debug secret getters.",
        status="ENFORCED",
        tests=("test_release_guard.py",),
        rationale="legacy-dake-keys and test-only-kdf are off by default and "
                  "build.rs refuses them without an explicit env opt-in.",
    ),
    Invariant(
        id="INV-16",
        statement="A rekey never leaves the two peers on media key states "
                  "that cannot reach each other.",
        status="PARTIAL",
        tests=("test_rekey_divergence.py",),
        rationale="A receive key is retired only once the peer has "
                  "demonstrably stopped sending under it.",
        limits="Proven against the modelled message sequences, not against "
               "live I2P.  See the rekey analysis in SECURITY.md.",
    ),
    Invariant(
        id="INV-17",
        statement="A transport failure or degradation never selects a less "
                  "private transport.",
        status="ENFORCED",
        tests=("test_transport_failclosed.py", "test_transport_policy.py"),
        rationale="Selection is by address suffix or explicit flag, checked "
                  "before connecting, and contradictory flags exit rather "
                  "than guess.  There is no fallback ladder and no "
                  "latency-triggered switch: I2P that cannot carry a call "
                  "means no call.",
    ),
    Invariant(
        id="INV-18",
        statement="The transport class is fixed for the lifetime of a call.  "
                  "An endpoint may change within a class if the change is "
                  "authenticated; a class change requires ending the call.",
        status="PARTIAL",
        tests=("test_transport_policy.py",),
        rationale="MEDIAPATH moves the media endpoint within the I2P class, "
                  "authenticated from the committed epoch root -- which is "
                  "what recovered the Wi-Fi-to-mobile transition.  The "
                  "forbidden transitions are I2P->TLS, Tor->TLS and "
                  "TLS->I2P; the matrix is an allowlist.",
        limits="Enforced today by there being exactly one media transport "
               "class, so no cross-class transition is reachable.  The "
               "structural guarantee -- binding TransportClass into the "
               "voice transcript so a mismatched pair never keys -- is "
               "specified in docs/TRANSPORT_POLICY.md section 5 and deferred "
               "until the I2P voice and rekey work completes live-device "
               "validation.",
    ),
    Invariant(
        id="INV-19",
        statement="A proxy route is never presented as anonymity, and a "
                  "clearnet transport is never described as weak encryption.",
        status="ENFORCED",
        tests=("test_transport_policy.py",),
        rationale="Encryption, anonymity and routing are three properties, "
                  "not three points on one scale.  A proxy is routing: the "
                  "operator can log, identify, inject or be compromised.  "
                  "Clearnet TLS 1.3 is strong encryption with no anonymity, "
                  "and calling it 'less secure' teaches the wrong lesson.",
    ),
    Invariant(
        id="INV-20",
        statement="OTRv4+ client identification is display metadata.  It "
                  "never authenticates, confers trust, or unlocks a "
                  "capability.",
        status="ENFORCED",
        tests=("test_irc_names_list.py",),
        rationale="The blue /names marker comes from the realname (gecos) "
                  "the peer's own client sent at registration and the server "
                  "relayed in RPL_WHOREPLY.  Nobody checks it and nobody "
                  "can: any user may put that string in their own gecos.  It "
                  "answers 'is this peer likely to understand /otr' and "
                  "nothing else.  The DAKE authenticates, TOFU pins "
                  "identity, SMP authorises voice; the renderer is a pure "
                  "function with no client to promote anything on.",
    ),
    Invariant(
        id="INV-21",
        statement="A /sendfile FileKey is generated, used and destroyed "
                  "inside Rust.  Python never receives it.",
        status="ENFORCED",
        tests=("test_file_transfer_crypto.py",
               "test_file_transfer_boundary.py"),
        rationale="RustFileSender owns a fresh SecretBytes<32> per transfer "
                  "with no getter; the wrapping key is derived inside Rust "
                  "from the session's DAKE extra symmetric key and never "
                  "materialises outside it.  Python holds a handle, an "
                  "opaque 60-byte envelope and ciphertext.  The offer's "
                  "wire form is checked for a serialised key, and the "
                  "orchestration module is checked for any key-shaped name.",
    ),
    Invariant(
        id="INV-22",
        statement="A remote peer never chooses where a received file is "
                  "written, and an unverified file is never placed.",
        status="ENFORCED",
        tests=("test_file_transfer_storage.py",
               "test_file_transfer_boundary.py"),
        rationale="The output directory is fixed locally and only a "
                  "sanitised basename comes from the offer, so there is no "
                  "peer-supplied path to traverse out of.  Placement happens "
                  "by atomic rename only after the chunk tags, both hashes "
                  "and the on-disk size all verify; any failure deletes the "
                  "temporary file and drops the transfer.",
    ),
    Invariant(
        id="INV-23",
        statement="Every Rust dependency on the Python/Rust boundary is "
                  "checked against known advisories, and the compiled "
                  "artifact is what gets verified.",
        status="PARTIAL",
        tests=("test_dependency_advisories.py", "test_pyo3_boundary.py"),
        rationale="PyO3 is the boundary itself, so an advisory against it "
                  "is an advisory against the boundary.  Cargo.lock is "
                  "asserted at or above the fixed release AND the "
                  "vulnerable code is asserted unreachable, because either "
                  "alone rots: a version check hides that the reachability "
                  "analysis has expired, and a reachability check leaves us "
                  "on a known-vulnerable release.  test_pyo3_boundary.py "
                  "then drives the installed extension module, not the "
                  "source tree, so a conversion regression introduced by an "
                  "upgrade is caught in the artifact that ships.",
        limits="The advisory list is not fetched automatically; "
               "GHSA-36hh-v3qg-5jq4 is pinned by name and a new advisory "
               "needs a human to add it.  What the tests do enforce is "
               "that a remediated advisory cannot silently regress.",
    ),
    Invariant(
        id="INV-24",
        statement="No IRC message survives the connection it arrived on.",
        status="PARTIAL",
        tests=("test_irc_history_privacy.py",
               "test_irc_reconnect_preserves_otr.py"),
        rationale="Panel history is capped at 1000 messages and emptied at "
                  "every boundary between one connection and the next -- "
                  "disconnect, reconnect, /quit, process exit -- along with "
                  "the unread counters, the recent-user sets and the "
                  "terminal's own saved scrollback.  On I2P the point of a "
                  "new session is that it is not linkable to the previous "
                  "one; replaying the old conversation into the new one "
                  "links them on screen whatever the transport did.  " + """Since v10.24.0 this covers the DISPLAY only.  The reconnect path no longer zeroizes the ratchet or clears session_manager.sessions: an I2P SAM tunnel dropping is a transport event, not a security boundary, and treating it as one meant a blip destroyed every encrypted conversation and forced a restart.  The cryptographic state now survives a reconnect exactly as it always has in the XMPP client; the conversation on screen still does not.  /quit, shutdown and process exit remain real boundaries and still tear everything down.""",
        limits="A Python str is immutable and may be interned, so the "
               "purge drops the last reference rather than overwriting the "
               "characters: the bytes remain in freed heap until the "
               "allocator reuses them.  Unfixable for chat text while the "
               "UI is Python-side.  Material that must actually be "
               "destroyed is not kept here at all -- it lives in Rust "
               "behind zeroize().  See INV-02 for the same limit on "
               "passwords.",
    ),
    Invariant(
        id="INV-25",
        statement="The Monero-facing features are couriers, not wallets: no "
                  "Monero key material exists in the client process, and no "
                  "peer's data is written to disk.",
        status="ENFORCED",
        tests=("test_trade_courier.py", "test_tip_address_relay.py"),
        rationale="otrv4plus_trade.py relays opaque base64 between two "
                  "wallets it does not run.  It opens no wallet file, reads "
                  "no seed or spend or view key, derives no address and "
                  "signs nothing -- a blob is checked for base64 alphabet "
                  "and length and passed through verbatim, never parsed.  "
                  "Its import list is asserted exactly (base64, hashlib, re, "
                  "secrets, time, typing), so it cannot reach a daemon or a "
                  "wallet at all, and its identifiers are walked for any "
                  "key-, network- or wallet-shaped name.  State is in memory "
                  "only and cleared on disconnect, /quit and process exit.  "
                  "This is INV-08 in its strongest form: the keys do not "
                  "cross the PyO3 boundary because they never enter the "
                  "process.  otrv4plus_tip.py carries the same properties "
                  "for a single address string: its import list is asserted "
                  "exactly (json, os, re, tempfile, time, typing), it never "
                  "validates the address -- an opinion about Monero's "
                  "address format is one that starts rejecting valid "
                  "addresses at a hard fork -- and a peer's address is held "
                  "in memory only, never written to the store that holds "
                  "your own.",
    ),
    Invariant(
        id="INV-26",
        statement="No Monero-facing exchange happens with an unverified or "
                  "changed peer, in either direction.",
        status="ENFORCED",
        tests=("test_trade_courier.py", "test_tip_address_relay.py"),
        rationale="is_smp_verified(peer) is checked on EVERY trade message "
                  "in both directions, not once when the trade opens -- "
                  "otherwise a trade agreed at 09:00 and still running at "
                  "14:00 spans five hours in which a session teardown goes "
                  "unnoticed while blobs keep flowing.  Fail-closed like "
                  "INV-12: a predicate that raises counts as unverified.  "
                  "The peer's fingerprint is bound when the trade opens and "
                  "re-checked with it; a change cancels the trade and never "
                  "re-pins, matching INV-11.  Binding is to the fingerprint "
                  "and never to the I2P destination, which is TRANSIENT and "
                  "changes every session by design.  /tip applies the same "
                  "gate before either branch of its TLV handler: a RESPONSE "
                  "matters at least as much as a request, because it is a "
                  "string the client is about to show the user as somewhere "
                  "to send money.",
    ),
    Invariant(
        id="INV-27",
        statement="Per-peer security state is reachable under exactly one "
                  "key, whatever spelling of the JID is used.",
        status="ENFORCED",
        tests=("test_jid_canonicalisation.py", "test_presence_state.py",
               "test_removing_a_contact.py"),
        rationale="RFC 6122 makes the localpart and domain case-insensitive "
                  "and the resource no part of an identity, so the same "
                  "person arrives spelled several ways: typed into Add "
                  "Contact, normalised by slixmpp on the server's echo, and "
                  "carried per-device on a stanza.  OtrMode -- which decides "
                  "whether a conversation may send in the clear -- was keyed "
                  "by whatever string the caller passed, so a conversation "
                  "that had asked for OTR reported that plaintext was "
                  "permitted under three other spellings of the same peer.  "
                  "OtrApp.canonical_peer folds at the boundary and every "
                  "public per-peer method applies it; ChatState.bare, "
                  "AccountScope.normalise and otrv4plus_presence._bare fold "
                  "identically.  Folding is one-way safe: it can merge two "
                  "spellings of one account and can never split one or join "
                  "two, which the tests hold in both directions.  Scope: "
                  "canonicalisation decides which BUCKET a peer's state "
                  "lives in.  It is not consulted by the engine, does not "
                  "touch key material, and never decides trust -- a "
                  "fingerprint comparison is still byte-for-byte.  That is "
                  "the boundary of the claim, not a gap in it, so this is "
                  "ENFORCED with no `limits`.",
    ),
    Invariant(
        id="INV-28",
        statement="Wipe & Exit destroys every session secret in Rust, and "
                  "nothing it destroyed can be used or rebuilt afterwards.",
        status="PARTIAL",
        tests=("test_wipe_and_exit.py", "test_rust_owns_secrets.py"),
        rationale="Every Rust object holding a secret is told to zeroize "
                  "before its Python reference is dropped -- ratchets, the "
                  "ratchet DH handle, the pending brace keypair, SMP state "
                  "and vault, in-flight DAKE state and any unconsumed "
                  "DakeOutput, the identity and prekey handles, voice key "
                  "schedules, file-transfer keys -- so the wipe does not "
                  "depend on garbage collection; the tests hold references "
                  "and check each object reports itself destroyed.  The "
                  "engine is wiped on the transport's loop thread, where "
                  "unsendable DAKE outputs are created.  A wiped engine, "
                  "facade and controller refuse every entry point and emit "
                  "nothing.  On Android the vault's AndroidKeyStore key is "
                  "deleted, which is cryptographic erasure of every sealed "
                  "record.",
        limits="Files the Python side wrote (the device seed, received "
               "files) are overwritten (one pass on flash, three on a "
               "rotational disk), unlinked, and the wipe verifies nothing is "
               "left (`tests/test_secure_file_destroy.py`); on flash that "
               "overwrite is best effort, because wear levelling may leave "
               "the old block until the controller erases it.  No test can "
               "show that no copy of a key survives elsewhere in process "
               "memory; that is the Rust core's ZeroizeOnDrop contract, and "
               "the process exits after the wipe.",
    ),
)


ENFORCED_STATUSES = frozenset({"ENFORCED", "PARTIAL", "INHERENT", "ACCEPTED"})


def by_id(inv_id: str) -> Invariant:
    for inv in INVARIANTS:
        if inv.id == inv_id:
            return inv
    raise KeyError(inv_id)


def all_test_modules() -> Tuple[str, ...]:
    seen = []
    for inv in INVARIANTS:
        for t in inv.tests:
            if t not in seen:
                seen.append(t)
    return tuple(seen)
