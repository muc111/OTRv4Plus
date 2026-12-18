# Features

> OTRv4+ is an I2P-first private communications client: end-to-end encrypted
> messaging, file transfer and voice over I2P, with Tor and TLS available as
> alternative transports for messaging. See [README.md](../README.md) for the overview.

What's implemented: checked row by row at v10.31.0, with the cryptography
rows brought up to v10.33.1 (protocol v3, SMP 0x04) and the whole file checked
against the code again on 2026-12-18 (v10.33.2). Every entry below is a
capability that exists in this repository today; planned work lives in
[ROADMAP.md](ROADMAP.md). It covers the protocols and the terminal clients; the
Android and desktop apps are described in the [README](../README.md) and
[desktop/README.md](../desktop/README.md).

## Cryptography

Which primitives each part uses:

- **1:1 chat and calls (OTR):** X448 + ML-KEM-1024. No ML-DSA: since protocol
  v3 the handshake is authenticated by a deniable Ed448 ring signature.
- **Group chat and calls (MLS+):** X448 + ML-KEM-1024 and Ed448 + ML-DSA-87.
- **SMP, the identity check:** ML-KEM-1024 + ML-DSA-87, new for each run,
  around the classical zero-knowledge proof, inside the 1:1 session.

### Primitives

| Primitive | Purpose | Implementation |
|---|---|---|
| Ed448 | Long-term identity signing + ClientProfile verification; with ML-DSA-87, the MLS+ group composite signature | `ed448-goldilocks-plus` 0.18 (pure Rust) |
| X448 | Ephemeral DH (DAKE and ratchet) | `ed448-goldilocks-plus` 0.18 (its RFC 7748 X448, `kex` feature; secrets `ZeroizeOnDrop`). Replaced `x448` 0.6 / `ed448-goldilocks` 0.7 (2026-11; unmaintained, no zeroization). |
| ML-KEM-1024 | Post-quantum KEM (DAKE brace key, ratchet rekey, hybrid SMP binding, voice media root; with X448, the MLS+ group KEM) | `ml-kem` 0.3 (FIPS 203) — pure-Rust RustCrypto, replaced `pqcrypto-mlkem` (PQClean C bindings) in 2026-11; byte-identical encodings, NIST ACVP vectors pinned in `Rust/audit`. |
| ML-DSA-87 | Post-quantum signature: each SMP step, under a key pair made for that run (SPEC §6.7), and half of the group (MLS) composite signature. Not in the 1:1 handshake or in any 1:1 message since protocol v3 (rc.214; SPEC §5.8) | `ml-dsa` 0.1 (FIPS 204) — pure-Rust RustCrypto, replaced `pqcrypto-mldsa` in 2026-11. FIPS 204 hedged signing (fresh randomness per signature). |
| SHAKE-256 | KDF, ring sig challenge, transcript hash; also the SMP passphrase→scalar stretch on **legacy** wire version 0x02 (50,000 iterated rounds) | `sha3` 0.12 |
| AES-256-GCM | Message encryption + SMP-secrets store + secure-file-destroy | `aes-gcm` 0.11 via Rust `Rust/src/aead.rs` PyO3 bindings (v10.6.19 retired the `cryptography.AESGCM` runtime uses; v10.7.4 (5.3i-D) moved off the deprecated `from_slice` helper to `new_from_slice`). |
| Argon2id (SMP) | **The SMP passphrase→scalar derivation on wire versions 0x03 and 0x04** (0x04 is the only one spoken since rc.216), salted with the session ID and both fingerprints | `argon2` 0.6 (pure Rust) in `Rust/src/smp.rs::stretch_argon2id`, m=64 MiB / t=3 / p=4. New at v10.13.0. The 0x02 SHAKE stretch above stays in the code, but no build since rc.216 accepts a peer that uses it. |
| Argon2id (at rest) | Reading SMP-secrets files written before 0.7.0 | Rust, `src/at_rest.rs::legacy_key`, the same m=64 MiB / t=3 / p=4 the Python `argon2-cffi` code used, so an existing store migrates without its passphrases entering Python. The current format keys AES-256-GCM from the random 32-byte `.smp_seed` through the OTRv4 KDF (a KDF stretch over a random seed buys nothing). The Python derivation and its `hashlib.scrypt` fallback were removed in 0.7.0. `src/smp_vault.rs` remains an in-memory zeroizing store with no KDF in it; a table here once said otherwise. |
| SHA3-512 | Fingerprint hash | `hashlib` (Python stdlib) |
| HKDF-SHA512 | The whole voice key schedule — epoch root, media keys, sub-epoch ratchet, confirmations and endpoint tags — derives in `Rust/src/voice.rs` (`hkdf` 0.13 + `sha2` 0.11) as of v10.13.2. The root is `SecretBytes<64>` behind a handle with no accessor |
| X448 (voice) | Ephemeral DH for the voice key exchange | `ed448-goldilocks-plus` 0.18 (RFC 7748 X448) via `RustVoiceKex`. The private scalar is `SecretBytes<56>`, single-use, zeroized on drop; it was previously an OpenSSL object Python could neither wipe nor reach |
| AES-256-GCM (voice media) | Per-frame media AEAD | `aes-gcm` 0.11 via `RustVoiceCipher` as of v10.13.2. Media keys are `SecretBytes<32>` with no getter; Python calls `seal`/`open` and never holds a key. Byte-for-byte identical to the Python construction it replaced, pinned by `tests/test_voice_rust_parity.py` against a reference built from primitives |
| Opus | Voice codec (24 kHz mono since rc.61, 16 kHz before and still decoded; 60 ms, 24 kbit/s CBR, FEC on, DTX off) | `libopus` via `ctypes` |
| RFC 8032 Ed448 vectors | Build-time correctness gate | `src/test_vectors.rs` (Rust `#[cfg(test)]`) |
| RFC 7748 X448 vector | Build-time correctness gate (ratchet desync guard) | `src/key_handles.rs` (Rust `#[cfg(test)]`) |
| FIPS 203 ML-KEM-1024 byte-size + roundtrip | Build-time correctness gate (brace KEM) | `src/mlkem.rs` (Rust `#[cfg(test)]`) |

As of **v10.7.5 (Phase 5.3k)** the **chat** path is Rust-core-only, and as of **v10.9.0** the SMP is hybrid post-quantum: every cryptographic primitive behind messaging runs inside the Rust `otrv4_core` PyO3 module.  All three C extensions (`otr4_crypto_ext`, `otr4_ed448_ct`, `otr4_mldsa_ext`) and `setup_otr4.py` have been removed from the repository.

**Voice was the exception until v10.13.2**: `otrv4plus_voice.py` used the Python `cryptography` library for the media AES-256-GCM, the HKDF-SHA512 key schedule and the X448 half of the voice exchange. Since v10.13.2 all of it runs in the Rust core (the voice rows above), nothing in the clients or the app imports `cryptography`, and the APK is checked in CI not to carry it.

### Higher-level protocols

| Protocol | Implementation | Notes |
|---|---|---|
| OTRv4 DAKE | Rust (`src/dake.rs`) | Three-message handshake. Pure Rust state machine. The pure-Python `OTRv4DAKE` fallback was deleted in v10.7. |
| OTRv4 double ratchet | Rust (`src/ratchet.rs`) | First DH step forced at the 100-message or 24-hour boundary, then a step with every reply under a new key. Protocol v2: an ML-KEM-1024 item on every message of a chain, bound into the AEAD, each new secret folded into the root ([SPEC.md §5.1–5.2](SPEC.md)). X448 and ML-KEM both in Rust. |
| OTRv4 ring signature | Rust (`src/ring_sig.rs`) | Schnorr ring signature over two Ed448 identity keys, initiator first, with a hedged per-signature nonce ([SPEC.md §4.5](SPEC.md)). It alone authenticates the v3 handshake, deniably. Pure Rust port of the C reference. |
| OTRv4 SMP (hybrid PQC) | Rust (`src/smp.rs`, `src/smp_vault.rs`) | Four-step Schnorr ZKP over the 3072-bit MODP group (OTRv4 §5.3) wrapped in an ML-KEM-1024 + ML-DSA-87 binding layer as of v10.9.0. Wire-versioned; since rc.216 a build sends and accepts only 0x04, with no silent downgrade. Versions 0x03 and 0x04 stretch the passphrase with Argon2id (64 MiB, t=3, p=4) under a salt bound to the session id and both fingerprints, replacing the iterated SHAKE-256 of 0x01/0x02; see [SPEC.md §6.4](SPEC.md). ZeroizeOnDrop on every exponent and PQ key. Constant-time modular exponentiation via `crypto-bigint` `DynResidue` (v10.7.6). For an attacker who is not an endpoint of the session, forging "verified" requires breaking the discrete log, ML-KEM-1024, and ML-DSA-87 simultaneously; a man in the middle who can take 3072-bit discrete logs (an active quantum adversary) guesses the passphrase offline against Argon2id ([SPEC.md §6.7](SPEC.md)). |
| Ed448 / X448 long-term keys | Rust (`src/key_handles.rs`) | Opaque PyO3 handles. Private bytes never leave Rust. Includes `verify_ed448_sig` for ClientProfile verification. |
| Encrypted voice | Protocol in Python (`otrv4plus_voice.py`), keys and crypto in Rust (`src/voice.rs`) | Hybrid X448 + ML-KEM-1024 key exchange negotiated inside the OTR channel, AES-256-GCM media with derived nonces, symmetric ratchet every 500 frames, two-phase hybrid rekey every 120 s, replay window, authenticated `MEDIAPATH` endpoint announcements. Specified in [SPEC.md §9](SPEC.md). |
| Encrypted groups (MLS+) | Rust (`Rust/mls`, OpenMLS) | MLS (RFC 9420) on the private suite `0xF0A1`: X448 + ML-KEM-1024 hybrid KEM, Ed448 + ML-DSA-87 composite signature (both must verify), AES-256-GCM, SHA-512. Invitations and Welcomes travel inside 1:1 OTRv4+ sessions; the room carries only `?OTRv4MLS1:` ciphertext. XMPP only. See [TECHNICAL.md](TECHNICAL.md#encrypted-group-chat-mls) |
| Group calls | Python (`android_bridge/group_call.py`), keys and frames in Rust (`RustGroupVoice`, `Rust/mls/src/group_voice.rs`) | Over I2P datagrams, keys from the group's MLS epoch, at most five people; only members verified in the group take part |

A complete byte-level wire specification for all of the above — DAKE, ratchet, hybrid SMP, and the voice protocol — is in [SPEC.md](SPEC.md).

## Transport

| Transport | IRC (`otrv4+.py`) | XMPP control (`otrv4plus_xmpp.py`) | Voice media | Notes |
|---|---|---|---|---|
| Plain TCP | Yes | Yes | No | no transport privacy |
| TLS 1.3 | Yes (default) | Yes | No | works; not anonymous |
| Tor | Yes | Yes (SOCKS5, fail-closed, no DNS leak) | **No** | live-unverified for XMPP; voice over Tor is deliberately not implemented |
| I2P SAM | Yes (default on Termux) | Yes (STREAM) | **Yes** (DATAGRAM) | the only transport that carries voice |

There is no automatic downgrade between transports. A transport that cannot be
established fails closed rather than falling back to a less private one. See
[TRANSPORT_AUDIT.md](TRANSPORT_AUDIT.md).

## Client

| Feature | Status |
|---|---|
| Terminal UI with tabs | Yes |
| Multi-session (one tab per peer) | Yes |
| Protected input box (no leaking to scrollback) | Yes |
| `/otr <nick>` opportunistic DAKE start | Yes |
| Guided `/smp` verification: prompts for the passphrase when none is stored, and asks the responder for consent before prompting | Yes |
| `/trust <nick>` and `y` / `n` fingerprint trust | Yes |
| `/fingerprint` shows yours and theirs | Yes |
| `/names` channel user list | Yes — total count, privilege groups, OTRv4+ clients in blue and selectable with 1-9 to start `/otr`. Detection reads the realname the peer's client sent at IRC registration and relayed in `RPL_WHOREPLY`; it is **self-asserted client identification, never authentication** (INV-20) |
| `/sendfile [path]` encrypted file transfer | **XMPP only.** Fresh AES-256-GCM FileKey per transfer, Rust-owned with no getter, wrapped under a key derived from the session's DAKE extra symmetric key. 64 KiB chunks; index and final flag in the AAD. Six verification steps before an atomic rename. With no path on Termux it opens the Android file picker (needs the Termux:API app, not just the package); the picker reports no filename, so the file is renamed from its magic number. The IRC client has no file transfer |
| Remove hidden information before sending | Both clients, 1:1 and groups. A JPEG, PNG or WebP that carries metadata (location, time, camera) is not sent until the user answers: remove it, or keep it and send the original. A kind that cannot be checked is sent as it is, and said |
| Files in a secure group (`/sendfile` while in it, `/group sendfile`; the app's "Send a file to the group") | XMPP only, app and Termux interoperate. Pieces are MLS application messages (the group's hybrid suite), with the room's no-store hint so they never push commits out of its history. Sent only when every other member is verified; an offer from an unverified member is refused. SHA-256 and size checked on arrival; a member that missed pieces, or accepts late, asks for them again. Up to 16 MB |
| `/transfer [accept\|decline\|cancel <id>]` | XMPP only. Lists transfers (group files too), or acts on one |
| `/list` channel list, `/whois`, `/who` | Yes — `/whois` shows `Client:`, `User:` (b32 destination) and `Name:` |
| OTRv4 message fragmentation | Yes (380 B per fragment on I2P, 450 B on TLS/Tor; SMP2 is ~49 fragments on I2P) |
| Out-of-order message handling | Yes (up to 1000 skipped keys cached) |
| Session resume after disconnect | No (each connect produces fresh DAKE) |
| Stable identity across launches | **XMPP: yes** (sealed Ed448, reloaded each run). **IRC: no**, deliberate — see ROADMAP Phase 5.3g |
| Pinned peer fingerprints (TOFU) | **XMPP: yes** — pinned on first contact; a change refuses voice and needs `/trust-reset`. **IRC: no**, nothing written to disk |
| `/tip` Monero address relay | **XMPP only.** Relays a payment address between two SMP-verified peers as TLV `0x0020` inside the encrypted channel ([SPEC.md §5.6.2](SPEC.md)). Renders a QR locally. Carries an address and nothing else: no wallet code, no balance, no transaction |
| `/trade` multisig courier | **XMPP only.** Carries multisig coordination messages between peers as a `?OTRv4-TRADE:` body prefix ([SPEC.md §5.7](SPEC.md)). It is a courier only — the project contains no Monero code and performs no signing, and third-party arbitration is left for users to arrange |
| `/admin` XEP-0133 server administration | **XMPP only.** Lists and runs whatever admin commands the server advertises, driven by the server's own XEP-0050 ad-hoc commands and XEP-0004 data forms rather than a hard-coded command list. Admin traffic is **not** end-to-end encrypted — the server is the intended recipient — and the client says so before the first command |
| Separate state per protocol | Yes — XMPP owns `~/.otrv4plus/xmpp/`; IRC persists no trust at all |

## Encrypted voice

End-to-end encrypted calling over I2P. Live-tested 1:1 between phones, the
desktop and Termux, and in group calls of three; still the least-reviewed
surface in the project. The table is the 1:1 protocol; group calls are in the
protocols table above.

| Feature | Status |
|---|---|
| Call gated on SMP-VERIFIED | Yes — the engine's cryptographic predicate, never a UI string |
| Hybrid media key (X448 + ML-KEM-1024) | Yes — both mandatory, neither alone suffices |
| AES-256-GCM media, nonce derived not transmitted | Yes |
| Two-way role-labelled key confirmation before audio starts | Yes |
| Symmetric ratchet within an epoch | Yes — every 500 frames (30 s at the 60 ms default) |
| Hybrid rekey mid-call | Yes — every 120 s, two-phase, commits only on confirmation |
| Replay window + out-of-order tolerance | Yes |
| Constant-rate traffic shaping (mute sends digital silence) | Yes — 279 B every 60 ms, 16.7 pkt/s |
| Signalling carried inside the OTR channel, never in the clear | Yes — dropped rather than downgraded |
| Inbound-media liveness detection | Yes (v10.12.0) — measured on authenticated frames, not arrivals |
| Authenticated endpoint recovery (`MEDIAPATH`) | Yes (v10.12.0) — tag from the committed epoch root; forgery, replay and rollback rejected |
| SAM-session-aware rebuild backoff | Yes (v10.12.0) — see [VOICE_MEDIA_PATH.md](VOICE_MEDIA_PATH.md) |
| AAudio capture/playback on Android | Yes, via `ctypes`; PulseAudio (`parec`/`pacat`) elsewhere |
| Opus in-band FEC + adaptive jitter buffer | Yes |
| Incoming-call notification with ACCEPT/DECLINE (Termux) | Yes — Termux:API notification, ringtone, FIFO actions with single-use call-bound tokens |
| Mouth-to-ear latency colour banding | Yes — I2P-calibrated bands (1000/1500 ms), G.114's 400/800 restorable by env var, `NO_COLOR` respected |
| Voice over Tor or clearnet | **No, deliberately** — I2P only, fail closed |
| Video | No |

**Measured, not claimed.** Median mouth-to-ear on the I2P path is about
**917 ms** — far above G.114's 400 ms terrestrial "acceptable" bound, which is
why the colour bands are calibrated for this transport (green ≤ 1000 ms)
rather than for a phone network. The figure is the cost of three hops each
way, not a codec problem; Opus is not the bottleneck. A 4-hour continuous call has been sustained
([VOICE_SOAK_TEST.md](VOICE_SOAK_TEST.md)), and a Wi-Fi-to-mobile transition
recovered authenticated media in 51 s.

## Memory safety guarantees

| Surface | Guarantee |
|---|---|
| DAKE DH secrets | Live in Rust `SecretBytes`. ZeroizeOnDrop. |
| DAKE session keys | Rust-to-Rust move via `DakeOutput` handle. Never marshalled to `PyBytes`. |
| Ratchet chain and root keys | Rust `SecretBytes<32>`. ZeroizeOnDrop. |
| Ratchet X448 ephemeral keys | Rust `SecretBytes<56>` inside `X448KeyHandle`. ZeroizeOnDrop. |
| Long-term Ed448 identity | Rust `SecretBytes<57>` inside `Ed448KeyHandle`. Public bytes only exposed. |
| Long-term X448 prekey | Rust `SecretBytes<56>` inside `X448KeyHandle`. Public bytes only exposed. |
| Per-message keys | Derived inside Rust, used once, dropped. ZeroizeOnDrop. |
| Skipped message keys | Rust `HashMap` with `SecretBytes` values. Cleared on session close. |
| SMP secret | Rust `SecretVec` inside `RustSMPVault`. ZeroizeOnDrop. |
| SMP exponents | Rust `Scalar` wrappers. ZeroizeOnDrop. |
| SMP ML-KEM-1024 secret key (hybrid) | Rust heap. Wiped after decapsulation. |
| SMP ML-DSA-87 signing key (hybrid) | Rust heap. ZeroizeOnDrop. |
| SMP `pq_binding_key` (hybrid) | Rust `SecretBytes<32>`. ZeroizeOnDrop, wiped per step. |
| Ratchet ML-KEM-1024 keys and secrets (v2) | Rust, inside the ratchet; a decapsulation key is spent only after the message carrying its answer authenticates. |
| No long-term ML-DSA-87 identity (v3, rc.214) | Removed with the v2 handshake signatures; rc.215 removed the Rust handle and its sealing. A `.mldsa` record from v2 is not read; Wipe & Exit removes it. |
| Voice root, media keys and exchange secrets | Rust `RustVoiceKex` / `RustVoiceAgreement` / `RustVoiceCipher`: `SecretBytes`, no getters. The root and media keys since v10.13.2; the exchange's ML-KEM decapsulation key and shared secrets since Android 0.6.0. |
| MLS group state | Rust (`Rust/mls`), OpenMLS on `SecureStorage`: zeroized on wipe and on drop, sealed by `MlsClient` when persisted. |
| Group call keys | Rust `RustGroupVoice`, from the group's MLS exporter; no getter. Zeroized at hang-up and on drop. |

No long-term private key material appears on the Python heap as `bytes` or `bytearray` during normal session operation, and no key material transits an OpenSSL-backed Python object. Voice used to be the exception (its keys were Python `bytearray`s and its X448 key an OpenSSL object); its root and media keys have been Rust handles since v10.13.2, and its exchange secrets since Android 0.6.0, as in the table, and [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) lists what crossed the boundary and when it stopped.

## Build target

- Termux on Android (aarch64)
- **Rust 1.91 or newer.** `Rust/Cargo.toml` declares `rust-version = "1.91"`, which openmls 0.9 needs. (Older documentation said 1.85, and before that 1.80, the *language* floor.)
- **Python 3.12 or newer.** `otrv4+.py` uses PEP 701 f-string syntax that does not parse on 3.11, so an older interpreter fails with a `SyntaxError` inside an import. `Rust/pyproject.toml` declares `requires-python = ">=3.12"`.
- No OpenSSL dependency for the Rust core — the C extensions that linked `libssl`/`libcrypto` were retired at v10.7.5 (Phase 5.3k)
- **No Python `cryptography` package** is needed, for chat or voice (since v10.13.2; see the note under *Primitives*).
- Voice additionally needs `libopus`, and Termux:API for the incoming-call notification and ringer

Desktop Linux works the same way. macOS not tested. Windows not supported.

## Out of scope

- **Video** (voice is implemented — see above)
- Voice over any transport other than I2P
- OMEMO and Signal-protocol groups (encrypted groups are OTRv4Plus secure
  groups over MLS+, X448 + ML-KEM-1024 and Ed448 + ML-DSA-87, in the apps and
  the Termux XMPP client -- see [TECHNICAL.md](TECHNICAL.md#encrypted-group-chat-mls);
  file transfer is implemented -- see `/sendfile` above)
- Mobile push notifications
- Cross-device sync
- Identity recovery
