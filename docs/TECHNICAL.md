<!-- The full technical reference. The short introduction is README.md. -->

> This is the full technical reference that used to be the README. For a
> short introduction and the Android APK download, see [README.md](../README.md).

<p align="center">
  <img src="../icon.png" width="160" alt="OTRv4+">
</p>

<h1 align="center">OTRv4+</h1>

<p align="center"><strong>Private communications over I2P</strong></p>

<p align="center">
<em>I2P-first · End-to-end encrypted · Hybrid post-quantum · XMPP &amp; IRC · Encrypted voice · Open source</em>
</p>

---

OTRv4+ is an open-source private communications client built primarily around
the **I2P network**. It provides end-to-end encrypted messaging, encrypted file
transfer, and encrypted voice calls between contacts who have verified each
other with a cryptographic identity check — without a phone number, and without
the media ever crossing a telephone network.

I2P is not an optional proxy setting bolted on to a chat program. It is the
network the project was designed around: the transport that carries voice, the
default on Termux, and the assumption behind the latency budget, the
fragmentation sizes and the reconnect behaviour. **Tor and TLS are supported
alternatives for messaging**, with different properties — see
[Network transports](#network-transports).

> **Production release, single-author, not yet independently audited.** It
> is published to invite the review it has not had. If your safety depends on the
> security of your messaging, use something audited. The
> [Honest caveats](#honest-caveats) are not boilerplate — read them.

<p align="center">
<code>v10.34.25 · Rust core 0.17.0 · Android 0.7.0 (pre-release) · Desktop 0.18.26 (pre-release) · 1:1 chat and calls (OTR: X448 + ML-KEM-1024, AES-256-GCM) · group chat and calls (MLS+: X448 + ML-KEM-1024 and Ed448 + ML-DSA-87, AES-256-GCM) · SMP (ZKP + ML-KEM-1024 + ML-DSA-87) · I2P SAM · AAudio · TUI</code>
</p>

---

## Why OTRv4+?

This started as an attempt to build a modern private messaging client around
OTR and XMPP, with I2P as the network layer rather than as an afterthought.
Working on it turned up the usual problem with that idea: almost every part of
the stack assumes a fast, direct, identified connection, and an anonymising
overlay breaks all three assumptions at once.

So it grew. What began as chat over I2P now includes a Rust cryptographic core,
a hybrid post-quantum layer applied at each stage of the protocol rather than
only at the handshake, encrypted file transfer, and voice calls carried over
I2P datagrams. Each of those exists because the previous one exposed something
the anonymous network made harder.

The question the project is trying to answer is what a communications
application looks like when:

- the anonymous network is part of the architecture, not a proxy setting;
- encryption is end-to-end, and the server operator is not in the trust
  boundary;
- no phone number, no email address and no identity document is involved — an
  identity is a keypair plus an IRC nickname or an XMPP JID (XMPP still needs
  an account on some server; it does not need to know who you are);
- voice does not need a carrier, a PSTN leg, or a direct IP connection between
  the two people talking;
- identity can be checked cryptographically, out of band, rather than trusted
  because a server said so;
- the primitives are chosen to survive a future quantum adversary recording
  traffic today;
- and the user chooses I2P, Tor or TLS according to what they actually need.

It is a production release that has not been independently audited
([Security assessment](../README.md#security-assessment-and-audit-status)).
[WHY.md](WHY.md) is the longer
version of this argument.

### How it got here

The order matters, because each step was forced by the one before it. Milestones
by version, all traceable in [CHANGELOG.md](../CHANGELOG.md):

| | |
|---|---|
| **OTR + IRC over I2P** | The starting point: encrypted chat where the network layer does not learn your IP |
| **A Rust cryptographic core** | Key material moved out of the Python heap into `SecretBytes` with `ZeroizeOnDrop`. Every C extension was retired along the way |
| **Hybrid post-quantum** | ML-KEM-1024 in the handshake and folded into the ratchet; ML-DSA-87 in SMP (the identity check itself, v10.9.1) and group chats; 1:1 handshake authentication is classical, as in PQXDH (protocol v3, rc.214; SPEC §4.3, §10.1) |
| **XMPP alongside IRC** | A durable identity needs a durable name, which a JID is and an IRC nick is not: persistent identity and fingerprint pinning followed |
| **Encrypted voice over I2P** | v10.11.0. Then v10.12.0 added liveness detection and authenticated recovery, because an anonymising network's media path moves and stops |
| **The voice key path into Rust** | v10.13.2 — the epoch root, media keys and X448 scalar; the exchange's ML-KEM key and shared secrets followed at Android 0.6.0, finishing what the chat migration started |
| **Encrypted file transfer** | `/sendfile`, inside the established session, with a fresh key per transfer |
| **Encrypted groups (MLS+)** | MLS (RFC 9420) on a private hybrid suite, `0xF0A1`: X448 + ML-KEM-1024 and Ed448 + ML-DSA-87. In the Android app from rc.5 (2026-09-28), then the Termux client and the desktop app |
| **The Android and desktop apps** | The Android app carries its own I2P router; it was tested on phones and a laptop at rc.194 (2026-11-10). The Linux desktop app runs the same engine. The terminal clients remain, for Termux and Linux |
| **Group calls** | Over I2P datagrams, with keys from the group's MLS epoch; up to five people. Three-way calls on two phones and the desktop were tested at rc.194 (2026-11-10) and again on 2026-12-13 and 2026-12-16 |

Version numbers here start at v10.6.x because the public repository begins
mid-history; the work before that point predates this git history and is not
dated by it.

## What it provides

Every row below is implemented today. Where something is limited to one
client or one transport, the table says so.

| Feature | What it is for | Scope |
|---|---|---|
| **I2P transport** | Communication over an anonymising overlay; neither peer nor server learns the other's IP | IRC and XMPP; default on Termux; **the only transport that carries voice** |
| **End-to-end encrypted messaging** | Message contents readable only by the two endpoints | IRC and XMPP |
| **Encrypted voice** | Real-time speech, encrypted end to end, carried over I2P | XMPP, I2P only ([details](#private-voice-over-i2p)) |
| **Encrypted file transfer** | Send a file inside the established session, with a fresh key per transfer | XMPP only (`/sendfile`) |
| **Contact verification** | Confirm you are talking to who you think, using a secret agreed out of band | Both, via SMP |
| **Fingerprint pinning (TOFU)** | Notice when the identity behind a name changes | XMPP (IRC identities are ephemeral by design) |
| **Hybrid post-quantum cryptography** | Classical and post-quantum primitives together, so breaking one is not enough | 1:1 chat and calls (OTR: DAKE, ratchet, voice): X448 + ML-KEM-1024, no ML-DSA. Group chat and calls (MLS+): X448 + ML-KEM-1024 and Ed448 + ML-DSA-87. SMP: ML-KEM-1024 + ML-DSA-87 around the classical proof, inside the 1:1 session; its own PQ layer authenticates no one ([details](#hybrid-pqc-smp-v1091)) |
| **XMPP** | Interoperable messaging over an existing protocol and server | `otrv4plus_xmpp.py` |
| **IRC** | Chat over IRC, including I2P IRC networks | `otrv4+.py` |
| **Tor transport** | Alternative anonymising network for messaging | XMPP and IRC; **no voice**; live-unverified |
| **TLS 1.3 transport** | Conventional encrypted transport where I2P/Tor are not in use | XMPP and IRC; **no voice**; not anonymous |
| **Rust cryptographic core** | Keep key material and cryptographic operations out of the Python heap | `otrv4_core`, used by both clients |

Full inventory, with per-feature status: [FEATURES.md](FEATURES.md).

## Private voice over I2P

OTRv4+ carries end-to-end encrypted voice **through I2P**, not over a telephone
network and not over a direct IP connection between the two people talking.

- **No carrier leg.** Audio goes endpoint → I2P → endpoint. There is no PSTN
  path, so no carrier call detail record is created.
- **No direct IP-to-IP media connection.** Each side publishes a transient I2P
  destination for the call and tears it down afterwards. The XMPP server
  carries encrypted signalling stanzas; it never carries audio.
- **Hybrid key establishment.** The media root requires **both** X448 and
  ML-KEM-1024. Neither alone is sufficient, so an adversary recording the call
  must break both to play it back later.
- **No phone number at either end.** Identity is an XMPP JID, verified by SMP
  against a secret agreed out of band.
- **A call is refused unless the peer is verified.** The gate is the engine's
  own cryptographic predicate, not a badge or a log line: if SMP has not
  succeeded, there is no call. A peer whose pinned fingerprint has changed is
  refused until that is cleared deliberately.
- **Opus, shaped for privacy.** Opus at 24 kHz, sent as a constant 279-byte
  packet every 60 ms for the whole call, with mute sending digital silence — so
  packet size and timing carry no speech information.
- **Built for a high-latency network.** An adaptive jitter buffer, Opus in-band
  FEC, liveness detection on authenticated frames, and authenticated recovery
  when the media path moves.

**Voice is an active development area and is being tested against the realities
of I2P latency and jitter.** Median mouth-to-ear is about **917 ms**, where
ITU-T G.114 calls 400 ms the edge of comfortable — that is the cost of three
garlic-routed hops in each direction, and reducing it by using fewer hops is
the one trade this project will not make. It is not a phone replacement. A
4-hour continuous call has been sustained and a Wi-Fi-to-mobile transition
recovered authenticated media in 51 seconds (two Termux phones, v10.12). Calls
have since run between phones, the desktop and Termux, and in groups of three,
but on a handful of devices and network paths, and voice remains the
least-reviewed surface here.

Deeper: [VOICE_MEDIA_PATH.md](VOICE_MEDIA_PATH.md) ·
[VOICE_LATENCY_BUDGET.md](VOICE_LATENCY_BUDGET.md) ·
[VOICE_SOAK_TEST.md](VOICE_SOAK_TEST.md) ·
[Encrypted voice calls](#encrypted-voice-calls) below.

## Why I2P?

Two different problems, solved at two different layers — and the most common
mistake in this area is treating them as one.

> **I2P protects the network relationship.**
> **OTRv4+ protects the communication itself.**

No amount of application-layer cryptography hides *which address contacted
which server*; that is a property of the network, not of the cipher. And no
overlay network reads your messages for you — I2P carries bytes it cannot
interpret. You need both layers, and they are genuinely independent.

OTRv4+ is designed so that **communicating endpoints do not need to establish a
direct IP connection with each other when using the I2P transport.** For chat,
both peers reach a server through the overlay. For voice, each side publishes a
transient I2P destination rather than exchanging addresses that could be dialled
directly.

What this does **not** give you: I2P does not make you untraceable, and it does
not make traffic analysis impossible. Message size and timing still leak
metadata; the fact and duration of a voice call remain observable even though
constant-rate shaping removes the speech-dependent parts; and an XMPP server
still sees that two JIDs exchanged encrypted stanzas.
[SECURITY.md](../SECURITY.md) states plainly what is and is not defended against,
and [TRANSPORT_POLICY.md](TRANSPORT_POLICY.md) §1 explains why encryption,
anonymity and routing are three separate properties.

## How the architecture works

Chat and file transfer travel through a server; voice does not.

```
        You                                            Your contact
         │                                                   ▲
         │ plaintext                               plaintext │
         ▼                                                   │
  ┌─────────────────┐                             ┌─────────────────┐
  │  OTRv4+ engine  │                             │  OTRv4+ engine  │
  │   (Rust core)   │                             │   (Rust core)   │
  │  DAKE · ratchet │                             │  DAKE · ratchet │
  └─────────────────┘                             └─────────────────┘
         │                                                   ▲
         │        ╔═══════════════════════════════╗          │
         │        ║  end-to-end encrypted         ║          │
         │        ║  nothing below reads this     ║          │
         │        ╚═══════════════════════════════╝          │
         ▼                                                   │
  ┌─────────────────┐                             ┌─────────────────┐
  │  XMPP  or  IRC  │                             │  XMPP  or  IRC  │
  └─────────────────┘                             └─────────────────┘
         │                                                   ▲
         ▼                                                   │
  ┌─────────────────┐                             ┌─────────────────┐
  │    TRANSPORT    │                             │    TRANSPORT    │
  │  I2P (default)  │                             │  I2P (default)  │
  │  Tor  ·  TLS    │                             │  Tor  ·  TLS    │
  └─────────────────┘                             └─────────────────┘
         │                                                   ▲
         └──────────────►  ┌───────────────┐  ◄──────────────┘
                           │  XMPP or IRC  │
                           │    server     │
                           └───────────────┘
                     sees ciphertext, and that two
                     addresses are talking. Over I2P
                     those addresses are per-session
                     I2P destinations, not your IP.
```

Voice takes a different path. Only the signalling goes through the server, and
it goes inside the encrypted OTR channel; the audio never touches it:

```
  You                                                          Your contact
   │                                                                  │
   │   ┌── signalling (call setup, rekey) ──────────────────────┐     │
   │   │   inside the OTR channel, via the XMPP server          │     │
   │   └────────────────────────────────────────────────────────┘     │
   │                                                                  │
   │   media: Opus → AES-256-GCM → I2P datagrams                      │
   └─────────►  transient I2P destination ─── I2P ───► transient  ────┘
                (published per call, torn down afterwards)

   No PSTN. No carrier. No direct IP connection between the two endpoints.
```

Tor and TLS are alternative transports for the **messaging** layer only. Voice
is I2P-only, deliberately, and fails closed rather than downgrading.

Fuller treatment: [Architecture](#architecture) below and
[TRANSPORT_POLICY.md](TRANSPORT_POLICY.md).

## Network transports

These are **transport choices, not interchangeable security guarantees.** They
differ in what they hide, not in how strongly they encrypt: the application-layer
cryptography is identical on all three.

| Transport | What it is | Anonymity | Voice | Status |
|---|---|---|---|---|
| **I2P** | The network OTRv4+ was designed around. Garlic-routed, three hops each way, via the SAM bridge | Neither peer nor server learns your IP | **Yes** — the only transport that carries voice | Implemented; live-verified for XMPP and voice |
| **Tor** | Alternative anonymising overlay, over SOCKS5, fail-closed with no DNS leak | Neither peer nor server learns your IP | **No** — deliberately not implemented | XMPP and IRC implemented; **live-unverified** |
| **TLS 1.3** | Conventional encrypted XMPP/IRC, for environments not using an overlay | **None.** Your server sees your IP | **No** | Implemented and working |

TLS 1.3 is **not weak encryption** — it is strong encryption with no network
anonymity. Calling it "less secure" teaches the wrong lesson; calling it "not
anonymous" is right. There is no automatic downgrade between transports: one
that cannot be established fails closed rather than silently falling back to a
less private one.

Details and the full five-mode policy, including why voice over Tor is not
implemented: [TRANSPORT_POLICY.md](TRANSPORT_POLICY.md) ·
[TRANSPORT_AUDIT.md](TRANSPORT_AUDIT.md).

## What is OTRv4+?

Many people arriving here will not know what OTR is.

**Off-the-Record messaging** is a long-standing approach to private chat built
around three ideas: messages are end-to-end encrypted; keys rotate constantly so
that compromising one does not expose the conversation's history; and the
authentication is *deniable*, meaning neither party can later prove to a third
party who said what.

**OTRv4+ is an evolution of that concept**, extended with modern cryptography,
post-quantum primitives, authenticated contact verification and additional
private communications features — voice, file transfer and an I2P-first
transport layer.

It is **not stock OTRv4, and it is wire-incompatible with it.** Implementations
such as `pidgin-otr4` and CoyIM cannot talk to OTRv4+: the ML-KEM-1024 brace
key and its re-keying in the ratchet (and, until protocol v3, an ML-DSA-87
signature) and the SHAKE-256 transcript hashing are additions with no
negotiation path. Both peers must run OTRv4+.

The full wire-level protocol is [SPEC.md](SPEC.md) — enough detail to write an
independent implementation.

## Security architecture

### In simple terms

Your message or your voice audio is encrypted on your device and decrypted on
your contact's device. Nothing in between — not the server, not the network —
can read it. I2P provides the anonymous network transport. OTRv4+ provides the
authenticated cryptographic session between you and your contact, and the
identity check that tells you the session really is with them.

The two layers are independent, and you need both. Neither substitutes for the
other.

### For technical users

Which primitives each part uses:

- **1:1 chat and calls (OTR):** X448 + ML-KEM-1024. No ML-DSA: since protocol
  v3 the handshake is authenticated by a deniable Ed448 ring signature.
- **Group chat and calls (MLS+):** X448 + ML-KEM-1024 and Ed448 + ML-DSA-87.
  Every group message is signed, so a group chat is not deniable.
- **SMP, the identity check:** ML-KEM-1024 + ML-DSA-87, new for each run,
  around the classical zero-knowledge proof. It runs inside the 1:1 session,
  and those keys on their own authenticate no one
  ([details](#hybrid-pqc-smp-v1091)).

Implemented primitives, all inside the Rust `otrv4_core` module:

| Primitive | Role |
|---|---|
| **X448** | Ephemeral Diffie–Hellman: the DAKE, the double ratchet and 1:1 voice; the classical half of the MLS+ hybrid KEM |
| **ML-KEM-1024** (FIPS 203) | Post-quantum KEM — DAKE brace key, ratchet rekey, hybrid SMP binding, voice media root; the post-quantum half of the MLS+ hybrid KEM |
| **Ed448** | Long-term identity signing and ClientProfile verification; the classical half of the MLS+ composite signature |
| **Ed448 ring signatures** | Deniable authentication — the property OTR exists for |
| **ML-DSA-87** (FIPS 204) | Post-quantum signatures in SMP (per run) and the post-quantum half of the MLS+ composite signature (groups). Not in the 1:1 handshake or on any 1:1 message since protocol v3 |
| **SHAKE-256** | Key schedule, ring-signature challenge, transcript hashing |
| **AES-256-GCM** | Authenticated encryption of 1:1 and group messages, voice media (1:1 and group calls) and at-rest stores |
| **Argon2id** | SMP passphrase stretch on wire versions 0x03 and 0x04 (0x04 since rc.216, the only one spoken), salted with the session ID and both fingerprints |

Architecture:

- **A DAKE** (Deniable Authenticated Key Exchange) establishes the session,
  hybrid from the start: X448 with ML-KEM-1024 for agreement, an Ed448 ring
  signature and prekey X448 for authentication -- deniable, and classical
  (protocol v3, SPEC §4.3).
- **A double ratchet** rotates keys per message, and (protocol v2) folds
  **fresh ML-KEM-1024 secrets** into its root key across the DH ratchet steps —
  not only at the handshake. The first DH step comes after 100 messages in one
  direction or 24 hours; from then on, about every round trip.
- **SMP** (Socialist Millionaire Protocol) verifies identity against a secret
  agreed out of band, with the classical zero-knowledge proof wrapped in an
  ML-KEM-1024 + ML-DSA-87 binding layer. The passphrase never goes on the wire.
- **Fingerprint pinning** on XMPP: pinned at first contact, a later change is
  reported and never auto-accepted, and refuses voice until cleared
  deliberately.
- **Python orchestrates; Rust holds the secrets.** Long-term private keys,
  session keys, every voice key (the epoch root, media keys, and the exchange's
  X448 and ML-KEM keys and shared secrets) and the MLS group state live in Rust,
  zeroized on drop, with no accessor. Python holds opaque handles.

Then: [SECURITY.md](../SECURITY.md) for the threat model and what is *not*
defended against · [SPEC.md](SPEC.md) for the wire format ·
[SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) for the machine-checked list.

## Project status

CI being green is not the same as a feature working on a device, and this
section keeps those apart.

| Area | Status |
|---|---|
| **Chat over I2P** | Working. Two-peer live runs on `irc.postman.i2p` (IRC) and a Prosody server reachable over I2P SAM (XMPP). XMPP is newer and has had fewer runs than IRC |
| **Chat over TLS 1.3** | Working. Live-verified for IRC on Libera.chat |
| **Chat over Tor** | Implemented, **live-unverified** — the code path exists and has not been exercised against a real hidden service |
| **Hybrid PQC DAKE, ratchet and SMP** | Working, live-verified. **Unreviewed** — see caveats |
| **Encrypted file transfer** | Working, XMPP only: tested on phones and the desktop (rc.194, 2026-11-10). `/sendfile` in the terminal client; see [FILE_TRANSFER_TEST_PLAN.md](FILE_TRANSFER_TEST_PLAN.md) |
| **Encrypted voice over I2P** | **Working, still developing.** 1:1 calls between phones, the desktop and Termux (rc.194, 2026-11-10), and group calls of three, two phones and the desktop (rc.194; again on 2026-12-13 and 2026-12-16). Earlier, two Termux phones: mid-call hybrid rekeys, a 4-hour soak and a network transition. Five-person group calls not tested yet; latency reduction is open work. What is not yet tried on devices is in the README's *Project status* and [ROADMAP.md](ROADMAP.md) |
| **Android app** | **Working.** Chat, OTRv4+, SMP, files, voice notes, 1:1 and group calls, voice masking and the app lock tested on phones (rc.194, 2026-11-10), and again in part since (README, *Android app*). It keeps `-experimental` and `-untested` in its version until the full checklist passes on a later build ([VERSIONING.md](VERSIONING.md)). Open gates, item by item: [ANDROID_XMPP_MILESTONE.md](ANDROID_XMPP_MILESTONE.md) §7; root causes and history: [ANDROID_FOUNDATION_REPORT.md](ANDROID_FOUNDATION_REPORT.md) |
| **Desktop app** | **Working.** The Linux app (Ubuntu, Debian, Qubes OS) on the same engine: chat, groups, files, voice notes and calls. Its 1:1 and group calls and its echo cancellation were tested with the phones (rc.194, 2026-11-10; group calls again on 2026-12-13 and 2026-12-16) ([desktop/README.md](../desktop/README.md)) |
| **Encrypted group chat (MLS)** | **Working.** Secure groups over MLS+ (RFC 9420 on the hybrid suite `0xF0A1`: X448 + ML-KEM-1024 and Ed448 + ML-DSA-87), in the Android app, the desktop app and the Termux XMPP client. Four clients (two apps, two Termux) on two phones have sent and read each other's messages; two phones and the desktop share groups and group calls (2026-12-13, 2026-12-16). See [Encrypted group chat (MLS)](#encrypted-group-chat-mls). An ordinary XMPP room (XEP-0045) is **not** this: it is readable by the server hosting it. [SPEC_GROUP.md](SPEC_GROUP.md) is an earlier design, not implemented |
| **External security review** | **None.** This is the single largest gap |

Most people use the Android and desktop apps. The terminal clients remain,
for Termux and Linux, and for IRC.

## Documentation

**Start here**

- [Quick start](#quick-start) — running it on Termux in about ten minutes
- [WHY.md](WHY.md) — why this project exists
- [FEATURES.md](FEATURES.md) — the full feature inventory, with status per feature
- [ROADMAP.md](ROADMAP.md) — what shipped recently and what is planned

**Security and protocol**

- [SECURITY.md](../SECURITY.md) — threat model: what is defended against, and what is not
- [SPEC.md](SPEC.md) — the formal wire-level protocol specification
- [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) — the machine-checked invariant list
- [SECURITY_ISSUES.md](SECURITY_ISSUES.md) — open and resolved security findings
- [SPEC_GROUP.md](SPEC_GROUP.md) — an earlier group protocol design, not implemented (the groups that ship are MLS+)

**Transports and I2P**

- [TRANSPORT_POLICY.md](TRANSPORT_POLICY.md) — which networks may carry traffic, and the rules
- [TRANSPORT_AUDIT.md](TRANSPORT_AUDIT.md) — what the code actually does today
- [I2P setup](#2-clone-and-build) — i2pd and the SAM bridge, in Quick start

**Voice**

- [VOICE_MEDIA_PATH.md](VOICE_MEDIA_PATH.md) — the media path end to end
- [VOICE_LATENCY_BUDGET.md](VOICE_LATENCY_BUDGET.md) — where the milliseconds go
- [VOICE_SOAK_TEST.md](VOICE_SOAK_TEST.md) — the long-call test procedure
- [VOICE_AUDIT_REPORT.md](VOICE_AUDIT_REPORT.md) — the voice security audit
- [Rust/VOICE_TUNING.md](../Rust/VOICE_TUNING.md) — every tuning knob and its trade-off

**Android**

- [ANDROID_FOUNDATION_REPORT.md](ANDROID_FOUNDATION_REPORT.md) — current status, root causes, what is unverified
- [ANDROID_XMPP_MILESTONE.md](ANDROID_XMPP_MILESTONE.md) — account registration, rooms, and the diagnostic-privacy reversal
- [ANDROID_ENCRYPTION_ARCHITECTURE.md](ANDROID_ENCRYPTION_ARCHITECTURE.md) — the account boundary, the encryption-provider boundary, and what is not implemented
- [VOICE_PATH_INVESTIGATION.md](VOICE_PATH_INVESTIGATION.md) — what the voice diagnostics were actually measuring, and the two that were wrong
- [ANDROID_I2P_ARCHITECTURE.md](ANDROID_I2P_ARCHITECTURE.md) — how I2P works on Android
- [ANDROID_CHAT_ARCHITECTURE.md](ANDROID_CHAT_ARCHITECTURE.md) — the messaging layer
- [ANDROID_STORAGE_AUDIT.md](ANDROID_STORAGE_AUDIT.md) — what is stored, and how it is protected
- [ANDROID_MESSAGING_DEVICE_TEST.md](ANDROID_MESSAGING_DEVICE_TEST.md) — the handset acceptance procedure

**Development**

- [DEVELOPMENT.md](DEVELOPMENT.md) — build environment and test plan
- [CONTRIBUTING.md](../CONTRIBUTING.md) — PR guidelines
- [CHANGELOG.md](../CHANGELOG.md) — per-version changes
- [VERSIONING.md](VERSIONING.md) — the version scheme, and which numbers are wire formats
- [MIGRATION.md](MIGRATION.md) — moving from earlier versions

**Licensing**

- [LICENSE](../LICENSE) (AGPL-3.0) · [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md) · [LICENSING.md](../LICENSING.md) (what is licensed how; documentation is CC BY-SA 4.0) · [ASSETS.md](ASSETS.md) · [LICENSING_AUDIT.md](LICENSING_AUDIT.md) · [CLA.md](../CLA.md)

**Known limitations** — [Honest caveats](#honest-caveats) below, and
[SECURITY.md](../SECURITY.md) §"What OTRv4+ does not defend against".

---

## In action


<p align="center">
  <img src="images/example.png" width="680" alt="OTRv4+ TUI, encrypted session with SMP verified">
</p>

<p align="center"><em>The IRC client. Full OTRv4 DAKE + SMP verification with a hybrid PQC layer (ML-KEM-1024 + ML-DSA-87 + classical ZKP). Blue 🔵 = identity confirmed. Tested live on both Libera.chat TLS and irc.postman.i2p I2P SAM.<br>Ctrl+P or Ctrl+S to pause and scroll back. Type <code>/tui</code> to toggle pinned chrome.</em></p>

### The XMPP client

<p align="center">
  <img src="images/xmpp-verify.png" width="420" alt="OTRv4+ XMPP client: device provisioning, DAKE, and SMP verified">
</p>

<p align="center"><em>Provisioning checks the packages, the microphone, the I2P SAM bridge and the Rust ratchet before it will start, then <code>/otr</code> and <code>/smp</code>. The passphrase prompt is a hidden read — it never reaches the scrollback. Same Rust crypto core as the IRC client.</em></p>

<p align="center">
  <img src="images/xmpp-call-sendfile.png" width="420" alt="OTRv4+ XMPP client: encrypted voice call and file transfer after SMP verification">
</p>

<p align="center"><em>The same session continuing into <code>/call</code> and <code>/sendfile</code>. Voice is Opus 24 kHz over I2P datagrams with constant-rate shaping, so packet size and timing carry no speech information; <code>/hangup</code> reports what was sent, what was dropped, and that every media key was zeroized. File transfer runs inside the established OTR session and waits for the peer to accept.</em></p>

<p align="center"><em><strong>Both clients above are terminal programs.</strong> They run in a shell — Termux on Android, or any terminal on Linux — and everything above is the client's own output. The Android and desktop apps have screens of their own (see the README's Screenshots).</em></p>

---

## The cryptography, in one diagram

The sections above are the product. This is the construction underneath it, and
it is the part that most needs reviewing.

OTRv4+ ships as an Android app, a Linux desktop app and two command-line
clients (one for IRC, one for XMPP), implementing OTRv4 with a post-quantum
hybrid layer added at each stage of the protocol, including the SMP
identity-verification step and encrypted voice calls carried over I2P, which
detect, diagnose and recover from a media path that stops. The apps and the
XMPP client speak XMPP, over I2P, Tor or TLS; all of them run the same Rust
crypto core, wrapped by a thin Python orchestration layer
([Project status](#project-status)).

Hybrid classical + post-quantum cryptography: X448 with ML-KEM-1024 for key
agreement, keying AES-256-GCM for the message itself. The handshake is
authenticated by the Ed448 ring signature and prekey X448 alone (protocol v3,
rc.214): v2's long-term ML-DSA-87 signatures, which made taking part in a
handshake provable, are gone. Authentication is therefore classical, as in
Signal's PQXDH (SPEC §4.3, §10.1).

What actually encrypts a message, top to bottom:

```
        X448  +  ML-KEM-1024              key agreement (DAKE)
  Ed448 ring signature, prekey X448      authentication: deniable, classical
                                          (v3: no long-term signature)
                  |
                  v
      OTRv4+ double ratchet (v2)          fresh ML-KEM-1024 secrets folded into
      SHAKE-256 key schedule              the root key: about every round trip,
                                          once the first DH step (after 100
                                          messages or 24 h) has happened
                  |
                  v
             AES-256-GCM
                  |
                  v
       encrypted OTR message
```

Two things that chain is easy to draw wrong. **Ed448 ring signatures are not
optional decoration** — they are OTR's deniable authentication, and since
protocol v3 the only signature in the handshake (v2 added long-term ML-DSA-87
signatures, which were attributable and are removed: SPEC §10.1). And
**the KEM is not a one-time handshake step**: in protocol v2 every sending
chain carries an ML-KEM-1024 encapsulation key or the answer to the peer's,
and each new secret is folded into the root key — about once per round trip,
from the first DH ratchet step on. This engine takes that first step after 100
messages in one direction or 24 hours; until then a conversation runs on the
handshake's keys, which already include an ML-KEM-1024 secret (SPEC §5.1–5.2;
before v2 the rotated key fed nothing, audit A1). That placement is the difference from
PQXDH, which applies the KEM to the initial agreement; it is not a claim to be
"more post-quantum" than Signal.

SMP sits beside this chain rather than inside it. It has no AES of its own —
see [Hybrid PQC SMP](#hybrid-pqc-smp-v1091) — but every SMP message travels as
a TLV through the ratchet above, so it is AES-256-GCM in transit like anything
else.

**Single-author project: a production release that has not been independently audited.** The author is not a cryptographer. The protocol composition (the DAKE wiring, the hybrid SMP construction) has had no external review, and the Rust crypto crates it depends on (`ed448-goldilocks-plus`, whose `kex` feature also gives X448, and RustCrypto's `ml-kem` and `ml-dsa`) have had no formal review either. If your safety depends on the security of your messaging, use something that has been audited.

## Authorship

This codebase is AI-generated. The author has not personally written the Rust or Python in this repository and is not a software engineer by trade. What the author brings is years of hands-on experience with PGP, Qubes OS, and adjacent privacy and security tooling, used to direct the design, drive the debugging, and run the live two-peer testing that each change had to pass before being committed. Claude (Anthropic) wrote the implementation under that direction.

This is a real distinction from a project where an experienced cryptography engineer personally authored the code. Strong familiarity with security tools is not the same skill as being able to read and audit a hybrid SMP construction or a DAKE state machine line by line, and this README does not pretend otherwise. Read the rest of this document, and especially the Honest caveats section, with that in mind.

## Where it fits

OTRv4+ occupies a narrow niche. Here is roughly where it sits relative to other tools, accurate to the best of the author's knowledge; corrections welcome:

| | OTRv4+ | Signal | Stock OTRv4 | Matrix/Element |
|---|---|---|---|---|
| Identifier required | None (IRC nick / XMPP JID) | Phone number | None | Email/phone |
| Transport | IRC or XMPP over I2P / Tor / TLS | Centralised servers | IRC/XMPP | Centralised homeservers |
| Post-quantum KEM | ML-KEM-1024, in the handshake and folded into the ratchet (about every round trip after the first DH step) | ML-KEM-1024, initial handshake (PQXDH) | None | None |
| Post-quantum signatures | ML-DSA-87 in SMP and group chats; not in the 1:1 handshake (v3) | No | No | No |
| Post-quantum SMP | Yes (hybrid) | N/A (no SMP) | No | No |
| Deniable auth | Ed448 ring signature, no long-term signature (v3); group chats are signed | Yes (X3DH/PQXDH) | Yes | No |
| Network-layer anonymity | I2P (new destination per session) | No | Depends | No |

**The niche:** synchronous, pseudonymous, end-to-end encrypted conversation — chat and voice — where both parties are online, no phone number is needed and no account is tied to who you are, the network layer hides your IP, and Category-5 post-quantum parameters are used throughout, including the SMP identity check and the voice media key. Whether that hardening holds depends on the construction being correct, which has not been reviewed.

On the KEM row, since it is easy to get wrong: Signal's PQXDH also uses ML-KEM-1024, so both are at the same parameter level. The difference is *placement* — PQXDH applies the KEM to the initial key agreement; OTRv4+ also folds fresh ML-KEM-1024 secrets into the ratchet (about every round trip, once the first DH step has happened), and uses ML-KEM in SMP and per voice call and rekey. That is the distinction; it is not a claim to be "more post-quantum" than Signal.

Signal is faster, asynchronous, and the right choice for almost everyone. OTRv4+ is for sessions where you want a pseudonymous, account-free channel over an anonymising network with a shared-secret identity check, and will pay the latency: a full hybrid-PQC handshake takes ~15 minutes over IRC/I2P, or about a minute over XMPP. See [WHY.md](WHY.md).

## Quick start

For someone who wants to try it in about ten minutes on Termux (Android, aarch64).

> **There is also an Android app, and this is not it.** CI publishes each
> green build on the [Releases page](https://github.com/muc111/OTRv4Plus/releases);
> what was tested on phones, and when, is in the README's "Android app". This
> section is the terminal client on Termux.

### 1. Install dependencies

```bash
# Termux (cmake: there is no Android wheel of pycares, slixmpp's DNS library,
# so pip builds it, and its build needs CMake)
pkg install python rust openssl clang git cmake
# Ubuntu 24.04+ / Debian 13+ (Rust from rustup: the distribution's rustc is
# older than the core's minimum, 1.91). python3-dev has libpython3.X.so,
# which build.sh's Rust tests link.
sudo apt install git python3 python3-venv python3-dev build-essential curl libopus0 pulseaudio-utils
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"     # Rust on this terminal's PATH (build.sh also finds ~/.cargo/bin)
# Any other Linux (Arch, CachyOS, Fedora, openSUSE, Void and the rest): after
# the clone in step 2, `bash desktop/install.sh --no-run` installs all of it,
# the I2P router included, and runs build.sh (it builds the desktop app too).
```

No `pip install` step: `Rust/build.sh` creates the project virtualenv `.venv`
and installs the clients' Python modules (PySocks, slixmpp and its aiodns)
into it when they are missing. That also avoids Ubuntu's and Debian's
"externally-managed-environment" refusal (PEP 668), which blocks
`pip install` into the system Python. The clients are run with
`.venv/bin/python`.

`argon2-cffi` is no longer needed. Stored SMP auto-respond passphrases and the
XMPP identity key file are read, sealed and held by the Rust core
(`Rust/src/at_rest.rs`); the Python key derivation and its scrypt fallback are
gone. A store written by an older version is migrated on first start; one the
core cannot read (only possible if it was written by the old scrypt fallback)
is moved aside with a warning and never overwritten.

Python **3.12 or newer** is required — `otrv4+.py` uses PEP 701 f-string syntax
that does not parse on 3.11, so an older interpreter fails with a `SyntaxError`
inside an import rather than a clear message.

For **voice calls** (1:1 and group): on Linux, `libopus0` and
`pulseaudio-utils` are in the apt line above (parec/pacat; PipeWire provides
the same). On Termux:

```bash
pkg install libopus termux-api       # Termux: the Opus codec, and Termux:API for the ringer
```

`Rust/build.sh` installs the Python binding (`opuslib==3.0.1`, by hash from `client/requirements-voice.txt`, M4) into `.venv`
and checks that libopus loads and that parec/pacat exist, with a `!!!` notice
naming the package if not. A client without them still joins a call, but
can neither hear nor be heard -- and says so in the call.

The Termux package is `libopus`, not `opus` — `pkg install opus` fails with
*Unable to locate package*.

Chat needs neither. Voice needs no Python cryptography library: since v10.13.2
the whole voice key path — media AES-256-GCM, the HKDF-SHA512 schedule and the
X448 exchange — runs inside `otrv4_core`. Earlier revisions of this section
told you to `pip install cryptography` for voice; that is no longer true, and
`cryptography` is now only needed to run the **test suite**, where
`tests/test_voice_rust_parity.py` uses it to build an independent reference
derivation to check the Rust one against.

For **clearnet/TLS** (fastest, no extra setup):
```bash
.venv/bin/python otrv4+.py -s irc.libera.chat
```

For **I2P** (strongest anonymity): you need I2P running with the SAM bridge enabled on port 7656. The I2P Android app from F-Droid or Google Play handles this; enable "Use SAM bridge" in its settings.

For **Tor**: Orbot must be running with SOCKS5 on port 9050.

On a Linux computer the clients check whose program holds that port before
they send anything, and refuse one another login account runs: while the
router or Tor is down, anyone else on the machine could otherwise listen
there and read the connection (docs/SECURITY_ISSUES.md X2). A router or Tor
from the system's packages runs as its own system account and passes; one
run under a dedicated ordinary account is accepted by naming its uid in
`OTRV4PLUS_TRUSTED_BRIDGE_UID`.

### 2. Clone and build

```bash
git clone -b dev https://github.com/muc111/OTRv4Plus.git    # or -b main: README, Pick a branch
cd OTRv4Plus/Rust
bash build.sh        # tests, lints, builds the core with secure groups into ../.venv
cd ..
```

`build.sh` ends with `BUILD OK`; what each of its steps does is in
[build.sh in detail](#buildsh-in-detail).

**If you run cargo yourself, run it from inside `Rust/`**, as `build.sh` does. `Rust/.cargo/config.toml`
supplies a build fix for musl targets (Alpine and similar), and cargo only
finds that file by walking up from the directory it is invoked in — so
`cargo build --manifest-path Rust/Cargo.toml` from the repository root will
skip it and fail. See [Building on musl](#building-on-musl) below.

The `extension-module` feature is explicit as of v10.11.1. It was previously in
`default`, which told PyO3 not to link libpython — correct for the `.so`, and
fatal for anything else. It meant `cargo test` failed at link time, so all 35
unit tests in the crate had never been executed. Moving it out of `default`
costs one flag on the build line and makes the test suite reachable.

As of v10.7.5 there are no C extensions to compile. The **chat** path is Rust-core-only: every cryptographic operation behind messaging runs inside `otrv4_core`.

The **voice** path was the exception until v10.13.2, and this paragraph used to say so. `otrv4plus_voice.py` used the Python `cryptography` library for the media AES-256-GCM, the HKDF-SHA512 voice key schedule and the X448 half of the voice key exchange — so there were two AES-256-GCM implementations in the tree and "one cryptographic surface" would have been false. All three moved into `otrv4_core` at v10.13.2: the epoch root is `SecretBytes<64>` behind a handle with no accessor, media keys are `SecretBytes<32>` with no getter, and the X448 private scalar is `SecretBytes<56>`, single-use. `_require_rust_voice()` is a hard requirement with no Python fallback, because falling back would restore exactly what was removed.

So voice no longer needs `cryptography` at run time, and the library is a **test** dependency rather than a runtime one. What remains Python-side in the voice path touches no key material: the frame header, the AAD construction, the replay window, the jitter buffer and the rekey state machine.

### build.sh in detail

`Rust/build.sh` needs nothing else prepared. It creates the project's own
Python environment in `OTRv4Plus/.venv` (it can still use the modules
installed with pip), installs its pinned build tool there (on Termux it
compiles it once, serially, and keeps the result in `~/.cache/otrv4plus`),
runs the Rust tests and lints, installs the core with secure groups (MLS)
into `.venv`, checks that both clients (IRC and XMPP) load against it, and
ends with `otrv4_core imported OK`, `secure groups (MLS): yes` and
`BUILD OK`. Both clients switch to `.venv/bin/python` by themselves if
started with another Python.

On a phone, keep Termux open until it finishes (it holds a wake lock), set
Settings > Apps > Termux > Battery to Unrestricted, and on Android 14+ turn on
Developer options > "Disable child process restrictions": Android otherwise
kills long builds. Long steps print progress every minute and say plainly if
nothing is happening. Every run is logged in full to
`~/.cache/otrv4plus/logs/latest.log`; if a build fails, that file is what to
send. Running `bash build.sh` again resumes from the work already done.

If `git pull` refuses because of local changes, `git status` shows what they
are; `git reset --hard origin/main` discards them.

### Building on musl

On Alpine, or any musl toolchain, the build **succeeds and produces no
`libotrv4_core.so`**, which is quieter than a failure:

```
$ cp target/release/libotrv4_core.so ../otrv4_core.so
cp: cannot stat 'target/release/libotrv4_core.so': No such file or directory
$ ls target/release/libotrv4_core.*
target/release/libotrv4_core.d    target/release/libotrv4_core.rlib
```

musl targets enable `crt-static` by default, and rustc cannot build a cdylib
against a statically linked C runtime — so it drops the crate type, mentions
it in one line among the compile output, and exits 0. The `.so` this whole
step exists to produce simply is not there.

`Rust/.cargo/config.toml` turns `crt-static` off for the musl triples, which
restores it. The resulting `.so` links musl dynamically, which is what a musl
Python needs to load it. If you have bypassed that file, `build.rs` says so
rather than letting the `cp` fail unexplained, and you can pass the flag
directly:

```bash
RUSTFLAGS="-C target-feature=-crt-static" \
  cargo build --release --features extension-module,pq-rust
```

**`cargo test` on Alpine needs the same flag.** Without it the test binary is
linked `-static-pie` and the linker asks for a static libpython that Alpine
does not ship:

```
cannot find -lpython3.12: No such file or directory
have you installed the static version of the python3.12 library ?
```

The test binary links libpython on purpose — that is why `extension-module`
is not in `default` — so it needs a *dynamic* link to find
`libpython3.12.so`. Running cargo from inside `Rust/` covers this too.

Builds before v10.32 also stopped on musl before compiling any Rust, in
PQClean's `compat.h`, which uses glibc's `__GNUC_PREREQ` macro. The core has
no PQClean now, so that failure and its fix are gone. Only the unshipped
cross-check crate `Rust/audit` still compiles PQClean; on musl, build it with
`CC=clang` (`Rust/audit/Cargo.toml`).

### 3. Verify the build (recommended)

```bash
cd Rust
cargo test --lib            # 65 tests (the SMP tests are 3072-bit DH)
cargo test --lib ratchet    # 26 ratchet tests, about a second
cd ..
```

Expected: `test result: ok. 65 passed; 0 failed`. Four groups matter most:

| Test | Checks |
|---|---|
| `test_vectors::ed448_rfc8032_vectors_byte_exact` | Rust Ed448 against RFC 8032 §7.4 |
| `key_handles::x448_rfc7748_known_answer` | Rust X448 against RFC 7748 §5.2 |
| `smp::pq_smp_matching_secret_verifies` | Full hybrid PQ SMP round trip |
| `ratchet::forged_frame_does_not_desync_the_receive_chain` | RT-1 regression (see Security fixes) |

What these tests do and do not tell you: a pass confirms the **primitives** (Ed448, X448) match their published RFC vectors byte-for-byte, so the low-level math is implemented correctly. It does **not** certify the surrounding protocol: the DAKE wiring and the hybrid SMP construction are unreviewed, and no test here can establish that they are secure. Treat a green run as "the building blocks are correct," not "the system is safe."

### 4. Run it

```bash
PYTHONMALLOC=malloc .venv/bin/python otrv4+.py --debug
```

You should see the banner, the I2P SAM bridge handshake, the IRC connection to `irc.postman.i2p`, an auto-join of `#otr`, and a prompt. Other users in `#otr` running the same client are available for an OTR session.

### 5. Talk to a peer

If another user is in `#otr` (their nick is `SomeNick`), type:

```
/otr SomeNick
```

This starts the OTRv4 DAKE handshake. Fingerprints display once the DAKE completes. Type `y` to trust. Either side then types a shared SMP secret (agreed out of band) and runs `/smp start`.

Typical completion times (measured, hybrid PQC SMP v10.9.1):
- **TLS clearnet** (Libera.chat): DAKE + SMP verified in **under 6 minutes**
- **I2P SAM** (irc.postman.i2p): DAKE + SMP verified in **~15–16 minutes** (fragment rate limiting required due to server flood policy)
- **Tor**: 8–12 minutes (estimated)

You see `✅ SMP VERIFIED` in blue when done.

From that point, messages typed in the peer tab are end-to-end encrypted with the hybrid post-quantum scheme.

## XMPP transport

`otrv4plus_xmpp.py` runs the exact same DAKE, SMP, and double-ratchet implementation in `otrv4_core` over XMPP instead of IRC. It is a separate harness built on `slixmpp`; everything in this README under Architecture, Key exchange, and Hybrid PQC SMP is the identical underlying engine. Only the network transport differs.

### Running it

```bash
.venv/bin/python otrv4plus_xmpp.py \
  --jid alice@<vhost>.b32.i2p \
  --server <c2s-tunnel>.b32.i2p \
  --peer bob@<vhost>.b32.i2p \
  --debug
```

#### No `--insecure-tls`, and why

Nothing above passes it, because over I2P nothing needs it.

A `.b32.i2p` address is the SHA-256 of the server's destination key: reaching
that address means reaching that key-holder, over I2P's own end-to-end
encryption, or not connecting at all. There is no certificate authority in the
path and no MITM position for one to defend against. The same is true of a v3
`.onion` name over Tor, which *is* the server's public key.

So the client decides by transport rather than by flag:

| Server | Certificate check |
|---|---|
| `.b32.i2p` over I2P | skipped — the address authenticates the endpoint, and the client says so |
| `.onion` over Tor | skipped — same reason |
| clearnet | **required**, and only `--insecure-tls` disables it, with a warning |

The flag still exists for a clearnet server with a self-signed certificate.
It is no longer part of any normal command, which matters: a flag with
"insecure" in it, typed daily for a link that is not insecure, teaches a habit
that is genuinely dangerous the first time someone carries it to a clearnet
host.

**A certificate would not add much here.** It proves possession of a key, not
that a server is uncompromised — an attacker who took the server holds the key
too and serves the same certificate. Certificates detect *substitution*, and
substitution is what the b32 already prevents. No public CA issues for `.i2p`
in any case, since it is outside the public DNS namespace.

#### Not typing the b32 every time

`.i2p` names are **not DNS**. A router resolves only the names in its own
address book, which it builds from subscriptions, and a private server is in
nobody's subscription — so `otrv4plus.i2p` resolves on the machine that
created it and nowhere else, while the 52-character `.b32.i2p` form works
everywhere because it *is* the destination hash. That is why the long form has
to be pasted, and it is unreasonable on a phone keyboard.

**The project's own server is already in the box.** `client/i2p_hosts.defaults`
ships with the source, so a fresh clone connects with the short name and never
sees a b32:

```bash
.venv/bin/python otrv4plus_xmpp.py --jid alice@otrv4plus.i2p \
                         --peer bob@otrv4plus.i2p
```

That file is also how a **server move** reaches people. Ship a new line, users
`git pull`, and the same command they have always run reaches the new address.
Delete its contents if you would rather trust nothing shipped — everything
still works with an explicit `--server`.

**Precedence, and why.** `~/.otrv4plus/i2p_hosts` is yours and an update never
edits it. A line you wrote by hand always wins: you meant it. A line the
client *learned* by itself, marked `# learned`, yields to a changed shipped
default and says so — otherwise your first successful connection would pin an
address forever and a server move would strand you.

**The client writes this for you.** The first time a connection to a
`.b32.i2p` server succeeds, the mapping from your JID's domain to that
destination is recorded automatically, and it says so:

```
[i2p] recorded otrv4plus.i2p = <52 characters>.b32.i2p in ~/.otrv4plus/i2p_hosts
[i2p] next time:  --jid bob@otrv4plus.i2p --peer <peer> (no --server needed)
```

It records only after the connection worked, because that is the only moment
the pair is known to be good. If the name is already recorded against a
*different* destination it is left alone and reported — a server that moved is
something you should see, not something the client quietly adopts.

Or write it by hand, in `~/.otrv4plus/i2p_hosts`:

```
# name = destination
otrv4plus.i2p = <the server's 52-character address>.b32.i2p
```

Then the address is the JID's own domain and **`--server` is no longer
needed**:

```bash
.venv/bin/python otrv4plus_xmpp.py \
  --jid alice@otrv4plus.i2p \
  --peer bob@otrv4plus.i2p
```

The client prints the substitution when it uses one, so you always see which
destination you actually reached.

**What an alias is, and is not.** It is a note to yourself about what a name
means on this device. It is not authenticated, it is not published, and it
proves nothing about who answers. Nothing about the security of a conversation
rests on it: the DAKE authenticates the peer and TOFU pins their identity key,
so pointing an alias at the wrong server gives you a failed connection or a
server that cannot read anything — not a silent impersonation. An address
given in full as `.b32.i2p` is never looked up in the file, so a local file
cannot redirect an address you spelled out.

**The client never touches i2pd's own address book.** That format varies
between versions, the daemon owns and rewrites those files, and a bad write
would break name resolution for every I2P application on the device rather
than just this one — so the alias file is ours, in our directory, and the
router's is left alone.

The alternative, if you would rather every I2P application on the device knew
the name, is the router's own address book (`i2pd`: an entry under
`~/.i2pd/addressbook/`), edited by you. Publishing a name properly, so that *other* people's
routers resolve it, means registering it with an I2P naming service — a
server-operator task, with propagation delay, and out of scope for the client.

`--sam-host` / `--sam-port` point it at an I2P-hosted XMPP server through the same SAM bridge setup as the IRC client. `--no-i2p` connects to a clearnet/TLS XMPP server directly. `--no-tui` switches to plain linear scrollback. `--no-reconnect` disables the reconnect loop. Run `--help` for the full flag list.

### Security hardening (v10.10.4)

The XMPP harness received a full production hardening pass. Every change is in `otrv4plus_xmpp.py`; the Rust core is unchanged.

**Subscription approval gate.** `auto_authorize` is `None` and `auto_subscribe` `False`: slixmpp answers no request by itself (`False` would refuse at once, with a directed unavailable presence from the full JID, which told any requester that the user was online -- J11). All incoming subscription requests are queued in `_pending_subscriptions` and require an explicit `/accept <jid>` or `/deny <jid>` before presence is shared. Previously the client auto-approved all subscription requests, which would allow a hostile JID to silently add itself as a contact.

**Per-peer rate limiting.** Inbound messages are capped at 20 per peer per 5-second window. Messages exceeding the limit are dropped with a `[rate-limit]` notice. Implemented via a per-peer `collections.deque` of monotonic timestamps; no state persists across reconnects.

**SMP secret validation.** Passphrase length is checked before passing to the Rust engine: minimum 8 characters, maximum 512 characters. Applied in `store_smp_secret`, `smp_start`, and `_handle_smp_secret_answer`. Previously any non-empty string, including a single space, was accepted.

**Session-local block list.** `/block <jid>` drops all inbound messages from a JID without processing or displaying them. The block is checked before the rate limiter and before OTR processing. Session-local only; clears on exit. `/unblock <jid>` and `/blocked` manage the list.

**XEP plugins.** Plugins registered in `__init__` alongside existing XEP-0030 and XEP-0085:

| Plugin | Purpose |
|--------|---------|
| XEP-0115 | Entity capabilities — efficient feature advertisement to peers; slixmpp's handler, which queries the sender's full JID, runs only for this account and people the user asked to see (J10) |
| XEP-0184 | Delivery receipts: answered only to somebody who may see our presence ("from", "both"), since a receipt says we are online (J4); not requested |
| XEP-0198 | Stream management — stanza acks; graceful degradation if server lacks support |
| XEP-0199 | XMPP Ping — available for `/ping <jid>` on demand |

**Multi-device and messenger XEPs (rc.65).** Shared rules in `otrv4plus_sync`
and `otrv4plus_actions`; the app's half in `android_bridge/sync.py` and
`android_bridge/account_sync.py`, the terminal's in `otrv4plus_termsync.py`.

| XEP | What it does here |
|-----|-------------------|
| XEP-0280 | Carbons. Accepted only from our own bare JID. Plaintext copies are shown; OTR frames are marked `<private/>`/`<no-copy/>` and a copied frame is never given to the engine. |
| XEP-0313 | Archive catch-up on connect, after a per-account cursor (newest page first time). Plaintext only; OTR frames carry `<no-permanent-store/>`. |
| XEP-0359 | Every typed message has a random origin-id = id; a stanza-id is trusted only from our own server. |
| XEP-0184 / XEP-0333 | Delivered and read ticks; answered only to contacts with a presence subscription from us. Read markers can be switched off. **Outside the OTR channel**, in encrypted conversations too: they are XMPP elements, so the server sees that (and when) a message was delivered or read, never what it said. |
| XEP-0085 | Typing, same rule, can be switched off. **Outside the OTR channel** like the ticks: the server sees when someone is typing. Presence is outside it too. |
| XEP-0352 | Client state indication from app visibility. |
| XEP-0191 / XEP-0377 | Server-side blocking, optional spam report; pushes accepted only from our own server. |
| XEP-0402 | Private (whitelist) room bookmarks with autojoin; not published if publish-options are not honoured; never for secure groups. |
| XEP-0410 | Room self-ping every 10 min; `not-acceptable` -> rejoin. |
| XEP-0308 / XEP-0424 / XEP-0444 / XEP-0461 | Correct, delete for everyone, react, reply -- in PLAINTEXT conversations only. Encrypted conversations carry the same inside the OTR payload as the MESSAGE_META TLV (0x0021): `{"v":1,"id":...,"edit"|"retract"|"react":target,"emoji":[...],"reply":...}`, sent with the fail-closed `send_text_with_tlv`. The author rule (a correction or deletion only applies to that author's message) is enforced where messages are shown. |

XEP-0198 registration is wrapped in `try/except`; if the server does not advertise stream management the plugin silently disables, the session continues, and no exception surfaces to the user.

**Automatic reconnect (I2P-aware).** On disconnect, the client waits with exponential backoff (5 s base, 300 s ceiling) then re-establishes the I2P SAM tunnel via `start_i2p_sam_forwarder` before reconnecting slixmpp. SAM parameters are stored as `_sam_params` before the first connect so they are available to the reconnect loop. A `_shutting_down` flag prevents reconnect loops on `/quit`, Ctrl+C, or authentication failure. `--no-reconnect` disables the feature entirely.

**Presence state.** `_on_presence_available` and `_on_presence_unavailable` handlers print when a peer comes online or goes offline, with optional status text sanitised through `_sanitise()`.

**Delivery receipts.** `_on_delivery_receipt` fires when a peer acknowledges message delivery (XEP-0184), printing `[receipt] delivered to <jid> (id <msg_id>)`.

### XMPP commands

All commands work identically in TUI and `--no-tui` mode.

```
/otr [jid]            start OTR session (DAKE)
/smp                  verify this session — prompts (hidden) if no passphrase
                      is stored, then verifies. The only SMP command you need.
/smp start            same as /smp
/smp <secret>         set the passphrase inline and start (ECHOED — prefer /smp)
/smp-secret           store a passphrase without verifying (prompts, hidden)
/smp-secret <s>       store it inline (ECHOED — advanced/compat form)
/trust                re-show fingerprint trust prompt
/msg <jid> <text>     send plaintext message (no OTR)
/status               show session + trust + SMP state
/roster               list roster contacts with subscription state
/add <jid>            add contact and send subscription request
/remove <jid>         remove contact from roster
/pending              list pending subscription requests
/accept <jid>         approve a pending subscription request
/deny <jid>           reject a pending subscription request
/block <jid>          block inbound messages from JID (session-local)
/unblock <jid>        unblock JID
/blocked              list blocked JIDs
/ping <jid>           XMPP ping via XEP-0199 (prints RTT)

/call [jid]           place an encrypted voice call
/answer               accept an incoming call
/reject               decline an incoming call
/hangup               end the active call
/mute                 toggle the microphone (stays constant-rate on the wire)
/calls  /callstatus   call state, epoch, audio backend, packet counters
/voicedebug  /vdebug  per-call diagnostics every 5 s
/smpstate             engine SMP state and whether calls are permitted
/audioprobe           test each audio backend on this device
/audiotest            verify the microphone captures real samples

/next  /prev          switch tabs (TUI)
/win <n|name>         jump to tab by number or name prefix
/tabs                 list open tabs
/clear                clear active tab history
/close                close active tab
/help                 full command list in-session
/quit                 disconnect and exit
```

### What has been verified live

Two-peer testing over a Prosody server reachable via I2P SAM (`.b32.i2p` addresses):

- Full three-message DAKE (DAKE1 → DAKE2 → DAKE3) completes
- Fingerprints display and the trust prompt works
- Hybrid PQC SMP completes all four steps to `VERIFIED` (ML-KEM-1024 + ML-DSA-87 + classical ZKP)
- Messages encrypt and decrypt correctly in both directions after verification
- Simultaneous DAKE (both peers start `/otr` before either DAKE1 arrives) resolves deterministically by bare JID without deadlocking

**Measured run, both peers over I2P SAM:**

| Event | Time |
|---|---|
| `/otr` issued, DAKE1 sent | 00:27:55 |
| SMP secret prompt shown (DAKE complete, fingerprint trusted) | 00:28:13 |
| SMP step 4/4, `VERIFIED` | 00:29:03 |
| **DAKE start to SMP verified** | **1m 08s** |

A second live run measured 1m 15s end to end. That is roughly 13–14× faster than the IRC client's ~15–16 minutes over the same I2P network. The speed difference is entirely the IRC fragment rate limit: `irc.postman.i2p` enforces strict flood limits so the IRC client paces sends at 2 fragments then a 6-second pause; SMP2 alone spans ~49 fragments. The XMPP path carries multi-kilobyte stanzas directly and fragments only above ~6 KB (I2P streaming cliff), so the same crypto payload transits in far fewer round trips.

These were the first XMPP runs (v10.10, two Termux phones). XMPP has since become the transport of the Android and desktop apps, and most live testing since has been on it (README, *Android app*).

## Encrypted group chat (MLS)

> **MLS+** — MLS (RFC 9420) on a hybrid post-quantum ciphersuite (`0xF0A1`, X448 + ML-KEM-1024 / Ed448 + ML-DSA-87). Not interoperable with standard MLS.

The apps call these groups **MLS+**, as OTRv4+ is OTRv4 plus the same
hybrid post-quantum layer: the framing is RFC 9420's, the ciphersuite is
private, and no other MLS implementation can join.

Secure groups use **MLS**, the IETF's group messaging protocol (RFC 9420),
through OpenMLS, with every primitive supplied by the same Rust core as
1:1 chat. A 1:1 chat has no ML-DSA; a group adds it, signing every message
with Ed448 + ML-DSA-87. The XMPP room only carries ciphertext: the server, and anyone
else in the room without the group's keys, sees `?OTRv4MLS1:` blobs and
nothing else.

```
   X448  +  ML-KEM-1024          hybrid KEM (HPKE): how keys reach each member
   Ed448 +  ML-DSA-87            composite signature: BOTH must verify
                  |
                  v
      MLS ratchet tree and key schedule (RFC 9420, HKDF-SHA-512)
      a new epoch with fresh keys at every change of membership or rekey
                  |
                  v
             AES-256-GCM
                  |
                  v
      ?OTRv4MLS1: message in the XMPP room
```

The ciphersuite is `MLS_256_X448MLKEM1024_AES256GCM_SHA384_ED448MLDSA87`
(0xF0A1). The code point's name keeps the historical `SHA384` token, but
the suite hashes and HKDFs with SHA-512. Breaking it means breaking
**both** halves of the key exchange (X448 and ML-KEM-1024) or **both**
halves of the signature (Ed448 and ML-DSA-87).

| | Standard MLS suites (RFC 9420) | OTRv4+ groups |
|---|---|---|
| Key exchange | X25519, X448 or P-curves | X448 + ML-KEM-1024 |
| Signatures | Ed25519, Ed448 or ECDSA | Ed448 + ML-DSA-87, both required |
| Against a future quantum computer | none | ML-KEM-1024 and ML-DSA-87, NIST category 5 |
| "Record now, decrypt later" | exposed | protected |

How a group works:

- **Joining goes through OTRv4+.** An invitation, the invitee's key
  package and the Welcome that admits them all travel inside the 1:1
  OTRv4+ session between inviter and invitee, never through the room. If
  there is no session yet, inviting someone starts one. A member you have
  verified with SMP is shown as verified in the group too.
- **Keys keep moving.** Each member rekeys on its own after a number of
  messages or some time (post-compromise security); a removed member cannot
  read anything after the removal; a member whose device has been away for
  72 hours is removed automatically and can be invited back. Each group has
  its own signing key, replaced at every rekey.
- **Nothing is lost while catching up.** After a sign-in or a reconnect a
  group shows as syncing until its room's history has been applied; what
  you type meanwhile waits and then goes, encrypted, in order.
- **Never plaintext.** A secure room refuses to send anything unencrypted,
  and never shows anything it could not decrypt.
- **Group voice calls** derive their keys from the group's current epoch,
  and take at most five people (`MAX_PARTICIPANTS`); tested on phones at
  rc.89, and with two phones and the desktop at rc.194 and again on
  2026-12-13 and 2026-12-16.

What the group does **not** hide: the server still sees the room's name,
who is in it, and when and how much is sent. Caveats: 0xF0A1 is a private
code point, so other MLS apps cannot join these groups; the hybrid KEM
combiner and the composite signature are this project's own constructions
(modelled on current IETF drafts), and like the rest of OTRv4+ they have not
been independently audited. Group chat is available in the Android app, the
desktop app and the Termux XMPP client, not over IRC. Design, threat model and decisions:
[MLS_SECURITY_HARDENING.md](MLS_SECURITY_HARDENING.md) and
[GROUP_CRYPTO_AUDIT.md](GROUP_CRYPTO_AUDIT.md).

Commands (Termux XMPP client; room and user names alone are enough):

```
/group create mls3          a new secure group (room + MLS group), you in it
/group invite mls3 bob      invite over your OTRv4+ session with bob
/group accept mls3          answer an invitation; the group becomes your chat
hello everyone              once you are in a group, just type
/to mls3  /to alice         switch between a group and a contact
/group mls3 hi              send to a group without switching
/group members mls3         members, fingerprints, verified or not
/group remove|rekey|leave|delete|call|answer|hangup ... (/group help)
```

In the app: Rooms, enter a room name, then "Create end-to-end encrypted
group"; invite people (a user name is enough) from the group's screen.

## Encrypted voice calls

Voice runs the same Rust crypto core as chat, over the same I2P transport,
gated behind the same SMP verification. A call is refused unless the engine's
own cryptographic predicate says the peer is verified — not a badge, not a log
line.

### Why this is unusual

Encrypted calling apps are common; the combination here is not.

- **The media never touches a carrier.** Audio goes endpoint → I2P → endpoint.
  No PSTN leg, so no call detail record exists anywhere.
- **Neither party learns the other's IP.** Each side publishes a transient I2P
  destination for the call and tears it down afterwards. The XMPP server sees
  encrypted signalling stanzas; it never carries audio.
- **The media key is hybrid post-quantum.** X448 **and** ML-KEM-1024, both
  mandatory. An adversary recording the call must break both to recover it
  later. Most encrypted-calling systems are classical-only on the media key.
- **No phone number anywhere.** Identity is an XMPP JID on an I2P vhost,
  verified by SMP against a secret agreed out of band.

### Compared with a carrier call

| | Carrier (GSM/VoLTE) | OTRv4+ |
|---|---|---|
| Encryption scope | Handset ↔ tower; the carrier decrypts | End to end; keys never leave the devices |
| Carrier can listen | Yes, by design — lawful intercept | No carrier involved |
| Call detail records | Who, whom, when, duration, cell site | None created |
| Interconnect attacks | SS7/Diameter tracking and interception | Not applicable |
| IMSI catchers | Can force downgrade and intercept | Not applicable |
| Identity anchor | Phone number, KYC-bound | Ephemeral JID |
| Post-quantum media | No | X448 + ML-KEM-1024 |

A carrier call reaches any number on earth, reaches emergency services, and has
a fraction of the latency. This is not a phone replacement — it is a way for
two people who both already run OTRv4+ to talk without a third party in the
middle.

### Media key derivation

```
transcript = LP("OTRv4+Voice/v3") || LP(call_id) || LP(otr_binding)
          || LP(fp_low) || LP(fp_high)                  # sorted — symmetric
          || LP(x448_initiator) || LP(x448_responder)   # role-ordered
          || LP(mlkem_ek) || LP(mlkem_ct) || u64(epoch)

ikm  = LP(x448_shared) || LP(mlkem_shared)              # both mandatory
salt = SHA-512("OTRv4+Voice/Salt/v3" || transcript)
root = HKDF-SHA512(ikm, salt, "OTRv4+Voice/Initial/v1" || transcript)
```

`LP(x)` is a 4-byte big-endian length prefix followed by `x`. Every field is
prefixed, so no two distinct field sets serialise identically — unprefixed
concatenation is re-partitionable, and a short `ssid` followed by a long
fingerprint would hash the same as the reverse.

The fingerprint pair is **sorted** because each endpoint sees its own as
"local"; the X448 publics are **role-ordered** (initiator first) rather than
local/remote. Getting either wrong makes the two sides build different
transcripts and derive different roots, which is what the earlier
"media keys did not agree" failure was.

Directional keys:

```
K_dir = HKDF-SHA512(root, salt=call_id,
                    info="OTRv4+Voice/Media/v1" || LP(call_id)
                         || u64(epoch) || dir_byte)
```

`dir_byte` is `0x01` initiator→responder, `0x02` reverse. The endpoints never
share an encryption key, so both counters can start at zero safely. A single
bidirectional key with two counters from zero would give identical key+nonce
on different plaintexts, leaking the plaintext XOR and GHASH's `H`.

Confirmation is two-way and role-labelled: the responder proves possession in
ACCEPT, the initiator in CONFIRM. Audio cannot start before both verify.

### Media frame

```
off  0  sync        u8    0xA7
off  1  version     u8    0x03
off  2  frame_type  u8    0x01 (AUDIO — the only value ever sent)
off  3  epoch       u64 BE
off 11  counter     u64 BE
off 19  length      u16 BE
off 21  ciphertext || GCM tag

AAD   = "OTRv4+Voice/AAD/v3" || LP(call_id) || dir_byte || header[0:21]
nonce = u32BE(epoch mod 2^32) || u64BE(counter)     derived, not transmitted
```

Every header field is inside the AAD: flipping the epoch, counter, length or
frame type causes a tag failure. `dir_byte` is **not** on the wire — the
receiver supplies the peer's direction locally, so a frame reflected back at
its own sender fails authentication. The nonce is derived from authenticated
fields rather than sent, costing no bytes and removing a tamper surface.

Constant 279-byte packet, one every 60 ms — 16.7 packets/s, 37.2 kbit/s on the
wire — for the whole call. Muting encodes digital silence rather than stopping
transmission, so it is invisible to anyone counting packets. Both the frame
length and the bitrate are wire-format settings: peers that disagree establish
a call, report it healthy, and carry no audio. See
[Rust/VOICE_TUNING.md](../Rust/VOICE_TUNING.md).

### Key schedule

- **Symmetric ratchet** every 500 frames (30 s at the 60 ms default) — forward secrecy for audio
  already sent. It does *not* give post-compromise recovery; an attacker
  holding the current chain key can step it forward indefinitely.
- **Hybrid rekey** every 120 s: fresh X448 + fresh ML-KEM-1024, chained onto
  the old root. This is where post-compromise recovery comes from.
- **Monotonic 64-bit epoch**, `new == current + 1` enforced. Old, duplicate,
  skipped and future epochs are all rejected.
- **Two-phase commit** (CURRENT → PENDING → CONFIRMED → COMMITTED): a failed,
  replayed or lost rekey costs one rekey and never the call. The previous
  epoch is retained for one epoch so frames already in flight still decrypt.
- **Replay rejection** via a 1024-frame bitmap window per (call, direction,
  epoch) — 128 bytes regardless of call length. Reordering and replay are
  distinct: an unseen counter inside the window is accepted, the same counter
  twice is not.

Every control message (INVITE, ACCEPT, CONFIRM, REJECT, REKEY, REKEYACK,
REKEYCOMMIT, MEDIAPATH, END) carries and is matched against the `call_id`, so
a message from a previous call cannot act on the current one.

**MEDIAPATH** announces a replacement media endpoint after a network
transition. Arriving over the OTR-encrypted signalling channel is not enough
to be acted on: it carries a tag derived from the committed media epoch root,
so producing one requires the media secret rather than write access to
signalling. The tag covers the call, the epoch, a strictly increasing
sequence, the destination and the direction — so a forged, reflected,
replayed or rolled-back announcement cannot move where audio is sent. See
`VOICE_MEDIA_PATH.md`.

### Audio backend

On Android (Termux and the app) voice does **not** use PulseAudio: it drives
**AAudio** (`libaaudio.so`) through `ctypes`. On Linux, which has no AAudio
(the desktop app and the terminal client), it uses PulseAudio or PipeWire
through `parec`/`pacat`, with echo cancellation; that fallback is reported,
never silent (below).

`android.media.AudioRecord` is a Java class and needs a JNI attachment to a
live ART VM. Termux runs a plain Linux userland with no JVM, so it is
unreachable from this process. AAudio is the NDK **C** API — the same
AudioFlinger path `AudioRecord` sits on — exposed as plain C symbols, needing
no JVM, no JNI and no second build system.

| Requested | Used |
|---|---|
| `AudioRecord` | `AAudioStream`, `DIRECTION_INPUT` |
| `AudioTrack` | `AAudioStream`, `DIRECTION_OUTPUT` |
| `AudioSource.VOICE_COMMUNICATION` | `AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION` |
| `ENCODING_PCM_16BIT` | `AAUDIO_FORMAT_PCM_I16` |
| `ERROR_DEAD_OBJECT` | `AAUDIO_ERROR_DISCONNECTED` (−899) |

PulseAudio's OpenSL ES modules fail with error 12 (`SL_RESULT_FEATURE_UNSUPPORTED`)
on Android 15, leaving only `auto_null`. PulseAudio remains selectable via
`OTRV4PLUS_AUDIO_BACKEND=pulseaudio` and still backs `/audiotest`, but fallback
is never silent: on a device where it exposes only `auto_null`, a silent
demotion would establish keys, encrypt, and transmit pure silence with every
indicator healthy.

`/audioprobe` reports which backend works, and reports **peak amplitude** — a
byte count cannot distinguish a working microphone from a stream of zeroes, and
zeroes are exactly what a revoked `RECORD_AUDIO` or a null source produces.

**Codec and jitter:**

- Opus 24 kHz mono (super-wideband since rc.61; 16 kHz before, and still
  decoded), 60 ms frames, **24 kbit/s CBR**, DTX off. A 60 ms frame is
  180 bytes in the fixed 232-byte slot. 60 ms was measured against 40 ms and
  20 ms and chosen because I2P charges by the packet, not by the byte: it is
  16.7 packets/s against 25, for 6% less wire bitrate. It costs 20 ms more
  accumulation delay, and one lost packet is 60 ms of audio rather than 40.
  `OTRV4PLUS_OPUS_FRAME_MS` changes it, on both phones together.
- **In-band FEC**, decoded at playout. Recovering a lost frame needs the *next*
  packet, which does not exist at receive time, so the jitter buffer holds Opus
  payloads rather than PCM. A one-frame gap is reconstructed from the
  successor's redundant copy — recovered audio, not synthesised concealment.
  Longer gaps fall back to PLC. This also cuts buffer memory 8×.
- **Adaptive jitter buffer.** RFC 3550 interarrival smoothing with the frame
  counter as sender timestamp (spacing is exactly one frame by construction, so
  any deviation is transit jitter). Target is 3× the estimate plus one frame,
  clamped: 240 ms on a clean path, 600 ms ceiling, and it shrinks back when the
  path recovers.

### Reading the telemetry

`--voice-debug` prints a five-second telemetry block per call. The one-way
figure in the summary line and the mouth-to-ear total in the `budget:` line
are colour-banded so a reading is a verdict rather than a number to interpret:

| Colour | Mouth-to-ear | Meaning |
|---|---|---|
| green | ≤ 1000 ms | at or near the floor this path can reach — as good as I2P gets |
| yellow | ≤ 1500 ms | noticeably worse than the floor; still a conversation, with the pauses of a satellite call |
| red | > 1500 ms | turn-taking breaks down |

**These are I2P numbers, not telephone-network numbers.** ITU-T G.114 puts
one-way delay under 400 ms in the "acceptable for most user applications"
range, and until v10.28.1 those were the bands used here. G.114 is a standard
about *terrestrial* telephony, where propagation is nearly free and 400 ms
means something has gone wrong; it explicitly carves out links with
unavoidable long propagation — a geostationary satellite hop is about
250–280 ms each way — as outside its range and in daily use anyway.

A call here crosses three garlic-routed I2P hops in each direction plus the
jitter buffer that absorbs each hop's variance. The measured median
mouth-to-ear on this path is about **917 ms**, and a live two-handset call at
**914 ms** delivered 96.5% of its audio and was completed by both people.
Under the old bands that call was reported red, "quality was poor" — a scale
that calls its own transport's median a fault is not strict, it is broken, and
it spends the colour reserved for *something is wrong* on the ordinary case.

The figure itself has not moved and is not being flattered: ~917 ms is the
price of the anonymity configuration, not a fault in the codec — Opus is not
the bottleneck (see [OPUS_AUDIT.md](OPUS_AUDIT.md)), and the playout path
contributes a p50 of about 93 ms during degraded periods. Do not read it as
ordinary low-latency VoIP performance. Reducing it is open work; reducing the
hop count is not on the table.

For a LAN or clearnet deployment, G.114's strict scale is one variable away:
`OTRV4PLUS_M2E_GOOD_MS=400 OTRV4PLUS_M2E_WARN_MS=800`. `NO_COLOR` disables the
banding, and it is suppressed automatically when stdout is not a terminal, so
a redirected transcript stays plain.

### When the media path stops

A call can go silent without anything reporting an error. A datagram handed to
the local SAM UDP bridge is accepted whether or not the session behind it still
exists, so the transmit counters keep climbing over a dead path and the call
looks healthy while carrying nothing. That is what a Wi-Fi-to-mobile switch used
to do to a call.

A watchdog now measures silence since the last frame that **authenticated** —
not since the last datagram that arrived, which a broken path can still produce.
When nothing is arriving at all, the endpoint is replaced: the old SAM session
is closed, a new one is built, and the new destination is announced to the peer
in an authenticated `MEDIAPATH` control message, tagged from the committed epoch
root over the call_id, epoch, sequence, destination and role. A stale, forged or
rolled-back address is rejected. No media key derives from the destination, so
moving the address invalidates no key: epoch, replay windows, ratchet and call
identity all survive untouched, and a packet already accepted stays rejected.
Success is confirmed by inbound media resuming, never by the clock.

Not every silence deserves a new endpoint. A SAM session lives exactly as long
as its control socket, and on a network transition I2P often rebuilds tunnels
*underneath* a session that is still ours — replacing it then throws away a
working session, stops our own transmission for the rebuild, and makes the peer
adopt an address it never needed. So while the control socket is open the
rebuild is held back; while it is closed, nothing changes:

| | warn | rebuild | dead |
|---|---|---|---|
| proven path, session gone | 15 s | 15 s | 45 s |
| proven path, session alive | 15 s | 45 s | 75 s |
| cold path, session gone | 120 s | 120 s | 165 s |
| cold path, session alive | 120 s | 150 s | 195 s |

The warning is never delayed by the hold — you are told at 15 s, and told that a
hold is in effect and why. The dead horizon moves with the hold, so waiting can
never shorten the window a rebuild gets. A cold path, which has never carried
audio, gets the wider grace because an I2P path still coming up is not a broken
one. Worst case from media death to teardown is bounded at 465 s proven / 795 s
cold, computed from the constants by a test that fails if the documentation and
the code disagree. `OTRV4PLUS_RX_SESSION_HOLD_MS=0` disables the hold;
`OTRV4PLUS_RECOVER_ATTEMPTS=0` disables recovery entirely and restores the plain
fail-safe. Full detail in [VOICE_MEDIA_PATH.md](VOICE_MEDIA_PATH.md).

Verified in the field: Wi-Fi off mid-call, authenticated media resumed 51 s later.

### Fingerprints and trust

The two protocols answer the fingerprint question differently, because a JID
and an IRC nick are not the same kind of name.

**XMPP — trust on first use.** Your identity persists across restarts, so the
peer's does too, and a fingerprint that changes is worth knowing about. On first
contact with a JID the fingerprint is shown and pinned automatically. After that
a matching fingerprint says so. **You are never asked to approve a fingerprint**
— faced with one you have never seen there is nothing to check it against, so
the only available answer is yes, and a question always answered yes trains the
reflex that makes the one that matters useless.

If the fingerprint **changes**, the session stops there:

```
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
[trust] THE FINGERPRINT FOR THIS JID HAS CHANGED.
[trust]   pinned : ....
[trust]   now    : ....
[trust] The pinned fingerprint has NOT been replaced.
```

The stored pin is not overwritten, SMP setup does not continue, and voice is
refused for that peer. There is no keystroke that waves this through. Accepting a new identity is a
separate, typed, peer-named action: `/trust-reset <jid>`. That asymmetry is the
point — a prompt answerable with the keystroke you already press reflexively is
not a decision.

It also looks exactly like your peer reinstalling, so it is a question and not a
verdict. Confirm the new fingerprint with them over a channel that is not this
one before clearing the pin.

**IRC — nothing is pinned.** The identity is regenerated every run by design, so
a fingerprint pinned to a nick is pinned to nothing. Your `y` holds for the rest
of the session and is not written to disk. Before v10.12.0 IRC *did* write
those records, which meant the second session with any peer raised a fingerprint
mismatch and printed a MITM warning as normal behaviour.

**Neither is authentication.** A matching pin tells you the identity did not
change; it does not tell you who it belongs to. SMP does that, and SMP remains
the only thing that authorises a voice call.

### Abandoned OTR sessions

A ratchet is shared state, so when the peer's client exits their half is gone
and ours is not — and the next `/otr` found a live session on this side only.

A peer that goes offline and stays offline for `PEER_GONE_SECONDS` (180 s) now
has its session cleared automatically, so `/otr` starts cleanly when they come
back. The trigger is deliberately *not* "the peer went offline": over I2P this
client reconnects often, and our own stream dropping produces the same presence
for every peer. The timer is cancelled by anything proving the peer is still
there — a presence, any inbound message — and by our own disconnect. A peer on
a live call is never torn down, because media does not use XMPP and ending OTR
would take the rekey and END signalling with it.

Only session state goes: the ratchet, the SMP result, the DAKE. The **pinned
fingerprint is kept** — that is long-term identity, and forgetting it would
turn every reconnect into a fresh trust-on-first-use decision, which is exactly
where a MITM would want the user.

### Incoming calls on Android

This is the terminal client on Termux; the Android and desktop apps have call
screens of their own. The phone is usually screen-off and face-down when a call
arrives, and a tone from a backgrounded terminal is easy to miss. So an incoming call rings three
ways at once: a synthesised double-ring through the same audio backend the
call will use (no audio file is ever read or written), a Termux:API
notification at max priority, and an 800 ms vibration.

The notification carries **Answer** and **Decline** buttons. A Termux
notification action is a shell command run by the Termux app in its own
process, so the button cannot call into the client directly. It writes one
line into a FIFO at `~/.otrv4plus/call-ctl` (directory `0700`, pipe `0600`)
which the client is reading, and that line resolves to exactly the
`answer_call()` / `reject_call()` the terminal calls. There is no second state
machine and no second code path.

Three properties make that safe:

- **No peer-derived text ever reaches a shell command.** The action string
  contains only a path we chose and a token we generated. The peer's JID goes
  in the notification *body*, where it is stripped of ANSI and control
  characters and de-fanged so `termux-notification` cannot parse it as one of
  its own options.
- **The token is single-use and bound to one `(peer, call_id)`.** A replayed
  press finds it spent; a press left over from an earlier call cannot answer
  the call that replaced it.
- **Every press is re-checked against live session state** on the event loop.
  A press that lands after the caller hung up, the timeout fired, or the
  terminal already answered does nothing.

The buttons appear only on Termux with Termux:API installed. Everywhere else
the notification is posted exactly as before and no FIFO is created — there is
no partial mode, because a button that cannot be delivered is worse than no
button. The notification says "Open Termux to answer", not who is calling, so
nothing identifying reaches the lock screen (J32: the default since client
10.34.25); `OTRV4PLUS_RING_PRIVACY=0` shows the caller's address instead.

A button is not a way past verification. Ringing happens downstream of the SMP
gate: `_on_invite` refuses to allocate a session at all for a peer SMP has not
verified, so a notification can only ever act on a call the client had already
decided to ring.

### Microphone access

No remote message can open the microphone. Only `start_audio()` opens the
device, and only `_await_media` (after a local `/call`) and `answer_call`
(after a local `/answer`, or a local press on the notification's **Answer**
button) reach it. Ringing opens playback only. This is enforced by a test that
enumerates every caller, not by inspection.

`/mute` **closes the capture stream** rather than reading and discarding. The
OS recording indicator goes out. A soft mute leaves the microphone open — the
OS still routes audio into the process, and anything that compromised it could
read the buffer.

### Honest limits

- **Latency.** Two I2P tunnels, three hops each way. Usable for conversation,
  not snappy.
- **Metadata is reduced, not eliminated.** Constant-rate shaping removes
  speech-dependent packet size and timing. Call start, end, duration, tunnel
  behaviour, loss and congestion remain observable, and the XMPP server still
  sees that two JIDs exchanged encrypted stanzas.
- **Authentication is only as post-quantum as the DAKE.** The ephemeral voice
  keys are authenticated by the surrounding OTR channel. A quantum adversary
  able to forge that authentication *in real time* could MITM a live call;
  recorded calls stay protected by ML-KEM-1024.
- **Echo** when both endpoints are speaker-out in one room. I2P adds hundreds
  of ms each way; echo cancellers are built for tens.
- **Requires `RECORD_AUDIO` held by the Termux app itself.** Termux:API holding
  it is not enough — this process runs under Termux's UID.
- **Both ends must run protocol v3** (client 10.32.0, Android rc.214, or
  later): an older peer is refused at the handshake (`old_protocol`). Voice
  frames carry their own version byte, so an older voice format is rejected
  cleanly rather than producing garbled audio.

## TUI mode

OTRv4+ includes a built-in terminal UI that pins a tab bar and input line at the bottom of the screen, keeping your chat history visible above it (useful on mobile where screen space is limited).

```
22:11:29 🔵CobaltBear: works
22:11:30 🔵WildTallow: nice
22:13:57 🔵WildTallow: ok
─────────────────────────────────────────────────────────
WildTallow | [🔵CobaltBear]
[system🔴(1)] | [debug🔴(6929)] | [#otr🔴(1)] | [CobaltBear🔵]
```

**Toggle it on or off:**

```
/tui
```

Or explicitly:

```
/tui on
/tui off
```

TUI is off by default: the client works as a standard scrollback IRC client without it. Enable it when you want the pinned chrome, especially on Termux where the terminal doesn't scroll cleanly.

**Tab switching** (works with or without TUI):

```
/switch CobaltBear     # jump to a peer tab by name
/tab-next              # cycle right
/tab-prev              # cycle left
```

Tabs show security level icons: 🔴 plaintext, 🟡 encrypted, 🟢 trusted fingerprint, 🔵 SMP verified. Unread message counts appear in brackets: `[#otr🔴(3)]`.

## What success looks like

During a clean DAKE in `--debug` mode, you should see lines like:

```
[ClientProfile] Fresh Rust-owned identity keys — expires <date>
[OTR:peer] SESSION: None → PLAINTEXT | session created
[OTR:peer] ROLE: None → INITIATOR
...
[OTR:DAKE] STATE: IDLE → RECEIVED_DAKE1 | received DAKE1 (Identity)
[OTR:DAKE] STATE: RECEIVED_DAKE1 → SENT_DAKE2 | generated DAKE2 (Auth-R)
[OTR:DAKE] STATE: SENT_DAKE2 → ESTABLISHED | DAKE3 verified - ring signature (deniable)
[OTR:peer] RATCHET: None → ACTIVE | ratchet: Rust (Phase-4 opaque handle; keys never in Python)
[OTR:peer] SMP: VERIFIED → STATE_UPDATED | role=responder
🔵✅ SMP VERIFIED — identity confirmed! (ML-KEM-1024 + ML-DSA-87 + ZKP)
```

After that, the peer tab is green (encrypted + verified) and your typed messages are end-to-end encrypted.

## Architecture

```
┌─────────────────────────────────────────────┐
│  IRC / XMPP transport (I2P / Tor / TLS 1.3) │
├─────────────────────────────────────────────┤
│  Python orchestration layer — CHAT          │
│  (thin wrapper, no secrets on Python heap,  │
│   no Python cryptography library)           │
├─────────────────────────────────────────────┤
│  Rust core (otrv4_core)                     │
│  Ed448KeyHandle / X448KeyHandle             │
│  verify_ed448_sig                           │
│  Double Ratchet (X448 DH in Rust)           │
│  DAKE state machine                         │
│  SMP state machine                          │
│  DakeOutput opaque handle                   │
│  SecretBytes / SecretVec                    │
│  ZeroizeOnDrop everywhere                   │
├─────────────────────────────────────────────┤
│  Pure-Rust crypto crates                    │
│  ed448-goldilocks-plus (Ed448, X448), sha3, │
│  aes-gcm, ml-kem (FIPS 203                  │
│  ML-KEM-1024), ml-dsa (FIPS 204             │
│  ML-DSA-87)                                 │
└─────────────────────────────────────────────┘
```

Voice sits alongside this stack rather than inside it, but since v10.13.2 its
cryptography is in the same Rust core:

```
┌─────────────────────────────────────────────┐
│  I2P SAM DATAGRAM transport (media only)    │
├─────────────────────────────────────────────┤
│  otrv4plus_voice.py — VOICE (protocol only) │
│  call state machine, rekey state machine    │
│  frame header + AAD, replay window          │
│  jitter buffer, liveness watchdog           │
│  MEDIAPATH endpoint authentication          │
│  holds handles, never key bytes             │
├─────────────────────────────────────────────┤
│  Rust core (otrv4_core) — voice.rs          │
│  RustVoiceRoot   SecretBytes<64>, no getter │
│  RustVoiceCipher SecretBytes<32> per key    │
│  RustVoiceKex    SecretBytes<56>, one use   │
│  HKDF-SHA512, AES-256-GCM, X448, ML-KEM     │
│  ZeroizeOnDrop everywhere                   │
└─────────────────────────────────────────────┘
```

Signalling for a call (INVITE/ACCEPT/CONFIRM/REKEY/MEDIAPATH/END) rides the OTR
channel in the box above and is never sent in the clear; only media uses the
datagram transport.

**One cryptographic surface for chat.** The Python `cryptography` library was removed from the messaging path at v10.7 and the last C extensions (`otr4_crypto_ext`, `otr4_ed448_ct`, `otr4_mldsa_ext`) retired at v10.7.5. Every chat operation — ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), Ed448 and X448 (`ed448-goldilocks-plus`, `x448`), AES-256-GCM (`aes-gcm`), SHAKE-256 (`sha3`) and, as of v10.13.0, Argon2id (`argon2`) for the SMP passphrase stretch — runs inside `otrv4_core`. (An earlier version of this paragraph claimed an Argon2id KDF protecting the SMP *vault*. That was wrong when written: `smp_vault.rs` is an in-memory zeroizing store with no KDF, and it still is. The Argon2 in the core is in `smp.rs`, and it arrived at v10.13.0.) **Voice was the exception until v10.13.2**, when the whole voice key path moved into `otrv4_core` — the epoch root (`SecretBytes<64>`), the media keys (`SecretBytes<32>`) and the X448 private scalar (`SecretBytes<56>`), none with an accessor. Python holds handles that produce ciphers, confirmations and endpoint tags. What stays Python-side is protocol logic that touches no key material: the frame header, the replay window, the jitter buffer and the rekey state machine. Wiping uses Rust `zeroize::Zeroize` on Rust-owned buffers and `ctypes.memset` for the bytearrays still held Python-side.

## Key exchange (DAKE)

Three-message handshake per OTRv4 §4.2 and §4.3. X448 ephemeral DH plus ML-KEM-1024 encapsulation. Both peers contribute entropy.

The entire DAKE, including all session-key derivation, runs in Rust. X448 DH exchanges (`dh1`, `dh2`, `dh3`), ML-KEM encap and decap, MAC over DAKE1 and the DAKE2 wire body (K1), Ed448 ring signature verification for DAKE3, and the KDF chain that produces `root_key`, `chain_key_send`, `chain_key_recv`, `brace_key`, and `mac_key` all run inside `otrv4_core`. The pure-Python `OTRv4DAKE` fallback that earlier versions carried was deleted in v10.7; the Rust DAKE is the only DAKE implementation.

Session keys cross from DAKE into the ratchet via a Rust-only move. The `DakeOutput` PyO3 handle holds the keys in a private `RefCell<Option<DakeSessionKeys>>` with no Python-visible accessor. `consume_into_ratchet()` moves them directly into the ratchet's owned `SecretBytes` fields. Session keys are never marshalled into `PyBytes` at any point.

## Long-term identity

Ed448 and X448 identity keys are generated inside Rust at session start. The Python `ClientProfile.identity_key` and `.prekey` are opaque `Ed448KeyHandle` and `X448KeyHandle` objects. Each handle owns `SecretBytes<N>` and exposes only `public_bytes()` and the operations the protocol needs (`sign()`, `ring_sign()`, `dh()`). Private bytes are not retrievable from Python by any public method.

When the handle is garbage-collected, Rust's `ZeroizeOnDrop` runs and wipes the SecretBytes before the heap slot is reclaimed.

## Double ratchet

Chain keys advance per message via SHAKE-256 KDF. The first DH ratchet step is forced at the rekey boundary (100 messages in one direction or 24 hours); after it, every reply under a new DH key is a step. Protocol v2 (SPEC §5.1–5.2): each sending chain carries an ML-KEM-1024 encapsulation key or the answer to the peer's, bound into the AEAD, and each new shared secret rotates the brace key, which is folded into every root step. Skipped message keys cached for out-of-order delivery (max 1000 skip).

As of v10.7, the ratchet's X448 Diffie-Hellman runs entirely in the Rust core via `X448KeyHandle`. Its X448 is `ed448-goldilocks-plus`'s RFC 7748 implementation (the `x448` crate until 2026-11), which clamps the scalar; the core refuses an off-curve peer key and an all-zero (low-order) result; an RFC 7748 §5.2 known-answer test gates the build.

As of v10.11.1 both decrypt paths **authenticate before mutating any ratchet
state**. `decrypt_same_dh` and `decrypt_new_dh` derive every chain key and
skipped-message key into scratch storage, verify the AEAD tag, and only then
commit; on failure the derived material is zeroized and the ratchet is left
untouched. See Security fixes below for why this changed.

## Authentication

Ed448 ring signatures provide deniable authentication in DAKE3. The ring signature is implemented in pure Rust using `ed448-goldilocks-plus` and `sha3` for SHAKE-256. Since protocol v3 nothing follows it (v2 appended a long-term ML-DSA-87 signature). ClientProfile signature verification on incoming peers runs through the Rust `verify_ed448_sig` function.

SMP provides out-of-band identity verification via a hybrid four-step protocol: the classical OTRv4 Schnorr ZKP over a 3072-bit safe prime runs alongside ML-KEM-1024 key encapsulation and ML-DSA-87 per-step signatures. The `pq_binding_key` derived from the KEM shared secret binds every ML-DSA-87 signature to the session. All SMP state runs in Rust with `ZeroizeOnDrop` on every exponent and key.

## Hybrid PQC SMP (v10.9.1)

As of v10.9.0, identity verification uses a hybrid post-quantum SMP protocol. The classical OTRv4 four-step Schnorr ZKP over a 3072-bit safe prime group runs alongside an ML-KEM-1024 and ML-DSA-87 binding layer.

SMP itself is not new: the Socialist Millionaires' Protocol has shipped in libotr-based clients (Pidgin, Adium, Jitsi, ChatSecure) since around 2007. What is unusual here is wrapping it in a post-quantum hybrid: the classical equality proof is the one OTR uses, with ML-KEM-1024 and ML-DSA-87 added on top.

**Until rc.216 it was not quite that proof.** SMP3 carried no proof that Pa and Qa were built from one exponent and the initiator's secret, and the proofs for Ra and Rb did not tie them to `g3a` and `g3b`. The responder's final check reads Pa, Qa and Ra, so an initiator who did not know the secret could choose them to pass it, and the responder showed the session as verified: a man in the middle could get the green state on the victim's screen. Wire version `0x04` carries both proofs as the OTRv4 specification's SMP does (docs/SPEC.md §6.5), the forged SMP3 is a test in `Rust/src/smp.rs`, and `0x04` is the only version a build sends or accepts.

**How it works:**

- **SMP1**: initiator generates ML-KEM-1024 and ML-DSA-87 keypairs, appends the KEM encapsulation key (1568 bytes) and ML-DSA-87 public key (2592 bytes) to the classical payload
- **SMP2**: responder encapsulates to derive `kem_ss`, computes `pq_binding_key = KDF(kem_ss || transcript_tag)`, signs the entire SMP2 wire body with ML-DSA-87 under that binding key
- **SMP3/4**: each side verifies the previous ML-DSA-87 signature before processing classical fields, then signs its own output

**What AES-256-GCM does and does not do here.** The SMP construction itself
contains no symmetric encryption: `Rust/src/smp.rs` has no AES anywhere in it.
The equality proof is the classical Schnorr ZKP over the 3072-bit group,
ML-KEM-1024 encapsulation and ML-DSA-87 signatures, with the passphrase
stretched by Argon2id. AES-256-GCM appears on either side of it — every SMP
message travels as a TLV inside an ordinary double-ratchet data message, so it
is AES-256-GCM in transit like any other message, and a stored passphrase is
sealed at rest with AES-256-GCM under a key derived from the master passphrase.
Neither is part of the proof. Listing AES-256-GCM among SMP's primitives would
say the construction uses it, which it does not.

**Wire version.** `0x01` is classical-only, `0x02` is the hybrid PQ format with
the passphrase stretched through 50,000 rounds of SHAKE-256, and `0x03`
(v10.13.0) is the same wire layout with Argon2id instead, salted with the
session id and both fingerprints. `0x04` — the default since v10.33.0 (rc.216),
and the only version a build sends or accepts — derives the scalar as `0x03`
does and adds the proofs `0x03` lacked: SMP3's proof for Pa and Qa, and proofs
binding Ra and Rb to `g3a` and `g3b` (docs/SPEC.md §6.5). Under `0x03` a peer
that started a check without knowing the secret could make the side answering
it show "verified". A peer on another version is refused at the version check,
and told so, never as a passphrase that did not match. A downgrade to the
classical-only format is not silent, which is a checkable implementation fact
rather than a security proof.

**Design intent, and what it falls short of:** the hybrid layer was meant to make the equality proof need the 3072-bit discrete log, ML-KEM-1024 and ML-DSA-87 all broken. It does not. Its ML-KEM-1024 and ML-DSA-87 keys are made fresh for each run and travel unsigned (the initiator's in SMP1, the responder's in SMP2), so they authenticate no one: whoever can rewrite SMP messages puts in its own keys and needs to break neither algorithm. What keeps an attacker who is not an endpoint out of SMP is the session it travels in (ratchet-encrypted data messages: X448 and ML-KEM-1024 both have to fall); inside it, the proof rests on the 3072-bit discrete log. A man in the middle who can take discrete logarithms in the 3072-bit group (an active quantum adversary, since v3 able to impersonate in the handshake) recovers each run's secret scalar and guesses the passphrase offline against Argon2id, so SMP is then only as strong as the passphrase (SPEC §6.7). None of this has been analysed by anyone qualified to confirm it. (Until 2026-12-03 this paragraph said the three-way property held against an attacker who is not an endpoint.) 

**Wire overhead:** SMP1 grows from ~1.4 KB to ~8.1 KB (18 fragments), SMP2 from ~3.1 KB to ~16.4 KB (49 fragments) due to ML-KEM-1024 and ML-DSA-87 key material.

**Fragment rate limiting on I2P:** irc.postman.i2p enforces strict flood limits. The client uses a batch send strategy (2 fragments, 6-second pause) keeping traffic at ~0.33 lines/second average. At 49 fragments SMP2 takes ~2.5 minutes to send. Full DAKE+SMP over I2P completes in ~15 minutes. SMP session timeout is 45 minutes to accommodate I2P latency.

**Measured timings (v10.9.1 IRC, live tested; XMPP added below):**

| Transport | Server | DAKE complete | SMP verified | Total |
|---|---|---|---|---|
| TLS clearnet (IRC) | Libera.chat | ~3 min | ~5 min | **~6 min** |
| I2P SAM (IRC) | irc.postman.i2p | ~6 min | ~15 min | **~15-16 min** |
| Tor (IRC) | n/a | ~5 min | ~10 min | **~12 min** (est.) |
| I2P SAM (XMPP) | Prosody, .b32.i2p | under 20 sec | ~1 min | **1m 08s** |

The XMPP row is a single measured run; see XMPP transport below for the exact log timestamps and why it's so much faster than the IRC/I2P path.

## Memory safety

| Component | Where secrets live | Python sees |
|---|---|---|
| Ratchet chain / root keys | Rust `SecretBytes<32>` | Nothing |
| Ratchet brace key | Rust `SecretBytes<32>` | Nothing |
| DAKE DH secrets | Rust heap | Nothing |
| DAKE session keys | Rust `DakeSessionKeys` → `DoubleRatchet::SecretBytes` (Rust-to-Rust move) | Nothing |
| Long-term Ed448 identity | Rust `SecretBytes<57>` inside `Ed448KeyHandle` | Public bytes only |
| Long-term X448 prekey | Rust `SecretBytes<56>` inside `X448KeyHandle` | Public bytes only |
| SMP secret | Rust `SecretVec` inside `RustSMPVault` | Nothing after `set_secret_from_vault` |
| SMP exponents | Rust scalars with `ZeroizeOnDrop` | Nothing |
| SMP ML-KEM-1024 secret key | Rust `SecretVec` with `ZeroizeOnDrop` | Nothing |
| SMP ML-DSA-87 signing key | Rust `SecretBytes<4896>` with `ZeroizeOnDrop` | Nothing |
| SMP pq_binding_key | Rust `SecretBytes<32>`, wiped after each step | Nothing |

Every value with `ZeroizeOnDrop` is wiped when its owning Rust object is dropped. No private key material appears on the Python heap during normal session operation. (This is a memory-hygiene property of the implementation; it is independent of whether the protocol design itself is sound.)

## RFC build-time gates

Earlier versions ran a boot-time cross-verification that signed a test message with Rust Ed448 and the Python `cryptography` library and compared the byte output. v10.6.17 replaced that with hardcoded RFC 8032 §7.4 Ed448 test vectors in `Rust/src/test_vectors.rs`. v10.6.21 added an RFC 7748 §5.2 X448 known-answer vector in `Rust/src/key_handles.rs`. The `cargo test` harness exercises both and asserts byte equality with the published values.

Run `cargo test --lib` before any release. If a vector test fails, the
corresponding Rust crate has drifted from its RFC and the build should not
ship. These gates check the **primitives** against their specifications; they
do not validate the protocol built on top of them.

Plain `cargo test` also runs doctests. Indented blocks in module docs are
compiled as Rust by default, so the ASCII algorithm notation in `aead.rs` and
`ring_sig.rs` is fenced as ```` ```text ````; without that, `T1' = r1·G` parses
as an unterminated character literal.

## Security fixes in v10.11.1

A self-audit of the Rust core and the voice subsystem. Every item below is
fixed and has a regression test.

| ID | Severity | Module | Finding |
|---|---|---|---|
| RT-1 | **Critical** | `ratchet.rs` | One forged packet permanently desynchronised the receive chain |
| RT-2 | Medium | `ratchet.rs` | Forged messages evicted genuine skipped keys |
| RT-3 | Medium | `ratchet.rs` | A failed decrypt consumed the skipped key it needed |
| R7 | High | `dake.rs` | Unauthenticated remote denial of session establishment |
| R8 | Medium | `dake.rs` | Raw DH and ML-KEM secrets never zeroized |
| R9 | Low | `dake.rs` | Hand-computed bounds; with `panic = "abort"`, a remote process kill |

**RT-1.** `decrypt_same_dh` advanced `chain_key_recv` — and via `skip_keys`,
up to 1000 steps of it — *before* calling `aes_decrypt`. The ratchet header
(`dh_pub`, `msg_num`) travels in the clear as AEAD associated data, so anyone
able to observe the channel could construct a forgery with no key material.
One forged packet advanced the chain and then failed authentication; the next
genuine message derived from the wrong key, failed, and advanced it again. The
session never recovered. `skip_keys` was deleted rather than left unused.

**R7.** DAKE1's optional ML-DSA public key was detected by trailing length,
and DAKE1 carries no MAC — it is the first message. Appending 2592 arbitrary
bytes fabricated a peer commitment, which made DAKE3 demand a signature the
genuine initiator never sends. Cost: padding and no key material. Effect: OTR
sessions never form, bypassing SMP gating, rate limits and the voice state
machine by never reaching them. Now an explicit presence byte, matching the
idiom `assemble_dake3` already used. **This changed DAKE1's wire format — both
endpoints must run v10.11.1.**

Python side: the voice SMP gate now reads only the engine's cryptographic
predicate (a prior version could be satisfied by a printed log line); the media
receive buffer is drained before being bounded (it was discarding 40 complete
frames per burst on I2P's bursty delivery); the control-plane rate limiter is
bounded with LRU eviction; unmute is pinned to the call's audio backend.

The `cargo test` link failure was itself a finding: with
`pyo3/extension-module` in `default`, all 35 existing Rust tests were dead
code, and `dake.rs` and `ratchet.rs` had none between them. RT-1 is precisely
what one unit test catches — decrypt a corrupted frame, then a valid one, and
assert the valid one still works.

## Secure-group message actions (rc.69)

In a secure group a typed line is the MLS application plaintext
`\x00OTRv4GM1:{"m": MESSAGE_META, "t": text}` (otrv4plus_actions); a reply,
correction, deletion or reaction is the same envelope with the action in
MESSAGE_META. The author rule binds to the MLS-authenticated sender JID
(leaf credential), never the room nickname; KeyPackage credentials are
checked against the JID that delivered them (`MlsClient::add_members_as`).
The envelope, the group file, verification and call controls and the
server's room list are parsed only through `otrv4plus_actions.loads_bounded`:
past 32 levels of nesting the JSON is malformed, because CPython's parser
recurses in C per level and a phone thread's 1 MiB stack ran out first
(J14). Stanzas themselves are dropped past 128 levels by the stream guard
(J13).

## Rooms (rc.68)

Plain XEP-0045 rooms carry message ids (XEP-0359 origin-id; the room's
stanza-id, accepted only with by = the room), replies, corrections,
deletions and reactions with the standard XEP elements
(`otrv4plus_roomsync`, `android_bridge/room_sync.py`), and are caught up
from the room's own archive (XEP-0313, per-room cursor) after each join.
The author rule is by nickname. Secure groups (MLS) never apply a
plaintext action.

## Voice notes (rc.66)

Recorded into memory, replaced by a synthetic voice on the device by
`Rust/src/voice_mask.rs` (per-note random McAdams + vocal-tract-length
envelope warp, a generated source, rate change, fixed reference balance;
the "disguise" mode was removed in rc.81), written as metadata-free
Ogg Opus and sent as an ordinary encrypted file. Fails closed without the
mask. Design, measurements against a speaker-recognition network, and
limits: [VOICE_NOTES.md](VOICE_NOTES.md).

## Honest caveats

1. **Single author, no external review.** This is the big one. Code style is consistent, but the design choices (especially the hybrid SMP construction) have not been peer-reviewed by anyone with a cryptography background. "It reaches VERIFIED and passes its tests" is not the same as "it is secure."

2. **AI-generated codebase.** See Authorship near the top of this document. Each substantive change was live-tested between two peers before being committed; that testing does not substitute for review, and confident-looking mistakes are exactly the failure mode AI-written crypto code is prone to.

3. **The Rust crypto crates are not audited.** `ed448-goldilocks-plus` 0.18.2 is the only viable pure-Rust Ed448 implementation, and its `kex` feature is the X448 (it replaced `x448` 0.6); it has no formal review. ML-KEM-1024 and ML-DSA-87 are RustCrypto's pure-Rust `ml-kem` 0.3.7 (FIPS 203) and `ml-dsa` 0.1.3 (FIPS 204), checked against NIST ACVP vectors in `Rust/audit`, on x86-64 and ARM64, but not formally reviewed. (Until v10.32 they were the PQClean-derived `pqcrypto-mlkem` and `pqcrypto-mldsa`.)

4. **Chat and voice are both Rust-core-only — chat since v10.7.5, voice since v10.13.2.** Every C extension (`otr4_crypto_ext`, `otr4_ed448_ct`, `otr4_mldsa_ext`) has been retired and the Python `cryptography` library was removed from the messaging path at v10.7, which lives entirely inside the Rust `otrv4_core` PyO3 module. **Voice did not meet that standard until v10.13.2**, and this caveat said so until v10.16.1: its media AES-256-GCM, HKDF-SHA512 key schedule and X448 came from the Python `cryptography` library, so there were two AES-256-GCM implementations in the tree and voice key material sat in Python `bytearray`s. That is no longer true — the epoch root, the media keys and the X448 private scalar are Rust-owned with no accessor, `_require_rust_voice()` is a hard requirement with no fallback, and there are no `AESGCM(` call sites left in the repository (the archived pre-Rust copy under `.attic/` that held the last ones was deleted in 0.6.0-experimental). What voice still does not have is what no amount of moving code can supply: review, and more than one pair of devices. See [SECURITY.md](../SECURITY.md) caveat 11 and the voice caveat below. As of v10.7.6 (Phase 5.4) the SMP modular exponentiation is constant-time via `crypto-bigint` `DynResidue`, intended to close a timing side-channel on the secret SMP exponents (not independently verified to be constant-time on every target). As of v10.9.1 the SMP protocol is hybrid post-quantum. As of v10.10.4 the XMPP transport has production-grade security hardening (subscription approval gate, rate limiting, SMP secret validation, block list, stream management, delivery receipts, and I2P-aware reconnect). See the CHANGELOG for the full migration history.

5. **Ephemeral identity on IRC, persistent identity on XMPP.** IRC regenerates identity keys at every launch and fingerprints change on every restart — a deliberate threat-model choice for an I2P privacy client, not a missing feature. Tor Browser, Cwtch (default) and Briar all keep identities short-lived for similar reasons. **XMPP is the opposite as of v10.12.0**: a JID is a durable name, so the identity behind it persists and peer fingerprints are pinned. Its at-rest protection is filesystem permissions, not a passphrase — see [SECURITY.md](../SECURITY.md) caveat 5b. See ROADMAP Phase 5.3g for both halves.

6. **Wire-incompatible with stock OTRv4.** Implementations such as `pidgin-otr4` and CoyIM cannot talk to OTRv4+. The ML-KEM-1024 brace key and its re-keying in the ratchet (and, until protocol v3, an ML-DSA-87 signature), and the SHAKE-256 transcript hashing are OTRv4+ additions and there is no negotiation path. Both peers must run OTRv4+.

7. **Voice is the least-reviewed surface.** The hybrid voice key exchange, two-phase rekey and audio backend landed in v10.11.0, the security fixes above in v10.11.1, and liveness detection and authenticated endpoint recovery in v10.12.0; group calls came later, with keys from the group's MLS epoch. Two Termux phones carried mid-call hybrid rekeys, a 4-hour soak and a Wi-Fi-to-mobile transition (media back in 51 s). Since then 1:1 calls have run between phones, the desktop and Termux, and group calls of three on two phones and the desktop. That is still a handful of devices and network paths, and unit tests and a working call are not the same as review. Treat voice as less proven than chat. The test counts for each release are in CHANGELOG.md.

8. **Termux/aarch64 build flags (resolved in v10.32).** The former `pqcrypto-mlkem` and `pqcrypto-mldsa` C bindings had to be built with `default-features = false` because their NEON-optimised paths triggered `SIGILL` on some aarch64 phones. Their pure-Rust replacements, `ml-kem` and `ml-dsa`, have no platform-specific assembly, so the concern is gone (docs/DEVELOPMENT.md).

## Reviewers welcome

This project is published to invite exactly the review it has not had. The highest-value targets are the hybrid SMP construction (`smp.rs`, the least-reviewed file here), the DAKE wiring, and the voice key schedule — the AI-generated composition, not the upstream primitives. RT-1 above is the kind of thing that was sitting in this codebase unnoticed until someone read the order of operations. [SPEC.md](SPEC.md) describes the wire format in enough detail to follow the construction or write an independent implementation. If you find a flaw, an issue or a PR is genuinely wanted; "this is broken because X" is more useful than silence.

## License

**OTRv4+ is dual-licensed, and has been since v10.17.0.** In SPDX terms, and as
declared in `Rust/Cargo.toml` and `Rust/pyproject.toml`:

```
AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
```

`OR` means you choose. The two halves are:

* **[AGPL-3.0](../LICENSE)** — the default, and what you get by cloning this
  repository. Read it, run it, fork it, study it, publish your fork. If you
  distribute it or run a modified version as a network service, AGPL §13
  requires you to offer that version's source to its users.
* **[Commercial licence](../LICENSE-COMMERCIAL.md)** — for shipping OTRv4+ inside
  a closed-source product, or operating it as a service without publishing your
  source.

Charging money is not the trigger; the AGPL explicitly permits selling copies.
The trigger is wanting to keep your source closed.

**The history, stated plainly.** Releases up to and including **v10.16.2 went
out under GPL-3.0** from this public repository. Everyone who received one of
those releases keeps their GPL-3.0 rights **permanently**, including the right
to fork from those commits and to redistribute under the GPL. The change to
AGPL-3.0 applies from **v10.17.0 onward only**; it does not, and could not,
withdraw anything already granted. `LICENSE` says so in its own words rather
than implying a retraction nobody could enforce.

**Documentation is licensed separately**, under
[CC BY-SA 4.0](../LICENSES/CC-BY-SA-4.0.txt), from 2026-09-24: the README, the
specifications, and the design, audit and test documents, so the protocol can
be quoted and reimplemented freely. Code inside documents is also available
under the software licence. Legal texts, third-party material and the icon are
outside both licences. [LICENSING.md](../LICENSING.md) is the map, and
[ASSETS.md](ASSETS.md) records where every image came from — the icon is an
AI-generated placeholder in which no licence is asserted.

Contributions are welcome under the [CLA](../CLA.md), which keeps both licences
grantable. Paid work has [its own terms](../CONTRACTOR-IP.md).

Every third-party dependency is permissive — MIT, Apache-2.0, BSD-2-Clause,
BSD-3-Clause, Unicode-3.0 or PSF, with SQLite in the public domain — across the Rust crates compiled into the core and the Python and Android
layers alike. Nothing in the tree imposes copyleft except this project's own
licence, and two guards keep it that way: the Rust graph is checked by
`tests/test_licence_declarations_agree.py`, and the Android runtime graph by
`./gradlew :app:checkRuntimeDependencyLicences`. Both fail the build on a
dependency with no permissive option.

[NOTICE](../NOTICE) carries the attribution, lists the exact crate count, and
**must travel with any binary you distribute**. The Android app packages it and
renders it under *About & licences*; if you ship a build of your own, do the
equivalent. [LICENSING_AUDIT.md](LICENSING_AUDIT.md) shows the working, and its
"Counting the dependencies" table explains why a shipped-crate count and a
full-graph count are different numbers.

## See also

- [SPEC.md](SPEC.md) - **formal wire-level protocol specification**: byte layouts, KDF inputs, state machines, test vectors, and the voice protocol in §9. v10.10.4 fixed two previously underspecified derivations: the GCM associated-data `ad` component (now defined as `ssid`, 8 bytes, from §4.4) and the `pq_binding_key` inputs `domain` and `transcript_tag` in §6.7. Write a compatible implementation in any language from this document alone.
- [CHANGELOG.md](../CHANGELOG.md) - per-version changes
- [SECURITY.md](../SECURITY.md) - threat model and known issues
- [FEATURES.md](FEATURES.md) - full feature inventory
- [ROADMAP.md](ROADMAP.md) - what's planned next
- [DEVELOPMENT.md](DEVELOPMENT.md) - build environment, test plan
- [CONTRIBUTING.md](../CONTRIBUTING.md) - PR guidelines
- [WHY.md](WHY.md) - design rationale
- [MIGRATION.md](MIGRATION.md) - moving from earlier versions
- [VERSIONING.md](VERSIONING.md) - the version scheme, and which version numbers are wire formats that must never be bumped for a release
- [SPEC_GROUP.md](SPEC_GROUP.md) - an earlier group protocol design, not implemented (the groups that ship are MLS+, [Encrypted group chat (MLS)](#encrypted-group-chat-mls)): an authenticated group-state layer over independent pairwise channels, with epochs, a signed state chain, membership transitions and consensus policy
- [GROUP_CRYPTO_AUDIT.md](GROUP_CRYPTO_AUDIT.md) - what the Rust core already provides for a future group layer, and ML-KEM-1024 cross-checked against Go's FIPS 140-validated `crypto/mlkem` in both directions
- [tests/group_vectors/](../tests/group_vectors/) - the group protocol test vectors, generated from SPEC_GROUP.md **before** any implementation exists, signed by a transcription of the RFC 8032 reference algorithm rather than by this project's own Ed448. A disagreement between an implementation and a vector is a question about which one misread the spec — not a reason to regenerate the vector
- [FILE_TRANSFER_TEST_PLAN.md](FILE_TRANSFER_TEST_PLAN.md) - the ten-step two-phone validation for `/sendfile`, smallest file first, with the misbehaving-sender recipes for the replay, corruption and wrong-metadata cases
- [SPEC.md §9A](SPEC.md) - the encrypted file-transfer format: transfer-key derivation, chunk AAD, and the six checks a receiver must pass before placing a file
- [TRANSPORT_POLICY.md](TRANSPORT_POLICY.md) - which networks may carry traffic, how one is chosen, and what may change mid-call; the five transport modes, the transition matrix, and why voice over Tor is not implemented
- [VOICE_MEDIA_PATH.md](VOICE_MEDIA_PATH.md) - the voice media path end to end: latency budget, liveness detection, authenticated endpoint recovery, and its bounds
- [Rust/VOICE_TUNING.md](../Rust/VOICE_TUNING.md) - every voice tuning knob, its range, and what it trades against what
