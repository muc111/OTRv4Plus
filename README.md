<p align="center">
  <img src="icon.png" width="160" alt="OTRv4+">
</p>

<h1 align="center">OTRv4+</h1>

<p align="center"><strong>Private chat, groups, files and voice calls over I2P, on a server you can run yourself.<br>No phone number. Android, Linux desktop and terminal.</strong></p>

<p align="center">
<code>v10.34.22 · Rust core 0.17.0 · Android 0.7.0 (pre-release) · Desktop 0.18.24 (pre-release) · 1:1 chat and calls (OTR: X448 + ML-KEM-1024, AES-256-GCM) · group chat and calls (MLS+: X448 + ML-KEM-1024 and Ed448 + ML-DSA-87, AES-256-GCM) · SMP (ZKP + ML-KEM-1024 + ML-DSA-87) · I2P SAM · AAudio · TUI</code>
</p>

OTRv4+ is an open-source messenger with end-to-end encryption, built on XMPP and the I2P network. The server is an ordinary Prosody XMPP server behind i2pd, so anyone can run one. The app comes set up for a public test server (`otrv4plus.i2p`) so you can try it straight away, and switching to your own server means changing one field. Chat also works over Tor and TLS.

I started OTRv4+ in March 2025 and it is still a one-person project. I design it, make the security decisions, debug it and test releases on real devices. The code is written with AI models; [docs/HISTORY.md](docs/HISTORY.md) explains how. The 111 in my handle, muc111, is 7 in binary. Hence MUC7: Multi-User Chat with [seven design goals](docs/MUC7.md).

**Production release, not yet independently audited.** I've tested and hardened it a lot, through my own review and AI-assisted analysis, and that is not the same as an independent audit. [Security assessment and audit status](#security-assessment-and-audit-status) says what has been checked and what hasn't.

### What it does

- **You can run the server.** It's plain XMPP (Prosody) behind I2P. There is no company in the middle, no phone number, and no account tied to who you are. The free [Prosody modules](prosody/) add sign-up limits, bans and one session per account.
- **I2P is built in.** The Android app carries its own I2P router, so there is nothing else to install. It hides where the server is, and where its users are.
- **Post-quantum keys throughout.** 1:1 chats and calls (OTR): X448 + ML-KEM-1024. Encrypted groups and their calls (MLS+): X448 + ML-KEM-1024 and Ed448 + ML-DSA-87. Identity checks (SMP): ML-KEM-1024 + ML-DSA-87 around a classical proof.
- **You can check who you're talking to.** SMP is built in: two people confirm each other with a secret they agreed in person. A group is checked the same way, by whoever created it.
- **Voice masking in calls.** One button and your words stay clear, but your voice no longer sounds like you. It moves pitch and formants together, picks a new random disguise for every call, and runs on your device. That stops someone recognising you by ear. It won't fool a determined analyst ([docs/VOICE_MASK_CALLS.md](docs/VOICE_MASK_CALLS.md)).
- **App lock.** On Android, a passphrase together with the phone's secure hardware unlocks everything the app stores. Locking signs you out and clears memory.
- **It tries to leave little behind.** A 1:1 chat's handshake has no long-term signature, so it is no proof that you talked, and afterwards you can publish the keys that authenticated its messages (End chat & publish keys). Group chats are different: every group message is signed, so a group chat is not deniable. Wipe & Exit destroys the keys and checks that the files are gone. On the desktop, if the system has a key store, it also deletes the master key there, so leftover files can't be opened.
- **All the clients talk to each other.** The Android app, the Linux desktop app and the terminal clients for Termux and Linux speak the same protocol.

### Try it

1. **Android:** install the APK from the [Releases page](https://github.com/muc111/OTRv4Plus/releases) and create an account on the default server. The first start takes a few minutes while the app joins I2P.
2. **Linux desktop:** it's one command, see [Desktop app](#desktop-app-linux-qubes-os).
3. Add a friend, press **Verify** together, then chat, call or send a file.

### Run your own server

You need Prosody, an i2pd server tunnel in front of it, and the free [modules and limits script](prosody/). [docs/RUN_A_SERVER.md](docs/RUN_A_SERVER.md) goes through it in four steps. In a [stress test](docs/STRESS_TEST.md), one 2015 ThinkPad carried 1,600 users online. Once it's running, change the server on the app's sign-in screen, or pass `--server <address>.b32.i2p` to the terminal client.

**Why host it yourself?** A big provider keeps everyone's data in one place. That makes it the obvious target for legal demands, and at scale it may be required to monitor. A server for you and the people you know holds very little. It can't read your chats, groups, files or calls, because they are end-to-end encrypted, and over I2P it never sees an IP address. It does know account names, contact lists, who is in which room, and when people are online. Where the server runs also decides which law applies: the country the machine is in, your host's and your own. Switzerland, the UK and Ireland (EU) treat data protection, surveillance orders and message scanning differently. Running a server doesn't put you outside the law. There's more in [docs/RUN_A_SERVER.md](docs/RUN_A_SERVER.md#why-host-it-yourself-and-where) (general information, not legal advice).

**XMPP Guard (commercial, sold separately).** A real-time security dashboard and tripwire for the server. It runs entirely on the box, at `127.0.0.1:7071`, and shows attacks, uptime and I2P health. It hashes usernames, alerts on file tampering, IP leaks and takeovers, and comes with a hardening audit and sandboxing. It isn't in this repository; [docs/XMPP_GUARD.md](docs/XMPP_GUARD.md) lists what it does.

## Screenshots

| Desktop: a verified conversation | Desktop: an encrypted group |
|---|---|
| ![A verified conversation](desktop/docs/chat.jpg) | ![An encrypted group, its verification and members](desktop/docs/group.jpg) |

<p><img src="android/docs/android-1-chats.png" width="180" alt="Android: chats"> <img src="android/docs/android-2-chat.png" width="180" alt="Android: a verified conversation"> <img src="android/docs/android-3-group.png" width="180" alt="Android: an encrypted group"> <img src="android/docs/android-4-people.png" width="180" alt="Android: people"><br><sub>Android, left to right: chats, a verified conversation, an encrypted group, people. Both apps' screenshots are rendered by their tests from made-up accounts.</sub></p>

## Android app

**Download:** go to the [Releases page](https://github.com/muc111/OTRv4Plus/releases). Only the newest Android build is kept there, so whatever you see is the one to install.

1. Under **Assets**, tap `otrv4plus-<commit>-release.apk`. The `-debug.apk` is for diagnostics. If you like, check the file against its `release sha256`.
2. Open it and allow installs when Android asks. If Android refuses an update, uninstall the old build first (builds are signed with a CI key).

**You don't need a separate I2P app.** The app has an I2P router built in: i2pd, with its SAM bridge on loopback only, relaying nothing for others. It always uses that one, even when another I2P app is running: any app on a phone can answer on the port I2P apps use and pretend to be a router. The first start takes a few minutes while it joins I2P, later ones a minute or two. Android 8 or newer.

**What I tested on phones and a laptop (rc.194, 2026-11-10):** sign-in and account creation (CAPTCHA included), contacts, 1:1 chat, rooms, OTRv4+ encryption, SMP verification, encrypted files, voice notes, 1:1 calls (app, desktop and Termux), encrypted group chat, group calls with three people (two phones and the desktop), Mask my voice, the app lock, desktop echo cancellation, and a clearnet server (yax.im over TLS, certificate verified). **Not tested yet:** a group call with all five members, which is the maximum. [CHANGELOG.md](CHANGELOG.md) says what changed in each build, and [docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md](docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md) is my step-by-step test list.

**Tried again on rc.217 (2026-12-13), with the diagnostic reports to show it:** new accounts on a phone and the desktop, encrypted 1:1 chats between all three, an encrypted group verified with SMP (and a member vouched for by its creator), and a six-minute group call between two phones and the desktop, the desktop on its own echo cancellation.

**And on the `dev` build (2026-12-16):** new accounts on both phones, an encrypted group verified with SMP and a vouch, and a call of almost seven minutes between the two phones and the desktop. The call's 2-minute key change no longer costs audio: over the whole call the three devices refused 1, 12 and 17 frames, where on 2026-12-13 they refused 372, 178 and 181.

## Project status

| Area | Status |
|---|---|
| Chat over I2P, TLS | Working, tested live between two peers |
| Chat over Tor | Implemented, not yet tested against a real hidden service |
| Hybrid PQC handshake, ratchet and SMP | Working, not reviewed externally |
| File transfer | Working (XMPP) |
| Voice over I2P | Working: 1:1 calls between phones, the desktop and Termux, and group calls with three people (two phones and the desktop, again on rc.217). Voice masking is optional. A group call takes at most five: each phone sends its voice to every other one. Five-person group calls not tested yet. The gap of several seconds that followed the call's 2-minute key change on rc.217 is fixed: tried on devices on 2026-12-16 and merged to `main` that day. In rc.218, not yet tried on devices: two members who cannot hear each other, while both hear everyone else, are now repaired, and a member whose app stops mid-call is taken out of the call after about 2.5 minutes, so the last one left no longer stays in it. In the one call on `dev` so far, a phone that rebuilt its call connection to mend a bad line to the desktop lost its good line to the other phone for about 30 s. So rc.218 also keeps the old connection open for 45 s after a rebuild, and mends one bad line from one end only ([CHANGELOG.md](CHANGELOG.md), [docs/ROADMAP.md](docs/ROADMAP.md)) |
| Android app | Chat, OTRv4+, SMP, files, calls, voice masking and the app lock tested on phones (rc.194) |
| Encrypted group chat (MLS) | Working in the Android app, the desktop app and the Termux client, on the hybrid post-quantum suite: four clients (two Android, two Termux) on two phones send and read each other's messages, and two phones and the desktop share groups and group calls (rc.194; rc.217, 2026-12-13; 2026-12-16). Ordinary rooms, the Welcome room included, are plain XMPP rooms that the server can read. See [Encrypted group chat](#encrypted-group-chat-mls) |
| Security review | A lot of review led by me, with AI help, plus fuzzing and known-answer and cross-implementation tests. **No paid independent audit yet.** See below, [docs/CRYPTO_AUDIT_2026-09.md](docs/CRYPTO_AUDIT_2026-09.md) and [docs/SECURITY_AUDIT_2026-10-11.md](docs/SECURITY_AUDIT_2026-10-11.md) |

## Security assessment and audit status

OTRv4+ has had a lot of security review and hardening, led by me: Rust unit and integration tests, ML-KEM-1024 known-answer tests and a cross-check against Go's `crypto/mlkem`, X448/Ed448 differential tests, cargo-fuzz on every Rust parser of untrusted input, attack and property tests, Python and Kotlin suites, `cargo audit` in CI, threat-model and Rust-authority reviews, AI-assisted review, and physical tests on Android. Findings were fixed, each with a regression test.

It has **not** had a paid, independent third-party audit or a formal external cryptographic assessment, and none of the above replaces one. The known limitations are in [docs/SECURITY_ISSUES.md](docs/SECURITY_ISSUES.md). Two are worth knowing up front. Since protocol v3, which both peers must run, the 1:1 handshake has no long-term signature and its authentication is classical, as in Signal's PQXDH (SPEC §4.3, §10.1). And 1:1 chats can publish the keys that authenticated their messages, a mechanism nobody independent has reviewed yet (SPEC §5.8). Issue A1 on that list is addressed by the v2 ratchet. The evidence, layer by layer, is in [SECURITY.md](SECURITY.md#security-assessment-and-audit-status), and the latest claim-by-claim audit is [docs/AUDIT_CLAIM_MATRIX.md](docs/AUDIT_CLAIM_MATRIX.md).

## Cryptography

- **1:1 chat and calls (OTR):** X448 + ML-KEM-1024. No ML-DSA: since protocol v3 the handshake is authenticated by a deniable Ed448 ring signature.
- **Group chat and calls (MLS+):** X448 + ML-KEM-1024 and Ed448 + ML-DSA-87. Every group message is signed.
- **SMP, the identity check:** ML-KEM-1024 + ML-DSA-87, new for each run, around the classical zero-knowledge proof. It runs inside the 1:1 session, and those keys on their own authenticate no one ([details](docs/TECHNICAL.md#hybrid-pqc-smp-v1091)).

**How a 1:1 message is encrypted.** Hybrid classical + post-quantum cryptography: X448 with ML-KEM-1024 for key agreement. The keys established that way are used for keying AES-256-GCM, which encrypts the message itself. The handshake (protocol v3) has no long-term signature, so a copy of it proves nothing to anyone else. Its authentication is classical, though: breaking Ed448 or X448 *during* a handshake would allow impersonation, while ML-KEM-1024 still protects recordings ([SPEC §4.3, §10.1](docs/SPEC.md)).

What actually encrypts a message, top to bottom:

```
        X448  +  ML-KEM-1024              key agreement (DAKE)
  Ed448 ring signature, prekey X448      authentication (deniable, classical)
                  |
                  v
      OTRv4+ double ratchet (v2)          fresh ML-KEM-1024 secrets folded into
      SHAKE-256 key schedule              the root key, from the first DH step
                  |
                  v
             AES-256-GCM
                  |
                  v
       encrypted OTR message
```

All of it runs in the Rust core (`otrv4_core`). Python does the networking and Kotlin draws the Android screens, and neither of them holds session keys. SMP, the identity check, is hybrid post-quantum too and also runs in Rust.

The details, design notes and caveats are in [docs/TECHNICAL.md](docs/TECHNICAL.md) and [docs/SPEC.md](docs/SPEC.md).

## Encrypted group chat (MLS)

> **MLS+** — MLS (RFC 9420) on a hybrid post-quantum ciphersuite (`0xF0A1`, X448 + ML-KEM-1024 / Ed448 + ML-DSA-87). Not interoperable with standard MLS.

Secure groups use **MLS+** through OpenMLS, and every primitive comes from the same Rust core:

- Hybrid KEM: **X448 + ML-KEM-1024**
- Composite signature: **Ed448 + ML-DSA-87** (both halves must verify)
- AES-256-GCM and HKDF-SHA-512, as ciphersuite 0xF0A1. Its code-point name still has the old `SHA384` token in it, but the suite is bound to SHA-512.

A 1:1 chat has no ML-DSA; a group adds it, signing every message with Ed448 + ML-DSA-87. Standard MLS suites have no post-quantum protection. These groups resist "record now, decrypt later". The XMPP room only ever carries `?OTRv4MLS1:` ciphertext, and invitations and Welcomes travel inside 1:1 OTRv4+ sessions. Keys move on whenever the membership changes, and on a timer. A removed member can't read anything sent after the removal. Messages typed while a group resyncs wait instead of getting lost. The server still sees the room, its members and when messages are sent.

0xF0A1 is in the IANA private-use range (0xF000–0xFFFF), which is where a suite that isn't registered belongs. The hybrid constructions are this project's own and haven't been independently audited. More in [docs/TECHNICAL.md](docs/TECHNICAL.md#encrypted-group-chat-mls) and [docs/MLS_SECURITY_HARDENING.md](docs/MLS_SECURITY_HARDENING.md).

**Known limits**
- **Groups made before rc.194 don't work after updating; recreate them.** In rc.194 the group suite's hash changed from SHA-384 to SHA-512 under the same code point, and the older PQ-only suite stopped being served ([docs/MIGRATION.md](docs/MIGRATION.md)).
- **Group messages are signed, so they are non-repudiable.** Each one carries its sender's Ed448 + ML-DSA-87 signature, and anyone shown a group message can check that the holder of that group key signed it. Unlike a 1:1 chat, a group chat is not deniable. I plan to add group deniability; [docs/MLS_SECURITY_HARDENING.md §9](docs/MLS_SECURITY_HARDENING.md) is a proposal, not built yet.
- **MLS+ is not standard MLS.** Groups use an unregistered ciphersuite (`0xF0A1`, in the IANA private-use range) and cannot be joined by Wire, Element, or any other RFC 9420 implementation.
- **About 100 members per group.** A Welcome carries the whole ratchet tree (about 9.4 KB per member) and the core refuses MLS+ messages over 1 MiB, so joins stop at around 100 members ([docs/STRESS_TEST.md](docs/STRESS_TEST.md)).

## Quick start

**Pick a branch first; every command below names one.** Both people in a conversation need to be on the same one.

| Branch | What it is |
|---|---|
| `dev` | The newest code. The Android test APK on the Releases page is built from it. |
| `main` | Stable: `dev` once it has been tested on devices, merged now and then, so it can be behind. It has had protocol v2 since 2026-10-25, and the current APK refuses a `main` clone older than that. |

`git pull` keeps you on your branch. To switch a clone, run `git fetch origin dev && git checkout dev` (or `git checkout main`), then build again.

### Desktop app (Linux, Qubes OS)

It builds from source on your machine, from one line. The installer works out which Linux it is on and installs everything the app needs, the I2P router included, which it then starts. On **Ubuntu 24.04+ / Debian 13+**:

```bash
# dev (matches the current APK):
sudo apt install -y git && git clone -b dev https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
# main (stable):
sudo apt install -y git && git clone -b main https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
```
- **Other Linux:** the same line, starting with `sudo pacman -S --needed git` (Arch, CachyOS), `sudo dnf install -y git` (Fedora), `sudo zypper install -y git` (openSUSE) or `sudo xbps-install -Sy git` (Void) instead; it works in bash and in fish. Anywhere else, install git and run the rest of the line: the installer names anything else that's missing. Linux on x86_64 only for now, not macOS or ARM ([why](desktop/README.md#install-on-linux)).
- **Run it:** open **OTRv4+** from your applications menu, or type `otrv4plus-desktop` in a terminal. It lives in `~/.local/bin`; if the command isn't found, log out and back in once (in fish, run `fish_add_path ~/.local/bin` once). The installer starts it the first time, and the window title shows the desktop version.
- **Update:** **Desktop needs only `desktop/install.sh`.** Run `bash ~/OTRv4Plus/desktop/install.sh` again and it pulls the new code (no separate `git pull`), installs anything that's missing, runs `Rust/build.sh` for you and refreshes the menu entry. `Rust/build.sh` on its own only builds the core for the terminal clients below. More in [desktop/README.md](desktop/README.md#install-on-linux); for Qubes OS 4.2 see [qubes/README.md](qubes/README.md).

### Termux, Ubuntu and other Linux (terminal clients)

**1. Install the tools.** You need Python 3.12 or newer.

On **Termux**: `pkg install python rust openssl clang git cmake`

On **Ubuntu 24.04+ / Debian 13+**, get Rust from rustup, because the distribution's rustc is too old:

```bash
sudo apt install git python3 python3-venv python3-dev build-essential curl libopus0 pulseaudio-utils
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
. "$HOME/.cargo/env"     # puts Rust on this terminal's PATH (new terminals have it)
```

On **any other Linux** (Arch, CachyOS, Fedora, openSUSE, Void and the rest): clone as in step 2, then in `OTRv4Plus` run `bash desktop/install.sh --no-run` instead of `build.sh`. It installs what's needed, the I2P router included, and runs `build.sh` for you (it builds the desktop app too).

Don't `pip install` anything: `build.sh` uses the project's own `.venv`. For calls on Termux, also run `pkg install libopus termux-api`.

**2. Download and build the Rust core.** The first build is slow on a phone.

```bash
git clone -b dev https://github.com/muc111/OTRv4Plus.git    # or -b main (see Pick a branch)
cd OTRv4Plus/Rust
bash build.sh
cd ..
```

It ends with `BUILD OK`. On Termux, keep the app open while it runs ([details](docs/TECHNICAL.md#buildsh-in-detail)).

**3. Update later:** `git pull`, then `cd Rust && bash build.sh` again. Keys and settings live in `~/.otrv4plus` and survive updates.

**4. Networks.** For I2P you need a router with SAM on port 7656: the I2P app with "Use SAM bridge" turned on, or i2pd (`sudo apt install i2pd`; `desktop/install.sh` installs and starts it on the systems it knows). For Tor, Orbot or `tor` with SOCKS on 9050.

**5. Run it.**

XMPP over I2P (chat, files and voice):

```bash
PYTHONMALLOC=malloc .venv/bin/python otrv4plus_xmpp.py \
  --jid you@yourserver.i2p --peer friend@yourserver.i2p
```
Add `--server <address>.b32.i2p` if the server name doesn't resolve, and `--voice-debug` for call stats.

IRC (`irc.postman.i2p` over I2P by default, or `-s irc.libera.chat` for TLS):
`PYTHONMALLOC=malloc .venv/bin/python otrv4+.py`

**6. First commands** (XMPP; IRC uses the same `/otr` and `/smp`):

```
/otr              start an encrypted session
/smp              verify identity with a passphrase agreed in person
/call             encrypted voice call (after SMP); /answer, /hangup
/sendfile <path>  encrypted file (after SMP; asks y/n to strip metadata)
/status           session, trust and verification state
/help             every command
```

For an encrypted group over XMPP: `/group create mls3`, then `/group invite mls3 bob`. Bob answers `y` to join, and from then on you just type. The creator's `/group verify mls3` sets the passphrase and checks every member; then use `/group call mls3` or `/sendfile`. In the app it's Rooms, "Create encrypted group", and the creator presses Verify group in the group's chat. Building on musl (Alpine), every option and all the commands are in [docs/TECHNICAL.md](docs/TECHNICAL.md).

## Documentation

The full reference is [docs/TECHNICAL.md](docs/TECHNICAL.md), and [docs/SPEC.md](docs/SPEC.md) describes the wire protocol. Also: [SECURITY.md](SECURITY.md) (threat model, known issues), [CHANGELOG.md](CHANGELOG.md), [docs/HISTORY.md](docs/HISTORY.md) (how it was built), [docs/MLS_SECURITY_HARDENING.md](docs/MLS_SECURITY_HARDENING.md) (group chat design), [docs/OTRV4PLUS_CAPABILITY.md](docs/OTRV4PLUS_CAPABILITY.md) (who can receive OTRv4+), [docs/PROSODY_USER_DISCOVERY.md](docs/PROSODY_USER_DISCOVERY.md) (People list, Welcome room), [CONTRIBUTING.md](CONTRIBUTING.md), and the [list of all documents](docs/README.md).

For running a server: [docs/STRESS_TEST.md](docs/STRESS_TEST.md), [docs/SERVER_HARDENING.md](docs/SERVER_HARDENING.md) (limits, one-command install), [docs/XMPP_GUARD.md](docs/XMPP_GUARD.md) (commercial security dashboard) and [docs/SECURITY_SESSIONS.md](docs/SECURITY_SESSIONS.md) (one session per account).

**Relationship to OTR.** OTRv4+ is an independent implementation and extension of
OTRv4. It is not affiliated with, endorsed by, or connected to the original OTR
developers or otr.cypherpunks.ca, and it uses none of their code, artwork or
logos. It is not wire-compatible with stock OTRv4 ([SPEC §0](docs/SPEC.md)).

## License

OTRv4+ is dual-licensed: `AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial`.

- [AGPL-3.0](LICENSE) is the default. You may use, change and share it; if you
  distribute it or run a modified version as a network service, you must
  offer your source.
- A [commercial licence](LICENSE-COMMERCIAL.md) is available for closed-source
  use.

Releases up to and including v10.16.2 were published under GPL-3.0, and
anyone who received them keeps those GPL-3.0 rights permanently. The move to
AGPL-3.0 applies from v10.17.0 onward. It does not, and could not, take back
rights already granted.

Documentation is licensed under [CC BY-SA 4.0](LICENSES/CC-BY-SA-4.0.txt).
Third-party attributions are in [NOTICE](NOTICE), which must be included with
any binary you distribute. [LICENSING.md](LICENSING.md) has the full picture.
