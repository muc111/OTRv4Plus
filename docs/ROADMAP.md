# Roadmap

> OTRv4+ is an I2P-first private communications client: end-to-end encrypted
> messaging, file transfer and voice over I2P, with Tor and TLS available as
> alternative transports for messaging. See [README.md](../README.md) for the overview.

What's next for OTRv4+. Ordered roughly by priority, not by ease. What already
works is [FEATURES.md](FEATURES.md); how far each area has been *verified*
rather than merely implemented is the README's
[Project status](../README.md#project-status).

## Recently shipped

- **v10.30.0** **Server administration, driven by the server's own forms.** XEP-0133 defines thirty-two commands and no server implements all of them, so nothing here knows a command's name: the server advertises what it supports over disco and each command's XEP-0004 form becomes a sequence of questions. `/admin` lists, `/admin <command>` runs, `/cancel` abandons. The form state machine is a separate module with no network I/O, so required fields, multi-stage forms and passwords are testable without a server. Three properties are pinned: a `text-private` value never reaches the terminal, the transcript or a traceback while still reaching the wire; a form is armed only by the local user (INV-06 applied, one `True` setter); and `[admin]` is deliberately not a loggable tag because its output carries user lists and passwords. The client says once, before the first command, that admin is ordinary XMPP to your own server and not protected by OTR. 60 tests, 21 mutations killed.
- **v10.29.0** **The jitter buffer was sized from an average, on a path that has a tail.** Asked for whatever latency could be won without touching the three-hop tunnels. The budget is `855 ms = 576 network + 229 jitter buffer + 51 playout`, so two thirds is six I2P hops and the crypto is 0.5 ms of it. The buffer sized itself from `2 x J`, RFC 3550's smoothed *mean* deviation, on a distribution whose p99 lateness is sixteen times its median — so the target sat on its hand-set floor all call while the frames that empty a buffer are 2.5 frames late, giving `underrun=27 shed=313` at the same time. It now sizes from the measured lateness tail (already collected, previously only printed) and buys a frame of depth per underrun (the only direct evidence, previously ignored), which let the static floor and shed margin come down. Predicted 855 → ~779 ms; the decomposition now prints at hangup so the next call measures it. Tunnel options and a smaller frame were deliberately not attempted — both have already broken a live path. Also: the message you typed appeared twice in plain mode, because v10.27.0's echo did not account for the tty echoing it first. 51 tests, 25 mutations killed. See VOICE_LATENCY_BUDGET.md.
- **v10.28.1** **The latency scale was calibrated for a phone network.** The first real call under the new summary read `🔴 quality was poor` at 914 ms mouth-to-ear — a conversation both people completed, with 96.5% of its audio delivered. The bands were ITU-T G.114's terrestrial numbers (400/800 ms), and this repository already recorded a measured median of 917 ms on the I2P path in three separate documents: the scale was calling its own transport's median a fault, and burning the colour reserved for *something is wrong* on the ordinary case. Rebanded for what three garlic-routed hops each way can actually deliver — green ≤ 1000 ms, amber ≤ 1500 ms — with G.114's numbers kept as named constants and one environment variable away for a LAN. The measurement has not moved and reducing it is still open work; only the sentence printed next to it changed. The test that argued the other way was answered rather than deleted: it wanted the scale to *discriminate*, which is now what it asserts.
- **v10.28.0** **The call told you about buffers, not about the call.** Call setup printed fourteen lines of codec, gain and buffer detail and never named the cryptography; hangup printed a packet tally, which says whether the software worked and not whether the call did. Setup is now three lines including one naming the media suite, and hangup is a green/amber/red verdict from mouth-to-ear delay (ITU-T G.114) and jitter-buffer delivery — both already computed, both only ever visible in the debug stream. Nothing deleted: the detail moved behind the existing `/voicedebug` switch, except the shaping warning, the auth-failure and replay counters, and the key-wipe confirmation, which a flag would hide wrongly. Delivery is `queued/(queued+gaps)`, not `recv/(recv+dropped)`, which mixed send failures into a receive figure. One demotion was reconciled rather than pushed through: a pre-existing test required the playout geometry on every call, from a 1960 s diagnosis where the device buffer held less than one packet and the jitter buffer shed a third of the audio invisibly — so the finding stays loud, the numbers moved, and the shedding is now reported at hangup and counts against the verdict. XMPP status tags are now colour-coded by meaning, with the log and the TUI both taking the plain line. 77 tests, 34 mutations killed.
- **v10.27.0** **The XMPP transcript was missing one side of the conversation.** Asked to make XMPP read like the IRC client's `name: message` history; found that outgoing messages were never echoed at all — `send_user_text` encrypted, sent and returned, so the session read as a monologue by the peer. Both sides now print in the same shape with the same padlock, ours in a different colour, the echo strictly after the send. The INV-03 redaction pattern moved with the display so the sender survives into the log. 23 tests, 6 mutations killed.
- **v10.26.2** **`safe` is the answer, and the model now says so.** A 47-fragment SMP2 at `normal` was killed, which makes a penalty of 2.0 arithmetically impossible — `normal` costs exactly 2.0, so at that penalty no length could ever be refused. Refitted to 3.0, at which `safe` (3.15 s/line) is the only preset whose debt per line is negative: the reason it is the only setting that has ever completed a verification here. Three refits, every one in the unsafe direction, so the budget stays well under the fitted value. The v10.26.1 peer-flood backoff fired correctly and probably saved the session. Tuning finished. 138 tests, 3 further mutations killed.
- **v10.26.1** **The burst was the expensive part.** `auto` was killed on its first real run at 19 of 23 fragments. Two errors: the debt model charged burst lines the shortfall when the server charges them the full penalty (four lines of burst at `fast` costs eight seconds of a fifteen-second budget), and the budget was too high — the observations bracket it at survived-21 / killed-23. Corrected, `fast` tops out at eleven lines and the shortest OTR message is sixteen, so `auto` collapses to `normal` everywhere: **`normal` is the floor on this server**, and it is still 35% faster than `safe`. 137 tests, 7 further mutations killed.
- **v10.26.0** **`auto`: the limit is a rate AND a length.** Fitting a leaky bucket to three observations on irc.postman.i2p pins the server at 2.0s per line with about 35s of allowance — so a rate at or above the penalty is safe at any length, and below it the safe length is the budget over the shortfall. Only SMP2 and SMP3 (47 fragments) are long enough to exhaust it at `fast`, which is exactly the message that earned a kill. `/fragrate auto` sends the DAKE, SMP1 and SMP4 fast and the two big proofs at `normal`. Opt-in, with a 20% margin under the measurement. 126 tests, 6 further mutations killed.
- **v10.25.3** **The server answered: `Excess Flood`.** irc.postman.i2p enforces a flood limit below `fast`; the peer was killed mid-SMP2 at a fast preset while this client carried on at the same rate, because only an ERROR addressed to us counted as evidence. A flood-shaped QUIT from a peer we hold a session with now drops this end to `safe` too — their kill arrives before ours, and the messages are symmetrical. `safe` has completed two full verifications; `fast` and `turbo` have not survived one. 91 tests, 5 further mutations killed.
- **v10.25.2** **The tuning number was measuring the burst.** `/fragrate` reported "2 fragments in 0.6s (3.32 lines/sec)" on a preset whose sustained rate is 0.32 — a heartbeat had overwritten a 23-fragment SMP1 sample, and both its fragments came free out of the burst allowance. Short sends are no longer recorded, and the threshold follows the preset because the burst does: a flat five is three paced lines on `safe` and pure allowance on `turbo`. Also the second hardware confirmation that the guided responder path completes. 79 tests, 4 further mutations killed.
- **v10.25.1** **Back to the rate that was working.** The first real run at v10.25.0's faster default ended with the server closing the connection, so the default is the conservative rate again and the faster ones are opt-in. The log does not actually show a flood kill — no ERROR line arrived and the disconnected side was idle — so every unexpected close now prints the four facts that separate a flood kill from a ping timeout from a dead tunnel. Also records, without fixing, that a responder's DAKE2 is sent from the receive thread and blocks PING replies for ~72s. 69 tests, 8 further mutations killed.
- **v10.25.0** **The handshake was mostly this client sleeping.** The first full two-handset run reached SMP VERIFIED in seventeen minutes, about ten of which were sleeps between IRC lines: the I2P path paced at 3.15s a line while the clearnet path in the same function used the standard ircd leaky bucket at 2.0s with a burst. Both now use the ircd model, `/fragrate` reports what the last send achieved so the sweet spot can be found on evidence, and a flood complaint drops the rate for the session and never raises it. Also fixes a latent truncation: the fixed 380-byte fragment overflows the recipient's 512-byte line with a long nick and target, so the size is now derived from the server-reported prefix. 53 tests, 12 mutations killed.
- **v10.24.1** **A nick is not an identity.** With sessions now surviving a reconnect, a peer returning under a different nick was silent in both directions: an encrypted message from an unknown nick was dropped without a word, and a live nick change said nothing about the session stranded under the old name. Both now report clearly, the session is deliberately *not* re-keyed onto the new nick, and the two messages differ in what they claim — the live-NICK path can name both, the undecryptable-message path has no evidence about its sender and says so. 24 tests, 8 mutations killed.
- **v10.24.0** **The responder could not answer, and a tunnel blip killed the session.** `_consume_secret_line` wrote the SMP passphrase to the file store only, never binding it into the Rust engine, so the guided responder failed closed with `secret still not set: cannot answer the held SMP1` — printed as the bare word `ValueError`. Fixed by calling `set_smp_secret`, the two-layer write the XMPP client always used, and by quoting the engine's reason. Separately, `_try_reconnect` was zeroizing every ratchet and clearing every session on a transport drop, so an I2P SAM blip forced a `/quit` and restart; it now preserves the sessions the way XMPP always has, drops only what is genuinely per-connection, and replays nothing. The DAKE now prints `DAKE 1 / OK` per stage with fragment counts moved to debug. 107 new tests, 16 mutations killed.
- **v10.23.2** **The guided `/smp` existed and was unreachable.** Two `/smp` dispatchers in one file; v10.23.0's fix went into `OTRv4IRCClient.handle_command`, which `EnhancedOTRv4IRCClient` — the only class instantiated — shadows for that command. A handset typing `/smp` got `Usage: /smp <command> [args]`. Bare `/smp` and `/smp start` now both ask for the passphrase hidden and verify in one step; `/smp <secret>` verifies immediately and says it was echoed; the dead dispatcher is deleted. The unit tests passed throughout because they called `_smp_verify` on a stub and never went through `handle_command` — 27 new tests do, 8 mutations killed.
- **v10.23.1** **DAKE1 was displayed twice, not sent twice.** `_switch_panel` replays a tab's buffer on entry and had no guard against being asked to enter the tab already active, so an inbound DAKE2 fragment reprinted the handshake lines under their original timestamps. Guard added in the callee (fifteen call sites, three of which checked), with `force=True` for the one caller — `/switch` — where the redraw is the request. 16 tests, 5 mutations killed.
- **v10.23.0** **The IRC client finally has the guided SMP flow.** It was promising a passphrase prompt it did not have: `_finish_trust` said "it will ask for the passphrase", and `/smp` answered "type it, it will be visible on this terminal" — while `set_input_mask()` had existed since v10.15 with no caller anywhere in the file. Now first contact pins silently (a change is reported and never auto-accepted), bare `/smp` arms a masked read, and a peer's held SMP1 gets the user asked with `y` resuming it rather than restarting. It imports the XMPP client's `SmpFlow` rather than reimplementing it, because INV-06 is structural there — no edge from a remote transition into AWAITING_SECRET. Also ships the INV-06 coverage `SMP_UX_AUDIT.md` asked for in item 4 and never got: `otrv4+.py`'s inbound call graph is now walked too. 53 tests, 7 mutations killed.
- **v10.22.0** **The chat prefix now says what protected the message.** A verified session showed `[otr] <bob> ohhh lala` with `[otr]` green and nothing else — the reassurance was a colour and only a colour. Now 🔐 blue for encrypted-and-SMP-verified, 🔒 yellow for encrypted-but-unverified: two padlocks rather than one, because the same padlock on both would give a reader who never ran SMP exactly the reassurance of one who did. They differ by glyph *and* colour, since emoji are small on a handset and colour is invisible to some readers. The old green also contradicted the project's own table, where green is FINGERPRINT — pinned but not SMP-verified. Both glyphs were already in `_LOG_MARKERS`, checked before the change: one that was not would have stopped message-body redaction and written every received message to the session log in plaintext. 18 tests, 6 mutations killed.
- **v10.21.1** **The payment URI was encoded in the QR and shown nowhere.** Caught on review of the release notes: they said the QR was built from the `monero:` URI but never said the URI was displayed, because it was not. A reader whose wallet could not scan fell back to the bare address and silently lost the amount. All three routes are now on screen — scan the QR, copy the address, copy the payment URI — and the copyable text moved *below* the QR, since a 22-row symbol pushed the address off the top of a handset terminal. 10 tests, 5 mutations killed, one only after the ordering test turned out to match the address inside the URI line.
- **v10.21.0** **`/tip`: relay a Monero address, and only an address.** Ask a verified peer where to send a tip, get it back as text and a scannable QR, pay from your own wallet — the client sends no money and builds no transaction. The specification's interactive prompt was deliberately not implemented: a remote message arming a capture of the user's next typed line is the mechanism INV-06 forbids, and here that line would be transmitted rather than merely stored, so an unanswerable request is reported and answered with `/setxmr` then `/tipreply`. A parametrised test caught a real hole on the way: Python's `\d` is Unicode-aware, so Arabic-Indic digits passed the amount check and would have gone into a `monero:` URI. New engine hook for TLV `0x0020`, narrowed to a one-element allowlist so it cannot become a general extension point. 103 tests, 6 mutations killed — two only after the tests written for them turned out unable to fail.
- **v10.20.0** **A courier for multisig coordination, and no Monero code at all.** The audit recommended against putting Monero's cryptography in the Rust core — yanked crate, FROST multisig that cannot interoperate with `monero-wallet-cli`, an experimental feature that is off by default, and a hard fork that removes CLSAG. So the client relays opaque base64 between two wallets the users run themselves and holds no Monero code: no Ed25519, no FROST, no consensus format, no MSRV bump. `/trade init|accept|decline|blob|confirm|cancel` over `?OTRv4-TRADE:` inside the established session. Two new invariants: it is not a wallet (import list asserted exactly, identifiers walked for anything key- or network-shaped) and no trade advances on an unverified or changed peer (checked every message, both directions, fail-closed). No arbitration service and no arbitrator key. 86 tests, 6 mutations killed. Not yet carried a real blob between two wallets — that is the stagenet runbook in TRADE.md.
- **v10.19.0** **PyO3 0.29 for GHSA-36hh-v3qg-5jq4, and IRC scrollback stops outliving the connection.** The advisory (`nth`/`nth_back` computing `index + n` before the bounds check, then reading with `get_item_unchecked`) was audited before it was patched: the crate's whole Python-facing surface is bytes, str, integers and opaque handles, `PyList`/`PyTuple` appear nowhere, so the vulnerable path is unreachable — informational here, upgraded to 0.29.2 regardless, with one API rename at two sites and four transitive dependencies removed. On the IRC side, a reconnect used to replay the whole previous conversation into the new session under a nick the client had been forced to rename itself into, three times in one evening. Three causes: unbounded never-cleared history, a 5s backoff shorter than any ping timeout, and a permanent rename on 433. Now capped at 1000, purged at every connection boundary including process exit, 30/60/90/120s backoff, and up to four attempts to reclaim the original nick. Timestamps carry the date. `pip install socks` no longer looks like the fix for a missing PySocks. 117 tests, 7 mutations killed, 1 equivalent.
- **v10.18.6** **Building a Python extension with no `.so` is now an error.** v10.18.5 warned; a second Alpine report showed a warning scrolls past looking exactly like rustc's own `dropping unsupported crate type` line, which had already gone unread twice. With `--features extension-module` it fails outright and names both fixes; without it, `cargo test` still only warns. `cargo test` on Alpine needing the same flag is documented (`cannot find -lpython3.12`). And a test that would have passed on a broken message was fixed: compiled standalone at an old edition, inline format captures rendered as the literal `{fix}`. 3 tests, 2 mutations killed, 1 correctly survived.
- **v10.18.5** **And on musl it now produces a `.so`.** v10.18.4 got the build to compile; it then failed more quietly, by succeeding. musl enables `crt-static` by default and rustc cannot build a cdylib against a static C runtime, so it drops the crate type, says so in one line among hundreds, and exits 0 — leaving an `.rlib` and no `.so`, and a `cp` that fails a command later for no visible reason. `crt-static` is now off for the musl triples, and `build.rs` warns when it is on so a bypassed config is not silent. 10 tests, 3 mutations killed.
- **v10.18.4** **The Rust core builds on musl.** On Alpine the build died before compiling any Rust: PQClean's `compat.h` uses `__GNUC_PREREQ`, a glibc macro musl does not define, so the preprocessor met an undefined identifier followed by `(`. Upstream has no fixed release. `Rust/.cargo/config.toml` supplies the macro for the musl triples only — keyed per-target so glibc builds never see it, space-free because cc-rs splits CFLAGS on whitespace, and verified equivalent to glibc's own definition by compiling both against each other. 11 tests, 5 mutations killed, one of which survived the first attempt.
- **v10.18.3** **A wrong `--peer` now looks like a wrong `--peer`.** A device run lost `.i2p` off the end of `--peer`. The address was well-formed, so validation passed; the server bounced the outgoing DAKE with one unexplained line, the peer's own DAKE established a session under their real JID, and `/smp` then reported "no encrypted session ... Run /otr first" about an address that could never have one — while a fully verified session sat under the real JID. Every line was individually correct and together they hid the cause; both people concluded the other end was broken. Now flagged at startup with the corrected command to type, explained when the server refuses the domain, and every no-session message names the session that does exist. 15 tests, 3 mutations killed.
- **v10.18.2** **The Rust core builds silent, and `Cargo.toml` is valid TOML.** `cargo build` emitted 10 warnings; it now emits none, nor does clippy or `cargo test`. The one that mattered was not a warning at all: `Cargo.toml` held a multi-line inline table, which TOML 1.0 forbids. Cargo accepts it as an extension so the build was green, while `maturin build` failed before compiling anything — verified against maturin 1.7.8 and 1.8.1. Nine deprecated `Nonce::from_slice` calls became `Nonce::from`, and the two taking a slice of peer- or disk-supplied bytes now refuse rather than panic. `Dakeresult::success` gated to match its `legacy-dake-keys` callers instead of silenced. 111 Rust tests, 5 new manifest tests, 1 mutation killed.
- **v10.18.1** **`/otr` can actually unstick a hung handshake.** `EnhancedSessionManager.end_session` did not exist, and three call sites had been calling it since they were written — clearing a peer, DAKE glare teardown, and the `/otr` force reset. All three raised AttributeError into an `except` that printed it and carried on, so none ever tore anything down. `terminate_session` could not stand in: it leaves the entry in `self.sessions`, so the next lookup returns the dead session and the handshake stays stuck. Worse, the reset's client-side cleanup shared the engine's `try`, so one exception on the first line skipped all of it. Now a local teardown with no DISCONNECTED TLV and no trust-database change, and two separate steps. 16 tests, 3 mutations killed. Turns three inert paths live, glare among them — wants a two-handset re-test.
- **v10.18.0** **A transfer says what it is doing.** A completed transfer printed nothing: `on_done` returned the final path and `handle_control` discards a handler's return value, so the file landed on disk silently and success was indistinguishable from a stall. And `render_progress`, which had existed with tests since v10.14.0, was never called by the client. Both directions now show a bar, percentage, bytes done of total, rate and ETA; both ends announce completion. The clock starts at accept rather than at the offer, no ETA is extrapolated from a single instant, and lines are throttled to one a second with the final one never dropped. 24 tests, 4 mutations killed.
- **v10.17.2** **NOTICE, generated from the dependency graph.** The attribution file v10.17.0 flagged as missing. `tools/generate_notice.py` walks normal dependency edges from the root — 109 of 137 resolved packages actually ship — and emits every crate with its version, source, copyright holders read from its own licence files, and both the licence it offered and the one taken. 104 MIT, 4 BSD-3-Clause, 1 Apache-2.0 with LLVM exception, 1 Unicode-3.0; only taken texts are reproduced, so `r-efi`'s declined LGPL option does not appear. Two generator defects caught first: Apache-2.0 body prose matched as a copyright, and `(MIT OR Apache-2.0) AND Unicode-3.0` split on OR. 19 tests, 2 mutations killed.
- **v10.17.1** **An accepted transfer is not rate-limited at all.** v10.16.2 raised the receiver's budget; a 1.9 MB device test walked off the new cliff at chunk 33 of 119. Raising a limit only moves a cliff — a receiver whose transfers survive only while the sender paces itself is broken by construction. An accepted transfer is now exempt, bounded by the quantity the user agreed to receive rather than by a rate. Separately, abandoning a transfer never told the sender, which pushed ~430 more stanzas into a throttled peer and starved the keepalive until the session died: it now sends CANCEL first. Straggler chunks and repeated throttling are counted, not printed once each. 13 tests, 3 mutations killed.
- **v10.17.0** **Dual-licensed: AGPL-3.0, or a commercial licence.** The licensing audit was re-run first and settled the question it had left open: every dependency is permissive — 137 Rust packages, the Python layer, Chaquopy (MIT) and i2pd (BSD-3) — so the only copyleft was the project's own, which is the condition dual licensing needs. AGPL rather than GPL because the GPL's obligation attaches to distribution, so a hosted service triggers nothing; §13 closes that. Not a non-commercial licence, because that would cost F-Droid distribution, and for a security tool being genuinely redistributable is worth more than closing the comply-instead-of-pay route. GPL-3.0 releases up to v10.16.2 keep their rights permanently. A CLA and contractor IP-assignment terms keep the commercial half grantable. 17 tests. Outstanding: no NOTICE file, and the copyrightability of AI-generated code needs advice before any licence is sold.
- **v10.16.2** **`/sendfile` actually transfers.** The first real two-phone transfer failed three ways at once. The receiver's rate limiter (20 messages / 5 s) dropped four fifths of a 340 KB file as if it were a flood, and since the chunk AEAD is a sequence the first gap ended the transfer — `chunk 10 arrived out of order` was the symptom, not the fault. Nothing paced the sender. And the whole file was sent inside the inbound message handler, on the event loop, so keepalives could not run and the transfer took the connection down with it. An accepted transfer from an SMP-verified peer now raises that peer's budget for as long as it runs (raised, not lifted; an offer alone buys nothing), the sender paces on the stanzas it actually sent, and `pump_step` sends one chunk per turn from a task rather than blocking the loop. A lost chunk abandons the transfer with one message instead of twenty. 20 tests, 3 mutations killed.
- **v10.16.1** **The file picker waits for the human, and SMP lines carry a padlock.** `/sendfile` with no path reported `no file chosen` while the gallery was still open: `termux-storage-get` returns as soon as it has dispatched the intent, so checking once for the file always found nothing. The destination is polled until the file appears and its size stops changing, so a still-copying file is not sent truncated, and a copy delivered after we gave up is swept rather than left on disk in plaintext. Separately, every `[smp]` line now prints as 🔐 `[smp]` in blue — which meant teaching the session transcript's allowlist to strip status glyphs *before* it matches, since stripping them only in the `[tag]` rule would have let 🔐 `[otr] <peer> body` past the message-body redaction. 16 tests, 3 mutations killed.
- **v10.14.0** **`/sendfile` — encrypted file transfer over XMPP.** A fresh AES-256-GCM FileKey per transfer, generated, used and destroyed inside Rust with no getter; wrapped under a key derived from the session's DAKE extra symmetric key, which is the value OTRv4 reserves for out-of-band use and the one session secret that does not advance as the ratchet moves. No second ML-KEM exchange: the brace key already folds ML-KEM-1024, so the session is already post-quantum and already authenticated. 64 KiB chunks with the index and a final flag in the AAD, so reordering, duplication and truncation all fail the tag. Six verification steps before an atomic rename into `~/.otrv4plus/files/`. XMPP only, enforced by test. Python 2283 passed, Rust 101 passed. Not tested on a device at the time — four device-found defects followed in v10.16.1, v10.16.2, v10.17.1 and v10.18.0 before a transfer completed between two handsets on 2026-09-05.
- **v10.13.3** **The channel user list works again, and says what it means.** `/names`, `/list` and `/help` had printed the literal string `[IRC line suppressed]` in place of every line since v10.11.0 — the pager measured and truncated each line and then discarded it. The NAMES rendering that already existed was never reached; it now shows a summary count, privilege groups, and detected OTRv4+ users in blue and selectable with a keypress that runs the normal `/otr` entry point. Detection reads the realname the peer's client sent at registration, which is the identification channel this project already had — CTCP VERSION is refused — and which two of three realname paths were failing to fill in, leaving 27 Club and NickServ-registered users undetectable. INV-20 records that the marker is identification and never authentication: the DAKE authenticates, TOFU pins identity, SMP authorises voice. Python 2109 passed, Rust 87 unchanged. Not tested against a live IRC server.
- **v10.13.2** **The voice key path moves into Rust.** The last long-lived key material outside the Rust core. Media keys were Python bytearrays handed to OpenSSL as immutable `bytes` copies — about 276 unwipeable copies over a 69-minute call — and are now `SecretBytes<32>` inside `RustVoiceCipher` with no getter. The voice X448 private scalar was an OpenSSL object Python could neither wipe nor reach, and is now `SecretBytes<56>` in `RustVoiceKex`, single-use, with the reflection and degenerate-shared-secret checks moved down with it. The SMP passphrase stopped being copied into an immutable `bytes` on its way to the vault. Byte-for-byte compatible: same HKDF-SHA512, same labels, same four-byte length prefixes. The epoch root moved too — `RustVoiceRoot` owns it as `SecretBytes<64>` and Python holds a handle that produces ciphers, confirmations and endpoint tags but never the root. The rekey state machine stays in Python deliberately: it is protocol logic and owns the convergence properties fixed at v10.13.1. Python 1992 passed, Rust 87 passed. No live XMPP/I2P testing, and this changes what encrypts every audio frame.
- **v10.16.0** **TLS follows the transport.** `--insecure-tls` is no longer part of any normal command. Over I2P a `.b32.i2p` address is the hash of the server's key and over Tor a v3 `.onion` name is the key, so the transport authenticates the endpoint and certificate checks are skipped with an explanation of what replaces them. Clearnet still requires a valid certificate, Tor to a non-onion host still requires one, and the flag survives for a self-signed clearnet server — passing it where it is not needed now says so. The point is the habit: a flag with "insecure" in it, typed daily for a link that is not insecure, is dangerous the first time it is carried to a clearnet host. 14 tests, 4 mutations killed.
- **v10.15.3 / v10.15.4** **The b32 gets typed once, and a server move reaches people.** The first successful connection to a `.b32.i2p` server records the mapping from the JID's domain in `~/.otrv4plus/i2p_hosts`, after the connection rather than before. `i2p_hosts.defaults` ships with the source, so a fresh clone connects by short name and a migration is a `git pull`. Precedence turns on whose entry it is: a hand-written line always wins, a line the client learned itself yields to a changed shipped default with a notice, and an update never edits the user's file. A retired address given in full is explained, never redirected. The client does not write to i2pd's address book — that format varies by version, the daemon rewrites it, and a bad write would break name resolution for every I2P app on the device. Python 2445 passed, Rust 111 passed.
- **v10.15.2** **Short `.i2p` names.** Connecting meant pasting a 52-character b32 every time, because `.i2p` names are not DNS and a private server is in nobody's address book. A local alias file, `~/.otrv4plus/i2p_hosts`, maps a short name to a destination, after which the JID's own domain is enough and `--server` is unnecessary. An address given in full as `.b32.i2p` is never looked up in the file, so a local file cannot redirect an address typed out in full; aliases cannot chain to another short name; the substitution is printed when used. The resolution failure now names the file and prints the line to add instead of returning the raw SAM reply. `TRANSPORT_POLICY.md` §8.1 records that no system resolver ever sees an `.i2p` or `.onion` name. 19 new tests; Python 2423 passed, Rust 111 passed.
- **v10.15.1** **Three defects the first two-handset run found.** The responder flow was never switched on — `smp_guided_prompt` was plumbed through the manager and sessions and never set to `True`, so an incoming SMP1 aborted exactly as before and the entire responder half of v10.15.0 was unreachable on a device. Simultaneous `/smp` on both sides always failed with `SMP race-recovery: vault rebind failed`, because rebuilding the engine constructed a fresh vault and discarded the secret the rebind then looked for; that path had never worked. And one abort printed both "this is not a wrong-passphrase failure" and "secrets did NOT match — possible MITM", three lines apart. All three were covered on paper by tests that drove the client's own methods with a fake engine; the replacements feed a real SMP1 to a real session, and each fix was checked by reverting it. Python 2404 passed, Rust 111 passed. First live I2P device run; responder prompt still unverified on hardware.
- **v10.15.0** **Guided SMP verification, and a compiled-core version check.** `/smp` is now the only verification command a user needs: it prompts (hidden) for the passphrase when none is stored and then verifies. A responder who has never set one is asked for consent first — a peer's SMP1 can put a prompt on the screen but cannot make a typed line become a passphrase, which is INV-06 restated for a flow where remote messages legitimately prompt. A new Rust phase `SECRET_REQUIRED` holds the received SMP1 so it can be answered rather than restarted. The reported `store_from_bytearray` failure turned out to be a stale compiled core, not an SMP bug: `otrv4plus_coreapi.py` now declares what the clients require and checks it at startup. The IRC client's remote-armed `_set_pending("smp_secret", …)` — the original INV-06 defect, never covered by its test — was removed. Python 2386 passed, Rust 111 passed. No live XMPP/I2P testing.
- **v10.13.1** **Security hardening: input capture, log boundary, rekey divergence.** A repository-wide inventory found three real defects. A remote peer could arm a pending-input state that made the user's next typed line become an SMP passphrase — masked and never transmitted, but a remote party choosing the meaning of local input; the secret now comes only from a locally typed `/smp-secret`. A hand-rolled SHAKE-256 stream cipher in `otrv4plus_log.py`, with a dormant persistent mode one constructor argument from writing every message to disk, was deleted rather than re-based onto the Rust AEAD. The session transcript became an allowlist instead of a one-pattern denylist that failed open. Two rekey defects that could strand a call permanently: an abort destroyed a receive key the peer was already sending under, and an incoming REKEY had to name exactly `ours + 1`, so one lost REKEYCOMMIT rejected every subsequent repair. Media rejections are now classified by cause, so "authfail" means a failed AEAD tag and nothing else. Sixteen invariants enforced by `tests/security_invariants.py`, with `SECURITY_INVARIANTS.md` generated from it. Python 1932 passed, Rust 77 passed. No live XMPP/I2P testing.
- **v10.13.0** **Argon2id SMP secret derivation (wire version `0x03`).** The SMP passphrase was stretched by 50,000 rounds of SHAKE-256 over the passphrase alone, with the session ID and fingerprints bound in afterwards by one HMAC. That is CPU-only work — and, worse, nothing user-specific entered the expensive part, so a dictionary ground out once was reusable against every user and every session forever. `0x03` derives the scalar with Argon2id (m=64 MiB, t=3, p=4) salted with the session ID and both fingerprints, length-prefixed so field boundaries cannot collide. The `0x02` derivation is retained byte-for-byte behind a frozen test vector, cross-checked against an independent implementation; message layouts are unchanged, so a mixed pair aborts at the version check with an error naming the real cause instead of reporting a passphrase mismatch. Also: a documentation claim of Argon2id inside the Rust core, which predated any such code by several releases, retracted and pinned by tests that read the sources rather than the prose; the at-rest Argon2→scrypt fallback made loud and reportable via `kdf_backend()`; the SMP wire byte actually pinned by `tests/test_protocol_version.py`, which `VERSIONING.md` had already claimed. Python 1633 passed, Rust 77 passed. Not yet live-tested between two handsets.
- **v10.12.0** **Voice media liveness, diagnosis and authenticated recovery.** A call whose inbound media died used to stay "up" forever — the transmit side keeps succeeding over a dead SAM session, so nothing failed. A watchdog now measures silence since the last *authenticated* frame, and when nothing is arriving the endpoint is rebuilt and the new destination announced in an authenticated `MEDIAPATH` control message tagged from the committed epoch root. No media key derives from the destination, so recovery costs no key state. The rebuild is held back while the SAM control socket is open, because on a network transition I2P rebuilds tunnels under a session that is still ours (measured: rebuilding anyway cost 21.2 s plus ~20 s of our own `tx` at zero). Cold paths get a 120 s startup grace after a live call lost ~70 s to a rebuild of an endpoint that was merely still coming up. Worst case bounded at 465 s proven / 795 s cold, pinned by a test that fails if the docs and code disagree. Also: the PyO3 `DakeOutput` thread-affinity crash fixed by serialising the OTR executor to one worker; the XMPP keepalive stopped disconnecting streams that were working; rekey no longer wedges on one lost message; Termux incoming-call notification with ACCEPT/DECLINE; latency colour banding. `VERSIONING.md` added and version strings reconciled — five files had disagreed. Python 1483 passed, Rust 65 passed; the session-hold, identity, TOFU and SMP invariants mutation-tested.
- **v10.10.0 – v10.11.1** XMPP transport, its security hardening, the fail-closed Tor control-plane route, and the first working encrypted voice path over I2P. These shipped without changelog entries; see the note in [CHANGELOG.md](../CHANGELOG.md).
- **v10.9.2** Formal protocol specification (`SPEC.md`) added — byte-level wire layouts for DAKE1/2/3 and ClientProfile, the KDF usage-ID table, the normative session-key derivation order, the full hybrid PQC SMP construction, fragmentation, state machines, and the RFC 3526 prime. Documentation pass across README (added "Why vs alternatives" comparison + 30-second pitch), SECURITY, and WHY for the hybrid SMP. `termux_install.sh` rewritten Rust-only. No wire change.
- **v10.9.1** SMP session timeout raised to 45 min (from 10) for the hybrid-PQ wire overhead over I2P. I2P transport tuned against irc.postman.i2p: fragment size 450→380 B (postman truncated the DAKE1 tail), send pacing changed to a 2-fragment / 6-second batch after per-fragment delays all triggered Excess Flood. Per-panel scroll fix (`_scroll_history` was global, mixing channels). IRCv3 P2P typing notifications. Measured: DAKE+SMP ~15–16 min over I2P, <6 min over TLS.
- **v10.9.0** **Hybrid post-quantum SMP.** The classical four-step Schnorr ZKP over the 3072-bit group is wrapped in an ML-KEM-1024 + ML-DSA-87 binding layer: SMP1 carries the KEM encapsulation key and an ML-DSA-87 public key, SMP2 derives `pq_binding_key` from the KEM shared secret and signs the wire body with ML-DSA-87, SMP3/4 verify-then-sign. Forging "verified" now requires breaking the discrete log, ML-KEM-1024, and ML-DSA-87 simultaneously. Wire-versioned 0x01/0x02, no silent downgrade. A KEM-key-mixing bug (initiator derived the secret scalar without the KEM key, responder with it → false-negative SMP) was found in live two-session testing and fixed by removing the KEM key from secret derivation entirely. 15 new SMP tests, 30+ total.
- **v10.7.6** Phase 5.4. SMP modular exponentiation made constant-time: `modpow` migrated from `num-bigint` (variable-time) to `crypto-bigint` `DynResidue<48>` (Montgomery-form, constant-time in the exponent). Closes the timing side-channel on the secret SMP exponents (blinding scalars, the SMP secret, ZKP randomisers) — the last open security-hardening item on this roadmap. The 3072-bit group (OTRv4 §5.3) is unchanged, so the wire format and spec compliance are identical; only the exponentiation implementation changed. `crypto-bigint` promoted from transitive to direct dep (no new compile). 6 SMP unit tests added. Verified live over I2P with peer QuartzRoot. Fixed a latent mislabel found during the work: `SMP_PRIME_BYTES` was `256` but the prime is 3072-bit (384 bytes) — corrected (the old `num-bigint` path was unaffected because `fixed_bytes` never truncated).
- **v10.7.5** ClientProfile validity reduced from 365 days to 14 days, matching the OTRv4 spec §4.1 recommendation and `otr4j`'s default.  The previous 1-year value was incoherent with the ephemeral-identity design.  Implemented as a class-level `VALIDITY_SECONDS` constant so the two assignment sites can't drift again.
- **v10.7.4** Phase 5.3k + 5.3i-D.  All C extensions retired.  `otr4_ed448_ct` import deleted from `otrv4+.py` (the import was a defensive ground-truth; a grep for `_ed448_ct.` member access was empty — it was never called).  `otr4_crypto_ext.c`, `otr4_ed448_ct.c`, `otr4_mldsa_ext.c`, and `setup_otr4.py` removed via `git rm`.  Seven test files in `tests/` migrated onto `otrv4_core`; the C-extension smoke test `test_otr.py` deleted.  Concurrent fix in `aead.rs`: deprecated `aes-gcm 0.10` `GenericArray::from_slice` helper replaced by `Aes256Gcm::new_from_slice` (KeyInit) and `Nonce::from(*&[u8;12])`.  Cargo build is back to **0 warnings**, **20 tests passing**.  OTRv4+ is now Rust-core-only — the architectural finish line.
- **v10.7.3** Phase 5.3i-C.  `MLKEM1024BraceKEM` migrated from `_ossl.mlkem1024_*` to Rust `pqcrypto-mlkem` via a new `src/mlkem.rs` PyO3 module.  Three new Rust unit tests for byte sizes, roundtrip, and wrong-key rejection.  After this commit `otr4_crypto_ext` had no remaining callers.
- **v10.7.2** Phase 5.3i-B.  `_ossl.cleanse()` replaced with a module-level `_secure_wipe(bytearray)` using `ctypes.memset`.  Eight cleanse sites repointed; two redundant ones removed where Rust already zeroizes.
- **v10.7.1** Phase 5.3i-A.  Four dead bignum wrappers deleted (`_ct_mod_exp`, `_ct_mod_inv`, `_ct_rand_range`, `SHA3_512.hash_to_int`).  `disable_core_dumps` moved to Python `resource.setrlimit(RLIMIT_CORE, (0, 0))`.
- **v10.7** Phase 5.3h-D complete — the Python `cryptography` library is fully removed from the codebase. Stages 1 and 2 (v10.6.20, v10.6.21) moved Ed448 verification and the X448 ratchet DH into Rust. v10.7 (stage 3) deleted the dead pure-Python `OTRv4DAKE` fallback class (863 lines) and the unreachable `_use_rust` / `_py_fallback` machinery, rescued `_safe_b64decode` to module scope, removed the four remaining `serialization.Raw` byte-conversion sites, deleted the legacy `ed448`/`x448` `isinstance` branches from `ClientProfile`, and removed the `from cryptography...` import entirely. 883 lines net removed. No OpenSSL-backed Python crypto remains in any code path.
- **v10.6.21** Phase 5.3h-D stage 2. The double ratchet's X448 Diffie-Hellman moved from `cryptography.x448` to the Rust `X448KeyHandle` (`generate_x448_keypair`, `handle.dh`). No new Rust crypto — the handle already existed. The `x448` crate clamps the scalar per RFC 7748 and rejects low-order points, matching OpenSSL byte-for-byte. RFC 7748 §5.2 known-answer vector added to `key_handles.rs` as the build-time desync guard. Verified live across 5+ DH-ratchet epochs.
- **v10.6.20** Phase 5.3h-D stage 1. `ClientProfile.decode()` Ed448 signature verification moved from `cryptography.Ed448PublicKey.verify` to the Rust `verify_ed448_sig` function (`VerifyingKey::verify_raw`, the exact counterpart of `Ed448KeyHandle::sign`'s `sign_raw`). Three Rust unit tests including a sign-then-verify roundtrip.
- **v10.6.19** Phase 5.3h, parts A2 + B + C. Three live AES-256-GCM call sites (in `SMPAutoRespondStorage`, `SecureKeyStorage`, and `_secure_file_destroy` itself) swapped from `cryptography.AESGCM` to `otrv4_core.aes256gcm_{encrypt,decrypt}` via the new `Rust/src/aead.rs` PyO3 module backed by the `aes-gcm` 0.10 crate. Six `Ed448PublicKey` wrap sites replaced with raw bytes. Top-of-file `cryptography` imports dropped `AESGCM` and `hashes`. Startup migration added to securely destroy legacy `~/.otrv4_vault` and `~/.otrv4_smp_secrets.json` orphans.
- **v10.6.18** Phase 5.3j. `otr4_mldsa_ext` C extension retired. ML-DSA-87 keygen, sign, and verify now backed by `pqcrypto-mldsa 0.1.2` via Rust PyO3 bindings in `src/mldsa.rs`. Wire format byte-identical (FIPS 204 ML-DSA-87). Phase 5.3g answered: **ephemeral identity is the design choice** (see below); no persistent vault.
- **v10.6.17** Phase 5.3f-narrow. Removed Python boot-time cross-verify helpers. RFC 8032 Ed448 test vectors moved to Rust `src/test_vectors.rs` with a `#[cfg(test)]` harness; `cargo test` is the release gate for Ed448 correctness.
- **v10.6.16** ML-KEM migration. `pqcrypto-kyber 0.8` (round-3 Kyber) replaced by `pqcrypto-mlkem 0.1.1` (FIPS 203). Drop-in API; wire-incompatible with v10.6.15. Build forces `default-features = false, features = ["std"]` to avoid avx2/neon SIGILL on Termux/aarch64.
- **v10.6.15** SMP race fix. When both peers run `/smp start` near-simultaneously, the side with the higher fingerprint yields to responder role. Also restored `signing` + `pkcs8` features on `ed448-goldilocks-plus` that had been silently dropped.
- **v10.6.14** `lazy_static 1.5` (unmaintained per RustSec) replaced by `std::sync::LazyLock` (stable Rust 1.80+).
- **v10.6.13** SMP regression fix from v10.6.12. Seven Python sites still used the legacy `.public_key().public_bytes()` chain; all converted to the Rust handle's `.public_bytes()` method.
- **v10.6.12** Phase 5.3e. Long-term identity keys generated inside Rust. `Ed448KeyHandle` and `X448KeyHandle` PyO3 classes own `SecretBytes<N>` and expose only public bytes and key-specific operations.
- **v10.6.11** Phase 5.4. Rust-only crypto, no fallback paths. Import-time fail-fast if the Rust core is missing or stale.
- **v10.6.9** Phase 5.3c. DAKE3 Schnorr ring signature in pure Rust (`src/ring_sig.rs`).
- **v10.6.8** Phase 5.3b. Removed dead-code disk persistence of private bytes.
- **v10.6.3** Phase 4. DAKE session keys never cross the Python heap. Audit closed 11/11.

## Drop the cryptography library and C extensions from runtime

What was previously labelled "Phase 5.3f" turned out to be larger than a single commit. The honest split into named sub-phases, with the cryptography-library half now complete:

### Phase 5.3f-narrow — boot helpers + RFC 8032 vectors

**Shipped in v10.6.17.** The two Python boot helpers and their four call sites were removed. Rust `src/test_vectors.rs` is the Ed448 release-time gate.

### Phase 5.3h — replace runtime cryptography library uses

**Complete as of v10.7.** The phase was larger than a single commit and was split into sub-phases:

#### Phase 5.3h, parts A2 + B + C — shipped in v10.6.19

- **Part A2 (legacy file cleanup).** Startup migration overwriting and removing `~/.otrv4_vault`, `~/.otrv4_smp_secrets.json`, and `~/.otrv4_keys/` orphans via `_secure_file_destroy` (one-pass random overwrite, fsync, unlink — not a flash-sanitisation guarantee).
- **Part B (AES-GCM swap).** Three live `AESGCM(key)` call sites swapped to `otrv4_core.aes256gcm_{encrypt,decrypt}` via `Rust/src/aead.rs` (`aes-gcm` 0.10 crate). Wire format identical.
- **Part C (Ed448PublicKey wrap removal).** Six `Ed448PublicKey.from_public_bytes` call sites replaced with raw bytes.

#### Phase 5.3h-D — shipped across v10.6.20, v10.6.21, v10.7

Staged so each piece could be live-tested in isolation before the next began:

1. **Stage 1 (v10.6.20).** `ClientProfile.decode()` Ed448 signature verification moved from `cryptography.Ed448PublicKey.verify` to the Rust `verify_ed448_sig` PyO3 function. The `ed448-goldilocks-plus` `VerifyingKey::verify_raw` is the exact counterpart of the `sign_raw` used by `Ed448KeyHandle::sign`.
2. **Stage 2 (v10.6.21).** The double ratchet's X448 DH moved from `cryptography.x448` to the Rust `X448KeyHandle`. No new Rust crypto — `generate_x448_keypair` and `X448KeyHandle.dh` already existed. RFC 7748 §5.2 known-answer vector added as the build-time desync guard.
3. **Stage 3 (v10.7).** Deleted the dead pure-Python `OTRv4DAKE` fallback class (863 lines). It was already uninstantiable: `RustDAKEAdapter` raised rather than constructing it, and the Rust ratchet and Rust SMP have been mandatory since v10.6.11, so a build without the Rust core could never complete a session regardless. Stripped the unreachable `_use_rust` / `_py_fallback` machinery, rescued `_safe_b64decode` to module scope, removed the four `serialization.Raw` byte-conversion sites, deleted the legacy `ed448`/`x448` `isinstance` branches from `ClientProfile`, and removed the `from cryptography...` import. The Python cryptography library is gone.

### Phase 5.3i — replace `otr4_crypto_ext` (`_ossl`) uses

**Shipped across v10.7.1 → v10.7.4.**  The original plan estimated this as the largest remaining sub-phase, "200-300 lines plus a constant-time bignum decision, two to three sessions."  It turned out smaller: much of the C extension's bignum surface had already become dead code when the Rust SMP took over (the SMP modular arithmetic moved entirely into `num-bigint` inside `src/smp.rs`).  The remaining concern — that `num-bigint`'s `modpow` is not constant-time — was addressed separately in **Phase 5.4 (v10.7.6)**, which moved the secret-exponent `modpow` calls onto `crypto-bigint` `DynResidue`.  Sub-phases as shipped:

1. **v10.7.1 (5.3i-A)** — four dead bignum wrappers (`_ct_mod_exp`, `_ct_mod_inv`, `_ct_rand_range`, `SHA3_512.hash_to_int`) deleted.  `disable_core_dumps` moved to Python `resource.setrlimit(RLIMIT_CORE, (0, 0))`.  Python-only change; no Rust rebuild.
2. **v10.7.2 (5.3i-B)** — `_ossl.cleanse(buf)` replaced with a module-level `_secure_wipe(bytearray)` using `ctypes.memset` (dead-store-resistant, no DLL surface, no third-party dependency).  Eight cleanse sites repointed; two redundant ones deleted where Rust already wiped.
3. **v10.7.3 (5.3i-C)** — `MLKEM1024BraceKEM` migrated from `_ossl.mlkem1024_*` to Rust `pqcrypto-mlkem` via a new `src/mlkem.rs` PyO3 module exposing `mlkem1024_keygen` / `_encaps` / `_decaps`.  The pqcrypto `(SharedSecret, Ciphertext)` tuple is inverted to `(ct, ss)` in the Rust wrapper to match the C-extension contract exactly.  After this commit `otr4_crypto_ext` had **no remaining callers anywhere in the codebase** — it was loaded but never invoked.
4. **v10.7.4 (5.3i-D)** — `aead.rs` migrated off the deprecated `aes-gcm 0.10` `GenericArray::from_slice` helper to `Aes256Gcm::new_from_slice` (KeyInit trait) and `Nonce::from(*&[u8;12])` for the nonce.  Restored the zero-warning Rust build that v10.6.18 had originally achieved.
5. **`_ossl.ring_sign` / `_ossl.ring_verify`** — flagged in the original 5.3i plan as "genuinely unused, remove when next touched."  These were eliminated by simple file deletion in 5.3k, not by any code change — once nothing imported the C extension, the entry points were just dead bytes on disk.

### Phase 5.3j — replace `otr4_mldsa_ext` (`_mldsa`) uses

**Shipped in v10.6.18.**  ML-DSA-87 keygen, sign, and verify run through `pqcrypto-mldsa 0.1.2` via Rust PyO3 bindings in `src/mldsa.rs`.  `otr4_mldsa_ext.so` is no longer required for the build.

### Phase 5.3k — delete the C extensions

**Shipped in v10.7.4.**  Once 5.3i-C made `otr4_crypto_ext` callerless, 5.3k was pure deletion.  Steps as executed:

- `otr4_ed448_ct` was imported by `otrv4+.py` but a grep for `_ed448_ct.` (member access) was empty — it was a defensive ground-truth import with no live calls.  Both the import block and the `ED448_CT_AVAILABLE` flag were removed.
- The `.c`, `.h`, and `.so` files for `otr4_crypto_ext`, `otr4_ed448_ct`, and the long-dead `otr4_mldsa_ext` (retired at v10.6.18 but never deleted) were removed via `git rm`.
- `setup_otr4.py` was removed.
- Seven test files in `tests/` that imported `otr4_crypto_ext` were migrated to `otrv4_core` via a one-shot script.  `test_attacks.py`, which used `cleanse`, got a small `_OsslShim` providing the Rust ML-KEM functions plus a `ctypes.memset` cleanse.  `test_otr.py` (a smoke test for the C extensions' surface) was deleted as obsolete.
- All eight documentation files (`README`, `SECURITY`, `ROADMAP`, `CHANGELOG`, `FEATURES`, `DEVELOPMENT`, `MIGRATION`, `CONTRIBUTING`, and the two `prebuilt/` READMEs) were updated to reflect the Rust-core-only state.

### Architectural consequence

After 5.3i + 5.3k, the **chat** path has a single cryptographic implementation surface — the Rust `otrv4_core` PyO3 module.  No second crypto backend, no compile-time conditionals selecting between paths, no "Rust verified against C" comparison checks at boot.  The earlier multi-backend complexity that the audit had to reason about is gone from messaging.

> **Status note (v10.12.0, updated 2026-12-18).** The entries above are
> accurate as history and were accurate for the whole project when written. From
> v10.11.0 to v10.13.2 they were not: the voice subsystem reintroduced the Python
> `cryptography` library for the media AES-256-GCM, the HKDF-SHA512 voice key
> schedule and the voice X448, so "no OpenSSL-backed Python crypto in any code
> path" held for chat and not for voice. v10.13.2 closed that (*Voice:
> consolidate onto the Rust core*, below), and it holds for the whole project
> again.

## Phase 5.3g — ephemeral identity by design (DECIDED at v10.6.18, SPLIT PER PROTOCOL at v10.12.0)

> **Amended, not reversed (v10.12.0).** The decision below was made when OTRv4+
> was an IRC client. It still stands for IRC and is unchanged there. It does
> **not** hold for XMPP, and holding it there was actively harmful:
>
> A JID is a durable name. An identity that changed under it every launch made
> a changed fingerprint meaningless, so TOFU could not work — and because the
> two protocols shared `~/.otrv4plus/trust.json`, `add_trust` raised
> `FingerprintMismatchError` on the second session with any peer, printing
> "This may indicate a MITM attack" as normal behaviour. A warning shown on
> every reconnect is a warning that will be ignored when it is real.
>
> So the two protocols now differ, deliberately:
>
> | | identity | trust |
> |---|---|---|
> | **IRC** | fresh Ed448 every run | in-memory for the session, nothing on disk |
> | **XMPP** | persistent, sealed Ed448 | pinned fingerprints under `~/.otrv4plus/xmpp/` |
>
> The rationale below is why IRC keeps ephemeral identity. Read points 1 and 4
> as the IRC case: an IRC nick is not a durable name, and pinning a fingerprint
> to one pins it to nothing.

OTRv4+ keeps **ephemeral identities** for IRC by design. Fingerprints regenerate at every launch; there is no on-disk identity vault for that protocol.

Rationale:

- **Threat model fits ephemeral.** OTRv4+ runs over I2P for an IRC channel; the assumption is short-lived sessions, not long-term identity binding.
- **No on-disk attack surface.** A persistent vault would create a high-value target for offline brute-force.
- **No passphrase to forget.** Termux has no OS keyring; a vault would require user passphrase prompts at every launch.
- **Aligns with privacy-oriented messaging norms.** Tor Browser, Cwtch (default), and Briar (before user opt-in) all keep identities short-lived.

SMP trust binding is meaningful within a session. Across sessions, peers must re-verify on each connection. This is correct behaviour for the project's design intent, not a limitation.

**How XMPP persistence was implemented (v10.12.0).** Not through
`from_seed_bytes()`, which would have put the seed on the Python heap and cost
the property that makes the Rust core worth having. It reuses the Android B1
mechanism instead: `Rust/src/identity.rs` seals and unseals inside Rust, so only
ciphertext crosses into Python and no `get_seed()` accessor exists or may be
added. `otrv4plus_identity.py` supplies the Termux-side wiring and the
data-encryption key. **The at-rest protection is filesystem permissions**, not a
passphrase — see SECURITY.md caveat 5b for exactly what that does and does not
defend against.

## Other planned work

### Next minor release (logged 2026-12-02)

Deferred by the owner after the rc.217 review. None of these is done yet;
the Opus fuzz target's harness runs nightly (below).

- **Publish MAC keys during a long incoming file.** A file of more than
  about 62.5 MiB received without a reply wipes the oldest unpublished MAC
  keys, so End chat & publish keys does not cover those messages (SPEC §5.8;
  docs/SECURITY_ISSUES.md L1; asserted by
  `ratchet::l1_retirement::residual_past_max_retired_unanswered_the_oldest_key_is_never_published`).
  Proposed: the receiver sends an empty data message (the OTRv4 heartbeat)
  every 50 chunks, each publishing 50 keys; no wire change. Deferred
  because it adds outgoing messages, with their own edge cases.
- **Run the Opus decoder in an isolated process (higher priority than the
  fuzz target below).** libopus is C and decodes call audio inside the app's
  main process, next to the Rust core and the keys; received PDFs and
  pictures are already decoded in `isolatedProcess` services
  (android/app/src/main/AndroidManifest.xml, `PdfRenderService`,
  `ImageDecodeService`), Opus is not. The threat model is a verified peer or
  a compromised device, not a remote attacker: a voice frame is
  authenticated before it is decoded, so only the contact, or whoever
  controls the contact's device, can send the decoder bytes
  (docs/SECURITY_AUDIT_2026-11-29.md:300). A device change (the call path's
  audio), so its own cycle.
- **Opus decoder fuzz target (`fuzz/opus_decode`), nightly CI, corpus
  cached, crashes open issues.** Harness and wiring added 2026-12-02
  (fuzz/README.md, .github/workflows/fuzz-opus.yml). It has run nightly
  since the workflow reached `main`: five runs, 2026-12-14 to 2026-12-18,
  none of which found a crash. Nothing is claimed for libopus until it has
  run for weeks.
- **Drop `mldsa87_verify`, the last ML-DSA-87 Python export (a device
  change, so its own cycle).** Checked 2026-12-02: it is the only ML-DSA
  name in a release build (`Rust/src/lib.rs:120`), and nothing calls it
  since protocol v3; SMP and groups use ML-DSA-87 inside Rust. But the
  startup self-check requires it (`client/otrv4+.py:197`) and so does the
  diagnostics report, whose symbol count a device shows
  (`android_bridge/diagnostics.py:125-136`), so removing it changes what a
  device runs and shows. `mldsa87_keygen` and `mldsa87_sign` are already
  test-build only (`raw-key-test-api`); the hostile-input harness uses
  them against `mldsa87_verify` (`tests/hostile_core.py:228-231`) and goes
  with it. The core's Python API changes, so the core version goes up.
  `tests/test_release_guard.py` lists the ML-DSA names each build may
  export, so the removal is recorded there too.

### Group calls: found in the device test of 2026-12-13

The first is built, was tried on devices on 2026-12-16 and has been on
`main` since that day; the second is proposed, not built. Both change what a device does in a call.

- **The 2-minute key change can cost every member several seconds of
  audio.** Each device moves to the new epoch's keys when the commit
  reaches it through the room, and over I2P that happens seconds apart;
  the previous epoch's keys were kept only `GRACE_SECONDS` (2 s,
  android_bridge/group_call.py). In a three-way call (two phones and the
  desktop) all three refused 150–340 frames (`rx_bad`) for about 10 s at
  the first change, and the desktop's watchdog took the gap for a dead
  path and rebuilt its media session, which cost a few seconds more.
  **Built (2026-12-13, owner's approval; the interval stays 120 s):** a
  routine change -- the same members, each changed key its owner's own
  update -- is received at once, sent under 15 s later, and its old keys
  kept 45 s; a change that adds, removes or replaces a member stays
  strict (new keys at once, old ones kept 2 s). The watchdog restarts its
  silence clock when the call's keys change, rather than counting refused
  frames as heard: a frame that does not open proves nothing, and anyone
  can send one (docs/MLS_SECURITY_HARDENING.md §5,
  tests/test_group_call_gapless_rekey.py). **Tried on devices on
  2026-12-16:** in a call of 6 min 45 s between the same three (three
  key changes) the devices refused 1, 12 and 17 frames in all, against
  372, 178 and 181 on 2026-12-13, with no `receive_stalled` and no
  rebuild at a key change.
- **The desktop's fallback microphone.** When the echo-cancelled source
  gives only silence, the desktop listens to the plain microphone
  (b4394464). On the owner's desktop the default source reported muted
  while the canceller carried the voice, so in a failure like the one of
  2026-12-12 the fallback would have found no microphone to move to.
  Proposed: prefer the source that feeds the canceller (the one in use)
  over the default.

### Group calls: found in the device test of 2026-12-16

The phones on 6b2bbf3, the desktop on 7c9ddeb; two calls. Each item says
whether it is built; a built one is in rc.218 (on `main` since 2026-12-18),
and none has been seen working on devices yet (the evening test, below). Each changes what a device does in a call, except the
report's key-change lines and the last, which is the desktop's sign-in.

- **Two members who cannot hear each other are not repaired.** For the
  first 100 s of the second call the Pixel heard none of the desktop's
  frames, and the desktop heard about a fifth of the Pixel's, then none.
  Both heard the other phone, and the other phone heard both, well. The
  line reports showed it from the first report on both sides, but
  `GroupCallBridge.line_due` acts only when everyone hears us poorly, or
  we hear everyone poorly, so nobody rebuilt. The repair came at
  16:19:40, when the Pixel's link to the other phone dipped as well
  (`line_poor` with `poor=2`). Within 30 s the Pixel and the desktop heard
  each other at 96-100%. The rebuild cost the other phone part of the
  Pixel's audio for about 20 s (79%, then 47%), so only one side of a
  pair should rebuild. **Built on `dev` (2026-12-16):** a participant whose
  line is poor both ways for `LINE_POOR_WINDOWS` reports, while they still
  report, is a broken pair path (`GroupCallBridge.line_due`, "poor_pair").
  The side whose identity sorts first rebuilds; the other rebuilds after
  `LINE_HOLD_WINDOWS` if the pair is still poor (its view of the first
  side's line starts again when the first side's new destination comes).
  Both are within the same rebuild budget as before. A pair poor one way
  only is left as before.
- **A member whose app stops mid-call is never taken out of it.** The
  desktop app stopped about 80 s into the first call (the reports cannot
  say whether it was closed or crashed) and sent no "leave". The Pixel hung
  up. The other phone stayed in the call with the desktop listed in it,
  microphone on and sending, for another 4.5 minutes. In that time it heard
  nothing and probed the room every 30 s (`call_probe`). The call ended only
  when that phone's own connection dropped and `RECONNECT_GRACE` ran out.
  Had its connection held, the call would have stayed up until hung up.
  **Built on `dev` (2026-12-16):** a participant `lost` (neither audio nor
  a line report for `LINE_STALE`) for `RECONNECT_GRACE` more is taken out
  of the call, as one who said "leave" (`GroupCalls._gone`); when nobody
  is left the call ends `ALL_LEFT_SECONDS` later. Their "join", or the
  "here" they send when they hear nobody, admits them again. Not while
  our own connection is down, nor until `RECONNECT_GRACE` after it is
  back. A client that sends no line reports is never `lost`, so it is
  treated as before.
- **A very late frame restarts its sender's playout.** `Playout.push`
  (client/otrv4plus_groupcall.py) takes a frame more than
  `RESTART_FRAMES` (100, 6 s) behind the newest from its sender as the
  sender's stream starting over: the sender's buffer and decoder are
  dropped and the stale frame is played. Over I2P a stalled tunnel can
  deliver frames that late after newer ones. That happened 8 times on the
  Android 15 phone, during two short stalls in the second call, and 2 times
  on the Pixel. No sender's numbering restarted: nobody rejoined, and a
  rebuild keeps the numbering. Proposed: start a sender afresh only when
  the frame's number is near the start of a stream, or when nothing near
  the old position has arrived for a second or two. Otherwise the frame
  goes to the jitter buffer, which drops it as late.
- **The reports do not show key changes.** Nothing is recorded when the
  call's keys change, or when our frames move to the new keys. So a test
  can show that a key change cost nothing, but not that it happened.
  **Built on `dev` (2026-12-16):** one line per change,
  `call_keys_changed` (routine or strict, and the call's count of changes),
  and one when our frames move to the new keys, `call_sending_moved` (on
  time, for a joiner, or for the next change). No epoch number, no key.
- **"Your microphone is sending silence" while a member is only quiet.**
  The warning came up once on each of the three devices in the second
  call, and each time the microphone gave sound again a few seconds
  later, with nothing done. It also came up in the tests of 2026-12-12
  and 2026-12-13. Apart from the desktop on 2026-12-12, whose echo
  canceller really did give 154 s of silence, each of those silences
  ended by itself as well. With echo
  cancellation and noise suppression a quiet room comes out as near-zero
  samples, so 5 s of silence (`MIC_SILENT_WARN`) cannot tell quiet from
  muted. Proposed: warn when the microphone has given no sound since the
  call began, or after a longer stretch.
- **The desktop does not retry a sign-in that failed after it started.**
  The desktop's first sign-in after starting failed at 15:57:42 (the
  server's I2P address was unreachable, as it was for the phones soon
  after). It was tried again only at 16:13:38, by hand. The automatic
  reconnect is armed only by a successful sign-in, because it holds the
  password (android_bridge/reconnect.py, the owner's terms of
  2026-12-11). Proposed, for the owner to decide: arm it also after a
  first sign-in that failed for a network reason, before any password was
  checked, under the same bound.

### Group calls: the evening test of 2026-12-16

All three on 44d71ed, which has the three items built above; one
three-way call of 1 min 40 s, rung from the desktop. Each item says
whether it is built; a built one is in rc.218 (on `main` since 2026-12-18)
and has not been tried on devices yet. Each changes what a device does in a call, except the
report lines.

- **One bad line was rebuilt from both ends.** From the start the desktop
  heard about a fifth of the Android 15 phone's frames, and the Android 15
  phone none of the desktop's. The phones heard each other, and the
  desktop the Pixel, at about 70% or better. The desktop rebuilt at
  19:06:50 and the Android 15 phone at 19:06:53, both `line_poor` with
  `why=not_heard` and `poor=1`. The Pixel had joined about 10 s before,
  and no report of its counted yet: its first covered a window that began
  before the others had placed it (`GroupCalls._take_line`). So each
  end's only reporter was the other end. The pair rule (`poor_pair`) never came into it. By
  19:07:17 the desktop heard both phones at 96% or better, and by 19:07:27
  both phones heard all of it. **Built on `dev` (2026-12-16):** in a call
  with two or more others who report, or whose first report may still
  come (`line_state` "awaited"), `not_heard` needs at least two
  reporters (`GroupCallBridge.line_due`). One reporter who hears us
  poorly, while we hear them poorly, is a broken pair, and only one end
  rebuilds first.
- **A rebuild broke a line that was fine.** Before the Android 15 phone
  rebuilt, the phones heard each other at 69% or better. After it, each
  heard 0-1% of the other in every window, though the Pixel had the new
  destination by 19:07:01 (its view of both members who moved had started
  again by then). The desktop, which had rebuilt too, heard the new
  destination at 62% and then 96%. The Pixel's audio began reaching the
  other phone again 33 s after the rebuild, a second or two before the
  Pixel hung up: the other phone's jitter buffer then counted 566 missing
  frames, 34 s of the Pixel's audio. The reports cannot say why. The
  likeliest cause is that the two phones had to find each other afresh on
  I2P (a new destination is looked up in the network database, and so is
  ours from a new one), and from the Pixel that took about 30 s. A rebuild
  closes the old session as soon as the new one is up
  (`GroupCallMedia.reopen`), so every line of the member who rebuilt
  starts again, not only the bad one. **Built on `dev` (2026-12-16):** the
  old session is kept `KEEP_OLD_SECONDS` (45 s) after a rebuild, still
  receiving, and each datagram is sent on it too (`GroupCallMedia._keep`);
  a member that gets our new destination sends to both of ours for as long
  (`GroupCalls.send_audio`), only while we are in the call, and not when it
  learns of the move while away or just back (`GroupCalls._place`). The same
  sealed packet goes both ways. A copy that arrives both ways is played
  once and counted (`rx_dup`) before it reaches the replay window, which
  stays the check; `rx_kept` and `tx_kept` count what the kept session
  carried. It costs twice the traffic to and from that member for 45 s;
  no message changes.
- **The report could not show the move, or a held repair.** That the Pixel
  had the other phone's new destination could be read only from its line
  view starting again, and a repair held back by the rebuild limit (2 in
  any 5 minutes, 60 s apart) leaves no line at all. **Built on `dev`
  (2026-12-16):** `participant_moved` when a member's destination changes
  (the member as an alias, and whether the old destination is kept; never
  a destination: `GroupCalls._place`), and `line_poor_held` once when a
  repair is due but held back, `receive_stalled_held` for the silence
  rules (why, and the seconds until one is allowed, `wait_s`:
  `GroupCallBridge._watch`).
- **Not exercised.** The call was shorter than the 2-minute key change, so
  the report has no `call_keys_changed`. Everyone hung up, so nobody was
  taken out for vanishing. The desktop's call ended `alone` 5 s after the
  last phone left, as it should.
- **Also seen.** "Your microphone is sending silence" came up on the
  Android 15 phone 14 s into the call, and was a false alarm again
  (above). The Pixel's first try to create its account failed: six waits
  for its new I2P router (`router_too_new`), then the server's address
  unreachable. The second, 6 s later, worked; signing in then took 1:17,
  66 s of it the first stream to the server. The desktop's admin account
  was handed 143 notices from the server, 138 of them within 5 s of
  signing in, each 115-116 characters (the report keeps only the length):
  for the owner to look at on the server. The desktop held verified keys
  for three members besides itself, with two phones in the test, so an
  older account is still in the group. A group of more than five members
  cannot have a call (`GroupCalls.too_large`), so test accounts no longer
  used should come out of it.

### Better trust UX

`/trust` currently asks `y` or `n` after fingerprint display. Trust decisions do not persist across launches (consistent with the ephemeral-identity choice in 5.3g).

### Group messaging

Out of OTRv4 scope. OMEMO or MLS would be a separate project.

### Native Android APK

**Runs on a handset; not yet a finished chat client.** A Gradle project, a
Chaquopy configuration, a typed Kotlin↔Python bridge and a Kotlin application
security layer exist under `android/` and `android_bridge/`, and the storage and
architecture questions have been audited (`ANDROID_ARCHITECTURE_AUDIT.md`,
`ANDROID_STORAGE_AUDIT.md`, `ANDROID_PHASE2_REPORT.md`,
`ANDROID_CHAT_ARCHITECTURE.md`).

Since v10.30.0 a **debug APK assembles** on GitHub-hosted runners
(`.github/workflows/android.yml`), because `dl.google.com` is 403 from the
development environment. It contains the Rust core cross-compiled for arm64-v8a
and x86_64, and CI asserts that rather than assuming it.

**What has now been verified on a real device**, which the previous wording
("no device or emulator has ever launched this APK") no longer describes:

- the APK installs and launches;
- Chaquopy starts CPython and the Rust core loads and initialises;
- the SAM probe, the I2P tunnel, the XMPP connection and SASL authentication
  complete against the live server;
- a message sent from a Termux peer **arrived at the handset over I2P** — it
  was mishandled once there, but the transport carried it.

**What is still NOT verified on a device**: plaintext messaging in both
directions (the code for it landed after the last device run), roster and
presence, background survival, reconnect, and OTR end to end. The fixes for the
first of those are recent and their device gate is open —
`ANDROID_MESSAGING_DEVICE_TEST.md` is the procedure.

What does not exist is a signed release APK, an in-APK I2P router, or any voice
testing inside the APK — voice is verified under Termux, which is a different
process model. **Do not read "voice works" as "voice works in the APK"**, and do
not read "the runtime starts" as "the app is ready". Android is a development
client until the acceptance criteria in `ANDROID_CHAT_ARCHITECTURE.md` §7 are
met on a handset; Termux remains the reference implementation.

### Tor onion service transport

**Control plane done, live-unverified; voice deliberately excluded.** The XMPP
control plane routes over Tor SOCKS5, fail-closed and with no DNS leak, and IRC
has had Tor support for longer. Neither has been verified on a live `.onion`
service, so the status is "implemented, unverified" rather than "works".

Voice over Tor is **not** planned. There is no Tor UDP transport, and carrying
constant-rate media over TCP would trade the property the datagram transport
exists to provide. I2P remains the only transport that carries voice.

### Voice: consolidate onto the Rust core — **DONE (v10.13.2)**

*This entry described the state before v10.13.2 and was left standing for
sixteen releases after the work landed. Corrected 2026-09-10.*

`otrv4plus_voice.py` no longer imports the Python `cryptography` library at
all. The media AES-256-GCM, the HKDF-SHA512 key schedule and the voice X448 are
Rust-owned via `PyVoiceCipher`, `PyVoiceKex` and `PyVoiceRoot` (`Rust/src/voice.rs`,
registered in `lib.rs`). There is **no Python fallback** and that is deliberate
— `_require_rust_voice()` raises with rebuild instructions rather than
reverting to the implementation this replaced. The epoch root is derived inside
Rust by `RustVoiceRoot.from_initial_agreement` and never becomes a Python
object.

The project now has one cryptographic surface for chat **and** voice. The
v10.12.0 status note further up this file, which says the voice subsystem
reintroduced Python crypto, is history rather than current state.

### Voice: classify authentication failures — **DONE (v10.13.1)**

*Also left standing after the work landed. Corrected 2026-09-10.*

`auth_fail` is now an authentication failure and nothing else. "No live key for
epoch N", a retired epoch and an unparseable frame are counted separately as
`rej_no_key`, `rej_retired` and `rej_malformed` (`MEDIA_STAT_KEYS`,
`FrameError.STAT_FOR_REASON`), so the attack signal is no longer hidden inside
the ordinary consequence of a rekey in flight. As of v10.29.0 a non-zero
`auth_fail` or `replay` is reported at hangup at normal volume rather than only
under `--voice-debug`.

### Voice: latency

Median mouth-to-ear on the I2P path is about 917 ms. G.114's 400 ms
"acceptable" bound is a terrestrial-telephony number and the colour bands no
longer use it (v10.28.1); the delay itself is still the thing to reduce. Opus is not the bottleneck (`OPUS_AUDIT.md`). The
playout path shows a p50 of about 93 ms during degraded periods, which is worth
understanding before anything else is tuned. **Reducing the I2P hop count is not
an option** — the 3-hop configuration is the reason the project exists.

### Formal review

The chat crypto path is now small enough to be reviewable: ~3500 lines of Rust across `dake.rs`, `ratchet.rs`, `smp.rs`, `smp_vault.rs`, `ring_sig.rs`, `key_handles.rs`, `mldsa.rs`, `mlkem.rs`, `aead.rs`, `secure_mem.rs`, `kdf.rs`. The Python `cryptography` library was removed from that path at v10.7 and all C extensions at v10.7.5 (Phase 5.3k). A review scoped to chat should note that the **voice** key schedule and media AEAD live in Python (`otrv4plus_voice.py`) and are not covered by reading the Rust alone. As of v10.7.6 (Phase 5.4) the SMP modular exponentiation is constant-time via `crypto-bigint`, and as of v10.9.0 the SMP is hybrid post-quantum. A formal third-party review would significantly increase confidence. No funding for this; expression of interest welcome.

### Full post-quantum SMP / PQ-PAKE

The hybrid SMP (v10.9.0) wraps the classical Schnorr ZKP rather than replacing it, so the equality proof itself is still classical (susceptible to Shor, though an attacker must also break ML-KEM-1024 and ML-DSA-87). SMP is effectively a PAKE that predates the term; modern PQ-PAKE constructions (lattice-based CPace-style, or the newer PQ-PAKE designs) would be a cleaner foundation than bolting PQC onto the Schnorr proof. Evaluating a PQ-PAKE replacement for the equality test is the most significant open cryptographic item.

### Constant-time SMP ZKP scalar arithmetic

The SMP modular exponentiation is constant-time (v10.7.6), but the surrounding ZKP scalar arithmetic — the `d = r - c*x` response computation — still uses variable-time `num-bigint`. This is a real residual timing side-channel on the secret exponents. It was deliberately not hot-patched because rewriting working ZKP arithmetic into `crypto-bigint` constant-time ops risks a correctness regression; it needs its own test vectors and careful review.

### Seed-only ML-KEM key storage (if persistence is ever added)

ML-KEM private keys are currently held as the full expanded decapsulation key (3168 B) rather than the 64-byte (d,z) seed. This is moot today because the keys are fully ephemeral — fresh per DAKE and per ratchet step, used once, zeroized, never persisted — so the binding attacks that seed-only storage defends against (which concern stored-and-reloaded keys) do not apply. If key persistence is ever added, switch to seed-only storage and re-derive deterministically.

### Post-quantum ClientProfile signing

ClientProfile signatures are Ed448 only. Adding an ML-DSA-87 signature alongside would extend hybrid authentication to the profile itself.

## What is not on the roadmap

- Backward compatibility with older v10.6.x versions. The no-fallbacks posture in v10.6.11 onward means peers must run the same major version. Wire incompatibility is accepted.
- Compatibility with stock OTRv4 implementations. The ML-DSA-87, ML-KEM-1024, and SHAKE-256 transcript additions are deliberate OTRv4+ extensions.
- Mobile push notifications. The IRC client uses persistent TCP, not push.
- File transfer. Out of scope.

## Tracking

Issues for the above are filed on the GitHub repo. Tag conventions: `phase-5.3i`, `cargo-hardening`, `phase-5.3g`. Priority is not strict; whichever has the cleanest scope on a given evening gets done.
