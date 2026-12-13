# Physical test plan: pre-merge handset validation

**Status: NOT RUN.** This is the checklist for the handset session that must
happen before `claude/otrv4plus-android-spec-a3oq4d` can be merged. Nothing
below has been performed on a phone. Every item names what automated work
already covered, so a failure on the handset points at the gap rather than
at the whole feature.

**Equipment.** Two Android phones (A, B) with the APK from the branch's latest
Android CI run; one Termux peer (T) on the same branch; the project's Prosody
server over I2P. Optional: a clearnet TLS XMPP account and Tor (Orbot) for the
voice transport rows.

**Record for every step:** PASS / FAIL / NOT RUN, the time, and on FAIL the
exported diagnostic report (Debug → Export). Screenshots of any Settings
storage figures.

---

## 0. Transport selection and X1 (first, before anything else)

Automated coverage: `tests/test_transport_route.py`,
`tests/test_x1_destination_pinning.py`, `ReconnectPolicyTest`.

1. **Clearnet `yax.im` (no CAPTCHA), then `07f.de`.** Fresh install.
   Another server… → `yax.im`, a new username. First press **Test server**
   (no password needed). **Pass:** "Server test: reached",
   `registration_available`, `Reached: tcp_connected,tls_established,
   xmpp_stream,registration_form`. Then a strong password, **Create
   account**. **Pass:** "Account created", or a named server refusal
   (`conflict`, `not_allowed`, ...) -- never `network`. Debug → trace must
   show `dns_plan srv=found targets=xmpp.yax.im:5222`, `tcp_connected`,
   `tls_established certificate=verified`, `form_received`, `submitted`,
   `accepted`. Then **Log in**: connected. Repeat for `07f.de`: expect
   `dns_plan ... targets=xmpp.07f.de:5222`, and if it wants a CAPTCHA,
   `registration_captcha_required` with "Your password was not sent".
   On FAIL, export the diagnostic report: the `failed_at` line names the
   stage and the OS reason (e.g. `tcp_failure reasons=ENETUNREACH`).
   Try once on Wi-Fi and once on mobile data (IPv6 differs).
1a. **Create account on every app (2026-10-27).** The handset report was
   "The account could not be created (PyException)". With a new username on
   each: Android (Create account), the desktop (Create account), the
   terminal (`otrv4plus_xmpp.py --jid new@server --register`, the password
   typed twice). **Pass:** each creates the account and then signs in, or
   names its failure as a sentence with a code (`conflict`, `network`,
   `identity_unavailable`, ...). "PyException" or any bare class name is a
   FAIL: export the diagnostic report (Debug → Export); its trace has the
   `registration raised` or `identity bind_refused` line with the cause.
1b. **Saved contact keys that will not open (the `hen` report).** On the
   phone that showed "This account's saved contact keys on this device
   would not open": update to the new build, try Create account (or Log in)
   once more and export the diagnostic report (Debug → Export); its
   `trust_unavailable` line names the reason. **Pass:** Create account
   creates the account, the notice "An old account's contact keys were
   found and cleared." shows once (it does not block), and the sign-in
   goes on by itself: no Forget button. Every contact is a first contact
   (compare fingerprints again). Then, separately: **Log in** (not Create
   account) to an account whose saved keys will not open still stops with
   the "would not open" line and the Forget button.
2. **Clearnet failure is named.** A non-existent domain → a DNS/TCP/TLS
   failure sentence, never a router one.
3. **Default I2P server, router running.** "Checking for an I2P router" then
   tunnels; login works. Debug trace: `destination_accepted basis=first use`,
   then `destination_pinned`. Log out, log in again: `basis=pinned`.
4. **I2P without a router.** Fails at "Checking for an I2P router" in
   milliseconds (unchanged).
5. **X1 warning (only if a second destination can be arranged**, e.g. by
   editing the router's address book to point the name elsewhere). **Pass:**
   "Security warning: the server's address changed" with both addresses; no
   automatic retry; "Keep the old address" leaves it refused; "Trust new
   address…" asks again and does not connect by itself.
6. **Onion (optional, Orbot).** Without Orbot: "Checking for Tor" fails with
   `tor_unavailable`, no clearnet attempt. With Orbot: connects.

---

## 1. Wipe & Exit (the 11.28 MB report)

Covered automatically: ordering, crypto destroyed in Rust before teardown,
every Python root and the diagnostics trace cleared, no state recreated after
the wipe (`tests/test_wipe_and_exit.py`, `WipeAndExitTest`). **Not** covered:
what Android's Settings reports afterwards, and flash residue (never claimed).

1. On A: sign in, exchange ≥20 messages with B, verify with SMP, receive two
   files (one image, one PDF), open each once, join a room and a secure
   group, start and end one call.
2. Settings → Apps → OTRv4+ → Storage: record **User data** and **Cache**.
3. Wipe & Exit, confirm. The app must close and leave Recents.
4. Settings → Storage again: record User data and Cache. **Pass:** User data
   at the size of a fresh install (record that figure first on a spare
   install); Cache ≈ 0. **If available** (`adb shell run-as` on a debug build):
   list `files/ cache/ databases/ shared_prefs/ no_backup/ code_cache/`; only
   the system `lib` link may remain.
5. Relaunch: a **new fingerprint** (compare with the one noted in step 1), no
   conversations, no contacts, no received files, no rooms or groups, no
   saved account, not verified with B (B must see a fingerprint change).

## 2. SMP

Covered automatically: SMP after chat adds no message; success; wrong secret;
already verified; cooldown; retry after it; simultaneous start; late and
mid-run abort; three-failure lock (Rust); dual-bridge Android↔Termux engine.

1. A↔B: ≥5 ordinary encrypted messages each way first.
2. A starts SMP with a question. **Pass:** no blank bubble on either side; B
   is asked for the answer; both show verified.
3. New session (Disconnect/reconnect on A): verification must NOT carry over.
4. Wrong answer from B: both show failed. Retry immediately → "wait" message.
   Retry after 30 s → works.
5. Three wrong answers in a row (30 s apart): the third locks; a fourth start
   is refused with a reason.
6. Cancel mid-run on A: neither side verified; chat keeps working.
7. Both press Verify at once: one run; answering it verifies both.
8. Repeat 2 and 4 **A↔T** (Termux), both directions.

## 3. Reconnect and handshake recovery

Covered automatically: lost DAKE1/2/3, peer restart, glare, replayed
handshake, rate-limited recovery, verification not carried to new keys, no
plaintext on any of those paths.

1. A↔B encrypted and verified; exchange messages.
2. Toggle A's network (Wi-Fi → mobile → Wi-Fi), then airplane mode 60 s.
   **Pass:** reconnects, OTR re-establishes without a user action or with one
   "Start", messages flow encrypted, verification shows as needing SMP again.
3. Force-stop B mid-conversation, relaunch: A's next message recovers the
   session (no plaintext, no stuck "in progress").
4. Where practical, drop one handshake message (airplane mode during Start)
   and retry: recovery within the rate limit, no loop.
5. Both press Start simultaneously: exactly one session, working.

## 4. File transfer

Covered automatically: container sealing, byte-flip/truncate/reorder
refusal, open/save/export bridge paths, overwrite, the Chaquopy dict-decode
regression, Welcome/room isolation.

1. A→B: image and PDF. B sees the incoming prompt, Accepts, sees progress.
2. B: **Open** each (viewer shows it; nothing left in `cache/view` after
   closing, if inspectable). **Save** to Downloads; save again with the same
   name → replaced, not "name (1)".
3. Corrupted transfer: cut the network mid-transfer on A; B shows failed, no
   partial file listed as received.
4. A→T and T→A once each.

## 5. Voice

Covered automatically: counters' definitions, SMP gate at answer on both
sides, media crypto and rekey (host), telemetry summary.

For each transport available (I2P required; clearnet TLS and Tor optional):
1. Unverified peer: the call button says SMP is required; no call starts.
2. Verified: A calls B, B answers; two-way audio within the documented setup
   time. Record the summary line (played / missing / shed / dropped).
3. Long call: ≥15 min on I2P; record the counters at the end.
4. Failure: turn B's network off mid-call; both sides end the call with a
   reason; a new call works afterwards.

## 6. People, Welcome room, deletion

Covered automatically: history-on-join delivery (the dropped-message bug),
People list relations/search/details, Welcome creation wording, deletion
cutoff against history replay.

1. The **People (n)** button sits beside Connected; tap → list with search;
   type part of a name → filtered; tap a row → details; Add on an
   "Online — Add" row sends a request (B sees "Wants to add you").
2. Welcome room: joined automatically after sign-in and listed in Chats;
   messages sent in it **before** A joined (room history) appear after
   joining. If the server has none: the create offer shows the not-E2EE
   warning; a refusal says the server's settings prevented it.
3. Delete a 1:1 chat (long press): gone; contact still in People; stays gone
   after reconnect; a new message brings it back.
4. Delete a room chat and stay in the room: reconnect → the old history does
   **not** reappear; a new room message brings the chat back with only new
   lines. "Delete and leave" leaves the room; nothing claims server deletion.

## 7. MLS secure groups

### 7a. Termux A + Termux B + Android C in one group

Build each Termux core with MLS: `cd Rust && bash build.sh` (it sets up
`.venv` itself and must end with `otrv4_core imported OK` and
`secure groups (MLS): yes`, `client API check: OK`, `MLS self-test (2
members, 1 message): OK` and `BUILD OK`); run the client as `.venv/bin/python
otrv4plus_xmpp.py ...` from the repository root. If a build fails or stops,
keep `~/.cache/otrv4plus/logs/latest.log` for the report (README step 2 lists
the Android settings that stop it being killed). All three on the same XMPP server, which must
offer a MUC service (e.g. `conference.<domain>`). Room used below:
`circle@conference.<domain>`. Record PASS/FAIL per step.

1. **OTRv4+ first.** A: `/otr <B>` and `/otr <C>`; B: `/otr <C>`. Optionally
   `/smp` each pair (verified members show as `verified`).
2. **Create.** A: `/group create circle@conference.<domain>`. **Pass:**
   `[group circle@...] created (epoch 0)`.
3. **Invite.** A: `/group invite circle@... <B>` and `/group invite
   circle@... <C>`. **Pass:** B prints `invites you to the secure group`;
   C shows the invitation on its conversation list.
4. **Accept.** B: `/group accept circle@...`; C: Accept on the phone.
   **Pass:** B prints `joined (epoch N)`, C shows the group; A prints
   `member_added` twice. `/group members circle@...` on A and B lists all
   three with the same epoch.
5. **All three talk.** A: `/group say circle@... from A`; B: `/group say
   circle@... from B`; C: type in the group. **Pass:** every message appears
   on the other two, marked encrypted; the server/room never shows text.
6. **Remove.** A: `/group remove circle@... <B>`. **Pass:** B prints `you
   were removed`; A and C show a new epoch.
7. **Removed member cannot read.** C then A send a message. **Pass:** A and
   C read both; B prints nothing for them (B is still in the room, receiving
   ciphertext it cannot decrypt).
8. **Restart.** A: `/quit`, start the client again, reconnect. **Pass:**
   `1 secure group(s) restored: circle@...`; C sends; A reads it; A replies;
   C reads it.
9. **Plaintext refused.** From any ordinary client join `circle@...` and
   send plain text. **Pass:** A prints `room_plaintext_refused`, never the
   text; C does not show it. (B left the group in step 6, so it is not a
   member here.)
10. **Wipe.** B: `/wipe`. **Pass:** the client exits; `~/.otrv4plus` is
    empty; starting again shows no secure groups.
11. **Offline miss (documented limitation).** First bring B back: repeat
    step 1 for B, then steps 3-4 for B only. Then stop B's client with `/quit`
    (not `/wipe`), and A: `/group rekey circle@...` twice, then messages. Start
    B. **Expected:** if the room history no longer holds those commits, B
    prints `could not be decrypted ... remove you and invite you again` and
    shows nothing wrong; recovery is remove + re-invite (steps 6, 3, 4).

### 7b. Android-only checks

Covered automatically: in-process groups (create, add, remove, removed
member cannot decrypt, concurrent commits, persistence, HPKE cross-check),
bridge event paths.

1. A creates a secure group; invites B and T (or a third phone). All three
   exchange messages. **Pass:** each shows the others' messages as encrypted.
2. Add a fourth member; they read new messages only.
3. Remove B; B cannot read messages sent after removal (B's app shows
   removed / no new messages).
4. Identity: each member's OTRv4+ verification state is shown; an unverified
   member is marked.
5. Restart A and reconnect: the group and its history persist and new
   messages decrypt.
6. A public/discoverable room is NOT E2EE unless it is a secure group: check
   the room screen says which.

### 7c. Group call with five members

Covered automatically: call control inside MLS, the SMP-verified gate, the
five-member limit (`MAX_PARTICIPANTS`), per-epoch media keys in Rust. Not
covered: five real devices over I2P at once (a full mesh, so each device
sends four streams and receives four).

Five devices (phones and laptops, any mix), all in one secure group and all
verified in it (Verify group, or 1:1 SMP with each).
1. **Start.** One member starts a call; the other four join (or are joined
   by themselves when "join verified members' group calls" is on). **Pass:**
   every device shows five in the call and hears each of the other four.
   Write down how long until the last one is heard.
2. **Hold.** Keep it up 10 min. **Pass:** no one drops; audio survives the
   2-minute rekeys. Note any device that lost audio, and when.
3. **Leave and rejoin.** One member hangs up, then joins again. **Pass:** the
   others hear them go and come back; nobody else drops.
4. **Limit.** Add a sixth member to the group. **Pass:** no device offers
   the call button for this group any more (larger groups are text only).
5. **Unverified.** In a five-member group with one member not verified: that
   member cannot join; the other four's call works without them.

### 7d. Server admin: every room, delete any

Covered automatically: an admin's listing includes hidden rooms, anyone
else's does not; Delete only for a room's owner or an admin; an encrypted
group is offered as Ask to join, never joined (`test_desktop_server_rooms`).

An admin account on the desktop (0.14.11 on), a phone, and one other device.
1. **Scan.** Desktop (admin): Rooms → Server rooms. **Pass:** the title says
   you are the admin; a hidden room you know of is listed, marked hidden.
   A non-admin account sees no hidden rooms and no Delete buttons.
2. **Ask to join.** Admin: Ask to join on a group made by the phone.
   **Pass:** the phone shows "asks to join"; nothing is readable on the
   desktop until the phone invites it; after Accept on both, it reads new
   messages.
3. **Delete someone else's group.** Admin: Delete on a group of two other
   accounts. **Pass:** it leaves the server listing; both members' apps drop
   the group within seconds (or at their next sign-in).
4. **Plain room.** Admin: Join a listed plain room, then Delete it. **Pass:**
   anyone in it sees the room end.

## 8. Contact pins, server pins, group keys, long sessions, closing messages (P1, X1, F4, P2, L1)

Automated coverage: `tests/test_p1_trust_pins_per_run.py`,
`tests/test_terminal_trust_sealed.py`, `TestAnUnreadablePinsFileIsRefused`
(`tests/test_x1_destination_pinning.py`), `tests/test_x1_terminal_client.py`,
`tests/test_p2_forced_steps.py`, `TestCrashDuringClose`,
`ProfileIdentityTest`, `ConnectProblemTest`, `ReconnectPolicyTest`,
`f4_containment_tests` (Rust/mls), `tests/test_f4_group_key_publication.py`,
`DeniableChatTest`. Added 2026-10-27: before P1 the apps never checked a
contact's key, so none of this could be seen on a device.

**Every device on the same dev build.** A phone on rc.184 can still take
P2's double step, and a dev phone cannot follow it (matrix row 3.10).

**Contact pins (P1).**

1. **First contact.** A and B chat. On A, compare fingerprints with B in
   person and tap "They match". **Pass:** "Fingerprint confirmed".
2. **Restart.** Force-stop A (or reboot it), reopen, chat with B.
   **Pass:** no warning, and "Fingerprint confirmed" is still shown.
3. **A changed key.** On B: Wipe & Exit, then sign in to the same account
   (a new identity). A sends B a message. **Pass:** A shows "Their key has
   changed"; the message waits and does not arrive on B; A cannot call B
   or send B a file.
4. **The warning survives a restart.** Force-stop A and reopen. **Pass:**
   B is still shown with a changed key, and the message still waits.
5. **Reset trust.** On A, with B's chat open: Profile → Reset trust. Read
   the dialog: it must say the new key shown is pinned in place of the old
   one. Confirm. **Pass:** the waiting message arrives on B. Compare
   fingerprints again.
6. **The checked key is kept.** Force-stop A and reopen. **Pass:** no
   warning for B.
7. **Wipe & Exit destroys the pins.** On A: Wipe & Exit, sign in again,
   chat with B. **Pass:** a first contact for A's new identity; on B, A's
   key shows as changed (step 3 from B's side).
8. **Desktop.** Repeat 1-3 between the laptop (D) and A, restarting the
   desktop app at step 2.

**The terminal's pins after the upgrade.**

9. **First start after upgrading from a build that wrote a plaintext
   `trust.json`.** On T, before starting the new build: note a contact
   T knew, and `ls -l ~/.otrv4plus/xmpp` (there is a `trust.json`). Start,
   then run `/identity`. **Pass:** `trust.json` is gone; `trust/` holds
   `trust.dek` (0600) and `trust.terminal.sealed`; `/identity` says
   "trust store : sealed, …/trust/trust.terminal.sealed"; the contact T
   knew connects with no warning (its pin was sealed, checked and kept).
10. **Both files, disagreeing.** Copy `trust/` aside. Put back an older
    `trust.json` whose pins differ from the sealed ones (for example the
    one saved before step 9 with one fingerprint edited), start T.
    **Pass:** T refuses to start, names both `trust.json` and
    `trust/trust.terminal.sealed` and says they differ; neither file changed (compare them with `sha256sum` before and
    after). Remove the `trust.json`; T starts.
11. **A damaged sealed record (optional).** Copy `trust/` aside, append a
    byte to `trust.terminal.sealed`, start T. **Pass:** T refuses to start
    and says the pins were not replaced. Restore the copy; T starts.

**Server pins that will not open (X1, residual 5 closed).**

12. **A corrupt `server_pins.json` is refused before any byte leaves the
    device, and the server-address screen is shown.** It is the screen a
    changed address brings up, in its "could not be read" form. It has no
    approve button: approving writes the file, which would replace the one
    that will not open (refused, never replaced). On A, connected to a
    human-readable `.i2p` server name (not the default server, which needs
    no pin): Log out. On the debug APK, with
    `adb shell run-as org.otrv4plus.android` (on T, directly), replace
    `.otrv4plus/server_pins.json` under the app's home with `{not json`,
    keeping a copy. Log
    in. **Pass:** "Security warning: the server's trusted address could not
    be read", naming the file, with only "OK" (nothing to approve); no
    retry follows by itself. Debug → trace shows `server_pins_unreadable`
    and no `hostname_resolved`, `destination_accepted` or tunnel line after
    it; the router's console shows no new client tunnel for the attempt.
    The file is unchanged (`sha256sum`). Restore the copy, log in:
    `basis=pinned`. On T: the same file broken, T stops at start with the
    file named and the router is not asked (no SAM session in its log).

**Protocol v3 (rc.214): the deniable handshake, a clean break.** The
handshake no longer carries long-term ML-DSA-87 signatures, and a build
before rc.214 is refused. Devices: A and B on rc.214, the laptop D on
desktop 0.16.0, T a terminal client on 10.32.0, and one device O still on
rc.213 or earlier.

V1. **New talks to new.** A and B, D and T: open a chat each way. **Pass:**
    each connects as before and messages arrive both ways; SMP completes
    (it still uses ML-KEM-1024 and ML-DSA-87). T prints "ENCRYPTED (X448 +
    ML-KEM-1024, deniable handshake)".
V2. **Contacts verified before stay verified.** On A, a contact already
    marked "They match" before the update. **Pass:** the same fingerprint,
    still confirmed, and no "key has changed" warning.
V3. **Old is refused, with a reason.** A opens a chat with O, then O opens
    one with A. **Pass:** A shows "Encryption with this contact was refused:
    their app runs an older version of the protocol. Both of you need this
    version or newer." No chat connects, and a message typed on A waits (it
    is never sent unencrypted). T with O: T prints "HANDSHAKE REFUSED
    (old_protocol)".
V4. **No group key button.** Open a secure group on A and on D. **Pass:**
    no "Publish Group Keys…" anywhere; the header says "Each message is
    signed by its sender, so unlike a one-to-one chat it is not deniable."
    "End chat & publish keys…" is still offered in a 1:1 chat.

**Group keys wait for every member (F4 containment).** Retired group keys
are still published automatically, about 10 minutes after each automatic
key change (every 50 messages or 30 minutes), and only once every other
member's app has confirmed it has the new one (SPEC §10, requirement 11).
There is no button for it since rc.214. Three devices on the dev build in
one secure group: A (creator), B and the laptop D. What shows a
publication: A's Debug trace gains a `keys_published_ours` line.

12a. **Published after the delay when everyone is there.** A sends 50 lines
    in the group (an automatic key change), then wait 15 minutes with the
    apps open. **Pass:** A's trace shows `keys_published_ours`; B and D show
    nothing as a message, and their history is untouched.
12b. **Held while a member is offline.** B to airplane mode. A sends 50
    lines, then wait 15 minutes. **Pass:** no new `keys_published_ours` line
    in A's trace.
12c. **Released when the member is back.** B back online, app open.
    **Pass:** within a minute A's trace shows `keys_published_ours`. The
    group carries on: each of A, B and D sends a line and every line
    arrives on the others.
12d. **The wait survives a restart.** Repeat 12b, then force-stop A and
    reopen it before B comes back. **Pass:** 12c's pass when B returns.

**Long sessions (P2).** Measured triggers on the engine before the fix
(`test_the_boundary_is_the_101st_message_after_a_dh_round_trip`): after a
DH round trip -- a rekey on one side, then a reply from the other -- the
101st message from one side with no reply failed, and every message after
it, in both directions. With no rekey yet, the 200th one-way message after
a single exchange failed. The fix closes this: it never takes the step the
peer cannot follow, and the rekey waits for the next reply (the double
ratchet's own limit), so the boundary is skipped, not moved.

13. **Long one-way runs, across every boundary.** A and B exchange a
    message each way. A sends B 220 messages with no reply: this crosses
    A's first two rekeys (measured: at A's 101st message, then every 100
    after it, counted across replies); the engine before the fix lost the 200th and
    every one after. B replies once, A answers once, then A sends B 220
    more with no reply: this crosses a rekey after a key change, where the
    old engine failed 101 messages after the change. **Pass:** all 442
    arrive, and B's reply after the last run arrives on A. Record the number
    of the first message that did not arrive, if any, and in which run.
    Note in each run whether messages 99, 100 and 101 arrived, and in the
    first run also 199, 200 and 201. A failure at 101 after the key change,
    or at 200 in the first run, is P2 still present. Earlier messages in a
    run lost alone are something else, and are recorded as such. A device
    cannot show where the rekey fell (the counter is internal); the exact
    boundary is pinned by the test named above.
14. **Two days (optional).** Leave A and B's chat open across two 24-hour
    boundaries, with one exchange each day. **Pass:** day three's messages
    arrive both ways.

**Closing messages (L1): kept in memory only.** The code keeps an
unconfirmed closing message in memory while the app runs and never writes
it to disk (`TestCrashDuringClose`); this checks that the device does the
same. Nothing here expects it on disk: if it were, that would reverse a
privacy decision (a record of whom a chat was published with) and is a
finding, not a test step.

**Both copies go (2026-10-27).** On the 1:1 button only.

14a. **A chat.** A and B (phone and laptop) exchange a few lines. On A: End
    chat & publish keys…, confirm. **Pass:** on A, the chat shows one line
    "You ended this chat and published its keys; your server confirmed
    them. Earlier messages were removed from this device." with the old
    lines gone. On B, within a minute, one line "<A> ended this chat and
    published its keys, and this app published its own; …", with the old
    lines gone. New messages after it stay on both. Restart both apps: the
    same.
14b. **Sign-out clears nothing.** Exchange lines again, sign out on A and
    back in. **Pass:** both keep their history; no such line.
14c. **A group.** There is nothing to press (V4). An automatic rotation
    (12a) clears nothing on A, B or D.
14d. **The terminal.** With T in the chat: T prints "chose to end this chat
    and publish its keys" and nothing else changes on T.

15. **Offline, then back.** In A's chat with B, turn A's network off,
    End chat & publish keys…, confirm. Turn the network on without closing the
    app. **Pass:** the closing message goes once A is back (B's side ends
    the old session; Debug trace on A shows the closing message sent).
16. **Offline, then the app ends.** As 15, but force-stop A before turning
    the network on, then reopen it online. **Pass:** nothing is re-sent at
    launch (the trace shows no closing message after the restart), which is
    what "in memory only" means: the close stays unpublished, as the
    dialog says it can.

## 9. Not part of this session

Physical flash erasure (never claimed), router-applied tunnel length (not
measured; the app only requests it). X1 is implemented and covered by §0.
