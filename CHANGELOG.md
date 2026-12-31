# Changelog

OTRv4+ post-quantum messaging client. Solo dev project since March 2025: designed, debugged and tested by the author, written with AI models (Claude, ChatGPT, Grok and DeepSeek; Claude Code since August 2026); see [docs/HISTORY.md](docs/HISTORY.md). Each version live-tested between two I2P peers before commit.

---

## Android 0.7.0-experimental.rc.277-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.276 (below), with one fix. Desktop 0.18.27 -> 0.18.28; client 10.34.26
and Rust core 0.17.0 as before, and nothing on the wire changes. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet
tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 27.

- Apps: only the server can say the administrator restricted this
  account. A "restricted" refusal is believed only from someone the app
  wrote to in the last five minutes, or from a room it is in; anyone else
  could raise the banner, fail queued messages, and open a conversation
  per address (docs/SECURITY_ISSUES.md J38).
- The WeeChat plugin (not in the APK; script version 1.6): fingerprints
  shown and trusted are the OTRv4 ones every other client shows (J36),
  and a different key for a nick within a run is reported, never
  re-pinned (J37).

Device test note: on an account the administrator has muted, sending a
message still shows it as not sent, with the line and the banner saying
why; nothing changes for an account that is not restricted.

## Android 0.7.0-experimental.rc.276-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.275 (below), with two labelling fixes. Client 10.34.25 -> 10.34.26 and
desktop 0.18.26 -> 0.18.27; Rust core 0.17.0 as before, and nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 26.

- Apps: a message that arrived unencrypted is always labelled "not
  encrypted", even when an encrypted session starts a moment later; it
  could pick up the new session's label (docs/SECURITY_ISSUES.md J34).
- Terminal IRC client: a line that came unencrypted is marked 🔴 even in
  a conversation with an encrypted or verified session, and a line says
  it came outside the session. It wore the session's icon, so the server
  could write a plaintext line that looked verified (J35).
- Terminal IRC client: `--help` says a login password is sent only over
  TLS or to an .onion or .i2p server (J28).

Device test note: a message from a contact before an encrypted chat starts
still says "not encrypted"; encrypted chats look as before.

## Android 0.7.0-experimental.rc.275-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.274 (below), with fixes to the terminal clients' notifications and to
how they open received files. Client 10.34.24 -> 10.34.25; desktop 0.18.26 and Rust core 0.17.0
as before, and nothing on the wire changes. The app itself shows nothing
new. Still `-experimental` and `-untested`: rc.218's group call fixes are
not yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 25.

- Terminal clients on Termux: an incoming call's notification says "Open
  Termux to answer" instead of the caller's address, as every other
  notification names nobody; `OTRV4PLUS_RING_PRIVACY=0` shows the address
  (docs/SECURITY_ISSUES.md J32).
- Terminal IRC client on Termux: message, handshake, session and
  verification notifications no longer name the nick or the channel (J30).
- Terminal XMPP client: `/open` and `/play` hand the system only a picture,
  sound, video or PDF, under a name made from what the file is, never the
  name its sender gave it (a sent `invoice.exe` could run under Wine). A
  text file is shown in the terminal; anything else is refused, and
  `/export` writes it where you choose (J33).
- The WeeChat plugin (not in the APK; script version 1.4): an encrypted
  line carries 🔒 by the nick, where no sender can fake it (J31); a
  peer's decrypted text is printed cleaned, on one line (J29); nothing is
  sent in the clear to a conversation that asked for OTR (J25); OTR
  frames posted to any kind of channel are left alone (J17 follow-up).

Device test note (Termux): an incoming call still rings, with Answer and
Decline buttons; its notification reads "Open Termux to answer". `/open`
on a received photo or PDF still opens it in the Android app chooser,
`/play` still plays a voice note, and `/open` on a received text file now
shows it in the terminal.

## Android 0.7.0-experimental.rc.274-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.273 (below), with two fixes. Client 10.34.23 -> 10.34.24 and desktop
0.18.25 -> 0.18.26; Rust core 0.17.0 as before, and nothing on the wire
changes. Still `-experimental` and `-untested`: rc.218's group call fixes
are not yet tried on devices, and the last full device checklist was run
on rc.194. Maintenance round 24.

- Apps: a message, a correction or a reaction can no longer carry a
  right-to-left override or a control character to the screen -- in a 1:1
  chat or a secure group, as already in a plain room. Such a character
  could make "pay 001" read "pay 100", or run on past its bubble
  (docs/SECURITY_ISSUES.md J27).
- Terminal IRC client: a SASL or NickServ password is sent only over TLS
  (or to an .onion or .i2p server). With `--no-tls` or port 6667 on
  clearnet it is not sent, and a line says how to connect with TLS; a
  server's request for it that the client did not start is ignored (J28).

Device test note: messages in Hebrew, Arabic and other right-to-left
scripts, and emoji (families and flags included), look exactly as before;
only the invisible direction-override characters are gone.

## Android 0.7.0-experimental.rc.273-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.272 (below), with two small fixes. Client 10.34.23 and desktop 0.18.25;
Rust core 0.17.0 as before, and nothing on the wire changes. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet
tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 23.

- Apps and terminal: a contact can have at most 8 file offers waiting for
  your answer; more are ignored, with a line saying so, until you answer
  one. Accepted transfers do not count (docs/SECURITY_ISSUES.md J24).
- Terminal IRC client: an encrypted `/me` typed while a verification
  passphrase is being asked for is sent, never taken as the passphrase (J22
  follow-up).

Device test note: receiving a file works as before (offer, accept, save);
only a contact sending more than 8 offers you have not answered sees the
extra ones ignored.

## Android 0.7.0-experimental.rc.272-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.271 (below), with fixes to what others' text can decide. Client 10.34.22
and desktop 0.18.23 -> 0.18.24; Rust core 0.17.0 as before, and nothing on
the wire changes. Still `-experimental` and `-untested`: rc.218's group
call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 23.

- Apps: a public room's name in the room browser is cleaned and capped, so
  a right-to-left override in it cannot make one room show as another
  (docs/SECURITY_ISSUES.md J23).
- Terminal XMPP client, tips: the QR code and payment URI carry the amount
  you asked about, never the amount in the answer (the contact being paid
  could raise it); an answer nobody asked for says so and carries no
  amount; an "address" with characters no wallet address has gets no QR or
  URI; hidden control and direction characters are removed from it (J23).
- Terminal XMPP client, trades: hidden direction characters are removed
  from a trade's terms, which could otherwise read differently on screen
  from the terms agreed (J23).
- Terminal IRC client: `/help` says what `/endotr`, `/msg` and `/me` now do
  (J22).

Device test note: on the phone, the room browser lists rooms as before. On
a terminal: `/tip <contact> 0.5` and their answer show a QR for 0.5 XMR.

## Android 0.7.0-experimental.rc.271-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.270 (below), with one fix to the terminal IRC client. Client 10.34.21;
desktop 0.18.23 and Rust core 0.17.0 as before, and nothing on the wire
changes. The phone app is the same as rc.270 apart from the version.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 22.

- Terminal IRC client: once a conversation has had OTR asked for (by
  `/otr`, or by the other side), nothing typed to it goes out in the clear
  until `/endotr` -- not after their session ends when they quit (someone
  else may take the nick), and not `/me`, which was always sent
  unencrypted and now goes encrypted with a session. The conversation says
  why a line was not sent: `/otr` starts a new session, `/msg` sends in the
  clear on purpose (docs/SECURITY_ISSUES.md J22).

Device test note: nothing to do on the phone. On the IRC terminal client:
in an encrypted conversation `/me` arrives encrypted; after the other side
quits, a typed line is refused until `/otr` (or `/endotr` to go back to
plain chat).

## Android 0.7.0-experimental.rc.270-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.269 (below), with four more fixes from the same audit. Client 10.34.20
and desktop 0.18.23; Rust core 0.17.0 as before, and nothing on the wire
changes. Still `-experimental` and `-untested`: rc.218's group call fixes
are not yet tried on devices, and the last full device checklist was run
on rc.194. Maintenance round 21.

- Apps and terminal: an invitation to a secure group whose room address
  holds a control or right-to-left character is refused. One could make
  one room's address read as another's in the invitation
  (docs/SECURITY_ISSUES.md J18).
- Terminal XMPP client: a contact whose key is pinned is never written to
  in the clear after a restart. A server that hid their OTRv4+ support
  could make the first lines go out unencrypted; they now wait for the
  session, and the waiting line says `/otr` starts it (J21). `/msg` and
  `/trust-reset` stay the deliberate ways to plaintext.
- Terminal XMPP client: a contact's presence shows only the four standard
  states (J18).
- Terminal IRC client: `--login` and `--register` say, before asking for
  the password, that it goes to whoever holds the nick NickServ, and that
  `--sasl` does not have that problem (J20).

Device test note: on the phone, accepting an invitation to a secure group
works as before. On a terminal: after restarting, a message to a contact
you have had OTR with waits for the session and is sent encrypted.

## Android 0.7.0-experimental.rc.269-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.268 (below), with fixes to what others' text can do on a screen. Client
10.34.19 and desktop 0.18.22; Rust core 0.17.0 as before, and nothing on
the wire changes. Still `-experimental` and `-untested`: rc.218's group
call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 21.

- Apps: a private message through a room can no longer tick our room
  messages "delivered" or "read", or show "typing", under the room (the
  rest of J15, docs/SECURITY_ISSUES.md).
- Terminal XMPP client: nobody else's text is printed raw any more -- a
  secure group's messages and member names, a plain room's messages, an
  invitation's room name, a delivery receipt, an error, the server's
  administration forms, and a file offer's name in `/file` and
  `/file accept`. One of them could start a fake line of its own (a
  "verified" group line under a room's "NOT end-to-end encrypted" one), and
  a file name could write an escape sequence -- the clipboard, on some
  terminals -- when accepted (J18). A receipt now shows the id of our
  message it names.
- Terminal IRC client: anyone in a channel could send escape sequences to
  the terminal (the clipboard on terminals that allow it, clearing the
  screen, overwriting a line). Every line from the server is now stripped
  of terminal controls before anything reads it (J19).

Device test note: nothing to do on the phone beyond rc.268's. On a
terminal: an ordinary channel message, a group message and `/file` look as
before.

## Android 0.7.0-experimental.rc.268-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.267 (below), with two small hardenings. Client 10.34.18 and desktop
0.18.21; Rust core 0.17.0 as before, and nothing on the wire changes.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 20.

- rc.267's fix for private messages through rooms now recognises the room
  however its address is capitalised (docs/SECURITY_ISSUES.md J15).
- The Welcome room's list of people is capped at 2,000, so neither the
  server nor a flood of joins can grow it without end (J16).
- IRC client: an OTR message posted to a channel is ignored. Until now one
  line in #otr made every OTRv4+ client there start a handshake with the
  poster at once (J17).

Device test note: nothing to do beyond rc.267's (rooms and groups work as
before); the Welcome room's People list shows as before.

## Android 0.7.0-experimental.rc.267-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.266 (below), with one fix for rooms and groups. Client 10.34.17 and
desktop 0.18.20 (both with the same fix); Rust core 0.17.0 as before, and
nothing on the wire changes. Still `-experimental` and `-untested`:
rc.218's group call fixes are not yet tried on devices, and the last full
device checklist was run on rc.194. Maintenance round 19.

- A private message sent through a room (a room's "message this person"
  feature, which these apps never use) is no longer taken as a message
  from the room (docs/SECURITY_ISSUES.md J15). Until now anyone in a room
  -- or any member of an encrypted group -- could slip a line into that
  room's conversation on your device, shown as coming from nobody. Such
  messages are now dropped, on the phone, on the desktop and in the
  terminal client.

Device test note: rooms and encrypted groups should work exactly as
before: open a room and a group, send and receive a few messages.

## Android 0.7.0-experimental.rc.266-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.265 (below), with one change for phones on Android 8 to 11. Client
10.34.16, desktop 0.18.18 and Rust core 0.17.0 as before, and nothing on
the wire changes. Still `-experimental` and `-untested`: rc.218's group
call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 19.

- Android 8 to 11 cannot hide other apps' floating windows while this app
  is shown (Android 12 and later do). There a tap that comes through
  another app's window is now ignored, on every screen, dialog and menu,
  so such a window cannot pass your taps to a button it hides
  (docs/SECURITY_ISSUES.md V1). Android 12 and later behave exactly as
  before.

Device test note: nothing changes on Android 12 or later. On an Android 8
to 11 phone, if one is at hand: use the app as usual; with a screen-dimming
or blue-light app's overlay on, taps are ignored until it is turned off.

## Android 0.7.0-experimental.rc.265-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.264 (below), with the phone's dialogs closed to screen readers that are
not assistive tools, and two fixes to the IRC client. Client 10.34.16;
desktop 0.18.17 and Rust core 0.17.0 as before, and nothing on the wire
changes. Still `-experimental` and `-untested`: rc.218's group call fixes
are not yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 17.

- Android 14 and later: every dialog, bottom sheet and menu is now hidden
  from accessibility services that are not assistive tools, as the main
  screen already was (docs/SECURITY_ISSUES.md V1). They are windows of
  their own, and the main screen's protection did not reach them, so an app
  with accessibility access (the usual way stalkerware reads a messenger)
  could read an SMP question and answer, a shared place, or the password on
  the connect screen. TalkBack and the other assistive tools still read
  them.
- IRC client: an accented letter or an emoji that arrived split across two
  network reads showed as two replacement marks; it now arrives whole.
- IRC client: with --debug, a frame it could not process is logged by the
  error's type only, not its text.
- Group calls on a shared Linux computer check the I2P router's datagram
  port once their call session exists, not before (X2): Java I2P opens that
  port only then, so an earlier check could pass while nobody held it.

Device test note (Android 14+): open a few dialogs and menus -- Delete
chat, a message's menu, Verify (SMP), Share location -- and check they look
and work as before. With TalkBack on, they are still read aloud.

## Android 0.7.0-experimental.rc.264-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.263 (below), with two more changes to the terminal clients' Linux
side. Client 10.34.15; desktop 0.18.17 and Rust core 0.17.0 as before,
and nothing on the wire changes. Still `-experimental` and `-untested`:
rc.218's group call fixes are not yet tried on devices, and the last full
device checklist was run on rc.194. Maintenance round 16.

- Calls check the I2P router's datagram port too (docs/SECURITY_ISSUES.md
  X2): on a shared Linux computer, call audio is not sent to a port that
  another account holds, since each packet names the call's I2P session.
  Checked once when a call starts, not for every packet.
- The terminal XMPP client shows its log lines cleaned the way it shows
  messages, so text from a server or a contact cannot change the terminal
  or reorder a line.

Device test note: nothing changes on the phone. On the desktop or in the
Linux terminal client, make a call as usual with i2pd running.

## Android 0.7.0-experimental.rc.263-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.262 (below), with two small changes to the terminal clients. Client
10.34.14; desktop 0.18.17 and Rust core 0.17.0 as before, and nothing on
the wire changes. Still `-experimental` and `-untested`: rc.218's group
call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 16.

- If you run your I2P router or Tor under an account of its own that was
  made as an ordinary user, rc.260 and rc.261 refuse it like a stranger's
  (docs/SECURITY_ISSUES.md X2). The refusal now names the setting that
  accepts it: start the app with `OTRV4PLUS_TRUSTED_BRIDGE_UID=<uid>`.
  A router installed from your system's packages needs nothing.
- The file that remembers which I2P servers you used is created private
  from the start, rather than made private just after it is written.

Device test note: nothing to do differently.

## Android 0.7.0-experimental.rc.262-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.261 (below), with very long messages shown as a preview. Client
10.34.13 and Rust core 0.17.0 as before; desktop 0.18.17; nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist
was run on rc.194. Maintenance round 16.

- **A very long message no longer freezes the chat** (docs/SECURITY_ISSUES.md
  J9). A message can be very long, and some text -- thousands of accents
  stacked on one letter, for instance -- is slow to draw: the chat screen
  could stop responding until Android offered to close the app, each time
  the conversation was opened. A message over 4,000 characters now shows
  its first 4,000 and a "Show all" button that draws the rest when you
  tap it.

Device test note: send yourself a message longer than 4,000 characters
(paste a long text): it shows the start and "Show all (N characters)";
tapping it shows the whole message. Shorter messages look as before.

## Android 0.7.0-experimental.rc.261-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.260 (below), with the same check for Tor. Client 10.34.13 and desktop
0.18.16; Rust core 0.17.0 as before, and nothing on the wire changes.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 16.

- **On a shared computer, another account cannot pose as Tor either**
  (docs/SECURITY_ISSUES.md X2). A server with a .onion address is reached
  through Tor's local port; while Tor was not running, another person's
  account could listen there, run its own Tor and pass the connection on.
  The desktop app and the Linux terminal clients now check who owns that
  port too, and refuse one held by another account.

Device test note: if you use Tor on the desktop or in the Linux terminal
client, sign in as usual with the system's Tor running. Nothing changes on
the phone.

## Android 0.7.0-experimental.rc.260-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.259 (below), with the terminal clients and the desktop refusing an I2P
router that is not the real one. Client 10.34.12 and desktop 0.18.15;
Rust core 0.17.0 as before, and nothing on the wire changes. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet
tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 16.

- **On a shared computer, another account cannot pose as your I2P router**
  (docs/SECURITY_ISSUES.md X2). The desktop app and the terminal clients
  talk to I2P through the router's local port. While the router was not
  running, another person's account on the same computer could listen
  there instead and pass your connection on, reading everything your
  server would. Linux, before anything is sent, now checks who owns the
  other end, and a port held by another account is refused with what to
  do. The phone is unchanged: its built-in router already has its own
  private port.

Device test note: on the desktop and in the Linux terminal client, sign in
as usual with i2pd running (it runs as its own system account, which is
accepted). Nothing changes on the phone.

## Android 0.7.0-experimental.rc.259-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.258 (below), with the terminal clients' advice tightened. Client
10.34.11, desktop 0.18.14 and Rust core 0.17.0 as before, and nothing on
the wire changes. Still `-experimental` and `-untested`: rc.218's group
call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 15.

- The terminal clients no longer suggest installing anything straight from
  PyPI without checking it (docs/SECURITY_ISSUES.md M7): a group call with
  no audio now points to `Rust/build.sh`, which installs the audio library
  by its checksum, and `/tip` without a QR code just says the optional QR
  library is not installed.

Device test note: nothing on the phone changes; the APK carries these
modules.

## Android 0.7.0-experimental.rc.258-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.257 (below), with every copy marked private. Client 10.34.11, desktop
0.18.14 and Rust core 0.17.0 as before, and nothing on the wire changes.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 15.

- **Copying part of a message is now as private as Copy**
  (docs/SECURITY_ISSUES.md I9). Copy in a message's menu already marked
  the copy private, so Android's copy preview hid it and keyboards kept no
  history of it. Selecting text in a message and choosing Copy did not:
  the preview showed it, and a keyboard's clipboard history could keep it.
  Now every copy in the app is marked. Pasting works as before.

Device test note (Android 13 or later): long-press a message, select some
of its words and choose Copy; the copy preview at the bottom of the screen
shows it hidden, and it still pastes. If you use Gboard, its clipboard
should not list it.

## Android 0.7.0-experimental.rc.257-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.256 (below), with the phone's own log kept clean of what other people
send. Desktop 0.18.14; client 10.34.11 and Rust core 0.17.0 as before, and
nothing on the wire changes. Still `-experimental` and `-untested`:
rc.218's group call fixes are not yet tried on devices, and the last full
device checklist was run on rc.194. Maintenance round 15.

- **Nothing a server or a contact sends ends up in the phone's system log**
  (docs/SECURITY_ISSUES.md I10). When the chat library hit something it
  could not read, it wrote the raw data to the log -- which can include
  addresses and a stranger's unencrypted message -- and Android's log is
  readable by some system apps and over USB debugging. In this release
  build the log keeps only what kind of thing happened, never the data.
  The diagnostics report is unchanged.

Device test note: nothing to do differently. A debug build logs as before.

## Android 0.7.0-experimental.rc.256-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.255 (below) with the last of the crash fixes from rc.252's audit.
Client 10.34.11 and desktop 0.18.10; Rust core 0.17.0 as before, and
nothing on the wire changes. Still `-experimental` and `-untested`:
rc.218's group call fixes are not yet tried on devices, and the last full
device checklist was run on rc.194. Maintenance round 14.

- **A server can no longer exhaust the app's memory with one message**
  (docs/SECURITY_ISSUES.md J13, follow-up). A single message of millions
  of tiny empty parts took hundreds of megabytes to read -- enough for
  Android to close the app. The connection now stops when one message
  holds more parts than any real one does (a large group message still
  fits easily), and the diagnostics report names the reason
  (`stanza_too_wide`).
- The terminal app and the desktop app get the same limit.

Device test note: nothing to do differently; sign in, chat and open a
large group as before. If the connection is ever refused with
`stanza_too_wide`, say which server.

## Android 0.7.0-experimental.rc.255-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.254 (below), made safe to start on any phone. Desktop 0.18.9; client
10.34.10 and Rust core 0.17.0 as before, and nothing on the wire changes.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 13.

- rc.254 gave the part of the app that reads what arrives more working
  memory by asking Python for it. Where a phone's Python cannot do that
  (Android's can), rc.254 would not have connected at all; it now connects
  with the usual amount instead, and says so in the diagnostics report
  (`thread_stack_default`).

Device test note: sign in as usual; if the diagnostics report ever shows
`thread_stack_default`, say which phone.

## Android 0.7.0-experimental.rc.254-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.253 (below) with one more safeguard behind rc.252's crash fixes. Desktop
0.18.8; client 10.34.10 and Rust core 0.17.0 as before, and nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 13.

- **More room for the part of the app that reads what arrives**
  (docs/SECURITY_ISSUES.md J14, defence in depth). rc.252 stopped two kinds
  of message built thousands of layers deep from closing the app. Both
  could do it only because that part ran with the small amount of working
  memory Android gives a new task. It now has as much as the app's main
  task, so anything similar not yet found is turned away as an error
  instead of closing the app.

Device test note: nothing to do differently; chat, groups and calls behave
as in rc.253.

## Android 0.7.0-experimental.rc.253-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.252 (below) with the last of the installer fixes: the Android app
behaves exactly as in rc.252. Client 10.34.10; desktop 0.18.7 and Rust core
0.17.0 as before, and nothing on the wire changes. Still `-experimental`
and `-untested`: rc.218's group call fixes are not yet tried on devices,
and the last full device checklist was run on rc.194. Maintenance round 13.

- **The terminal app's own set-up on a phone no longer runs packaging tools
  fetched unchecked** (docs/SECURITY_ISSUES.md M7). When the terminal app is
  started outside build.sh's environment and finds a module missing, it
  installs it -- and building it used the newest packaging tools from the
  index, unchecked. It now uses the fixed, fingerprint-checked versions,
  kept in a temporary folder of their own so Termux's own Python packages
  are left as they are.

Device test note: on Termux, with a module missing (for example after
`pip uninstall opuslib`), start the terminal app outside build.sh's
virtualenv: the set-up reinstalls it and reports "Python modules
installed", and a call has audio. `pkg list-installed | grep setuptools`
shows the same as before the set-up.

## Android 0.7.0-experimental.rc.252-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.251 (below) with two crash fixes found in the same audit. Client
10.34.9 and desktop 0.18.7; Rust core 0.17.0 as before, and nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 13.

- **A message built thousands of layers deep can no longer crash the app**
  (docs/SECURITY_ISSUES.md J13). Someone who knew this phone's full chat
  address could send a request nested 30,000 layers deep; answering it
  made the app copy it layer by layer until it ran out of room and closed.
  Anything nested deeper than 128 layers -- real messages use about eight
  -- is now dropped unread, and the connection stays up.
- **The same for a secure group's messages** (J14). A member of a secure
  group could send a message, file offer or verification step whose
  contents nested thousands of levels deep and close every other member's
  app. Contents nested deeper than 32 levels are now refused as malformed.
- The terminal app and the desktop app get both fixes too.

Device test note: chat, groups, group file offers and group verification
should behave exactly as in rc.251; the fixes only drop what no real
client sends.

## Android 0.7.0-experimental.rc.251-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.250 (below) with the same protection for the terminal app's installer.
The Android app behaves exactly as in rc.250. Client 10.34.8, desktop
0.18.6 and Rust core 0.17.0 as before, and nothing on the wire changes.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 13.

- **build.sh no longer runs packaging tools fetched unchecked**
  (docs/SECURITY_ISSUES.md M7). Some of the terminal app's packages come as
  source and are built while installing -- the voice package everywhere,
  and on a phone (Termux) most of them. The tools that build them were the
  newest from the package index, unchecked; build.sh now installs fixed
  versions, checked by fingerprint, first, and builds with those.

Device test note: on Termux or Linux, `bash build.sh` from a fresh clone
(or after deleting the virtualenv) prints a new line, "installing the build
tools into the virtualenv, by hash", then completes as before; the
terminal clients start and a call has audio. On a set-up that already has
every module at its locked version nothing new is installed.

## Android 0.7.0-experimental.rc.250-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.249 (below), built a safer way: the APK contains the same files, and the
Android app behaves exactly as in rc.249. Client 10.34.8, desktop 0.18.6
and Rust core 0.17.0 as before, and nothing on the wire changes. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet
tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 13.

- **The build no longer runs packaging tools fetched unchecked**
  (docs/SECURITY_ISSUES.md M7). To read one of the APK's Python packages,
  which comes as source, the build quietly fetched the newest packaging
  tools from the Python package index -- without checking them -- and ran
  them. It now uses only the versions it already pinned by fingerprint.
- The Qubes build's fetch step no longer runs anything from the voice
  package it downloads before checking it.
- rc.248 and rc.249 were built and passed every check but were not
  published: GitHub refused the publishing step. This build tries again.

Device test note: nothing new; as rc.248 says.

## Android 0.7.0-experimental.rc.249-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.248 (below), built the same way with one more check: the tool that
compiles the APK's own encryption core is now checked by fingerprint in the
build itself (docs/SECURITY_ISSUES.md M5, follow-up), as it already is in
build.sh. The Android app behaves exactly as in rc.248. Client 10.34.8,
desktop 0.18.6 and Rust core 0.17.0 as before, and nothing on the wire
changes. Still `-experimental` and `-untested`: rc.218's group call fixes
are not yet tried on devices, and the last full device checklist was run on
rc.194. Maintenance round 13.

Device test note: nothing new; as rc.248 says.

## Android 0.7.0-experimental.rc.248-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.247 (below) with the same check for the tool that builds the terminal
app's core; the Android app itself behaves exactly as in rc.247. Client
10.34.8; desktop 0.18.6 and Rust core 0.17.0 as before, and nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 13.

- **The tool that builds the terminal app's encryption core is now checked
  before it is used** (docs/SECURITY_ISSUES.md M5). build.sh fetched it by
  version only; it now has a fingerprint the download must match, like the
  packages in rc.247.
- When a package is missing, the terminal app's advice now points to the
  same checked list (or build.sh), not to a plain `pip install` of whatever
  version is newest.

Device test note: nothing new on Android; as rc.247 says.

## Android 0.7.0-experimental.rc.247-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.246 (below) with one more hardening, to how the terminal app is
installed; the Android app itself behaves exactly as in rc.246. Client
10.34.7; desktop 0.18.6 and Rust core 0.17.0 as before, and nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 13.

- **The terminal app's add-on Python packages are now checked before they
  are installed** (docs/SECURITY_ISSUES.md M4). Setting it up on Termux, or
  building it with build.sh (which the desktop installer runs too), fetched
  some of them at whatever version was newest that day, without checking
  them against anything -- on Termux, all of them. Every one now has a fixed
  version and a fingerprint the download must match, the same versions the
  Android app ships. One package that nothing used is no longer installed.

Device test note: on Termux, the first start after updating runs the
set-up once more and moves the Python packages to the fixed versions (a
few minutes, building some of them); chat and calls as before. Otherwise as
rc.246 says.

## Android 0.7.0-experimental.rc.246-untested — 2026-12-31 — release candidate: production, not yet independently audited

rc.245 (below) with one more hardening of the terminal app; the Android app
itself behaves exactly as in rc.245. Client 10.34.6; desktop 0.18.6 and
Rust core 0.17.0 as before, and nothing on the wire changes. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194.
Maintenance round 13.

- **The terminal app no longer connects without its two safety checks**
  (docs/SECURITY_ISSUES.md I6). It takes them from the same code the
  Android app uses -- one refuses a server's booby-trapped or endless XML,
  the other makes the server prove it knows your password -- and if that
  code was missing it quietly went without both. Every documented way of
  installing it includes them; without them it now refuses to start, and
  says why.

Device test note: nothing new on Android; as rc.245 says.

## Android 0.7.0-experimental.rc.245-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.244 (below) with two more hardenings, found by sending both apps'
XMPP code a stranger's stanzas and recording every answer. Client 10.34.5
and desktop 0.18.6 (below); Rust core 0.17.0 as before, and nothing on the
wire changes. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 13.

- **The terminal app no longer answers a stranger's contact request by
  itself** (docs/SECURITY_ISSUES.md J11). It refused each request at once,
  and the refusal came from this device: anybody could ask, and learn that
  you were online and how to reach this device. A request now waits for
  `/accept` or `/deny`, as its help always said. The Android and desktop
  apps already left requests to you.
- **A fault in any part of the app can no longer answer a stranger** (J12).
  When something failed while reading a message, the XMPP library sent the
  sender an error back -- from this device. Neither app sends such errors
  any more; nothing else changes.
- The terminal app's `--debug` transcript, which records who you talked to
  and when (the message text itself was already left out), can no longer be
  read by other users of the same computer (I5).

Device test note: adding a contact from both sides, and refusing a request,
as before. Otherwise as rc.244 and rc.243 say.

## Desktop 0.18.28 — 2026-12-31 — pre-release

With Android rc.277 (above): a "restricted" refusal is believed only from
someone the app wrote to, or from a room it is in (J38). Still pre-release;
the last full device checklist was run on rc.194.

## Desktop 0.18.27 — 2026-12-31 — pre-release

With Android rc.276 and client 10.34.26 (above): a message that arrived
unencrypted is always labelled "not encrypted" (J34). Still pre-release;
the last full device checklist was run on rc.194.

## Desktop 0.18.26 — 2026-12-31 — pre-release

With Android rc.274 and client 10.34.24 (above): no message, correction or
reaction carries a right-to-left override or a control character to the
screen (J27). Still pre-release; the last full device checklist was run on
rc.194.

## Desktop 0.18.25 — 2026-12-31 — pre-release

With Android rc.273 and client 10.34.23 (above): at most 8 unanswered file
offers from one contact (J24). Still pre-release; the last full device
checklist was run on rc.194.

## Desktop 0.18.24 — 2026-12-31 — pre-release

With Android rc.272 and client 10.34.22 (above): a public room's name in the
room browser is cleaned and capped (J23). Still pre-release; the last full
device checklist was run on rc.194.

## Desktop 0.18.23 — 2026-12-31 — pre-release

With Android rc.270 and client 10.34.20 (above): an invitation whose room
address holds a control or right-to-left character is refused (J18). Still
pre-release; the last full device checklist was run on rc.194.

## Desktop 0.18.22 — 2026-12-31 — pre-release

With Android rc.269 and client 10.34.19 (above): a private message through
a room can no longer mark our room messages delivered or read, or show
typing, under the room (J15). Still pre-release; the last full device
checklist was run on rc.194.

## Desktop 0.18.21 — 2026-12-31 — pre-release

With Android rc.268 and client 10.34.18 (above): a joined room is
recognised however its address is capitalised (J15), and the Welcome
room's list of people is capped at 2,000 (J16). Still pre-release; the last
full device checklist was run on rc.194.

## Desktop 0.18.20 — 2026-12-31 — pre-release

With Android rc.267 and client 10.34.17 (above): a private message sent
through a room is no longer taken as a line from the room (J15). Still
pre-release; the last full device checklist was run on rc.194.

## Desktop 0.18.19 — 2026-12-31 — pre-release

The desktop app's launcher now keeps the window out of crash dumps and out
of other programs' reach (docs/SECURITY_ISSUES.md I11): no core dump of it
or of what it starts, its crash report kept in the session's memory rather
than in the OTRv4Plus folder, and Java's attach API off, so no other
program of yours can load code into the running app and read it. The
Qubes package's launcher gets the same. Also in this version: on Arch, the
installer installs libwebp-utils, where dwebp is (0.18.18 asked for
libwebp, which has no dwebp there). Still pre-release; the last full
device checklist was run on rc.194.

Device test note (desktop): run the installer again (it rewrites the
launcher), start the app from the applications menu and with
`otrv4plus-desktop`, and check it opens and signs in as before.

## Desktop 0.18.18 — 2026-12-31 — pre-release

Pictures others send in JPEG or WebP, and a server's CAPTCHA in either,
are now read by the system's own djpeg and dwebp in a separate program,
inside bubblewrap's sandbox (no network, nothing of the home folder),
instead of by the decoders bundled with the app's toolkit, which date
from 2024 (docs/SECURITY_ISSUES.md I8). PNG and GIF were already read by
Java's own code; the toolkit now decodes nobody else's picture. Still
pre-release; the last full device checklist was run on rc.194. Android,
the terminal clients and the Rust core are unchanged.

- The installer now installs djpeg, dwebp and bubblewrap (libjpeg-turbo's
  and libwebp's tools: a different package name on each system). Without
  them a JPEG or WebP preview says which tool is missing; the Metadata and
  Hidden content tabs still work.
- The CAPTCHA is read off the window's thread, with "Reading the CAPTCHA
  image…" meanwhile.

Device test note (desktop): run the installer again (it adds the three
packages), then open a JPEG and a WebP someone sent you, including a large
photo, and check they show as before; a PNG too. If you create an account
on a server that asks for a CAPTCHA, check its picture shows.

## Desktop 0.18.17 — 2026-12-31 — pre-release

With Android rc.262 (above): a message over 4,000 characters is shown as
its start and "Show all (N characters)" (J9). Still pre-release; the last
full device checklist was run on rc.194.

## Desktop 0.18.16 — 2026-12-31 — pre-release

With Android rc.261 and client 10.34.13 (above): the desktop refuses a
Tor SOCKS port that another login account on the computer holds (X2).
Still pre-release; the last full device checklist was run on rc.194.

## Desktop 0.18.15 — 2026-12-31 — pre-release

With Android rc.260 and client 10.34.12 (above): the desktop refuses an
I2P SAM port that another login account on the computer holds (X2). Still
pre-release; the last full device checklist was run on rc.194.

## Desktop 0.18.14 — 2026-12-31 — pre-release

With Android rc.257 (above). Still pre-release; the last full device
checklist was run on rc.194.

- **The system journal no longer records who you call, or what a server
  sent** (docs/SECURITY_ISSUES.md I10). Started from the menu, the desktop
  app's messages go to the system journal, which is kept on disk. The call
  engine's progress lines ("calling <your contact>", "no answer from ...")
  went there, and so did raw data the chat library could not read. The
  engine's progress lines now go nowhere, and its log keeps only what kind
  of thing happened. The diagnostics report is unchanged.

Device test note: on the desktop, make a call, then check
`journalctl --user -b | grep -i otrv4` shows no contact's address.

## Desktop 0.18.13 — 2026-12-31 — pre-release

Desktop only; Android stays rc.256, client 10.34.11 and Rust core 0.17.0,
and nothing on the wire changes. Still pre-release; the last full device
checklist was run on rc.194.

- **What you copy is kept out of the clipboard history** (docs/SECURITY_ISSUES.md
  I9). Copying a message, or selected text, used to leave it in your
  desktop's clipboard history, which KDE Plasma keeps in a file. Every copy
  is now marked the way password managers mark passwords, and KDE's
  clipboard history (and CopyQ, and others that honour the mark) keeps no
  copy. Pasting works as before. Android has marked copies sensitive
  already.

Device test note: on the desktop under KDE Plasma, copy a message and
paste it somewhere: it pastes, and the clipboard history in the system
tray does not list it.

## Desktop 0.18.12 — 2026-12-31 — pre-release

Desktop only; Android stays rc.256, client 10.34.11 and Rust core 0.17.0,
and nothing on the wire changes. Still pre-release; the last full device
checklist was run on rc.194.

- **PNG and GIF pictures from other people are read by Java's own image
  code** (docs/SECURITY_ISSUES.md I8): a server's sign-up CAPTCHA, a
  picture a contact sent when you open it, and that picture's size on the
  Metadata tab. The image library the desktop otherwise uses comes with
  its user-interface toolkit, which is held at a 2024 version, and that
  library's PNG code has since had serious flaws fixed. JPEG and WebP
  pictures are still read by it until the toolkit is upgraded.
- A very large PNG is shown scaled down (at most 16 megapixels); "Save
  to…" still gives the whole file.

Device test note: on the desktop, open a received PNG screenshot and a GIF
in the viewer and check they show, with their size on the Metadata tab;
if you create an account on a server that asks for a CAPTCHA, check the
picture appears.

## Desktop 0.18.11 — 2026-12-31 — pre-release

Desktop only; Android stays rc.256, client 10.34.11 and Rust core 0.17.0,
and nothing on the wire changes. Still pre-release; the last full device
checklist was run on rc.194.

- **Your own picture is converted only if it really is a picture**
  (docs/SECURITY_ISSUES.md I7). WebP, HEIC/HEIF, AVIF and JPEG XL pictures
  still go to ImageMagick or ffmpeg when Java cannot read them, but only
  once their first bytes say what they are, and each tool is told which
  reader to use. Before, the tool chose by itself, and a file of drawing
  instructions (an SVG, say, received from someone and saved) could have
  drawn other files from this computer into the picture that is published
  to every contact. SVG and other formats are now refused: "That picture
  could not be read."

Device test note: on the desktop, choose a WebP or HEIC picture (an
iPhone photo) as your own picture and check it is published; an SVG is
refused.

## Desktop 0.18.10 — 2026-12-31 — pre-release

With Android rc.256 and client 10.34.11 (above): the engine host refuses a
stream whose open stanza holds more markup than any real one (J13,
follow-up). Still pre-release; the last full device checklist was run on
rc.194.

## Desktop 0.18.9 — 2026-12-31 — pre-release

With Android rc.255 (above): if Python cannot size the engine host's
network thread it starts on the default stack instead of failing. Still
pre-release; the last full device checklist was run on rc.194.

## Desktop 0.18.8 — 2026-12-31 — pre-release

With Android rc.254 (above): the engine host's network thread starts with
a main thread's stack (J14, defence in depth). On Linux threads already
had that much, so the desktop behaves as before. Still pre-release; the
last full device checklist was run on rc.194.

## Desktop 0.18.7 — 2026-12-31 — pre-release

With Android rc.252 and client 10.34.9 (above): the engine host drops a
stanza nested deeper than 128 levels (J13) and refuses a group message or
control nested deeper than 32 (J14), which could otherwise crash it. Still
pre-release; the last full device checklist was run on rc.194.

## Desktop 0.18.6 — 2026-12-30 — pre-release

With Android rc.245 and client 10.34.5 (above): no error goes back in
answer to a message or presence (J12), in the engine host. Still
pre-release; the last full device checklist was run on rc.194.

## Android 0.7.0-experimental.rc.244-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.243 (below) with one more hardening, found in the same audit. Client
10.34.4 and desktop 0.18.5 (below); Rust core 0.17.0 as before, and nothing
on the wire changes. Still `-experimental` and `-untested`: rc.218's group
call fixes are not yet tried on devices, and the last full device checklist
was run on rc.194. Maintenance round 13.

- **A stranger can no longer find out you are online by sending you their
  presence** (docs/SECURITY_ISSUES.md J10). Anybody can send presence to an
  address without asking. The app answered by asking their device what it
  supports -- from your device, which told them you were online right then
  and how to reach this device directly. Now presence counts only from
  people you asked to see; anybody else's is ignored, and nothing goes
  back. Also in the desktop and terminal apps; the terminal app no longer
  starts an encrypted chat with a stranger because of their presence.
- **At sign-in your contact list is asked for before the app announces
  itself**, as the XMPP standard advises, so your contacts' presence and the
  messages waiting for you are always read with your contacts known. It
  costs no time: the request goes first, the announcement straight after.
- The terminal IRC client keeps half-received messages from at most 256
  senders at once (I4).

Device test note: after signing in, a contact who is online shows online
straight away and an encrypted chat with them starts as before; a contact
who wrote while you were offline sees those messages marked delivered.
Otherwise as rc.243 and rc.242 say.

## Desktop 0.18.5 — 2026-12-30 — pre-release

With Android rc.244 and client 10.34.4 (above): presence and capability
queries only for people you asked to see (J10), and the contact list asked
for before the first presence, in the engine host. Still pre-release; the
last full device checklist was run on rc.194.

## Android 0.7.0-experimental.rc.243-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.242 (below) with two more hardenings. Client 10.34.3 and desktop 0.18.4
(below); Rust core 0.17.0 as before, and nothing on the wire changes. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194.
Maintenance round 12.

- **One huge message can no longer get past the size limit** (docs/
  SECURITY_ISSUES.md J9). The app refused a message over 64 thousand
  characters, but checked each piece of a split one rather than the whole:
  in pieces, a stranger could send megabytes, and one such message could
  make a conversation too big to open again. Now a split message must be an
  encrypted one, a received message over 256 thousand characters is not
  kept (the conversation says so), and no single message larger than a
  whole conversation may hold is stored. Also in the desktop and terminal
  apps.
- **Only somebody you actually added counts as a contact** for the limits
  on unknown senders (J2): a roster entry with no subscription either way
  no longer does.

Device test note: a long message (several screens) still arrives, from a
contact and to one. Otherwise as rc.242 and rc.241 say.

## Desktop 0.18.4 — 2026-12-30 — pre-release

With Android rc.243 and client 10.34.3 (above): the same message-size
limits (J9) and contact rule (J2) in the engine host and the shared chat
code. Still pre-release; the last full device checklist was run on rc.194.

## Android 0.7.0-experimental.rc.242-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.241 (below) with the last finding of the same audit, and two CI
hardenings. Client 10.34.2 and desktop 0.18.3 (below); Rust core 0.17.0 as
before, and nothing on the wire changes. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and the
last full device checklist was run on rc.194. Maintenance round 12.

- **Starting an encrypted chat no longer tells a stranger you are online**
  (docs/SECURITY_ISSUES.md J7). The app answered anybody's "start an
  encrypted chat" at once, from your device -- which told them you were
  online right then. Now it answers at once only contacts who can see your
  presence. From anybody else, their conversation says "Wants to start an
  encrypted chat. It starts when you reply." (with one notification), and
  nothing goes back until you reply. Also in the desktop and terminal apps;
  the terminal says how to start it (/otr).
- CI: only main and dev publish an APK, and only their builds can see the
  release signing key, once you add one (M2).

Device test note: a first encrypted chat with somebody NOT in your
contacts, from each side -- when they start it, the note appears and your
reply starts it; when you start it, it starts at once. A contact who sees
your presence: starts at once, as before. Otherwise as rc.241 and rc.240
say.

## Desktop 0.18.3 — 2026-12-30 — pre-release

With Android rc.242 and client 10.34.2 (above): the same rule for a
stranger's encrypted chat (J7), in the engine host and the shared chat
code. Still pre-release; the last full device checklist was run on rc.194.

## Android 0.7.0-experimental.rc.241-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.240 (below) with one more hardening from the same audit. Client 10.34.1
and Rust core 0.17.0 as in rc.240; desktop 0.18.2 (below). Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194.
Maintenance round 12.

- **A flood of typing notices can no longer make you miss a message**
  (docs/SECURITY_ISSUES.md J8). Anybody can send "typing", "delivered" and
  "read" notices, as fast as their server lets them, and with the app in the
  background a few hundred a second could push a message from a contact out
  of the app's inbox before it was shown -- for good, since an encrypted
  message cannot be decrypted twice. Those notices now go first when the
  inbox is full, then anything from people you never added, and your
  contacts' messages last. Typing is also tracked only for contacts and
  conversations you have.

Device test note: with the app in the background, a contact's message still
arrives and notifies; "typing..." still shows for a contact. Otherwise as
rc.240 says.

## Desktop 0.18.2 — 2026-12-30 — pre-release

With Android rc.241 (above): the same inbox ranking and typing limit (J8),
in the engine host and the shared chat code. Still pre-release; the last
full device checklist was run on rc.194.

## Android 0.7.0-experimental.rc.240-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.239 (below) with six hardenings from an audit of what strangers can make
the apps do. Client 10.34.1 (J1, J4, J5) and desktop 0.18.1 (below); Rust
core 0.17.0 as before, and nothing on the wire changes. Still `-experimental` and `-untested`: rc.218's group call fixes are not yet
tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 12.

- **A stranger's messages can no longer stop the app from starting**
  (docs/SECURITY_ISSUES.md J2). Anyone could send hundreds of very large
  messages, and about 300 left the app unable to load its history: it closed
  at every start. A conversation now keeps at most about a million
  characters, oldest first, as the 500-message limit already did. From
  somebody not in your contacts the app keeps up to 100 messages and 64
  thousand characters each, from up to 64 people, and says so once when it
  stops; saving them, adding them or replying lifts the limit. Also in the
  desktop app.
- **Unfinished handshakes can no longer lock new contacts out** (J1). Every
  encrypted chat starts with a handshake; anyone could start fifty and never
  finish them, and after that nobody new could start one with you. An
  unfinished handshake now gives way after two minutes, or to a newer one
  once 32 are waiting.
- **Only a member of a secure group can invite you back into it** (J6).
  Accepting an "invited back" replaces your copy of the group with the
  inviter's, and anybody could send one: one tap, and what you wrote next
  went to them instead of the group. Now refused unless the inviter is in
  your copy of the group. Also in the desktop and terminal apps.
- **Profile pictures only from people you asked to see** (J3). The app
  fetched and decoded the picture of anybody who announced one.
- Terminal client: **delivery receipts only to contacts who can see your
  presence** (J4); before, a stranger could ask for one and learn when you
  were online. **At most 64 contact requests held** (J5), as in the apps.

Device test note: a message from somebody not in your contacts still
arrives, and after you reply their next ones do too; start an encrypted chat
from each side with a contact (the handshake changed, J1); contacts'
pictures and your own still show; in a secure group, a member who invites
you back is still offered and works (J6). Otherwise as rc.239, rc.236 and
rc.235 say.

## Desktop 0.18.1 — 2026-12-30 — pre-release

With Android rc.240 and client 10.34.1 (above): the desktop runs the same
chat code and engine, so J1, J2, J3 and J6 apply to it as written there.
Still pre-release; the last full device checklist was run on rc.194.

- Messages from somebody not in your contacts are kept up to the same
  limits, with the same one-line notice (J2); a conversation keeps at most
  about a million characters.
- Pictures are fetched only from people you asked to see (J3), and an
  "invited back" into a secure group only from one of its members (J6).
  Device test: as rc.240's note says, from the desktop.

## Android 0.7.0-experimental.rc.239-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.238 (below) with two hardenings from an audit of the Android app.
Client 10.34.0, Rust core 0.17.0 and desktop 0.18.0 as before. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194.
Maintenance round 11.

- **No other app can slip its own screen into this one**
  (docs/SECURITY_ISSUES.md V3). On some phones another installed app could
  have a look-alike screen, a fake sign-in asking for your password, say,
  appear when you open this app from its icon ("task hijacking"). The app
  no longer shares the setting that made that possible.
- **The contact-request limit also holds across reconnections** (P5): the
  app keeps at most 64 open requests at a time, however many times it
  reconnects; answering one makes room.

Device test note: open the app from its icon, from Recents and from a
message notification. Each should return to the one app you had open,
never a second copy of it. Otherwise as rc.236 and rc.235 say.

## Android 0.7.0-experimental.rc.238-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.237 (below) with one hardening. Client 10.34.0, Rust core 0.17.0 and
desktop 0.18.0 as before. Still `-experimental` and `-untested`: rc.218's
group call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 10.

- **A flood of contact requests stays bounded** (docs/SECURITY_ISSUES.md P5).
  Anyone can send requests to see your presence, from as many addresses as
  they like, and since rc.235 each one is a question on screen. The app now
  shows each address once per connection and at most 64; the rest stay
  waiting on the server, which offers them again next time you sign in. A
  contact you added yourself is still approved at once.

Device test note: as rc.236 and rc.235 say; adding a contact works as there.

## Android 0.7.0-experimental.rc.237-untested — 2026-12-30 — release candidate: production, not yet independently audited

rc.236 (below) with one wording fix. Client 10.34.0, Rust core 0.17.0 and
desktop 0.18.0 as before. Still `-experimental` and `-untested`: rc.218's
group call fixes are not yet tried on devices, and the last full device
checklist was run on rc.194. Maintenance round 10.

- **The old-protocol refusal is described correctly**: since K1 it also
  refuses a contact on rc.234 or earlier, which runs protocol v3 but not
  the fixed handshake. The diagnostic report and the XMPP terminal client
  said "does not run protocol v3"; they now say "an older protocol". The
  app's own sentence was already right.
- **The AndroidX library upgrade waits for your device test of this build**
  (docs/SECURITY_ISSUES.md D6): it would change how the screens behave and,
  published, would replace this APK on the Releases page.

Device test note: test this build as rc.236's and rc.235's notes say;
nothing a phone shows changes.

## Android 0.7.0-experimental.rc.236-untested — 2026-12-30 — release candidate: production, not yet independently audited

Client 10.34.0, Rust core 0.17.0 and desktop 0.18.0, as rc.235 (below). Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194. Same app,
newer build tools: the owner approved the toolchain upgrades on 2026-12-30
("Fix"; docs/SECURITY_ISSUES.md D6).

- **The Android build moves to AGP 9.5.3, Gradle 9.9.4 and Kotlin 2.5.0.**
  No line of the app's own code changed; the compiler, the Kotlin standard
  library and R8 (which shrinks the release APK) did. Every new build
  dependency's checksum was recorded by CI (one, a BOM file, fetched by hand
  and checked against Maven Central's published checksums) and is verified
  from now on, and Gradle itself is pinned to the checksum Gradle publishes.
- **Only a verified build is published** (docs/SECURITY_ISSUES.md C7). An APK
  now reaches the Releases page only from a build that checked every
  dependency it downloaded and the Gradle it ran; the runs that recorded this
  upgrade's checksums built and tested everything and published nothing.

Device test note: rc.236 should behave exactly as rc.235. If something works
on rc.235 and not on rc.236, it is these tools: say which, and rc.235 is the
build to compare with. rc.235's notes (update every device together;
contact requests) apply.

## Android 0.7.0-experimental.rc.235-untested — 2026-12-30 — release candidate: production, not yet independently audited

Client 10.34.0, Rust core 0.17.0 and desktop 0.18.0 (below). Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194. The owner
answered the open decisions on 2026-12-30 ("Fix"): K1 and P4 are fixed here.

**Update every phone and computer together.** The handshake changed (K1):
this build and any build before it cannot start an encrypted chat with each
other. The newer one says why ("their app runs an older version of the
protocol").

- **A server could make one contact appear to be another** (docs/SECURITY_ISSUES.md
  K1, found by the maths review of 2026-12-03). Someone able to rewrite the
  traffic between two people, holding an account of their own, could make
  the person answering a chat believe it came from them: they could read
  nothing, but the answering side credited the first person's messages to
  them. The handshake's second message is now checked against the first as
  sent, so the swap is refused before any chat starts. Tests run the attack
  through the same engine the apps use; it succeeded against the core
  before the fix and is refused now. Rust core tests: 256.
- **Nobody sees when you are online unless you say so** (P4). Until now the
  app approved every request to see your presence. Now a stranger's request
  is a question (Allow, Decline, Not now), and only someone you added
  yourself is approved at once (the banner then says they can now see you,
  with Revoke). Allow also asks for theirs, so adding a contact still ends
  with both of you seeing each other.
- **The SMP fuzzer is 850 times faster**: it reads each input against a saved
  state instead of replaying a whole exchange (511,369 inputs in five
  minutes here, against 735 in six; no crash). Nothing in the app changes.

Device test notes:
1. Install rc.235 on every phone (and desktop 0.18.0) before chatting; then
   start a chat both ways, as usual.
2. Add a contact from one phone: the other shows "wants to see when you are
   online". Allow: both then show each other online, with no second
   question.
3. A phone still on rc.234 or older: the chat should be refused with "their
   app runs an older version of the protocol", not hang.

## Android 0.7.0-experimental.rc.234-untested — 2026-12-30 — release candidate: production, not yet independently audited

Client 10.33.4, Rust core 0.16.5 and desktop 0.17.3 (below). Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194.
Maintenance round 9. Device test note: nothing a phone shows or does
changes; only what it writes to the system log.

- **The released APK no longer writes what Python prints to the system log
  (logcat)** (docs/SECURITY_ISSUES.md I3). The voice engine's call lines
  could name the person called and carried short fingerprints of the call's
  keys, and `adb` and apps allowed to read the log could see them. The
  diagnostic report keeps what it needs, as codes; the debug APK keeps the
  log for diagnosis.
- **A new fuzzer for secure groups**: every message posted to a room and
  every published key package now goes through coverage-guided fuzzing too
  (millions of runs here, no crash; CI runs it weekly).

## Desktop 0.18.0 — 2026-12-30 — pre-release

With Android rc.235, client 10.34.0 and Rust core 0.17.0 (above): the same
handshake fix (K1), so a desktop before 0.18.0 cannot chat with this one,
and the same contact requests (P4). Still pre-release; the last full device
checklist was run on rc.194.

- The People pane's request card tells a question from a grant: a
  stranger's request offers Accept and Refuse; someone you added, approved
  at once, says "can now see when you are online" with Revoke and OK.
  Device test: add a contact from a phone and from the desktop, both ways.

## Desktop 0.17.3 — 2026-12-30 — pre-release

Desktop only: the Android app stays rc.233 (client 10.33.4, Rust core
0.16.5), and no APK is published for this. Still pre-release; the last full
device checklist was run on rc.194. Maintenance round 9.

- **The viewer could be made to delete the user's own files** on a machine
  shared with another account (docs/SECURITY_ISSUES.md V2). Without a login
  session directory the viewer keeps its decrypted copy in /dev/shm, under a
  name another account could create first, as a link to one of the user's
  folders. The viewer emptied that folder before and after each file, and
  Wipe & Exit deleted it. Now the viewer uses the directory only when it is a
  real directory of the user's own, made private first, and nothing ever
  follows a link out of it. Device test: open a received picture on the
  desktop, close it, then Wipe & Exit, as before.

## Android 0.7.0-experimental.rc.233-untested — 2026-12-30 — release candidate: production, not yet independently audited

Client 10.33.4, Rust core 0.16.5 and desktop 0.17.2 unchanged. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194. Two
changes a phone shows, both found or asked for on 2026-12-30 (owner:
"actively look for new methods to attack and bypass our code", "obscure end
user device scanning our app or screen recording"). Device test notes below.

- **The built-in I2P router, always** (docs/SECURITY_ISSUES.md N2). An I2P
  app already running on the phone was used first, whenever something
  answered on its port. Any app on a phone can answer there, pretend to be a
  router and carry the whole connection. The app now uses its own router
  whenever it has one. Device test: with i2pd or the I2P app running, sign
  in: the app starts its own router, and the first sign-in after updating
  waits while it joins I2P.
- **What screen protection did not cover** (V1). Screenshots and recordings
  were already blank. Now also: on Android 14 or newer, only real assistive
  tools (TalkBack and the like) can read the app's screens, so other
  accessibility apps see nothing; on Android 12 or newer, other apps'
  floating windows are hidden while the app is open; and every text field
  asks the keyboard not to learn what is typed (Gboard shows its incognito
  sign). Device test: TalkBack still reads the app; a floating window
  disappears while the app is in front; Gboard shows incognito.

## Android 0.7.0-experimental.rc.232-untested — 2026-12-30 — release candidate: production, not yet independently audited

The app is rc.231's: client 10.33.4, Rust core 0.16.5 and desktop 0.17.2,
unchanged, and nothing a device does is different. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and the
last full device checklist was run on rc.194. Released because this round
changes the Android build's Gradle wrapper, which publishes, and the rc
number rises with every published APK. Maintenance round 8, continued.

- **The Gradle that builds the APK is pinned by its SHA-256** (C6). The
  wrapper downloaded Gradle 8.14.3 checked by HTTPS alone; it now refuses
  any file but the one whose SHA-256 Gradle publishes, and a CI check fails
  if the pin and Gradle's published value ever differ. This APK is the
  first built with the check.

## Android 0.7.0-experimental.rc.231-untested — 2026-12-30 — release candidate: production, not yet independently audited

The app is rc.230's: client 10.33.4, Rust core 0.16.5 and desktop 0.17.2,
unchanged. Still `-experimental` and `-untested`: rc.218's group call fixes
are not yet tried on devices, and the last full device checklist was run on
rc.194. Released because this round changes the Android workflow, which
publishes, and the rc number rises with every published APK. Maintenance
round 8, continued. Device test note: the Rust core in this APK is packaged
by maturin 1.13.3 instead of 1.17.3. The code is the same, but this is the
first APK from that build tool, so the usual checklist applies.

- **The tool that packages the Rust core is pinned.** It floated to the
  newest release, so rc.229 was built with one published the day before.
  It is now 1.13.3, the version the installers and the Qubes build use, and
  the test suite runs on the Python package versions the APK ships.
- **A Python advisory audit** now runs on every change to a Python pin and
  weekly (nothing found today), and the Qubes build's locks match what its
  fetcher downloads again.
- **Presence subscriptions**: recorded, not changed. The app approves every
  request by default, as asked; docs/SECURITY_ISSUES.md P4 describes the
  more private option. The Android app's backup, screen, notification and
  file-sharing settings were reviewed and need nothing.

## Android 0.7.0-experimental.rc.230-untested — 2026-12-30 — release candidate: production, not yet independently audited

Client 10.33.4; Rust core 0.16.5 and desktop 0.17.2 unchanged. Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet tried
on devices, and the last full device checklist was run on rc.194.
Maintenance round 8, continued. Device test note: nothing a phone shows or
does changes in this rc; the one client change is in what the terminal
clients print.

- **Terminal output: Unicode's bidirectional controls are removed** from
  everything a peer or a server controls (nicks, topics, quit reasons,
  messages) before it is printed. On a terminal that lays text out by
  direction, one could reverse or move the rest of a line, the client's own
  words included ("Trojan Source"). Right-to-left script is untouched.
- **A broken build fixed**: a new MLS test tripped a lint that Rust/build.sh
  checks before installing, so from rc.228 every installer job failed
  (Termux, Ubuntu, and the desktop installer on seven distributions).
  Fixed, and CI now runs that lint before the installers do.
- **Dependabot** reads its configuration from main, so the gradle/actions 6
  refusal applies from the next merge there. It may no longer move the Rust
  toolchain pins, which it got wrong in #37. #35, #36 and #37 are not merged.

## Android 0.7.0-experimental.rc.229-untested — 2026-12-30 — release candidate: production, not yet independently audited

The app is rc.228's: client 10.33.3, Rust core 0.16.5 and desktop 0.17.2,
unchanged, and nothing a device does is different. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and the
last full device checklist was run on rc.194. Released because this round
changes the Android workflow, which publishes, and the rc number rises with
every published APK. Maintenance round 8, continued.

- **Every CI action runs at a fixed commit**, GitHub's own included (C1's
  residual), at their current majors: checkout and setup-python 7, cache and
  setup-java 6, upload-artifact 7, download-artifact 8. This APK is the first
  built with them. A downloaded artifact whose digest does not match is now
  an error, not a warning.
- **ML-KEM decapsulation is timed** (D1): on the shipped ml-kem 0.3.7,
  accepted and rejected ciphertexts, and the message a ciphertext carries,
  take the same time (max |t| 2.7 or less), and a control with a
  variable-time check shows (|t| 28 to 192). CI runs it on x86-64 and ARM64.
- **The held ml-kem 0.3.8 and keccak 0.2.4 go through the same checks in
  CI**, in a copy of the tree that is thrown away, so the evidence D1 asks
  for builds up without shipping them. In a local run on x86-64 with
  AVX-512 they pass the NIST vectors, the differential tests and the timing
  check. They stay held.

## Android 0.7.0-experimental.rc.228-untested — 2026-12-30 — release candidate: production, not yet independently audited

The app is rc.227's: client 10.33.3, Rust core 0.16.5 and desktop 0.17.2,
unchanged, and nothing a device does is different. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and the
last full device checklist was run on rc.194. Released because this round
changes the Android workflow and the MLS crate's manifest, which publish,
and the rc number rises with every published APK. Maintenance round 8,
continued.

- **D5 reviewed**: openmls 0.10.0's changes hold no security fix this build
  needs, so 0.9.2 stays (docs/SECURITY_ISSUES.md D5). The one weakness both
  versions share, a variable-time check on plaintext handshake messages, is
  unreachable here: secure groups accept encrypted ones only, now held by a
  test.
- **Hostile input into secure groups**: new tests send mutated room
  messages, Welcomes, key packages and members' key publications to the MLS
  code. Every one is refused and none crashes the app. No fault was found.
- **The MLS crate's own tests build with overflow checks on**, as the apps
  do. Before, an overflow that a peer's bytes could reach would have passed
  CI and aborted the app.
- **D2 measured on ARM64**, the phones' architecture: SMP's exponentiation
  shows no exponent dependence there either (max |t| 2.1).
- **The Android build no longer runs for the MLS crate's integration
  tests**, which no app build compiles.

## Android 0.7.0-experimental.rc.227-untested — 2026-12-30 — release candidate: production, not yet independently audited

The app is rc.226's: client 10.33.3, Rust core 0.16.5 and desktop 0.17.2,
unchanged, and nothing a device does is different. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and the
last full device checklist was run on rc.194. Released because this round
changes the Android workflow, which publishes, and the rc number rises with
every published APK. Maintenance round 8, the first after the owner
delegated the open decisions (2026-12-29: "select most secure options for
answers and proceed").

- **D1 to D5 decided**, each the most secure option (docs/SECURITY_ISSUES.md):
  ml-kem and keccak held; overflow checks kept on; the MLS key derivation
  kept; gradle/actions 6 refused (Dependabot ignores it); openmls 0.9.2 kept
  until 0.10's changes are reviewed.
- **D2 measured**: SMP's secret-exponent exponentiation, timed with the
  dudect harness as the core is built, shows no dependence on the exponent
  (max |t| 2.1 and 1.3 on x86-64; 0.6 with overflow checks off; a
  variable-time control 103.5 and 185.8). The ACVP job now runs it on ARM64
  as well. The harness's own crash on a complete separation of the two
  classes is fixed.
- **The Android build no longer runs for the audit and fuzz crates**, which
  the APK never builds.

## Android 0.7.0-experimental.rc.226-untested — 2026-12-29 — release candidate: production, not yet independently audited

The app is rc.225's: client 10.33.3, Rust core 0.16.5 and desktop 0.17.2,
unchanged, and so is everything a device does. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and the
last full device checklist was run on rc.194. Released only because a fix
to the build's checksum list publishes a new APK, and the rc number rises
with every published one.

- **Android dependency verification: the last missing checksums** (C2).
  rc.225's first strict run stopped on three BOM files the writing run had
  not recorded (junit-bom 5.9.2 and 5.9.3, kotlinx-coroutines-bom 1.8.0), and
  its screenshots job on two parent POMs (bc-jdk18on-bom 1.86.2,
  guava-parent 33.7.2-jre). Each was fetched from Maven Central and checked
  against the checksum Maven Central publishes beside it before being added;
  the list says so in each entry. Re-running Gradle unverified to collect
  them was ruled out: that would run unchecked build plugins in jobs that
  can hold the signing key.
- The checksums job no longer fails when there is nothing to merge.

## Android 0.7.0-experimental.rc.225-untested — 2026-12-29 — release candidate: production, not yet independently audited

Client 10.33.3, Rust core 0.16.5 and desktop 0.17.2, unchanged. Talks to
rc.224 back to rc.217: the protocol and the wire format are unchanged.
Still `-experimental` and `-untested`: rc.218's group call fixes are not
yet tried on devices, and the last full device checklist was run on rc.194.
Maintenance round 4's follow-up and round 5's Android audit.

**On devices, when the owner is back:** on Android 13 or later, copy a
message (its ⋯ menu, Copy) and a location pin (Copy): the system's preview
should show the text hidden, and pasting should give it whole. Nothing else
should differ from rc.224.

- **A copied message or place is marked sensitive.** The app's FLAG_SECURE
  keeps conversations out of screenshots, but from Android 13 the system
  previews whatever is copied, outside the app's window. Copies now carry
  ClipDescription.EXTRA_IS_SENSITIVE (`ui/SensitiveClipboard.kt`), and
  `tests/test_android_clipboard_sensitive.py` fails on any clipboard write
  that does not. The rest of the Android audit (exported components,
  PendingIntents, isolated decoders, FileProvider paths, backup rules,
  storage, logging) needed no change.
- **The Android build verifies every Gradle download** (docs/SECURITY_ISSUES.md
  C2, resolved). `android/gradle/verification-metadata.xml` holds the 852
  SHA-256 checksums that rc.224's five Gradle jobs saw, merged without a
  conflict and read back from the CI log with the checksum the runner
  printed. Every Android Gradle run now uses `--dependency-verification
  strict`, as the desktop's has. Each Gradle dependency upgrade now needs
  the file refreshed.

## Android 0.7.0-experimental.rc.224-untested — 2026-12-29 — release candidate: production, not yet independently audited

Client 10.33.3 (logging only), Rust core 0.16.5 and desktop 0.17.2,
unchanged. Talks to rc.223 back to rc.217: the protocol and the wire format
are unchanged. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 4. Nothing on the phones should differ
from rc.223: the engine's two changed lines are debug lines, and the app
gives the engine no logger.

- **No peer identity in the IRC client's debug log** (docs/SECURITY_ISSUES.md
  I1). With `--debug`, `~/.otrv4/logs/otrv4plus.log`, written outside the
  transcript's allowlist, named every peer, every incoming line's
  `nick!user@host` (a host, an IP address or an I2P destination) and the
  server. It now writes a per-run label for each: stable within the run,
  a keyed hash under a key that is never stored. The engine's debug lines no
  longer name the peer. `tests/test_log_identities.py` also fails on any
  logging call in the clients or bridges that formats a bare identity.
- **Android dependency verification, step 2a** (C2). This environment cannot
  download workflow artifacts, so a new `checksums` job in `android.yml`
  merges the five Gradle jobs' checksums on the runner and prints the file
  to commit (`.github/scripts/merge-verification-metadata.py`). The script
  keeps Gradle's layout byte for byte, and refuses two different checksums
  for one artifact. Committing the file, after which every Android Gradle
  run verifies strictly, is the next step.
- Dependabot #36 replaces #24 with the same seven Actions upgrades, and
  `gradle/actions/setup-gradle` goes to 6.5.0, which brings the proprietary
  caching component (D4): not merged.

## Android 0.7.0-experimental.rc.223-untested — 2026-12-29 — release candidate: production, not yet independently audited

Client 10.33.2 and desktop 0.17.2, unchanged. Rust core 0.16.5: its own
code is 0.16.1's; the number rises for its dependencies (two compile-time
crates). Talks to rc.222 back to rc.217: the protocol and the wire format
are unchanged. Still `-experimental` and `-untested`: rc.218's group call
fixes are not yet tried on devices, and the last full device checklist was
run on rc.194. Maintenance round 3, on CI and the supply chain. Nothing on
the phones should differ from rc.222.

- **Third-party CI actions are pinned to commits** (docs/SECURITY_ISSUES.md
  C1). `dtolnay/rust-toolchain` ran on movable branches and
  `gradle/actions/setup-gradle` on a movable tag, in the jobs that build,
  sign and publish the APK. They are now pinned to the commits those refs
  resolved to in this repository's own runs, with a test that fails on any
  unpinned third-party action. Token permissions were audited and need no
  change: contents: read everywhere except the publish job (contents:
  write) and the Opus fuzz job (issues: write).
- **Android Gradle dependency verification, step 1** (C2). The Android
  build verified none of its Gradle downloads; the desktop's verifies all
  of them. Each Android Gradle job now writes the SHA-256 of everything it
  downloads and uploads it. Once the merged file is reviewed and committed,
  every run verifies strictly, failing closed. Tested by
  `tests/test_android_gradle_dependency_verification.py`.
- **The core's tests run on ARM64 too**, the phones' architecture: there
  AES-GCM, SHA-2 and SHA-3 use the ARMv8 instructions, which the ARM64
  runner has. So `aead_known_answers` and the RFC 8032 and RFC 7748
  vectors now check the code the phones run.
- **proc-macro2 1.0.113 and syn 3.0.12** (compile time only), in every
  lockfile, with NOTICE regenerated. Still held: keccak (D1), cc (it builds
  the Opus codec; waits for a device test of calls).

## Android 0.7.0-experimental.rc.222-untested — 2026-12-28 — release candidate: production, not yet independently audited

Client 10.33.2 and desktop 0.17.2, unchanged. Rust core 0.16.4: its own
code is 0.16.1's (one comment in the vendored openmls_traits corrected);
the number rises for its dependencies. Talks to rc.221 back to rc.217: the
protocol and the wire format are unchanged. Still `-experimental` and
`-untested`: rc.218's group call fixes are not yet tried on devices, and
the last full device checklist was run on rc.194. Maintenance round 2.

**On devices, when the owner is back:** nothing should look different. The
crates below are under every message, call and file: send a 1:1 message, a
file and a group message, and make a call. Each should work as on rc.221.

- **Rust crate upgrades**, one family per commit, every lockfile, NOTICE
  regenerated; each changelog and source diff read:
  - cpufeatures 0.3.2, which picks the hardware AES, SHA-2 and SHA-3 code,
    now needs every bit of a grouped ARM feature on Android and trusts
    only NEON, CRC, AES and SHA-2 on an Exynos 9810, whose cores differ.
    That makes illegal-instruction crashes from a misdetected feature less
    likely.
  - ctutils 0.4.9 (a constant-time lookup's counter could overflow),
    block-buffer 0.12.3 (a soundness fix), hybrid-array 0.4.16, cipher
    0.5.3 (AES-GCM's counter mode, checked against known answers),
    zerocopy 0.8.66, openmls_serialization_helpers 0.1.1, thiserror 2.0.27.
  - Not taken: keccak 0.2.3 and later, which add AVX2 and AVX-512 code and
    rework the ARM SHA-3-instruction code (D1); the wasm-bindgen family,
    whose new js-sys would add tokio to the lockfile for a target never
    built; cc, which builds the Opus codec, until calls can be tested on
    devices; crates in no shipped build.
- **AES-256-GCM known-answer test** (`aead_known_answers`): the GCM
  specification's AES-256 test cases and a 1000-byte message from OpenSSL.
  The tests before it were round trips, which a wrong but repeatable
  keystream would pass. Run here with AES-NI and with the portable AES.
- **The vendored OpenMLS records are exact again**, with a test. The
  recorded diff for openmls_traits did not apply, and it disagreed with
  the source over a comment: SHA2-384 against SHA2-512, and the suite
  hashes with SHA-512. `tests/test_vendored_openmls_matches_record.py` now
  takes each diff out of the vendored crate and checks the crates.io
  0.6.0 tree by hash.
- **CI**: the ACVP job prints the runner's CPU features that pick the
  Keccak and AES code, so a green ARM64 run says which code it checked.
- **Written up for the owner** (docs/SECURITY_ISSUES.md): D1 now covers
  keccak, and records that keccak 0.2.2, already shipped, uses the ARMv8
  SHA-3 instructions (docs/DEVELOPMENT.md corrected). D4: Dependabot #24's
  gradle/actions v6 bundles a proprietary caching component whose terms
  the upgrade accepts, in six CI jobs including the one that would hold
  the release key; not taken. D5: openmls 0.10 (Dependabot #35) is an API
  migration with the hybrid suite's patch to redo and Rust 1.94; not taken.
- Dependabot alerts are switched off in the repository's settings; only
  the owner can turn them on.

## Android 0.7.0-experimental.rc.221-untested — 2026-12-28 — release candidate: production, not yet independently audited

Client 10.33.2 and desktop 0.17.2, unchanged. Rust core 0.16.3: its own
code is 0.16.1's; the number rises for its dependencies, as in 0.16.2.
Talks to rc.220, rc.219, rc.218 and rc.217: the protocol and the wire
format are unchanged. Still `-experimental` and `-untested`, for the
reasons rc.220 gives. Maintenance round 1, continued: a test-only change
under Rust/ would otherwise have republished rc.220 with different
contents, so this round's last commits go out as their own release
candidate.

- **thiserror 2.0.24 and libc 0.2.192** (Dependabot #33, and #34 in
  part), in every lockfile, with NOTICE regenerated. thiserror's change is
  to its derive macro's format-string parsing, at compile time. libc adds
  bindings; on the phones' Android aarch64 the getrandom syscall number
  is unchanged.
- **The MLS tests' HPKE cross-check runs against hpke-rs 0.8.3** (test
  only, never shipped; Dependabot #30's failure). hpke-rs 0.8 derives
  ML-KEM key pairs by draft-ietf-hpke-pq's labelled DeriveKeyPair by
  default. Ours is the unlabelled form, which 0.8 keeps behind its
  deprecated `draft-connolly-cfrg-hpke-mlkem` feature. The tests enable
  it, so they still check what ships: written up for the owner as
  docs/SECURITY_ISSUES.md D3 (interoperability only; changing it would be
  a wire change). The `Rust/mls/src/hpke.rs` header comment now says which
  derivation it is: a comment only, no code change.
- **Not taken:** Dependabot #34's ml-kem 0.3.8 (D1) and openmls 0.10.0.
  openmls 0.10.0 needs the vendored, patched `openmls_traits` redone for
  0.7.0, and Rust 1.94 where 1.91 is the minimum now: an API migration,
  written up for the owner later, not landed in a maintenance round.

## Android 0.7.0-experimental.rc.220-untested — 2026-12-28 — release candidate: production, not yet independently audited

Client 10.33.2 and desktop 0.17.2, unchanged. Rust core 0.16.2: its own
code is 0.16.1's, and the number rises for its dependencies, as it did for
the RustSec update in 0.16.1. Talks to rc.219, rc.218 and rc.217: the
protocol and the wire format are unchanged, and the NIST vectors and the
byte-for-byte checks against the PQClean bindings pass. The first of the
maintenance rounds the owner asked for while away ("use all credits at 5hr
intervals performing audits, maintaince and rust crate upgrades"). Still
`-experimental` and `-untested`: rc.218's group call fixes are not yet
tried on devices, and the last full device checklist was run on rc.194.

- **Rust crate upgrades (2026-12-28; maintenance round 1).** One crate
  family per commit, each in the core, MLS, audit and fuzz lockfiles
  together, with NOTICE regenerated. Dependabot's #21 and #30 had updated
  one lockfile each, which is why their checks failed. Each release's
  changelog and source diff was read before taking it.
  - sha2 0.11.3; rand 0.10.5 and getrandom 0.4.4; crypto-bigint 0.7.12;
    ed448-goldilocks-plus 0.18.2: fixes for other targets and functions
    this project does not use, a constant-time fix in crypto-bigint's
    boxed types (SMP uses the fixed-size ones), and refactors with the same
    results.
  - ml-kem 0.3.7, ml-dsa 0.1.3, module-lattice 0.2.7: timing fixes for
    Cortex-M3 and RV32I, and new arithmetic on every target (16-bit NTT in
    ml-kem, Montgomery arithmetic in ml-dsa). The NIST ACVP vectors for
    ML-KEM-1024 and ML-DSA-87 and the PQClean differential tests pass on
    it.
  - ml-kem is pinned to exactly 0.3.7. 0.3.8 adds AVX2 and NEON code with
    20 `unsafe` blocks, where every earlier release has none, and the
    phones would take the NEON path: the owner's decision,
    docs/SECURITY_ISSUES.md D1.
  - hpke-rs 0.8 (MLS tests only, never shipped) changed the trait the
    cross-check backend implements; the port waits for a later round.
- **CI runs the NIST vectors on ARM64 as well as x86-64**, the phones'
  architecture, and the PQClean differential tests, which no workflow ran
  before (`acvp.yml`).
- **Written up for the owner, not changed** (docs/SECURITY_ISSUES.md):
  D1, the ml-kem hold; D2, the release profile's `overflow-checks = true`
  reaching every crate, crypto-bigint included, whose 0.7.12 documents
  that its constant-time behaviour assumes them off.

## Android 0.7.0-experimental.rc.219-untested — 2026-12-27 — release candidate: production, not yet independently audited

Client 10.33.2, Rust core 0.16.1, desktop 0.17.2: all unchanged, because
the app's code is rc.218's. Talks to rc.218 and rc.217: the protocol and
the wire format are unchanged. What is new is how everything is installed:
the desktop installer on every Linux it knows (CachyOS included, from fish),
the terminal clients on a fresh Termux and a fresh Ubuntu, and `build.sh`'s
messages. The APK is rebuilt at the owner's request ("Rebuild and we can
test the new upgraded version"), so that the one on the Releases page is
this tree's. It keeps `-experimental` and `-untested`
(docs/VERSIONING.md): rc.218's six group call fixes are not yet tried on
devices, and the last full device checklist was run on rc.194.

- **build.sh says what is missing before the compile, with each
  system's package (2026-12-27).**
  - The Rust tests link `libpython3.X.so`, which Debian and Ubuntu ship
    only in `python3-dev` (Fedora and openSUSE in `python3-devel`).
    Without it the build failed at link time, after the whole compile.
    `build.sh` now checks first, for a Python built shared as every
    distribution's is, and names the package.
  - A failed `pip install` of slixmpp said "(network?)". On Termux it now
    says `pkg install cmake`, which pycares's build needs, and points at
    pip's error.
  - Its hints name Arch, Fedora, openSUSE and Void packages as well as
    Debian's and Ubuntu's, and its Termux line is the README's.
- **Terminal clients: a fresh Termux and a fresh Ubuntu, as the README
  says (2026-12-25; owner: "we also install on android termux"). On `dev`
  only. CI built both from the README's own lines.**
  - No job ran `build.sh`'s Termux path, and the README's steps no longer
    worked on a new install. On a fresh Termux, pip finds no Android wheel
    of pycares, slixmpp's DNS library, and its build needs CMake. On a
    fresh Ubuntu, the Rust tests link `libpython3.X.so`, which only
    `python3-dev` has. A system that already had these installed would not
    show either. The Termux line now has `cmake` and the Ubuntu line
    `python3-dev`, in the README, TECHNICAL, DEVELOPMENT and the
    stress-test guide.
  - Any other Linux: the terminal-client steps say to run
    `desktop/install.sh --no-run` after the clone, which installs everything
    and runs `build.sh`.
  - CI: `terminal.yml` reads the README's Termux and Ubuntu commands and
    runs them as written, on a clean Termux (`termux/termux-docker`,
    x86_64) and a clean Ubuntu 24.04, then `build.sh` to `BUILD OK`, then
    starts both clients. Its first Termux run failed on pycares as above,
    and passed with `cmake`: Python 3.14, Rust 1.100, maturin compiled on
    the device, Android API level 24, 25 min. Ubuntu passed.
  - DEVELOPMENT.md's build step was the old `cargo build` and
    `cp ../otrv4_core.so` recipe, which `build.sh` removes as a shadowing
    copy; it now points to `build.sh`.
- **Desktop installer: it installs everything itself, the I2P router
  included (2026-12-19; owner's request: "auto detect and install on
  correct system whatsoever is needed all dependcies etc even i2pd if
  desktop hasn't got it yet"). On `dev` only.**
  - It works out the system from `/etc/os-release` (and the package
    manager it finds), then installs in three steps: the packages the build
    and the app need; a JDK 21 if there is none; and i2pd if no I2P router
    is running, which it then starts, and at every boot (systemd or
    runit). All the sudo (or doas) questions come before the build.
  - A router already running is left alone: an i2pd or Java I2P process, or
    anything on 127.0.0.1:7656, the SAM bridge the app uses. A masked
    `i2pd.service` is never started: a server's host runs its own router
    and keeps the stock one masked (owner, 2026-10-20). Before, the
    installer only printed `sudo systemctl enable --now i2pd`.
  - Fedora 45 packages neither JDK 21 nor i2pd. The installer now gets both
    itself: Temurin 21 from the Adoptium repository that Fedora provides,
    enabled so that Temurin updates with the system, and i2pd from i2pd's
    own COPR repository, `supervillain/i2pd`, the one i2pd's install guide
    names for Fedora.
  - Void Linux (xbps) joins apt, pacman, dnf and zypper. Ubuntu and Debian
    also get `libnotify-bin` (`notify-send`), which not every desktop has.
  - It stops early, and says why, where it cannot install: musl systems
    (Alpine), and image-based ones (Fedora Silverblue, Kinoite and Bazzite,
    SteamOS, openSUSE Aeon), which it sends to a distrobox container.
    Mageia, OpenMandriva and PCLinuxOS, which have dnf or apt-get with other
    package names, are not taken for Fedora or Debian. On Gentoo it gives
    the `emerge` line.
  - CI: a clean Void Linux container joins the others. Fedora's job no
    longer installs Temurin first: the installer must. Every container
    checks that i2pd was installed. The runner job masks i2pd before it
    starts, so that GitHub's machine never runs an I2P router, and checks
    that the installer then leaves it stopped. Tests: 26 mutations of the
    installer, all caught.
- **Desktop installer: Arch Linux and CachyOS, Fedora, openSUSE, any other
  Linux, and fish (2026-12-19; owner's request: a CachyOS desktop for the
  next group call test, then "try to support all systems but not
  windows"). On `dev` only; not yet run on a CachyOS machine. CI ran the
  whole install on a clean Arch Linux from a fish login: Arch's Rust
  1.100, Python 3.14, JDK 27 as the default java, `BUILD OK`.**
  - `desktop/install.sh` stopped at once on anything without apt: "this
    script is for Ubuntu/Debian (apt)".
  - Now it installs the same set with pacman (Arch, CachyOS), dnf (Fedora)
    or zypper (openSUSE). With pacman it never runs `-Sy`, a partial
    upgrade, and takes Arch's own Rust; with dnf and zypper, i2pd is
    optional, since not every release packages it. On any other
    distribution it installs nothing, checks for what the build needs and
    names what is missing.
  - Every list now has Python's development files: apt `python3-dev`, dnf
    and zypper `python3-devel` (Arch's `python` has them). The Rust core
    links `libpython3.X.so` when `Rust/build.sh` runs its tests, and only
    those packages have it. openSUSE failed without it. On Ubuntu 24.04 it
    is in `libpython3.12-dev`, which nothing the old list installs pulls in,
    so a fresh Ubuntu would have failed the same way; CI's Ubuntu runner
    has it already, which hid this.
  - The app is built and run with JDK 21 even when the default `java` is
    newer: Gradle 8.14 does not run on a JDK newer than 24, which a rolling
    system may have as its default. Fedora 45 no longer packages JDK 21, so
    with dnf the JDK was installed only when none was there, and otherwise
    the installer stopped with the two commands that install Temurin 21
    from the Adoptium repository Fedora provides (the entry above: it now
    installs Temurin itself).
  - It is started with `bash` from any shell. When `~/.local/bin` is not on
    PATH it says how to add it: in fish, `fish_add_path ~/.local/bin`.
  - macOS, the BSDs and Linux on ARM are refused before anything is
    installed, with the reason: the app's graphics library (Skia) is native
    code, and the verified dependencies list it for Linux x86_64 only. On
    macOS the app also has no sound path (PulseAudio) or notifications.
  - `--help` printed the header one line short.
  - The README's "running the same line again updates it" was wrong: on a
    second run `git clone` fails and the line stops. It now says to run
    `install.sh` again.
  - CI runs the installer in clean Ubuntu 24.04, Debian 13, Arch Linux,
    Fedora and openSUSE Tumbleweed containers, started from a fish login,
    with a newer JDK as Arch's default java (`desktop.yml`,
    `install-distros`). `tests/test_install_arch.py` runs the steps before
    the build against stand-in package managers; 17 mutations, all caught.
## Android 0.7.0-experimental.rc.218-untested — 2026-12-16 — release candidate: production, not yet independently audited

Client 10.33.2, Rust core 0.16.1, desktop 0.17.2. Talks to rc.217: the
protocol and the wire format are unchanged. Six group call fixes, none yet
tried on devices, so the APK keeps `-experimental` and `-untested`
(docs/VERSIONING.md); the last full device checklist was run on rc.194.
The Rust core's code is the same as in the last rc.217 build on `main`. Its
number rises because that code changed after 0.16.0 was set: the Rust core
review of 2026-12-03 and the RustSec update of 2026-12-13, both under
rc.217 below. **Merged to `main` on 2026-12-18 at the owner's request**,
before these fixes were tried on devices, with the desktop's Delete chat and
the documentation corrections below.

**Tried on devices on the evening of 2026-12-16** (all three on 44d71ed,
which has the last three fixes below, each with a diagnostic report): new
accounts on both phones, an encrypted group verified with SMP and a vouch,
and a three-way call of 1 min 40 s. At the start the desktop and the
Android 15 phone could not hear each other. Both rebuilt their connection,
and within about 25 s that line was good. But the line between the phones,
fine until then, carried almost nothing either way from the Android 15
phone's rebuild until the Pixel hung up 34 s later. The call was too short
for a key change, and everyone hung up, so two of those three fixes were
not exercised and the third did not act (docs/ROADMAP.md). The first three
below answer what it showed.

**Verification run on this tree:** Python 9459 passed, 36 skipped (the
whole suite, 21 min); Rust core 253 passed, and 253 with the `mls`
feature (`--release --locked`); `cargo metadata --locked` accepts the
three lockfiles that name the core. Ruff clean. Not run here: Clippy,
the MLS crate's own tests, `cargo audit` and the app builds, which CI
runs on the push.

- **Documentation checked against the code (2026-12-18; owner's request).**
  No code change.
  - SECURITY.md and docs/SECURITY_INVARIANTS.md named the voice ML-KEM key
    and shared secrets, and the identity key file, as held in Python. They
    have been Rust's since Android 0.6.0 and 0.7.0. The audit handoff,
    MIGRATION, FEATURES and other pages had stale statements of the same kind:
    voice on Python's `cryptography`, the retired PQClean crates, old crate
    versions and an old Rust minimum (1.91 now).
  - README, TECHNICAL and FEATURES say plainly which post-quantum primitives
    each part uses: 1:1 chat and calls, X448 + ML-KEM-1024; groups, X448 +
    ML-KEM-1024 and Ed448 + ML-DSA-87; SMP, ML-KEM-1024 + ML-DSA-87.
  - TECHNICAL's status and history describe the apps as they are (both
    working; group calls tested; voice at 24 kHz; protocol v3), and dated
    reports that read as current have a dated note.
- **Desktop: Delete chat (2026-12-17; owner's request). After the rc.218
  APK; not yet tried on the desktop.**
  - The Android app could delete a chat (a long press on its row); the
    desktop had no way to.
  - Now the desktop can: right-click a chat in the list (**Delete chat…**)
    or click the bin in the open chat's header, then confirm. Same words
    and rules as Android (`ChatDeletion`). The conversation's messages go
    from this window and the contact stays. A plain room you are in can be
    left at the same time, never destroyed. Nothing is deleted on the
    server, and the notice says what the server keeps (`archive_support`,
    newly allowed through the desktop's engine host).
  - An encrypted group is not left from this dialog: that is Leave group,
    on its members' panel. The desktop keeps no history on disk, so a
    contact still on the contact list gets an empty row back when the app
    next starts (docs/ANDROID_CHAT_DELETION.md).
- **Group calls: the report says when a member moved, and when a repair
  had to wait (2026-12-16; the evening device test of 2026-12-16). Not
  yet tried on devices.**
  - In that test, the only sign that the Pixel had the Android 15 phone's
    new address was its view of that line starting again. A repair held
    back by the rebuild limit (2 in any 5 minutes, 60 s apart) left no
    line at all.
  - Now `participant_moved` says that a member's address changed. It names
    the member by an alias and says whether the old address is still sent
    to (below), never either address. `line_poor_held` (a bad line) or
    `receive_stalled_held` (silence) says once that a rebuild was due but
    had to wait: why, and the seconds until one is allowed (`wait_s`). It
    is said again only after the line mended or a rebuild started. Report
    lines only: what the app does in a call is unchanged.
- **Group calls: a rebuild keeps the old connection for 45 s (2026-12-16;
  the evening device test of 2026-12-16). Not yet tried on
  devices.**
  - A rebuild closed the old connection the moment the new one was up, so
    every line of the member who rebuilt started again, not only the bad
    one. In that test the Pixel had the Android 15 phone's new address
    within 8 s but reached it only about 30 s later, and the two phones,
    fine until then, heard almost nothing of each other all that time.
  - Now the old connection stays open for 45 s after a rebuild. It still
    receives, every frame goes out on it too, and the others send to both
    of that member's addresses for those 45 s, so a line that worked keeps
    working while the new one is found. The same encrypted packet goes
    both ways: nothing is encrypted twice, so no nonce is used twice, and
    no message changes. A copy that arrives both ways is played once and
    counted as `rx_dup`; `rx_kept` and `tx_kept` count what came in and
    went out on the old connection. It costs twice the traffic to and from
    that member for 45 s. Nothing goes to the old address of a member who
    has left the call, nor to one learned while our own connection was
    down or had just come back: that move is of unknown age.
- **Group calls: one bad line at the start of a call is rebuilt from one
  end (2026-12-16; the evening device test of 2026-12-16). Not yet tried on devices.**
  - From the start of that three-way call the desktop and the Android 15
    phone could not hear each other. The Pixel had joined 10 s before and
    no report of its counted yet, so each end had only the other's report,
    and both rebuilt their connection for "nobody hears me". The second
    rebuild cut that phone's good line to the Pixel for about 30 s.
  - Now, with two or more others in the call who report (or whose first
    report may still come), "nobody hears me" needs two of them. One
    report alone, poor both ways, is a broken pair: the end whose account
    sorts first rebuilds first, the other only if the pair is still poor
    four reports later. With one other in the call, or others that never
    report (older versions), one report decides, as before.
- **Group calls: two members who cannot hear each other are repaired
  (2026-12-16; the device test of 2026-12-16). Not yet seen
  working on devices.**
  - For the first 100 s of a three-way call the Pixel heard none of the
    desktop, and the desktop a fifth of the Pixel, then none; both heard
    the other phone well, and it them. The repair acted only when everyone
    heard us poorly or we heard everyone poorly, so neither side repaired
    until the Pixel's other line dipped too.
  - Now a member we hear poorly who also hears us poorly, for two reports
    in a row (about 20 s), is a broken pair. One side rebuilds its
    connection first, the one whose account sorts first, so the rest of
    the call loses one side's audio for a moment, not both. The other side
    rebuilds only if the pair is still poor four reports after that. Within
    the same limit as every rebuild: 2 in any 5 minutes, 60 s apart. The
    report calls it `line_poor` with `why=poor_pair`.
  - It did not act in the evening test. The bad line at the start was
    rebuilt from both ends by the older rule, because each end had only
    the other's report so far. The line between the phones that the second
    rebuild broke came back by itself after about 30 s, before this rule
    could act: it measures a line afresh after a member moves, and a member
    that has just rebuilt waits 60 s.
- **Group calls: a member whose app stops mid-call is taken out of the
  call (2026-12-16; the device test of 2026-12-16). Not yet
  seen working on devices.**
  - The desktop's app stopped 80 s into a three-way call without saying
    it was leaving. The Pixel hung up, and the other phone stayed in the
    call with the desktop listed, microphone on, for 4.5 minutes, until
    its own connection dropped. Had that held, the call would have stayed
    up until hung up.
  - Now a member from whom neither audio nor a line report has come for
    2 min 25 s (25 s to count as lost, then the 2 minutes a dropped
    connection has to come back) is taken out, as if they had hung up.
    With nobody left, the call ends 5 s later, as when everyone hangs up.
    If they come back, their join (or the "here" they send when they hear
    nobody) lets them in again.
  - Not while our own connection is down, nor for 2 min 25 s after it is
    back: their reports could not reach us. Phones on versions that send
    no line reports are never taken out this way, as before.
- **Group calls: the report says when the keys change (2026-12-16; the
  device test of 2026-12-16). Not yet seen working on devices.**
  - The key changes in that test's call cost no audio, but the diagnostic
    report could not show that one happened, or when. Now each change is
    one line, `call_keys_changed` (routine or strict, and the call's count
    of changes), and our frames moving to the new keys another,
    `call_sending_moved`. No epoch number and no key in either.

## Android 0.7.0-experimental.rc.217-untested — 2026-12-02 — release candidate: production, not yet independently audited

Client 10.33.1, Rust core 0.16.0, desktop 0.17.1. Talks to rc.216: the
protocol and the wire format are unchanged. The last full device test was
rc.194; calls were also tested on phones on rc.199 and rc.201. **Groups made before rc.194 do not work after updating;
recreate them** (docs/MIGRATION.md).

**Tried on devices on 2026-12-13** (this build, b439446: two phones and the
desktop, each with a diagnostic report): new accounts, encrypted 1:1 chats,
an encrypted group verified with SMP and a vouch, and a six-minute group
call between all three, the desktop on its own echo cancellation. **Merged
to `main` the same day at the owner's request.** The full device checklist
(files, voice notes, 1:1 calls, the app lock) was not run again, so the
APK keeps its `-untested` mark (docs/VERSIONING.md).

**And on 2026-12-16, on `dev`** (the phones on 6b2bbf3, the desktop on
7c9ddeb, each with a diagnostic report): new accounts on both phones, an
encrypted group verified with SMP and a vouch, and a group call of
6 min 45 s between all three, which tried the key-change fix below.
**Merged to `main` the same day at the owner's request** (that fix and the
RustSec dependency update). Same checklist caveat.

OTRv4+ is now described as a production release that has not been
independently audited (README; the audit status is unchanged and linked from
the top). The APK's version keeps `-experimental` and `-untested`, and its
release notes their warning, until it is tested on devices
(docs/VERSIONING.md). The
owner signed off the SMP security wording below on 2026-12-02.

- **Group calls: the key change every 2 minutes no longer costs audio
  (2026-12-13; the device test of 2026-12-13). Tried on devices on
  2026-12-16 and merged to `main` that day.**
  - Each member takes a key change when the commit reaches it through the
    room, seconds apart over I2P. The old keys were kept 2 s, so at the
    first change of a three-way call every member refused the others'
    frames for about 10 s (`rx_bad` 150–340 each), and the desktop's
    watchdog rebuilt its media session for the silence.
  - Now a routine change (the same members, each changed key its owner's
    own update) is received at once, sent under 15 s later (at once when
    someone joins the call, who holds only the new keys), and its old keys
    kept 45 s. A change that adds, removes or replaces a member stays
    strict: new keys at once, old ones kept 2 s. The interval stays 120 s.
  - Each epoch's keys are made once per call, so no frame counter starts
    over; a commit announced twice no longer ends the call either.
  - The watchdog restarts its silence clock when the call's keys change.
  - The cost: a self-update heals 15 s later, and the old epoch's frames,
    which only its members can make, are taken 45 s instead of 2 s
    (docs/MLS_SECURITY_HARDENING.md §5).
  - On devices (2026-12-16): a call of 6 min 45 s between two phones and
    the desktop, so three key changes. Over the whole call the three
    refused 1, 12 and 17 frames (372, 178 and 181 on 2026-12-13), with no
    `receive_stalled` and no rebuild at a key change. That test's reports
    did not say when a key change happened (they do on `dev` now:
    `call_keys_changed`); the 120 s self-update is checked against the real
    MLS core in tests/test_group_calls.py.
- **Desktop calls: an echo canceller that gives only silence no longer
  silences the call (2026-12-12; the desktop's log of 2026-12-12).**
  - In a three-way group call the desktop's microphone sent 154 s of
    digital silence. The phones received every frame and the microphone
    worked. The desktop records through PulseAudio/PipeWire's echo
    canceller whenever one is loaded, and that canceller gave nothing. The
    red "microphone sends only silence" notice was right but could not
    help. The dump-protection switch, on in that run, was not the cause:
    the same capture code behaves the same with it on and off, under
    PulseAudio and PipeWire.
  - Now, after 5 s of silence from the echo-cancelled microphone, the
    plain microphone is listened to beside it. Once that one carries a
    voice for about half a second, the call records from it for the rest
    of the call. Others may hear some echo from laptop speakers, but they
    hear you. 1:1 and group calls.
  - Never past a mute: a canceller or microphone the system has muted
    stays muted, a device named with OTRV4PLUS_PULSE_SOURCE is left alone,
    and a canceller that has carried a voice is kept.
  - The group call's lines in the diagnostic report say where the
    microphone came from (mic_route) and whether the system had it muted
    (mic_muted, ec_muted). No device names.
- **Security: a new key over a live 1:1 chat is caught (2026-12-12; found
  reading two phones' logs).** docs/SECURITY_ISSUES.md P1.
  - The contact's pinned key was checked only when a chat went from
    plaintext to encrypted (the terminal client: only the first time). A
    handshake made over a live chat -- by anyone able to send as the
    contact, a hostile server included -- replaced the key with no warning.
    A pinned chat stayed "encrypted"; an SMP-verified one dropped to
    "encrypted". Calls and files stayed refused, but text went on to the
    new key.
  - Now such a handshake is checked like a first one: a changed key shows
    the key-changed warning, the pin is kept and nothing queued is sent.
    The same contact handshaking again with the same key is unaffected.
- **One waiting question at a time (2026-12-12; owner's request).**
  - Contact requests, group invitations and requests to join a room were
    drawn one card each, stacked down the screen. Now one shows at a time
    with a counter ("2/10") and Previous/Next; answering one brings up the
    next. Nothing is accepted without the user, and status banners
    (connection, other sessions) stay separate. Android and desktop.
- **The group description names its cipher (2026-12-12; owner's
  question).** It named the hybrid key agreement (X448 + ML-KEM-1024,
  Ed448 + ML-DSA-87) but not the cipher that encrypts the messages with
  those keys: it now adds "messages in AES-256-GCM". Android and desktop.
- **Group calls: the call screen says who can't hear whom (2026-12-12;
  owner's request).**
  - From the line reports: "Poor line: X can't hear you well.", "Poor
    line: you can hear X only in part.", "X: connection lost, waiting for
    them to come back." and "Repairing the call's connection…". Nothing
    when the line is good. Android and desktop.
- **Group calls: a bad line is found, and the side that failed repairs it
  (2026-12-12; two phones' logs of 2026-12-12).**
  - In a two-phone MLS+ group call one phone's I2P router was failing. The
    other phone heard it not at all for 3½ minutes, then about one frame in
    eight; the failing phone heard the healthy one one frame in five, then
    nothing. Each phone saw only what reached it. The repair reacted to
    total silence only, and in a call of two a phone cannot tell whose side
    failed, so the healthy phone spent both its rebuilds on the other's
    problem.
  - Now every 10 s each participant tells the others, inside the encrypted
    group, how much of their audio reached it. A phone that is not heard
    rebuilds its own path. One that hears too little rebuilds its side,
    after giving the other side the first chance when that side hears it
    fine. A participant whose reports and audio both stopped has lost their
    connection: nobody spends a rebuild on them.
  - Rebuilds are spread over the call: at most 2 in any 5 minutes, 60 s
    apart (before: 2 per call).
  - Phones on older versions send no reports and are treated as before.
- **Calls: a dead server connection is found within about 45 s (2026-12-12;
  a phone's log of 2026-12-12).**
  - The phone's connection to the server went quiet 25 s into a group call
    and was found dead only 104 s later, when I2P gave up on it. The app's
    own check would have asked the server only after 3 minutes of quiet.
    The call stayed silent all that time.
  - Now, while a call is up (group or 1:1), the server is asked after 20 s
    of quiet and must answer within 25 s. One unanswered check drops the
    connection, which reconnects through fresh tunnels; the call rejoins.
    Outside calls nothing changes.
- **Diagnostic report: a re-handshake over a live 1:1 session is no longer
  logged as refused (2026-12-12; a phone's log of 2026-12-12).**
  - After a dropped connection, the other phone started a new handshake
    while this one still held the old encrypted session. The new session
    worked, but the report said `dake3_not_accepted`: it judged by the
    security level, which reads "encrypted" before and after.
  - Now the report checks whether a new session was installed. Such a
    handshake is logged as `session_reestablished`; a refused one is still
    `dakeN_not_accepted`.
  - Diagnostics only: what the handshake does is unchanged.
- **Group files wait while the connection is down (2026-12-11; a phone's
  log of 2026-12-10).**
  - Before: when the stream dropped mid-file, the file kept offering its
    pieces to the dead stream. Each piece failed ("a group message could not
    be sent", every 2.2 s, the room's slow rate) and was lost to the
    receivers until they asked for it again.
  - Now a dropped stream marks the secure groups as syncing, as the rejoin
    after a reconnect already did. The file waits on its next piece and
    typed messages are held. Both carry on once the room is joined again
    and its history applied.
  - What was already queued when the stream went fails once, and is
    reported once.
- **1:1 messages: two key changes at the same moment no longer end the
  session (2026-12-11; CI's random ratchet test of 2026-12-10).**
  docs/SECURITY_ISSUES.md P3.
  - When both sides reached the rekey boundary and sent before either heard
    the other, each side's message failed to decrypt on the other. So did
    every later message, both ways. Nothing was decrypted wrongly, but the
    session was dead.
  - Now only the side that started the handshake forces a key change. The
    other changes keys only in reply, so two changes cannot cross.
  - A talkative other side still gets its key change: once its chain goes
    past the boundary, the next message from the first side carries it.
  - No change to the Rust core, the ratchet's maths or the wire format.
    Older builds still interoperate.
- **Connection: back by itself after a drop, on every app (2026-12-11; the
  devices' reports of 2026-12-10).**
  - The desktop now reconnects by itself (android_bridge/reconnect.py,
    wired into desktop_bridge/host.py). Before, any drop left it "Not
    connected." until signed in by hand: the server restarting
    (`system-shutdown`), the server closing the stream
    (`policy-violation`), the I2P stream ending, or the keepalive giving up
    on a silent stream. The banner says it is reconnecting.
  - Phones and desktop follow one rule:
    - A connection that was up a minute or more and dropped is tried again
      after 5 s (±25%). Before, the phones waited the first backoff of 30 s
      (24 s and 31 s in the reports).
    - A connection that drops sooner, or a failed attempt, waits 30 s,
      doubling to 5 minutes, each wait ±25%. The phones keep trying as long
      as it takes. The desktop stops after 12 failed attempts in a row
      (about 45 minutes): it clears the password and asks you to sign in
      again.
    - A success starts over. One attempt runs at a time, one retry is
      scheduled per drop, and none while connected.
    - It does not reconnect after Disconnect, or after a refusal only the
      user can answer: wrong password, ban, signed in elsewhere, signed out
      or removed by the administrator, or the server's identity changed.
  - The desktop keeps the password in the engine process only, for the
    reconnect (kept on the owner's conditions, 2026-12-11). The engine
    already holds it while connected.
    - It is held in a buffer that is overwritten with zeros, not just
      dropped: on Disconnect, Wipe, another account, closing the app, a
      refusal only you can answer, and giving up.
    - A refusal clears it before the refusal reaches the screen, so the
      prompt can never be answered from an old copy.
    - It cannot be printed, serialised or copied. No status, event, log
      line or report carries it. An attempt that fails with an error
      records only the error's type and keeps nothing.
    - The engine asks the system not to write it out in a crash dump. The
      kernel and systemd-coredump honour that; Ubuntu's apport does not
      (docs/SECURITY_INVARIANTS.md INV-02 says what to do).
    - Test switch: `OTRV4PLUS_NON_DUMPABLE=1 otrv4plus-desktop` makes the
      engine non-dumpable (`prctl`). No crash collector then gets its
      memory, apport included, and the user's other processes cannot read
      it. Off by default until desktop calls and voice notes have been
      checked with it on. The diagnostic report says which way it went.
  - No change in this release made drops more frequent. Each drop in the
    reports had an outside cause (server restart, Wi-Fi lost, the server
    closing the stream); details in the commit message.
- **Group calls: everyone quiet at once, or just one (2026-12-11; the
  devices' reports of 2026-12-10).** docs/GROUP_CALL_ADMISSION_2026-12-03.md.
  - A call everyone else has left (each said so, or moved to a newer call)
    ends 5 s after the last of them, once its ring can no longer be
    answered (`ALL_LEFT_SECONDS`). Before, it waited the 90 s alone timeout:
    the desktop sat in its call for ~95 s after both phones hung up, media
    on and probing its room every 30 s. A call nobody ever answered still
    waits 90 s for answers.
  - The receive watchdog rebuilds the media session only when it is our
    side that failed:
    - Every participant (two or more) going quiet within 5 s of the others
      (`QUIET_WINDOW`): rebuilt after 10 s (`RX_ALL_QUIET`) instead of 20 s.
    - One going quiet while another is heard: no rebuild, and none of the
      two rebuilds spent.
    - Everyone quiet one after another: rebuilt once the last has been
      silent 20 s, as before.
  - The two rebuilds that could not help on 2026-12-10 (one participant of
    two gone offline) are no longer made; the two that helped are made, one
    of them sooner. One existing test changed: it pinned the 90 s tail.
- **A group deleted for everyone now ends on every member in its room
  (2026-12-07; the phones' reports of 2026-12-03).** The room's destroy
  (XEP-0045 <destroy/>) never reached the app once the room had been
  joined. slixmpp's MUC plugin marks a joined room `ignore_updates`, and the
  core presence events, the only ones the transport listened on, then skip
  every later presence from that room. The transport now also listens on
  the plugin's own event and reports the destroy once. This applies to
  Android, the desktop and the terminal client.
  - Each deletion notice is now recorded on both sides, sent or not: the
    creator's word in the group (`deleted_announced`, or
    `deleted_announce_skipped` with the reason), a Delete by someone other
    than the creator (`delete_room_only`), and the OTRv4+ notice
    (`deleted_by_notice` / `deleted_notice_refused`). The deletion flow
    itself is unchanged.
- **Group calls: a device whose own connection drops says so, and rejoins
  when it is back (2026-12-10; three devices' reports).**
  docs/GROUP_CALL_ADMISSION_2026-12-03.md.
  - The 25028RN03Y lost its Wi-Fi mid-call. Its server link went quiet, audio
    stopped arriving, and the call stayed up saying nothing until it was hung
    up. Its leave never reached the others.
  - Now, when the stream to the server drops during a call, the call bar says
    "Connection lost: reconnecting" (Android, desktop; a line in the
    terminal). The call stays up, because its audio does not pass through
    the server.
  - While away, nothing is tried in the group's room: no probe, no forced
    rekey. The media watchdog spends none of its two rebuilds.
  - When the room is joined again, the device joins the call again. Each
    participant takes its destination again and answers with its own, so a
    participant that rebuilt its media meanwhile is reached again. If nobody's
    audio is arriving, the app also rebuilds its media session at once. This
    rebuild is not counted against the watchdog's.
  - A hang-up while away ends the call at once. Its leave goes when the room
    is back.
  - Away for 2 minutes with nobody heard, the call ends (`connection_lost`),
    with a notice saying so.
  - No Rust, wire or crypto change: the rejoin is the existing "join"
    message.
  - Not changed, and why: the report also showed a joining phone (the Pixel)
    receiving almost nothing for its first ~25 s. Read closely, its session
    was a pre-built one about 11 minutes old, not a new one. It carried audio
    both ways for about 2 s, then went silent both ways until the watchdog
    rebuilt it 22 s later. Holding back the announcement until the session
    is reachable would not have changed that, and the 1:1 call has no such
    check either. That fix was not made.
- **Group calls end when their group is gone, a call nobody is in gives way
  to one in another group, and the media line names its call (2026-12-07;
  the two phones' reports of 2026-12-03).**
  docs/GROUP_CALL_ADMISSION_2026-12-03.md.
  - A group gone from the device ends its call at once, microphone and
    media released. "Gone" means deleted, its room destroyed, or a message
    to it bounced with <gone/>. The call no longer waits for the next tick,
    and never for the 90 s alone timeout.
  - A call nobody reaches sends one control message into its room every
    30 s. "Nobody reaches" means nobody admitted, or no unpaused participant
    heard for 20 s. A room deleted without this device being told answers
    <gone/>, and the group and the call end then. Before, a phone whose
    others' "leave" bounced off the deleted room kept the call, and its
    microphone, for good.
  - A call nobody reaches no longer keeps the device out of a call in
    another group. Answering, auto-joining or starting a call there ends
    the dead one (`answered_elsewhere`) and opens fresh media. The terminal
    client does the same. A call with someone in it, or one this device is
    still ringing out, still says call_in_progress.
  - When a call ends under the app's tick, the tick no longer starts a
    hang-up from a thread. That hang-up could cancel or end a call just
    joined in another group. The tick now releases media, and only while
    no call is up.
  - The 10 s media line says which call it is about (`call=`, the same
    label on every device) and which group (`room=`, aliased), up to and
    including its closing line.
  - "No keys for this group" is no longer shown while an invitation to the
    room is being accepted. The room's history arrives just before the
    Welcome is awaited. The room stays closed to plaintext meanwhile.
  - No Rust, wire or crypto change. One existing source check was changed
    (the tick's release, above); otherwise only assertions were added.
- **Group calls: unverified members can no longer answer, and a call no
  longer outlives its participants (2026-12-03; device reports, desktop +
  Pixel 7 + 25028RN03Y).** docs/GROUP_CALL_ADMISSION_2026-12-03.md.
  - **Security:** any group member could answer any ring. That derived the
    call's keys, opened the microphone and announced its destination, so
    newly invited, unverified accounts sat in the administrator's call. A
    device now joins only a call from a caller it holds verified, and is not
    offered any other. Participants are checked again on every commit and
    every second: a member who is removed, re-invited with a new key, or no
    longer verified leaves the call at once. Before, a re-invited member
    kept receiving audio. Verification is no longer undone by "Verify members
    (for calls)" arriving over an unverified 1:1 session. An SMP that
    finishes after a member's key was replaced no longer verifies the new
    key. A member takes the creator's vouch only once it has verified the
    creator itself.
  - **Reliability:** a call with nobody else in it ends after 90 s. Before, a
    phone kept one with `peers=0` and its microphone on, even after its
    group was deleted, and that kept it out of every later call (the two
    phones' reports, read on 2026-12-04, show the later call was in a new
    group). A newer call in the group takes the place of an empty one,
    even when the others' "leave" was lost to a commit. Two calls rung at
    once become one. Late messages of an ended call change nothing. The
    microphone, speaker and I2P session are released on every way a call
    ends, on a refused join, on an audio failure and on a hang-up during
    set-up. Each end, each removal and each verification change is
    recorded with its reason; no identity, destination or key.
  - No Rust, wire or crypto change. Existing tests: assertions added, none
    removed.
- **Maths review (2026-12-03): one open protocol weakness, the spec corrected
  where it never matched the code, no wire change.** SMP, the ring
  signature, the key schedule, calls, MLS and the at-rest constructions
  were checked equation by equation, and where the spec defines a
  derivation, against implementations written here from the spec alone
  (docs/MATHS_REVIEW_2026-12-03.md).
  - **Open, K1 (Medium): the responder can be wrong about who the initiator
    is.** The DAKE2 MAC covers DAKE2 alone. An attacker who can rewrite the
    traffic signs a profile naming its own identity and the initiator's
    public prekey, swaps it into DAKE1 and answers with its own DAKE3: the
    responder then holds the initiator's session under the attacker's
    identity (it reads nothing; the responder misattributes). SMP and calls
    between the two fail. The fix changes the wire and is not landed:
    docs/SECURITY_ISSUES.md K1, asserted by a test that fails once fixed.
    The audit of 2026-11-29 had marked this "Held"; corrected there.
  - **Spec, where it never matched any build:** the AEAD's associated data
    is `"OTRv4-DATA"`, not the ssid (§5.4; wrong since v10.10.4); the SMP
    binding key's domain is the 21-byte `"OTRv4+SMP-PQ-BIND-v1\0"` and the
    transcript is keyed by the session id itself (§6.7, §6.10; also
    v10.10.4); the initiator's DH formulas (§4.4, "symmetric" swapped two);
    the session keys from `mixed_secret` (§4.4, said only "per OTRv4");
    SMP's `session_id` and "fingerprints" (§6.4, undefined) and its subgroup
    check (§6.3, missing); the voice `otr_binding` (§9.4, undefined); the
    per-message MAC key (§2.2, said none was derived).
  - **What SMP's post-quantum layer gives**, corrected in SPEC §6.7,
    SECURITY.md, docs/TECHNICAL.md and smp.rs: its ML-KEM and ML-DSA keys are
    per run and unsigned, so they authenticate no one, and an attacker who
    is not an endpoint does not have to break them; the session SMP runs in
    keeps such an attacker out.
  - Four new tests, each an implementation from the spec run against the
    core: `tests/test_smp_from_spec.py` (both roles), `tests/test_dake_from_spec.py`
    (handshake and first messages, ratchet v1 and v2),
    `tests/test_ring_sig_from_spec.py` (RFC 8032 vectors, ring signatures
    either way), and `smp::tests::the_pq_binding_is_what_the_spec_says`.
- **Rust core review (2026-12-03): four fixes, no wire change.** Every Rust
  file (the core, MLS and the Opus wrapper, 23,500 lines) was linted with
  Clippy's correctness and suspicious groups and 25 stricter lints, and
  swept for the mistakes that matter in cryptographic code: discarded
  verification results, comparisons that leak timing, key material not
  wiped, AES-GCM nonce reuse, randomness, unchecked length arithmetic, and
  values overwritten unread (the scan finds the two smp.rs stores removed
  earlier today, and nothing else).
  - The handshake keeps nothing of a message it refuses. `process_dake1`
    wrote the peer's ephemeral and ML-KEM keys before checking the
    profile's signature, so a refused DAKE1 injected while a responder had
    yet to answer broke that handshake; `process_dake2` left an unverified
    profile behind when X448 refused a key (`Rust/src/dake.rs`).
  - A group call's media keys are handed out once per call per epoch
    (`Rust/mls/src/client.rs`): a second set would encrypt under the same
    AES-GCM key and nonces. The app never asked twice
    (`android_bridge/group_call.py` `join`); the core now refuses it.
  - The ring signature wipes its secret scalar and nonce
    (`Rust/src/ring_sig.rs`); the ratchet wipes the MAC key `kdf_chain`
    returns where it does not use it (`Rust/src/ratchet.rs`).
- **The APK did not start: "failed to load its encryption engine".** The
  rc.217 APK first published (build e9a5f345) could not import its engine:
  `otrv4+.py` imports `otrv4plus_irc_fragment` at module scope, and the APK
  did not carry it. `syncPythonSources` excluded `otrv4plus_irc_*.py`, a
  pattern written for the IRC client's modules (9f71c7a4) that also matched
  the fragment module split out of `otrv4+.py` in c0a602c0, and an exclude
  overrides the include list. Every APK built from c0a602c0 on (rc.208 to
  rc.217) had the fault; the builds tested on phones (rc.194, and rc.199 and
  rc.201 for calls) predate it. The
  IRC client's modules are now excluded by name
  (`android/app/build.gradle.kts`), and the APK is rebuilt under the same
  version with a new build id. Before anything is published, CI now starts
  the built APK's own Python the way the app does, and runs OTR, SMP, a file
  transfer, the call codec and an MLS group on it
  (`.github/scripts/apk_import_smoke.py`, `.github/workflows/android.yml`).
  The suite does the same with what the build packages, as its first test
  (`tests/test_apk_starts.py`).
- **Android ignores call, file and group signals sent in the clear.** A
  call invitation sent as plain text, with no encrypted session, reached the
  call manager, whose refusal went out through the engine and started a
  handshake toward whoever sent it. Such a signal is now refused as it
  arrives, before the engine or any handler sees it, as the terminal client
  already did; each handler keeps its own check (`android_bridge/app.py`
  `receive_message`).
- **Call and file signals are sent only inside an encrypted session.**
  Without one, the engine started a handshake and returned its first
  message, and the call or file was reported as signalled when only a
  handshake had gone. The call manager and both file senders now check
  first, as group setup does (`client/otrv4plus_voice.py` `_signal`,
  `android_bridge/files.py`, `client/otrv4plus_xmpp_files.py`).
- **Groups made before rc.194 do not work after updating; recreate them.**
  rc.194 changed the group suite 0xF0A1's hash from SHA-384 to SHA-512 under
  the same code point and stopped serving the earlier PQ-only suite 0x0907
  (`Rust/mls/src/provider.rs` `served`); its notes did not say so
  (docs/MIGRATION.md). The claim that a 0x0907 group "keeps working but takes
  no new members" is removed (`android_bridge/groups.py`
  `SecureGroups.suite`, `Rust/src/mls_group.rs` `ciphersuite`), and the app's
  "legacy_group" message now says the group does not work on this version.
- **What authenticates a 1:1 message is deniable.** No ML-DSA-87 takes part:
  only keys both sides hold (SPEC §5.8). After End chat & publish keys a
  third party cannot tell the real sender's message from one the other party
  made; pinned in the Rust ratchet and end to end
  (`tests/test_release_keys_indistinguishable.py`). SMP's ML-DSA-87 keys are
  made for one run and wiped after it, and what they sign begins with a
  secret only the two ends hold, so an SMP transcript proves nothing to anyone
  else either (SPEC §6.7). docs/FEATURES.md no longer says ML-DSA-87
  authenticates the handshake, or that the ring signature spans three keys
  (it spans two), and lists SMP as 0x04 only.
- **Group messages are non-repudiable**, now said in the README: each
  carries its sender's Ed448 + ML-DSA-87 signature. Epoch-rotated signing
  keys are proposed, not built (docs/MLS_SECURITY_HARDENING.md §9).
- **SMP's security argument, corrected** (signed off by the owner,
  2026-12-02). Breaking SMP needs the 3072-bit discrete log, ML-KEM-1024 and
  ML-DSA-87 together only for an attacker who is not an endpoint of the
  session. A man in the middle who can take 3072-bit discrete logs (an
  active quantum adversary, who since v3 can also impersonate in the
  handshake) guesses the passphrase offline against Argon2id, so SMP is then
  only as strong as the passphrase (SPEC §6.7; SECURITY.md caveat 10,
  docs/TECHNICAL.md, docs/FEATURES.md).
- **File chunks MUST travel inside the OTR channel** (SPEC §9A.6), as the
  code does; the specification had said they MAY travel by any means.
- **A file of more than about 62.5 MiB received without a reply** pushes
  the oldest unpublished MAC keys out (4000 are kept), and End chat &
  publish keys does not cover those messages, which can include chat received
  just before the transfer. Documented (SPEC §5.8, docs/SECURITY_ISSUES.md
  L1) and asserted in Rust; not fixed. Replying during a long transfer avoids
  it.
- **Leftovers of the old PQClean crates are gone:** the voice key exchange
  calls itself `otrv4_core/ml-kem`; the musl `__GNUC_PREREQ` build fix, its
  section in docs/TECHNICAL.md and its tests are removed (nothing built has
  needed it since v10.32; the musl `crt-static` fix stays); build comments no
  longer give PQClean as a reason.

Earlier on `dev` after rc.216, documents and tests only:

- **The specification showed a handshake-signature nonce that leaks the
  identity key.** SPEC §4.5 still gave `t1 = SHAKE-256(seed || 0x01)`, the
  derivation audit C1 replaced: two signatures made with it give the key
  away. The code has not used it since C1 (`Rust/src/ring_sig.rs`,
  `derive_ephemeral_scalar`). The SPEC now gives the hedged nonce, the ring
  order (initiator first), the message signed (`KDF_1(0x05, t, 64)`) and
  what a verifier refuses; requirement 6 (§10) no longer asks for the
  ML-DSA-87 check that v3 removed.
- SPEC, also: the profile lists three versions (240 bytes); the closing
  line names the current version; `prev_chain_len` is carried but not used on receipt;
  every marked body that rides the ratchet is listed (`?OTRv4-CALL:`,
  `?OTRv4-FILE:`, `?OTRv4-MLS:`, `?OTRv4-TRADE:`), and the room's
  `?OTRv4MLS1:` is said not to; the group suite 0xF0A1 is named with its
  SHA-512 hash.
- **A group's signing key is the Ed448 + ML-DSA-87 composite**, not "an
  ML-DSA-87 key" (docs/MLS_SECURITY_HARDENING.md §1,
  `Rust/mls/src/client.rs`): both halves must verify, and either one is a
  signature anyone can check.
- docs/TECHNICAL.md and SECURITY.md no longer name crates the core dropped
  (`x448`, `pqcrypto-*`; dated audit reports keep them as recorded); typing
  and delivery/read ticks are said to travel outside the OTR channel; the
  epochal prototype's note on seeds is corrected; the server's dated record
  is named as joining two F4 residuals.
- Tests: call, file and group signals sent in the clear do nothing on
  Android, with or without a session; a MEDIAPATH tag made under a pending
  (unconfirmed) voice root is refused; a late voice frame is checked against
  its own epoch's replay window.

**Verification** (2026-12-02, on this tree). Python 9136 passed,
9 skipped, the full suite. Three test files' assertions changed, each
because the code they pin changed: tests/test_android_plaintext_signals.py
(the refusal now comes before the handlers, so the inbound test asserts that
the engine never sees a plaintext signal, and each handler's own gate is
asserted directly), tests/test_voice_security.py (the KEM's new name, as
asked), and tests/test_musl_build_config.py (the pins of the removed musl
macro fix: eight tests and one assertion, replaced by a check that no PQClean
crate is locked for anything shipped). Rust core 249 passed (2 new: the
release-keys guarantee and the long-transfer residual), 249 with `mls`;
clippy clean; MLS 78, 83 with `reference-interop`; `cargo audit` clean on
both lockfiles, and the ignored advisories are not in the shipped build; ruff
and licence headers clean. Mutation: without the Android refusal, either send
check, or oldest-first eviction, a test fails. CI's Python job failed on
8e2d7e20 (a function over its length limit), fixed by 5540d528. **Not yet run
on phones:** a call and a file both ways between two rc.217 phones and the
desktop, and creating a group and inviting a contact to it.

## Android 0.7.0-experimental.rc.216-untested — 2026-12-01 — a forgeable verification fixed

Client 10.33.0, Rust core 0.16.0, desktop 0.17.0. The last build tested on
devices is still rc.194. **Update both phones (and any desktop or terminal
client) together:** verifying a contact (SMP) between this build and rc.215
or earlier stops with "this contact's app is a different version"; chats,
calls and files between them still work.

- **Verifying a contact could be passed without knowing the answer.** The
  shared-secret check (SMP) is meant to prove the other side knows the answer
  you agreed on. Its third message was missing a proof the protocol requires,
  so whoever *started* a check could make the side that *answered* it show
  "verified" without knowing the answer. Someone who had put themselves
  between you (the server, or an impostor after a key change) could start a
  check, you would answer it, and your app would show them as your contact,
  verified, and clear a key-change block on calls, files and groups. A check
  you started yourself was not affected. Fixed: SMP now carries both proofs
  OTRv4 specifies (SMP wire 0x04), the forged message is a test, and no build
  accepts the old messages. **If you verified a contact by answering a check
  they started, verify again with this build.**
- **A handshake that cannot start its encryption is not shown as
  encrypted.** If the message keys could not be set up after a handshake (it
  should never happen), the chat showed as encrypted, nothing could be sent,
  and the other side was told the handshake had finished. Now the handshake
  fails, nothing is shown as encrypted, a working session is kept, and the
  next message starts a new handshake.
- **Terminal client: a message typed while the session had just ended is
  kept, not shown as sent.** It was shown as sent while only the new
  handshake went out; it now waits in the outbox like any other line.
- **Removed: a second, unused session manager** with its own handshake and
  SMP code (none of the checks the apps' path has), and the engine's own
  outgoing queue, which only logged up to 50 characters of a queued message
  in debug mode and then dropped it.
- **Every security check is now guarded by a test.** Each check in the
  handshake, SMP, the double ratchet and the group code was removed in turn
  to see whether a test noticed; twelve did not, and neither did leaving one
  of the two secrets out of the group key exchange's hybrid combiner. Each
  now has a test that fails without it (docs/SECURITY_AUDIT_2026-11-29.md,
  addendum 2). A handshake message whose profile fails its signature check
  now leaves nothing of itself behind.

**Verification.** Python 9121 passed, 8 skipped (the full suite; three tests
that pinned SMP 0x03 and the removed manager were updated, and a new one holds
every Cargo.lock to the core's version: the ACVP crate's still said 0.15.0 and
failed CI's `--locked` build). Rust core 247
passed (13 new), MLS 78 (1 new); clippy clean on both; the fuzz targets
build. Mutation check: 27 checks in the core removed in turn; 12 went
unnoticed, one of them equivalent (D6: the Ed448 library refuses that key
too). After the new tests, a second run over the other eleven, the four new
SMP checks, five MLS checks (two of them the hybrid combiner, which passed
every test before its own) and five Python fixes found no survivor.
**Not yet run on phones:** verify a
contact both ways between two rc.216 phones, and check that an rc.215 phone
is told "a different version".

## Android 0.7.0-experimental.rc.215-untested — 2026-11-30 — hardening after protocol v3

Client 10.32.1, Rust core 0.15.0, desktop 0.16.1. Talks to rc.214 (the
protocol is unchanged); the last build tested on devices is still rc.194.
**Try on a phone:** set a JPEG, a HEIC and a portrait photo as your profile
picture.

- **Your own profile picture is opened in the sealed-off process** too,
  like every received picture since rc.213. It may be a picture someone
  sent you that you saved; picture formats are read by native code, and
  now none is read where your keys are. HEIC and the photo's orientation
  still work.
- **Terminal clients: a restart no longer resets the SMP guess limit.**
  After three wrong auto-answered guesses, auto-respond pauses for that
  contact; the count was kept in memory, so restarting gave the asker three
  more. It is now sealed with the stored passphrase.
- **A handshake that presents your own identity is refused.** Someone
  bouncing your own profile back at you could not finish a handshake, but
  it was processed; now it is refused at the first message.
- **The leftover long-term ML-DSA key code is gone from the core.** Nothing
  used it since rc.214; a function that could open such a key from a file
  is attack surface with no use. A key file an earlier build stored is
  still not read, and Wipe & Exit still removes it.
- **Hostile input now reaches the handshake** (v3): mutated real handshake
  messages against the core, in CI and in a long run here
  (docs/SECURITY_AUDIT_2026-11-29.md, addendum).

## Android 0.7.0-experimental.rc.214-untested — 2026-11-29 — protocol v3: a deniable handshake

Client 10.32.0, Rust core 0.14.0, desktop 0.16.0. The last build tested on
devices is rc.194; this one builds on rc.207 to rc.213, none of them tested
yet. **A clean break: this version talks only to this version or newer.**
Update both phones (and any desktop or terminal client) together.

- **Starting a 1:1 chat no longer proves you talked.** Until now the
  handshake was signed with each side's long-term ML-DSA-87 (post-quantum)
  key, so anyone given a copy of it could check that the two of you had
  talked. Those signatures are gone (protocol v3). What authenticates the
  handshake now is a ring signature your contact could equally have made
  and a key check only the two of you can do, so a copy proves nothing to
  anyone else. Messages were already authenticated only by keys both sides
  hold, and "End chat & publish keys" still publishes those.
- **The price, stated plainly:** checking who is on the other end is
  classical again (Ed448, X448), as in Signal's handshake. Someone who can
  break those *while you are connecting* -- which needs a large quantum
  computer -- could pose as your contact. Recorded chats stay protected
  against a future quantum computer: ML-KEM-1024 still goes into every
  session key and keeps refreshing them. Comparing fingerprints and the
  shared-secret check (SMP, still post-quantum) catch an impostor.
- **Older apps are refused, with a reason.** A contact on an earlier build
  gets "their app runs an older version of the protocol" instead of a chat
  that never connects; there is no fallback to the signed handshake.
- **Group chats: "Publish Group Keys" is removed** (owner: 1:1 chats are
  deniable, group chats are not). The group header now says a group's
  messages are signed by their sender, so unlike a 1:1 chat it is not
  deniable. The automatic retirement of old group signing keys is
  unchanged, and if a member on an older build still uses the button, their
  history clearing is honoured as before.
- **No long-term ML-DSA key any more.** None is made, loaded or pinned. One
  an earlier build stored is left where it is, not read; Wipe & Exit still
  removes it with everything else. Contact pins are the fingerprint alone.
- For reviewers: SPEC §4.1-§4.3 and §10.1, docs/DENIABILITY_LAYERS.md (row
  V3), docs/SECURITY_ISSUES.md A2 (open, by decision). Tests:
  `dake::deniable_handshake_tests`, `ring_sig::deniability` (the responder
  can make the initiator's DAKE3), `tests/test_deniable_handshake_v3.py`.

## Android 0.7.0-experimental.rc.213-untested — 2026-11-29 — on `dev`, not yet tested

The last build tested on devices is rc.194; rc.207 to rc.212 are not yet
tested, and this one builds on them. A security audit
(docs/SECURITY_AUDIT_2026-11-29.md) and its fixes. **Try on a phone:** open
a received JPEG, PNG, GIF and WebP, and sign up on a server that shows a
CAPTCHA.

- **One forged message could stop a conversation.** Sent before the first
  real message of a session, by the server or anyone it lets use your
  contact's address, it was rejected but left behind a key your contact
  never had, and from then on nothing they sent could be read until OTR was
  restarted. A message's key is now taken only once the message checks out.
- **Received pictures are opened in a sealed-off process**, as PDFs already
  were: no permissions, no access to the app's files or keys, no network.
  Picture formats are read by the phone's own native code, which is where
  attacks by picture have lived (the 2023 WebP flaw was used through
  messengers). The sign-up CAPTCHA, which comes from a server that has not
  proved anything yet, is opened the same way.
- **Terminal clients: a stored SMP passphrase can no longer be guessed
  without limit.** Every SMP answered automatically told the asker whether
  their guess was right, and a new session gave them three more tries.
  After three wrong answers in a row, auto-respond now pauses for that
  contact and says so; their next SMP waits for you. Storing the passphrase
  again turns it back on.
- **SMP accepts each proof in one form only**, as libotr does.
- **Checked against every published advisory:** all 904 locked Rust crate
  versions, the app's Python packages and the Android and desktop
  libraries. One new advisory (curve25519-dalek, published the same day) is
  in a crate the app does not build; the lock moved to the fixed version
  where it can.
- **Every CI run now sends hostile input to the encryption core**: mutated
  messages and junk at every entry point a contact's or server's bytes
  reach. The audit ran about 160 million of these calls without a crash.

## Android 0.7.0-experimental.rc.212-untested — 2026-11-29 — on `dev`, superseded by rc.213

The last build tested on devices is rc.194; rc.207 to rc.211 are not yet
tested, and this one builds on them. Nothing on screen changes.

- **Four more pieces of background work are held until they finish**, in
  the terminal XMPP client: starting an SMP check, answering one a peer
  started once you type the passphrase, rejoining a group room after a
  drop, and turning down a call. They were started from a callback that
  let go of them, the case rc.210 missed. The test that guards against it
  now looks for that case too.
- **The terminal XMPP client is easier to find your way around.** Its typed
  commands and `/help` are in `otrv4plus_xmpp_commands.py`, its contacts
  (`/roster`, `/people`, blocking, `/ping`, `/status`) in
  `otrv4plus_xmpp_contacts.py`; `docs/DEVELOPMENT.md` lists every module
  the client is made of. Moved, not changed.
- **Tests:** two test files left the Android transport's worker thread
  running after they finished, which made an unrelated test fail when it
  ran after them; one fixture and one fake were written in ways pytest and
  slixmpp warn about.

## Android 0.7.0-experimental.rc.211-untested — 2026-11-27 — on `dev`, superseded by rc.212

The last build tested on devices is rc.194; rc.207 to rc.210 are not yet
tested, and this one builds on them.

- **Ready for the next slixmpp.** The app reached the XMPP library's
  plugins (rooms, service discovery, forms, avatars, ping, account
  creation) in a way slixmpp 1.17 deprecates and will remove. It uses the
  supported way now, which behaves the same for every plugin the app
  loads.

## Android 0.7.0-experimental.rc.210-untested — 2026-11-27 — on `dev`, superseded by rc.211

The last build tested on devices is rc.194; rc.207 to rc.209 are not yet
tested, and this one builds on them.

- **Background work can no longer vanish half way.** The clients started
  37 pieces of background work (sending a file, joining the Welcome room,
  the call signalling, the Android sync loop and others) without keeping
  hold of them, and Python is free to discard such work before it
  finishes. Each is now held until it is done, and one that fails is
  logged by name, with the kind of error but never its text, which may
  carry a peer's data.
- **Tests:** files the tests read are closed when read, and the test
  fixtures are declared in the order the next pytest release requires.

## Android 0.7.0-experimental.rc.209-untested — 2026-11-27 — on `dev`, superseded by rc.210

The last build tested on devices is rc.194; rc.207 and rc.208 are not yet
tested, and this one builds on them. Code quality and CI only: nothing on
screen changes.

- **The Python code is lint-clean, and CI keeps it so.** 61 unused imports,
  37 unused variables and 10 empty f-strings are gone. One import was
  load-bearing by accident: the terminal client's log rotation worked only
  because another module happened to load the code it needed first.
- **Rust: Clippy runs in CI**, warnings as errors, on the core and the
  group-chat crate. Both were already clean.
- **Android: the Kotlin warnings that were only noise are fixed** (redundant
  casts and `!!`, and a Python-style docstring left in a Kotlin test). Two
  deprecated Android constants (the call notification's icon and sound
  type) are left for a change that can be tried on a phone.
- **CI is less likely to fail for reasons that are not the code.** Maven
  Central had been refusing the build machines (too many requests): builds
  on `dev` now keep their downloaded dependencies, and an obsolete run on a
  work branch is cancelled by the next push.

## Android 0.7.0-experimental.rc.208-untested — 2026-11-23 — on `dev`, superseded by rc.209

The last build tested on devices is rc.194; rc.207 is not yet tested, and
this one builds on it. Dependency upgrades; nothing on screen changes.

- **Terminal IRC client: a peer could fake a line of the client's own
  output.** A message containing a line break printed the rest as a line
  of its own, so it could look like `[otr] SMP verified`; a carriage
  return could overwrite the start of the line, sender included. This
  worked inside an encrypted session too. The IRC and XMPP terminal
  clients had separate copies of the filter that cleans peer text, and
  the IRC copy let both through. There is one filter now, used by both:
  line breaks become a space. The Android and desktop apps were not
  affected.
- **One source of randomness for every key.** Keys, nonces, salts and the
  secret numbers SMP uses now all come from one small module that asks the
  operating system, instead of three different libraries' ways of asking
  it, spread over sixteen files. What they get is the same: the system's
  own generator, and the app stops rather than continuing if there is
  none.
- **SMP draws its secret numbers itself.** The big-number library dropped
  the helper SMP used, so the draw is now a few lines in SMP, uniform over
  the whole range with no bias, and tested.
- **Rust libraries upgraded:** `rand` 0.10, `getrandom` 0.4, `argon2` 0.6,
  `num-bigint` 0.5, and every lock file to the latest compatible patch
  releases. The app now ships nine fewer Rust crates (109 to 100): a whole older
  generation of the random-number and hashing libraries is gone.
- **Android test libraries:** kotlinx-coroutines-test 1.11.0, Robolectric
  4.18.1 (tests only, not in the APK). The APK's build-only `setuptools`
  is 84.2.1.
- **Terminal clients: PgUp no longer freezes the screen.** Page Up and
  Page Down ran while holding the lock the screen redraw also takes, so in
  the full-screen view, and in paused line mode, the terminal hung. In the
  IRC client's full-screen view (`/tui`) they also did nothing before
  that: the view registered its scrolling where the keyboard never looked.
- **Terminal clients: Backspace in the middle of a hidden passphrase**
  showed the rest of it in clear. It shows dots, like every other redraw.
- **Terminal client code split up.** `otrv4+.py` goes from 9,555 lines to
  about 6,300: I2P, the terminal input line, the full-screen panels, the
  IRC fragment format, the data message's wire format, settings, logging
  and the debug switches are each their own module
  (`docs/DEVELOPMENT.md` lists them). The terminal's state is one object
  instead of fifteen globals, and nothing is passed between modules
  through Python's `builtins` any more. Nothing the clients do changes,
  apart from the fixes above.
- **Not changed, on purpose:** the Opus codec (a codec update is reviewed
  on its own), `maturin` (the phone build depends on its exact behaviour),
  and the desktop app's Kotlin (on hold, see rc.207). AndroidX and the
  Android build plugin are left to the dependency-update pull requests,
  which start once this reaches `main`.

## Android 0.7.0-experimental.rc.207-untested — 2026-11-19 — on `dev`, superseded by rc.208

The last build tested on devices is rc.194; rc.206, on `main`, is being
tested now, and this one builds on it.

- **"Not sent" has a Retry button.** A message the server refused (for
  example while your account was muted) can be sent again with one tap,
  on Android and desktop. Nothing is retried by itself: the button is
  yours, it appears only on your own failed message, and only while the
  conversation can send. A retry goes out as a new message, so the server
  sees it as one.
- **The server's conversation is read-only.** Announcements arrive in a
  conversation named for your server; its message box is replaced by a
  line saying replies cannot be sent there, instead of a box whose
  messages went nowhere.
- **Restrictions are known at sign-in.** On a server that offers it, the
  app asks after sign-in whether your account is muted or its file
  transfers are stopped, and your profile says so (with the end time when
  there is one), instead of finding out from the first refused message. A
  server that does not answer changes nothing.
- **Build toolchain: Kotlin 2.4.21** in the Android app, for CVE-2026-53914
  (the Kotlin Gradle plugin's build cache; it affected builds, not the app).
  The desktop app stays on 2.0.21 for now: Kotlin 2.4 refuses the setting
  its screens rely on to redraw, and changing how they redraw needs trying
  on a desktop first.
- **One unused Rust dependency removed** (`dashmap`, and the five crates
  only it pulled in). Nothing used it; Rust 1.100 warns about it, and the
  desktop installer refuses a build with warnings.
- **Dependency updates are proposed automatically** (Dependabot, weekly, to
  `dev`), and the repository passes the REUSE licence check, now run in CI.

## Android 0.7.0-experimental.rc.206-untested — 2026-11-17 — on `main`, superseded by rc.207

The last build tested on devices is rc.194, on `main`; this one has not
been on a device. What the apps show when the server's administrator
restricts an account, and announcements that now reach everyone.

- **A message refused because your account is muted says so.** It used to
  show as sent. Now the bubble says "not sent" in red, the conversation
  says why, and a banner says it wherever you are. Nothing is retried by
  itself, and text that was waiting for an encrypted session is dropped
  and marked "not sent" too, instead of going out later on its own.
- **File transfers stopped by the administrator** (for your account, or
  for the whole server) are said the same way.
- **Suspended, signed out, removed, maintenance.** A suspension from the
  admin panel now says "Your account has been suspended by the server's
  administrator" and the app stops trying to sign in; it used to treat it
  as an unexplained error and keep retrying. Being signed out by the
  administrator, or having the account removed, says so and waits for you.
  Maintenance says "The server is in maintenance mode" and the app tries
  again by itself.
- **Server announcements reach every client.** An announcement from the
  admin panel arrived and was thrown away. It now appears in a
  conversation named for the server, as plaintext (which is what it is),
  with a notification and a banner. The terminal client prints it.
- The server's own wording is never shown, only recognised: the apps say
  what happened in their own words, so a server cannot write to your
  screen this way. An announcement is accepted only from your own server.

## Android 0.7.0-experimental.rc.205-untested — 2026-11-16 — on `dev`, superseded by rc.206

The last build tested on devices is rc.194, on `main`; this one has not
been on a device. It is rc.204's hardening, made into something a person
can act on, and run against a real server. No new features.

- **"The server did not prove it knows this account" now says which check
  failed.** The message ends with a line you can copy, such as
  `[check=iteration_count phase=sign-in mechanism=SCRAM-SHA-1 step=2
  proof_sent=no ...]`, and the diagnostic report has a "Server checks"
  section: which guards are active, how many connections they passed, and
  for each refusal the step it happened at and the shape of the server's
  reply. Names, lengths and counts only: no password, key or address. If
  you see this message on a device, that line is what to send.
- **The message says only what is known.** rc.204 said "nothing that
  reveals the password was sent" every time. While creating an account that
  is not true (the new password has just gone to that server), and it now
  says so, and tells you not to reuse it.
- **Failures that used to end in a timeout end at once.** A server reply
  with a part missing or unreadable left the app waiting; a wrong server
  signature was reported as "the server closed the connection"; creating an
  account on a server the app refused said "the server did not answer".
  Each is now refused straight away with its reason.
- **Checked against a real Prosody on every push.** A real sign-in, a wrong
  password, account creation, an attacker injecting data before encryption
  starts, our server modules, and the install script below, all run in CI
  against Prosody 0.12.4. (An earlier version of the first of these was
  also run by hand against 13.0.7; the code has changed since and 13 has
  not been re-run.)
- **Server operators: the install script can look before it changes
  anything.** `bash prosody/install-server-limits.sh --check` says whether
  Prosody is reachable from outside right now, whether federation is on,
  and exactly which lines a real run would change. A real run says the same
  first, before it closes anything. Running it twice no longer restarts
  Prosody (which signed everyone out). With `HIDDEN_SERVICE=1`, a server
  that can still be found afterwards is a failure with its own exit status,
  naming the line or the port. The output never prints the machine's
  address, so it can be sent to someone helping you.
  docs/SERVER_HARDENING.md has the details.
- **Four server settings lock the apps out, and the script names them.**
  One is easy to hit on Prosody 13: do not put `SCRAM-SHA-1-PLUS` in
  `disable_sasl_mechanisms`. Every sign-in from the apps then fails as if
  the password were wrong.
- **For developers.** The test suite is green on a fresh checkout with no
  environment variables: the Rust core now says whether it is a test build
  (`otrv4_core.TEST_FEATURES`), and in CI a test build is a failure unless
  declared. Licence headers are checked in a second, as their own CI job.
  The Rust core's own 228 unit tests now run in CI (no workflow ran them),
  three server-module test files that CI skipped now run, and the weekly
  advisory audit and fuzz runs cover `dev` as well as `main`.

## Android 0.7.0-experimental.rc.204-untested — 2026-11-14 — on `dev`, superseded by rc.205

A red-team pass: what an attacker would do, not whether the code is correct
(docs/RED_TEAM_2026-11.md). Nothing was found that reads messages. What was
found, and is fixed:

- **A hostile server, or on clearnet anyone on the path before encryption
  starts, could reach the XML parser's DTD code.** The apps now refuse a DTD,
  and a stanza that never ends, before the parser reads it.
- **A server could be accepted without proving it knows your account**, could
  freeze the app, and could weaken your login proof (three faults in the XMPP
  library's SCRAM). Sign-in now requires the server's proof and refuses
  unreasonable settings; if a server fails, you are told it did not prove
  itself, and the app does not retry.
- **The sign-up CAPTCHA could reach any image decoder on the phone.** Only
  PNG, JPEG and GIF are shown now, judged by the file itself.
- **Server operators: a hidden server set up from our guide was not hidden.**
  Prosody listens on every address and federates unless told not to; either
  reveals the machine. `sudo HIDDEN_SERVICE=1 bash
  prosody/install-server-limits.sh` closes both, and
  docs/SERVER_HARDENING.md says how to check. Please check yours.
- The I2P session name is unguessable (128 bits, was 32); the diagnostic
  report shows the XML library's version; a server module no longer logs
  account names at sign-in.

## Android 0.7.0-experimental.rc.203-untested — 2026-11-14 — on `dev`, not yet tested

The last build tested on devices is rc.194, on `main`. A code-structure pass
and a full audit (docs/AUDIT_2026-11.md); one change you may notice:

- **A call keeps your microphone when the screen locks.** Since Android 11 an
  app in the background can use the microphone only from a foreground
  service of type microphone; the app's service was declared for data sync
  only, so a call with the screen off could send silence. The service now
  claims the microphone for the length of a call (1:1 or group) and gives it
  back after. If Android refuses (no microphone permission yet), the call
  goes on as before and the report says `microphone_not_claimed`.
- **No crash on a corrupt group store.** 38 places in the MLS key store that
  would have stopped the app on a damaged value now return an error.
- **Registration replies with a DTD are refused unread** (XMPP forbids them).
- **Audit plumbing.** The MLS crate's own lock file is audited in CI, and CI
  fails if any advisory we ignore as "locked, not built" ever reaches the
  shipped build.
- **Structure.** ChaquopyOtrCore (1957 -> 1388 lines), OtrConnectionService
  (1934 -> 1535) and ChatViewModel (2463 -> 2027) are split into parts by
  interface delegation and extension functions; no behaviour changed.

## Android 0.7.0-experimental.rc.202-untested — 2026-11-12 — on `dev`, superseded by rc.203

The last build tested on devices is rc.194, on `main`. From the rc.201
reports of an 8-minute call (phone on rc.201, laptop on an older engine):

- **rc.201 fixed the loss and cost the delay.** The phone heard the laptop
  with 2.6% missing and 2.4% shed (7% and 12% the day before), and 187 of
  the 189 holes were single frames that FEC repaired. But mouth-to-ear was
  1.6 s: the buffer sat ~1.2 s deep for most of the call, because a backlog
  below 1.2 s waited for a pause to shorten and too few frames came marked
  as silence.
- **A backlog now waits at most 3 s for a pause.** After that it plays one
  frame and skips the next until it is back down: faster speech for a
  moment, not a hole. Simulated with every frame marked speech: median
  buffer delay 1072 ms -> 411 ms; with ordinary pauses, speech lost 3.9% ->
  4.3%.
- **The repair line is whole in the report.** Values were cut at 200
  characters; a call line's detail now keeps up to 320.

## Android 0.7.0-experimental.rc.201-untested — 2026-11-11 — on `dev`, superseded by rc.202

From the rc.200
reports of a 12-minute call, phone and laptop:

- **The phone heard much less of the laptop than the laptop heard of the
  phone.** Laptop to phone, ~4% of frames never arrived, and the I2P tunnels
  stalled often enough that the bursts after a stall overflowed the
  1-second jitter buffer. Phone to laptop was "good" (2.4% missing).
- **An overflowing burst no longer throws words away first.** The cap
  dropped the oldest frame whatever it held; it now gives up a pause first,
  as the shedder does. The cap is 2 s again (it was halved when the only
  way down was dropping the oldest frames), and speech is shed only past
  1.2 s of backlog. Simulated on a path that stalls 0.8-3 s every ~12 s:
  speech lost 11.1% (rc.200) -> 5.4%, for +20 ms median delay.
- **The phone's summary over-counted missing audio.** A frame dropped at
  the cap was counted as shed and again as missing (~1,000 frames in that
  call: "1899 missing" was nearer 830). Each frame is now counted once:
  played + missing + shed = frames the other end sent.
- **The repair line reaches the diagnostic report.** rc.200 recorded the
  event and dropped its numbers. It also says how often the buffer ran dry
  and how much a burst overflowed it (network stalls versus this device's
  playout falling behind).
- **The Chats list no longer says "Verified" for a new session.** After
  Publish Chat Keys the session is replaced, and verification belongs to
  the session it ran in, so the conversation rightly asked to verify again
  -- but the list kept "Verified" for as long as the app ran, because a
  poll was never allowed to lower it. A poll now can, except in the first
  15 s after a verification.
- **The desktop report names the commit its engine runs from**
  (`build_id`, as the phone's does). Its `app_version` has said 0.15.0 since
  rc.194 whatever was checked out, so a report could not say whether the
  laptop had pulled the build under test.

## Android 0.7.0-experimental.rc.200-untested — 2026-11-11 — on `dev`, superseded by rc.201

Calls over I2P lose less audio (owner, 2026-11-11: "minimise the audio
loss"). From the rc.199 device reports: an 8-minute call missed 8-12% of
frames at playout and its jitter buffer threw away ~500 more to keep the
delay down.

- **A burst no longer costs words.** After an I2P tunnel stall the frames
  arrive in a clump and the buffer has to catch up. It used to drop the
  oldest frames, speech or not; now each frame is marked speech or silence
  by the sender (in padding it always sent, inside the encryption: the
  packet does not change), and the buffer shortens pauses first. Speech is
  only dropped if the backlog passes half a second. Group calls too.
- **Error correction follows the real loss.** Opus FEC (a low-rate copy of
  the previous frame inside each packet, same size on the wire) starts at
  10% instead of 5%, and each end now reports how much of the other's audio
  it is missing, so the sender sets it to match (5-30%).
- **Changing the audio route no longer ends the call.** Speaker, earpiece,
  Bluetooth or a headset mid-call: the microphone or speaker is reopened on
  the new route (rc.199 lost a call 16 s in this way). A device that keeps
  dropping still ends it after three tries.
- **The phone icon turns green only once the call path has settled**: a
  minute after its tunnels are built. Until then it is amber and says how
  long is left ("ready in 42 s"); a call can still be made.
- **The call summary says what was repaired**: frames recovered by FEC,
  holes by length (single frames versus longer stalls), pauses shortened
  against speech dropped, the FEC level, and route changes. Also in the
  diagnostic report.

Works with older builds: nothing new is negotiated, and an older peer's
frames and PONGs are handled exactly as before.

## Android 0.7.0-experimental.rc.199-untested — 2026-11-11 — on `dev`, not yet tested

The last build tested on devices is rc.194, on `main`.

- **Security updates before the next device test.**
  - The Python runtime inside the APK moves to Chaquopy 17.2.0: CPython
    3.12.7 -> 3.12.15, and its OpenSSL (which slixmpp's TLS uses) from
    3.0.15, a series past its support, to 3.5.9 LTS.
  - pyasn1 0.6.4 -> 0.6.5 (four CVEs; it parses data from the network for
    slixmpp) and setuptools 84.0.0 -> 84.1.0 (one advisory; it only builds
    slixmpp).
  - The Rust core's hardening (review findings F1-F5): a wiped chat refuses
    to encrypt or decrypt instead of running on placeholder keys; SMP's
    zero-knowledge responses are computed in constant time; handshake and
    ratchet secrets are wiped on every exit path. Dependencies updated to
    their newest compatible releases (ml-kem 0.3.4, ml-dsa 0.1.2,
    crypto-bigint 0.7.11, ...). Nothing changes on the wire: old and new
    builds complete a handshake and exchange messages both ways.
- **The diagnostic report shows each handshake step.** Which handshake
  message arrived from a contact, whether it was refused or failed (by error
  type, never content), when a session came up and how long it took.

## Android 0.7.0-experimental.rc.198-untested — 2026-11-11 — on `dev`, not yet tested

- **Engine tidy-up for auditors (no change in behaviour).** The session's
  SMP code moved out of `otrv4+.py` into `client/otrv4plus_session_smp.py`,
  and the 386-line handler for incoming SMP messages is now one short method
  per message (SMP1 -- with the race tie-break and the held-SMP1 path in
  their own methods -- SMP2, SMP3, SMP4, abort, error). The engine's state
  enums and constants (`otrv4plus_states.py`) and its TLV record
  (`otrv4plus_tlv.py`) are their own modules too. An unused Python
  `SHA3_512.hmac` was removed: every MAC is computed in Rust.

## Android 0.7.0-experimental.rc.197-untested — 2026-11-11 — on `dev`

- **The Connect screen counts down while the router gets ready** (owner,
  2026-11-11). While sign-in or sign-up waits for a just-started built-in
  router to be able to find the server, the screen says so -- "still joining
  the I2P network ... trying again by itself for up to 1:48 more. No need to
  tap again" -- instead of only "building tunnels".

## Android 0.7.0-experimental.rc.196-untested — 2026-11-11 — on `dev`

- **rc.195's wait now covers the router's first searches too.** The rc.195
  report (2026-11-11): sign-up waited through seven instant "not found"
  answers, then the router's first real search missed after 30 s and the
  attempt failed; the next tap found the server in under a second. A router
  that was too new when the attempt began now gets up to two real searches
  as well, within a 150-second wait. The same report stayed connected for
  31 minutes, past the 11-minute point where rc.194's connection dropped.

## Android 0.7.0-experimental.rc.195-untested — 2026-11-10 — on `dev`

From a device report (Pixel 7): sign-up failed five times in two minutes on
a just-started built-in router, and a connection dropped 12 minutes later.

- **A just-started router is waited for, not failed on.** i2pd answers "not
  found" for the server's address within milliseconds while it has no peers
  to search with; sign-in and sign-up now ask again (3 s, 5 s, 8 s, ... up to
  two minutes) instead of failing at once. A real "not found", which takes
  seconds, still fails at once.
- **The report says more about a drop.** The built-in router now logs
  warnings as well as errors (its log is cut back once over 512 KB), and
  after a dropped connection its last 15 lines go, scrubbed of addresses,
  into the diagnostic report, with how long the stream lived and how long
  it had been silent. A failed sign-up now records the transport's own
  reason, not only "network".
- **CI:** two builds publishing at once can no longer delete each other's
  release and leave the Releases page empty.

---

## Android 0.7.0-experimental.rc.194 and desktop 0.15.0 — 2026-11-10 — tested release, on `main`

Tested by the owner on two Android 15 phones (a Pixel 7 and a Xiaomi) and a
Linux laptop: everything since rc.189 below. **Not yet tested: a group call
with all five members**; three (two phones and the desktop) were. `main`
now holds this build; a later `dev` build says **-untested** in its version
name again until it is tested too.

- **New: Mask my voice in calls** (1:1 and group; Android, desktop, terminal
  `/mask`). Your words stay clear; your voice does not sound like you. Pitch
  and formants move together, a low voice up and a high one down, by random
  amounts drawn per call on your device and never sent. Your real voice
  never leaves the device: the call carries silence until the mask is ready,
  and if it cannot run. It defeats recognition by ear and naive voiceprint
  matching, not a determined analyst (`docs/VOICE_MASK_CALLS.md`).
- **New: app lock (Android).** A passphrase, Molly-style: everything stored
  on the phone sits under a 256-bit key that the passphrase and the phone's
  secure hardware (StrongBox or TEE) unlock together. The passphrase is
  never a `String` and is wiped after use. Locking signs out and ends the
  app's process. Auto-lock after 30 s to 1 h in the background (never during
  a call), Lock now, change passphrase, turn it off. There is no recovery
  (`docs/APP_LOCK_PASSPHRASE.md`).
- **New: CAPTCHA sign-up.** Creating an account on a server that asks for a
  CAPTCHA (XEP-0158/0231) shows the image inline in the apps; a server that
  offers only a web link is refused, and no password is sent.
- **Group calls:**
  - a member who joins before the others have verified them is admitted once
    they are, instead of being left out (three verified, two in the call);
  - a call ends when its group is deleted, left or you are removed;
  - "Your microphone is sending silence" when your microphone is muted
    outside the app.
- **Echo:** the desktop and terminal load PulseAudio/PipeWire echo
  cancellation by themselves (local DSP only, no network), and it survives
  mute.
- **Connection:**
  - a dropped connection keeps its I2P session, so it reconnects faster;
  - a retry waiting while the phone sleeps starts as soon as the phone
    wakes (screen on, unlock, network back);
  - a just-started router is no longer reported as "address not found".
- **Diagnostics:**
  - desktop: Settings → Diagnostics → Save diagnostic report, the same
    redacted report as the phones;
  - calls now report echo control, audio rates, sent/received/dropped
    counts and every state change.
- **Groups and trust:**
  - a deleted group is forgotten on every client, not retried;
  - a contact's changed key no longer silently blocks files, voice and
    groups: it says so.
- **Files:**
  - a file arriving in the apps is never plaintext on disk, even partly;
  - on the desktop the viewer's decrypted copy lives in RAM.
- **Terminal:** `/open` received files, `/play` voice notes, `/people` for the
  Welcome room.
- **Desktop crypto-erase:** key files are wrapped by a key held in the
  system key store, so Wipe & Exit's deletion of that key makes leftover
  files unreadable.
- **Post-quantum on pure Rust and the group hardening pass (F1–F7)**, below.
  Both phones must be on rc.190 or newer for secure groups; group
  fingerprints changed, so re-verify each group.

### Earlier in this release cycle (dev notes, 2026-10-30 to 2026-11-02)

- **Post-quantum crypto on pure Rust, and MLS hashing to SHA-512** (owner
  go-ahead, 2026-11-02):
  - **`pqcrypto-mlkem` / `pqcrypto-mldsa` / `pqcrypto-traits` (unmaintained
    C bindings) replaced by the pure-Rust `ml-kem` 0.3 and `ml-dsa` 0.1**
    across the whole shipping tree — core wrappers (`src/mlkem.rs`,
    `src/mldsa.rs`), DAKE, SMP, and the MLS crate (`mls/src/mlkem.rs`). The
    wire byte formats are unchanged (FIPS 203 ek 1568 / expanded dk 3168,
    FIPS 204 pk 2592 / expanded sk 4896 / sig 4627), cross-checked in
    `Rust/audit`. `cargo tree` now shows no `pqcrypto-*` in the build.
  - **`otrv4-mls` is now `#![forbid(unsafe_code)]`** (was `deny`): the
    former PQClean FFI for seeded ML-KEM key generation is gone, since
    `ml-kem` provides `DecapsulationKey::from_seed` in safe Rust. The core
    was already `forbid`.
  - **The hybrid MLS suite 0xF0A1 now hashes and HKDFs with SHA-512**
    (was SHA-384). The vendored ciphersuite table binds 0xF0A1 to
    `Sha2_512` / `HkdfSha512`; the provider, HPKE (`mls/src/hpke.rs`) and
    group fingerprints follow (fingerprints are 64 bytes now, not 48). The
    private code point's name keeps its historical `SHA384` token. The
    non-hybrid reference-cross-check suite moved from 0x0907 (SHA-384) to
    the standard 0x0906 (`…_SHA512_MLDSA87`); `tests/interop.rs` and
    `tests/hpke_cross.rs` agree byte-for-byte with the reference OpenMLS
    provider and hpke-rs on the SHA-512 path. The HPKE binding combiner
    (SHA3-256) and the composite signature are unchanged.
  - **`MAX_MESSAGE` for MLS group payloads raised 1 MiB → 4 MiB.**
  - Tidy-up: `NOTICE` regenerated from the shipped dependency graph (the
    four `pqcrypto-*` attributions drop out, `ml-kem` / `ml-dsa` come in);
    `tests/test_mlkem_kat.py` now points at the pure-Rust `otrv4_core`
    entry points and skips cleanly on a release wheel that omits the
    `raw-key-test-api` test gate, instead of failing to import.
  - **NIST ACVP vectors pinned against the shipping `ml-kem` / `ml-dsa`**
    (test-only, `Rust/audit`): ML-KEM-1024 keyGen, encapsulation,
    decapsulation (incl. implicit rejection) and both FIPS 203 key checks;
    ML-DSA-87 keyGen, hedged sigGen and sigVer, through the same crate
    calls the shipping wrappers make. Extracted from ACVP-Server at a pinned
    commit with SHA-256-checked sources (`vectors/extract_acvp.py`); a
    version-parity test keeps the audit lockfile on the shipped versions;
    CI job `acvp.yml`.
  - **Post-quantum hardening pass** (security-audit findings F1-F7,
    2026-11-02):
    - **F1: ML-DSA-87 signing is hedged again** (FIPS 204 Algorithm 2 with
      fresh per-signature randomness, as the PQClean bindings did). The
      migration had switched every signer to the deterministic variant,
      which is weaker against fault and side-channel attacks. Verification
      and wire format unchanged.
    - **F7: a malformed published ML-DSA key can no longer abort the
      process.** `ml-dsa`'s `from_expanded` panics (so, with `panic=abort`,
      crashes) on a bad expanded key, and an F4 "retired key" publication
      carries an attacker-chosen one. `from_parts` now refuses an
      undecodable key before it is ever decoded.
    - **F6: the composite signature binds both component public keys**
      (`m' = label-v2 || SHA-512(pk) || m`), so neither half verifies
      paired with another key's half. Wire-format change (no users).
    - **F3: the client offers and accepts only the hybrid suite 0xF0A1;**
      the non-hybrid 0x0906 is served only behind the test-only
      `reference-interop` feature (for the OpenMLS cross-check).
    - **F2: per-input MLS size bounds** (key package 64 KiB, room message
      1 MiB, Welcome 4 MiB), the same in Rust and the Python bridge, pinned
      by a test. The earlier single 4 MiB bound never took effect.
    - **F5: X448 moved to `ed448-goldilocks-plus`** (its RFC 7748 X448,
      secrets `ZeroizeOnDrop`), retiring the unmaintained `x448` 0.6 /
      `ed448-goldilocks` 0.7; RFC 7748 vectors pinned. **F4: PQ key and
      shared-secret temporaries are now owned in wiped buffers.** Five
      crates leave the shipped graph.
- **Updated: the built-in router is i2pd 3.0.0.1** (was 2.61.0), phone build
  **rc.191-untested** (versionCode 192). Among its fixes: a SAM session
  closed a few seconds after a reconnect, invalid sessions for
  out-of-sequence streaming packets, and stalled UDP tunnels. Its new
  BitTorrent client is compiled out (`-DWITH_TORRENTS=OFF`); the app uses
  SAM only. Every `i2pd.conf` key the app writes was checked against
  3.0.0.1.
- **Updated: Rust crates, within each version range.** Releases at least
  two weeks old are taken, and security fixes at once whatever their age
  (owner, 2026-10-30):
  - **openmls 0.9.2**, for two advisories in group messaging:
    GHSA-p276-g3f3-wwgh (a rejected private message advanced the sender's
    ratchet and blocked that sender's next message) and GHSA-94v4-rg25-x625
    (removed members could reappear after an external commit). A tampered
    group message no longer costs the genuine one.
  - **crypto-bigint 0.7.9**: 0.7.8 was yanked (a semver break, not a
    security bug); the RUSTSEC-2026-0387 fix is in every 0.7.6+.
  - `libc` 0.2.191; the `audit` and `fuzz` lockfiles now match the core
    (they still had `crypto-bigint` 0.5).
  - `thiserror` 2 and `dashmap` 6 (major versions, no cryptography): the
    core's 199 and MLS's 78 tests pass, clippy clean.
  - **The RustCrypto hashes and AES-GCM** (owner's go-ahead, 2026-10-30):
    `aes-gcm` 0.11, `hmac`/`hkdf` 0.13, `sha2` 0.11, `sha3` 0.12 (its
    SHAKE-256 is now the `shake` crate), in the core and in MLS. HMAC over
    SHA3-512 uses `hmac::SimpleHmac`, the same RFC 2104 construction, as
    `sha3` 0.12 no longer offers the block core `Hmac` needs. Every pinned
    known-answer test passes unchanged (core 199, MLS 78 including the
    byte-for-byte HPKE cross-check); phone build **rc.192-untested**
    (versionCode 193).
  - **pyo3 0.30.1.**
  - **Hardened:** the new versions' `zeroize` feature is on for `aes-gcm`,
    `hmac`, `sha2`, `sha3` and `shake`, in the core and MLS: cipher and
    hash states are wiped when dropped. The versions they replace offered
    no such option.
  - Not taken: `rand` 0.10, `rand_core` 0.10, `getrandom` 0.4 and
    `num-bigint` 0.5. They are the entropy source for every key, and the
    curve crates (`x448` 0.6 and others) take `rand_core` 0.6 generators,
    so moving them means a second RNG stack or replacing those crates.
    `hpke-rs` 0.8 too: it is a test-only cross-check pinned to what MLS
    is checked against.
- **Hardened: the APK's Python packages are checked by SHA-256.** Every
  third-party file the APK's Python is built from is named by hash in
  `android/app/python-lock.txt` and downloaded with `pip --require-hashes`.
  The build installs from nothing else (docs/SECURITY_ISSUES.md S1).

## Unreleased (dev) — audit and hardening pass, 2026-10-26

Dev builds from 2026-10-27 are **rc.187** (versionCode 188) and **desktop
0.14.10**, so a phone or laptop running them can be told from rc.186.
From 2026-10-28 the phone build is **rc.188** (versionCode 189) and the
desktop build is **0.14.11**; later that day the phone build is **rc.189**
(versionCode 190).

- **Changed: opening the app never connects by itself.** After a force
  close it signed in with the saved account straight away, starting the
  built-in I2P router before anything was pressed. Now nothing starts until
  the username and password are typed and Log in is pressed; the saved
  username is filled in.

- **Added: server rooms on the desktop.** The Rooms tab has Server rooms:
  a scan of what the server lists, as on the phone. A server admin also
  sees hidden rooms and can delete any room or group; members of a deleted
  group have their copy ended by their app. An encrypted group is offered
  as Ask to join, for an admin too: without an invitation over OTRv4+
  there are no keys, so the server's admin cannot read it.

- **Added: the diagnostic report says how long sign-in took.** The summary
  showed only the clock time the link came up, which read like a duration.
  It now has a `took` line: the whole wait from Connect (or the app
  resuming, or a drop) to signed in, split into the built-in I2P router
  starting, the I2P tunnels to the server, and the server login, with
  anything left (engine start, failed attempts, waits) shown so the parts
  add up.
  After Create account, the clock runs from the Create account tap, so the
  router that started for it is counted, and creating the account is its
  own part (on the Connect screen too). A router still joining when the
  attempt went ahead is counted as router time as well.

- **Fixed: deleting a group could remove nobody.** The app took the
  group's creator to be whichever member's name sorted first, not the one
  who made it. A creator called "dontlook" with a member called "charlie"
  was not the creator in its own app, so Delete skipped removing everyone
  and only took the room down; members who were not in the room just then
  kept the group. The creator is now read from the group itself (the first
  member of its tree). Delete also tells each member over their OTRv4+
  chat, at once or when a session is up, and their app ends its copy and
  takes the group off the list. Before any of that, the creator says so in
  the group itself, so every member in the room ends its copy at once.
  Only the creator can do this. The same
  mistake had picked the wrong person to run group verification.
- **Fixed: Termux users were not shown as online in the apps.** The apps
  list who is online from the server's Welcome room, which the terminal
  never joined. It now joins it, found the same way the apps find it
  (`--no-welcome` keeps it out: everyone in the room sees your address).
- **Added: Log in again on the desktop.** When the connection has failed or
  stopped, the banner offers a way back to the login form instead of only
  saying so.
- **Changed: both copies of a chat or group go when its keys are published.**
  "Publish Chat Keys" is now **End chat & publish keys…**. When either
  person presses it, the other person's app also removes the chat's earlier
  messages, once its own keys are published and confirmed by its own
  server, and both show one line saying so. The same for Publish Group
  Keys: once the keys are out, every member's app removes the group's
  earlier messages. Only the button does this; signing out, quitting and
  automatic key publication clear nothing. The terminal keeps no history
  and prints the line.
- **Fixed: the terminal could not join a group after the chat's keys were
  published.** A session that had ended still reported its old level, so
  the apps could show a lock for a chat that had none, and the terminal's
  "y" to an invitation failed with `otr_required`. The level now follows
  the live session; the terminal starts a new session and accepts the
  invitation once it is up.
- **Fixed: the terminal sent queued messages and invitations before its
  handshake finished.** When the terminal started the session, what was
  waiting went out ahead of its last handshake message and the other side
  dropped it. It now goes after.
- **Fixed (F4): a published group key stayed live for a member behind.**
  A member that had not yet processed the rotation would accept a message
  signed with the published key as the publisher's. Keys are now
  published only once every other member's app has acknowledged the
  rotation, and no past epoch is kept (stated in the code, not left to
  the library default). Publish Group Keys shows "waiting for N members"
  until then. F4 was never in a release (docs/SECURITY_ISSUES.md F4).
- **Checked (F4): what a published group key cannot do.** Five tests
  (`client::f4_containment_tests`) show a published leaf key signs nothing
  a member accepts after its retirement, derives no later key, is refused
  by a member in a later epoch and is no key in another group. The refusal
  rests on OpenMLS keeping no past epoch (its default); a member that has
  not yet processed the rotating commit still accepts old-epoch messages
  (docs/SECURITY_ISSUES.md F4).
- **Fixed (P2): a chat could stop decrypting silently.** The engine forced
  a DH step at every rekey boundary even toward a key it had already
  stepped toward, which the other side cannot follow: from the 101st message
  from one side after a key change (up to the 200th before any), or in a
  chat open across two days,
  every later message failed to decrypt with no error shown. Now at most
  one step goes toward each key; the next comes with the reply.
  `tests/test_p2_forced_steps.py`.
- **Fixed (P1): the apps now warn when a contact's key changes, and
  remember contacts across restarts.** On Android and the desktop the
  contact's fingerprint was never checked, and the pins were forgotten at
  every start, so a changed key was accepted without a warning. Now the
  key is checked when a chat's encryption comes up; a changed key shows
  "Their key has changed"; nothing waiting is sent, and calls and files are
  refused, until you check with the contact and reset trust. Reset trust
  then keeps the key you checked. Each account's pins are kept sealed, in a
  store of their own, and Wipe & Exit destroys it. A store that will not
  open is refused, not replaced. On an Android device whose Keystore does
  not work the pins still last one run. `tests/test_p1_trust_pins_per_run.py`.
- **Create account says why it failed, and works from every app.** On
  Android, Create account could end with only "The account could not be
  created (PyException)": anything Python raised while preparing the
  account crossed into Kotlin bare, and the app kept only the class name.
  Now the account's refusal (`identity_unavailable`, `trust_unavailable`)
  comes back as a code and a sentence with nothing sent, registration
  never raises, and any other failure is named by its code or its Python
  type, never its text. The terminal client gains `--register`: it creates
  the account the apps' way (same route rules, X1 check, SCRAM-only), then
  signs in. `tests/test_account_creation_never_raises.py`,
  `tests/test_terminal_register.py`.
- **Saved contact keys that will not open: a way out on the phone.**
  They no longer stop Create account, which uses neither the keys nor the
  identity, and once the server has created the account, keys saved
  under that username (an earlier account's) are cleared with a notice and
  the sign-in goes on. A refused sign-in (`trust_unavailable`) offers "Forget saved
  contact keys…", with a dialog saying every contact becomes a first contact
  again; nothing is discarded without it. Wipe & Exit now removes the
  markers before the vault, and the Keystore key is made once even when
  the vault sections open at the same moment: the two ways a marker could
  outlive its record.
- **A server pins file that will not open stops the connection.** The file
  recording which I2P destination each server was trusted at was read as
  empty when it was damaged, so a changed server looked like a first visit.
  Now the app and the terminal stop before anything reaches the router,
  name the file, and change nothing: move it aside or restore it, then log
  in again. The default server and typed `.b32.i2p` addresses are not
  affected. `TestAnUnreadablePinsFileIsRefused`.
- **The terminal client's trust pins are sealed, and refused when they will
  not open.** `~/.otrv4plus/xmpp/trust.json` was plaintext, and a corrupt one
  loaded as empty, so every contact became a first contact. The pins are now
  sealed under their own key file in `~/.otrv4plus/xmpp/trust/`; the old file
  is moved in once and removed. `tests/test_terminal_trust_sealed.py`.
- **"Make Chat Deniable…" is now "Publish Chat Keys…", and "Make Group
  Deniable…" is "Publish Group Keys…"** (confirm: "Publish keys"). The
  labels name what the action does, as the dialogs do; deniability itself
  is not demonstrated, so no label claims it. `/deniable` keeps its name.
- **The dialogs and `/deniable` describe the mechanism and its residuals
  and no longer say "deniability pending external audit"**: "Not independently reviewed. A copy made before the
  keys are published, or a close that does not finish, can still be proof."
- Corrected claims across README, SECURITY.md, SPEC, SECURITY_ISSUES and
  the MLS hardening notes; the record is docs/AUDIT_CLAIM_MATRIX.md,
  docs/AUDIT_TEST_INTEGRITY.md, docs/AUDIT_THREAT_MODEL.md,
  docs/CRYPTOGRAPHER_QUESTIONS.md and docs/AUDIT_SUMMARY.md.

## Android 0.7.0-experimental.rc.186 — 2026-10-26 — One-to-one deniability, pending external audit: confirmed publication, audited from the wire (core 0.13.2)

> **Audit correction (2026-10-26).** This entry overstated three things,
> corrected under "Unreleased" above. The app no longer says "pending
> external audit": no deniability property is claimed (L1 is
> RESOLVED-CODE). Make Chat Deniable *asks* the server to confirm and
> starts the new session whatever the answer. Unconfirmed closing messages
> are kept in memory only (never written to disk) and re-sent up to 40
> times while the app runs, not "until the server confirms"; if the app
> closes first, they are lost.

**One-to-one chats: deniability of what was said, pending external audit**
(security issue L1). "Pending external audit" is how the app now describes
it, and it claims no more than the tests below show.

- **Make Chat Deniable waits for your server to confirm** that it received
  the closing messages publishing the keys, before the new session starts.
  An XMPP server answers a ping only after reading everything sent before
  it. If the server doesn't answer, the app says so, keeps the closing
  messages, and sends them again until the server confirms. That includes
  when you were offline at the press, or your contact was. Android, the
  desktop and the terminal (`/deniable`) all behave this way.
- **Audited from the wire.** A new test acts as an outsider holding only the
  frames two real apps sent: no keys. After Make Chat Deniable (or
  sign-out), it finds on the wire the key that re-authenticates every line,
  in both directions. That includes a line lost on the way and one that
  arrived out of order. No key appears before its message was delivered,
  and nothing published authenticates the new session. A control test
  shows the last lines stay provable if the closing messages never arrive,
  which is why the app now waits for the server.
- **What it does not cover, and the app says so:** that you talked. Starting
  a session is signed with ML-DSA-87, and that signature can be traced to
  you (SPEC §10.1). Confirmation comes from your server, not from your
  contact. Closing messages still unconfirmed when the app closes are not
  sent later.
- Groups: the Make Group Deniable text now also says anything copied before
  the keys are published stays signed, and that it is pending external
  audit.
- Tests: `tests/test_deniability_wire_audit.py`,
  `tests/test_deniable_confirmation.py` (real slixmpp against a scripted
  server), `DeniableChatTest`.

## Android 0.7.0-experimental.rc.185 — 2026-10-26 — Group invitations recover from a lost handshake; group signing keys published; deniable chats delete their history (core 0.13.2)

- **Group invitations that never arrived.** An invitation waits for OTRv4+
  with the person invited, and so does a queued message. Until now the app
  stopped trying when it already had any session object for that contact:
  one that had ended, or a handshake whose message was lost. Over I2P a
  message can be lost, and so can a handshake right after Make Chat
  Deniable. The invitation then waited until the app was restarted.
  - Now a handshake counts as running only while it is in progress and not
    past its 2-minute timeout.
  - A stalled one is started again for anyone something is waiting for: at
    most once every 2 minutes per contact.
  - The tests run two real apps end to end: invite by name, from the online
    list, with the chat open, after Make Chat Deniable on either side, and
    with a handshake message lost on the way.
- **Make Chat Deniable now deletes that chat's history on this device**, so
  only the new session's messages are shown. The chat stays open, and the
  confirmation says so.
- **Group signatures can be denied after the fact** (security issue F4,
  using "epochal signatures"). Every member's group message is signed, and
  until now those signatures stayed checkable for ever.
  - Each automatic key change (every 50 messages or 30 minutes) already gave
    you a new signing key. Now your old key is kept and then published to
    the group's members 10 minutes later. After that, any member could have
    signed what it signed. The key you use now is never published.
  - **Make Group Deniable…** (in a group's panel) changes your key at once,
    publishes your earlier ones as soon as the room confirms the change, and
    deletes the group's history on this device.
  - The keys are built into the publication, and checked on arrival, inside
    Rust; the app sees only their fingerprints. A published key cannot sign
    new messages into the group.
  - An older client drops the publication without showing it.
  - Anything leaked before the publication stays signed. The mechanism has
    not been independently reviewed, and the app says so.
- Tests: `tests/test_group_invite_end_to_end.py`,
  `tests/test_f4_group_key_publication.py`, `retired_key_tests` (Rust),
  `DeniableChatTest`.

## Android 0.7.0-experimental.rc.184 — 2026-10-26 — The same account keeps its fingerprint; MAC keys published before Wipe & Exit; deleting a group removes everyone (core 0.13.2)

- **The same account on the same phone keeps its fingerprint** (security
  issue F3; SPEC §3.1). Every account still has its own identity, so accounts
  cannot be linked by their key. It is made on that account's first sign-in on
  this install, sealed inside Rust, and kept: on Android in the Keystore
  vault (sealed a second time), on the desktop as 0600 files. Signing in to
  the same account again shows the same fingerprint, so contacts are no longer
  warned of a key change after every restart.
  - A reinstall or Wipe & Exit makes a new identity. If the phone's keystore
    can't be used, the identity is new each time the app starts.
  - The key is not computed from the username and the device: anyone who
    learned those could compute it.
  - The verified mark is still not saved; a verification lasts until the
    app closes.
- **Wipe & Exit and sign-out: the messages that publish MAC keys now leave
  before the connection does.** The keys were already retired and each chat's
  closing message made, but the connection was then aborted, which could drop
  them. Now the app ends the stream and waits (up to 10 seconds) for the
  server's reply, which confirms the server received every closing message. A
  contact who is offline may still never receive theirs.
- **Deleting a group removes everyone first.** The creator removes every
  member in one group commit and waits for the room to confirm it. Only then is
  the room deleted. If it isn't confirmed in time, nothing is deleted, and
  Delete says to try again.
- **Desktop: the Rooms tab flashes, with a count, while a group invitation
  you haven't seen is waiting.** Opening Rooms stops it.
- Tests: `tests/test_f3_stable_account_identity.py`,
  `tests/test_closing_messages_arrive.py` (real slixmpp),
  `tests/test_group_delete_removes_everyone.py` (real group clients),
  `InviteAttentionTest`, `VerificationTest`.

## Android 0.7.0-experimental.rc.183 — 2026-10-26 — One identity per account; the route enforced on the whole app, no DNS on I2P or Tor (core 0.13.2)

Security issues F2 and N1 (docs/SECURITY_ISSUES.md), both closed with
regression gates.

- **F2: one identity per account.** The identity key goes out in every
  handshake, inside a message the XMPP server relays. Until now, two accounts
  used one after the other in the app, or on one machine with the terminal
  client, sent the same key, so the server or a contact of both could link
  them. Now every account has its own Ed448 and ML-DSA identity (SPEC §3.1).
  On Android and the desktop, signing in as a different account replaces the
  identity before anything is sent as that account. The old keys are wiped in
  Rust, and the old identity's chats are ended (deniably, L1) and its pins
  dropped. The terminal client keeps one sealed record per account, and the
  file name is a hash, not the JID. Your existing terminal identity stays with
  the first account that signs in, so its contacts see no key change. Key
  generation and sealing are unchanged.
- **N1: the route is enforced on the whole app process.** The route still
  comes from the server name, as before:
  - `.i2p`: only I2P via SAM;
  - `.onion`: only Tor;
  - anything else: TLS, with the certificate checked.

  A process-wide audit hook now enforces it. On I2P and Tor, the app's own
  code can reach only this device's loopback and the configured bridge, and
  resolves no names at all. No `.i2p` or `.onion` name is ever sent to DNS, on
  any route. The rule takes effect before sign-in, account creation or a
  server test sends anything. slixmpp's own resolver (aiodns), which bypasses
  the hook, is switched off on those routes; the APK does not include it.
- **Router choice stays on this device:** a local I2P app's SAM bridge on
  127.0.0.1:7656 first, then the bundled router. Nothing on the local network
  is scanned or tried. On the desktop, a SAM bridge on another machine must be
  typed in as an IP address, and the screen warns that SAM has no password.
  The terminal client refuses `--no-i2p` for an `.i2p` server.
- **Not covered by N1:** the bundled router is a separate process. On its
  first start it reseeds over HTTPS, which looks up the reseed servers' names,
  and then connects to other I2P routers. Using a local I2P app avoids both.
  None of this has been checked with a packet capture on a device yet.
- Tests: `tests/test_f2_per_account_identity.py`,
  `tests/test_n1_network_isolation.py`, `VerificationTest`.

## Android 0.7.0-experimental.rc.182 — 2026-10-26 — MAC keys retired by an exact rule, Make Chat Deniable; signed out means signed out (core 0.13.2)

Security issues L1 and U1 (docs/SECURITY_ISSUES.md), both closed with
regression gates.

- **L1: MAC keys are retired and published by an exact rule** (SPEC §5.8).
  A message's MAC key is published by its receiver once it has received and
  authenticated the message, or once the stored key for a message that never
  arrived is deleted, or when the session closes. A sender never publishes the
  key of its own message any more. Until then, a DH ratchet step published the
  key of our last sent message, which the peer might still be waiting for. The
  keys cross from the Rust ratchet only as the encoded wire field, and each is
  wiped as it leaves.
- **Make Chat Deniable…** in every established one-to-one chat (Android ⋮
  menu, desktop header; `/deniable` in the terminal). It publishes every MAC key
  of the session, ends it, and starts a new session that has no link to the old
  one. The mechanism has not been independently reviewed yet, and the app says
  so.
- **Every session closes the same way** at sign-out, Wipe & Exit, quit, when
  the peer ends it, and on error, before any key is wiped. Without a network the
  keys are still retired and wiped.
- A late message from an older chain whose key is still held is now decrypted
  instead of failing. A new handshake never reuses an ended session. A peer's
  closing message that arrives after our side has ended is dropped quietly, and
  no longer starts a handshake.
- **U1: signed out means signed out.** About & licences now goes back to
  sign-in, not to the chat list, and no signed-in screen shows while signed
  out. The device's identity fingerprint is withheld until a login succeeds:
  Android, the desktop (no longer on its sign-in screen) and the terminal
  (`/identity`). Sign-out drops the open chat, profile and identity shown.
- Tests: `tests/test_l1_revelation_gate.py` (T1-T8), `ratchet::l1_retirement`,
  `tests/test_u1_signed_out_surfaces.py` (U1-T1..T6), `AuthGateTest`,
  `DeniableChatTest`.

## Android 0.7.0-experimental.rc.181 — 2026-10-26 — The creator answers requests to join; desktop zoom pans (core 0.13.2)

Device reports (2026-10-25): the creator was not told that someone asked to
join their group, and a zoomed picture on the desktop could not be moved.

- **The creator decides who joins.** A request to join an encrypted group now
  goes to the group's creator, and only to them. It prompts on whatever
  screen is open (Accept / Deny / Later) and raises the notification when the
  app is in the background. A request replayed from the room's history (the
  creator was away when it came) prompts too.
- **Deny makes a pest wait.** After a denial the same person's next request is
  not shown for 15 minutes, then 30, then 60, doubling with each denial. The
  count is kept in the group's sealed state, so restarting the app does not
  reset it. Accept sends the usual OTRv4+ invitation and clears the count. A
  request that was already denied, replayed from history, is never asked
  about again.
- **Desktop viewer:** a zoomed picture can be dragged to pan, has both scroll
  bars, and stays centred at each zoom step.
- Tests: `test_group_entry_requests.py` (creator only, history, 15/30-minute
  waits, replay, accept), `test_join_request_creator_decides.py` (real MLS:
  the creator is the first member, denials survive a restart, leave forgets),
  `test_join_request_prompt.py`, `EntryRequestTextTest`, and
  `test_desktop_file_viewer.py::test_a_zoomed_picture_can_be_moved`.

## Android 0.7.0-experimental.rc.180 — 2026-10-25 — Verify once, creator removes who failed; members view for 100; New chat lists who is online (core 0.13.2)

Owner requests (2026-10-25): verification happens once and whoever got the
passphrase wrong can be removed by the creator; the members view works for a
100-member group; New chat lists who is online.

- **Group verification happens once per member.** Each member key gets one
  SMP with the creator. A failure is recorded against that key on both sides,
  kept across restarts, and never retried. That also means the passphrase
  can't be guessed by retrying. When everyone is verified or failed, the run
  ends and its passphrase is zeroed. Invited again (a new key), a member gets
  a new attempt.
- **Only the creator removes members.** The bridge refuses anyone else
  (`only_the_creator_removes`). The creator gets "Remove N who failed
  verification": one commit for all of them, and it asks first. The terminal
  client has `/group removefailed <room>`.
- **Members view for big groups** (Android and desktop): one summary line
  under the chat ("100 members · 97 verified · 2 failed · 1 not verified
  yet"). The list itself is in a sheet (desktop: a lazy side panel), with
  search, sections (failed, checking, not verified, verified, you) with
  counts, and a short row each. Remove appears on the creator's screen only.
  No line names every member any more: progress, "finished" and "verified so
  far" are counts. Shared rules: `GroupRoster` (GroupRosterTest).
- **New chat lists who is online** (Android): the roster, the Welcome room
  and the server's own list. One tap opens an OTRv4+ chat, and a non-contact
  is sent the contact request at the same time. The search box also takes an
  address or a user name. `NewChat` (NewChatTest).
- Tests: `test_group_verify_once.py` (real MLS and SMP: recorded, no second
  attempt, survives a restart, creator-only removal, a failure claimed by
  anyone else or for another key is ignored), `test_group_members_view.py`,
  `test_new_chat_lists_who_is_online.py`.

## Android 0.7.0-experimental.rc.179 — 2026-10-25 — Group verification by the creator; one-tap message (core 0.13.2)

- **Group verification, simpler and fast for large groups.** No passphrase
  when a group is made (Android, desktop, terminal). The group's creator
  presses **Verify group** in its chat and chooses the passphrase then;
  every member is notified and asked for it. Each member runs the full
  OTRv4+ SMP (4 steps, hybrid ML-KEM-1024 + ML-DSA-87 + ZKP, Argon2id) with
  the creator, who vouches for each success to the group, bound to the
  member's group key: 99 SMPs for 100 members (minutes) instead of 4,950
  between every pair (hours over I2P). Verified members are labelled; files,
  locations, voice notes and calls stay between verified members only.
  Members cannot start a run; once the creator has left, the longest-standing
  member starts it.
- **Message an online person in one tap.** Writing to someone who is online
  but not a contact sends the contact request for you; the message waits,
  encrypted only, and goes as soon as they accept.

## Android 0.7.0-experimental.rc.178 — 2026-10-24 — Contacts in the Welcome room count as online (core 0.13.1)

- People and "Invite people online" (Android and desktop 0.14.2): a contact
  who is in the OTRv4Plus Welcome room is listed online even when the
  roster's presence says offline. Contacts whose presence was not shared
  both ways were shown offline while both sides sat in the room, so the
  picker said nobody was online (alice on the desktop, charlie on the
  phone, both in the room). Leaving the room makes them offline again.

## Android 0.7.0-experimental.rc.177 — 2026-10-24 — Security: constant-time crates (RUSTSEC-2026-0387); group banner; desktop online list (core 0.13.1)

- **Security (Rust core 0.13.2): RUSTSEC-2026-0387.** crypto-bigint 0.5 could
  branch on secret values in operations meant to be constant-time, including
  Montgomery multiplication, which the SMP's modular exponentiation uses on
  the secret exponents. The SMP now uses crypto-bigint 0.7.8, and Ed448
  (profile and ring signatures, MLS) ed448-goldilocks-plus 0.18.1, which is
  on 0.7 too. Nothing on the wire changes: SMP values are checked against an
  independent implementation at the edges, Ed448 against the RFC 8032
  vectors, and a ring signature made by the previous build still verifies
  (`ring_sig::cross_version`). Older apps keep talking to this one.
- Encrypted groups: the "this device has no keys for it" banner no longer
  appears over a group that works. The room's history, replayed on join
  before the keys arrived, was taken as proof of no keys, and the verdict
  stuck; it now waits until the groups are open and no join is pending, is
  dropped once the group works, and the banner is taken down when the group
  joins or syncs.
- Desktop 0.14.1: People and "Invite people online" list who is online, as
  on Android (the Welcome room's people and the server's own list). The
  desktop only ever listed contacts before.
- Desktop: **Open** now shows on a received file's line. The line is a
  system line, and the button had been added only to ordinary bubbles, so
  the in-app viewer (0.14.0) could not be reached.
- Battery (Android): the connection service read the engine every 500 ms
  with the screen off as well, four calls into Python each time, and the
  phone never reached deep sleep. In the background it now reads events
  every 2 s and the roster and link status every 30 s; on screen, and
  during a call, it stays at 500 ms.

## Android 0.7.0-experimental.rc.176 — 2026-10-24 — One router decision for create account and sign-in (core 0.13.1)

- One router decision for Create account, Log in, and the sign-in after a
  new account: the I2P app's (or i2pd's) SAM bridge on the phone when it
  answers, otherwise the built-in router. Fixed: an account created through
  i2pd was followed by a sign-in that started the built-in router (minutes
  of warm-up) although i2pd was still running. A bridge that accepts but is
  slow to answer is now given 1.5 s, 3 s and 6 s instead of being taken for
  "no router", and once it has answered in this run a slow answer keeps it.
  A closed port still starts the built-in router at once.
- Guards: nothing outside the connection service may register an account,
  and both paths must choose the router before reaching the server.

## Android 0.7.0-experimental.rc.175 — 2026-10-24 — Create account finds the router first, then signs in (core 0.13.1)

- Create account works without the I2P app. It used to run from the
  Connect screen, outside the connection service, so it never started the
  built-in router or used its SAM port: with no I2P app running it failed at
  once with "Could not reach the server". It now takes Log in's route: the
  phone's I2P app if its SAM bridge answers, otherwise the built-in router,
  started and waited for. Only then is the account requested, tried again
  (5 s, 10 s, 20 s, then every 30 s, up to 10 minutes) while the server is
  not yet reached; anything the server answers (name taken, refused,
  CAPTCHA) is shown at once. Once the account exists it signs in by itself.
  Cancel stops it and keeps the router warm.

## Android 0.7.0-experimental.rc.174 — 2026-10-24 — Permanent bans only (core 0.13.1)

- Bans are permanent only (owner's choice). The profile's Moderation section
  has Ban permanently and Unban; "Ban for N days" is gone. The bridge and the
  server module (`mod_otrv4plus_moderation`) refuse a timed ban too. A timed
  ban stored by an earlier build still ends on its date. Re-run
  `prosody/install-server-limits.sh` on the server to install the module.
- The module's test harness now fails if a ban ever deletes an account or
  changes its password: nothing in the ban path does either.

## Android 0.7.0-experimental.rc.173 — 2026-10-24 — Group invitations never lost in silence; desktop notifies them (core 0.13.1)

- Group invitations are no longer lost in silence. When an account's
  encrypted groups could not open at sign-in (another copy of the app still
  held their state, or a build without group encryption), only a trace line
  was written and every invitation was then refused on arrival. The reason
  is now shown, an arriving group signal retries the open first, and a
  refused invitation says the groups were not open.
- Desktop: a group invitation, a verification request or a join request now
  raises a desktop notification (the kind only, never who), using the
  Android app's rules.

## Android 0.7.0-experimental.rc.172 — 2026-10-24 — Desktop viewer with the Android tabs; shared EXIF reader (core 0.13.1)

- Desktop 0.14.0: received files open inside the desktop app. A received
  file's line has **Open**; the viewer has the Android viewer's three tabs
  (File, Metadata, Hidden content), the same facts and checks (shared from
  the Android tree, not copied) and **Save to…** with the same warning.
  Pictures (fit, or 1×–8× with scrolling) and text are shown; PDF, audio
  and video are not opened on desktop yet, and their Metadata and Hidden
  content tabs still apply. The decrypted copy is transient (0700, deleted
  when the viewer closes, and first on Wipe & Exit).
- New shared `ExifReader`: reads EXIF (IFD0, Exif, GPS) from JPEG, PNG and
  WebP bytes, bounds-checked, so the desktop shows the same metadata fields
  as the phone. Checked against Pillow-written files and crafted/truncated
  input (ExifReaderTest).
- The desktop window title now reads 0.14.0, so a fresh build is visible.

## Android 0.7.0-experimental.rc.171 — 2026-10-24 — Notification tap asks before opening a conversation (core 0.13.1)

- Tapping the message notification no longer drops you straight into a
  conversation. The app opens on the chat list and asks "A new message from
  <name> is waiting. View it?" with View / Not now. "Not now" leaves the
  conversation closed (useful for someone you mean to ignore); with several
  senders waiting it asks about each in turn, newest first.
- The notification itself is unchanged: it still names nobody and the tap
  intent carries no sender. The names are held in memory only and are
  forgotten on sign-out, account change and Wipe & Exit.

## Android 0.7.0-experimental.rc.170 — 2026-10-24 — every viewer button on screen (core 0.13.1)

- **The viewer's buttons are all on screen** (Pixel 7 / Android 17: under a
  picture only Save to device showed, the rest below the screen). Save to
  device and Open with… are one row at the top, under the file's name; the
  zoom buttons and a PDF's Previous / Next are above the picture or page.
  Nothing that needs a tap is left at the bottom edge.

## Android 0.7.0-experimental.rc.169 — 2026-10-24 — 1:1 messages are never sent unencrypted (core 0.13.1)

- **A 1:1 message is never sent unencrypted** (owner report: another
  plaintext regression). The app used to write in the clear to a contact
  detected online without OTRv4+ (labelled "not encrypted"), and corrections,
  deletions and reactions to such a contact went as plain XMPP. A capability
  check that misjudged a real OTRv4+ phone therefore sent its owner's words
  unencrypted. Now every 1:1 message waits in the outbox until the contact is
  online and an OTRv4+ session is established, and the session is started for
  it; for a contact whose app offers no OTRv4+ the chat says the message waits
  and is never sent unencrypted. A last check refuses anything but an OTRv4
  frame on the wire for a 1:1 contact. Rooms are unchanged (plain rooms say
  they are not encrypted; secure groups are MLS).
- Tests rewritten from "plaintext before OTR" to the new rule, and
  `tests/test_outbox_no_plaintext.py` checks every capability state.

## Android 0.7.0-experimental.rc.168 — 2026-10-24 — documentation audit; Wipe & Exit says what it leaves (core 0.13.1)

- **Wipe & Exit's confirmation says what it does not touch:** files you saved
  outside the app with Save to device (rc.165). It said it erased "received
  files from this device", which is true of the app's own copies only.
- **Documentation audit before public testing.** The release page's
  "Verified on a real device" table keeps what was confirmed on phones up to
  rc.157 (a later regression is marked in its row: calls over the built-in
  router, fixed in rc.162); builds since are in the "NOT verified" table. It
  also said the built-in router relays transit traffic (it does not, since
  rc.118), that a `.i2p` name alone proves the server (the destination is
  pinned, X1), and that an older build still chats with rc.158. README,
  SECURITY.md, TECHNICAL.md, FEATURES.md and DEVELOPMENT.md now describe
  protocol v2 as it is: required of both peers, ML-KEM secrets folded into
  the ratchet from its first DH step (after 100 messages or 24 hours), and
  ML-DSA-87 signatures that make taking part provable; voice no longer needs
  the Python `cryptography` package; group calls were confirmed on phones in
  rc.89. Guards in `tests/test_release_notes.py`.

## Android 0.7.0-experimental.rc.167 — 2026-10-24 — no cryptography in the viewer's Kotlin (core 0.13.1)

- The Metadata tab no longer shows a SHA-256: rc.166 computed it in Kotlin,
  and the app keeps its cryptography in the Rust core (Kotlin's only
  cryptography is the Keystore vault; `tests/test_crypto_source_of_truth.py`
  failed on rc.166). The transfer already verifies the file's hash in the
  engine, as the viewer's header says.

## Android 0.7.0-experimental.rc.166 — 2026-10-24 — a tabbed viewer: File, Metadata, Hidden content (core 0.13.1)

- **The file viewer has three tabs: File, Metadata, Hidden content.**
  - **File:** the picture, PDF, text, audio or video, with zoom and the Save /
    Open with buttons as before.
  - **Metadata:** one scrolling list, never cut off: name, kind, size,
    dimensions, then every EXIF field the picture carries — GPS
    position, times, camera and lens (with serial numbers), owner, artist,
    software, comments — and, for a PDF, what its check found. Values the
    sender chose are shown as plain text, shortened, control and direction
    characters removed. Read off the main thread; dimensions come from the
    header without decoding the picture.
  - **Hidden content:** whether anything follows the real end of a JPEG, PNG
    or WebP (the commonest way to hide a file in a photo — an EXIF
    thumbnail's end marker is not mistaken for the picture's), how many bytes
    and what they look like (ZIP, 7-Zip, RAR, PDF, another picture, text,
    padding…); for a PDF, its scripts, attachments and other active parts. The
    tab says what it does not check yet: data hidden in the pixels (LSB) and
    edited areas, which need the forensics tools still to come. Pictures over
    32 MB are not read whole for this check.
- `HiddenDataTest`, `FileFactsTest`, `tests/test_viewer_zoom_and_attention.py`.

## Android 0.7.0-experimental.rc.165 — 2026-10-24 — save received files to the device (core 0.13.1)

- **Save to device.** Received files stayed inside the app, where Wipe & Exit
  destroys them. The viewer has a **Save to device…** button: it says first
  that the copy will be decrypted and outside the app (Wipe & Exit does not
  delete it, other apps allowed to read your files can read it), then opens
  Android's own save dialog. The app asks for no storage permission and can
  write only the one document you create; a failed copy leaves nothing behind.
- `FileExportTest` (the copy and naming), `tests/test_file_export.py`.

## Android 0.7.0-experimental.rc.164 — 2026-10-24 — the file viewer's buttons are on screen (core 0.13.1)

- **Buttons under pictures and PDFs were cut off** (Pixel 7 / Android 17).
  From Android 15 a full-screen dialog is drawn edge to edge, under the status
  and navigation bars, so the row under the file — Open with another app, the
  zoom buttons, Previous/Next page — sat behind the navigation bar. The viewer
  now keeps itself clear of the system bars.
- `tests/test_viewer_zoom_and_attention.py`.

## Android 0.7.0-experimental.rc.163 — 2026-10-24 — a deleted group leaves every member's phone (core 0.13.1)

- **A deleted group left its members in it** (device report). When the
  creator deleted a group, the other phones were told (the room's
  `<destroy>` notice) but only the group's keys went: the room stayed in the
  list with its history, a deleted plain room was not handled at all, and the
  app still treated the room as one it was in. Now every destroyed room, secure
  or plain, is forgotten at once: it leaves the list, its messages, draft and
  any invitation to it are deleted, an open view of it closes, and nothing
  rejoins it (a join would have created it again).
- `tests/test_muc_destroy.py` (a real destroy presence through the transport
  and controller), `SecureGroupStateTest` (the app side).

## Android 0.7.0-experimental.rc.162 — 2026-10-24 — calls connect over the built-in router (core 0.13.1)

- **Answered calls never connected** (Pixel 7 report: `call_tunnel x2`,
  `call_rate_limited x3`, audio running with `peers=0`). The call manager
  dialled the I2P router at its default address, 127.0.0.1:7656, while the
  app's built-in router listens on a random port: every call tunnel went to a
  port with nothing behind it, and the ready-made call path (built on the right
  port, looked up by address) was never used. Calls only worked when an I2P app
  happened to listen on 7656. The manager now follows the connection's router,
  re-read at every call, answer and incoming signal.
- A call whose tunnel failed before its invitation went out no longer counts
  against the "one attempt every few seconds" limit, so a retry is not refused.
- `tests/test_call_sam_endpoint.py`: the real call manager against a stand-in
  SAM port.

## Android 0.7.0-experimental.rc.161 — 2026-10-24 — signing in again after Sign out works (core 0.13.1)

- **Device report:** the same account was signed in on a second phone, so
  the server replaced the first phone's session (one session per account,
  newest wins — by design). On the first phone, Sign out and sign in again
  never connected.
- **Cause 1:** Sign out's teardown runs in the background (disconnect, then
  the built-in router). A sign-in in that window used the old router; the
  teardown then stopped it under the new attempt and marked the link stopped.
  A new connection now waits for the teardown to finish.
- **Cause 2:** Sign out shuts the engine down, but the service (still bound
  to the screen) kept believing it was initialised, so every later attempt
  failed `not_initialized`. The engine's own state is checked now.
- `tests/test_android_signout_relogin.py`.

## Android 0.7.0-experimental.rc.160 — 2026-10-24 — inviting people online works; routing parity (core 0.13.1)

- **"Invite people online" sent nothing to non-contacts** (device report).
  The list shows everyone the server says is online, but a non-contact sends
  no presence, so their OTRv4+ support was never learnt, no encrypted session
  started, and the invitation waited forever, while the dialog said
  "invitation sent". Now a non-contact is sent a contact request, the group
  says so, and the invitation goes once they accept. The dialog counts only
  invitations actually sent. `tests/test_group_invite_online.py`.
- **Routing:** the server address alone decides the route: `.i2p` goes
  through I2P, `.onion` through Tor (Orbot's SOCKS port), anything else
  directly over TLS with the certificate checked. The service's "start the
  I2P router?" check now ignores a port the same way the bridge does
  (`chat.i2p:5222` started no router before), and
  `tests/test_route_parity.py` runs every Kotlin case against the bridge.

## Android 0.7.0-experimental.rc.159 and Desktop — 2026-10-24 — protocol v2: post-quantum authentication both ways (A2) (core 0.13.1)

- **A2 resolved for v2 sessions with known contacts.** Only the initiator
  signed with ML-DSA, with a key made for that one handshake, so the signature
  proved nothing about who sent it, and an attacker able to forge Ed448 could
  just leave it out.
- **One long-term ML-DSA-87 key per identity**, created once and sealed inside
  Rust beside the Ed448 identity (`<identity>.mldsa`); a record that will not
  open fails closed, like the identity.
- **Both directions sign** when both signed profiles list `PQ_AUTH_VERSION`
  (0x51): the responder in DAKE2 (new, SPEC §4.3), the initiator in DAKE3. Both
  are mandatory.
- **Pinned.** The contact's ML-DSA key is pinned on the first v2 handshake. A
  later handshake under the same fingerprint without it, or with another one,
  is refused (`pq_downgrade`, `pq_key_changed`), with a sentence on the phone
  and in the terminal. Contact's profile → **Reset trust** (or `/trust-reset`)
  clears it deliberately.
- **No fallback.** A contact whose app does not list both v2 capabilities
  (0x50 and 0x51) — so rc.157 and older, and rc.158 — is refused
  (`pq_v2_required`): both of you need this version. A1 is now listed as
  mitigated (the v1 ratchet is no longer reached).
- Deniability (SPEC §10.1): the signatures cover only the handshake, never a
  message; what is given up is deniability of having talked, not of what was
  said.
- Tests: `dake::pq_auth_tests` (6), `mldsa::tests`, `tests/test_pq_auth_v2.py`
  (18).

## Android 0.7.0-experimental.rc.158 and Desktop — 2026-10-24 — protocol v2: the post-quantum ratchet (A1) (core 0.13.1)

- **A1 resolved for v2 sessions.** The ratchet's ML-KEM-1024 secret now goes
  into every root step, as SPEC §5.2 always said. Before, the brace key was
  rotated but no message key depended on it, so the post-quantum exchange
  after the handshake protected nothing.
- **How it works** (SPEC §5.1): each sending chain carries one KEM item — a
  new encapsulation key, or a ciphertext answering the peer's — on every
  message, bound into AES-GCM, so it cannot be altered or stripped and losing
  a chain's first message loses nothing. A key is spent only after the message
  carrying its answer has authenticated. From the ratchet's first DH step
  on (after 100 messages in one direction, or 24 hours) a fresh ML-KEM secret
  enters the root about every round trip, and messages grow by about 1.6 KB.
  (Corrected 2026-10-24: this said "about every round trip" without the
  first-step condition.)
- **Negotiated, not forced.** v2 runs when both signed profiles list
  `PQ_RATCHET_VERSION` (0x50). An older peer gets the previous ratchet,
  unchanged, and still talks. The byte is in the signed profile and the DAKE
  transcript, so it cannot be removed in transit.
- Tests: `ratchet::pq_ratchet` (8), `ratchet::audit_brace_folding` (v1 and v2
  pinned), `tests/test_pq_ratchet_v2.py` (through two real sessions).

## Android 0.7.0-experimental.rc.157 and Desktop — 2026-10-24 — three tracked security issues closed; rc.156 builds again (core 0.13.1)

- **rc.156 did not build** (`MainActivity.kt` used `@Composable` without
  importing it, and named `ThemeTokens` in the wrong package). Fixed, and
  `tests/test_kotlin_imports.py` now catches both kinds of mistake before CI.
- **G1 resolved: a half-open handshake expires.** `is_expired()` was a stub
  that always said no; it now counts from the first DAKE message, on the
  monotonic clock, against the documented 120 s. Established and failed
  handshakes never count as expired. `tests/test_dake_timeout.py`.
- **G2 resolved: one test library.** Only `tests/otrv4_testlib.py` exists,
  and a test fails if a second copy appears.
- **X1 resolved in the terminal client too.** Over I2P, .onion or
  `--insecure-tls` it now signs in with SCRAM only, never sending the
  password itself, and checks every I2P server destination with the same
  rule as the app: first use is pinned after sign-in; a changed destination
  is refused before any byte reaches it, shown with both addresses, and
  trusted only if you type the new one in full; a reconnect never retries
  it. `tests/test_x1_terminal_client.py`.
- `docs/SECURITY_ISSUES.md` updated: G1, G2 and X1 (terminal) resolved, with
  their tests. A1, A2 and L1 stay open; see that file.
- IRC client: the subclass's `/smp` and `/verify` handling is its own
  method; no Python function outside the two documented exceptions passes
  200 lines.

## Android 0.7.0-experimental.rc.156 — 2026-10-24 — code split, step 11: no Kotlin function over 200 lines (core 0.13.1)

Nothing changes on the phone.

- `MainActivity.onCreate` (322 lines) keeps only the window set-up; the
  screens are drawn by `AppRoot`, which holds the navigation and hands each
  screen a small route (profile, conversation, chats, rooms) that moves
  between screens only through callbacks.
- The connection screen's username and password fields, and the debug
  screen's live-connection block, are parts of their own.
- **Every Kotlin function in both apps is now under 200 lines**, so the
  length guard's list of exceptions for Kotlin is empty: a function that
  grows past the limit fails CI.

## Android 0.7.0-experimental.rc.155 — 2026-10-24 — code split, step 10: the chat screens (core 0.13.1)

Nothing changes on the phone.

- The chat list (`ConversationsScreen`, 358 lines) becomes the screen, its
  ⋮ menu, the account banners above the list (other sessions, contact
  requests, invitations, join requests, a group's room password) and the
  theme dialog.
- The conversation (`ConversationScreen`, 278 lines) becomes the screen, its
  title, its ⋮ menu and the stack above a one-to-one chat (security line,
  handshake, calls and files, encryption and verification).
- The length guard read a string containing `/*` (`"image/*"`) as the
  start of a comment and so over-counted `ProfileScreen`, which is in fact
  173 lines. It now reads Kotlin in one pass, as the compiler does: strings,
  nested comments and `${...}` templates.

## Android 0.7.0-experimental.rc.154 and Desktop — 2026-10-24 — birthdays in any year; code split, step 9 (core 0.13.1)

- **A profile birthday can be in any year**, in ISO 8601's expanded form:
  `-450000-01-01`, `+12026-06-01`. Four-digit years work as before; a year
  with more digits needs its sign, up to nine digits. A typed minus sign
  (−) counts as one. The date must also be real now: month 13, 31 April or
  29 February in a common year were accepted before and are refused (leap
  years follow the Gregorian rule, extended back with a year 0). Nothing
  changes on the server: Prosody stores the profile as it is given.
- `ConnectScreen` (423 lines) becomes the screen and three parts: the header
  with its ⋮ menu, the server choice, and the "what happened" lines.
- **Guard:** `tests/test_profile_vcard.py` covers extended years, real
  dates and the vCard round trip.

## Android 0.7.0-experimental.rc.153 — 2026-10-24 — code split, step 8, and a length limit for Kotlin (core 0.13.1)

Nothing changes on the phone.

- The bridge's event decoding (every Python event turned into a Kotlin
  `OtrEvent`) moves out of `ChaquopyOtrCore.kt` into `ChaquopyEvents.kt`,
  unchanged. It reads only the event it is given.
- `RoomsScreen` (521 lines) becomes the screen and three parts: your
  encrypted groups, plain rooms, and the screen's dialogs.
- **Guard:** `tests/test_function_length.py` now also covers the Kotlin of
  both apps: no function over 200 lines. Six screens still are, each with
  its current length as a ceiling.

## Android 0.7.0-experimental.rc.152 — 2026-10-24 — zoom in the file viewer; chats that need you pulse yellow (core 0.13.1)

- **Zoom in the file viewer.** Pictures and PDF pages can be pinched,
  dragged and double-tapped, and zoomed with − / 100% / + buttons under the
  picture (100% to 500%). A zoomed picture is dragged only as far as its
  edge, never off the screen. A new PDF page opens at 100%.
- **The metadata line can always be read.** It sits in its own panel under
  the picture, with a scroll bar when it is longer than the panel, so a
  large picture cannot push it out of sight.
- **A chat that needs you pulses yellow.** When someone asks you to verify
  (their request is waiting on your passphrase), invites you to a group, or
  asks to join one of yours, that chat's row in the list pulses yellow and
  says what it needs ("⚑ Verification requested"), and the Chats tab pulses
  while any chat does. It stops once the request is answered. The words are
  there so colour is never the only signal.
- **Guards:** `ZoomTest` and new `AttentionTest` cases (JVM);
  `tests/test_viewer_zoom_and_attention.py` holds the wiring.

## Android 0.7.0-experimental.rc.151 — 2026-10-24 — code split, step 7: the conversation screen (core 0.13.1)

Nothing changes on the phone. `ConversationScreen.kt` (1,986 lines) becomes
four files in the same package: the screen itself with its messages and
composer (692), rooms and secure groups (`ConversationGroupUi.kt`),
encryption, verification and blocking (`ConversationSecurityUi.kt`), and
files, calls and voice notes (`ConversationMediaUi.kt`). Every composable
moved unchanged: the four files hold exactly the original lines, with the
moved file-private declarations made `internal` so the parts can see each
other. Tests that read "the screen" read all four (`tests/source_of.py`).

## Android 0.7.0-experimental.rc.150 and Desktop — 2026-10-24 — code split, step 6, and a length limit (core 0.13.1)

Nothing changes on the phone.

- The app's sign-in (`_connect_inner`, 201 lines) is split into building
  the client, turning every way sign-in can end into one result, and
  connecting, in the same order.
- IRC client: `handle_message` becomes three families of messages,
  `connect` keeps its flow with the SAM and SOCKS/direct sockets in their
  own functions, and `main` becomes its steps. Termux setup becomes four
  steps. Each moved piece was checked identical to the old code (AST, or
  old against new on 480 inbound lines).
- **Guard:** `tests/test_function_length.py` fails when a Python function
  in the clients or the bridge is longer than 200 lines. The four still
  over (the engine's SMP handler, the stress test, the IRC subclass's
  commands, the IRC keyboard loop) are listed with their length as a
  ceiling, so they can only shrink.

## Android 0.7.0-experimental.rc.149 and Desktop — 2026-10-24 — code split, step 5: the longest functions (core 0.13.1)

Nothing changes on the phone. The longest functions in the terminal clients
are split into named parts:

- XMPP client: `__init__` (295 lines) becomes its state, the OTR engine and
  the XMPP handlers and plugins, in the same order.
- IRC client: `handle_numeric_reply` (442 lines) becomes six families of
  server replies, and `handle_command` (443 lines) six families of commands.
  Both were compared with the old code on every reply code and every
  command, with and without arguments: identical.
- **Guards:** `tests/test_dispatch_families.py` now also requires that no
  IRC command name is in two families. A new test requires that the
  "speaks OTRv4+" marker on an IRC user is set only from server replies,
  never from something a user typed.

## Android 0.7.0-experimental.rc.148 — 2026-10-24 — received PDFs are opened in an isolated process (core 0.13.1)

- **A received PDF is parsed only in an isolated process.** A bug in a PDF
  parser is reached by whoever sent the file (CVE-2026-86950, Apple's
  CoreGraphics font bug, was exploited that way; OTRv4+ has no Apple build).
  The in-app viewer now hands the page to `PdfRenderService`, a process with
  no permissions, no access to the app's files and no network. It sends back
  plain pixels, which the app checks for size; no image is decoded from it.
  Python and the keys never start there. Closing the viewer ends that
  process, so a file that hangs the renderer cannot stay running.
- **The viewer says what a PDF would do in another app.** Scripts, actions
  that run on opening, launch commands, attached files, outbound links and
  forms, embedded media or XFA: listed under the page, and repeated in the
  "Open with another app" warning. None of it runs inside OTRv4+. A file
  with compressed parts the check cannot see into says so, never "clean".
- SECURITY.md: what is done, and what is not (the file is not rewritten, and
  "Open with another app" hands over the file as received).
- **Guards:** `tests/test_pdf_isolation.py` fails if anything outside the
  isolated service parses a PDF, if the service loses `isolatedProcess`, or
  if Python could start there; `PdfScanTest` covers the scan, including
  `#xx`-escaped names.

## Android 0.7.0-experimental.rc.147 and Desktop — 2026-10-24 — the I2P router on the phone is found by asking it (core 0.13.1)

- **An I2P router already on the phone is used only when its SAM bridge
  answers.** The app looks for one first, on every sign-in, before starting
  its own. It used to count any program accepting a connection on port 7656
  as a router: an I2P app still starting up, or something else on that port,
  was chosen, every sign-in failed, and the built-in router never got a turn.
  The app now sends the SAM HELLO its tunnels send and needs `RESULT=OK`,
  asking three times over about a second, so an I2P app opened a moment ago
  is still found. Anything else and the built-in router starts.
- The debug log says what was found (`i2p_router external=sam`, `not_sam`
  or `no_answer`) and which router was used.
- The "no I2P router answered" line no longer points to a router setting
  that no longer exists.
- Terminal client: `dispatch_line` (502 lines) is split into one method per
  command family, and `main` (460 lines) into its steps. No behaviour change.
- **Guards:** `RouterChoiceTest` probes real loopback sockets (a SAM bridge,
  a port that is not SAM, a closed port);
  `tests/test_android_bundled_router.py` requires the phone's router to be
  asked before ours launches, with the HELLO the tunnels send;
  `tests/test_dispatch_families.py` requires every terminal command to
  belong to exactly one family.

## Android 0.7.0-experimental.rc.146 and Desktop — 2026-10-24 — every failure has a code in the debug log (core 0.13.1)

- **One list of failure codes, each with what it means.**
  `android_bridge/codes.py` names every code the app's Python side can
  report (64 of them: calls, verification, OTR sessions, rooms, groups,
  files), the part of the app it belongs to and one line on what failed.
  The code is what the screen shows when it has no sentence, and grepping
  the source for it lands on the line that produced it.
- **Every failure is written to the debug log as it happens**, with its
  code, meaning, time and the peer's label (never the address), even when
  no screen was attached to show it.
- **The diagnostic report opens with a tally**: each code seen since the
  app started, how many times, first and last time. The clipboard summary
  names the three most frequent. Wipe & Exit clears it with the log.
- **Guard:** `tests/test_failure_codes_registered.py` fails CI when the
  bridge can produce a code the list does not name, so a new failure comes
  with its meaning written down.

## Android 0.7.0-experimental.rc.145 and Desktop — 2026-10-24 — no failure is silent; guards against regressions (core 0.13.1)

- **Every failure the app is told about now says something.** The call
  that "did nothing" was one of twenty-odd failure codes the app dropped:
  a group message that did not send, an invitation that did not go, a
  verification answer that failed, a message that could not be decrypted.
  `FailureText` gives each a sentence; an unknown code is shown by name
  ("Something did not work (code). Profile → Diagnostics has the details");
  only failures handling a PEER's malformed control message stay off the
  screen, so nobody can write to yours. Phone and desktop.
- **Guards so regressions fail CI instead of reaching a phone** (owner: "you
  should have protections in place"), listed in CONTRIBUTING.md: no function
  may read a global its module lacks (the check that found the two old
  NameErrors in rc.143); every failure code needs a sentence or a reason to
  be quiet; the terminal client must import the bridge from `client/`; the
  desktop install job now also runs when the client, the bridge or the Rust
  core change (it watched only desktop files, which is how rc.134 broke the
  installer unnoticed for eight builds).
- **Voice split** (no change in behaviour): `otrv4plus_voice.py` 7,380 →
  4,700 lines; parameters, crypto protocol and playout timing are their own
  modules. All 181 moved definitions are unchanged.
- **The Rust core is unchanged** through the whole tidy-up: its only edits
  were comment lines naming moved documents, and the `ctutils` 0.4.4
  security update (rc.132).

## Android 0.7.0-experimental.rc.144 and Desktop — 2026-10-24 — open a received picture from the chat and see its metadata; terminal secure groups back (core 0.13.1)

- **A received file opens from its line in the conversation**, now and after
  a restart. Owner: "it should allow me to open and view image within the
  app". The Open button lived only on the live transfer row, which is gone
  once the app restarts. The line now keeps the file's sealed container
  (`Message.filePath`; history format 6, older history still reads) and
  shows Open while the file is there.
- **The viewer says what metadata a picture carries.** Owner: "display
  metadata so we can confirm its stripped". Under the picture: "Metadata:
  none. Checked this JPEG for EXIF (location, camera, time), XMP, IPTC and
  comments" -- or how many bytes remain, or that it could not be checked.
  It is the same examination the app runs before sending.
- **Terminal client: secure groups, group calls and the sealed identity work
  again.** Since rc.134 moved the modules into `client/`, a client started
  as `python otrv4plus_xmpp.py` could not import `android_bridge`, which
  those features reuse; secure groups quietly turned off. The same failure
  stopped `desktop/install.sh` at its final check. `otrv4plus_repo.py` puts
  the repository on the import path; a test starts a clean interpreter the
  way the client starts.

## Android 0.7.0-experimental.rc.143 and Desktop — 2026-10-24 — a call that cannot go out says why; ban tools for admins only (core 0.13.1)

- **Pressing Call no longer does nothing.** Owner, phone to phone: "pressed
  call button when it was green and nothing happened". The request was
  taken, then the voice manager refused or failed in the background, and
  the event it sent was one the app did not show. The manager now records
  why (`last_refusal`) and the app says it: voice unavailable, already in a
  call, no encrypted session, not verified, wait a few seconds, the key
  exchange failed, or **the call's I2P tunnels could not be built**. The
  next failed call names its step on screen.
- **Moderation (ban) tools only for a server admin.** Owner: they showed on
  the profile page of an account that is not one. The app kept the last
  "you are an admin" answer forever: through a failed or unanswered check,
  and across a change of account. A failed check now means "not an admin",
  and the tools need the current account's own state to agree (cleared when
  the account changes). Phone and desktop.
- **Two old bugs found while splitting files**: `VoiceFrameCrypto.zeroize`
  could raise `NameError` (a stray line in its error branch) if the core's
  zeroize raised, despite "never raises"; and `/help` in the XMPP terminal
  client raised `NameError` (a staticmethod reading `self.TS_HELP`). Both
  fixed, both tested.

## Android 0.7.0-experimental.rc.142 and Desktop — 2026-10-24 — the connection controller, split (core 0.13.1)

Nothing changes in the app. `android_bridge/connection.py` -- the
`ConnectionController` both apps drive -- goes from 2,380 lines to 1,573.
It keeps connecting, signing up, Wipe, events and the diagnostics; three
groups of its calls become mixins:

- **`connection_rooms.py`**: discovering, joining and creating rooms, entry
  requests, destroying (as owner or server admin), bookmarks and rejoining.
- **`connection_groups.py`**: secure groups (MLS+) and group calls.
- **`connection_profile.py`**: profile pictures and the profile.

The check that no production file hard-codes an I2P b32 address now reads
every `android_bridge` module, not four named ones.

## Android 0.7.0-experimental.rc.141 and Desktop — 2026-10-24 — OtrApp, split (core 0.13.1)

Nothing changes in the app. `android_bridge/app.py` -- `OtrApp`, the one
Python surface the phone and desktop apps call -- goes from 2,950 lines to
1,600. What stays is its core: sessions, sending and receiving. The rest
becomes mixins:

- **`app_rooms.py`**: joined rooms, their messages and entry requests, and
  the secure groups on them. 360 lines.
- **`app_files.py`**: files and voice notes. 300 lines.
- **`app_wipe.py`**: Wipe & Exit, including deleting the server account.
- **`app_smp.py`**: SMP and changed fingerprints.
- **`app_calls.py`**: voice calls and the warm call path.
- **`app_base.py`**: what they share -- `BridgeError`, the redacting log,
  message ids (re-exported by `app.py`).

Tests that read `app.py` as the whole app now read it with its parts.

## Android 0.7.0-experimental.rc.140 and Desktop — 2026-10-24 — the app's XMPP transport, split (core 0.13.1)

Nothing changes in the app. `android_bridge/transport.py`, which both apps
use to talk to the server, goes from 4,840 lines to 2,620: the
`XmppTransport` class is built from mixins, as it already was from three
sync mixins.

- **`transport_rooms.py`**: finding, joining, creating, leaving and
  destroying rooms; their messages and occupants. 700 lines.
- **`transport_server.py`**: what this account may do on its server --
  archive support, admin, moderation and bans, its other sessions, the
  password, room standing. 450 lines.
- **`transport_registration.py`**: creating an account and probing a
  server. 550 lines with its helpers.
- **`transport_avatar.py`** and **`transport_welcome.py`**: profile pictures
  and the profile; the Welcome room.
- **`transport_stream.py`** and **`transport_base.py`**: what the sign-in
  path and account creation share (the stage watcher, TLS check and failure
  text), and what every part shares (the error type, timeouts, log).
- An unused helper (`_family`) and three imports nothing used are removed.

## Android 0.7.0-experimental.rc.139 and Desktop — 2026-10-24 — the engine and the IRC client are separate files (core 0.13.1)

- **`otrv4+.py` is the engine only** (10,500 lines, from 17,350): sessions,
  the DAKE and SMP state machines, fragmentation, the TUI widgets. The IRC
  client -- connection, nicks, commands, its `main()` -- is
  `client/otrv4plus_irc.py` (6,900 lines). `python otrv4+.py` still starts
  it: run as a program, the engine registers itself under its import names
  and hands over, so the client uses that same module rather than loading a
  second copy of the engine.
- **The APK no longer carries the IRC client.** It shipped inside the engine
  file; the app is XMPP and never ran it. The build excludes the new module
  and the APK check refuses it.
- The engine values the IRC side changes while it runs (debug flags, prompt
  and scrollback state, Termux detection) are read and written on the engine
  module, so both see one value.
- Tests that scanned the whole of `otrv4+.py` for something that must not
  happen now scan the engine and the IRC client together, so none of them
  went quiet when the code moved; one that would have now also fails if it
  finds nothing to check. `Rust/build.sh` checks that the IRC client loads.

## Android 0.7.0-experimental.rc.138 and Desktop — 2026-10-24 — splitting the big files, step 4 (core 0.13.1)

Nothing changes in the app. **`otrv4plus_termux.py`** takes the terminal
client's Termux setup (packages, the sound server, the microphone permission
and source) and the `/audioprobe` and `/audiotest` self-tests, 720 lines.
`main()` and `/audiotest` hand it the client's own Opus loader and voice
check, so the audio hooks the Android bridge binds are the ones it uses.
`otrv4plus_xmpp.py` is 3,800 lines (8,650 four builds ago).

## Android 0.7.0-experimental.rc.137 and Desktop — 2026-10-24 — splitting the big files, step 3 (core 0.13.1)

Nothing changes in the app. `otrv4plus_xmpp.py` is now 4,500 lines (from
8,650 two builds ago); what left this time:

- **`otrv4plus_tunnels.py`**: XMPP over Tor (SOCKS5) and over I2P (SAM),
  the held SAM session and its socket helpers. 645 lines.
- **`otrv4plus_xmpp_connection.py`**: the client's own stream — keepalive
  (and the long note on why a slow I2P ping is not a dead stream), a refused
  password, reconnect with backoff. 600 lines.
- **`otrv4plus_xmpp_presence.py`**: other people — presence, the peer-gone
  timer, delivery receipts, contact requests, bounced messages. 280 lines.
- **`otrv4plus_xmpp_files.py`** and **`otrv4plus_xmpp_trade.py`**: files and
  voice notes; tips and courier trades. 550 and 230 lines.
- **`otrv4plus_host.py`**: Termux or not, the state folder, finding and
  running programs. Read through the module, so one setting is seen by
  every part of the client.

Imports and aliases the client no longer uses are removed.

## Android 0.7.0-experimental.rc.136 and Desktop — 2026-10-24 — splitting the big files, step 2 (core 0.13.1)

Nothing changes in the app. Three parts of the terminal XMPP client's
5,600-line class become mixins in their own modules (same methods, same
bodies; `OTRv4PlusXMPP` inherits them, as it already did `TermSyncMixin`):

- **`otrv4plus_xmpp_trust.py`**: fingerprints pinned on first use, and the
  whole SMP flow (consent, the secret prompt that does not echo, progress,
  the result). 790 lines.
- **`otrv4plus_xmpp_tui.py`**: the inline TUI (panel routing, start/stop,
  keys). 570 lines.
- **`otrv4plus_xmpp_admin.py`**: `/admin`, XEP-0133 server administration.
  260 lines.

`otrv4plus_xmpp.py` is 6,760 lines, from 8,650. The engine is handed to the
new modules by the client (they do not import it), and two imports nothing
used (`hashlib`, `hmac`) are gone. Tests that ask "does any method of the
client do X" read the class with its mixins (`tests/source_of.py`).

## Android 0.7.0-experimental.rc.135 and Desktop — 2026-10-24 — splitting the big files, step 1 (core 0.13.1)

Nothing changes in the app. Phase 3 of the code tidy-up splits the largest
files into modules with one job each:

- **`client/otrv4plus_term.py`: the terminal output layer** (300 lines out of
  `otrv4plus_xmpp.py`): the client's `print` (TUI panel, channel log, session
  transcript), the transcript's redaction, and the coloured status tags. Its
  state (the active client, the transcript file, the print counter) lives in
  that module and is set there, not copied. The colour tests now read the
  module that holds the code.
- `client/otrv4+.py` and `client/otrv4plus_xmpp.py` carry the SPDX licence
  header; CI's header check counted them as new files after the move, which
  failed rc.134's Python run.

## Android 0.7.0-experimental.rc.134 and Desktop — 2026-10-24 — a tidier repository (core 0.13.1)

Nothing changes in the app; the repository is laid out like a project:

- **Python modules in `client/`.** The engine and terminal clients
  (`otrv4+.py`, `otrv4plus_*.py`, the WeeChat plugin, `i2p_hosts.defaults`)
  moved out of the top level. Module names are unchanged (`client/` is put on
  the import path), the APK packages the same files, and `python otrv4+.py` /
  `python otrv4plus_xmpp.py` still work: those two are symlinks into
  `client/`. A clone with a `.venv` at the top still switches to it.
- **Documents in `docs/`**, with an index (`docs/README.md`). README,
  CHANGELOG, CONTRIBUTING, SECURITY and the licensing files stay at the top.
- **Every test in `tests/`.** Four suites (245 tests: voice security, the
  audio backend, voice integration, MAC revelation) sat at the top level,
  where CI never ran them; three had gone stale and now assert what the code
  does. Two duplicated test helpers and two dead scripts are gone.
- CONTRIBUTING.md has a repository-layout table.

## Android 0.7.0-experimental.rc.133 — 2026-10-24 — the bundled I2P router builds from scratch again (core 0.13.1)

- **The bundled i2pd builds on a fresh CI machine again.** The first build
  on `main` failed to link (`-l:libjitterentropy.a`, `-lzstd` not found):
  CMake asked `pkg-config` for the static OpenSSL's dependencies and got the
  build machine's own Ubuntu OpenSSL, not the Android one built beside it.
  `pkg-config` now sees only that Android build. The router's sources and
  pins are unchanged; earlier branches had passed on a cached router.

## Android 0.7.0-experimental.rc.132 — 2026-10-23 — ctutils security update (core 0.13.1)

- **ctutils 0.4.3 → 0.4.4** in all three Rust lockfiles, for RUSTSEC-2026-0385
  (published today): mask generation and `u128` comparisons in 0.4.3 were
  not constant-time. ctutils is a dependency of the RustCrypto crates the core
  uses; no code changed. The Rust core and MLS tests pass on 0.4.4.
- The README's clone commands no longer need `-b`: `main` now matches the
  APK on the Releases page.

## Android 0.7.0-experimental.rc.131 and Desktop — 2026-10-23 — the kind of each chat at a glance (core 0.13.1)

- **The chat list tints each row by kind**, at 50%, with a solid stripe on
  its left edge: **blue** for 1:1 chats, **green** for encrypted groups,
  **amber** for public rooms such as Welcome (readable by the server). The
  kind is also written under the name ("Chat", "Encrypted group", "Public
  room · not encrypted"), so nothing depends on telling colours apart.
- **Filter chips** over the list -- All · People (n) · Groups (n) · Public
  (n) -- show one kind at a time. They appear only when there is more than
  one kind of chat. Phone and desktop.

## Android 0.7.0-experimental.rc.130 and Desktop — 2026-10-21 — a room's people: find, add, message (core 0.13.1)

- **People in an ordinary room (such as Welcome) can be added or messaged
  from the people list.** Each row shows the nickname and the address, with
  **Add** (a contact request) and **Message** (a 1:1 chat); a contact
  already shows Message only.
- **Built for a busy room**: the phone's **People** button opens a sheet
  rather than growing a list in the header, the desktop has a People panel
  beside the room (toggle in the header), and both list everyone under
  **Moderators / Participants / Visitors** with counts, with a search box
  (by nickname or address) from 8 people up.
- Only someone whose address **the room revealed** can be added -- a
  non-anonymous room such as Welcome shows it. The nickname is never turned
  into an address: anyone can choose any nickname. A person whose address
  is hidden says so and offers nothing.

## Android 0.7.0-experimental.rc.129 and Desktop — 2026-10-21 — from a group message to a 1:1 chat (core 0.13.1)

- **⋯ on someone else's message in a secure group** now also offers
  **Add to contacts** (sends them a contact request; shown only when they
  are not a contact yet) and **Message privately** (opens a 1:1 chat with
  them), on the phone and the desktop.
- It uses the address the group's encryption (MLS) proved wrote that
  message, never the nickname shown in the room, which the room assigns and
  anyone can choose. So it is offered only in secure groups, not on your own
  messages and not in ordinary rooms such as Welcome.

## Desktop — 2026-10-20 — an incoming call can be answered from any screen

- **Calls from the phone to the desktop could not be answered** unless the
  caller's chat happened to be open: Answer and Decline lived only in that
  chat's call bar, so with the Welcome room or any other chat open the
  laptop showed nothing to press and the phone rang out. A bar now appears
  across the top of the window -- "Incoming call from …", **Decline**,
  **Answer** -- whichever screen is open. Answer opens the caller's chat and
  answers.

## Android 0.7.0-experimental.rc.128 and Desktop — 2026-10-20 — closing sessions no longer stops part-way (core 0.13.1)

- **Shutting down, signing out and Wipe & Exit close every OTR session.**
  On the desktop, closing the app after a call printed `DakeOutput is
  unsendable, but is being dropped on another thread` and stopped at the
  first session. The handshake's key holder was tied to the thread that made
  it, and teardown runs on another. It now holds its keys behind a lock and
  can be released from any thread. Messages are still handled one at a time,
  in order, as before.
- The Rust build no longer fails Clippy on newer Rust (1.99) over a test.

## Android 0.7.0-experimental.rc.127 and Desktop — 2026-10-20 — voice notes show their waveform (core 0.13.1)

- **A voice-note bubble shows the note's waveform**, sent or received, on the
  phone and the desktop: a row of bars, one per slice of the note, tall
  where it is loud. While it plays the bars fill in from the left and the
  time counts up; at the end the bubble goes back to Play by itself.
- The waveform is worked out on the device from the note itself, in memory,
  and is never stored or sent.

## Android 0.7.0-experimental.rc.126 — 2026-10-20 — calls show up in the diagnostic report (core 0.13.1)

- **A call's steps are now in the diagnostic report.** A laptop-to-phone
  call rang, was answered and went silent; the laptop's terminal showed each
  step, the phone's report showed none, because the call code only printed
  to the phone's system log. Each step is now also recorded under `call`:
  tunnels, ringing, keys confirmed, media, active, ended, and any failure
  with its reason. Recorded as codes: no names, addresses or call content.
- Desktop: the installer no longer tells a machine that hosts the server to
  `systemctl enable --now i2pd` (that unit is masked there on purpose).

## Android 0.7.0-experimental.rc.125 and Desktop — 2026-10-20 — the end of a voice note is kept (core 0.13.1)

- **The last word of a voice note is no longer cut off.** It was lost in
  three places, and each is fixed:
  - **Recording**: Stop now records **2 seconds more** (as asked), so what
    the microphone was still delivering is in the note. The silence after
    it is trimmed, so notes do not get 2 seconds longer.
  - **The voice mask** kept only about 0.1 s after the last loud sound,
    which clipped quiet word endings. It now keeps about 0.4 s, and its
    noise gate stays open 300 ms after speech instead of 100 ms.
  - **Desktop playback** stopped the speaker as soon as the last of the
    note had been handed to it, while over a second was still waiting to
    be played. It now waits until the note has been heard.

## Android 0.7.0-experimental.rc.124 and Desktop — 2026-10-20 — voice notes are messages, not files (core 0.13.1)

- **A voice note no longer asks to be accepted.** From a verified contact,
  or a member of a secure group, it is taken straight away, like a message.
  Any other file still asks. Only a note the app itself makes counts
  (`voice-note-…` .ogg or .wav, no larger than a note can be); it is still
  sealed on the device like any received file and only ever read as audio.
- **It shows in the chat as a voice-note bubble with Play and Stop**, on the
  phone and on the desktop, instead of a file offer and a "File received"
  line. Only a failure leaves a line.
- **Your own notes play back too.** Sending one keeps a sealed copy on this
  device, shown as a sent bubble. A refused note (for example, contact not
  verified) keeps nothing.
- Nothing changes on the wire: a note still travels as an encrypted file
  transfer, behind the same verification gate. Older builds still see it as
  a file.
- Chat history format v5 (adds the voice note's copy); history written by
  older builds still reads.
- Desktop: a note that cannot play now says "could not be played" or "the
  speaker could not be opened", not "could not be made". The engine writes
  the audio backend's reason (for example `parec not found`) to its log.
- Desktop: **clicking another chat in Chats now opens it.** The list did not
  redraw on a click, so the first chat opened stayed on screen.
- Desktop: **the microphone, voice-note playback and calls use the
  computer's audio (PulseAudio / PipeWire).** The desktop engine shares the
  phone's call code, and setting up a call switched it to the phone's audio
  system (AAudio), which Linux does not have: from then on recording,
  playback and calls all failed. The desktop now keeps its own audio and the
  Linux check for whether calls can work.
- Desktop: **typing in the message box works again**, in every chat and in
  the Welcome room. The build's newer Kotlin turned on Compose "strong
  skipping", which left parts of the window not redrawn: the box ignored
  typing (and, before the earlier fix, clicks in the chat list did nothing).
  It is turned off for the desktop app.
- Desktop: **scroll bars you can see and drag** on Settings, Chats, People,
  Rooms, a conversation and a group's members, so the bottom of Settings
  can be reached without a scroll wheel.
- Desktop: **Wipe & Exit or delete account…** is now also under Account at
  the top of Settings. It opens the same confirmation as before, where
  "Also delete my account on the server" removes the account from the
  server as well.

## Desktop — 2026-10-20 — names, not addresses: sign-in, accounts and rooms; the app's own icon (core 0.13.1)

- **A username is enough**, as on the phone: `b` signs in as
  `b@otrv4plus.i2p`, and the field says which address it will use. A full
  address is still used as typed.
- **Create account** on the start screen, under Connect. Once the server has
  made the account the app signs in with it straight away.
- **A room or group name is enough**: Join room and New encrypted group
  take `team`, and the app adds this server's rooms service (found by
  asking the server, as the phone does). A full `room@service` address is
  still used as typed.
- **Verify asks for the shared passphrase only**, as on Android and
  Termux: the optional question field is gone.
- **The OTRv4+ icon** in the dock and the window, not a generic one named
  `org-otrv4plus-desktop-MainKt`: the window now carries the icon, and the
  menu entry names the window class so the desktop can match them. Run
  `desktop/install.sh` again to update the menu entry.

## Android 0.7.0-experimental.rc.123 — 2026-10-18 — the admin's Delete clears the server's list too (core 0.13.1)

- **"lol" stayed on the server's room list after the phone said "This room
  was deleted."** It had already been deleted: Prosody keeps the record of
  a deleted room (a tombstone, 31 days) and `prosodyctl muc:list` shows it.
  Deleting it again from the phone now removes that record as well, for a
  server admin, so the room is gone from `muc:list` too. Needs the updated
  module on the server (run `prosody/install-server-limits.sh` again).

## Android 0.7.0-experimental.rc.122 — 2026-10-18 — deleted rooms leave the admin's list (core 0.13.1)

- **Fixed "it says the room was deleted, in red, and it is still listed".**
  Prosody keeps a deleted room as a tombstone for 31 days, so members
  coming back are told it is gone. The admin's all-rooms list included
  those tombstones, and deleting one again was answered "This room was
  deleted." and shown as a failure. The list now leaves tombstones out, and
  deleting a room that is already gone counts as done: it leaves the list,
  and the line is no longer red. Needs the updated module on the server
  (run `prosody/install-server-limits.sh` again).

## Android 0.7.0-experimental.rc.121 — 2026-10-18 — the admin's Delete survives a reconnect (core 0.13.1)

- **Fixed "rc.120 still doesn't let me delete the hidden rooms".** The app
  forgot that Alice is the server's admin every time the I2P stream
  reconnected, while the Rooms tab still remembered it. Delete was offered,
  refused as an owner delete, and the admin route was then skipped as if
  she were nobody. The app now asks the server again on that stream.
- **A refused admin Delete says why.** It shows the server's own reason
  ("There is no such room.") or, on a server whose moderation module
  predates rc.120, that `install-server-limits.sh` needs running again.

## Android 0.7.0-experimental.rc.120 — 2026-10-18 — the server admin's Delete works on every room (core 0.13.1)

- **Found the cause of "I still can't delete these rooms as Alice".** On
  the owner's server Prosody counts Alice as owner only of the room she
  created (`get_affiliation` = `nil` everywhere else, although she is in the
  global `admins` list), so it refused her ordinary Delete (XEP-0045 lets
  only owners destroy) on every other room.
- **Fix:** `mod_otrv4plus_moderation` gains an admin-only **Destroy a room**
  command. When the server refuses a server admin's ordinary Delete, the
  app now uses it instead; the creator's Delete is unchanged, and nobody
  else sees Delete. Needs the updated module on the server (run
  `prosody/install-server-limits.sh` again).
- **Stress test:** its leftover-room sweep also removes rooms from runs
  before `--groups` (`stress-<run>@…`).

## Android 0.7.0-experimental.rc.119 — 2026-10-18 — three regressions fixed and gated; MLS+ (core 0.13.1)

- **First sign-in with the built-in router never shows a red error again.**
  rc.111's 10-second retries reached three failures in about 30 s, and the
  Connect screen then said "Can't reach the server: its I2P service seems to
  be offline" while the router was only setting up. It now says "Still
  setting up…" quietly for the router's whole settling window, as rc.82
  promised; a real failure after that is still said.
- **Deleting rooms and groups tells you what happened.** A refused delete of
  a room said "you may be banned"; it now says only the room's owner or a
  server admin can delete it. A Delete confirmed while the Rooms tab was
  still asking the server (for minutes, over I2P) did nothing at all; it now
  says to wait for that. Who may delete is unchanged since rc.88: the
  creator and the server admin; everyone else gets Leave only. If the server
  admin's Delete is refused, the server is not counting the admin as owner
  of the rooms service's rooms (with Prosody, check the account is in the
  global `admins` list, not only inside its VirtualHost), and the app now
  says so.
- **Secure groups are called MLS+ everywhere** — the group header, the
  Rooms tab, the encryption selector, the desktop and the terminal — with
  "Post-quantum MLS+ (not compatible with standard MLS clients)" under "New
  encrypted group". MLS+ is MLS (RFC 9420) on the private hybrid
  post-quantum suite 0xF0A1; Wire, Element and other RFC 9420 clients
  cannot join. Nothing on the wire changed.
- **Gates:** `test_signin_status.py`, `test_room_destroy.py` and
  `test_mls_plus_labeling.py` in CI, with Kotlin `ConnectProblemTest` and
  `RoomDeletionTest`; handset items 12 and 13 in docs/ANDROID_XMPP_MILESTONE.md
  §7.
- **Stress test:** empty rooms left by earlier, interrupted runs are removed
  at the start and end of a run, and big runs raise the open-files limit.

## Android 0.7.0-experimental.rc.118 — 2026-10-17 — the built-in router relays nobody's traffic (core 0.13.1)

- **Less battery with the built-in router** (owner request). Since rc.100
  the router stays up between connections, and it was also relaying other
  people's I2P tunnels ("limited transit", 2026-10-10): the largest battery
  cost the user got nothing back for. It now carries only this app's own
  tunnels (`notransit = true`). Sign-in and call speed are unchanged (the
  owner's rc.117 timing: router 1:02, 2 attempts). The cost: the phone no
  longer helps carry the I2P network.
- **Server: works with XMPP Guard.** The install script turns on XMPP
  Guard's maintenance mode when XMPP Guard is installed, so the modules and
  config change it makes become the new baseline instead of "may be a
  backdoor" alerts. A sign-in refused because the server is full, and an
  account refused because the account cap is reached, now show in XMPP
  Guard as "At capacity" / "Server full".

## Android 0.7.0-experimental.rc.117 — 2026-10-17 — rooms list comes back; admins can ban (core 0.13.1)

- **The Rooms tab lists the server's rooms and groups again** (owner
  report: "it now says this server does not advertise a rooms service").
  One lost reply over I2P, or asking before sign-in had finished, was taken
  as "this server has no rooms service". Each question is now asked up to
  three times, a failed ask is never taken as an answer, the screen tries
  again by itself (every 15 s, three times), and a **Look again** button
  is shown until it answers.
- **Server admins can ban accounts** (owner request). On someone's profile
  an admin sees **Moderation (server admin)**: Ban for N days, Ban
  permanently, Unban, each confirmed first, with the current state ("Banned
  until …"). Nobody else sees it: the server offers these commands only to
  its admins, and refuses a ban on an admin or on yourself. A banned
  account is signed out at once; its app says until when and stops trying.
  Needs the new server module `mod_otrv4plus_moderation` (run the install
  script again; docs/SERVER_HARDENING.md).
- **Admins see every room**, hidden ones included (marked "hidden (admins
  see it)"), from the same module.

## Android 0.7.0-experimental.rc.116 — 2026-10-17 — People lists people only (core 0.13.1)

- **Rooms are no longer listed on People** (owner report). The list, and
  the count on its button, now show accounts only: never a room or
  encrypted group, and never anything on a subdomain of the server
  (`conference.otrv4plus.i2p` and other services). Accounts on other
  servers are still listed.

## Android 0.7.0-experimental.rc.115 — 2026-10-17 — sign-in retries reuse their tunnels (core 0.13.1)

- **Fewer, faster sign-in attempts.** Owner's timing: "I2P router 0:02,
  sign-in 2:39, 10 attempts". Every attempt made a brand-new I2P
  destination, and a failed attempt threw it away, so the next one, ten
  seconds later, built its tunnels and looked the server up again from
  nothing, and usually failed the same way. A failed attempt's I2P session
  is now kept, and the next attempt tries the server again on the tunnels
  already built. It is used only for retries of the same sign-in: a
  sign-in that works keeps its session for that connection, and the next
  sign-in starts with a fresh destination as before. An unused one is
  closed after 5 minutes, or by Sign out, Stop or Wipe.

## Android 0.7.0-experimental.rc.114 — 2026-10-17 — ask to join encrypted groups; Rooms tab by kind (core 0.13.1)

- **Ask to join instead of a password** (owner request). An encrypted group
  you are not in has an **Ask to join** button. It asks first (your address
  is posted in the group's room, which its occupants and the server can
  see), then steps into the room, posts one request and leaves. Members see
  "bob@… asks to join the encrypted group …" with **Invite** and
  **Dismiss**, with a tone and buzz for a new request (none for one replayed
  from the room's history). Invite sends the usual invitation over OTRv4+
  to that address, so a false claim only invites the address's real owner.
  Requests are limited to once per group per 10 minutes on the asker's
  phone and are shown at most once per hour per person to members.
- **New encrypted groups have no room password.** They are invite-only
  already: a password would only admit to a room nobody outside can read.
  Groups made earlier with a password keep working.
- **The Rooms tab is arranged by kind:** 🔐 your encrypted groups (with
  "New encrypted group"), encrypted groups on this server you can ask to
  join, and **Plain rooms (not encrypted)** under a warning that the server
  can read them. The password option is offered only there.
- **Desktop:** the "asks to join" card with Invite and Dismiss.

## Android 0.7.0-experimental.rc.113 — 2026-10-17 — password rooms ask first (core 0.13.1)

- **A 🔒 room in the list asks for its password before joining**, instead
  of joining without one, being refused (tens of seconds over I2P) and only
  then asking. A wrong password asks again, in red. Typing a room's name
  still asks once the server says it needs one.
- **An encrypted group you are not in explains itself** instead of
  joining: its password only lets you into the room; the conversation is
  encrypted for members, so a member has to invite you (the invitation
  brings the password with it).
- **Desktop:** joining a room by address now asks for its password when the
  room needs one, and again when it was wrong, with the same words.

## Android 0.7.0-experimental.rc.112 — 2026-10-17 — one scrolling line above a group (core 0.13.1)

- **The group's encryption line scrolls on one line** instead of a
  four-line paragraph at the top of every group and room (owner request).
  The whole sentence is kept -- screen readers read it in full -- and it
  only moves when it does not fit.

## Android 0.7.0-experimental.rc.111 — 2026-10-17 — no long waits on a router that is nearly ready (core 0.13.1)

- **Faster sign-in with the built-in router.** Owner's rc.110 timing:
  "I2P router 0:08, sign-in 5:08, 4 attempts". About 3½ of those minutes
  were the app waiting between attempts (30 s, then 60, then 120), on a
  router that was ready well before then. While the built-in router is
  settling in (its first 15 minutes) and an attempt fails the way a young
  router's do, the app now retries every ~10 seconds instead of backing
  off. Every other failure keeps the growing backoff.

## Android 0.7.0-experimental.rc.110 — 2026-10-17 — how long it took to connect (core 0.13.1)

- **New: "Connected in" on the Connect screen**, under State. Owner
  request: every sign-in shows how long it took, from pressing Connect (or
  the app resuming, or the connection dropping) to signed in, retries
  included: for example "4:10 (I2P router 2:30, sign-in 1:40), 2
  attempts". The router's part shows only when the built-in router had to
  be waited for.

## Android 0.7.0-experimental.rc.109 — 2026-10-17 — "Fingerprint confirmed" is not "Verified" (core 0.13.1)

- **Two checks, two names** (owner: "it should not be confused with SMP
  verified"). On a profile:
  - **Fingerprint confirmed** -- you compared fingerprints with them (in
    person or on a call) and tapped **They match**. A confirmation first
    says what that means: only after comparing every group, and that a
    message from the account itself proves nothing. The engine records it
    only if it is the session's own key.
  - **Verified (shared secret)** -- the SMP check, "Verify with a shared
    secret". Still the only one that unlocks calls and files.
  - Both done: the profile says both.

## Android 0.7.0-experimental.rc.108 — 2026-10-17 — identity on the profile (core 0.13.1)

- **New: an Identity section on every profile** (Android and desktop). A
  contact's profile says, in one sentence, whether their key is verified,
  encrypted but not checked, or **changed since you last spoke** (in red:
  "They may have reinstalled -- or it may not be them"). It shows their
  fingerprint and yours in groups of four for reading aloud, and a
  **Verify Identity** button that opens the chat with the verification
  prompt. Your own profile shows your fingerprint and that a wipe or new
  install makes a new one.
- **The fingerprint is the one the encrypted session saw**, never anything
  from the profile: a profile is stored on the server, which could change
  it. With no encrypted chat yet, no key is shown.

## Android 0.7.0-experimental.rc.107 — 2026-10-17 — a profile from People (core 0.13.1)

- **New: "Profile" in People.** Tapping a person on the People tab offered
  only Close and Open chat. It now also offers Profile: their profile, where
  tapping the picture shows it full screen. Back returns to People.

## Android 0.7.0-experimental.rc.106 — 2026-10-17 — a room's history is shown whole, corrections included (core 0.13.1)

- **Fixed: your own earlier messages in a room were missing after signing
  in again.** When you join, the room replays its recent history (the
  Welcome room on the T450: its last 20 messages). Every line from your own
  nickname was taken for the room echoing what you had just sent, and
  dropped, so after Sign out, or on another phone, your own messages and
  your corrections to them were gone. Replayed history is now told apart
  from a live echo: your lines are shown as yours, and a correction in the
  history replaces the original, for you as for everyone.
- **Replayed history keeps its own time and makes no sound.** The replay
  marker was read through a part of slixmpp the app does not load, so it was
  never seen: old lines were stamped with the time you joined, and on a
  fresh sign-in could sound as new messages. Twenty old lines are now
  stored with their real times, and never announced.

## Android 0.7.0-experimental.rc.105 — 2026-10-17 — an old connection can no longer break the new one (core 0.13.1)

- **Fixed: a reconnect could be undone by the connection it replaced.**
  Owner report: typing in the Welcome room, the connection fell over and
  did not come back. Every connect attempt builds a new connection object;
  the old one was dropped but not shut out. A late "disconnected" from it
  cleared the NEW connection's rooms and who is online, and since the
  server keeps one session per account (the newest), the old stream being
  signed out could fail the new connection with "signed in on another
  device", which stops reconnecting. The old one is now retired before the
  new one is built: its dead tunnel is closed and anything it reports later
  is ignored.

## Android 0.7.0-experimental.rc.104 — 2026-10-17 — a lost built-in router is restarted (core 0.13.1)

- **The built-in router restarts itself when it has lost its way.** Since
  rc.100 it keeps running between connections instead of starting fresh
  each time. Owner report: "CANT_REACH_PEER", and "the built-in router
  worked better around rc.87". The router itself and its settings have not
  changed since rc.53; what changed is that a router that has lost its
  routes (a long sleep, a network change) was no longer replaced. Now, if
  it has run 15 minutes or more and 4 attempts in a row fail to reach the
  server, it is restarted, at most once per half hour. A young router is
  still left to settle (rc.98).

## Android 0.7.0-experimental.rc.103 — 2026-10-17 — one word for chats (core 0.13.1)

- **"Chats" everywhere** (owner): the sign-in screen's button said "Open
  conversations" while the list it opens, and its tab, say "Chats". Now
  "Open chats"; the empty list says "No chats yet" (desktop too, with
  "Select a chat").

## Android 0.7.0-experimental.rc.102 — 2026-10-17 — sound and vibration for messages and requests (core 0.13.1)

- **Messages vibrate as well as sound.** In the background, the message
  notification now sounds and vibrates (a new channel: Android fixes a
  channel's sound and vibration when it is created). On screen, in another
  conversation, a tone and two short pulses.
- **New: verification requests and group invitations alert you.** In the
  background, one notification that says only "Verification requested",
  "Group invitation" or "2 things need your attention": never who, never
  which group, hidden entirely on a locked screen, gone when you open the
  app. On screen, a tone and a buzz.
- **A group's password prompt** sounds and buzzes when it appears.
- **The phone's ring mode decides:** normal, a tone and a buzz; vibrate, a
  buzz; silent, nothing.
- **Server:** `prosody/install-server-limits.sh` installs both server
  modules and the limits in one command (docs/SERVER_HARDENING.md).

## Android 0.7.0-experimental.rc.101 — 2026-10-17 — sign-ins paced, retries spread (core 0.13.1)

- **Server: sign-in pacing** in `prosody/mod_otrv4plus_capacity.lua`
  (`login_rate`, 10 a second; `login_burst`, 40). Owner request: no CPU
  spike when everyone signs in at once, after a server restart for
  instance. Sign-ins over the rate are told "busy" at the very first step,
  before TLS or the password check.
- **The apps say so and come back later:** "The server is busy letting
  people in, a few at a time. The app tries again in a moment." Shown
  quietly, never as an error. Android, desktop and the terminal client.
- **Retries are spread by ±25%** (Android and the terminal client), so
  phones that dropped together do not all retry at the same second.
- **The stress test** retries "busy" like the apps and reports how many
  sign-ins the server paced.

## Android 0.7.0-experimental.rc.100 — 2026-10-17 — no Disconnect; the built-in router stays warm (core 0.13.1)

- **Disconnect is gone** (owner decision). The app stays connected until
  **Sign out**, or until it is closed (swiped away, or Stop in its
  notification). Wipe & Exit is unchanged.
- **The built-in I2P router keeps running between connections.** It was
  stopped on every Disconnect, and a router started cold cannot be reached
  for 5-10 minutes, so reconnecting meant waiting through that every time
  (rc.98). Now only Sign out, Wipe & Exit, the notification's Stop and the
  app being closed stop it. Cancel during sign-in leaves it running.

## Android 0.7.0-experimental.rc.99 — 2026-10-16 — a full server says so; server limits (core 0.13.1)

- **New server module `prosody/mod_otrv4plus_capacity.lua`:** a hard cap on
  people online at once (`max_online_users`, 2,000 by default; someone
  already online who reconnects is never refused), new accounts per hour
  server-wide (`max_registrations_per_hour`, 30) and an optional total.
  Server-wide on purpose: over I2P every client reaches Prosody from
  127.0.0.1, so per-address limits cannot tell users apart.
- **A full server is named:** "The server is full: it has as many people
  online as it allows. The app keeps trying and gets in when someone
  leaves." Android, desktop and the terminal client, which all keep
  retrying.
- **docs/SERVER_HARDENING.md:** what protects the server now, the module, and
  recommended Prosody (`c2s_timeout`, `mod_limits`, no s2s), i2pd and
  systemd settings.

## Android 0.7.0-experimental.rc.98 — 2026-10-16 — a new built-in router is not a broken server (core 0.13.1)

- **Fixed: "The server answers over I2P, but its chat service is not
  responding" when the server was fine** (owner report: the i2pd app
  connected, the built-in router did not). The built-in router is started
  for each connection, and a router minutes old can send into I2P before
  other routers can reach it: the tunnel opens, the server answers, and the
  answer is lost on the way back. For its first 15 minutes the app now says
  so — "the built-in I2P router has been running m:ss and other routers
  cannot reach it yet… Nothing is wrong with the server" — quietly, while it
  keeps trying. The diagnostic report names both causes.

## v10.31.0 — the terminal client's number catches up

*2026-10-16.  `VERSION → 10.31.0`.  `otrv4_core` 0.13.1.*

The client number sat at 10.30.0 from 2026-09-10 while the terminal client
gained, under the Android headings below (rc.1 to rc.97), roughly a minor
release a week. Nothing here is new code; it is the version catching up with
what is already shipped:

- **Encrypted group chat (MLS)** on the hybrid post-quantum suite, joined by
  the same groups as the app; replies, corrections, deletions and reactions
  inside MLS; files in groups; group verification.
- **Group voice calls** and the 24 kHz call audio chain.
- **The OTRv4Plus Welcome room**, the default server `otrv4plus.i2p`.
- **Accounts:** the warning when your account is signed in elsewhere,
  stopping when the server signs this session out for a newer one, and
  `--stresstest` for server admins.
- **Fixed:** pieces of busy group messages were dropped (rc.93).

The README badge now names all four tracks: `v10.31.0 · Rust core 0.13.1 ·
Android 0.7.0 (pre-release) · Desktop 0.13.1 (pre-release)`, each checked
against its source by `tests/test_readme_matches_the_code.py`. The desktop app
gets its own track (it carried the core's number); it starts at 0.13.1 so
installed packages upgrade, and its window title shows it. docs/VERSIONING.md had the core at 0.13.0
and the Android example at rc.26; both are corrected.

## Android 0.7.0-experimental.rc.97 — 2026-10-16 — tap a picture to see the profile (core 0.13.1)

- **New: a person's picture opens their profile**: in the chat list, and
  in a new picture at the top of a conversation. Owner request.
- **New: tap a profile picture to see it full screen.** Tap anywhere or
  Back to close. Pictures are published at 96 × 96, so it is larger, not
  sharper.
- **Fixed: a failed edit in a plain room** (such as the Welcome room) said
  "no secure session yet", which read as the room having lost its
  encryption. A plain room never had any: it now says the room did not
  take the correction.

## Android 0.7.0-experimental.rc.96 — 2026-10-16 — change your password from the app (core 0.13.1)

- **New: Profile → "Change password…"** (Android and desktop). Enter the
  current password, then the new one twice (at least 8 characters). The
  change is made on your server (XEP-0077), and this device keeps working
  with the new one: the app saves it for the next sign-in. The current
  password is checked on the device and never sent, so someone at an
  unlocked phone cannot lock you out. Use it when the app warns that your
  account is signed in elsewhere: signing that device out does not stop it
  coming back, a new password does. A server that does not allow it says
  so (Prosody needs `mod_register`, which is on by default). The terminal
  client does not have it yet: use `prosodyctl passwd` on the server.

## Android 0.7.0-experimental.rc.95 — 2026-10-16 — reconnecting after a drop, and a Disconnect that shows (core 0.13.1)

- **Fixed: after the connection dropped, signing back in was refused** with
  "This account is already signed in on another device" (owner report). The
  server kept the phone's dead session for minutes, and the one-session
  module refused every new sign-in while it did. The new server module
  `prosody/mod_otrv4plus_one_session.lua` lets the **newest** sign-in win
  and signs the older one out. That also stops someone with a stolen
  password locking you out by signing in first. Setup is in
  docs/SECURITY_SESSIONS.md; it replaces `mod_c2s_limit_sessions`.
- **A device signed out that way stops and says so**: "Signed out: this
  account signed in on another device… If it wasn't you, change your
  password." It does not reconnect by itself, so two devices cannot keep
  throwing each other out. Connect signs in again. Android, desktop and
  the terminal client.
- **Fixed: Disconnect and Sign out looked as if they did nothing.** The
  screen kept saying connected while the teardown ran in the background
  (up to ~15 s over I2P). It now changes the moment you press.
- **Rooms:** a refusal the server calls "forbidden" no longer says "You are
  banned"; banned is one reason, the server's rules are another.
- **Stress test:** its rooms are created non-persistent and destroyed at
  the end. docs/STRESS_TEST.md has the console lines that removed the 97 left
  over from earlier runs, and the capacity figures (about 1,000 users on
  the T450).
- **Desktop on Ubuntu/Debian:** one line builds it from source and installs
  it (`desktop/install.sh`); CI runs it on a clean Ubuntu 24.04.

## Android 0.7.0-experimental.rc.94 — 2026-10-16 — invite several people at once (core 0.13.1)

- **New: "Invite people online…" in a secure group** (Android and desktop).
  A list of everyone the server says is online and not yet in the group,
  contacts first, each with a tick box, and one "Invite N people" button.
  Owner request: typing one name at a time was the only way. Each person
  still gets their own invitation over OTRv4+, and those who accept close
  together are added in one change.
- **Stress test:** `--groups N` splits the users into N groups (one room
  each) to measure the server rather than one group. People are added one
  at a time by default, as the app does. Room pieces go through the app's
  own pacer, which slows down and re-sends when the room refuses, and the
  refusals are now counted.

## Android 0.7.0-experimental.rc.93 — 2026-10-16 — busy groups no longer drop messages (core 0.13.1)

- **Fixed: messages that arrive in pieces could be silently dropped when
  many people sent at once.** Found by the owner's 100-user server test:
  delivery fell to ~35% once ~65 members were talking. A secure-group line
  is two pieces (post-quantum signatures). The receiving side kept at most
  64 half-received messages shared by every sender and threw away the
  oldest when full. Each sender now has its own budget (16), the shared
  limit is 1024, and a sender over budget loses only its own oldest piece.
  Same fix in the app, the desktop app and the terminal client. It also
  closes a documented weakness: a contact could push out someone else's
  half-received OTRv4+ handshake by sending 65 small fragments.
- **Stress test:** non-observer bots no longer decrypt chat (the test was
  measuring itself), and each minute shows undecryptable messages and the
  test's own loop lag. `docs/STRESS_TEST.md` records the first run on the T450.

## Android 0.7.0-experimental.rc.92 — 2026-10-16 — "already signed in on another device" (core 0.13.1)

- **New: a server that allows one session per account is understood.** With
  Prosody's `mod_c2s_limit_sessions` (`max_resources = 1`), a second
  sign-in is refused with `policy-violation`, "Too many active connections
  to this account". The Connect screen (Android, desktop) said "still
  setting up". It now says "This account is already signed in on another
  device, and the server allows one at a time", and keeps retrying, because
  a session that just lost its network is timed out by the server. The
  terminal client says the same and stops. `docs/SECURITY_SESSIONS.md` has the
  install without `luarocks` and what the module does.

## Android 0.7.0-experimental.rc.91 — 2026-10-16 — warned when your account is signed in elsewhere (core 0.13.1)

- **New: a warning when your own account is signed in on another device.**
  Owner report: signed in as alice on the terminal while alice was signed in
  on the phone, and nothing said so. The server tells each session about the
  others; the chat list (Android, desktop) now shows "Your account is also
  signed in on another device. If that isn't you, change your password now."
  The terminal client prints the same warning, with the other session's
  full JID.
- **New: "Sign out other devices" for server admins.** It ends every other
  session of your account with the server's XEP-0133 `end-user-session`,
  naming each by its full JID so your own session is never touched. It does
  not stop them signing in again: change the password too.
- **Doc: one session per account on the server** (`docs/SECURITY_SESSIONS.md`):
  Prosody's `mod_c2s_limit_sessions` with `max_resources`. It also covers
  what another session with your password can and cannot see (OTRv4+ and
  MLS messages stay encrypted to your device) and the I2P reconnect
  trade-off of a limit of 1.
- **Fixed: `build.sh` failed at clippy on Rust 1.99** (new lint
  `chunks_exact_to_as_chunks` in the voice code); the CI licence check now
  covers `docs/STRESS_TEST.md`.

## Android 0.7.0-experimental.rc.90 — 2026-10-16 — password-protected groups can be joined; "0/1 verified" (core 0.13.1)

- **Fixed: invited to a password-protected secure group, the invitee could
  not get in** ("the group operation did not complete (not_authorized)",
  and nothing asked for the password). The inviter now sends the room's
  password with the invitation, inside the same OTRv4+ session
  (`ROOMPW`, a separate signal, so an older app just ignores it); the
  invitee keeps it in memory only and joins with it. If it is missing or
  refused, the app and the desktop app **ask for it** and try again. The
  terminal client uses it too. The creator's app now remembers the
  password of a room it created (memory only) so it can send it.
- **Fixed: a new group read "Encrypted Chat | 1/1 users verified"** before
  anyone was added or verified. You were counted as verified from the
  start; now you count once a verification you took part in succeeds, so a
  new group reads 0/1 and the number rises as members are verified.
- **New: a server load test for admins** (`--stresstest` in the terminal
  client; `docs/STRESS_TEST.md`). It measured the secure-group ceiling at about
  100 members (the Welcome grows ~9.4 KB per member; the core caps MLS
  messages at 1 MiB), which the release page now states.

## Android 0.7.0-experimental.rc.89 — 2026-10-16 — profile pictures publish (the real cause) (core 0.13.1)

- **Found with the server log: the picture reached the server every time;
  its announcement never left the phone.** A profile picture is two
  requests: the image, then the metadata that tells contacts about it. The
  Prosody debug log showed the image stored and answered within a second
  (13:09:12, 13:11:14) and no second request at all. The metadata was built
  with numbers for size, width and height, and slixmpp's serializer raised a
  TypeError writing them, so the stanza was never sent and the app waited
  out its timeout -- "The server did not answer over I2P in time". They are
  now text; a new test builds and writes the real slixmpp stanza.
  rc.85-rc.88's changes (longer timeout, the reason shown, fitting to 8 KB,
  the smaller retry) stay; none of them was this.
- **Confirmed on the phones (owner, 2026-10-16):** profile pictures
  publish and reach contacts, files to a secure group, two-way group calls,
  GPS location pins, and Delete for the server admin. Later the same day:
  Synthetic voice notes, picture formats, Leave-only for ordinary members,
  the sign-in wording, verification progress bars, joining a secure group,
  the green phone icon, hang-up and group-call recovery, message actions,
  room history and background survival. The release page's "Verified"
  table is updated; five items remain to test.
- **Diagnostics are readable again.** The 10-second owned-rooms and
  server-admin polls filled the report's last events; they are now recorded
  only when their answer changes, and the admin answer (yes/no) is shown.

## Android 0.7.0-experimental.rc.88 — 2026-10-16 — a server admin can moderate every room again (core 0.13.1)

- **Device report: signed in as Alice, the server admin, "there is no
  delete button for users' groups for me to moderate".** rc.83 showed
  Delete only for rooms we are in as owner -- an admin moderating other
  people's rooms is in none of them. The engine now asks the server once
  per connection whether this account administers it: Prosody lists the
  XEP-0133 administration commands (`admin_adhoc`, on by default) only to
  its admins. An admin sees Delete on every room in the directory, on a room
  typed by address, and "Delete group for everyone" in a group's panel; the
  server still decides each one. Everyone else is unchanged (creator only).

## Android 0.7.0-experimental.rc.87 — 2026-10-16 — any picture format, converted to fit (core 0.13.1)

- **Owner: "we should be able to select any image format and it should
  convert for our limits".**
  * **The engine fits every picture** (`avatar.fit`), whatever made it:
    centre square, at most 96 x 96, at most **8 KB** -- trying full colour
    first, then fewer colours, then 80/64/56/48 px. A worst-case picture
    (pure noise, 28 KB) leaves as 64 x 64 in 8 KB; a normal photo keeps
    96 x 96. The PNG encoder now uses the Paeth filter, so photos are
    much smaller at the same size. Small enough to cross I2P as one stanza
    -- the rc.86 fallback stays for anything that still gets no answer.
  * **Android**: ImageDecoder (HEIC/HEIF, AVIF on 12+, WebP, JPEG, PNG,
    GIF, BMP, DNG) and now BitmapFactory for anything it rejects.
  * **Desktop**: Java reads PNG, JPEG, GIF, BMP and TIFF; anything else
    (WebP, HEIC, AVIF, ...) is converted by ImageMagick, dwebp or ffmpeg if
    one is installed. No shell; only the user's own file is read.

## Android 0.7.0-experimental.rc.86 — 2026-10-16 — an unanswered picture is sent again, smaller (core 0.13.1)

- **Device report on rc.85: "The server did not answer over I2P in time"**
  -- with messages working. Whatever is in the way (the server's stanza
  limit or the I2P stream on one ~25 KB stanza), the server never answered
  the full picture. Now, if the stream is still up, a **48 x 48 copy**
  (re-encoded here, a few KB: a worst-case photo goes from 28 KB to 6.5 KB)
  is sent at once, and the app says "sent smaller". If the stream dropped
  during the send, the message says so and the next try is small from the
  start. The diagnostics report records size, whether the stream dropped,
  and which copy went.

## Android 0.7.0-experimental.rc.85 — 2026-10-16 — profile pictures: a real reason, and time to upload (core 0.13.1)

- **Device report: pictures still failed, with PEP on the server.** Two
  faults in the app, neither the server's:
  * **Every failure was flattened before it was read.** The transport's
    call wrapper turns any exception into "unexpected_error"; rc.52's
    "server has no PEP" check ran *after* it, so on a phone it never fired,
    and every refusal and every timeout read "The picture could not be
    published". The test that covered it ran the publish outside that
    wrapper. Failures are now classified inside the publish itself: a
    timeout says so, a server without PEP says so, and any other refusal
    names the server's own condition (forbidden, not-acceptable, ...). The
    diagnostics report carries it too. New tests run through the real loop
    and fail on the old code.
  * **30 seconds for both round trips.** A picture is two requests, the
    first carrying ~20 KB up an I2P tunnel; on a fresh tunnel that took
    longer. Each now has 2 minutes, and the screen says it can take a
    minute or two over I2P.

## Android 0.7.0-experimental.rc.84 — 2026-10-16 — large groups are text only; "n/m users verified" (core 0.13.1)

- **A hard limit on group calls: 5 members.** Owner: *"if the group members
  is over this limit then the call button should not be displayed, large
  groups will have to stay text only."* A group with more than 5 members
  shows no call button (app and desktop) and says "Text only: group calls
  take at most 5 members". The engine holds the same line: starting or
  joining a call in such a group is refused (`group_too_large`) before any
  I2P tunnel is built, a ring from one (an older client) is ignored, and the
  terminal says so. Before, the limit was only on how many joined a call.
- **"Encrypted Chat | 5/6 users verified".** Owner's wording. A secure
  group's line, in the chat list, at the top of the group and on the
  desktop, now counts its members and how many are verified (you, plus each
  member whose key you verified by SMP or group verification), and turns to
  the verified colour when all are.

## Android 0.7.0-experimental.rc.83 — 2026-10-16 — delete buttons only for whoever can delete (core 0.13.1)

- **Only the group's creator or a server admin sees "Delete".** Owner:
  *"only the group creator or admin should see the buttons for delete as
  they only work for group creator and server admins."* The engine now
  answers which rooms we are in as OWNER (`owned_rooms`, read from the room
  roster; Prosody reports a server admin as owner too), and every delete
  button is behind it: "Delete group for everyone" in a secure group (app
  and desktop), "Delete" on the secure-group list, on a listed room and on
  a room typed by address. Leave stays for everyone. A room we are not in is
  never known to be ours, so to delete a hidden room an admin joins it
  first. The server still checks; the button just no longer invites a
  refusal.

## Android 0.7.0-experimental.rc.82 — 2026-10-16 — no "Connection lost" before the first connection (core 0.13.1)

- **Signing in says what is happening, not that something broke.** Owner:
  *"Really hate the fact it says connection lost trying again when building
  the i2pd bundled router … this will confuse end users who may not wait
  long enough."* Every attempt after the first was labelled a reconnect,
  even when nothing had ever connected. Now, until this sign-in has
  connected once, the screen says: *"Setting up your private I2P connection
  to the server. The first time can take 2 to 5 minutes while the built-in
  router joins the I2P network. This is normal: keep the app open, it
  carries on by itself."* The quiet line under it reads *"Still setting up:
  … Nothing is wrong; it carries on by itself (try 2)."* Only a connection
  that really dropped is called one. The notification says "Connecting over
  I2P…"; the desktop banner tells first connection and reconnect apart too.

## Android 0.7.0-experimental.rc.81 — 2026-10-16 — Synthetic only; a bar while verifying; a secure group never looks unencrypted while joining (core 0.13.1)

- **Disguised voice notes are gone.** Owner: *"Disguised is hard to
  understand, remove it from all, we can use synthetic only."* The choice
  is now Synthetic (default) or My voice, in the app, the desktop app and
  the terminal (`/voice [synthetic|natural]`); the Rust core refuses
  "disguise". Disguised was also the weaker mask (docs/VOICE_NOTES.md). A silent
  stretch of a Synthetic note is now silent, not noise.
- **Verification shows a moving bar on every client.** Owner: *"Verification
  took a while, it should display a loading bar on all clients"*. From the
  moment either side starts until it ends: indeterminate while waiting for
  the other side, then step N of 4 -- 1:1 on Android and desktop, groups on
  both (the bar now shows from the start, not only after the first answer),
  and the terminal prints `[██░░] step 2 of 4` as the steps arrive.
- **Joining a secure group: "setting up end-to-end encryption", never
  "not encrypted".** Device report: C, invited by Alice, saw the room as
  unencrypted until the group's keys (the MLS Welcome) arrived. From the
  moment an invitation is accepted the room is a secure group being set
  up: a bar and that message on Android and desktop, and nothing can be
  typed until the keys are there. The engine refuses too: text or an action
  sent to a group still awaiting its Welcome fails with `group_joining` and
  never reaches the room -- before, it would have gone in the clear. If the
  Welcome never comes, the join expires and says so. The terminal says the same on
  accepting, and has always refused plaintext in a group.

## Android 0.7.0-experimental.rc.80 — 2026-10-15 — locations only to verified people; set or mocked locations welcome (core 0.13.1)

- **A location goes only to a verified contact or group.** Owner: *"GPS
  location should be behind verification to avoid accidentally leaking
  users' GPS"*. Until now any encrypted conversation could receive a pin --
  encrypted to whoever answered, verified or not. Now the same rule as files
  and voice notes: a contact verified with SMP, or a secure group whose
  other members are all verified. 📍 is still shown in every encrypted
  conversation; before verification a tap says what is needed, and the
  location sheet -- and with it the GPS -- does not open at all. Sending
  checks again. Desktop the same.
- **A location you set is always allowed.** Typed Plus Codes and
  coordinates, as before, and a **mock-location app** (Android: Developer
  options, "Select mock location app"): Android delivers its position
  through the same GPS provider the app reads, and the app does not inspect
  or reject a mocked fix -- a test keeps it that way. The sheet says so.
  The receiver is not told how a pin was made.

## Android 0.7.0-experimental.rc.79 — 2026-10-15 — release page: group size stated plainly (core 0.13.1)

- **"Up to four" was what was tested, not a limit.** The release page now
  says: a secure group has no member limit (16 can be added at once);
  larger groups are untested and will be slow on a server with default
  room limits; group calls take at most 5.
- A "connection lost" report against rc.78 turned out to be a firewall on
  the phone blocking the app, not the app: nothing changed for it.

## Android 0.7.0-experimental.rc.78 — 2026-10-15 — voice-note randomness hardened; a clear release page (core 0.13.1)

- **Voice-note settings come only from the OS random generator, and cannot
  be chosen.** Owner: *"we must use true random entropy to ensure AI can't
  reverse the audio files"*. The settings were already drawn from
  `getrandom` (the kernel's cryptographic generator, seeded from the
  phone's hardware entropy); now the Python function has **no seed
  parameter**, a seed is ignored in any non-test build, and a note is
  **refused** if the OS cannot supply randomness (it used to panic).
- **The disguise changes through the note**: the two vocal-tract warps
  follow a random path with a fresh value every 0.25 s, so a note is not a
  single transform that could be undone by searching a few settings'
  ranges. The settings are wiped from memory after each note.
- What makes a note hard to reverse is what the mask DISCARDS (the smoothed
  envelope, the fixed reference balance, the replaced source in Synthetic);
  randomness keeps the transform unknown and every note's voice different.
  Re-measured (EER, 50 % = guessing): Disguised 28 % / 30 %, Synthetic
  40 % / 34 % -- rc.77's figures within run-to-run spread. The random path
  guards against undoing a note by estimating its settings; it does not
  make the voiceprint itself harder to match, and is not claimed to.
- **The release page says plainly what works and what is still to be
  tested**: a table of what the owner confirmed on two phones (now including
  Wipe & Exit with server account deletion, file transfer, group calls both
  ways and location pins), a table of what is built and awaiting a phone
  test, and the known limits.

## Android 0.7.0-experimental.rc.77 — 2026-10-15 — disguised voices without the whistle; the call path from sign-in (core 0.13.1)

- **Disguised and Synthetic voice notes no longer whistle.** Device report:
  *"disguise and synthetic sound like a whistle, not like the samples"*.
  Measured on the reference clip: Synthetic put 80 % of its energy above
  4 kHz (speech: about 12 %); through a phone microphone and room, Disguise
  did too (23-40 %, one note a near-pure tone). The cause was the vocal-
  tract warp: it moved the poles of an LPC filter, and some random settings
  pushed them towards 8 kHz with almost no damping, re-started every 30 ms
  frame -- a resonator ringing.
- **A new disguise, on the spectrum instead of a filter.** Each 32 ms
  frame's smooth spectral envelope (the vocal tract) is warped along
  frequency twice (McAdams, then vocal-tract length) -- every formant
  moves -- and put over the speaker's
  pitch-shifted harmonics (Disguised) or a generated source with jitter
  and breath (Synthetic). A fixed reference balance (the standard long-term
  speech spectrum) ends every note. Nothing can ring: no resonator is
  built. Same reference clip, phone-like recording: 7-11 % of the energy
  above 4 kHz, no dominant tone. A Rust test fails any setting that
  whistles. Settings are still drawn per note and never leave the
  function; "My voice" is unchanged.
- **Measured against a speaker-recognition network** (docs/VOICE_NOTES.md; EER,
  50 % = guessing): Disguised 31 % (knows your voice) / 32 % (links two
  notes); Synthetic 41 % / 37 %; word recognition 37 % / 46 %. rc.76 was
  34/39 and 42/47 with 44/44: Synthetic is as strong against someone who
  knows your voice; linking two notes is somewhat easier than before.
  Two warps (McAdams + vocal-tract length) were chosen after eight
  settings were measured; each alone left the speaker more recognisable.
- **The call path from sign-in, kept as long as you are signed in.** Owner:
  *"prepare the phone tunnel as soon as user logs in, and just keep it
  running in background"*. In rc.76 it was built only while a callable
  chat was open, and kept 10 minutes -- the phone that had not opened the
  chat stayed red. Now it is built right after sign-in, checked every 20 s
  (a session the router dropped is replaced), replaced at once when a call
  takes it, and closed on Disconnect, Sign out and Wipe & Exit. The phone
  shows green in any chat once it is ready.

## Android 0.7.0-experimental.rc.76 — 2026-10-15 — the phone: red, amber, green (core 0.13.1)

- **One call button for contacts and secure groups: a phone**, coloured by
  whether the call's I2P path is already built. **Red**: the path is built
  after the tap (30-120 s). **Amber**: being built. **Green**: ready -- the
  call skips the tunnel build. Beside it: "Ready · 9 min" and the like. A
  tap works in every colour. Owner request: "a phone ... red ... which
  turns green when the tunnels are ready for audio calls".
- **The path is built before the call** (`otrv4plus_warmpath`): while a
  conversation that can call is open (a verified contact, or a secure group
  with a verified member), ONE I2P datagram session is built and kept, and
  the next call -- 1:1 or group -- takes it instead of building its own.
  Kept 10 minutes after the conversation was last open, then closed, so a
  phone is not holding tunnels nobody uses; closed at once on Disconnect,
  Sign out and Wipe & Exit. A taken path is replaced while the window is
  open, so a second call is quick too.
- **Nothing is weakened**: the prepared path is a fresh transient
  destination exactly like the one a call builds, announced to nobody
  until the call announces it (inside OTR or MLS), used for that one call
  and never again; 3 hops each way as before. A path that took over 4
  minutes to build counts as failed, and is retried after 30 s.
- Desktop: the same phone and colours.

## Android 0.7.0-experimental.rc.75 — 2026-10-15 — no crash on hanging up; voice notes keep their length (core 0.13.1)

- **Fixed: the app could crash when a call was hung up** (device report,
  Pixel, group call). Hanging up closed the AAudio stream while the
  speaker or microphone thread was still inside a read or write on it;
  AAudio frees the stream on close, so that thread touched freed memory and
  the whole process died. Every native read and write now holds a lock the
  close waits for, and the close first asks the stream to stop (which
  returns a blocked read or write at once). Applies to 1:1 calls too, which
  had the same order. A group call also waits for its audio threads now.
- **Fixed: about 1 disguised voice note in 200 came out at a third of its
  length, or was refused as "no speech".** One unstable frame of the voice
  warp set the "loudest" level, and the silence trim then cut everything
  quieter than 5% of it. The trim and the level now use the 95th percentile
  of the note's loudness. 600 notes in a row: none refused, none shorter
  than 1.7 s of a 2 s recording.

## Android 0.7.0-experimental.rc.74 — 2026-10-15 — group calls recover a silent leg; 🎤 and 📎 always visible (core 0.13.1)

- **Group calls: one-way audio is noticed and repaired.** Device report: on
  a two-phone call the phone that joined sent 1088 frames and received 3,
  none refused -- its receive path died ten seconds in and nothing noticed.
  Each phone now watches every participant's audio (constant-rate, so
  silence means a dead path) and, when one goes quiet without having
  paused, builds a NEW I2P datagram session (new tunnels, new destination),
  announces it inside MLS, and the others send to it. 60 s grace for a new
  participant, 20 s of silence after audio has flowed, at most 2 rebuilds a
  call, 60 s apart -- as bounded as the 1:1 call's recovery.
- **A pause is announced** to the call, so a paused member is not mistaken
  for a lost one (older clients ignore it).
- **Joining is quicker**: a ring now builds the I2P session in the
  background while the user decides (announced to nobody; closed after
  90 s if nobody joins).
- **The diagnostics report printed counters as people**: `peers=user-D`,
  `jb_dropped_senders=user-C` -- a 1 and a 0 labelled as identities
  because the key names contain "peer" and "sender". A plain number is now
  kept as a number unless the key names a name (nick, JID, resource).
- **🎤 voice notes and 📎 files in the composer, in every encrypted
  conversation.** They were hidden until the contact (or every group member)
  was verified, so they could not be found. Until then a tap explains what
  is needed; nothing is sent. The rule is unchanged. Desktop: the mic is
  shown (disabled) the same way.
- Pre-release notes rewritten: what has now been proved on phones, and
  what still needs testing.

## Android 0.7.0-experimental.rc.73 — 2026-10-15 — location pins (core 0.13.1)

- **Share a location, encrypted.** A 📍 button in the composer, shown only
  in an encrypted chat or a secure group. The pin travels as an ordinary
  encrypted message (OTR, or MLS in a group): an open **Plus Code** (Open
  Location Code, computed on the device) and an RFC 5870 `geo:` line, so a
  client that knows nothing of pins still shows something readable.
  No what3words, no web map, nothing looked up online.
- **Pick it by GPS or by typing.** Android: "Use my position" asks the GPS
  receiver only -- never the network or Google's fused provider, which send
  nearby Wi-Fi and cell ids away -- with permission asked on that tap and
  not before (best outdoors; gives up after 90 s). Or type a full Plus Code
  (`9C3XGV4C+XV`) or coordinates (`51.5074, -0.1278`). Desktop: typed only.
- **A received pin is a card**: code, coordinates, accuracy, and Copy. On
  Android, "Open in maps app" hands it to another app only after saying that
  an online map sends it to its servers, outside I2P.

## Android 0.7.0-experimental.rc.72 — 2026-10-15 — profile pictures from any photo (core 0.13.1)

- **Fixed: choosing a profile picture failed for many photos.** The picture
  was decoded with `BitmapFactory`, which cannot read HEIC/HEIF -- the
  default camera format on many phones -- and ignored the photo's rotation.
  Android 9+ now uses `ImageDecoder` (HEIC, JPEG, PNG, WebP, rotation
  applied); 8.x keeps `BitmapFactory` and applies the EXIF rotation itself.
  Decoded off the main thread, and a refusal now says why (too large, not
  readable, not allowed). The picture is still re-encoded to a 96 x 96 PNG,
  so nothing of the original file -- location, camera -- is published.

## Android 0.7.0-experimental.rc.71 — 2026-10-15 — the bottom bar on every main screen (core 0.13.1)

- **Chats, People, Rooms and Profile always have the bottom bar** once
  signed in, with the current one highlighted: one tap between them from
  anywhere at the top level. Chats shows an unread badge, People waiting
  requests, Rooms group invitations.
- **Inside a conversation the bar is hidden**, so the history and the
  keyboard get the whole screen; back returns to the tab the chat was
  opened from (Chats, People or Rooms). A contact's profile, About and
  Debug stay full-screen with Back.
- Back from People, Rooms or Profile goes to Chats; back from Chats to the
  connection screen, as before. Tab screens no longer show a Back button.

## Android 0.7.0-experimental.rc.70 — 2026-10-15 — mic button; Wipe & Exit can delete the server account (core 0.13.1)

- **Mic button in the message bar** (Android and desktop): with nothing
  typed, Send becomes a microphone. It records a voice note that is
  disguised on the device (Synthetic by default, see docs/VOICE_NOTES.md) and
  sent as an encrypted file. Offered wherever a file may be sent: a
  verified contact, or a secure group.
- **Wipe & Exit: "Also delete my account on the server"** -- a checkbox,
  off by default, shown while signed in. Order: every key destroyed in Rust
  first; then the server is asked to delete the account (XEP-0077) over the
  live session, waiting at most ten seconds; then the connection closes and
  the device storage is wiped. The outcome (deleted, unconfirmed, refused,
  offline) is recorded; it never stops or delays the local wipe. It cannot
  delete what contacts already received, room archives, or server backups.

## Android 0.7.0-experimental.rc.69 — 2026-10-15 — secure groups: reply, correct, delete, react inside MLS (core 0.13.1)

- **Encrypted (MLS) groups now have reply, correct, delete for everyone and
  react**, on Android and the desktop. Each typed line and each action is
  an MLS application message (an envelope carrying the same MESSAGE_META as
  1:1 chats, `otrv4plus_actions.GROUP_PREFIX`): encrypted and signed by
  MLS, so the room and its server see neither the text nor which message an
  action names. There is no plaintext fallback, and plaintext corrections,
  deletions and reactions arriving in a secure group are still ignored.
- **Only the exact author may correct or delete -- by JID, never by
  nickname.** The author of each group message is the bare JID MLS
  authenticated (the sender's leaf credential), stored with the message.
  A correction or deletion applies only when MLS authenticates the same
  JID (user@server; another server's same localpart is someone else).
  Checked when the action arrives and again by the app against the stored
  author. Reactions are kept per JID.
- **Security fix: a KeyPackage must name the JID that delivered it.** An
  invitee could previously hand over a KeyPackage whose MLS credential
  named another member; it would have been added under that name, and that
  member's real leaf removed. Now the identity is checked in Python and
  again in Rust (`add_members(..., identities=...)`) before anything is
  added. Members added by earlier builds are not re-checked.
- Message history format v4 (the author); v1-v3 still read.
- All members of a secure group should update: earlier builds show a new
  build's group lines as raw text. The terminal client shows them as text
  and does not offer these actions (by design).

## Android 0.7.0-experimental.rc.68 — 2026-10-15 — rooms: replies, corrections, deletion, reactions, history (core 0.13.1)

- **Ordinary group rooms now have reply, correct, delete for everyone and
  react** (XEP-0461/-0308/-0424/-0444), on Android and the desktop, using
  the standard elements so they work with Conversations, Gajim and Dino in
  the same room. A correction or deletion only applies to a message from
  the same nickname. Plain rooms are plaintext and controlled by their
  server, which is said in the room.
- **Room history from the room's archive (XEP-0313 on the MUC).** When you
  join, what the room archived since you last saw it comes in (its newest
  page the first time), without a sound and without duplicates. Your own
  earlier lines show as yours.
- Each room message is known by the id the room gave it (XEP-0359 stanza-id,
  taken only from the room itself), which is what reactions and deletions
  name; your own message takes that id when the room reflects it.
- Secure (MLS) groups ignore all of these plaintext actions: a plaintext
  action is never applied to an encrypted group's message.

## Android 0.7.0-experimental.rc.67 — 2026-10-15 — voice notes: Synthetic by default (core 0.13.1)

- Voice notes now start in **Synthetic**, the setting a speaker
  recogniser matched least (42 % / 47 % EER against 34 % / 39 % for
  Disguised, 50 % = guessing). Owner listened to all three and found
  them all easy to understand. Disguised and My voice are still one tap
  away; the terminal's `/voice` records Synthetic unless told otherwise.

## Android 0.7.0-experimental.rc.66 — 2026-10-15 — voice notes in a disguised voice (core 0.13.1)

Owner request: "a voice note feature but with a security mind twist ...
morph voice notes advanced enough where AI detection cannot identify or
link voice note to specific user".

- **Voice notes**, on Android, the desktop and the terminal (`/voice`), to
  contacts and to secure groups. They are sent as encrypted files, with the
  same verification gates.
- **Your voice is disguised on the device before anything is saved.** The
  real recording stays in memory and is wiped. A new Rust voice mask warps
  every formant and the vocal-tract length, moves pitch and speaking rate,
  removes the microphone's and room's colouring, and normalises loudness.
  It uses fresh, secret random settings for every note, so there is no one
  transform to undo and your notes do not sound like each other.
  **Synthetic** replaces your vocal source with a generated one (the
  strongest setting); **My voice** sends it unchanged.
- **Fails closed:** without the mask, a disguised note is refused, never
  sent in your own voice.
- Measured against a speaker-recognition network on real speakers: from
  0 % EER undisguised to 42 % / 47 % (synthetic) and 34 % / 39 %
  (disguised), where 50 % is guessing. What you say can still identify
  you, and no disguise can promise more. See docs/VOICE_NOTES.md.
- Notes are Ogg Opus (WAV where a build has no Opus encoder) with no
  metadata and a random name. Received notes are parsed as untrusted input.

## Android 0.7.0-experimental.rc.65 — 2026-10-15 — a full XMPP messenger: other devices, history, ticks, typing, replies, reactions, blocking (core 0.13.1)

Owner request: "of course we must add message carbons and server side
message history xep-0313 and anything else conversations app uses".

- **Your other devices (XEP-0280 carbons).** What you send and receive on
  another device appears here too. A copy is accepted only from your own
  account. Encrypted messages belong to the device whose session they are
  in and are marked so the server does not copy them; plaintext copies show.
- **Server history (XEP-0313).** On connect, what arrived while this device
  was away (the newest page the first time). Shown without a sound. OTR
  ciphertext is marked so the server does not archive it.
- **Ticks (XEP-0184, XEP-0333).** Sent ✓, delivered ✓✓, read ✓✓ read.
- **"typing…" (XEP-0085).**
- Receipts, read markers and typing are only answered to contacts who already
  see your presence. Read receipts and typing can each be switched off
  (⋮ menu on Android, Settings › Privacy on the desktop).
- **Reply, correct, delete for everyone, react (XEP-0461/-0308/-0424/-0444).**
  A ⋯ on each message. In an encrypted conversation these travel INSIDE the
  OTR payload (a new MESSAGE_META TLV), so the server can neither read nor
  forge nor redirect them; older clients ignore the TLV and show the text.
  Plaintext conversations use the standard XEP elements, so they work with
  Conversations and other clients. A correction or deletion only ever
  applies to a message by the same author.
- **Blocking (XEP-0191) with "report as spam" (XEP-0377)**, on the server,
  for every device.
- **Rooms follow you (XEP-0402 bookmarks).** Rooms you join are bookmarked
  privately (never published where the server would not keep them private)
  and joined on every device and after every reconnect -- plain rooms were
  not rejoined at all before. Secure groups are never bookmarked.
- **Rooms that forget you are rejoined (XEP-0410)**, checked every ten
  minutes; useful when an I2P tunnel rebuild drops the room's view of you.
- **Battery (XEP-0352).** The server is told when the app is in the
  background.
- **Terminal client:** messages from other devices ("[other device]"),
  history on connect ("[history]"), /reply, /edit, /retract, /react, and
  /block <jid> spam (server-side when supported, as well as this session).
- Fixed: outgoing message ids restarted at 1 after an app restart and could
  collide with stored history, so a new message could be dropped from it.
- History format v3 (v1 and v2 still read).

## Android 0.7.0-experimental.rc.64 — 2026-10-14 — Off The Record v4 Plus: automatic I2P, tidier screens, sounds, y/n answers (core 0.13.1)

Owner request: no router dropdown, the full name on screen, a less
cluttered sign-in, debug detail only in the debug build, simple y/n
answers in the terminal, and sounds for messages and calls.

- **The name says what it is:** "Off The Record v4 Plus" in the app, the
  desktop window, the terminal's version line and the Qubes menu entries.
- **No router choice to make.** If an I2P router (such as the i2pd app)
  already answers on 127.0.0.1:7656 it is used; otherwise the bundled one
  starts. The dropdown is gone.
- **Sign-in screen:** one full-width Log in, Create account beneath it,
  password show/hide, Enter to log in. Test server, About, Debug (debug
  build only) and Wipe & Exit moved into the ⋮ menu, Wipe still behind its
  confirmation. Once connected: Open conversations, then Disconnect and
  Sign out side by side.
- **Chat list:** a bottom bar (Chats, People, Rooms, Profile) with badges
  for pending requests and invitations, "● Online / ○ Offline" in the top
  bar, and a "New chat" button.
- **Release builds are clean:** error codes, the link-failure code, the
  dropped-update counter and the Debug screen appear only in the debug APK.
- **Sounds:**
  - Android -- a new message with the app in the background notifies with
    its sound; on screen in another conversation, a short tone; in the
    conversation you are reading, nothing. A 1:1 call rings with the
    ringtone until answered (new "Calls" channel); a group call rings once.
  - Desktop -- the same rules, from the desktop's sound theme, with a
    Settings switch.
  - Terminal -- a bell and (on Termux) a content-free notification for new
    messages; /sound on|off.
- **y/n in the terminal:** a ringing 1:1 call ("Answer? [y/n]"), a 1:1 file
  offer ("Accept? [y/n]") and a ringing group call ("Join? [y/n]") join the
  group invitation, verification and group file questions. The newest
  question takes the answer; each still has its /command.
- **Group files:** the sender finishes as soon as every other member has
  the file (checked), instead of after 30 minutes; an offer that runs out
  tells members still waiting at once; acceptances and confirmations are
  counted rather than repeated; endings are said in words.
- **Dependencies:** Rust crates to their latest compatible patch releases
  (serde_json 1.0.154, sha2 0.11.1, zerocopy 0.8.63, cc 1.8.0 and others;
  OpenMLS stays pinned to the patched 0.9.1); Compose BOM 2025.02.00 and
  Navigation 2.8.9 (patch releases of the same Compose 1.7 and Navigation
  2.8 lines). Python pins were already the newest.

## Android 0.7.0-experimental.rc.63 — 2026-10-11 — the Connect screen says "failed" only when something is (core 0.13.1)

Owner report: with the built-in router a red failure showed at the bottom
while the app was still starting the router and building tunnels.

- **While the app is still trying, it says so quietly:** "Still connecting:
  the I2P network is still building the tunnels ... Trying again by itself
  (attempt 2)". Timeouts, a router still starting, the server's I2P address
  not found yet and dropped streams are what I2P does on its way up, not
  errors.
- **An error when there is one:**
  - the same trouble three times in a row: "Can't reach the server: its I2P
    service seems to be offline", "The I2P tunnels to the server keep timing
    out", "The server answers over I2P, but its chat service is not
    responding" -- still retrying;
  - at once, and retrying stops: a **wrong password** ("The server refused
    the sign-in: check the address and password"), the server's I2P key
    changed, no safe sign-in method, an invalid address.
- **A wrong password is no longer retried in the background** every few
  minutes; it waits for you.
- One list decides both what stops the retries and what is shown as needing
  you (\`ConnectProblem\`, unit-tested).

## Android 0.7.0-experimental.rc.62 — 2026-10-11 — group calls get the 1:1 audio chain; echo cancellation on Linux (core 0.13.1)

- **Group calls receive like 1:1 calls.** They had a bare path: decoded on
  arrival into a 5-frame queue per member, silence for anything late or
  lost, no levelling. Now, per member:
  - the 1:1 **adaptive jitter buffer**: reorders, sizes itself to the I2P
    path's measured jitter, and sheds latency after a burst;
  - **loss repair**: one lost frame rebuilt from the next frame's FEC
    copy, a longer gap concealed (bounded), as in 1:1 -- where it used to
    be silence;
  - their own Opus decoder, used by the playback thread only.
  Then the mix goes through the 1:1 **speech clarity, compressor and
  gain** before the speaker, and the microphone through the 1:1
  **compressor and gain** before Opus.
- **Frames carry their number.** Each group frame's timestamp field now
  holds frame number x 60 ms, so receivers order it exactly; frames from an
  older sender (milliseconds) round to the same number. A member who hangs
  up and rejoins starts a fresh buffer.
- **Echo cancellation on Linux.** parec/pacat ran without any, so a laptop
  on speakers sent the other side's voice back to them. The echo-cancelled
  source and sink of PulseAudio/PipeWire's \`module-echo-cancel\` (webrtc)
  are used whenever loaded; \`/audiotest\` says whether it is on and the one
  command that turns it on. \`OTRV4PLUS_PULSE_SOURCE\` / \`_SINK\` pick a
  device by name.
- Group call diagnostics add the jitter-buffer state (depth, gaps,
  underruns, FEC and concealed frames).

## Android 0.7.0-experimental.rc.61 — 2026-10-11 — clearer call audio: 24 kHz super-wideband (core 0.13.1)

- **Calls carry twice the audio bandwidth**, app, Termux and Linux, 1:1 and
  group: the pipeline runs at 24 kHz (was 16 kHz) and Opus codes
  super-wideband speech -- up to 12 kHz of audio instead of 8, the
  consonants and "air" that make a voice sound present rather than like a
  telephone.
  - **No added delay:** frames stay 60 ms; the delay comes from the frame
    length and buffering, not the sample rate.
  - **No more data and no wire change:** still a constant 24 kbit/s, every
    frame the same 180 bytes in the same padded packet. A peer on an older
    version still hears us (limited to 8 kHz), and we hear them.
  - \`OTRV4PLUS_SAMPLE_RATE=16000\` goes back to the old rate on a device that
    misbehaves (Termux/Linux).
- **Group calls use the 1:1 encoder settings.** They created a bare Opus
  encoder (libopus defaults): a variable bitrate, so packet sizes followed
  speech, and none of the voice tuning. Now the same constant-rate,
  voice-tuned settings; the diagnostics count any frame too big for its
  packet ("oversize").

## Android 0.7.0-experimental.rc.60 — 2026-10-11 — group verification reaches late members (core 0.13.1)

Device test: the phones had verified each other; the laptop, invited back,
was never asked to verify, and its own \`/smp\` reached nobody.

- **Any word of a verification we have not heard of asks us to join it.**
  A run's "start" is sent before a newly added member can read the group,
  and a "ready" for an unknown run used to be ignored. Now either one
  prompts the user (Termux: y/n; app: the Verify dialog).
- **Joining a run always announces it again**, not only starting one, so a
  member who missed it hears of it.
- **A member added while a run is going is told on the commit that adds
  them.**
- **Two runs at once become one:** the lower run id wins everywhere; a
  member who already typed the passphrase moves over with it, and the other
  run is ended (its passphrase zeroed). The laptop's leftover run from its
  old copy of the group was the second run here.

## Android 0.7.0-experimental.rc.59 — 2026-10-11 — an invitation back no longer says "you were removed" (core 0.13.1)

- **Accepting an invitation to a group you are already in no longer reports
  "you were removed".** The inviter's add replaces your old copy in the
  same commit, and the old copy saw that as its own removal (laptop,
  2026-10-11: nobody had removed it). It is now reported as a replacement,
  in Termux and the app, and the members you had verified stay verified.
  A real removal is still reported as one.

## Android 0.7.0-experimental.rc.58 — 2026-10-11 — Termux retries a group room that did not rejoin (core 0.13.1)

- **Termux: a secure group whose room did not rejoin is tried again**
  (30 s, 1, 2, 4, 5, 5 min), then says it gave up. It used to print "could
  not rejoin the room (TimeoutError)" once and leave the group syncing --
  holding everything typed -- until a restart (laptop, 2026-10-11).

## Android 0.7.0-experimental.rc.57 — 2026-10-11 — /audiotest on Linux (core 0.13.1)

- **\`/audiotest\` works on Linux** (it said "self-test is Termux-only"). It
  plays a 1 s tone through the speaker, then records 3 s from the
  microphone, through the same backend calls use (parec/pacat on Linux),
  and says which failed and what to install or check (pavucontrol, pactl).
  App unchanged in behaviour; version bumped with the shared Python.

## Android 0.7.0-experimental.rc.56 — 2026-10-11 — Linux/Termux: voice installed by build.sh (core 0.13.1)

- **A laptop in a group call heard nothing and sent nothing** ("audio
  unavailable: opuslib unavailable"): the Linux install never set up voice --
  the Opus binding and the audio tools were a README footnote. Now:
  - \`Rust/build.sh\` installs \`opuslib==3.0.1\` into \`.venv\`, checks that
    libopus loads and that parec/pacat exist, and prints a \`!!!\` notice
    naming the package to install when not.
  - The Ubuntu/Debian apt line in README and docs/TECHNICAL.md includes
    \`libopus0 pulseaudio-utils\`.
  - In a call without audio, Termux now says NO AUDIO in plain words, that
    you cannot hear or be heard, and the exact fix -- instead of a one-line
    "audio unavailable" while showing you as in the call.
- App unchanged in behaviour (it carries its own codec); version bumped with the shared Python.

## Android 0.7.0-experimental.rc.55 — 2026-10-11 — group call diagnostics (core 0.13.1)

- **Group calls now show in the diagnostics report**: when a call starts or
  is joined, every 10 s during it, and when it ends -- datagrams sent and
  accepted, refused ones, Opus frames decoded, frames played with audio in
  them, microphone frames captured, speaker or microphone errors, the audio
  devices, and how many members are in the call. Counters and device names
  only: no destination, no identity. Asked for by a one-way call (Pixel
  heard by the Redmi, nothing heard on the Pixel): these say which leg is
  silent.

## Android 0.7.0-experimental.rc.54 — 2026-10-11 — files in secure groups; remove-metadata y/n in Termux (core 0.13.1)

- **Send files in a secure group**, app and Termux alike: the same protocol
  (\`android_bridge/group_files.py\`), so a file goes between them. In the
  app, an encrypted group's screen has "Send a file to the group"; in
  Termux, \`/sendfile\` while talking to a group, or \`/group sendfile
  <room> [path]\`. Each member accepts or declines (Termux: a bare y/n, or
  \`/transfer accept <id>\`), and a received file opens like a 1:1 one.
  - Encrypted and signed as MLS application messages (the group's hybrid
    X448 + ML-KEM-1024 / Ed448 + ML-DSA-87 suite); no new cryptography. Kept
    only if its SHA-256 and size match, read back from disk.
  - Sent only when every other member is verified (group passphrase or 1:1
    SMP) -- the 1:1 rule, for everyone the group delivers to. An offer from
    an unverified member is refused; an unverified member joining stops a
    file still going out.
  - Pieces carry the room's no-store hint (XEP-0334), so the room's history
    keeps the commits a returning member needs instead of file data; they
    queue behind chat and group changes rather than ahead of them.
  - A member that misses pieces (a commit by somebody else mid-transfer) or
    accepts late asks for them again; the sender keeps the file 30 minutes.
    Up to 16 MB.
- **Remove hidden information? y/n in Termux** (1:1 and groups), like the
  app's dialog: a photo that carries metadata (location, time, camera) is
  not sent until the user answers -- y removes it, n keeps it and sends the
  original, c cancels. Nothing to remove: no question; a kind that cannot be
  checked: sent as it is, and said. The cleaned copy is written to the
  private staging directory, never beside a file picked from shared storage.
- The app now explains a "cannot check this file" refusal instead of a
  generic one.
- CI: docs/SECURITY_AUDIT_2026-10-11.md declared in REUSE.toml (the rc.53
  licensing check).

## Android 0.7.0-experimental.rc.53 — 2026-10-11 — security audit: dependencies updated, three fixes (core 0.13.1)

Full record: docs/SECURITY_AUDIT_2026-10-11.md (developer-led with AI assistance;
not an independent audit).

- **Dependencies.** All Rust lockfiles updated to the latest compatible
  crates (61 in the core, 26 in the MLS crate, PyO3 0.29.3); **openmls
  0.9.1**, which validates MLS extensions from the wire more strictly
  (minimum Rust now 1.91). **i2pd 2.61.0** in the built-in router (reseed,
  memory-leak and race fixes; bounded streaming queue; post-quantum SSU2).
  Python packages already at their latest, with no known vulnerabilities;
  OpenSSL 3.5.9 is the newest LTS release. \`cargo audit --deny warnings\` is
  clean; three new libcrux advisories are in code that is locked but never
  built, recorded in \`Rust/.cargo/audit.toml\`.
- **Fix: the built-in router's SAM port could be taken by another app** on
  the phone (loopback is shared). It is now random at each start, kept in
  private storage, and only counts as ours while our own router process is
  alive; a failed router never falls back to 7656.
- **Fix: a room could fake the encrypted-group icon** in the room list by
  its description. 🔐 is now only for groups whose keys are on this phone; a
  description is shown as a claim.
- **Fix: router error lines could name peers** on screen and in
  diagnostics; addresses and identities are now replaced first.
- Avatar SHA-1 ids (XEP-0084) marked as non-security hashing.

---

## Android 0.7.0-experimental.rc.52 — 2026-10-10 — a server without PEP is named when a picture will not publish (core 0.13.1)

- Device report: a profile picture would not upload. The picture was fine
  -- run through the app's conversion it is a 13 KB, 96 x 96 PNG that passes
  every check -- but the server's Prosody had no \`pep\` module, which is
  where XEP-0084 keeps avatars, and the app only said "could not be
  published". A refusal for lack of PEP is now \`pep_unavailable\`:
  "This server does not store profile pictures ... Prosody: add "pep" to
  modules_enabled." docs/PROSODY_USER_DISCOVERY.md §6.

---

## Android 0.7.0-experimental.rc.51 — 2026-10-10 — a deleted room's tombstone ends the group (core 0.13.1)

Server clean-up (Prosody 13): \`destroy()\` on the old test rooms returned
true, yet seven still showed in \`muc:list\` -- tombstones, which Prosody
keeps for a destroyed persistent room (31 days by default) and which refuse
a join with \`<gone/>\`.

- **A member who held one of those groups now ends it** when its rejoin is
  refused with \`<gone/>\` (new code \`room_gone\`, "This room was
  deleted."), in the app and in Termux, exactly as for a room deleted while
  they were online. Before, Termux printed "could not rejoin the room" at
  every reconnect and the app failed silently, both keeping a dead group.
- docs/PROSODY_USER_DISCOVERY.md §5: tombstones, how to check one, and
  \`muc_tombstones = false\`.

---

## Android 0.7.0-experimental.rc.50 — 2026-10-10 — delete any room you own, and moderation for admins (core 0.13.1)

- **Delete on every room in the search, and for a typed address.** Until
  now Delete was offered only for a group whose keys are on this phone, or a
  room you had joined as owner -- so groups left on the server after a
  reinstall could not be removed from the app. The SERVER decides who may:
  a room's owner (Prosody: whoever created it) and the server's admins
  (Prosody makes them owners of every room), which is moderation. A group
  held on the phone still goes through the secure-group delete, which also
  destroys its keys here.
- docs/PROSODY_USER_DISCOVERY.md §5: the server settings for listed, kept and
  deletable rooms (\`muc_room_default_public\`,
  \`muc_room_default_persistent\`, \`admins\`), and console commands for
  rooms that already exist.

---

## Android 0.7.0-experimental.rc.49 — 2026-10-10 — groups show in the room search, with icons (core 0.13.1)

Device test (rc.48, with a laptop on Ubuntu 26.04 as a fourth client): an
app group call rang the laptop, which joined automatically as a verified
member. The secure groups were all still on the server (Prosody
\`muc:list\`), but the app's room search did not show them.

- **Groups are listed.** A service lists only rooms configured public, and
  nothing asked for that. Rooms the app or Termux create now ask to be
  public; the groups this account holds are listed (and marked) even when
  their room is hidden, which covers the rooms made before this change.
- **What each room is**, in the search: 🔐 an end-to-end encrypted group,
  \`#\` an ordinary room (channel), and 🔒 after the name when it needs a
  password. A secure group's room carries a fixed description that marks it;
  the password comes from the room's own \`muc_passwordprotected\`.
- **A room the server will not keep is said.** A password-protected secure
  group's room was never asked to be persistent (the form carried only the
  password). Both clients now read the room back after creating it and warn
  if the server did not make it persistent (Prosody:
  \`muc_room_default_persistent = true\`).
- A refused listing or keeping field never makes a create fail: the room
  falls back to the service's defaults (the password always goes).
- Terminal client: no more slixmpp 1.17 DeprecationWarnings (plugins are
  reached through \`.plugin\`).

---

## Android 0.7.0-experimental.rc.48 — 2026-10-10 — Termux hears a group call it did not start (core 0.13.1)

Device test (rc.47): the built-in I2P router connected the app, group
verification ran (2 of 3 verified, the third typed the wrong passphrase),
and the app's group call showed "in call" -- but no Termux client joined.

- **Fix (Termux): rings were dropped.** The call handler, which is what
  hears a ring, was only set up the first time that Termux client itself
  used a call command (\`/group call\`, \`/group answer\`, \`/group calls\`).
  A client that had not typed one silently dropped every ring. It is now set
  up when the groups open, as the app always did. Termux clients need
  \`git pull\` for this.
- **Fix (both): a second ring was ignored** while the record of an earlier,
  unanswered ring in that room remained. A new call now replaces one we
  never joined, and ringing stops when the caller hangs up before anyone
  answers.

---

## Android 0.7.0-experimental.rc.47 — 2026-10-10 — the built-in I2P router actually starts (core 0.13.1)

- **Fix: "could not run it (IllegalArgumentException)"** (Pixel 7,
  Android 17, rc.46). The check that keeps i2pd's certificate archive from
  writing outside its folder refused the archive's first entry -- the
  `certificates/` folder itself -- so the router was never launched. The
  folder itself is now allowed; anything outside it is still refused
  (RouterChoiceTest).
- A launch failure now reports the exception's message as well as its type.

---

## Android 0.7.0-experimental.rc.46 — 2026-10-10 — the built-in I2P router no longer gives up while it starts (core 0.13.1)

- **Fix: "Built-in I2P router did not start" on a phone with no I2P app.**
  i2pd opens its SAM bridge only after its first-start download of the
  router list (the reseed, over HTTPS), which takes minutes. rc.45 waited
  30 s, reported a failure while the router was still downloading, and the
  next reconnect killed it and started another -- so it never finished.
  Now a router that is alive is never killed: the app waits for its SAM
  bridge for as long as it keeps running, and a router left by an earlier
  run of the app is reused rather than duplicated.
- The connect screen says which stage it is in: "downloading the list of
  I2P routers for its first start (m:ss, usually 1 to 5 minutes)", then
  "joining the I2P network", then the connection.
- If the router does exit, the screen and the Debug log say why: its exit
  code and the last line it printed (i2pd's own output is now kept in its
  private directory instead of discarded).

---

## Android 0.7.0-experimental.rc.45 — 2026-10-10 — an I2P router built into the app (core 0.13.1)

- **No separate I2P app needed.** The APK carries i2pd 2.59.0 (with
  OpenSSL 3.5.9 and Boost 1.88.0 linked in), built in CI from source pinned
  to exact commits, for arm64-v8a and x86_64. Only its SAM bridge listens,
  on 127.0.0.1:17656 (datagrams 17655, which voice and group calls follow);
  the web console, HTTP and SOCKS proxies, BOB, I2CP, I2PControl and UPnP are
  off.
- **I2P router: Automatic / My I2P app / Built-in router**, on the connect
  screen. Automatic (the default) uses an I2P app already on the phone when
  its SAM bridge answers on 7656, and the built-in router otherwise. Only
  I2P sign-ins start it; clearnet and Tor accounts never do.
- **Limited transit**: bandwidth class L (32 KB/s), half of it for others,
  at most 50 transit tunnels, never a floodfill. Reseed downloads are checked
  against i2pd's bundled certificates.
- **While it starts**, the connect screen says so and shows how long it has
  been going ("joining the I2P network for the first time, usually 2 to 5
  minutes"; afterwards "building tunnels, usually under a minute").
- **Its data** (router identity, network database, peer profiles, address
  book) lives in the app's private no_backup/i2pd. The router stops on
  Disconnect, Sign out and Wipe & Exit, and Wipe & Exit deletes its data.
- Licences: NOTICE §4 now attributes i2pd (BSD-3-Clause), OpenSSL
  (Apache-2.0) and Boost (BSL-1.0, text added under LICENSES/); the APK
  inspection checks the router and its certificates for both ABIs.

---

## Android 0.7.0-experimental.rc.44 — 2026-10-10 — verification progress, ETA, who is in and who is out (core 0.13.1)

- **Progress and an ETA while a group verifies.** App: a progress bar on
  the group's screen with "2 of 4 verified · about 1 min 30 s left · 1
  checking · 1 not joined yet", and the members excluded. Termux: a bar
  (\`[########------------] 2/4 · ~1m30s left · ...\`) on every change and
  every 15 s while pairs are being checked. The estimate is measured on the
  run itself (each pair's SMP is timed), with a fixed guess until the first
  pair finishes.
- **The end of a verification says who is in and who is out**: verified
  members, and those excluded because their passphrase did not match --
  they cannot join group calls.
- **Call once the checks are done**, not only when every member passed:
  verified members are in the call, anyone else simply is not.
- Group calls are documented against 1:1 calls (android_bridge/group_call):
  the same AES-256-GCM frames, nonce rule, 30 s ratchet, replay window,
  padding and I2P datagrams; fresh keys every 120 s from a new MLS epoch
  (X448 + ML-KEM-1024 HPKE) instead of a per-call X448 + ML-KEM-1024 rekey.
  Group verification is the same Rust SMP as 1:1 \`/smp\`.

---

## Android 0.7.0-experimental.rc.43 — 2026-10-10 — group passphrase verification and group calls in the app (core 0.13.1)

Owner design: whoever creates a secure group sets its passphrase; members
verify with it; once verified, Call rings the group and every verified
member joins by themselves; anyone can pause or hang up.

- **The group passphrase.** Set when the group is created (app: a field
  under "Create end-to-end encrypted group"; Termux: asked right after
  \`/group create\`, hidden, Enter or any command skips it). Tell it to the
  members in person or on a call -- it is never stored or sent.
- **Verify the group.** App: "Verify group" on the group's screen; Termux:
  \`/group verify <room>\`, or \`/smp\` while in the group. Every member is
  asked (app: a dialog; Termux: "Join? [y/n]", then the passphrase,
  hidden). Each pair of members who typed it runs the OTRv4+ SMP (hybrid
  ML-KEM-1024 + ML-DSA-87 + ZKP, in the Rust core) inside the group,
  bound to the group, this run and their two group keys: a match verifies
  them in the group; anyone who typed it wrong fails with everyone and
  stays out of group calls. The passphrase itself never leaves the device;
  a pair stops after three failures. 1:1 conversations are not touched.
- **Call the group.** Once every member is verified, the app's button
  becomes "Call the group" (Termux: \`/group call <room>\`). Verified members
  join by themselves -- in the app only when the microphone is allowed,
  otherwise they get a Join button that asks for it first. In a call:
  Pause (you still hear, nobody hears you; Termux \`/pause\`) and Hang up
  (Termux \`/hangup\`).
- **Group calls in the app**, for the first time: the same media as the
  terminal client (one I2P datagram session, AAudio, the core's Opus, every
  frame sealed in Rust with keys from the group's epoch).
- Termux: \`/group sendkeys <room>\` keeps rc.42's key exchange over 1:1
  sessions (verified once you have done 1:1 \`/smp\` with someone).

Not yet run on phones: group verification over I2P and group calls from the
app are new here.

---

## Android 0.7.0-experimental.rc.42 — 2026-10-10 — verified members, queued messages, y/n invitations (core 0.13.1)

From a device test where groups worked, and three requests.

- **Group calls: verifying members now works at any time.** A call is
  among members you have SMP-verified, but a member counted as verified
  in a group only if they were SMP-verified when one invited the other.
  SMP done later -- or with a member someone else invited -- never reached
  the group. Now, when SMP between two members succeeds, each sends the
  other its group key for every group they share, over that verified
  OTRv4+ session, and each group marks them verified (the key must match
  the one the group holds; anything else is refused). For members verified
  before this version: app, the group's screen, "Verify members (for
  calls)"; Termux, \`/group verify <room>\` -- it sends your key and says who
  still needs SMP (or an OTRv4+ session first).
- **Messages typed while a group change lands wait instead of failing.**
  Adding or removing a member (or a rekey) holds the group until the change
  comes back from the room; a message sent then said "not sent". It is now
  queued, shown as such, and sent, in order and encrypted, as soon as the
  change lands.
- **Termux: answer an invitation with y or n.** The invitation asks
  "Join? [y/n]"; only an exact y/yes/n/no answers it (anything else is
  typed as usual), as with an SMP request. \`/group accept <name>\` still
  works, with the room's name alone.

---

## Android 0.7.0-experimental.rc.41 — 2026-10-05 — encrypted groups on the Rooms screen (core 0.13.1)

- **Rooms now lists your encrypted groups**, from this account's keys (so
  a group shows even before its room is joined), with **Refresh**, and for
  each group **Open**, **Leave** and **Delete** (for everyone; asks first).
- A refused delete says why -- only the group's creator (the room's owner)
  can delete it -- instead of the service's generic "You are banned from
  this room". Deleting a group whose room is already gone on the server
  removes it here too.

---

## Android 0.7.0-experimental.rc.40 — 2026-10-05 — delete a group for everyone (core 0.13.1)

Owner request: test groups had to be cleaned up on the server by hand.

- **Delete a group for everyone.** The group's creator (the room's owner)
  can delete it: app, the group's screen, "Delete group for everyone";
  Termux, \`/group delete <room>\`. The room is destroyed on the server, which
  tells every member in it, and their copy of the group ends (its keys are
  forgotten; messages already on screen stay). A member who was away finds
  the room gone when they come back and their copy ends too -- a secure
  group's room is persistent (rc.33), so a missing room means a deleted
  group, and it is no longer brought back as an empty room. Anyone else
  asking is refused by the server and told to leave instead.
- **Leave a group from the app**: "Leave group" on the group's screen
  (Termux: \`/group leave\`). Both ask first.
- Removing a member was already there (app: the group's screen, "Group
  members" > Show > Remove; Termux: \`/group remove <room> <user>\`); after a
  removal, invite them again to bring them back.

---

## Android 0.7.0-experimental.rc.39 — 2026-10-05 — invited back into a group (core 0.13.1)

- **Fixed: inviting someone who still held the group did nothing.** Their
  client dropped the invitation as "already a member" without a word, so
  the inviter waited and they never saw it -- yet the inviter invites
  precisely because that member's copy no longer works (behind on changes,
  or removed). The invitation is now shown, with a note that this device
  is already in the group; accepting replaces this device's copy with the
  current one (the inviter's commit replaces the old member entry in the
  same step, rc.33). Ignoring it changes nothing.

---

## Android 0.7.0-experimental.rc.38 — 2026-10-05 — sign out, then sign in again (core 0.13.1)

From a device test, after the first four-client group chat that worked
end to end (two apps, two Termux): Sign out left the app unable to sign in
again.

- **Fixed: Sign out kept the secure groups open.** The app's teardown
  never closed them, so the lock on the account's group state (rc.31)
  stayed held by the app that had just signed out, and the next sign-in's
  groups found it "in use". Sign out now seals the groups to disk and lets
  them go, lock and timers included; signing in again reopens them.

---

## Android 0.7.0-experimental.rc.37 — 2026-10-05 — a secure group never reads "Not encrypted" (core 0.13.1)

- **Fixed: after signing in again, a secure group's row said "! Not
  encrypted".** The row took its label from the room address's one-to-one
  state, which is always plaintext. A secure group's row now says
  "Encrypted group, syncing…" while it catches up after a sign-in or
  reconnect, then "Encrypted group"; the conversation header says the same.
  The app learns which groups it has as soon as they are opened, instead of
  up to ten seconds later or when the first message arrives.
- The note about waiting messages appears only when you actually type
  while the group is syncing. Termux prints "syncing with the group..." and
  then "in sync".

---

## Android 0.7.0-experimental.rc.36 — 2026-10-05 — no message lost while a group resyncs (core 0.13.1)

From a device test: signed in again on the app, the first message to a
secure group said "sent, encrypted" and nobody received it; the next one
worked.

- **Fixed: the first group message after a sign-in or reconnect was lost.**
  It went out before the client was back in the room and had applied the
  changes made while it was away (here, the group's automatic rekeys), so
  it was encrypted for a key generation the others had already left, and
  they dropped it. Now a group is "syncing" from sign-in (or reconnect)
  until its room is joined again and its history has been applied (a few
  seconds); what you type meanwhile waits, shown as queued with a note
  ("Reconnecting to the group: your messages wait..."), and goes encrypted,
  in order, once it is in sync. No rekey or other change is sent while out
  of sync either. Same in Termux.
- App: the room rejoin after a reconnect now also re-sends a group change
  of ours that the old connection lost (Termux always did).

---

## Android 0.7.0-experimental.rc.35 — 2026-10-05 — /to takes a name, then a message (core 0.13.1)

- **Fixed (Termux): \`/to secure yes\` made a contact called "secure yes" the
  conversation.** The name is now the first word, and anything after it is
  sent there: \`/to secure yes\` switches to the group and says "yes". A name
  that is no contact or secure group is refused and the conversation stays
  as it was.

---

## Android 0.7.0-experimental.rc.34 — 2026-10-05 — both Termux clients after build.sh (core 0.13.1)

- **Fixed: \`python otrv4+.py\` (IRC) failed after \`build.sh\`** with "requires
  otrv4_core.RustDAKE ... not built with the dake module". The build
  installs the core into ~/OTRv4Plus/.venv and removes older copies from the
  system Python, so that Python found no core at all; the message blamed
  the build. Both terminal clients (IRC and XMPP) now re-run themselves
  with .venv/bin/python when started with another interpreter (once;
  \`OTRV4PLUS_NO_VENV=1\` keeps yours), with \`PYTHONMALLOC=malloc\`. Without a
  .venv, the IRC client says the core is missing for that Python and how to
  fix it.
- **build.sh checks both clients.** Its last step loads the OTRv4+ engine
  (the IRC client, which the XMPP client also uses) and the XMPP client
  against the module just built, and prints how to start each.

---

## Android 0.7.0-experimental.rc.33 — 2026-10-05 — coming back after a wipe (core 0.13.1)

From a device test: Alice wiped the app and signed in again; her secure
group was gone, and the room was not there to find.

- **A member who wiped (or changed device) is invited back cleanly.** Their
  old member entry can never read again; inviting them now removes it in
  the same commit that adds the new one (RFC 9420 Remove + Add), so a group
  never holds two entries for one person. A new device is a new key: the
  others see them as unverified until they verify again. Adding our own
  identity is refused. (Core 0.13.1.)
- **A secure group's room outlives its members.** It is created persistent,
  so a moment when every member is offline no longer destroys it, with the
  commits in its history. A service that refuses persistence still gets
  its defaults.
- **A rejoin that re-creates the room unlocks it.** When the room was gone
  and a member's client re-entered it, the server made a new, locked room
  that nobody else could join. Both clients now configure a room their join
  created (status 201).

After a wipe the group's keys are gone by design: finding the room again
does not bring them back. Ask a member to invite you again
(Termux: \`/group invite mls3 alice\`).

---

## Android 0.7.0-experimental.rc.32 — 2026-10-05 — just type into a group (core 0.13.0)

From a three-client test (app + two Termux) where the group worked but
every line needed \`/group say <full room address> ...\`.

- **Termux: names are enough.** \`/group create mls3\`, \`/group invite mls3
  bob\`, \`/otr bob\`, \`/call bob\`: your server (and its conference service)
  is filled in. A short room name matches your group of that name, or the
  one it starts; if it matches several, nothing is sent and they are listed.
  App: the invite box takes a user name too.
- **Termux: you are put into the group.** Creating a group, or your Welcome
  arriving after \`/group accept\`, makes it the conversation: what you type
  goes to the group, MLS-encrypted. With nothing chosen yet, the first group
  message (or a single restored group) does the same. \`/to <name>\` switches
  between contacts and groups; \`/group mls3 hello\` sends without switching.
  A room you hold no group for is refused, so typing never goes out plain.
- **Fixed: Termux started OTRv4+ with the room itself.** A room member's
  presence was read as a contact coming online, so accepting an invitation
  began a handshake with the room (the server answered
  \`service-unavailable\`). Room presence is now ignored there, as on
  Android.
- **No false alarm on joining.** The room's history from before you joined
  can never decrypt; it no longer triggers "messages could not be
  decrypted".

---

## Android 0.7.0-experimental.rc.31 — 2026-10-05 — groups survive restarts and account switches (core 0.13.0)

From a two-phone test: a Termux client warned \`groups_state_unreadable\`,
a message to a contact who had restarted never arrived, and a rejoined
secure room showed as unencrypted with raw ciphertext in it.

- **Fixed: one device's group state was shared by every account on it.**
  Running Termux as one account and then another (or signing the app into
  a different account) opened the other account's file, failed, set it
  aside, and a later save overwrote what was left. Each account now has its
  own state file. An older shared file is adopted by the account it
  belongs to.
- **The last good copy is kept.** Every save keeps the previous state as a
  fallback, writes through a unique temporary file and syncs it to disk; a
  damaged state falls back to the previous one. If nothing opens, the
  warning now says why and the file is kept aside, never deleted.
- **Two clients for the same account on one device are refused**
  (\`state_in_use\`) instead of overwriting each other's group state.
  Quit an old Termux client before starting a new one.
- **Termux recovers when a contact restarts.** Encrypted messages for a
  session we no longer have now start a new handshake at once (at most
  once a minute per contact), as the app already did. The message sent
  during the restart is not recoverable and needs sending again.
- **A secure room without its keys is never shown as a plain room.** Its
  ciphertext is hidden, one note explains the keys are missing, and
  nothing can be sent there until someone re-invites you.

Upgrade note: groups whose state was lost before this release need a new
invitation (or a new group).

---

## Android 0.7.0-experimental.rc.30 — 2026-10-04 — encrypted by default, nothing lost while it starts (core 0.13.0)

The owner's rules: no plaintext ever to a contact whose app speaks OTRv4+;
encryption starts by itself; a contact whose app does not speak OTRv4+ is
written to in the clear, clearly labelled; and say what is happening and
how long it will take. Same behaviour in the app and the Termux client.

- **Fixed: a message typed while encryption was starting was lost.** Both
  clients said "queued -- will send once OTR is ready", but the engine's
  queue was cleared, not sent, when the handshake completed. Lines now wait
  in the client's own outbox and are sent, in order, the moment the session
  is up; the app then marks them sent and encrypted.
- **No plaintext to an OTRv4+ contact, ever.** While the contact's app is
  still being checked, or they are offline, what you type waits (nothing
  goes on the wire). Once they are online: OTRv4+ if their app supports
  it, otherwise the waiting lines go in the clear and are labelled
  unencrypted. Termux: \`/msg\` refuses to send plaintext to an OTRv4+
  contact.
- **OTRv4+ starts by itself when a contact comes online**, so a
  conversation is usually encrypted before anyone types. Only one side
  starts it (the lower address), so two handshakes do not collide.
- **Group invites start OTRv4+ themselves.** Inviting someone with no
  session yet starts one; the invitation goes as soon as it is up. No more
  \`/otr\` first (app and \`/group invite\` on Termux).
- **How long is left.** The handshake card shows "20 s so far, about 40 s
  left", from how long your past handshakes took (per contact, then
  overall; 75 s before any), and how many messages are waiting. Termux
  prints the same estimate and the time each handshake took. The
  not-encrypted lines now say plainly that messages wait rather than leak.

## Android 0.7.0-experimental.rc.29 — 2026-10-04 — secure groups: no more stall when members are added (core 0.13.0)

Found on the phones: Alice added B and C, both Termux clients waited for
ever for their Welcome, Alice's messages said "not sent", and the app
reconnected.

- **The cause: a deadlock.** Room messages are handled on the XMPP event
  loop's own thread. When Alice's add-member commit came back from the
  room, the app sent each Welcome from that thread and then waited for the
  loop to send it -- which it could not, being the thread that was
  waiting. Each Welcome failed after 30 s, and the stalled loop missed
  keepalives, so the connection dropped. A send from the loop thread is now
  queued on the loop instead of waited for. (The same applied to a commit
  posted when a KeyPackage arrived, and to group fragments re-sent after a
  bounce.)
- **A Welcome is now kept until the invitee confirms it** (a new JOINED
  signal over OTRv4+). It is sent again on every reconnect and every few
  minutes, for up to 24 hours, and survives a restart. A Welcome that
  arrives twice is acknowledged, not shown as refused. An older client
  that sends no JOINED just receives it a few more times.

A group whose Welcomes were lost before this version cannot be repaired:
create a new one.

## Android 0.7.0-experimental.rc.28 — 2026-10-03 — group voice calls (M5), core and Termux (core 0.13.0)

**Termux: run \`build.sh\` again** (core 0.13.0).

- **Group voice calls in secure groups** (docs/MLS_SECURITY_HARDENING.md §5).
  Keys come from the group's MLS exporter -- hybrid X448+ML-KEM-1024 since
  rc.27 -- per epoch and per sender, and never leave Rust
  (\`RustGroupVoice\`): AES-256-GCM, nonce epoch||counter, a ratchet every
  500 frames, a replay window per sender. Every commit moves the call to new
  keys, and whoever started the call forces one every 120 s.
- **Only SMP-verified members are in a call.** Ring/join/leave travel as MLS
  messages (never shown as chat) and carry each member's I2P datagram
  destination; an unverified member's join is refused and reported, and
  they neither receive nor are heard.
- **Termux**: \`/group call <room>\`, \`/group answer <room>\`,
  \`/group hangup\`, \`/group calls\`. One SAM datagram session per call,
  full mesh, up to 5 people; Opus padded to one frame size as in 1:1
  calls, mixed per sender.
- **Not yet**: the Android call screen for group calls; and no group call
  has been made on real phones over I2P yet.

## Android 0.7.0-experimental.rc.27 — 2026-10-03 — hybrid post-quantum MLS; adaptive group speed; MLS hardening M2-M4 (core 0.12.0)

**Termux: run \`build.sh\` again** -- the core changed (0.12.0). Existing
groups carry on: the sealed state from rc.26 and earlier is migrated on the
first start (its one signing key becomes each group's key until that
group's next rekey).

- **M4: secure groups are hybrid post-quantum.** Every new group uses
  MLS_256_X448MLKEM1024_AES256GCM_SHA384_ED448MLDSA87 (private code point
  0xF0A1): HPKE over **X448 + ML-KEM-1024** joined by a binding SHA3-256
  combiner (both ciphertexts and both public keys enter the secret), and a
  composite **Ed448 + ML-DSA-87** signature that only verifies if both
  halves do; AES-256-GCM and SHA-384 as before. Breaking either half alone
  breaks nothing. OpenMLS's closed suite list is patched in a vendored
  `openmls_traits` (decision C1; every change in
  `Rust/vendor/VENDORED.md`); the crypto is the project's own, on the
  primitives the core already uses. Groups made before rc.27 (PQ-only)
  keep working but take no new members -- create a new group to add
  people; Termux \`/group members\` shows which suite a group uses. Sizes
  grow by 2-3 % (a self-update in a 4-member group is 22.3 KB).
- **Adaptive room speed.** Group pieces go out fast (10 at once, then 4 a
  second) instead of always at the stock-Prosody pace. Each piece is held
  until the room echoes it back. When the server bounces one
  (mod_muc_limits), that room slows to the old pace for 5 minutes (doubling
  per further bounce, at most an hour) and everything not yet echoed goes
  again; a piece not echoed within 20 s goes again too, at most 3 times.
  Repeats are harmless (MLS drops a replay and a stale commit). The Termux
  client says it once a minute, not per piece.
- **M2: one MLS signing key per group, replaced at every rekey**
  (docs/MLS_SECURITY_HARDENING.md §1, decision D1 "rotate only"). A member can no
  longer be linked across groups by key, and each key signs only until the
  next rekey; the old private key is dropped. The rotation is signed with
  the old key, so a member verified over SMP **stays verified** across it;
  a new leaf under an old name (removed, then someone added as them) is
  not. The core now reports who made each commit.
- **The inviter's fingerprint now travels with the Welcome** as well as the
  invite (both over the same OTRv4+ session), so a rekey between the two no
  longer fails the join. An older inviter that sends none is checked
  against the invite as before.
- **M3: members away for 72 hours are removed** (decision U1,
  \`OTRV4PLUS_MLS_IDLE_REMOVE_HOURS\`, 0 = off). Every online member now
  rekeys at least every 30 minutes even when silent (that is also how the
  others know it is there); a member whose key nobody has seen refreshed
  for 72 h is removed by the next member that notices, and is told to be
  re-invited. Nothing is judged in the first 10 minutes after a
  (re)connect, while missed commits arrive.
- **Group bookkeeping survives a restart**: who was verified over SMP,
  invitations in flight, a commit of ours still waiting for the room, and
  key-refresh times are sealed inside the MLS state (AES-256-GCM, bound to
  the account). Previously a restart forgot them.
- A KeyPackage that arrives while one of our commits is out is added once
  it lands, instead of being refused.

## Android 0.7.0-experimental.rc.26 — 2026-10-03 — MLS hardening, step M1 (core 0.11.0)

The owner's MLS + audio hardening specification is audited, point by point,
in **docs/MLS_SECURITY_HARDENING.md**, with what is met, what is not, the
library flags that need a decision, and the commit plan (M1-M5).

- **Automatic MLS rekey every 50 messages or 30 minutes** (was 100 / 24 h),
  per the specification. Set by `OTRV4PLUS_MLS_REKEY_MESSAGES` and
  `OTRV4PLUS_MLS_REKEY_SECONDS`, which are clamped and fall back to the
  defaults. A self-update in a 4-member group is about 22 KB (8 room
  fragments).
- Flags raised in the document: **D1**, RFC 9420 signs every message, so
  MLS cannot be fully deniable (plan: per-group, rotated leaf keys);
  **C1**, OpenMLS cannot express an X448+ML-KEM-1024 / Ed448+ML-DSA-87
  suite without being patched; **U1**, removing idle members after 24 h
  would remove every phone that is off overnight.

## Android 0.7.0-experimental.rc.25 — 2026-10-03 — Profile screen, no overlapping buttons, automatic MLS rekey (core 0.11.0)

*Device test: MLS works from the app to Termux. Alice created `mls`, B
(Termux) accepted, joined at epoch 1 and read Alice's messages. The "+"
button sat on top of Wipe & Exit.*

- **No overlapping buttons.** The footer (Rooms, Profile, Debug, About,
  Theme, Wipe & Exit) is now the screen's bottom bar, which Material places
  below the floating "+". Before, the footer was part of the content and
  the "+" covered it. The buttons scroll sideways on a narrow phone instead
  of squashing.
- **Profile screen** ("Profile" on the main list): your picture (chosen,
  scaled to 96×96 and re-encoded as PNG, as in rc.24) and your full XMPP
  profile (vcard-temp, XEP-0054, which Prosody's `vcard` module serves).
  Fields: full name, first and last name, nickname, birthday, e-mail, phone,
  web site, organisation, job title, role, town, region, country, about me.
  "Profile" in a conversation shows that contact's profile, read-only.
  - Every field is defined once in `android_bridge/profile.py`. Each is
    length-capped. Control and formatting characters are stripped, including
    bidi overrides (so "gpj.exe" cannot pose as "exe.jpg"), and text is
    NFC-normalised. Shaped fields are checked: birthday YYYY-MM-DD, phone
    digits, e-mail, and web addresses http(s) only, shown as text, never as a
    link. Anything else in a received vCard (PHOTO, KEY, extensions) is
    ignored. This applies to what we publish and to what we show.
  - The screen says that a vcard-temp profile is readable by every user of
    the server and is not encrypted.
- **Automatic MLS rekey** (post-compromise security): after 100 messages
  we sent, or 24 h since our last commit, our client self-updates its
  group key. It never does so while one of our commits is pending. Every
  member moves to the new epoch and keeps reading (interop tests: app
  sends, Termux reads across the rekey). `/group rekey` still works by
  hand.

## Android 0.7.0-experimental.rc.24 — 2026-10-03 — secure groups recover by themselves; safe avatars (core 0.11.0)

### Secure groups (MLS): no more stuck groups
- **A commit that never comes back is sent again.** Our own commit (adding
  or removing a member, or a rekey) is kept until the room echoes it.
  It is posted again when the server bounces a room message, when we rejoin
  the room after a reconnect, and when a send is refused because the commit
  is pending (`commit_resent` group event), at most 3 times. Before, one
  bounced commit left the group pending forever: every send refused and the
  new member never got a Welcome. Interop tests cover each trigger with a
  server that drops the commit.
- **Room fragments are paced** under Prosody `mod_muc_limits`' default
  rate: a burst of 3, then one every 2.2 s, in order, per room
  (`RoomPacer`). An add-member commit is about 11 fragments, so it takes
  about 20 s on a stock server instead of mostly bouncing. Termux sends
  the paced fragments on its event loop (slixmpp is not thread-safe).
- **A bounced room message reaches the group code** on both clients. The
  app records it (`rooms/message_rejected`) and shows `room_message_rejected`.
  Termux prints one explanation naming `muc_limits` instead of a raw
  delivery error.

### Avatars (XEP-0084), without trusting the image
- Contacts' pictures appear on the conversation list. **No Android image
  decoder ever reads a peer's file.** `android_bridge/avatar.py` accepts PNG
  only (the format XEP-0084 requires everyone to support), at most 64 KB
  and 256×256, 8-bit and not interlaced. It checks the SHA-1 against the
  published id, every chunk length and CRC, and refuses unknown critical
  chunks and anything after `IEND`. It decompresses only up to the exact
  size the header implies, so a 50 MB decompression bomb stops at a few
  KB. Decoding is pure Python, off the network thread. Only raw RGBA
  reaches the app, which builds the bitmap from those numbers.
  `test_avatar_safety.py` covers hostile images and fuzzes 400 random
  mutations, plus the fetch and publish wiring.
- **Your own picture** ("Picture" on the main list) is decoded small,
  centre-cropped, scaled to 96×96 and re-encoded as a plain PNG, so no
  EXIF, location or trailing data from the original is published. The
  bridge then checks it with the same decoder before publishing.
  Avatars are held in memory only, so Wipe & Exit and signing out leave
  none behind.
- Termux does not show avatars (it is a terminal).

## Android 0.7.0-experimental.rc.23 — 2026-10-03 — secure groups fit a stock Prosody room (core 0.11.0)

*Device test: Alice (app) created `mls2`, invited B (Termux). B accepted and
got no Welcome; Alice's sends said "message not sent"; B's `/group say` said
`not_a_group`.*

**Cause, measured.** Every MLS frame is posted to the room in fragments,
and each fragment was 6021 characters. Prosody's `mod_muc_limits` (enabled
on the test server's `conference` component) refuses room messages over
`muc_max_char_count`, 5664 characters by default. Post-quantum signatures
make every MLS frame larger than that: "hi" is 6311 characters on the wire,
and a commit adding a member is 40,439. So every fragment bounced. Alice's
commit never came back from the room, her group held it pending (refusing
every send), and the Welcome, sent only when the commit lands, never left.
A new interop test (the app creates, Termux joins, over a simulated server
with Prosody's limit) reproduces the failure with the old size.

- **Room fragments are 4000 characters** (`otrv4plus_fragment.ROOM_FRAGMENT`),
  under the default limit with the header. This applies to both clients,
  through the shared `SecureGroups`. One-to-one chat is unchanged, and the
  receiver takes any piece size.
- **A message the server bounces is in the diagnostic report**
  (`rooms/message_rejected`, condition only). It was ignored before.
- **Still a server matter:** `mod_muc_limits` also rate-limits (about 0.5
  messages per second, with a small burst). A commit is about 11 fragments,
  so for MLS rooms remove `muc_limits` from the conference component or
  raise its rate.

## Android 0.7.0-experimental.rc.22 — 2026-10-02 — secure groups survive a reconnect and a capitalised invite; no plaintext into a group room (core 0.11.0)

*Four-account MLS test: Alice (app) invited B (Termux). B accepted and waited
for the Welcome indefinitely. B then tried `/msg mls@conference… hello`,
which went to the room address unencrypted (the server refused it).*

- **The invitee's address is folded to bare lower case when the invite is
  stored.** B's answer (its KeyPackage) is matched on the sender as the app
  reports it, `b@…`. An invite typed as `B@…`, which a phone keyboard does by
  default, never matched, so the answer was dropped as uninvited and B
  never got a Welcome. A test reproduces the hang without the fix. The
  invite field now uses an email keyboard, with no auto-capital.
- **The app rejoins every secure group's room after each (re)connect**, as
  the Termux client always has. Only the Welcome room was rejoined, so
  after a reconnect the group's room dropped everything: Alice's sends
  failed ("message not sent"), and her commit adding B never came back from
  the room. MLS kept that commit pending, which refuses every later send,
  and B got no Welcome. Rejoining replays the room's recent history, which
  applies a commit that landed while the app was away
  (`groups/rooms_rejoined` in the report).
- **Termux `/msg` refuses a secure-group room** and points at `/group say`.
  `/msg` sends plaintext to one address, which is never right for a room
  whose text must be MLS.

## Android 0.7.0-experimental.rc.21 — 2026-10-02 — a new encrypted session is listed; Termux commands survive a paste (core 0.11.0)

*Four-account MLS test: Termux B ran `/otr alice@otrv4plus.i2p` so Alice
(app) could invite B to the secure group. B showed ENCRYPTED; Alice's app
showed nothing.*

- **Anyone who opens an encrypted OTRv4+ session with the app is listed in
  the conversations at once**, contact or not, with or without a message.
  The session was recorded but only rows with a contact, a message or a
  saved entry were listed, so the person was invisible and there was no
  conversation to invite them from.
- **Termux: a pasted command is still a command.** Zero-width characters,
  a byte-order mark and non-breaking spaces from a chat window are removed
  from typed lines. A line starting with `/` that is not a command now
  prints `unknown command` instead of being sent as a chat message.

## Android 0.7.0-experimental.rc.20 — 2026-10-02 — the Welcome room is created on otrv4plus.i2p; Termux signs in the same way (core 0.11.0)

*First successful sign-in to the new server (rc.19, after its TLS
certificate was restored). Owner: "we should be auto creating the welcome
room like the old app had", and Termux must work the same for a four-account
MLS test.*

- **The OTRv4Plus Welcome room is created automatically on `otrv4plus.i2p`.**
  The first account to sign in creates it, with the same settings as the
  button: public, persistent, addresses visible. Later accounts find it by
  name and join. If another client created it a moment earlier, the app
  does not create a second one. On any other server the app still asks
  before creating, because the room shows every occupant's address.
- **Termux signs in as `<user>@otrv4plus.i2p` when given the b32**
  (`otrv4plus_address.canonical_jid`, now shared with the Android profile).
  `--jid you@otrv4plus.i2p` alone already reaches the server at its shipped
  b32, with no `--server` needed.

## Android 0.7.0-experimental.rc.19 — 2026-10-02 — a failed TLS handshake over I2P says why (core 0.11.0)

*Device report on rc.18: STARTTLS offered and accepted, client sent 701 bytes
(132 stream header + 52 `<starttls/>` + a 517-byte ClientHello, measured
against the same code here), received 670, then `server_closed_connection`.
The client sent no alert, so it never got a certificate to judge: the
server ended the handshake before sending one.*

- **The TLS failure reason is recorded and shown** (`connection/tls_failed`,
  OpenSSL's reason, e.g. `SSLV3_ALERT_HANDSHAKE_FAILURE`). Each reason has a
  plain explanation. A handshake refused by the server points at its
  certificate/key setup (`prosodyctl check certs`, a key readable by the
  prosody user). The message says plainly that certificates are not checked
  over I2P. slixmpp reports every TLS failure as `ssl_invalid_chain` and
  logs "Invalid certificate trust chain", which was misleading here.
- **The vague "closed before sign-in" waits 0.5 s** for that reason to
  arrive: slixmpp signals `disconnected` before the TLS error, so the
  precise cause was being replaced by the generic one.

## Android 0.7.0-experimental.rc.18 — 2026-10-02 — an account on the server's b32 signs in as otrv4plus.i2p (core 0.11.0)

*Device report on rc.16: the client sent 179 bytes, exactly the stream header
addressed `to='<b32>.b32.i2p'` (for `otrv4plus.i2p` it is 132 bytes). The
server hosts `otrv4plus.i2p` and refused the domain.*

- **A JID on the project server's b32 becomes a JID on its name.** Choosing
  "Custom" and typing the b32 (the only way to reach the server before
  rc.15) made the account `alice@<b32>.b32.i2p`, and the app remembers it.
  The server was greeted under a domain it does not serve. The profile now
  maps `<user>@nquyx…ika.b32.i2p` to `<user>@otrv4plus.i2p` wherever it is
  built, so new and remembered accounts both sign in. The connection still
  goes to the b32. Other addresses are untouched.

## Android 0.7.0-experimental.rc.17 — 2026-10-02 — the server's refusal reaches the screen over I2P (core 0.11.0)

*Device report on rc.16 (Xiaomi, Android 15): the tunnel to otrv4plus.i2p
opened, the server answered in XMPP (`first=xml`, 492 bytes), and the client
closed the stream 2 s later. No reason was recorded, and the attempt waited
for the 300 s timeout.*

- **A stream error from the server fails the connect at once, with its
  meaning.** Over I2P and Tor a server's stream error was dropped: slixmpp
  closed the stream, nothing ended the wait, and the reason was lost. This
  was handled on clearnet only. `host-unknown` now reads "the server does
  not host <domain>, the domain in your address", with the Prosody
  `VirtualHost` fix. Other RFC 6120 conditions are named. The condition is
  recorded as `connection/stream_error`; the server's free text is not.
- **A stream that closes before sign-in says where it stopped**
  (`server_closed_connection`, with the last step) instead of waiting for
  the timeout.
- Sign-in rules are unchanged: SCRAM only over I2P/Tor, and only inside the
  server's TLS. A server offering no STARTTLS still fails with
  `no_safe_auth_mechanism`, which now arrives at once as well.

## Android 0.7.0-experimental.rc.16 — 2026-10-02 — the report says why the I2P stream ended (core 0.11.0)

*Device report on rc.14 (Xiaomi, Android 15): the tunnel to otrv4plus.i2p
opened, no stream features arrived, and the stream closed about 10 s later.*

- **`connection/i2p_stream_ended`** records which side ended the I2P stream
  (`server` or `client`), the bytes sent and received, and the kind of the
  server's first byte (`xml`, `tls`, `other`, `none`). It never records
  content. When the result points at server setup, a `meaning` field says
  what to check:
  - nothing received: the server's I2P tunnel reaches nothing that answers
    (needs `type = server`, `127.0.0.1:5222`, and the XMPP server running);
  - TLS first: the tunnel points at the direct-TLS port 5223;
  - anything else: the wrong tunnel type or port.
  The Termux client prints the same line.

## Android 0.7.0-experimental.rc.15 — 2026-10-02 — otrv4plus.i2p always goes to its own address (core 0.11.0)

- **The server list's `otrv4plus.i2p` is dialled at
  `nquyxk5atgvp5yn3d4czvtb4qavysbxwjormmewhoyrdux5i4ika.b32.i2p`**, and the
  router's address book is no longer asked what the name means. Before, the
  router was asked first, and an address book that mapped the name to
  another destination was followed. The destination must hash to that b32.
  A pin left over from an earlier address-book answer no longer blocks it.
  Termux does the same, and its alias file no longer overrides the name.
  The address now lives in `otrv4plus_address.SHIPPED_SERVERS`, shared by
  both clients; `SERVER_NAME_FALLBACKS` is gone.
- **The server's own TLS certificate (self-signed) is accepted over I2P**,
  as before: no prompt and no CA check. The `.b32.i2p` address already
  authenticates the server, and sign-in stays SCRAM-only, so the password
  itself is never sent.

## Android 0.7.0-experimental.rc.14 — 2026-10-02 — a timed-out connect no longer leaves a session in the router (core 0.11.0)

*Device reports on rc.11-rc.13 (Xiaomi, Android 15): connects that ran out
the 300 s wait, then a router the app could no longer reach.*

- **A connect that times out closes its I2P session.** The wait cancelled
  the connect but not the thread doing the SAM work. That thread had
  already created a session (a temporary I2P identity with its own tunnels)
  and stayed blocked waiting for the server. The session stayed open in
  i2pd for as long as the app ran, and every retry added another, all
  competing for the same phone router. The session is now closed when the
  wait expires, and the blocked thread is woken and ends. The Termux client
  shares this code and gets the same fix.

## Android 0.7.0-experimental.rc.13 — 2026-10-02 — the router check is in the diagnostic report (core 0.11.0)

*Device report on rc.12 (Xiaomi, Android 15): "i2pd is not reachable" while
the i2pd app said it was running, and the report said "(no events recorded)".*

- **The router check is recorded**: each check, from the screen or from
  Connect, adds a `router/probe` event with its code (`ok`, `refused`,
  `timeout`, `not_sam`, `unreachable`) and the SAM version. The local host
  and port are not recorded.
- **"Not reachable" names the usual Android cause**: a router app that
  Android has stopped or frozen in the background still shows as running.
  The `refused` and `timeout` messages now say to open the router app and
  set its battery use to Unrestricted.

## Android 0.7.0-experimental.rc.12 — 2026-10-02 — a connect that times out says where it stopped (core 0.11.0)

*Device report on rc.11 (Xiaomi, Android 15): "did not finish within 300s",
with 57568 events dropped and none of them about the connection.*

- **The timeout names the last step reached and what it means**: the I2P
  tunnel to the server was never built (server tunnel down, or a router
  still integrating); the tunnel opened but the XMPP server never answered
  (XMPP service down, or not its port-5222 tunnel); the server answered but
  TLS or sign-in did not finish; and so on.
- **Every step of an I2P/Tor connect is in the diagnostic report**:
  opening the SAM stream, the shipped address being used for
  `otrv4plus.i2p`, the stream established, the tunnel open, the server's
  stream features, TLS, signed in. No destination is recorded. The screen
  shows "Connecting to the server" once the tunnel is open.
- **Roster polling no longer floods the report.** The screen reads the
  roster about twice a second and each read was recorded, filling the
  4000-entry ring within minutes; it is recorded only when it changes.

## Android 0.7.0-experimental.rc.11 — 2026-10-01 — the otrv4plus.i2p fallback works with i2pd (core 0.11.0)

*Device report on rc.10 (Xiaomi, Android 15): sign-in stopped at
`i2p_name_not_found ... (INVALID_KEY)`.*

- **Fixed: the shipped address for `otrv4plus.i2p` was never used with
  i2pd.** A router answers NAMING LOOKUP for a name its address book lacks
  with KEY_NOT_FOUND (Java I2P) or INVALID_KEY (i2pd); rc.10 fell back only
  on the first. Both now mean "unknown name" for a well-formed short name (it
  is validated before it is sent), for the shipped fallback and for the
  Termux alias file alike. Any other naming result still gets no fallback.

## Android 0.7.0-experimental.rc.10 — 2026-10-01 — default server is now otrv4plus.i2p (core 0.11.0)

- **The app and the terminal clients point at `otrv4plus.i2p`**, which
  replaces `xmpp-elite.i2p`. The sign-in screen's Server dropdown shows the
  new name, and a bare username becomes `name@otrv4plus.i2p`. It is a name,
  resolved by the phone's I2P router each time (SAM NAMING LOOKUP), and its
  destination is pinned on first contact (X1).
- **Works before the name is in any address book.** When the router answers
  KEY_NOT_FOUND for `otrv4plus.i2p`, the app and the terminal clients dial
  the server's c2s address shipped with this version,
  `nquyxk5atgvp5yn3d4czvtb4qavysbxwjormmewhoyrdux5i4ika.b32.i2p`. The
  router is always asked first: once it knows the name, its answer is used,
  and a router that maps the name to a different destination than the pinned
  one is refused (X1). On Termux a hand-written `~/.otrv4plus/i2p_hosts`
  line for the name still takes precedence. No other name has a fallback.
- An account is per server: anyone signed in on `xmpp-elite.i2p` signs in
  (or registers) again on `otrv4plus.i2p`. Saved accounts on the old server
  are not changed or deleted.
- The Termux build script (`Rust/build.sh`) now removes older otrv4_core
  copies before installing, reports progress, stalls and kills on a phone,
  and logs every run (entries under rc.9 below).

## Android 0.7.0-experimental.rc.9 — 2026-09-29 — Termux joins the same secure groups (core 0.11.0)

- **No change to the app's behaviour or wire format.** The APK now also
  carries `otrv4plus_groups.py`, the terminal client's secure-groups adapter,
  because the shipped `otrv4plus_xmpp.py` imports it; the app never uses it.
- **Termux XMPP client: MLS secure groups** with the same Rust/OpenMLS core,
  the same `?OTRv4MLS1:` room format and the same OTRv4+ setup as the app, so
  Termux A, Termux B and Android C can share one group. `/group create |
  invite | accept | say | members | remove | rekey | leave`, and `/wipe`.
  `/quit` keeps the sealed group state; `/wipe` destroys it. Build the Termux
  core with `--features mls` (Rust/build.sh does). Not yet tested on devices:
  `docs/PHYSICAL_TEST_PLAN.md` §7a.
- Recorded: a tampered copy of a group message that arrives before the
  genuine one makes the genuine one undecryptable (fail closed; OpenMLS
  spends the key). See docs/MLS_FEASIBILITY.md.
- **Termux build: `cd Rust && bash build.sh` is now all it takes.** It creates
  and uses the project's own `.venv`, installs the pinned maturin 1.13.3
  there, runs the Rust tests and clippy (-D warnings), installs the MLS build
  into `.venv` and proves the import comes from there. Run the clients with
  `.venv/bin/python`. Fixes the Termux import failure `cannot locate symbol
  "_Py_NoneStruct"`: maturin 1.14+ makes PyO3 0.29 link `libpython3.so` for
  abi3 builds on Android. PyO3 stays at 0.29 (0.28.x is affected by
  RUSTSEC-2026-0176).
- **Termux: the maturin compile no longer dies with `Text file busy (os
  error 26)`.** Android forbids hard links in app data, so cargo copies each
  build script into place, and a parallel job forked mid-copy keeps it open
  for writing when cargo executes it (ETXTBSY). `build.sh` now compiles
  maturin once with `CARGO_BUILD_JOBS=1`, in a temp/target directory it owns
  and empties before each attempt (at most 3, only for that error), checks and
  caches the wheel in `~/.cache/otrv4plus/maturin-1.13.3/`, and installs it
  from there on later runs. Prerequisites (rustc versions, a C compiler,
  venv) are checked before anything is built; the project's own cargo
  commands retry that one error serially too.
- **Termux build: every run explains itself.** Full log in
  `~/.cache/otrv4plus/logs/` (`latest.log`), with device and toolchain; a
  heartbeat during long steps (time, crates compiled, whether the compiler is
  using CPU) that says plainly when nothing is happening; `BUILD OK` or
  `BUILD FAILED` with the cause and a diagnostics block. A build Android
  killed is reported by the next run, which resumes (the maturin target is
  kept; its last retry starts clean). Killed compilers and memory exhaustion
  are retried with one job at a time; a full disk is named, and free space is
  checked first. A wake lock is held, parallel jobs are capped at 4 on a
  phone, a second concurrent build is refused, and the Android API level for
  the wheel comes from Python itself. The final step also checks every core
  function the clients call and runs an MLS round trip on the device.
- **Termux build, from the first phone run (Xiaomi, Android 15, BUILD OK):**
  the progress line read "compiler CPU 0s (0 processes)" while rustc was
  linking -- awk, handed every /proc/*/stat at once, stops at the first
  process that has exited and skips the rest. Each file is now read on its
  own; if activity cannot be seen at all it says so instead of reporting 0,
  and never calls that a stall.
- **One core per phone.** Before installing, the build removes older
  otrv4_core copies from the system Python and its user site (pip-installed
  ones with pip; a module copied into site-packages by hand is deleted), as
  well as the old copy in .venv and the repository root -- `python
  otrv4plus_xmpp.py` would otherwise load an old core without secure groups.
  Anything it may not remove (outside a site-packages directory) is named
  with the command to delete it. An unexpected stop now names the command
  that failed.
- **Zero compiler and clippy warnings.** Deprecated `GenericArray` calls
  replaced with the equivalent trait conversions (same length checks, no
  copies); clippy findings fixed rather than allowed. The off-by-default
  `legacy-dake-keys` feature compiles again on PyO3 0.29.

## Android 0.7.0-experimental.rc.8 — 2026-09-28 — room occupant counts; security status stated (core 0.11.0)

*Handset report on rc.7: account creation and login on yax.im work.*

- **Rooms list shows how many people are in each room**, from the server's
  own count (XEP-0045 `muc#roominfo_occupants`, one bounded disco#info per
  room, at most 100, 8 at a time). Occupied rooms are listed first. A room
  whose server gives no count shows none -- never a guessed "0 users".
- **README and SECURITY.md** now describe the security work actually done
  (tests, fuzzing, known-answer and cross-implementation checks, audits,
  physical tests) and state plainly that there has been no paid independent
  audit.

## Android 0.7.0-experimental.rc.7 — 2026-09-28 — Wipe & Exit ends with the system's own "Clear storage" (core 0.11.0)

- Handset on rc.5: after Wipe & Exit, Settings showed 8.19 kB user data and
  119 kB cache. The app's sweep deletes everything it owns, but while the
  process is alive the renderer and ART keep writing (a GPU shader cache in
  code_cache, directory entries). The last step is now
  `ActivityManager.clearApplicationUserData()`: the system kills the app and
  clears its whole data directory, cache, code_cache and Keystore entries --
  what Settings' "Clear storage" does. Killing the process remains the
  fallback. Includes everything in rc.6. Not yet run on a handset.

## Android 0.7.0-experimental.rc.6 — 2026-09-28 — clearnet registration: SRV, every address, and a named stage (core 0.11.0)

*Handset report on rc.5: registering on 07f.de and on yax.im (no CAPTCHA)
both ended `clearnet_endpoint srv=true -> registration failed code=network`.
Reproduced against a real STARTTLS server; not yet re-run on a handset —
`docs/PHYSICAL_TEST_PLAN.md` §0.*

**Root cause (two faults, both client-side)**

- **No SRV lookup.** slixmpp looks up `_xmpp-client._tcp.<domain>` only
  through aiodns, which the APK does not ship, so it dialled `<domain>:5222`.
  yax.im's SRV record points at `xmpp.yax.im`, a different machine; 07f.de's
  points at `xmpp.07f.de`. The app now asks the SRV question itself
  (`android_bridge/dns_srv.py`, the phone's own DNS servers via Kotlin),
  with RFC 2782 ordering and a fallback to `<domain>:5222` only when there
  is no record.
- **The first failed address ended the attempt.** slixmpp tries each
  address and reports each failure; the transport treated the first as
  final. Both domains publish AAAA records, so a phone without working IPv6
  never tried IPv4. Now every address is tried (IPv4 first), for login too.

**Reporting**

- `code=network` / "Could not reach the server" is replaced by the stage:
  `dns_failure`, `tcp_failure` (with the OS reason, e.g. ECONNREFUSED),
  `tls_failure`, `certificate_failure`, `tls_required`,
  `xmpp_stream_failure`, `server_closed_connection`,
  `registration_captcha_required`, `registration_fields_required`,
  `registration_protocol_error`, and the server's own refusals (`conflict`,
  `not_allowed`, ...). The trace records the SRV result, targets, address
  counts, and each stage reached. No password, stanza or key.
- A CAPTCHA or extra required field is detected from the registration form
  BEFORE the password is sent; the password is then not sent.
- **Test server** on the connect screen: DNS, TCP, verified TLS, the XMPP
  stream and registration discovery, then stop — no sign-in, no account, no
  password.

Certificate verification is unchanged (required, hostname checked against
the JID's domain). I2P and Tor paths are unchanged.

## Android 0.7.0-experimental.rc.5 — 2026-09-28 — clearnet servers work; no password to a substituted I2P server (core 0.11.0)

*Not tested on a handset. `docs/PHYSICAL_TEST_PLAN.md` §0 is the first thing to
run. Also carries everything committed on the branch since rc.4 (Wipe &
Exit completion, SMP and reconnect recovery, MLS stages, file transfer).*

**Transport chosen from the server name** (`docs/TRANSPORT_POLICY.md` §8.2)

- `07f.de` failed with `checking_router` in 3 ms: every server was treated as
  an I2P server. The route now comes from the name alone, in one place
  (`android_bridge/route.py`): `.b32.i2p`/`.i2p` over SAM, `.onion` over Tor
  (Orbot), anything else over clearnet DNS/TCP/STARTTLS with a CA-verified
  certificate. Clearnet never probes for a router or Tor.
- No fallback between routes. A clearnet server that offers no TLS gets no
  password (`tls_required`).

**X1 resolved on Android** (`docs/SECURITY_ISSUES.md` X1)

- The I2P destination a server name resolves to is pinned on first use. A
  different one is refused before any stream opens, and a security warning
  shows both addresses. Trusting the new one takes two presses and does not
  connect on its own. No background retry.
- SCRAM only wherever certificate checks are off (I2P, onion). A server
  offering only PLAIN gets nothing.
- Residuals are stated in `docs/SECURITY_ISSUES.md`: first contact is TOFU, and
  SCRAM against an impostor allows offline guessing of weak passwords.

## Android 0.7.0-experimental.rc.4 — 2026-09-24 — automatic OTRv4+ only where OTRv4Plus is, one People list, files you can see (core 0.11.0)

*Supersedes rc.3; the release page now keeps only the newest APK. None of
this has run on a handset yet. The new checklist steps are §18–§21 of
`docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md`.*

**Automatic OTRv4+, gated on real capability** (`docs/OTRV4PLUS_CAPABILITY.md`)

- Both clients advertise `https://github.com/muc111/OTRv4Plus#otrv4plus-1`
  in XEP-0030 and XEP-0115. Capability is learned per resource from
  disco#info, the caps hash, or an OTRv4+ frame that resource sent.
- OTRv4+ frames go only to a capable full JID. The transport refuses
  otherwise. It never sends to the bare JID and never runs a DAKE to probe.
- The open conversation secures itself when the peer is capable. When it is
  not: "OTRv4Plus unavailable", no traffic and no downgrade.
- Capability is not trust: SMP still gates calls and files.

**People list** (`docs/PROSODY_USER_DISCOVERY.md`)

- Roster, subscription requests and the server's own online list are merged
  into one list: Accept / Online — Added / Online (Add) / Pending /
  Offline — Added.
- Server discovery uses XEP-0133 only when Prosody offers it, which is to
  admins only. Otherwise it says so.
- Nothing is guessed. There is no client-side pending expiry.

**Files**

- Named phases, with speed and an ETA from a rolling average ("Calculating
  ETA…", "ETA unavailable").
- Metadata dialog: Remove and send / Keep and send / Cancel.
- A verified received file can be opened in an in-app viewer (image, text,
  PDF, audio, video), with the type taken from its bytes. It never opens on
  its own. Handing it to another app is explicit and warns first.

**Also**

- Wipe & Exit at the foot of the conversation list.
- Dark purple theme by default, with Light and Follow system; WCAG AA
  contrast is checked in tests.
- Blank username on first launch.
- `docs/MLS_FEASIBILITY.md`: a study only; no MLS is implemented.

## Android 0.7.0-experimental.rc.3 — 2026-09-24 — the APK gets a voice codec (core 0.11.0)

*rc.2 was not fit for the call test, and it is superseded. Nothing else
changes; the handset checklist (§12–§17) still applies, and §14 is now worth
running.*

**Root cause of "Call unavailable — opuslib not installed".**

- The Android call bridge imports the Termux client (`otrv4plus_xmpp`) for
  its SAM helpers. That import also binds the Termux codec and availability
  hooks into the voice engine, and the bridge then asked those hooks.
- `otrv4plus_xmpp.voice_available()` begins with `import opuslib`, a Python
  wrapper over Termux's `libopus.so`. An APK has neither, and cannot load
  Android's private libopus.
- So the answer was always "not installed", and the remedy shown was a pip
  command.
- rc.1 asked the device question before the security one, which is why the
  message appeared before OTR.
- rc.2 asked it last, which only hid the message until SMP had passed.
- In both releases the APK contained **no Opus codec at all**. Every Android
  call would have failed at `_build_codec`. Inspecting the published rc.2 APK
  confirms it: no libopus, no opuslib, no codec in `otrv4_core`.

**The fix.**

- `otrv4_core` for the APK now carries upstream **libopus 1.5.2**
  (BSD-3-Clause), statically linked (feature `android-opus`). CMake builds it
  with the NDK toolchain in CI.
- It is exposed as `OpusEncoder` / `OpusDecoder` with opuslib's interface,
  so the voice pipeline is unchanged.
- The libopus FFI lives in a separate crate (`Rust/opus-codec`), so the
  crypto core keeps `#![forbid(unsafe_code)]`.
- `android_bridge.android_audio` binds that codec, pins **AAudio** (no
  PulseAudio fallback), and answers availability from those two alone.
- Termux is unchanged: `opuslib` plus Termux `libopus.so`, and AAudio or
  PulseAudio. The Termux build does not enable the feature.
- Voice cryptography, rekey and the I2P datagram transport are untouched.
- The APK inspector now fails any APK whose core lacks the codec or libopus,
  or that carries `opuslib`. It fails on the published rc.2 APK.

## Android 0.7.0-experimental.rc.2 — 2026-09-24 — what the rc.1 handset run found (core 0.11.0)

*The rc.1 handset run proved OTR and SMP on Android, the Termux client's
stored SMP state, and Termux file transfer with the hashes checked. It also
found UI gaps, and this release fixes them. It stays `-experimental`: the rc.2
checklist in `docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md` (§12–§17) has not been run
yet. The OTR wire format is unchanged. File transfer adds one control verb,
`RECEIVED`, which older peers ignore.*

**Wipe & Exit really wipes before anything slow.** Conversations came back
after a wipe for these reasons:

- The chat memory and vault steps ran *after* the engine teardown. That step
  closes calls, the XMPP stream and the I2P tunnel under network timeouts,
  which can take tens of seconds.
- For all of that window the app still showed everything if it was reopened.
- A process death in that window left the records on disk.

The order is now memory, vault and cache first, then the engine. The vault
is latched so a late write cannot land after it. A screen opened during a
wipe closes at once. A test reproduces the report and inspects the vault. If
you sign in to the same account again after a wipe, the *server's roster*
returns, but no history.

**Delete chat.** Long-press a conversation and confirm.

- One-to-one: the history is deleted from the vault and the index, and the
  row stays gone across restarts until the chat has something in it again.
- Rooms (XEP-0045 MUC): a local delete, with an optional "Delete and leave
  room". Delete **never** destroys a room.
- Server-side deletion is not supported, because no XEP lets a client delete
  a server archive, and the app says so. It reports whether the server
  advertises a message archive (disco#info) and never claims the server
  deleted anything. See `docs/ANDROID_CHAT_DELETION.md`.

**File transfer finishes on screen.**

- An "Incoming file" prompt shows the name and size, with Accept and
  Decline. Nothing is auto-accepted.
- Rows show a progress bar, bytes and a percentage.
- Every ending leaves a lasting line: "File received successfully — …",
  "File sent successfully — …" or "File transfer failed — …".
- The engine now reports structured states. The receiver confirms `RECEIVED`
  only after its integrity checks pass, so "sent" and "delivered" are
  different claims.
- A receiver that discards a file tells the sender.
- Cancel on a sending row works. It used to call decline, which did nothing.

**The call control follows the engine.** It was hidden for a verified peer:

- the screen read security only from the roster poll and dropped the
  engine's session events;
- a peer not on the roster was therefore "plaintext";
- plaintext hid the control without a word.

A single engine-computed gate (`call_gate`) now decides. It returns one
reason from a fixed set, and every closed state shows a disabled control
that says why. A stale "verified" is dropped when the session ends, is
replaced, or its key changes.

**Online users.** A live list built from XMPP presence. Online, OTR, SMP and
call-available stay four separate facts, and a tap opens the one
conversation for that person.

**Security marks.** A padlock for an OTR session, and a lock-with-key and
tick in the verified blue for an SMP-verified one, as the Termux client
shows. Plaintext and a changed key never carry a padlock.

## Android 0.7.0-experimental.rc.1 — 2026-09-24 — release candidate (core 0.11.0)

*The first release candidate: every repository-level gate is closed. It stays
`-experimental`, per docs/VERSIONING.md, because the handset checklist in
`docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md` has not been run. Wire format
unchanged; interoperates with 0.6.0 and with the Termux client.*

**Verification Cancel works.** The bridge's Cancel called an engine method
that did not exist -- only the unit tests' fake engine had it -- so cancelling
an SMP run raised on a device. The engine now aborts the Rust run, drops the
bound passphrase and tells the peer.

**At-rest secrets are Rust's (INV-08).** Rust core 0.11.0 adds `at_rest.rs`:
the terminal clients' SMP auto-respond store (`SmpSecretStore`, no getter,
legacy files migrated in Rust) and the Termux identity key (`FileDek`). The
unused Python key store and its `.device_seed` are gone; the Android engine
writes no file at all. The XMPP password is dropped when the transport closes.
argon2-cffi and its native chain (cffi, pycparser, libffi) leave the APK.

**Release build.** CI now builds, inspects and publishes the R8-minified,
log-stripped, non-debuggable release variant next to the debug build, with
the release APK's full content list and SHA-256s. It is signed with the
owner's release key when one is configured in the repository secrets, and
otherwise with the debug key, and the release notes say which.

**Dependencies and licences.** RustSec audit: 0 vulnerabilities; the five
"unmaintained" warnings (the PQClean-based ML-KEM/ML-DSA crates) are recorded
with reasons and a weekly `cargo audit --deny warnings` job catches anything
new. NOTICE now lists exactly what the APK bundles, with each package's own
licence text. Documentation is CC BY-SA 4.0 (`LICENSING.md`). The icon is
recorded as an AI-generated placeholder (`docs/ASSETS.md`).

**Tests.** Termux↔Termux and Android↔Termux runs (DAKE, fragmentation,
ratchet, SMP, abort, reconnect, changed key, call/file gate); I2P never falls
back to a direct connection in any failure mode; an APK inspector runs on
both variants.

## Android 0.6.0-experimental — 2026-09-24 — Rust owns the secrets; Wipe & Exit

*The Rust core's Python API changed; the wire format did not. Every DH
agreement, KEM encapsulation and signature computes the same bytes as before,
so a peer on 0.5.0 or on the Termux client interoperates unchanged. None of
this has run on a handset yet -- see `docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md`
steps 35-54.*

**Four session secrets stopped crossing into Python (INV-08).** The X448
shared secret of every DH ratchet step (`X448KeyHandle.dh` is gone; the
ratchet agrees from handles inside Rust), the brace rotation's ML-KEM
decapsulation key and shared secret (`MlKem1024Keypair`,
`brace_encapsulate`/`brace_decapsulate`), both voice shared secrets and the
voice decapsulation key (`RustVoiceAgreement`), and the ML-DSA-87 DAKE signing
key (`MlDsa87KeyHandle`). A Python-derived "extra symmetric key" built from
public inputs and read by nothing was removed.

**Answering a verification on Android remembered the passphrase.** The
bridge's `smp_respond` went through the terminal clients' auto-respond setter,
which wrote the SMP secret to `smp_secrets.json`, kept it in a Python dict for
the life of the process, and re-bound it into every later session -- so the
peer's NEXT challenge was answered without the dialog appearing. The bridge
now binds the answer into the Rust vault only (`bind_smp_secret`).

**Production audit: dead and duplicate crypto removed.** Voice's pure-Python
ML-KEM fallback (`kyber-py`) and its Python HKDF key derivations
(`derive_media_key`, `ratchet_key`) are gone; voice key material is derived
only in the Rust core. `MLKEM1024BraceKEM` is reduced to wire-size constants.
A v5 "legacy" data-message parser that fed the ratchet without the outer MAC
or instance-tag checks (and had stopped working) is removed. `.attic/` -- a
pre-Rust copy of the engine and two prebuilt `.so` files of unrecorded
provenance -- is deleted. File destruction is a one-pass random overwrite,
fsync and unlink, and its documentation no longer claims NIST SP 800-88
compliance or that wear-levelled blocks hold only ciphertext: on flash, the
old blocks hold the old data and no file-level call reaches them.

**The APK's Python dependencies are pinned.** Every third-party package the
APK installs (slixmpp, PySocks, argon2-cffi and their closure) now names the
exact version CI built and tested; before, each build took whatever the index
served that day. The Rust side was already locked by `Cargo.lock`.

**Wipe & Exit (INV-28).** Separate from Disconnect and Sign out. Destroys
every session secret in Rust explicitly -- not by garbage collection -- on
the transport's loop thread (where unsendable DAKE outputs live), deletes the
AndroidKeyStore vault key (cryptographic erasure of history, contacts and
credentials), overwrites and removes the engine's files and received files,
clears notifications and cache, and ends the process. Idempotent; nothing can
resurrect a session afterwards. `docs/ANDROID_WIPE_AND_EXIT.md` states exactly what
is and is not guaranteed.

**The Connect screen's "Sign out" only disconnected.** It is now labelled
Disconnect; Sign out (forget this account) is reachable at last.

**Rooms are group chat.** They opened as a one-to-one conversation with the
room's JID: sends were rejected by the server while shown as sent, and
nothing said in a room appeared. Room text is now plaintext group chat,
labelled so on every line, with the sender shown and a participant list;
OTR, SMP, calls and files are refused for rooms by the bridge.

**Security levels** are one model for list and screen: a word plus a
shape-distinct mark (`!`, `○`, `✓`, `⚠`), colour only as a supplement.

**Metadata**: WebP is scrubbed; HEIC and video remain "cannot check".
Pillow- and PyYAML-dependent checks fail rather than skip in CI.

## Android 0.5.0-experimental — 2026-09-23 — calls, files, and what they gave away

*Android only. No client `VERSION` bump: no engine, protocol or cryptographic
code changed. Everything below is wiring onto engines that already shipped,
plus the defects that wiring exposed. None of it has run on a handset --
`docs/ANDROID_CALL_AND_FILE_DEVICE_TEST.md` is the open list.*

**Calls.** `VoiceCallManager` and the AAudio backend were packaged and
unreachable. `android_bridge/voice.py` wires them, on a loop of its own so a
30-120 s tunnel build cannot stall the XMPP stream. The SMP gate is the
manager's; nothing restates it. RECORD_AUDIO is declared at last and asked for
at the point of use, including the permanent-denial case where Android stops
showing the dialog. An incoming call now raises an "Incoming call"
notification in the background (hidden on the lock screen, never naming the
caller); only an SMP-verified peer can reach the ringing state at all.

**Files.** Same shape: `android_bridge/files.py` wires `otrv4plus_filetransfer`
and reads the *voice* manager's verification predicate, as the terminal
client does -- one gate, one definition of verified. Picked with the system
document picker; no storage permission.

**Metadata.** New, and the only new logic: `android_bridge/metadata.py`
removes EXIF/XMP/IPTC/comments from JPEG and text/time chunks from PNG, keeps
the colour profile, and refuses to promise anything about formats it does not
understand. The user chooses; dismissing the question sends nothing.

**Three defects the wiring exposed.** Call, file and trade control messages
(`?OTRv4-CALL:`, `?OTRv4-FILE:`, `?OTRv4-TRADE:`) were all displayed in the
conversation as text from the contact -- measured through two real bridges.
Each is now routed or suppressed, and a test enumerates every control prefix
the project defines so a fourth cannot be added unrouted.

**CI.** `test_suite_integrity` rejected the maturin wheel CI installs, where
`otrv4_core` is a package re-exporting its compiled submodule; it now accepts
either layout and still fails a pure-Python stand-in.

**Earlier in the same sprint:** one contact, one key (INV-27) -- `OtrMode`
reported plaintext as permitted under other spellings of a JID that had asked
for OTR; logout and disconnect teardowns that raced their own cancellation;
a transport loop thread leaked per reconnect; removing a contact left their
presence showing and their row in the list; the conversation list said
nothing about security.

---

## v10.30.0 — server administration, driven by the server's own forms

*2026-09-10.  `VERSION → 10.30.0`.  `otrv4_core` unchanged at 0.10.28.*

Asked for a while ago and left open on one question — *which* admin commands to
implement. The question turns out not to need answering.

XEP-0133 defines thirty-two commands, slixmpp implements all of them, and no
server implements all of them: Prosody's subset is not ejabberd's. Hand-coding
"the useful six" would have been wrong twice — offering commands a given server
refuses, and hiding ones it supports.

So nothing in `otrv4plus_admin.py` knows a command's name. The server
advertises its commands over service discovery and each command answers with a
XEP-0004 data form describing its own fields; this turns that form into a
sequence of questions and the answers back into a form. A server that adds a
command gets it for free.

```
/admin                    ask the server what it supports
/admin <command>          run one; it prompts for whatever the form asks for
/cancel                   abandon a form; nothing is sent
```

The state machine is a separate module with **no network I/O at all**, so
required fields, hidden fields, multi-stage forms and passwords-that-must-not-
echo are testable without a server, a socket or an event loop.

### The three properties that are not incidental

**A password never escapes.** `add-user` and `change-user-password` carry one.
`text-private` values are excluded from every rendering path — the submission
summary, `shown_value()`, the field's own `repr` — and the coercion errors name
the *field* and never the value, because that path is shared with the password
field and an echoed answer would put it in a traceback. It still reaches the
wire: hiding it from the screen must not hide it from the server, which is the
one place it is meant to go.

**A form is armed only by the local user.** `take_admin_field()` is the same
one-shot mechanism as the SMP passphrase and the same rule as INV-06: it is set
in exactly one place, `_admin_ask_next`, and nothing reachable from an inbound
stanza can get there. The server describes the QUESTIONS; it cannot decide that
the next line typed is an answer. A test asserts the flag has exactly one
`True` setter.

**`[admin]` is not a loggable tag.** Its output carries user lists, JIDs and
occasionally a password, so it is deliberately absent from `_LOG_SAFE_TAGS` and
reaches the transcript as `<unlogged line: N chars>`. The tag-colour test that
pins the coloured-but-unlogged list was updated deliberately rather than
"fixed" by adding `admin` to the allowlist.

### Said out loud, once

Admin is the one surface in this client that is deliberately **not**
end-to-end encrypted, and the client says so before the first command rather
than leaving it in the docs:

```
[admin] NOTE: admin commands are ordinary XMPP to your own server.
[admin] They are protected by the transport (I2P or TLS) and NOT by OTR —
[admin] the server is the intended recipient, so there is nobody to be end-to-end with.
```

That is not a limitation to be fixed. The server *is* the recipient; there is
nobody to be end-to-end with.

`xep_0004` and `xep_0050` are registered; `xep_0133` deliberately is not — its
plugin is thirty-two thin session-starters this client does not call, and
registering it would be config nothing reads.

60 tests, 21 mutations killed.  Full suite: 3360 passed, 44 skipped, 1 xfailed.
Not yet exercised against a real Prosody server — `/admin` on xmpp-elite.i2p is
the test.

### Addendum, 2026-09-10 — the APK exists

*Build infrastructure only. No `VERSION` bump, no client behaviour changed, no
cryptographic code touched.*

`dl.google.com` returns 403 at this environment's CONNECT tunnel, which has
meant since Phase 2 that the Android project had never once been configured,
let alone compiled. The block was not defeated — it was routed around. The
build now runs on GitHub-hosted runners, which ship the SDK and NDK
(`.github/workflows/android.yml`). Nothing was swapped out to dodge it:
`settings.gradle.kts` still asks for `google()`.

Nine runs. Seven distinct defects, none findable without actually building:

1. The Compose compiler plugin — Kotlin 2.0 moved it out of AGP.
2. `ld.lld: unable to find library -lpython3`. Android's linker permits no
   undefined symbols, so `pyo3/extension-module` is not enough; the link is
   against Chaquopy's own libpython from Maven Central.
3. `abiFilters` and `splits` naming the same two ABIs — AGP takes one or the
   other. Kept `abiFilters`, because it is the guard holding armeabi-v7a out
   and splits is only an install-size win.
4. `PYO3_CROSS_LIB_DIR` pointed at a jniLibs folder. My error: abi3 needs no
   `_sysconfigdata`.
5. **Chaquopy's `libpython3.12.so` carries no SONAME.** The linker then
   records the filename it opened, so the wheel asked the device for
   `libpython3.so` — which the APK does not contain. A clean build and a
   dlopen failure on first launch. Found by inspecting the artifact, not by a
   failure; fixed with `patchelf --set-soname`, and now asserted.
6. **slixmpp requires `aiodns`, which requires `pycares`, which builds c-ares
   with cmake** — `Chaquopy_cannot_compile_native_code`. Not our dependency to
   drop: it comes from slixmpp's own metadata, and pip cannot remove a single
   edge. So `--no-deps`, and the full closure named by hand. Costless at
   runtime: slixmpp guards aiodns behind `AIODNS_AVAILABLE`, and this client
   only ever connects to 127.0.0.1 through the SAM bridge, so there is no SRV
   lookup to lose.
7. `mergeDebugPythonSources` read `syncPythonSources`' output with no declared
   edge. Not pedantry — the losing order packages an empty source set.

Two latent bugs surfaced on the way, both of which would have shipped:

* `syncPythonSources` had drifted by **seven** modules, including
  `otrv4plus_coreapi` and `otrv4plus_smpflow` — imported on the XMPP client's
  first two lines. An `ImportError` before the first window.
* **The APK had never contained the Rust core.** The wheels were built,
  downloaded, and printed by a step named "Show the wheels the APK will
  embed"; nothing installed them. `assembleDebug` went green regardless.

Each is now a check rather than a memory: the wheel's `DT_NEEDED`, the APK's
actual contents, the packaged-module closure (`tests/test_apk_python_sources.py`),
and the pip closure re-resolved on every run
(`.github/scripts/verify_python_closure.py`, `tests/test_apk_python_deps.py`).

**What this does not prove:** the APK has never been installed or launched.
Green means it builds and packages. `docs/ANDROID_PHASE2_REPORT.md` §14 keeps the
three device gates open.

---

## v10.29.0 — the buffer was sized from an average, on a path that has a tail

*2026-09-05.  `VERSION → 10.29.0`.  `otrv4_core` unchanged at 0.10.28.*

Asked to find whatever latency could be found without touching the three-hop
tunnel configuration, which is not negotiable and is the reason the project
exists.  Full analysis in **[docs/VOICE_LATENCY_BUDGET.md](docs/VOICE_LATENCY_BUDGET.md)**.

The measured budget, from the v10.15.1 soak:

```
mouth-to-ear ~855 ms  =  network 576 ms  +  jitter buffer 229 ms  +  playout 51 ms
```

Two thirds of it is six I2P hops at about 96 ms each and is not ours.  The
cryptography is 0.5 ms of it — sealing and opening together — so no amount of
work on the cipher suite moves this number.  The jitter buffer is the only
quarter this client controls.

### What was wrong with it

The target depth was `2 x J`, RFC 3550's smoothed **mean absolute deviation**
of inter-arrival time.  The measured spacing against a 60 ms expected: p50
69 ms, p95 128 ms, p99 211 ms, max 281 ms.  The median frame is 9 ms late and
the p99 frame is 151 ms late — **the tail is sixteen times the median**.

On that distribution `2 x J` asks for under two frames, so the target sat on
the hand-set floor of three for the whole call and the adaptive machinery
never once bound, while the frames that actually empty a buffer are two and a
half frames late.  The soak's own counters say what happened: `underrun=27
shed=313`.  Both at once is not a buffer that is too deep or too shallow, it
is a buffer that never settles.

Two things had been sitting in the code waiting to be noticed.

`JitterBuffer.spacing` already collected the distribution, and its own comment
already said why it mattered — a mean deviation "cannot distinguish a steadily
late path from a punctual one with a long tail, and only the second is worth
buffering for" — and it was then only ever printed into the debug stream.  The
same shape as v10.28.0's bug: the right figure computed for a log nobody
watching a call would read.

And nothing learned from an underrun, which is the only DIRECT evidence that
the buffer was too shallow.  The target after the soak's twenty-seventh
underrun was identical to what it had been before the first.

### What it does now

- Sized from the measured **lateness tail** (p95 over a rolling 200-frame
  window) as well as from J, whichever asks for more.  Only lateness counts: a
  frame that arrives early costs the buffer nothing, while J is symmetric and
  charges earliness as though it were a risk.
- **An underrun buys a frame of depth**, to the latency ceiling, given back
  after ~300 clean frames.  Rise on evidence, fall on time.
- Because depth is now earned rather than insured by a constant, the static
  floor came down: prefill 180 → 120 ms, shed margin 180 → 120 ms.  The shed
  margin is the cheapest 60 ms in the budget — it is hysteresis above the
  target, and it is the TARGET that guards against a dropout.

Replaying the soak's distribution through the new estimator moves the
steady-state band from 180–360 ms to 120–240 ms, predicting **mouth-to-ear
~855 → ~779 ms**.  That is a prediction from a replayed distribution and not a
measurement, it is about 9%, and it is roughly the whole of what was available
locally.

Every call now prints the decomposition at hangup, so checking it no longer
needs `--voice-debug`:

```
[voice]   560ms network (6 I2P hops) + 170ms jitter buffer + 50ms playout
```

Nothing here is wire format — these are local playout decisions, so the two
handsets can run different values.  `OTRV4PLUS_JITTER_MIN_MS=180
OTRV4PLUS_JITTER_MARGIN_MS=180` restores v10.28.1's depth exactly.

### Deliberately not attempted

Tunnel options, a SAM write pacer and `TCP_NODELAY` were the reverted pass at
`8683be3`, which "broke a working system twice on a real I2P path".  40 ms
frames would save 20 ms of packetisation and raise the packet rate to 25/s, at
which a live call has already starved.  Neither is worth spending a test
window on.

### The message you typed appeared twice

```
i shiuld not seewgat i type twice
🔒 [otr] alice@xmpp-elite.i2p: i shiuld not seewgat i type twice
```

v10.27.0 added an attributed echo of outgoing messages, because without it the
session log recorded only one side of the conversation.  In the TUI that is
right — it owns the screen in raw mode and echoes input itself.  In plain
mode, which is the default, the input loop sits in `sys.stdin.readline()` with
the tty in canonical mode, so the terminal has already drawn the line before
our echo runs.

The echo now erases the terminal's copy and prints the attributed line in its
place.  Moving the cursor up is destructive, so it happens only when all three
of these hold: the line is the one the terminal just echoed, **nothing has
been printed since** (an inbound message arriving in between means the rows
above the cursor are no longer the user's input), and stdout is a terminal
whose width can be read.  Wrapped input is counted properly, a pasted wall of
text over twelve rows is left alone, and any failure falls back to the
v10.28.1 behaviour — printing twice is ugly, deleting a line of somebody's
conversation is not recoverable.

51 tests, 25 mutations killed.  Full suite: 3299 passed, 44 skipped, 1 xfailed.
The buffer change is predicted, not measured; the two-handset run in the
morning is what settles it, and docs/VOICE_LATENCY_BUDGET.md says what to look at.

---

## v10.28.1 — the latency scale was calibrated for a phone network

*2026-09-05.  `VERSION → 10.28.1`.  `otrv4_core` unchanged at 0.10.28.*

The first real call under v10.28.0's new summary:

```
[voice] 🔴 call ended — quality was poor — 1m51s, mouth-to-ear ~914ms, 96.5% of audio delivered, 2.6% shed locally to hold latency down, 1068 frames sent
```

Two people had that conversation start to finish.  96.5% of the audio arrived,
2.6% was shed to hold latency down, nothing failed to authenticate.  It was
reported as a poor call because of one number, and that number was being judged
against the wrong scale.

The bands were ITU-T G.114's: green under 400 ms, amber to 800 ms.  G.114 is a
standard about **terrestrial** telephony, where propagation is nearly free and
400 ms means something has gone wrong.  It says so itself — it carves out links
with unavoidable long propagation, a geostationary satellite hop being about
250–280 ms each way, as outside its range and in daily use anyway.

A call here crosses three garlic-routed I2P hops in each direction, plus the
jitter buffer that has to absorb each hop's variance.  This repository has
recorded the consequence for some time without acting on it: `README.md`,
`docs/FEATURES.md` and `docs/ROADMAP.md` all state a measured median mouth-to-ear of
**917 ms** on this path.  The scale was calling its own transport's median a
fault.

That is a broken instrument, not a bad call.  A scale that cannot reach its top
band on the only transport the project supports is not strict, it is stuck —
and it spends the colour reserved for *something is wrong* on the ordinary
case, so the day something is genuinely wrong it has nothing left to say.

The bands are now set against what this path can actually deliver:

| Colour | Mouth-to-ear | Meaning |
|---|---|---|
| green | ≤ 1000 ms | at or near the floor of the path — as good as I2P gets |
| yellow | ≤ 1500 ms | noticeably worse than the floor; still a conversation, with the pauses of a satellite call |
| red | > 1500 ms | turn-taking breaks down |

The 914 ms call now reads `🟢 call ended — good`.

**The measurement has not moved and is not being flattered.**  917 ms is still
917 ms, it is still the price of the anonymity configuration, and reducing it is
still open work — `docs/ROADMAP.md` keeps it as a target.  What changed is the
sentence printed next to it.  G.114's numbers are kept as named constants,
`G114_GOOD_MS` / `G114_WARN_MS`, cited by the legend, and one environment
variable away for a LAN or clearnet deployment:
`OTRV4PLUS_M2E_GOOD_MS=400 OTRV4PLUS_M2E_WARN_MS=800`.

### The test that argued the other way

`test_latency_colour.py` carried this, and it deserved an answer rather than a
deletion:

> Measured medians on this transport were 494–688 ms one-way and ~1050 ms
> mouth-to-ear. If a change ever makes those read green, the scale has stopped
> meaning anything.

The instinct is right — a scale where everything is green says nothing — but it
anchored on the wrong property.  Requiring a *typical* reading to be non-green
pins the median into a warning band permanently, whatever the transport does.
What the guard actually wants is that the scale **discriminates**, so that is
what is now asserted: every band has a realistic I2P reading in it, a call at
twice the floor is still red, and the live 914 ms call is replayed through
`_call_summary` as a regression case.

The legend also now names what it is a scale of — "calibrated for I2P, not for
a telephone network" — because printing the numbers without that invites the
reading these bands exist to prevent: that 900 ms is fine in general.  It is
fine *here*, and it would be a fault on a LAN.

Delivery and shedding thresholds are unchanged (95% and 5%); the 914 ms call
passed both on its own merits.

7 tests changed or added.  Full suite: 3243 passed, 44 skipped, 1 xfailed.

---

## v10.28.0 — the call told you about buffers, not about the call

*2026-09-05.  `VERSION → 10.28.0`.  `otrv4_core` unchanged at 0.10.28.*

Two complaints from the handsets, and both are about a person watching a call
rather than a developer reading a log.

Bringing a call up printed fourteen lines — codec settings, mic and speaker
gains, transport, shaping, audio backend, playout geometry, three about
loudness and two about which Android stream the volume keys control — and not
one word about the cryptography.  A user could not tell a post-quantum call
from a classical one, and on a phone the one line that mattered, that the call
was live, had already scrolled off the top.

Hanging up printed a packet tally.  That says whether the software worked.  It
does not say whether the *call* worked, and the two figures that answer that —
how long speech took to reach an ear, and how much of it arrived — were being
computed already, for the debug stream, where nobody on a call would ever see
them.

Call setup is now three lines, one of which is new:

```
[voice] call active with alice@example.i2p — /hangup to end, /mute to toggle mic
[voice] 🔒 X448 + ML-KEM-1024 → AES-256-GCM over I2P datagrams, constant-rate — keys are per call, held in Rust, and zeroized on hangup
```

and hangup is two:

```
[voice] 🟢 call ended — good — 2m14s, mouth-to-ear ~340ms, 99.8% of audio delivered, 1244 frames sent
[voice] 🔒 every media key for this call has been zeroized
```

Nothing was deleted.  Every one of those fourteen lines was added to answer a
real question during a real failure, so they moved behind `_vprint` and come
back with `--voice-debug`, `/voicedebug` or `OTRV4PLUS_VOICE_VERBOSE=1`.  That
is deliberately the *same* switch as the telemetry, not a second one: somebody
who types `/voicedebug` because a call sounds wrong wants the codec, transport
and playout lines, not telemetry with the explanation missing.

Four things stayed at normal volume because a flag would hide the wrong
thing.  The shaping line, when it is bad news: a user told the call is
constant-rate is entitled to be told when VBR or DTX could not be disabled and
it is not.  The authentication-failure and replay counters, when either is
non-zero: frames arrived that did not authenticate under our key.  The
confirmation that the media keys were wiped, which is printed outside every
`try`, because a counter that could not be formatted must not be able to
withhold it.  And the playout finding, for a reason a pre-existing test made
on better evidence than this change had.

`test_playout_instrumentation.py` required the playout line on *every* call,
from a 1960 s diagnosis in which the playback device buffer held less than one
packet, every write blocked, the pop rate fell below the arrival rate and the
jitter buffer shed a third of the audio — eight times more than the network
lost, with every counter reading healthy, because a shed frame advances the
playout marker rather than leaving a gap.  That reasoning survives the tidy,
but what it actually demands is that the *finding* be unmissable, not that
four numbers of device geometry print on every healthy call.  So
"every write waits on the device" stays at normal volume, names the flag that
produces the numbers, and the numbers moved.

Better still, the shedding itself is now reported at hangup — `33.4% shed
locally to hold latency down` — and counts against the verdict above 5%.  That
is the figure the 1960 s diagnosis needed and never had: the setup line can
only say the device buffer is small, while this says how much audio the call
actually destroyed.

### What the verdict actually measures

Mouth-to-ear is the full path a listener waits through — network one-way, plus
dwell in our jitter buffer, plus decode, plus playout — banded green/amber/red
on ITU-T G.114 (400 ms / 800 ms), the same thresholds the debug stream already
used.  Delivery is `queued / (queued + gaps)` from the jitter buffer: the
fraction of the far end's audio that arrived in time to be played.  Not
`recv / (recv + dropped)`, because `dropped` counts send-side failures too, so
a call that could not transmit would have been reported as one that could not
listen.  Local shedding is reported separately and deliberately not folded
into that ratio: those frames arrived, and calling them loss would blame the
network for something this device did.

Delay, loss and shedding are judged independently and the worst one wins.  A
call two seconds behind was not good however completely it arrived; a call
that lost a fifth of its audio was not good however fast the rest of it was;
and a call that threw away a third of its own audio was not good at all.

The summary is gathered *before* `session.end()`, which tears down the jitter
buffer and the latency tracker it reads.  Taken afterwards it reports zeros,
which is worse than no summary: it looks like a measurement.  And a session
from which nothing could be read at all now says `call ended` and stops,
rather than `0s, mouth-to-ear not measured (call too short)` — a sentence full
of figures that were never taken.

### XMPP status tags are colour-coded

Nearly every line the XMPP client prints is `[tag] free text`, and every one of
those tags used to be the same grey as the sentence after it.  Tags are now
coloured by what the line *means* — red for a failure, yellow for attention,
cyan for things the user asked for, magenta for the call subsystem, grey for
plumbing that is working.

Two things that colour must not disturb, and does not.  The session log takes
the line before any colour is applied, so INV-03's redaction still reasons
about shapes rather than escape sequences.  And the TUI is handed the plain
line, because `_tui_route_output` picks a panel with
`startswith("[keepalive]")` — a coloured tag would have failed every one of
those tests silently and put keepalive ticks in the peer's chat panel.

`[otr]` and `[smp]` are deliberately absent: they already carry their own
padlock-and-colour prefixes, and a second scheme on the same line would fight
them.  So are ten tags that colour *would* suit but the log allowlist
deliberately excludes — `[file]` prints filenames, `[roster]` prints contacts,
`[tip]` prints a Monero address — because making the two tables symmetrical
would put all of that on disk to tidy up a colour table.  A test pins the
asymmetry so the "obvious" fix has to be a deliberate edit.

77 tests, 34 mutations killed.  Not yet exercised on the handsets: everything
in this entry is terminal output, and the call figures in particular need a
real I2P call to confirm the bands read sensibly.

---

## v10.27.0 — the XMPP transcript was missing one side of the conversation

*2026-09-05.  `VERSION → 10.27.0`.  `otrv4_core` unchanged at 0.10.28.*

From a handset, the IRC client:

```
20:50:55 [EchoingNexus] 🔵EchoingNexus: ey
20:50:57 [EchoingNexus] 🔵ScarletEmber: lol
```

Two people, two names, one readable conversation — and a request to make XMPP
do the same.  Looking at why it could not turned up something worse than a
formatting difference.

### Outgoing messages were never printed at all

`send_user_text` encrypted the line, sent it, and returned.  Nothing was
echoed.  The typed line scrolled away behind the next arriving message, and
the session read as a monologue by the peer with the user's own half missing
entirely.  On a handset there was no way to read back who had said what.

That is the defect; the shape was the cosmetic part.

```
🔐 [otr] bob@example.i2p: ey
🔐 [otr] alice@example.i2p: lol
```

Same padlock on both sides, same `[otr]` tag, our own JID rather than "me" —
two names in two formats is how a transcript stops being quotable.  A
different colour separates the two sides at a glance.  The echo goes out
**after** the send and only when the engine produced ciphertext: a padlock on
a message that never left would be a false claim about the one thing this
client exists to be right about.

Incoming lines moved from `[otr] <bob@host> text` to `[otr] bob@host: text`,
and the plaintext path with them — a transcript that changes shape between
encrypted and plain lines is harder to read than either shape alone.

### The part that needed care

`_LOG_CONTENT_RE` is the INV-03 allowlist that keeps message bodies off disk,
and it matched the old shape by hand:

```
^(\[(?:otr|plain)\] <[^>]*>)\s(.*)$
```

Changing the display without it would **not** have leaked — `_log_line_for_file`
falls through to `<unlogged line: N chars>` for anything it cannot classify,
which is the right way round — but every chat line would have become an
anonymous byte count.  A transcript that cannot say who spoke is most of the
way to useless, so the pattern moved with the display and still accepts the
old shape for any path that has not.

23 tests in `test_xmpp_transcript_shape.py`, 6 mutants killed — including the
echo going out before the send, the echo always claiming verified, the name
pattern loosened enough to swallow a colon in the body, and a peer forging
`[otr]` from inside their own message text.

Full suite 3161 passed / 44 skipped / 1 xfailed.

**Not hardware-tested.**  The two-device check is simply whether a conversation
reads back correctly on both handsets afterwards.

---

## v10.26.2 — `safe` is the answer, and the model now says so

*2026-09-05.  `VERSION → 10.26.2`.  `otrv4_core` unchanged at 0.10.28.*

A fifth observation, from the peer this time: a **47-fragment SMP2 at
`normal`, killed with `Excess Flood`**.

The v10.26.1 peer-flood backoff caught it and dropped this end to `safe`
before its own SMP3 — also 47 fragments — went out.  That is the mechanism
working exactly as intended on its first real firing, and it probably saved
the session.

### A penalty of 2.0 is now arithmetically impossible

`normal` costs exactly 2.0 s/line.  At a penalty of 2.0 its debt after the
burst is **zero**, so no length could ever be refused — and one was.  Solving
all five observations together needs a penalty of at least 2.75; 3.0 fits with
room:

| lines | rate | debt at 3.0 | outcome |
|---|---|---|---|
| 17 | `fast` | 38 | survived |
| 19 | `fast` | 42 | killed |
| 34 | `fast` | 72 | killed |
| 24 | `normal` | 28 | survived |
| **47** | **`normal`** | **51** | **killed** |

### The consequence is the whole answer

At a penalty of 3.0, **`safe` (3.15 s/line) is the only preset whose debt per
line is negative** — the only one that never accumulates, and therefore the
only one safe at the lengths this protocol sends.

That is not a coincidence discovered here.  It is why `safe` has completed two
full verifications on this server while `normal`, `fast` and `turbo` have been
killed four times between them.  `auto` now returns `safe` for every OTR
message, which is the answer the wire has given repeatedly.

### On the model itself

Three refits, **every one correcting in the unsafe direction**: 2.0 with a
budget of 28, then 2.0 with the burst charged properly, now 3.0.  Twice that
produced a release which got a handset killed.

So the budget is deliberately **not** the fitted value.  It stays at 15 against
a fitted 38–42, which is low enough that `auto` picks `safe` for everything
here while the arithmetic still picks a faster rate on a genuinely tolerant
server.  The model is a heuristic for an unknown server, not a licence to go
faster on this one.

**The tuning is finished.**  `safe` is the setting for irc.postman.i2p.  A
verification costs about seven minutes of pacing plus I2P transit, and that is
what this server allows.

**Confirmed on hardware the same evening:** a full responder-side verification
on `safe`, 12m12s end to end, no disconnect — the third on this setting.  The
DAKE2 send took 48s where the model predicts 47.9s for 17 fragments, so the
pacing is doing exactly what it is told and the remaining time is I2P transit
and two 47-fragment proofs in each direction.

138 tests, 3 further mutants killed.

Full suite 3138 passed / 44 skipped / 1 xfailed.

---

## v10.26.1 — the burst was the expensive part

*2026-09-05.  `VERSION → 10.26.1`.  `otrv4_core` unchanged at 0.10.28.*

`auto` was killed on its first real run — an SMP1, 19 of 23 fragments, at
`fast`:

```
19:22:08 Server: Closing Link: FierceRidge[...] (Excess Flood)
19:22:08    Fragment pacing was 'fast' for that send, and is 'safe' now.
```

That second line is the v10.25.3 fix earning its keep: without it the report
would have said `safe`, which is what the rate had already been changed to.

### Two errors in the v10.26.0 model

**The burst was charged as a paced line.**  Debt was `n × (PENALTY − cost)`
for every line — but the lines covered by the allowance go out back to back
at essentially zero interval, so the server charges each of them the **full**
penalty while the client waits almost nothing.  At `fast` that is four lines
and eight seconds of debt spent before the message has properly started,
against a budget of fifteen.  **A burst is nearly free in seconds and
expensive in debt**, and the first model had that exactly backwards.

**The budget was too high.**  With the debt corrected, the four real
observations bracket it tightly:

| lines | rate | debt | outcome |
|---|---|---|---|
| 17 | `fast` | 21 | survived |
| **19** | **`fast`** | **23** | **killed** |
| 34 | `fast` | 38 | killed |
| 24 | `normal` | 4 | survived |

Survived at 21, killed at 23.  The real budget is about 22; this uses **15**.

### The answer is not the one `auto` was built for

At `fast` the corrected limit is **eleven lines**, and the shortest OTR
message is sixteen.  So `auto` now returns `normal` for every real message,
and the honest reading is that **`normal` — whose debt per line is exactly
zero — is the floor on this server**, not that `auto` found something clever.

It is kept because the arithmetic is the useful part: on a more tolerant
server the same rule picks `fast`, and on a stricter one it picks `safe`,
without anybody rewriting it.  `normal` is still 35% faster than `safe`, which
is the whole of the speed-up that was ever available here.

### A third defect from the same log

```
29s since our last OTR message (23 fragments).
```

The 29s came from the DAKE3 that landed and the 23 from the SMP1 that was cut
off at fragment 19 — because `_last_otr_sent` records only *successful* sends,
and the send that earns a flood kill is by definition the one that failed.
Two different messages in one sentence, in the report whose whole job is to
say what was happening.  The start time is now recorded beside the fragment
count, so the pair belong to each other.

137 tests, 7 further mutants killed.

Full suite 3137 passed / 44 skipped / 1 xfailed.

---

## v10.26.0 — `auto`: the limit is a rate AND a length

*2026-09-05.  `VERSION → 10.26.0`.  `otrv4_core` unchanged at 0.10.28.*

Suggested from the handsets: *"maybe do the DAKE fast and then normal for SMP
as SMP is huge hybrid encryption plus PQC"*.  The data supports it, and says
the cut-off sits slightly further out than that.

### Fitting the server

Three observations on irc.postman.i2p, all 2026-09-05, all at 403–406 byte
fragments:

| lines | interval | outcome |
|---|---|---|
| 24 | 0.54 s/line | survived (a DAKE2 at `turbo`) |
| 34 | 0.97 s/line | **killed** — `Excess Flood` (an SMP2 at `fast`) |
| 24 | 2.00 s/line | survived (a full DAKE at `normal`) |

Fit a leaky bucket: the server charges `PENALTY` seconds a line, the allowance
refills a second a second, and the connection dies when debt passes `BUDGET`.
Debt after *n* lines at interval *i* is `n × (PENALTY − i)`.  The killed case
needs `BUDGET < 35`; the survived case needs `BUDGET ≥ 35`.  That pins
**`PENALTY = 2.0`, `BUDGET ≈ 35`**.  A penalty of 1.5 is inconsistent with the
pair.

### The consequence

**At or above the penalty, debt never accumulates and any length is safe** —
which is why `normal` carried a whole DAKE and `safe` two whole verifications.
Below it, the safe length is the budget over the shortfall.  So the limit is
not a rate, it is a rate *and* a length, and a short enough message can go
faster than any sustained rate could.

Fragment counts, measured: DAKE1 16, DAKE2 24, DAKE3 19, SMP1 23, **SMP2 47,
SMP3 47**, SMP4 20.  Only the two big proofs are long enough to exhaust the
budget at `fast` — which is exactly the message that got a handset killed.

`/fragrate auto` picks per message:

```
DAKE1  16 → fast     SMP1  23 → fast
DAKE2  24 → fast     SMP2  47 → normal
DAKE3  19 → fast     SMP3  47 → normal
                     SMP4  20 → fast
```

That is the suggestion, plus SMP1 and SMP4 which are also short enough.  On
the fitted model it should take a verification from about 6.8 minutes of
pacing to about 3.9, with the two messages that actually earned a kill still
at a rate whose debt is zero.

### What it is not

`BUDGET` here is **28**, 20% under what was measured, and `auto` is **opt-in**
— the default stays `safe`.  Two data points and a straight line through them
is not a proof.  The rule assumes the debt drains between messages, which
holds because an OTRv4 handshake waits tens of seconds for each reply and
nothing here sends two long messages back to back.

`turbo` is excluded from `auto` deliberately: it is the preset for finding a
ceiling by hitting it, which is not a thing to do automatically.

`/fragrate auto` prints where the cut-off falls and says the rule is fitted
rather than proven, because a boundary nobody can see is one nobody can check.

126 tests, 6 further mutants killed.

Full suite 3126 passed / 44 skipped / 1 xfailed.

---

## v10.25.3 — the server answered: Excess Flood

*2026-09-05.  `VERSION → 10.25.3`.  `otrv4_core` unchanged at 0.10.28.*

The question left open since v10.25.0 has an answer.  Both handsets at a fast
preset, mid-verification:

```
18:46:57 [LucidDusk] 🔐 DAKE 2
18:46:57 [LucidDusk] 🟢 OK                      <- 24 fragments in 13s
...
18:52:58 [LucidDusk] ⚠ LucidDusk disconnected: Excess Flood - OTR session ended
```

**irc.postman.i2p enforces a flood limit, and it is below `fast`.**  The peer
was killed while sending a 47-fragment SMP2.  `safe` — the default since
v10.25.1 — has now completed two full verifications; `fast` and `turbo` have
not survived one.

That also settles the 17:42 disconnect from v10.25.0 by contrast rather than
by proof: a real flood kill on this server produces a named reason, and that
one produced none.  Two different events.

### The gap it exposed

The peer was killed.  **This client carried on at the same rate having learned
nothing**, because only an `ERROR` addressed to us counted as evidence.

Both ends of an OTRv4+ conversation run this client at whatever preset the
pair agreed, and the messages are symmetrical — SMP2 and SMP3 are 47
fragments each.  If their SMP2 was too fast for this server, our SMP3 was
about to be.  The peer's kill is the cheapest warning available, because it
arrives before ours.

A flood-shaped QUIT reason from a peer we hold a session with now drops this
end to `safe` as well, and says why:

```
⚠ LucidDusk was disconnected by the server for flooding, at the same
  fragment rate this client is using.
   Pacing dropped to 'safe' here too — the next long message from this end
   would have been the one to go.
```

The reason string is attacker-controlled: a peer can `/quit` with any text,
including that one.  The worst it buys them is making us slower, which is why
acting on it is safe — and why nothing ever raises the rate automatically.
The quit reason was also reaching the terminal unsanitised, which is fixed
here.

### Two defects the killed handset's own log exposed

The other side of that event was the useful one. Four new mechanisms fired
correctly — the automatic backoff, the ERROR handler, the four-line disconnect
report, and the v10.24.0 session preservation — and two things were wrong.

**The report named the retreat, not the cause.**

```
18:52:57 [sys] The server complained about the send rate - pacing dropped to 'safe'
18:52:57 [sys] Server: Closing Link: LucidDusk[...] (Excess Flood)
18:52:58 [sys]    43s since our last OTR message (46 fragments).
18:52:58 [sys]    Fragment pacing was 'safe'.
```

It was not `safe`.  34 of those 46 fragments went out in 33 seconds, which is
`fast`.  `_note_possible_flood` had already dropped the live value one second
earlier and the report read it — so on the single path the report exists for,
it named what we had retreated to rather than what earned the kill.  The
preset in force is now recorded when a send starts, before anything can
change it, and both values are shown when they differ.

**The reconnect contradicted itself.**  Two lines apart, about one session:

```
🔐 1 OTR session(s) kept through the reconnect — identity keys and pinned
   fingerprints unchanged.
⚠ OTR sessions lost on reconnect - /otr IvoryDelta
```

The second was left over from when `_try_reconnect` really did clear the
sessions.  Of the two it was the wrong one, and it is the one that tells the
user to throw away a working session and spend four minutes rebuilding it.  It
now lists only peers with no live session, and says so in those terms.

101 tests, 8 further mutants killed.

Full suite 3101 passed / 44 skipped / 1 xfailed.

### Where this leaves the speed question

`safe` is the answer for this server until someone measures otherwise, and a
verification costs about seven minutes of pacing on top of I2P transit.  The
remaining levers are structural rather than tunable — the fragment count is
set by ML-KEM-1024 and ML-DSA-87 message sizes and by base64 — and none of
them is worth touching for the 8% they would return.

---

## v10.25.2 — the tuning number was measuring the burst

*2026-09-05.  `VERSION → 10.25.2`.  `otrv4_core` unchanged at 0.10.28.*

Second full two-handset run, both sides on v10.25.1 at `safe`.  **The
responder path worked again** — `Passphrase stored — verifying…` →
`SMP step 2/4 · Passphrase accepted - answering the challenge…`, no
`ValueError`.  Second hardware confirmation of the v10.24.0 fix.

Both sides also matched the pacing model exactly:

| leg | observed | predicted at `safe` |
|---|---|---|
| DAKE1 send, 16 fragments | 47s | 45s |
| SMP1 send, 23 fragments | 66s | 67s |
| SMP2 send, 47 fragments | 141.8s | 142.3s |

### The defect

`/fragrate` on the initiator reported:

```
Last multi-fragment send: 2 fragments in 0.6s (3.32 lines/sec).
```

3.32 lines/sec, on a preset whose sustained rate is 0.32.  A 60-second
heartbeat is two fragments, both of which come out of the burst allowance
without waiting — so it measured the burst and called it the rate, overwriting
the 23-fragment SMP1 sample at the moment the number was being read to decide
whether to go faster.

Sends shorter than the burst plus three paced lines are no longer recorded.

**And the threshold has to follow the preset**, which is the part a fixed
number would have got wrong: `safe` and `normal` clear two lines before the
penalty bites, `fast` four and `turbo` eight.  A flat threshold of five is
three paced lines on `safe` and *pure allowance* on `turbo`, where it would
have reported 8 lines/sec for a preset whose sustained rate is 2 — the same
defect, one preset along.  Caught by a parametrised test rather than by
review.

79 tests, 4 further mutants killed.

Full suite 3079 passed / 44 skipped / 1 xfailed.

**Still open:** whether irc.postman.i2p tolerates anything faster than `safe`.
`normal` completed a full DAKE cleanly at 18:26 including a 24-fragment send,
and separately coincided with a disconnect at 17:42 while idle and with no
ERROR line.  One success and one ambiguous failure is not an answer.
`docs/TWO_DEVICE_TEST.md` section 6 is the ladder for getting one.

---

## v10.25.1 — back to the rate that was working, and say why next time

*2026-09-05.  `VERSION → 10.25.1`.  `otrv4_core` unchanged at 0.10.28.*

v10.25.0 made the ircd penalty (`normal`, 2.0s a line) the default on the
arithmetic.  The first real run at it ended like this:

```
17:40:38 [LoneStyx] 🔑 Starting OTR session with LoneStyx…
17:41:08 [LoneStyx] 🔐 DAKE 1
17:41:08 [LoneStyx] 🟢 OK
17:41:08 [LoneStyx]    waiting for their answer…
17:42:03 [sys]   ⚠ Server closed the connection. Reconnecting automatically…
```

**The default is `safe` again.** One observed disconnect is enough: a lost
handshake costs minutes on I2P, and the conservative rate is the one that was
already working.  `normal`, `fast` and `turbo` remain, opt-in, through
`/fragrate`.

### What that log does not establish

It is worth being precise, because the obvious reading is not supported:

- **No ERROR line arrived.**  Most ircds send `Closing Link: … (Excess
  Flood)` before a flood kill.  The client would have printed it — v10.25.0
  added that handler — and did not.
- **The disconnected side was idle.**  It finished sending DAKE1 at 17:41:08
  and the connection went 55 seconds later, while it was waiting.  A flood
  kill lands during or just after the burst.
- **The 30 seconds to send DAKE1 is exactly what `normal` predicts** for 17
  fragments, so the pacing was doing what it was told.
- **An I2P SAM tunnel dropping looks identical from here.**

So this is a retreat to a known-good value, not a diagnosis.  Calling it a
flood kill would be a guess presented as a finding.

### Making the next one answerable

`_report_disconnect_context` prints, on every unexpected close:

```
   No ERROR line from the server — a flood kill usually sends one first.
   240s since the last message from the server.
   55s since our last OTR message (17 fragments).
   Fragment pacing was 'safe'. /fragrate to change it.
```

Four facts, and between them they separate a flood kill from a ping timeout
from a dead tunnel.  Nothing sensitive: counts, seconds, a preset name, and a
sanitised server string.

### A hazard found while looking, and deliberately not fixed

`handle_message` runs on the receive thread, so a responder's DAKE2 — 24
fragments, about 72 seconds at the default pacing — is sent from inside
`_recv_loop`, which spends that time in `time.sleep()` and cannot read the
socket or answer a `PING`.  The same disease was fixed for the SMP path
(`_handle_data_message` offloads to `_smp_executor`, with a comment saying
exactly this); the DAKE path never was.

It is **not** fixed here, for two reasons.  It does not explain the disconnect
above — that was the initiator, whose sends run on the main thread.  And
fixing it means sending on a worker, which means the `DAKE 2 / OK` report has
to move onto a completion callback to keep firing only after the send actually
succeeded — a restructure of the handshake display on the same day it first
worked end to end.  Recorded in the docstring, and a test asserts the record
is still there.

### Also

`safe` gets its two-line burst back.  Reproducing the old schedule with a
one-line allowance made a two-fragment message take 3.15s where the old code
took 0.30 — slower, in the name of reproducing it.  It now tracks the old
schedule to within one line's cost at every count from 2 to 60.

69 tests in `test_irc_fragment_pacing.py`, 8 further mutants killed.

### And a test that was passing by the clock

Chasing the disconnect turned up three failures in
`test_xmpp_keepalive.py::TestFailureCountIsPerSession` that had nothing to do
with any of this — **and that a full-suite run had reported green a few hours
earlier on identical code.**

`_FakeClient.__init__` measures `_last_inbound` against the real
`time.monotonic()` (`now - 10_000` for a silent stream).  The driver then
replaces that clock with a simulated one starting at 0.0, so
`_stream_quiet_for` was computing `0.0 - (real_uptime - 10_000)`.  On a host
up for less than about 2.8 hours that is positive and the stream reads as
silent, which is what the test needs.  Past that it goes negative, the stream
reads as busy, the probe is skipped and the counter never climbs.

So those tests passed or failed **according to the machine's uptime**.  The
v10.25.0 release note in this file claimed "3053 passed" and that was luck,
not evidence: the same commit checked out clean and re-run reports 3050 passed
and 3 failed.  Corrected here rather than quietly.

`_run_loop` in the same file had always rebased `_last_inbound` onto the
collapsed clock and said why.  The other two drivers never did.  They do now,
and the fix is verified against simulated uptimes of 500 000 and 5 000 000
seconds as well as the real one — a fourth test, in the second driver, was
failing at the higher values.

Full suite 3069 passed / 44 skipped / 1 xfailed.

---

## v10.25.0 — the handshake was mostly this client sleeping

*2026-09-05.  `VERSION → 10.25.0`.  `otrv4_core` unchanged at 0.10.28.*

First full two-handset run of v10.24.1 on irc.postman.i2p reached **SMP
VERIFIED** — the responder bug is fixed and the staged DAKE output works. It
took seventeen minutes, and about **ten of those were this client sleeping
between IRC lines.** Not I2P latency, not the PQC computation.

### Where the time went

A 12 KiB SMP2 is 48 IRC lines. The I2P path slept 6s after every second
fragment — an average of 3.15s a line — while the clearnet path in the same
function had always used the model mainstream ircds actually implement: a
leaky bucket, each line costing a fixed penalty, the allowance refilling one
second per second, at 2.0s a line with a burst. The overlay path was paying
roughly double, with no reason recorded.

The model predicts the observed log closely: SMP1 at 23 fragments predicts
69s, and the handset shows 75s between "Challenge sent" and the send
finishing. That agreement is why the rest of this is arithmetic rather than
hope.

| | fragments | pacing |
|---|---|---|
| before (fixed 380, 6s/2 lines) | 198 | 9.8 min |
| `safe` (the old rate, kept) | 185 | 9.3 min |
| **`normal` (default, ircd penalty)** | **185** | **5.7 min** |
| `fast` | 185 | 2.6 min |
| `turbo` | 185 | 1.1 min |

### `/fragrate`

The sweet spot for a given server cannot be derived, only found. `/fragrate`
reports what the last multi-fragment send actually achieved, so a rate can be
raised, tried on a real handshake, and kept or reverted **on evidence**. In
memory only, like everything else this client holds.

`fast` and `turbo` are above the standard ircd penalty and say so when
selected. If the server complains — `Excess Flood`, `Max SendQ exceeded`,
`throttl`, and the rest — the client drops to `safe` immediately, says why,
and **never raises it again on its own**: a server that threw us off once will
do it again, and an automatic recovery would rediscover the limit the
expensive way, mid-handshake.

### A latent bug found on the way

The fragment size was a fixed 380 for every I2P line. The binding limit is not
the line we send, it is the one the **recipient** sees —
`:nick!user@host PRIVMSG target :<fragment>` — and the prefix is added by the
server after we hand the line over.

380 was sized for a worst case that it did not actually cover. With a
thirty-character nick sending to a thirty-character target over a b32 host
cloak the line comes to **520 bytes**, and the server truncates it — taking
the fragment's terminating `.` with it and corrupting the message. It has not
bitten because the nicks in use are short (the tested session had 31 bytes of
headroom), but it was there.

The size is now computed: from the prefix the server echoes back with our own
JOIN when we have it, and from our nick plus a worst-case `user@host` when we
do not. For the tested session that is 403 rather than 380 — 13 fewer
fragments across the handshake.

The first attempt at this had the same bug in a new place: `max(380,
computed)` still returned 380 when the real limit was 364. A floor may be a
fallback for not knowing; it may never override knowing. Caught by a test,
not by review.

### And a docstring that claimed a protection that does not exist

`OTRMessageFragmenter.fragment` said every multi-fragment message was padded
to a uniform fragment count so an observer could not tell DAKE1 from DAKE3 by
counting IRC lines. No such padding is implemented and no `MIN_FRAGMENTS`
constant exists anywhere in the file. The claim described an intention, and a
reader checking whether the traffic pattern was protected would have found the
answer and been wrong.

The claim is removed rather than the padding added: padding every message to
48 fragments costs more than this whole release saves. It is now recorded as a
known limitation. On I2P the fragment count is visible to the IRC server and
to nobody else.

### Tests

`test_irc_fragment_pacing.py`, 53 tests, 12 mutants killed. Three of those
mutants survived the first attempt — the ceiling masked the bare-nick check,
the inter-line floor masked the bucket cap, and nothing pinned the safety
margin at all — and the notes on those tests say so, because a test that
cannot fail is worse than no test.

Full suite 3053 passed / 44 skipped / 1 xfailed — **and that figure was
wrong**: three tests in `test_xmpp_keepalive.py` pass or fail according to the
host's uptime, and that run happened to be inside the window where they pass.
Re-run on a clean checkout the same commit reports 3050 passed and 3 failed.
See v10.25.1.

**Not hardware-tested.** The arithmetic matches the observed handshake, but
whether irc.postman.i2p tolerates the new default is exactly the thing only a
real run can answer. `docs/TWO_DEVICE_TEST.md` section 7 says how to find out
without losing a session to it.

---

## v10.24.1 — a nick is not an identity, and the client now says so

*2026-09-05.  `VERSION → 10.24.1`.  `otrv4_core` unchanged at 0.10.28.*

Follow-up to v10.24.0, raised in review of it.  Sessions now survive a
transport reconnect, which makes one confusion **likelier, not rarer**: a peer
comes back under a different IRC nick, the preserved session is keyed by the
old one, and nothing matches.  Both ways that showed up were silent.

**An encrypted message from a nick with no session.**
`_handle_data_message` opened with a bare `return`.  The message was dropped
and nothing was printed — indistinguishable from the peer having said nothing.

**A live nick change.**  The server says `OldNick` is now `NewNick`; the
client updated the channel user list and the OTRv4+ marker and said nothing
about the encrypted session it holds under the old name.

Now:

```
🔴 OTR SESSION NOT CARRIED OVER
   IronFenrir is now SwiftOmega. The encrypted session stays with
   IronFenrir: keys follow the handshake that made them, not a name the
   server has just reassigned.
   Run  /otr SwiftOmega  to start a new session with them, then compare the
   fingerprint against the one pinned for IronFenrir before you trust it.
   /endotr IronFenrir  clears the old session when you no longer want it.
```

**The session is not moved, and that is the feature.**  Following a rename
would mean encrypting to whoever holds a name now, and the server hands names
out and takes them back — the one mistake that turns a preserved session into
a leak.  A new DAKE is required.  A test asserts the re-key does not happen,
and a mutant that adds it is caught.

**The two messages differ in what they claim, on purpose.**  On the live-NICK
path the server told us authoritatively that one connection changed name, so
that message names both nicks.  On the undecryptable-message path there is no
evidence at all about the sender — the message did not decrypt — so it reports
only what is true: no session for this nick, sessions held for these others,
and *if* this is one of them, their keys stayed behind.  A guess printed as a
fact, next to a fingerprint the user is about to rely on, is worse than
silence.

The trigger is a message from an unauthenticated stranger, so the warning is
once per nick and the set of warned nicks is bounded at 64.  Establishing a
session clears that nick's entry, so a peer who later loses a session is
reported again rather than going quiet for the rest of the process.

24 tests in `test_irc_nick_session_diagnostic.py`, 8 mutants killed —
including the silent drop returning, the session being re-keyed onto the new
nick, and a hostile nick's terminal escapes reaching the panel.

Still not hardware-tested; this is step 7 of `docs/TWO_DEVICE_TEST.md`.

---

## v10.24.0 — the responder could not answer, and a tunnel blip killed the session

*2026-09-05.  `VERSION → 10.24.0`.  `otrv4_core` unchanged at 0.10.28.*

Two real-device failures and a handshake that was hard to read.

### 1. "Could not answer the held request: ValueError"

Two handsets. The receiving side got all the way through the guided flow —
consent prompt, `y`, hidden passphrase entry — and then:

```
🔐 Passphrase stored – verifying...
🔐 Could not answer the held request: ValueError
```

**Root cause.** `_consume_secret_line` stored the passphrase with
`session_manager.smp_storage.set_secret(...)`.  That call writes the file and
stops there.  The engine copy — the one
`resume_held_smp1_generate_smp2()` reads — was never bound, so Rust failed
closed with

```
SMP protocol: secret still not set: cannot answer the held SMP1
```

which the PyO3 wrapper raises as `ValueError`.  Reproduced exactly against the
real engine in `tests/test_irc_smp_responder_resume.py`.

The initiator never showed it because `_start_smp` binds the secret itself on
the way past.  One path bound and the other did not; the asymmetry was the
whole defect.  `set_smp_secret` is the two-layer write — storage **and**
engine — and is what the XMPP client has always called here.  Binding twice on
the initiator path is deliberate: `session.set_smp_secret` permits a rebind in
`IDLE` and `SECRET_REQUIRED`, and one extra SHAKE-256 stretch is a better
trade than two paths that differ.

**The diagnostic was the second defect.** The handler printed
`type(exc).__name__`, turning a sentence that says exactly what is wrong into
the word "ValueError" — and cost a two-handset session to work out.  It now
prints the engine's own reason, sanitised and length-capped.  Every string
raised on that path is a fixed literal in `Rust/src/smp.rs` and the passphrase
is not an argument to any call made there.

Three smaller repairs alongside it:

- `_resume_smp` refuses when the flow holds no request, so a second `y` or a
  post-decline resume says so rather than surfacing an engine error.
- A failed resume returns the flow to `IDLE`, not `FAILED`: nothing was
  compared, so nothing failed, and the user can retry cleanly.
- `Session.resume_held_smp1` asks `has_held_smp1()` before consuming and
  clears `_smp_secret_required` **after** the engine has produced the answer.
  Clearing it first left the session claiming no request was outstanding while
  the engine still held one.

`_redact_secret` is new: on the one path where an error is reported while the
passphrase is still in scope, the message is scrubbed first.  Nothing there is
known to quote its argument — "known" being a property of today's code.

### 2. A SAM tunnel blip destroyed every encrypted session

The I2P tunnel dropped, IRC went with it, and the OTR session became unusable;
the only way back was `/quit` and a full restart.

`_try_reconnect` was doing it on purpose: `ratchet.zeroize()` on every session,
the root and chain keys wiped by hand, then `session_manager.sessions.clear()`.

**A transport interruption is not a security boundary.** The XMPP client has
never treated it as one — `_on_disconnected` drops trades and presence,
rebuilds the tunnel, reconnects the stream and leaves `self.otr.sessions`
untouched.  The double ratchet is a property of the two peers, not of the
socket that carried the bytes.  IRC now matches.

**Kept:** the session objects, and with them the ratchet, root and chain keys,
message counters, the pinned fingerprint and the SMP state.  The identity key
was never touched here and still is not, so a reconnect does not look like a
new person.

**Dropped, each for its own reason:** half-reassembled inbound messages (their
remaining fragments died with the socket, and keeping the prefix means the
next connection's fragments get appended to it); an armed passphrase prompt
(it must not outlive the thing it was armed for — the other half of INV-06);
a pending consent question.

**Replayed: nothing.**  Not a data message, not a fragment, not an SMP
message.  OTRv4 replay protection is not something to work around.

After the rejoin the client says what survived, because a padlock that came
through a transport drop with no explanation is a claim the user cannot check.
A verification that was part-way through is named, with what to do about it.
`/quit` still tears everything down — preserving across a blip must not become
preserving across a deliberate exit, and a test asserts it.

### 3. The handshake says which stage it is on

```
🔐 DAKE 1
🟢 OK
   waiting for their answer…
🔐 DAKE 2
🟢 OK
🔐 DAKE 3
🟢 OK
🟢 OTR SESSION READY
   DAKE 🦀 Rust | Ratchet 🦀 Rust | SMP 🐍 Python
```

The header and the verdict come from one call, made after the operation
returned.  That is structural rather than tidy: there is no code path that
prints a header on its own, so there is none that can print `OK` for a stage
that has not succeeded.  The initiator's stage 1 reports from the *result* of
the send — a DAKE1 that never left the socket is not a completed stage.  A
failure prints against its own number: `🔴 FAILED — reason`, sanitised.

Fragment counts are not deleted, they are moved: `detail` goes to
`self.debug`, which reaches the debug panel only under `DEBUG_MODE`.  The TOFU
wording is untouched and pinned by a test — *pinned* and *SMP verified* remain
different states.

### Tests

`test_irc_smp_responder_resume.py` (38), `test_irc_reconnect_preserves_otr.py`
(36), `test_irc_dake_stages.py` (33).  The responder file drives the real
`otrv4_core.RustSMP` rather than a stubbed manager — a stub cannot express
this bug, which is why the c3070e7 suite was green throughout — and enters at
`handle_chat_message`, where the user enters.  13 of its tests fail against
v10.23.2.  16 mutants killed across the three areas, including the storage-only
write, the resume guard, the fail-open session check, `OK` printed regardless
of outcome, and the initiator reporting `OK` without checking the send.

Two-handset re-test of all three is still outstanding, and `docs/TWO_DEVICE_TEST.md` is new: it says what the suite proves, what it cannot (the Termux hidden read, a real SAM tunnel dropping, a resumed ratchet actually carrying messages), and the order to check them in.

---

## v10.23.2 — the guided /smp existed and was unreachable

*2026-09-05.  `VERSION → 10.23.2`.  `otrv4_core` unchanged at 0.10.28.*

v10.23.0 shipped the guided SMP flow for the IRC client.  On a handset it did
nothing:

```
14:56:49 [sys]   Usage: /smp <command> [args]
14:57:07 [IronFenrir] ✅ SMP secret stored (🦀 Rust vault)
14:57:07 [IronFenrir] 🔐 Type  /smp start  to begin verification.
```

The masked prompt, the auto-start, the responder consent — all present, all
correct, none of it reachable.  `otrv4+.py` had **two** `/smp` dispatchers:
one in `OTRv4IRCClient.handle_command` and one in the
`EnhancedOTRv4IRCClient` override.  v10.23.0's branch went into the base
class.  The subclass claims `smp` before the `else` that delegates down, and
the subclass is the only class the program instantiates.

### What changed

**Bare `/smp` is handled in the class that runs.** Masked prompt, passphrase
stored in the Rust vault, verification started — one command, no second step.

**`/smp start` is the same thing.** It used to refuse with *"No SMP secret
stored — use `/smp <peer> <secret>` first"*, sending the user to the one
spelling that puts a shared passphrase in their own scrollback.  It now asks
for the passphrase when none is stored and starts when one is, exactly as the
XMPP client does.

**`/smp <secret>` verifies immediately** instead of storing and demanding
`/smp start`.  Nobody types that meaning "store but do not verify" — that is
`/smp-secret`.  It now also says the passphrase was echoed: the input line is
cleared on Enter, but a `script` capture recorded the keystrokes before the
erase, and saying nothing implies it was hidden.

**The dead dispatcher is gone.** 54 lines removed from
`OTRv4IRCClient.handle_command`, which also called `self._smp_verify` — a
method defined only on the subclass, so it would have raised `AttributeError`
had anything reached it.

**A passphrase is never asked for when there is nothing to verify.**
`_smp_session_ready` gates every spelling, fail-closed: a `session_manager`
that raises counts as not ready.  A prompt for a session that does not exist
is a shared secret typed for nothing, and the user cannot tell the difference.

### Why the tests passed on code nobody could run

`test_irc_guided_smp.py` binds the flow methods onto a stub and calls
`_smp_verify` directly.  Every assertion in it was true.  Not one went through
`handle_command`, so *"can a user get here by typing /smp"* was never asked.

`test_irc_smp_command_routing.py` (27 tests) starts at the typing: every case
enters through the real `handle_command` on the real class.  13 of them fail
against v10.23.1 and 12 more error on the helpers that did not exist.  8
mutants killed, including the guard failing open on an exception, the inline
form storing without starting, and the inline form going straight to
`_start_smp` — which would start a second SMP run while the engine is holding
a peer's SMP1, leaving the peer waiting on a message that never comes.  Two
structural tests assert that the base class does not claim `smp` again and
that the subclass routes to `_smp_verify` — because two dispatchers for one
command is the defect, not the branch that was wrong.

Not yet re-run on the two handsets.

---

## v10.23.1 — DAKE1 was not sent twice, it was printed twice

*2026-09-05.  `VERSION → 10.23.1`.  `otrv4_core` unchanged at 0.10.28.*

From a handset, mid-handshake:

```
2026-09-05 14:52:59 [IronFenrir] 🔑 Starting OTR session with IronFenrir…
2026-09-05 14:53:50 [IronFenrir] 🔑 DAKE1 → sent - waiting for response…
──────────────── 🔴IronFenrir ─────────────────
2026-09-05 14:52:59 [IronFenrir] 🔑 Starting OTR session with IronFenrir…
2026-09-05 14:53:50 [IronFenrir] 🔑 DAKE1 → sent - waiting for response…
──────────────── live ────────────────
```

*"strange to be sending DAKE 1 twice"*.  It was sent once.  The timestamps are
identical, and a real second send carries a new one; the panel header and the
`live` separator bracketing the second copy are what `_switch_panel` prints
when you enter a tab.

`_switch_panel` replays a tab's whole buffer, and its only guard was *does this
panel exist*.  So being asked to switch to the tab already focused reprinted
it.  The inbound DAKE2's first fragment did exactly that: `_on_first_fragment`
computed `if _in_channel or _cur == s` — a condition that asks, in as many
words, to switch to the tab it is already on — while the initiator sat on the
peer's tab watching the handshake.

**The guard is in `_switch_panel`, not at the call site.** Fifteen call sites;
three of them checked `active_panel != peer` first and twelve did not, which is
the ratio that says the check belongs in the callee.  Switching to the active
tab is now a no-op returning `True` — `True` because `/switch` reads `False` as
*no such panel* and retries with a `#` prefix.  The one caller that should
still redraw the current tab is `/switch` itself, typed by a user who has
scrolled away, and it passes the new `force=True`.  The redundant clause in
`_on_first_fragment` is gone as well: leaving it would be a trap for whoever
removes `force` later.

Why a display bug is in the changelog at all: the panel is the only account the
user has of what the protocol did.  A client that shows a handshake step twice
when it happened once teaches the reader to discount duplicates — and a real
duplicate (a glare, a replay, a second initiator) is something they need to
see.

16 tests in `test_irc_panel_replay.py`, 5 mutants killed: guard deleted, guard
returning `False`, `force` defaulting to `True`, `force` ignored, and the old
`or _cur == s` restored.  Not yet re-run on the two handsets.

---

## v10.23.0 — the IRC client finally has the guided SMP flow

*2026-09-05.  `VERSION → 10.23.0`.  `otrv4_core` unchanged at 0.10.28.*

From a handset screenshot of an IRC session with `GlacialWolf`: a y/n trust
prompt on first contact, then *"Type `/smp` when you are ready to verify. It
will ask for the passphrase"* — followed, when you actually type `/smp`, by
*"Type `/smp <passphrase>` (it will be visible on this terminal)"*.

The client was promising a prompt it did not have. `set_input_mask()` had
existed since v10.15 with **no caller anywhere in the file**.

### Three gaps, all closed by reusing the XMPP machinery

**First contact pins instead of asking.** `Trust this fingerprint? Type y or n`
asked a question nobody can answer — there is nothing to compare against on
first contact — and it was *armed by a remote DAKE*, which is the shape INV-06
exists to keep out of the client. A **changed** fingerprint is now reported
loudly, left untrusted and never auto-accepted (INV-11); clearing it stays a
deliberate `/trust-reset`. INV-10 is untouched: nothing is written to disk, so
the pin lives for the session.

**Bare `/smp` asks, hidden.** Masked read, and the mask is lifted on every
exit — accepted, cancelled, too short, too long, storage failure. Four
parametrised cases plus a monkeypatched failure, because a mask left on hides
the user's ordinary chat and `_secret_request` left set makes their next line a
passphrase.

**The responder gets asked.** A peer's SMP1 with no stored passphrase was
parked by the engine and nothing surfaced it, so verification could only ever
be driven from one side. The consent prompt now appears, `y` opens the
passphrase read, and the answer **resumes the held SMP1** rather than
restarting — no second round trip over I2P.

### Why it imports `SmpFlow` instead of reimplementing it

INV-06 is the property that a remote peer may make the client ASK for the
passphrase but never make the next typed line BECOME one. In `SmpFlow` that is
structural — there is no edge from a remote transition into `AWAITING_SECRET`.
A second copy of the logic in the IRC client would have been a second chance to
get it wrong.

### The coverage that was asked for in the audit and never shipped

`docs/SMP_UX_AUDIT.md` §7 item 4: *"IRC. Remove the remotely-armed generic capture
and extend INV-06's test to cover `otrv4+.py`."* The removal shipped in v10.15.
The coverage did not — `test_no_remote_input_capture.py` walks
`otrv4plus_xmpp.py` only, which is how this client could grow a masked read
with nobody checking what could reach it.

`tests/test_irc_guided_smp.py` now walks `otrv4+.py`'s inbound call graph from
eight entry points and asserts none reaches `_arm_secret_prompt` — and that the
two local paths do, because a reachability check that passes because nothing
reaches the armer at all is worthless. INV-06 lists both clients.

### Also

The passphrase length bounds lived in `otrv4plus_xmpp.py` only, so the IRC
client enforced **none** and took whatever was typed. `SMP_MIN_LEN` and
`SMP_MAX_LEN` are now defined in the engine and re-exported by the XMPP client,
because two clients disagreeing about how long a shared secret may be is a way
for one side to store something the other refuses.

### Verification

Python suite **2817 passed, 0 failed**. 53 new tests. Seven mutations — consent
prompt arming the read directly, mask never lifted, no length bounds, a changed
fingerprint auto-accepted, the old visible-typing advice returning, an ordinary
message at the consent prompt swallowed as consent, and the prompt not re-armed
after a non-answer — all seven killed. The sixth survived the first pass: I had
no test that an ordinary message at the consent prompt stays ordinary, which is
precisely what that prompt promises.

**Not tested between two handsets.** The flow was driven end to end against a
stub — initiator, responder, decline, cancel — but a real two-device run is
what would show whether the masked read behaves in Termux's raw mode.

---

## v10.22.0 — the chat prefix now says what protected the message

*2026-09-05.  `VERSION → 10.22.0`.  Display only; no protocol or wire change.*

From a handset screenshot: an SMP-verified session showed

```
[otr] <bob@xmpp-elite.i2p> ohhh lala
```

with `[otr]` in green, and nothing else on the line said the message was
encrypted or that the peer's identity had been proved. The reassurance was a
colour, and only a colour.

| | |
|---|---|
| 🔐 `[otr]` blue | encrypted **and** SMP-verified |
| 🔒 `[otr]` yellow | encrypted, identity **not** verified |

**Two padlocks, not one.** An unverified session really is encrypted, so a
padlock there is not a lie — but if it were the *same* padlock, a reader who
never ran SMP would get exactly the reassurance of one who did, which is worse
than no padlock at all. The glyph differs and the colour differs, because
either alone is weak: emoji are small on a handset, and colour is invisible to
some readers. Tests assert the two differ under ANSI-stripping *and* under
glyph-stripping, so a change that collapses one signal fails even while the
other still distinguishes them.

**The colours are the project's own, and the old one was wrong.**
`UIConstants.SECURITY_ICONS` says 🟡 yellow is `ENCRYPTED`, 🟢 green is
`FINGERPRINT` — pinned but *not* SMP-verified — and 🔵 blue is `SMP_VERIFIED`.
The prefix was using green for the strongest state, so the tab bar and the
message prefix were making different claims with the same colour. It is blue
now, which is also the colour of the existing `🔐 [smp]` marker.

**The half that would have been a security regression.** `_log_line_for_file`
is an allowlist (INV-03) that redacts message bodies by matching
`[otr] <peer> body`. A prefix glyph not listed in `_LOG_MARKERS` stops
`_strip_log_markers` removing it, the pattern then fails to match, and every
received message goes to the session log in plaintext. Both padlocks were
already in that tuple — checked before the change, not after — and a test now
derives the glyphs from the prefixes themselves and asserts each is registered,
so a third state with a new glyph fails here rather than in production.

Also: the message body is `_sanitise`'d in both states. It always was, but the
old branch structure made that easy to miss on a read, and a test now pins it —
a padlock must not arrive alongside a relaxation somewhere else.

### Verification

Python suite **2761 passed, 0 failed**. 18 new tests. Six mutations — same
padlock for both, differ by colour only, differ by glyph only, an unregistered
glyph, green for verified, and a prefix that ignores the SMP state — all six
killed.

**Not seen on a handset yet.** Whether 🔐 and 🔒 are actually distinguishable
in Termux's font at that size is the one thing only the device can answer; the
colour difference is the backstop if they are not.

---

## v10.21.1 — the payment URI was encoded in the QR and shown nowhere

*2026-09-05.  `VERSION → 10.21.1`.  Display only; no protocol or wire change.*

Reported on review of the v10.21.0 notes, and correct: the release said the QR
was generated from the `monero:` URI and sized for scanning, but it did not say
the URI itself was displayed — **because it was not**.

A reader whose wallet could not scan fell back to the bare address and
**silently lost the amount**. They would have had to be told it separately and
type it in, which is the sort of gap that produces a payment for the wrong
number without anyone noticing it went wrong.

There are three ways a wallet might take a payment, and the client cannot know
which one the reader has, so all three are now on screen:

1. **scan the QR** — easiest, and it carries the amount;
2. **copy the address** — works when the wallet cannot scan;
3. **copy the payment URI** — keeps the amount when the wallet understands
   `monero:` URIs but you cannot scan.

```
🔐 [tip] bob@example.i2p's Monero address:
📸 scan this, or copy the text below:
   [QR]

📬 address:
   8B…
🔗 payment URI (keeps the amount):
   monero:8B…?tx_amount=0.01
💰 amount: 0.01 XMR
📝 note: thanks for the call test
[tip] this client sends nothing — pay from your own wallet, and check the
      address before you do
```

**The order is reversed from v10.21.0, and that is the other half of the fix.**
The copyable text now comes *after* the QR. A 95-character address makes a
symbol about 22 rows tall; with the address above it, the address scrolled off
the top of a handset terminal and the last thing on screen was a caveat. What
you want to select should still be visible.

The amount is also a labelled field now rather than a clause inside the header
sentence. An amount that is not a plain decimal is still displayed — it is what
the peer claimed — but it is kept out of both the QR and the URI, and the line
says why.

Rendering moved out of `_on_response` into `format_address_block`, a pure
function, so it is tested on its output rather than through a manager's notify
strings.

### Verification

Python suite **2743 passed, 0 failed**. 10 new tests. Five mutations run
against the new display guarantees — drop the URI line, put the text back above
the QR, silently drop a hostile amount, let a hostile amount into the URI, move
the caveat off the end — all five killed. The ordering mutant survived the
first attempt: the test looked for the last line *containing* the address, and
the URI line contains it too, so moving the bare address above the QR still
passed. It now looks for the line that holds the address on its own.

---

## v10.21.0 — `/tip`: relay a Monero address, and only an address

*2026-09-05.  `VERSION → 10.21.0`.  `otrv4_core` unchanged at 0.10.28 — again
no Rust in this release.  One optional new dependency, `segno`, for QR codes.*

`otrv4plus_tip.py` asks a verified peer for their Monero address and shows it
as text and as a scannable QR. **It sends no money.** `/tip` is short for "ask
where to tip you"; the transfer is something you do afterwards in your own
wallet, looking at the address. Same courier posture as v10.20.0's trade
module, in a much smaller shape — one string instead of a state machine.

```
/setxmr <address>     store your own, persisted 0600
/setxmr clear         stop answering
/tip                  status
/tip <amount> [note]  ask a verified peer
/tipreply             answer a request that arrived before you configured one
```

### The interactive prompt in the specification is not implemented

The brief asked that an inbound request from a peer with no address configured
prompt the local user to type one, reading their next line.

That is the mechanism INV-06 forbids. `_apply_tofu` once ended by setting
`_pending[peer] = "smp_secret"`, so a peer who completed a DAKE could make the
user's next keystrokes mean something they had not chosen;
`tests/test_no_remote_input_capture.py` exists because of it. The address is
public and not worth protecting — **the mechanism is the problem, not the
payload**, and here the captured line would be *transmitted* rather than merely
stored. It might be a passphrase, or a message meant for someone else.

So an unanswerable request is reported and nothing is sent. The user answers
with `/setxmr <address>` then `/tipreply`: two deliberate keystrokes, both
locally initiated, neither of which a peer can cause. A test asserts the module
contains no reference to `input`, `getpass` or `stdin` at all.

### A real bug the tests caught

`_AMOUNT_RE` was `^\d{1,20}(\.\d{1,12})?$`. **Python's `\d` is Unicode-aware
for `str` patterns**, so it accepts Arabic-Indic `١٢٣` and every other decimal
digit range — and the amount is concatenated into a `monero:` URI that a wallet
scanner parses. Now `[0-9]`, explicitly. Found by a parametrised test, not by
review, and the comment in the source says so.

### A new engine hook, deliberately narrow

TLV type `0x0020` (above OTRv4's allocated `0x0000`–`0x0009`), routed to a
registered handler. `register_tlv_handler` refuses every type outside a
one-element allowlist, because a forwarding hook that accepts anything is how
an unreviewed second protocol gets bolted onto a session. `send_tlv` is
fail-closed to match: it will not open a session, will not queue, and will not
fall back to plaintext — a feature TLV that started a DAKE would hand a peer a
handshake they never asked for.

### The rest

- **INV-26 gates both branches**, and the response direction matters most: a
  response is a string the client is about to show the user as somewhere to
  send money.
- **No validation of the address.** Carried verbatim, any shape. An opinion
  about Monero's address format is one that starts rejecting valid addresses at
  a hard fork. The one rejected shape is an address containing a space, and not
  as validation — a space means two things were pasted, and sending half an
  address is worse than refusing.
- **Your address persists 0600; a peer's never touches disk** and goes on
  disconnect and `/quit`.
- **Nothing reaches the session log.** `tip` is absent from `_LOG_SAFE_TAGS`:
  an address is public, but a log of who asked whom for which address is a
  record of who paid whom.
- **`segno` is optional.** Missing library, or any exception from it, falls
  back to the plain address plus a one-line install hint — a QR is a nicety and
  a missing nicety must not withhold what the user actually needs. `error="l"`
  and `compact=True` bring a 95-character address down to 22×43, which fits a
  handset; a QR you have to scroll is not scannable.

### Verification

Python suite **2733 passed, 0 failed** on 3.12. 103 new tests. Six mutations
run against the security properties; four were killed on the first pass and two
survived — both because the tests I had written for them could not fail (the
URI is encoded into the QR image and never printed, so grepping the output for
`monero:` proved nothing; and the receiving party in the persistence test had no
store file to write to). Both tests were rewritten and both mutants then died.

**Not tested between two devices yet.** The QR has not been scanned by a real
wallet.

---

## v10.20.0 — a courier for multisig coordination, and no Monero code at all

*2026-09-05.  `VERSION → 10.20.0`.  `otrv4_core` stays at 0.10.28: there is no
Rust change in this release, and that is the headline rather than an omission.*

`docs/MONERO_ESCROW_AUDIT.md` looked at putting Monero's multisig cryptography in
the Rust core and recommended against it. `monero-serai` is `0.1.4-alpha` from
May 2023 with every version yanked; its successor `monero-oxide` implements
multisig as **FROST** (`modular-frost 0.11`), which produces wallets
`monero-wallet-cli` cannot create, join or spend from; native Monero multisig
is experimental, off by default, and its enabling flag cannot be set over RPC;
and FCMP++ removes CLSAG, with the stressnet not supporting multisig at all.

So the client became a **courier** instead. It relays opaque base64 between two
Monero wallets the users run themselves, and holds no Monero code. No
Ed25519, no curve25519-dalek, no FROST, no consensus-coupled transaction
format, no MSRV bump, and nothing new that can panic inside a `panic = "abort"`
process while funds sit in a half-built multisig.

### What shipped

`otrv4plus_trade.py`, plus routing and six subcommands in the XMPP client:

```
/trade                    list open trades
/trade init <terms>       propose to the verified peer
/trade accept | decline   answer a proposal
/trade blob <base64>      relay one blob from your wallet
/trade confirm | cancel
```

Framing is `?OTRv4-TRADE:VERB:version|trade_id|seq|fields`, dispatched exactly
like `?OTRv4-FILE:` and travelling inside the established session — if the OTR
channel is unavailable the message is dropped, never downgraded. XMPP only,
same as file transfer; IRC's 510-byte lines make it pointless there.

### The two invariants this rests on

**INV-25 — it is not a wallet.** No wallet file is opened, no seed or spend or
view key read, no address derived, nothing signed. A blob is checked for
base64 alphabet and length and passed through verbatim; it is never parsed,
because parsing is the first step toward interpreting. The module's import
list is asserted *exactly* — `base64`, `hashlib`, `re`, `secrets`, `time`,
`typing` — so it cannot reach a daemon or a wallet at all, and its identifiers
are walked for anything key-, network- or wallet-shaped. This is INV-08 in its
strongest form: the keys do not cross the PyO3 boundary because they never
enter the process.

**INV-26 — no trade on an unverified or changed peer.** `is_smp_verified` is
checked on **every** message in both directions, not once when the trade
opens: a trade agreed at 09:00 and still running at 14:00 would otherwise span
five hours in which a session teardown goes unnoticed while blobs keep
flowing. Fail-closed like INV-12 — a predicate that raises counts as
unverified. The peer's fingerprint is bound at trade creation and re-checked
with it; a change cancels the trade and never re-pins (INV-11). Binding is to
the fingerprint and never to the I2P destination, which is `TRANSIENT` and
changes every session by design.

### Other properties, each because of a specific failure mode

- **Terms-hash echo.** The responder echoes a hash of the terms it read. A
  mismatch stops the trade rather than reconciling silently — the terms are
  the trade.
- **Strictly increasing sequence numbers** per direction. The concrete case:
  an ACCEPT captured and replayed after a CANCEL would otherwise put the
  proposer back into ACTIVE with no counterparty.
- **Trade id checked before the sequence advances.** The other order would let
  an unrelated id burn the replay window and wedge the trade.
- **24 KiB blob cap**, refused up front rather than sent and throttled halfway.
  This is a rate-limit constraint and a test derives it from the XMPP client's
  own `_RATE_MAX` so the two files cannot drift apart. Bigger blobs
  (`export_multisig_info` on a busy wallet, a large signed tx set) do not fit;
  the fix is to route them through the file-transfer engine, which already
  solved this, and that is deliberately not in this version.
- **Nothing reaches the session log.** `trade` is deliberately absent from
  `_LOG_SAFE_TAGS`, so every `[trade]` line is redacted by the INV-03
  allowlist rather than by a rule someone remembered. A blob is sensitive —
  the 2021 Monero disclosure included view-secret-key recovery by an
  eavesdropper on the setup exchange — and a test pins the tag's absence,
  because the obvious "improvement" is to add it so the transcript reads
  better.
- **State is in memory only**, cleared on disconnect, `/quit` and process
  exit. No resume: a trade restored from a file would mean trusting that file
  about who the counterparty was and how far it had got.
- **Terminal escapes stripped** from peer-supplied terms and reasons before
  anything prints them.

### No arbitration service

The project does not act as an arbitrator and ships no arbitrator key. 2-of-3
works — the third party runs a trade session like anyone else — but this
client holds none of the three keys, and a test asserts there is no code path
that could. That is a deliberate decision on legal grounds: holding one of
three keys is the part of an escrow design most likely to be read as a
financial activity.

### What it does not do, stated plainly

It cannot tell you a multisig address was formed from the right keys, that a
payment landed, or that a signature is valid. Your wallet does. Comparing the
multisig address with your counterparty out of band is the one check nothing
here can do for you, and [docs/TRADE.md](docs/TRADE.md) says so at the step where it
matters. This is a real limitation, and it is the price of the client not
becoming a wallet.

### Verification

Python suite **2627 passed, 0 failed, 43 skipped, 1 xfailed** on 3.12. 86 new
tests in `tests/test_trade_courier.py`. Six mutations run against the security
properties — SMP gate per-message, fingerprint re-pin, replay window, terms
hash, check ordering, blob cap — all six killed; the blob-cap mutant survived
the first attempt because the test tracked the constant instead of pinning it,
which is why the cap now derives from `_RATE_MAX`.

Two test stubs (`test_xmpp_keepalive.py`, `test_xmpp_session_lifecycle.py`)
gained `_clear_trades`, since the disconnect path now calls it.

**Not live-tested between wallets.** Nothing here has carried a real
`prepare_multisig` blob between two `monero-wallet-cli` instances yet. The
next step is [docs/TRADE.md](docs/TRADE.md)'s runbook on stagenet, by hand, on the two
handsets — which is also what will tell us whether 24 KiB is the right cap.

---

## v10.19.0 — PyO3 0.29 for GHSA-36hh-v3qg-5jq4, and IRC scrollback stops outliving the connection

*2026-09-05.  `VERSION → 10.19.0`, `otrv4_core 0.10.28`, `pyo3 0.24.2 → 0.29.2`.*

Two unrelated pieces of work that both landed on the same boundary between
"what the code says" and "what actually ships".

### PyO3 GHSA-36hh-v3qg-5jq4 — audited first, then upgraded

`BoundListIterator` and `BoundTupleIterator` computed `index + n` in
`Iterator::nth` / `DoubleEndedIterator::nth_back` before bounds-checking it and
then read the element with `get_item_unchecked`: `nth` can wrap and re-yield
from the front, `nth_back` can underflow and read past the storage. CVSS 8.7,
CWE-125, fixed in pyo3 0.29.0.

**Not reachable from OTRv4+.** The entire Python→Rust surface of `otrv4_core` is
`&[u8]`, `&str`, `u32`/`u64`, `bool`, `&Bound<PyByteArray>`, `&Bound<PyAny>` and
opaque pyclass handles. `PyList` and `PyTuple` appear nowhere in the crate;
`nth`, `nth_back` and `step_by` are called on nothing. There is no Python
sequence for the vulnerable iterators to walk. Severity for this project:
informational.

**Upgraded anyway**, to 0.29.2, because an unreachable bug in the boundary layer
is one refactor from reachable and the upgrade was clean: MSRV 1.83 against our
declared 1.85, `abi3-py39` still offered, and four transitive dependencies
*removed* (`indoc`, `unindent`, `memoffset`, `rustversion`) with none added.

**One API change, two call sites.** `Bound::downcast` was renamed `Bound::cast`
(same signature, `CastError` for `DowncastError`) — `ratchet.rs:718`,
`voice.rs:458`. Nothing about ownership, lifetimes, conversions or exception
propagation changed, and no secret material moved.

**Rebuilt, not just re-locked.** The `.so` was rebuilt with
`--features extension-module` and installed before anything was tested against
it, `NOTICE` was regenerated from the new graph, and the boundary tests drive
the installed module rather than the source tree.

Also fixed while in there: `cargo clippy --all-targets` reported 88 pre-existing
`unwrap_used` errors and 3 warnings, all in `#[cfg(test)]` code, which had been
hiding real findings. `deny(clippy::unwrap_used)` is now
`cfg_attr(not(test), deny(...))` — the shipped crate keeps the ban, where a
panic aborts the whole Python process; test code is where an unwrap *should*
panic. Clippy is clean under `--all-targets` for the first time.

### IRC history stopped outliving the connection

Reported from a real session: the client dropped, reconnected in five seconds,
found its own previous session still holding the nick, renamed itself, and
replayed the entire previous conversation into the new one — three times, with
the unread badge climbing `system(53)` → `system(105)` → `system(158)` and the
nick going `AngryMouse` → `BrokenNexus` → `HollowNexus`.

Three separate causes, three fixes:

- **Unbounded, never-cleared history.** `ChatPanel.history` had no ceiling and
  nothing emptied it, so a tab switch replayed to the start of the process. Now
  capped at 1000 messages, and `_purge_scrollback()` empties every panel — plus
  the unread counters and the recent-user sets — at every boundary between one
  connection and the next: disconnect, reconnect, `/quit`, and process exit via
  `atexit`, so SIGINT and unhandled exceptions are covered too. The terminal's
  own saved scrollback is cleared as well (`\033[3J`, because on Termux the
  visible history *is* the scrollback) on `/quit`, process exit and `/clear` —
  but **not** on an automatic reconnect, where blanking the emulator would
  destroy the error messages the user is reading to find out what just
  happened.
- **A reconnect that raced the server.** The backoff started at 5s and doubled;
  five seconds is shorter than any server's ping timeout, so the reconnect
  arrived while the ghost still held the nick. Now a flat 30/60/90/120s.
- **A permanent rename on 433.** The client took a fresh random nick and kept
  it, so one dropped connection cost the user their identity. Now a temporary
  nick is taken only if registration has not completed, and up to four attempts
  are scheduled to reclaim the original once the ghost has timed out.

`/clear` now clears everything rather than just the active tab, without touching
the connection; `/clear <panel>` keeps the old single-tab behaviour.

Timestamps carry the date: `TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"`, one
constant replacing four copies of `"%H:%M:%S"`. A debug-log line that read
`12:34:56.` with nothing after the dot was fixed at the same time — `%f` is a
`datetime` directive, not a `time.strftime` one, so `[:-3]` had been trimming
the literal `%f`.

**Honest about what this is not.** A Python `str` cannot be scrubbed from
memory; it is immutable and may be interned. The purge drops the last reference
the client holds, which is what stops the conversation coming back on screen —
the bytes stay in freed heap until the allocator reuses them. INV-24 is recorded
as `PARTIAL` for that reason. Anything that must genuinely be destroyed is not
kept in a chat panel at all.

### Also

`No module named 'socks'` now says what to install. The engine's import guard
blamed file placement for every failure — "ensure `otrv4+.py`, the
`otrv4plus.py` symlink and `otrv4_core.so` are in this directory" — which sent a
tester chasing three files that were all present and correct. The module comes
from **PySocks**, and the PyPI project literally named `socks` is an empty
placeholder (version 0, "should be deleted soon") that installs nothing, so
`pip install socks` succeeded and changed nothing. The guard now names the
missing module and its actual distribution, and `import socks` in `otrv4+.py`
carries the same explanation plus a check that what it imported really is
PySocks.

### Verification

`cargo test` 111 passed. `cargo clippy --all-targets` clean, 0 errors, 0
warnings. Release `.so` rebuilt and installed. Python suite **2538 passed, 0
failed, 43 skipped, 1 xfailed** on Python 3.12. 117 new tests across four files:
`test_dependency_advisories.py` (25), `test_pyo3_boundary.py` (44 — hostile
input against the installed module), `test_irc_history_privacy.py` (35), `test_import_diagnostics.py` (13). Eight
mutations run against the new assertions, seven killed, one confirmed
semantically equivalent (`>` vs `>=` in the prune, where `overflow` is 0 at the
boundary either way).

**Not live-tested on the two handsets yet.** The IRC reconnect and nick-reclaim
paths need a real dropped connection against a real server to exercise; nothing
here claims transport verification that has not happened.

---

## v10.18.6 — building a Python extension with no `.so` is now an error

*2026-09-05.  `VERSION → 10.18.6`.  Build configuration only; no code change.*

v10.18.5 added a **warning** when `crt-static` would drop the cdylib. A second
Alpine report showed why that was not enough:

```
$ CC=clang cargo build --release --features extension-module,pq-rust
warning: dropping unsupported crate type `cdylib` for target `x86_64-unknown-linux-musl`
warning: `otrv4_core` (lib) generated 1 warning
    Finished `release` profile [optimized] target(s) in 0.15s
```

**`--features extension-module` means "build the Python extension".** Finishing
without one is not a success worth reporting, and a warning is not enough: it
scrolls past in several hundred lines of compile output looking exactly like
rustc's own `dropping unsupported crate type` line — which is the line that had
already gone unread twice.

So with that feature on, it is a hard error naming both the cause and the two
fixes. Without the feature — `cargo test`, which wants only the rlib — it stays
a warning, because failing there would take the Rust test suite with it.

**`cargo test` on Alpine hits the same root cause** and is now documented: the
test binary links libpython on purpose (that is why `extension-module` is not
in `default`), and under `-static-pie` the linker asks for a static libpython
Alpine does not ship — `cannot find -lpython3.12`. The same `-crt-static`
makes it a dynamic link that finds `libpython3.12.so`.

### A test that would have passed on a broken message

The build script is compiled standalone by the test suite. Plain `rustc`
defaults to an older edition, where inline format captures like `{fix}` render
as that **literal text** — so the message went out as `{fix}` and a test
looking only for the `cargo:warning=` prefix passed anyway. The test now
compiles with `--edition 2021` to match cargo, asserts the build script
compiles without warnings, and asserts no unrendered placeholder survives into
the output. The message itself uses positional arguments so it is correct under
any edition.

3 new tests (24 in the file). Two mutations killed — the hard error downgraded
to a warning, and the hard error made unconditional. A third, reverting to
inline captures, correctly **survives**: at edition 2021 it renders properly,
so it is equivalent rather than a defect. Fixing the test's edition removed
that whole class of bug.

---

## v10.18.5 — and on musl it now produces a `.so`, not just an `.rlib`

*2026-09-05.  `VERSION → 10.18.5`.  Build configuration only; no code change.*

v10.18.4 got the musl build to *compile*. It then hit a second problem, and
this one is quieter, because the build **succeeds**:

```
$ cp target/release/libotrv4_core.so ../otrv4_core.so
cp: cannot stat 'target/release/libotrv4_core.so': No such file or directory
$ ls target/release/libotrv4_core.*
target/release/libotrv4_core.d    target/release/libotrv4_core.rlib
```

**musl targets enable `crt-static` by default**, and rustc cannot build a
cdylib against a statically linked C runtime. So it drops the crate type,
prints `dropping unsupported crate type` in one line among several hundred
lines of compile output, and **exits 0**. The `.so` that the whole build step
exists to produce is simply absent, and the failure surfaces one command later
as a `cp` that cannot find its source — minutes and several steps from the
cause.

Verified rather than assumed: forcing `+crt-static` on this machine's own
target reproduces it exactly — `warning: dropping unsupported crate type
'cdylib'`, and only an `.rlib` in `target/release/`.

**Two changes.** `Rust/.cargo/config.toml` turns `crt-static` off for the four
musl triples, restoring the cdylib; the resulting `.so` links musl dynamically,
which is what a musl Python needs in order to load it. And `build.rs` now warns
when `crt-static` is on, naming both the consequence and the fix — because
cargo finds `.cargo/config.toml` by walking up from the invocation directory,
so it *can* be bypassed, and a silent bypass returns you to a `cp` that fails
for no visible reason.

The warning is a warning and not an error on purpose: `cargo test` wants only
the rlib, and failing the build there would take the Rust test suite with it.

10 tests (21 in the file), 3 mutations applied and killed: the override
removed, the flag set the wrong way round (`+crt-static`), and the build.rs
backstop disabled. The build script is compiled and run standalone against a
synthetic environment, so both the musl case and the ordinary case are checked
on a machine that has no musl toolchain.

---

## v10.18.4 — the Rust core builds on musl

*2026-09-05.  `VERSION → 10.18.4`.  Build configuration only; no code change.*

On Alpine, or any musl toolchain, the build died before compiling a single
line of Rust:

```
pqclean/common/compat.h:20:21: error: missing binary operator before token "("
   20 | #  if !__GNUC_PREREQ(7, 1) // at least GCC 7.1
error: failed to run custom build command for `pqcrypto-mlkem v0.1.1`
```

**`__GNUC_PREREQ` is a glibc macro.** `pqcrypto-mlkem` vendors PQClean, whose
`compat.h` includes `<features.h>` and then uses it. musl ships a
`<features.h>` that does not define it, so the preprocessor meets an undefined
identifier followed by `(` — which is not a valid `#if` expression. Nothing is
wrong with the checkout; it is an upstream assumption that glibc is the only
libc, and there is no fixed release to move to: 0.1.1 is the newest
`pqcrypto-mlkem` published.

**`Rust/.cargo/config.toml` now supplies the macro** for the four common musl
triples. Three things make that safe rather than a blunt override:

* The definition is **logically identical to glibc's own**. Verified by
  compiling and running both against each other — glibc's
  `((__GNUC__ << 16) + __GNUC_MINOR__ >= ((maj) << 16) + (min))` versus the
  space-free form — across every version either side of the 7.1 boundary the
  header tests.
* It is written **without spaces**, because `cc-rs` splits `CFLAGS` on
  whitespace and a single space would truncate it into fragments that are not
  valid flags.
* It is keyed to the **musl triples only**. `cc-rs` prefers `CFLAGS_<target>`
  over plain `CFLAGS`, so a glibc build never sees it and cannot pick up a
  macro-redefinition warning from it — which matters on a project that just
  spent a release getting the build silent.

`CC=clang` is an equally good workaround and is documented alongside: the
clang branch of that header avoids `__GNUC_PREREQ` entirely.

**One caveat worth knowing.** cargo finds `.cargo/config.toml` by walking up
from the directory it is *invoked* in, not from the manifest. So
`cargo build --manifest-path Rust/Cargo.toml` run at the repository root
silently skips the fix and fails exactly as before. The README's build steps
already `cd Rust` first; that is now stated as a requirement rather than a
habit.

11 tests, 5 mutations applied and killed — including one that survived the
first attempt: changing `>=` to `>` in the macro passed, because a fixed list
of low GCC versions never reaches the minor-number comparison at all
(`__GNUC__ > maj` short-circuits the `||`). The equivalence cases are derived
from the compiler's own version now, so the boundary is actually exercised.
The end-to-end test compiles PQClean's real `compat.h` with musl's behaviour
simulated — an empty `<features.h>` shadowing the real one — and asserts it
fails without the flag and succeeds with it.

---

## v10.18.3 — a wrong `--peer` now looks like a wrong `--peer`

*2026-09-05.  `VERSION → 10.18.3`.  Python only.  No protocol change.*

A device run was started with `--peer bob@xmpp-elite` — missing the `.i2p`.
Nothing about that address is malformed: one `@`, a non-empty local part, a
non-empty domain, so `_check_jid` passed it happily. What followed looked like
a protocol bug for the whole session, and **both people concluded the software
was broken at the other end**.

Here is what actually happened, in order:

1. `/otr` sent a DAKE to `bob@xmpp-elite`. The server bounced it —
   `Communication with remote domains is not enabled` — printed once, with no
   explanation, and the run carried on.
2. The *peer's* DAKE arrived and established a session under their **real**
   JID, `bob@xmpp-elite.i2p`. So the log showed ENCRYPTED, fingerprints, TOFU
   pinning and the full SMP exchange, all working.
3. `/smp` said `no encrypted session with bob@xmpp-elite. Run /otr first` —
   about an address that could never have one — while a fully verified session
   sat under the real JID.
4. The verified banner printed twice, once per identity.

Every one of those lines was individually correct. Together they told the user
everything except the one thing that mattered.

**Three places now say it.**

* **At startup**, before a single stanza goes out: if `--peer` and `--jid` are
  on different servers, both are printed side by side, and when one domain is
  a prefix of the other the missing part is named with the corrected command
  to type. Not fatal — federated XMPP across domains is ordinary and this
  client should not refuse it — but a mismatch is worth stopping to read.
* **When the server refuses the domain**, that is a definitive answer about
  the address rather than a transient failure, and it now says so: which
  domain was refused, that you are on a different one, the likely truncation,
  and that nothing sent to that address will arrive.
* **When a command reports no session**, it now names the session that *does*
  exist under another address. "Run /otr first" is sound advice unless `/otr`
  can never work, in which case it sends the user round the same loop.

15 tests, 3 mutations applied and killed: the startup warning removed, one of
the four no-session messages left without the hint, and the truncation
detection disabled.

---

## v10.18.2 — the Rust core builds silent, and `Cargo.toml` is valid TOML

*2026-09-04.  `VERSION → 10.18.2`.  No behaviour change intended; the wire
format, the key schedule and every derivation are byte-for-byte unchanged.*

`cargo build --release` emitted **10 warnings**. It now emits none, and
neither does `cargo clippy` or `cargo test`.

### The one that was not cosmetic: `Cargo.toml` was invalid TOML

```toml
ed448-goldilocks-plus = {
    version          = "0.16",
    ...
}
```

**TOML 1.0 forbids newlines inside `{ }`.** Cargo's own parser accepts them as
an extension, so `cargo build` never said a word — while `maturin build` died
before compiling anything:

```
Caused by: TOML parse error at line 151, column 26
invalid inline table
```

Verified by building with maturin 1.7.8 and 1.8.1 (fails before the fix,
succeeds after, and both carry the licence field). Anything else that reads
the manifest with a conformant parser — packaging tools, licence scanners,
SBOM generators — rejected the file outright, which for a project that has
just taken on a dual licence and needs its metadata read by other people's
tooling is worse than a warning. It is a dedicated `[dependencies.…]` table
now, valid everywhere, with the same one-field-per-line layout and the same
resolved dependency.

### Nine deprecated nonce constructions, two of which could panic

`Nonce::from_slice` is deprecated in the generic-array the tree resolves. It
also **panics** on a wrong length rather than failing to compile. Seven sites
already held a `[u8; NONCE_LEN]`, where the size is a type-level fact, and
became `Nonce::from`. The other two took a *slice* of peer- or
disk-supplied bytes:

* the identity record's nonce, from a file that syncs between devices;
* the file-transfer key envelope's nonce, straight off the wire.

Both had a length check above them, so neither could actually panic — but the
panic was one moved guard away, and `panic = "abort"` in release means a panic
is the process. They use `try_into` and refuse now, which is what the rest of
the parsing in those functions already does.

### The rest

* **`Dakeresult::success` reported as dead code.** It is not dead: all three
  callers are behind `legacy-dake-keys`. Gated to match them, so the warning
  stays meaningful for the day it becomes dead for real. `#[allow(dead_code)]`
  would have silenced that permanently.
* **Two clippy `erasing_op` *errors*** on `sig[0*57..1*57]` in `ring_sig.rs`.
  Arithmetically clippy is right; the intent is a uniform four-field table
  where `n*57..(n+1)*57` on every line makes a field-order mistake visible
  against the spec. Documented allow rather than a rewrite that would lose
  that.
* **~40 further clippy findings** fixed: redundant closures, needless borrows,
  a `push_str` of one character, an `Option` replace, doc-list indentation.
  Four `too_many_arguments` and one `new_without_default` are documented
  allows — restructuring an authenticated message's argument list, or giving a
  passphrase vault a `Default`, are semantic decisions, not lint compliance.

### One test had to stop pinning a line number

`test_the_rust_core_declares_one_unsendable_pyclass` asserted
`found == ["dake.rs:183"]`. Adding the `legacy-dake-keys` gate above it shifted
the file by eight lines and the test failed reporting "the set of unsendable
pyclasses changed" — when the set had not changed at all; the same single
`DakeOutput` was eight lines lower. It now identifies the class by the struct
it marks. A check that cries wolf on unrelated edits is one whose expectation
gets bumped without being read, and for a test guarding thread affinity across
the executor boundary that is the whole value gone.

**Verification.** 111 Rust tests pass; the Python suite runs against a wheel
rebuilt from the changed source, not the old one. Five tests pin the manifest:
it must parse under `tomllib` (TOML 1.0 only), no inline table may span lines,
and the rewritten dependency must still resolve to exactly what it did.

---

## v10.18.1 — `/otr` can actually unstick a hung handshake now

*2026-09-04.  `VERSION → 10.18.1`.  A method that three call sites had been
calling since they were written, and that never existed.*

```
/otr
[otr] resetting stuck session with bob@xmpp-elite.i2p, retrying DAKE...
[otr] reset error: 'EnhancedSessionManager' object has no attribute 'end_session'
[otr] could not start DAKE with bob@xmpp-elite.i2p — try /otr again
```

**`EnhancedSessionManager.end_session` did not exist.** Three places in the
XMPP client call it — `_forget_otr` clearing a peer whose session should not
survive, the DAKE glare path yielding the initiator role, and `/otr`
force-resetting a stuck handshake. All three raised `AttributeError` into an
`except` that printed it and carried on, so **none of them ever tore anything
down**. The comment promising that `/otr` "can always unstick a hung
handshake" has been false since it was written, and stayed false until a phone
got wedged and said so out loud.

`terminate_session` could not stand in for it, which is presumably how the gap
survived: it terminates the session object but leaves the entry in
`self.sessions`, so the next `get_or_create_session` hands back the dead one
and the handshake stays exactly as stuck. `end_session` removes the session
*and* the DAKE engine, tolerates a half-built session that cannot terminate
cleanly — the reset has to work on precisely the sessions that are broken —
and is idempotent.

**It sends no DISCONNECTED TLV.** All three callers want a local teardown, and
announcing it would be wrong in two of the three: a stuck handshake has no
encrypted session to send through, and on glare we are about to answer the
peer's DAKE1 as responder, so telling them we disconnected first is the
opposite of what is happening. `SessionManager.end_session` keeps its TLV
because that one is the graceful goodbye; this is the reset path. The trust
database is untouched — a pinned fingerprint is long-term identity, and
forgetting it on reset would turn every reset into a fresh
trust-on-first-use decision.

### The half that was worse than the missing method

The reset's client-side cleanup sat in the **same `try`** as the engine
teardown:

```python
try:
    self.otr.end_session(peer)      # raised here
    self._encrypted.discard(peer)   # never ran
    self._last_dake1.pop(peer, None)
    ...
except Exception as e:
    print(f"[otr] reset error: {e}")
```

So one AttributeError on the first line skipped every line below it, and a
failure in the *engine* also left the *client* holding stale state. The retry
never had a chance. They are two steps now, and the reset additionally drops
the SMP flow state it had been leaving behind.

16 tests, 3 mutations applied and killed: `end_session` terminating without
removing (the `terminate_session` trap), a broken session aborting the
teardown, and the client cleanup coupled back into the engine's `try`.

**This changes three previously-inert paths into live ones**, including DAKE
glare — which has been live-tested successfully *with the no-op in place*.

*Status at 2026-09-05:* the two-handset run that followed reported the client
working, and `/otr` recovering a stuck handshake is part of ordinary use. **A
deliberate glare test — both sides typing `/otr` at once — has still not been
run**, and a general "works well" does not close it: glare is a race, and the
path that changed is the one taken only when both sides start at the same
moment.

---

## v10.18.0 — a transfer says what it is doing, and says when it is done

*2026-09-04.  `VERSION → 10.18.0`.  Python only.  Minor bump: new user-visible
output.*

A 254-byte transfer was accepted and then printed nothing at all. It very
likely worked. There was no way to tell.

**A completed transfer was silent.** `on_done` verified the hashes, placed the
file and returned its path — and `handle_control` discards a handler's return
value. So the announcement went into a value nothing read: the file appeared in
`~/.otrv4plus/files` and the user was never told it had arrived, where it went,
or that its hashes checked out. Both ends now say so:

```
[file] received holiday-photo.jpg (1.9 MB) — hashes verified, saved to …
[file] sent holiday-photo.jpg (1.9 MB) in 1:14 — waiting for bob@… to verify it
```

**And nothing reported progress.** `render_progress` had existed since
v10.14.0, with its own tests, and was never once called by the client. Over
I2P a transfer takes a minute or more, so "is this working or has it stalled?"
was unanswerable — which is precisely the question that mattered while the
transport bugs of v10.16.2 and v10.17.1 were being hunted. Both directions now
report:

```
[file] ↓ holiday-photo.jpg [████░░░░░░] 40% · 784.8 KB/1.9 MB · 21.2 KB/s · ETA 0:54
[file] ↑ holiday-photo.jpg [█████░░░░░] 50% · 981.0 KB/1.9 MB · 26.5 KB/s · ETA 0:36
```

Three things the numbers get right rather than approximately right:

* **The clock starts at accept, not at the offer.** The gap while a human
  reads the prompt is not transfer time, and counting it makes every rate and
  ETA wrong for the whole run.
* **No ETA is extrapolated from a single instant.** One chunk in a fraction of
  a second gives an absurd rate and an ETA of zero on a transfer that will
  take a minute; rate and ETA appear once there is a second of history to
  divide by. An unknown duration prints `--` rather than a confident `0:00`.
* **One line a second, not one per chunk.** 119 chunks would be 119 lines —
  the same wall of text the rate-limit log used to produce. The final line is
  never throttled away, so a transfer always ends on `100%`.

The filename in every line goes through `sanitise_filename`; it is remote
input, and a progress line is not exempt from that.

24 tests, 4 mutations applied and killed: the completion announcement back in
the discarded return value, the receiver's progress removed, the throttle
removed, and an ETA invented from no elapsed time.

---

## v10.17.2 — NOTICE, generated from the graph rather than written by hand

*2026-09-04.  `VERSION → 10.17.2`.  No code change.  The attribution file
v10.17.0 said was missing.*

Every permissive licence in the tree requires its notice reproduced in a
binary that includes the code. There was none, so an APK on a store would have
been non-compliant under either half of the dual licence.

**Generated, not written.** [`tools/generate_notice.py`](tools/generate_notice.py)
walks the resolved dependency graph and emits [NOTICE](NOTICE). A hand-written
list rots the first time someone runs `cargo add`; a test now fails when the
file and the graph disagree.

**Only what actually ships.** The walk follows *normal* dependency edges from
the root: **109 of the 137 resolved packages** are compiled into `otrv4_core`;
the other 28 are build- and dev-only. Attributing a test framework pads the
file that a reviewer has to read, and the audit's earlier "134 packages" was
answering a different question — what is in the lockfile — which is right for
an audit and wrong for attribution.

**A choice is recorded as taken.** `MIT OR Apache-2.0 OR LGPL-2.1-or-later` is
a choice, and a choice recorded nowhere has not really been made. Each crate
now shows what it *offered* and what was *taken*: 104 MIT, 4 BSD-3-Clause, 1
Apache-2.0 with the LLVM exception, 1 Unicode-3.0. Only the taken licences'
texts are reproduced — printing the LGPL text for `r-efi`, which is taken under
MIT, would imply an obligation not accepted and would suggest a copyleft
dependency that is not in the tree. `unicode-ident`'s `(MIT OR Apache-2.0) AND
Unicode-3.0` is *not* a choice: both halves apply and both are reproduced.

### Two defects in the generator, caught before it was committed

Both are the characteristic failure modes of any attribution tool, so they are
recorded rather than quietly fixed:

* **It attributed a sentence from the Apache-2.0 licence body to every crate
  shipping that licence** — `(c) You must retain, in the Source form of any
  Derivative Works...` matched as a copyright line. Attribution that names the
  wrong holder is worse than none.
* **It split `(MIT OR Apache-2.0) AND Unicode-3.0` on `OR` first**, producing
  the identifier `(MIT`, for which no licence text could be found. `AND` binds
  the whole expression.

Copyright holders are read from each crate's own licence files. Where a crate
ships none — `x448` and `ed448-goldilocks-plus` among them — the manifest's
`authors` is used and the line says so, rather than inventing a holder.

`docs/LICENSING_AUDIT.md` records the re-measurement and closes the NOTICE item it
had left open. What remains is a delivery requirement rather than an audit
one: the APK must render this on a licences screen, and whoever bundles i2pd
must attribute its own dependencies (Boost, OpenSSL 3.x).

19 tests (36 in the file), 2 mutations applied and killed: a crate dropped
from the NOTICE, and the declined LGPL text reappearing.

---

## v10.17.1 — a transfer the receiver accepted is not throttled at all

*2026-09-04.  `VERSION → 10.17.1`.  Python only.  The v10.16.2 fix was a half
measure; a device test walked off the new cliff.*

A 1.9 MB transfer got to **chunk 33 of 119** — up from chunk 10 before — and
then died the same way, and this time took the connection with it.

**Raising the rate-limit budget only moved the cliff.** v10.16.2 gave an
accepted transfer 120 messages per 5 s instead of 20. The sender was faster
than that, three fragments of chunk 32 were dropped, and the sequence ended.
A receiver whose transfers survive only while the sender paces itself is
broken by construction: the sender may be an older build, on a faster network,
or hostile, and none of those should cost the user their file.

So an accepted transfer's traffic is now **taken out of the limiter's hands
entirely**. What bounds it is not a rate but a **quantity**: the offer declared
how many chunks it would take, the user agreed to receive them, and the
allowance is set from that (`chunk_count × 8 + 64` stanzas). A peer that keeps
sending past what it said it would send stops being exempt and is back on the
chat limit like anyone else. Bounded by consent, not by speed.

**The receiver never told the sender it had given up, and that is what killed
the session.** Abandoning destroyed the local state and sent nothing. The
sender, hearing nothing, pushed the remaining ~430 stanzas at a receiver that
had just dropped back to the chat rate limit — every one dropped, the terminal
filled with identical lines, and the keepalive starved until the stream was
declared dead. Giving up now sends `CANCEL` first. Deliberately *not* folded
into `_destroy_incoming`, which also runs on the success path: cancelling a
transfer that just completed would be worse than saying nothing.

**Two log fixes, because the output actively hid the fault.** Chunks already in
flight when the `CANCEL` goes out still arrive; they are counted rather than
printed, instead of ~430 lines of `DATA rejected: no such transfer`. And
throttling is now reported once per window with a count — the number is the
useful part, the repetition never was.

Sender pacing (8 stanzas/s) stays. It is still right for the I2P stream and the
peer's CPU. It is simply no longer load-bearing for correctness, which is the
point.

13 new tests (33 in the file), 3 mutations applied and killed: abandoning
without telling the sender, the limiter ignoring the allowance, and the
allowance made unbounded.

**Confirmed on two handsets over I2P, 2026-09-05**, with the v10.18.x builds
that followed: `/sendfile` completes, and the client is reported working. The
`[rate-limit] dropping message` wall and the `chunk N arrived out of order`
that this release was written to fix have not recurred.

---

## v10.17.0 — dual-licensed: AGPL-3.0, or a commercial licence

*2026-09-04.  `VERSION → 10.17.0`.  No code change.  A licence change, which is
why it is a minor bump and not a patch.*

OTRv4+ was GPL-3.0. From this release it is **dual-licensed**: AGPL-3.0 for
everyone, plus a [commercial licence](LICENSE-COMMERCIAL.md) for anyone who
cannot or will not comply with it.

**The audit came first, because a licence you cannot grant is worse than the
one you have.** `docs/LICENSING_AUDIT.md` had left this open, and re-running it over
the resolved graph settled it: 137 Rust packages, the Python layer, Chaquopy
(MIT since 12.0.1) and i2pd (BSD-3-Clause) are **all permissive**. Not one
imposes copyleft. The only copyleft in play was the project's own — which is
exactly the condition dual licensing needs. One AGPL dependency anywhere in
that tree and the commercial half would have been unsellable.

**Why AGPL and not GPL.** The GPL's source obligation attaches to
*distribution*. An operator can run a modified version as a hosted service and
distribute nothing, so the obligation never fires — for a messaging client with
a server side, that is the loophole that matters. AGPL §13 closes it.

**Why not a licence that forbids commercial use outright.** PolyForm
Noncommercial and BUSL-1.1 were considered. Either would match the plain
intention more literally, and both would make the project *source-available*
rather than open source — which means F-Droid will not distribute it. F-Droid
is where this project's Termux/I2P audience actually installs software. For a
security tool, being genuinely auditable and genuinely redistributable is worth
more than closing the "comply with the AGPL instead of paying" route.

Charging money is not the trigger; the AGPL explicitly permits selling copies
(§4). The trigger is wanting to keep your source closed.

**Nothing is withdrawn.** Releases up to and including v10.16.2 went out under
GPL-3.0 from a public repository. Everyone who received them keeps those rights
permanently, including the right to fork from those commits. The `LICENSE` file
says so rather than implying a retraction its author could not enforce.

### Keeping the commercial half grantable

It stays sellable only while every line can be licensed both ways, so two
documents arrive with it:

* **[CLA.md](CLA.md)** — contributors grant a dual licence and sign off per
  commit (`git commit -s`). It is a licence, **not** an assignment: the
  contributor keeps their copyright and the contribution stays under the AGPL
  like everything else. Without it, one AGPL-only patch at a time, the
  commercial option would disappear with nobody deciding to end it.
* **[CONTRACTOR-IP.md](CONTRACTOR-IP.md)** — for paid work, where a sign-off is
  not enough. In most jurisdictions the person who writes the code owns the
  copyright even when you paid them; "work made for hire" is narrow in the US
  and absent in that form from UK and EU law. A contractor who owns the Android
  layer is a contractor whose code you cannot include in a commercial licence.
  It carries assignment, moral-rights, further-assurance, third-party-material
  and security-warranty clauses, and asks for a written dependency list on
  delivery.

### Two things stated rather than buried

* **No NOTICE file exists.** Every permissive dependency requires its notice
  reproduced in a distributed binary, so an APK on a store needs one under
  either licence. `docs/LICENSING_AUDIT.md` §2-§5 has the raw material.
* **Whether AI-generated code is copyrightable is unsettled**, and this
  project's README states plainly that it is AI-generated under the author's
  direction. It does not affect the AGPL side in any way that matters. It does
  bear on the commercial side, which presumes there is an exclusive right to
  sell. `CONTRACTOR-IP.md` sets out the position and says where the human
  authorship argument is strongest. Advice before taking money, not before
  posting a job.

`tests/test_licence_declarations_agree.py` (17 tests) pins the licence text
whole — including §13, without which this would just be the GPL under another
name — checks every declaration agrees, and re-runs the copyleft check over the
live dependency graph so a future `cargo add` cannot quietly make the
commercial licence unsellable.

**Not legal advice.** Written by a non-lawyer. Have a solicitor review the
commercial terms and the contractor clauses before relying on them.

---

## v10.16.2 — `/sendfile` actually transfers

*2026-09-04.  `XMPP_VERSION → 10.16.2`.  Python only.  Three defects, all on
the first real transfer between two phones.*

v10.16.1 fixed the picker, so a file was finally chosen, sealed, offered and
accepted. Then the receiver's screen filled with this:

```
[rate-limit] dropping message from alice@xmpp-elite.i2p
[rate-limit] dropping message from alice@xmpp-elite.i2p
   ... about eighty more ...
[file] DATA rejected: chunk 10 arrived out of order
```

Three things were wrong at once, and each would have killed the transfer
alone.

**The receiver throttled the file as if it were a flood.** The inbound limiter
is 20 messages per 5 seconds — four a second. One 16 KB chunk becomes five
6 KB fragments, so a 340 KB file is about a hundred stanzas, and four fifths
of them were dropped. Because the chunk AEAD is a sequence, the first gap
ended the transfer: that is what `chunk 10 arrived out of order` was reporting,
a symptom rather than the fault.

A rate limiter exists to stop an **unsolicited** flood. The chunks of a
transfer the user accepted, from a peer the engine says is SMP-verified, are
the opposite of unsolicited. An accepted transfer now raises that peer's
budget to 120 per 5 seconds for as long as it runs. Raised, not lifted — an
accepted transfer is not a licence to send anything at any rate, an *offer*
alone (which any verified peer can send unprompted) buys nothing, and the
moment the transfer ends the peer is back to the chat limit.

**Nothing paced the sender.** It pushed chunks as fast as the loop could
encrypt them. Sending is now one chunk per turn with a pause between, computed
from the stanzas that actually went out rather than a fixed guess — the first
and last chunks of a file are usually shorter than the rest. The rate, 8
fragments a second, sits deliberately below the receiver's 24: a sender that
exactly fills the budget starves the chat and keepalives sharing it.

**And the whole file was being sent on the event loop.** `on_accept` is
reached from inside the inbound message handler, and the engine's pump sent
every chunk in one unbroken run. So a 340 KB transfer encrypted and pushed a
hundred stanzas with nothing else getting a turn — keepalives could not run,
the stream was declared dead, and the transfer took the connection down with
it. That disconnect looked like a network problem in the earlier session too,
and was not one. `pump_step` sends one chunk and returns; the client drives it
from a task, with sends staying on the loop thread because slixmpp's writer is
not ours to call from another.

**A lost chunk now says so once.** There is no retransmit — the chunk AEAD is
a sequence, so a gap can never be filled in and the transfer is already dead.
It used to report the fault once per remaining chunk, burying the cause under
twenty identical lines; it now abandons the transfer with one message that
says what happened and to ask for the file again.

20 tests, 3 mutations applied and killed: `on_accept` sending inline again,
the limiter reading the budget and throttling anyway, and the pacing pause
removed.

---

## v10.16.1 — the file picker waits for you; every SMP line wears a padlock

*2026-09-04.  `XMPP_VERSION → 10.16.1`.  Python only.  Two device-found fixes.*

### `/sendfile` reported "no file chosen" while the gallery was still open

Choosing a file did nothing. The picker opened, a photo was tapped, and the
client had already given up:

```
[file] opening the Android file picker — choose a file on the phone
[file] no file chosen
```

`termux-storage-get` does not wait for the human. It hands the intent to the
Termux:API app and exits, so the shell command returns in milliseconds and the
chosen file lands at the destination path seconds later, when the chooser
closes. The client checked once, the instant the command returned, and found
nothing — which is to say it could never have worked, on any phone, for any
file. The two-phone plan had exercised `/sendfile <path>`; the no-argument
form had not been run on a device until now.

The destination is now polled until the file appears **and stops growing**.
The size has to hold steady across three consecutive polls before the file is
sealed, because the copy is a stream and a file that merely exists may still be
filling — sending a truncated photo would have been the next bug.

Three smaller things came out of the same reading:

* **The shell exit status says nothing about whether you picked anything.** It
  describes dispatching the intent. The old code treated a non-zero status as
  "user backed out"; it is now ignored unless it is a status that means the
  intent never went out at all.
* **The client says it is waiting.** A silent pause for as long as the gallery
  is open reads as a hang.
* **A file delivered after we stopped waiting is deleted.** It is a plaintext
  copy of whatever was chosen, sitting in the staging directory with nothing
  left to seal it. Staged copies are named `pick-*` until they are claimed, so
  the sweep can never touch a file a transfer is reading.

Backing out of the chooser still costs the full three-minute wait — nothing is
written either way, so a cancelled picker and a slow one are indistinguishable
from outside. The waiting line says so.

### Every `[smp]` line now carries a padlock

Verification is the one thing this client asks a user to *do* rather than
watch, and its lines looked like every other bracketed tag scrolling past.
They now read `🔐 [smp] …`, with the tag itself in blue.

🔐 is the glyph the SMP progress bar already used, so the whole exchange reads
as one thing. Blue on the text rather than the emoji, and not 🔵: that already
means *verified*, the end state, and putting it on every SMP line would say
"verified" while verification was still running.

The session transcript's allowlist had to learn about markers first. It writes
a line only if its shape is recognised, and `🔐 [smp] …` is not `[smp] …`, so
every SMP line would have been redacted to `<unlogged line: N chars>`. Status
glyphs are now stripped before any rule is matched — before, specifically, and
not inside the `[tag]` rule alone: had the marker been tolerated only there,
`🔐 [otr] <peer> body` would have walked straight past the message-body
redaction and written the message to disk. The list of markers is exact;
"any leading emoji" would have been the hole.

### The README was three versions stale, and wrong in the safe direction

The badge said `v10.14.0`. It also listed the AEAD for voice and not for chat,
which reads as though chat has none — the question that started this.

**SMP does not use AES-256-GCM, and the badge should not say it does.**
`Rust/src/smp.rs` contains no AES at all. The construction is the classical
Schnorr ZKP over the 3072-bit group, ML-KEM-1024 encapsulation, ML-DSA-87
signatures, and Argon2id stretching the passphrase. AES-256-GCM sits on either
side of it and not inside it: every SMP message is a TLV in an ordinary
double-ratchet data message, so it is AES-256-GCM in transit like any other
message, and a stored passphrase is sealed at rest with AES-256-GCM. Neither is
part of the proof. The badge now names the chat AEAD in its own segment, where
it belongs, and the SMP section spells the distinction out.

Two things found while checking that, both stale since v10.13.2:

* **Honest caveat 4 still said voice crypto came from the Python
  `cryptography` library** — "two AES-256-GCM implementations in the tree" —
  while two other sections of the same README said it had moved. The only
  remaining `AESGCM(` call sites in the repository are in `.attic/`. A README
  that overstates a weakness is as wrong as one that hides it, and one that
  contradicts itself gives a reader no way to tell which half to believe.
* **`SECURITY.md`'s voice key-material table listed every item as a Python
  `bytearray` or an OpenSSL object.** The epoch root, the media keys and the
  X448 private scalar are Rust-owned with no accessor; the two shared secrets
  are zeroed in place by Rust as it takes them. What is genuinely still
  Python-side is named rather than dropped: the initiator's ML-KEM
  decapsulation key, which lives from keygen until the peer's ciphertext
  arrives.

The SMP wire-version paragraph was stale too — it described `0x02` as the
hybrid format without mentioning that `0x03`, with Argon2id, has been the
default since v10.13.0.

### One sentence above the diagram, with "hybrid" meaning what it means

The chain now has a prose summary. It says X448 **with** ML-KEM-1024 and Ed448
**with** ML-DSA-87 — two pairs — *keying* AES-256-GCM, rather than listing AES
alongside them as a third ingredient.

That is not pedantry about wording. "Hybrid" in hybrid post-quantum
cryptography means a classical asymmetric primitive paired with a
post-quantum one, so that breaking the scheme requires breaking both. AES-256
is neither half of such a pair: 256-bit symmetric encryption is already
considered quantum-resistant and has no post-quantum partner to be paired
with. Naming it in the same breath as X448 and ML-KEM invites a reader to
think the AES is somehow part of the hybridisation, or worse, that it is the
part doing the post-quantum work.

### The crypto chain, drawn once at the top

The README described the stack in five separate places and nowhere in one
glance. It now opens with the chain from key agreement to ciphertext, checked
line by line against the code rather than from memory. Two corrections were
needed before it could be committed:

* **Ed448 ring signatures belong beside ML-DSA-87, not under it.** They are
  what makes the authentication deniable, which is the property OTR exists
  for. `dake.rs` verifies one in DAKE3 through `ring_sig::ring_verify_bytes`.
  A diagram naming only ML-DSA-87 credits the whole of authentication to the
  post-quantum half and quietly drops deniability.
* **The KEM is not a one-time handshake step.** A fresh ML-KEM-1024 exchange
  runs at *every* DH ratchet step, rotating the brace key that feeds the
  SHAKE-256 schedule (`kdf_brace_rotate` in `ratchet.rs`). Drawn as a single
  arrow into the ratchet it would describe PQXDH, which is precisely the
  comparison the rest of the README is careful about.

`tests/test_readme_matches_the_code.py` pins the parts that can be checked
mechanically: the badge version against `XMPP_VERSION`, the absence of AES in
`smp.rs` against the claim that there is none, the default wire version, and
the two documents agreeing with each other. Six of its nine tests fail against
the README as it was.

---

## Repository — one branch, one history

*2026-09-04.  No code change.  Branch housekeeping only.*

`main` had fallen 110 commits behind the working branch, so the default branch
on GitHub showed a version of this project that predates the PQ SMP hardening,
`/sendfile`, guided verification and the group protocol spec. It has been
brought up to date, and development now happens on a single line of history.

- `main` — current, at v10.16.0.
- `claude/otrv4plus-android-spec-a3oq4d` — the working branch, merged into
  `main` and still the place new work lands.
- `voice-v10.11.0` — **deleted.** It carried exactly one commit that `main`
  did not have, `177d0f5ff3309116802596e06bc1345204d433c2` ("v10.11.0: hybrid
  PQ voice calls over I2P, AAudio backend"), whose only unique file was
  `test_voice_verify.py` — a file deliberately removed later in `36efffe`.
  Nothing in the voice implementation itself was lost; the shipping voice code
  is on `main`.

If that commit is ever wanted back:

```bash
git fetch origin 177d0f5ff3309116802596e06bc1345204d433c2
git push origin 177d0f5ff3309116802596e06bc1345204d433c2:refs/heads/voice-v10.11.0
```

GitHub keeps the objects of a deleted branch reachable for some time and can
also restore the branch from the repository's branch page; this SHA is recorded
here so the commit stays findable after that window closes.

---

## v10.16.0 — TLS follows the transport; `--insecure-tls` is no longer needed

*2026-09-04.  `VERSION → 10.16.0`.  Python only.  A user-visible default changes, hence the minor bump.*

The normal command loses its most alarming word:

```bash
python3 otrv4plus_xmpp.py --jid alice@xmpp-elite.i2p \
                          --peer bob@xmpp-elite.i2p
```

**Over I2P the address is a public key.** A `.b32.i2p` label is the SHA-256 of
the server's destination key, so reaching that address means reaching that
key-holder, over I2P's own end-to-end encryption, or not connecting at all.
There is no certificate authority in the path and no MITM position for one to
defend against. A v3 `.onion` name over Tor is the same property — the name
*is* the key.

Requiring a CA-valid certificate there was asking for a weaker second name for
a server already named by its key, and the only way past it was a flag with
"insecure" in it, typed on every single connection. That is worse than
useless: it teaches a habit that is genuinely dangerous the first time someone
carries it to a clearnet host, where nothing replaces a real certificate.

| Server | Certificate check |
|---|---|
| `.b32.i2p` over I2P | skipped, and the client says what authenticates the endpoint instead |
| `.onion` over Tor | skipped, same reason |
| Tor to a **non**-onion host | **required** — the exit sees an ordinary TLS session, so there is no endpoint key |
| clearnet | **required**; only `--insecure-tls` disables it, with the existing warning |

The flag still exists for a clearnet server with a self-signed certificate, and
passing it where it is not needed now says so rather than silently accepting it.

**The message says why, not just that.** "The endpoint is authenticated by I2P:
the .b32.i2p address is the hash of the server's key, so the connection reaches
that key or it fails." It deliberately does not say "verified" — TLS is not
verifying anything here, and claiming otherwise would be a different lie from
the one being removed.

**On certificates generally**, since this came up: a certificate proves
possession of a key, not that a server is uncompromised. An attacker who took
the server holds the key too and serves the same certificate. Certificates
detect *substitution* — which is exactly what the b32 already prevents. No
public CA issues for `.i2p` in any case, as it is outside the public DNS
namespace.

14 new tests in `tests/test_tls_follows_transport.py`, four mutations killed. Python 2466 passed, 43 skipped, 1 xfailed. Four mutations killed
including "clearnet verification disabled unconditionally" and "any Tor
connection counts as self-authenticating".

---

## v10.15.5 — a SAM failure that stopped blaming the address

*2026-09-04.  `VERSION → 10.15.5`.  Python only.*

First real use of the alias layer produced this, and the last two lines are
the problem:

```
[i2p] opening SAM stream to xmpp-elite.i2p (a cold tunnel can take 30-90s)...
[i2p] xmpp-elite.i2p -> hq4t…q.b32.i2p (from ~/.otrv4plus/i2p_hosts)
[i2p] SAM bridge failed: SAM stream connect failed:
      STREAM STATUS RESULT=CANT_REACH_PEER MESSAGE="LeaseSet not found"
[i2p] Is i2pd running with SAM enabled on 127.0.0.1:7656? Is the server b32 correct?
```

The alias worked. The address resolved. By the time `STREAM CONNECT` runs the
address is the one thing known to be *right* — and the client asked the user
to go and check it. `CANT_REACH_PEER` with `LeaseSet not found` means the
destination has not published tunnels the router can find: the server is down,
or its I2P tunnel is not running, or the local router is too cold to have
found the LeaseSet yet.

Each `STREAM STATUS` result now gets the advice that fits it — and only
`INVALID_KEY`, where the router rejected the destination, says to check the
address and any alias pointing at it. An unrecognised result is passed through
without invented advice. The follow-up "is i2pd running?" line is suppressed
when the router already answered, since it contradicts the explanation above
it.

The announcement line also names the destination actually used:

```
[i2p] opening SAM stream to xmpp-elite.i2p -> hq4t…q.b32.i2p (a cold tunnel…)
```

Previously it printed the short name and only then the substitution, which
read as though the alias had been ignored.

7 new tests, 48 in `tests/test_i2p_short_names.py`. Python 2452 passed.

---

## v10.15.4 — a shipped address book, so a server move reaches people

*2026-09-04.  `VERSION → 10.15.4`, `otrv4_core 0.10.27` unchanged.  Python only.*

`i2p_hosts.defaults` now travels with the source. A fresh clone connects with
the short name and never sees a b32:

```bash
python3 otrv4plus_xmpp.py --jid alice@xmpp-elite.i2p \
                          --peer bob@xmpp-elite.i2p --insecure-tls
```

It is also how a **server move** reaches users: ship a new line, they
`git pull`, and the command they have always run reaches the new address.

### The precedence rule, and why it is not simply "newest wins"

v10.15.3 deliberately refused to overwrite a recorded destination, on the
grounds that a server that moved is something the user must see. Taken
literally that would also mean the first successful connection pins an address
forever and a migration strands everyone who ever connected — the opposite
failure. The two are reconciled by asking **whose entry it is**:

| Entry | On a changed shipped default |
|---|---|
| hand-written in `~/.otrv4plus/i2p_hosts` | **wins.** Someone typed that line and meant it. |
| learned by the client (`# learned`) | **yields**, with a notice naming both addresses and how to keep the old one. |
| absent | the shipped default applies. |

An update never edits the user's file. The defaults change because `git pull`
changed them, which is visible in the diff like any other code.

Nothing is recorded when the shipped defaults already say it, so users do not
accumulate a learned copy of the shipped address that would then have to lose
an argument with it later.

### Retired addresses are explained, never redirected

An old command naming the old b32 in full still gets used as given — the rule
that no file may re-point an address the user spelled out is unchanged. But a
`retired <old b32> <name>` line in the defaults lets the client say where it
went:

```
[i2p] hq4t…q.b32.i2p is a retired address for xmpp-elite.i2p.
[i2p] Still trying it as given. The current form is:  --server xmpp-elite.i2p
```

### What this does not add to the threat model

A shipped address book is trusted exactly as much as the code around it — and
no more, because the server is not a trust anchor here. Anyone who could
change `i2p_hosts.defaults` in the repository could change the cryptography
instead, which is a strictly better attack. And a wrong address cannot read a
conversation: the DAKE authenticates the peer and TOFU pins their identity key
end to end, through whatever server is in the middle. Emptying the file leaves
the client fully functional with an explicit `--server`.

14 new tests, 41 in `tests/test_i2p_short_names.py`.

---

## v10.15.3 — the b32 gets typed once

*2026-09-04.  `VERSION → 10.15.3`, `otrv4_core 0.10.27` unchanged.  Python only.*

v10.15.2 made short `.i2p` names work if you wrote the alias yourself. This
writes it for you: the first time a connection to a `.b32.i2p` server
succeeds, the mapping from the JID's domain to that destination is recorded,
and announced.

```
[i2p] recorded xmpp-elite.i2p = hq4t24b7…q.b32.i2p in ~/.otrv4plus/i2p_hosts
[i2p] next time:  --jid bob@xmpp-elite.i2p --peer <peer> (no --server needed)
```

**After the connection, never before.** That is the only moment the client
knows the name and the destination actually belong together.

**Three refusals**, and the third is the one that matters. Nothing is written
for a name or destination that would not load back. Nothing is written when
the same pair is already recorded. And when the name is already recorded
against a **different** destination, the file is left alone and the
difference is reported — a server whose destination changed is something the
user needs to see, not something a client should quietly rewrite under them.
Accepting such a change means editing the file by hand.

**It writes only to the client's own file.** The suggestion that started this
was to add the entry to i2pd's address book, since we know where that lives.
That is the wrong file: the format varies between versions, the daemon owns
and rewrites those files on its own schedule, and a bad write would break name
resolution for every I2P application on the device rather than just this one.
`test_nothing_opens_a_router_file` walks both clients' ASTs and fails if any
`open`/`makedirs`/`chmod`/`rename` call names an i2pd path. It checks what is
*opened*, not what is mentioned — naming `i2pd.conf` in a help string is
exactly what a stuck user needs to read.

The alias file is created 0600 with a header explaining what an alias is and
is not.

8 new tests, 27 in `tests/test_i2p_short_names.py`.

### Still open

The router-side question is unresolved. On the test handset, i2pd answers
`NAMING LOOKUP NAME=xmpp-elite.i2p` with `RESULT=INVALID_KEY`, its address
book is 6 KB dated seven months ago, and the name registered with reg.i2p
weeks ago is not in it. Two possibilities remain — the book is simply stale,
or i2pd's SAM never consults the book at all and only resolves b32 — and they
have not been told apart. If it turns out to be the second, the client should
read `addresses.csv` itself, **read-only**, as a resolution fallback. That is
not built yet, because building it before knowing would be building on a
guess.

---

## v10.15.2 — short `.i2p` names, so nobody has to type a b32

*2026-09-04.  `VERSION → 10.15.2`, `otrv4_core 0.10.27` unchanged.  No wire change, no Rust change.*

Connecting meant pasting

```
--server hq4t24b7vkllfbk55e5xfocqhfi7hxprwc47zyuilbg6wgzikidq.b32.i2p
```

every time, because `xmpp-elite.i2p` would not resolve. That is not a bug in
the client and it was already doing the right thing: it sends `NAMING LOOKUP`
to the router over SAM, and the router answers honestly that it has never
heard of the name.

**`.i2p` names are not DNS.** A router resolves only what is in its own
address book, which it builds from subscriptions, and a private server is in
nobody's subscription. The b32 form works everywhere because it *is* the
destination hash — 52 characters of it. On a phone keyboard that is not a
reasonable thing to ask of anyone.

**The fix is a local alias file**, `~/.otrv4plus/i2p_hosts`:

```
xmpp-elite.i2p = hq4t24b7vkllfbk55e5xfocqhfi7hxprwc47zyuilbg6wgzikidq.b32.i2p
```

With that line the address is the JID's own domain, so **`--server` is no
longer needed at all**:

```bash
python3 otrv4plus_xmpp.py --jid bob@xmpp-elite.i2p \
                          --peer alice@xmpp-elite.i2p --insecure-tls
```

Both clients share the file, since the lookup lives in `I2PSAMConnection`.

**An alias has no authority, and one rule enforces it.** An address given in
full as `.b32.i2p` is *never* looked up in the file, so a local file cannot
redirect an address the user spelled out (`test_a_full_b32_is_never_looked_up`).
Aliases must point at a b32 or a full destination — not at another short name,
so no chaining and no loop detection — and the substitution is printed when
used, so the destination actually reached is always visible. Nothing about
conversation security rests on any of it: the DAKE authenticates the peer and
TOFU pins the identity key, end to end through whatever server is in the
middle.

**The failure message now says what to do.** It used to be `Cannot resolve
xmpp-elite.i2p: NAMING REPLY RESULT=KEY_NOT_FOUND` — accurate and useless. It
now explains that short names are not global, and prints the exact line to
add. A b32 that fails is reported as a router or tunnel problem instead, since
naming is not involved.

`docs/TRANSPORT_POLICY.md` §8.1 records the resolution paths and the property that
matters: **no system resolver ever sees an `.i2p` or `.onion` name.** b32 needs
no lookup, the alias file is a local read, and `NAMING LOOKUP` travels the same
loopback SAM socket as the stream.

19 new tests. Python 2423 passed, 43 skipped, 1 xfailed. Rust 111 passed.

---

## v10.15.1 — three bugs the phones found that the tests did not

*2026-09-04.  `VERSION → 10.15.1`, `otrv4_core 0.10.27` unchanged.  No wire change.*

First run of v10.15.0 between two handsets over I2P. Three defects, and the
common thread is that the v10.15.0 tests drove the client's own methods with a
fake engine and never let a real SMP1 reach a real session.

**1. The responder flow was never switched on.** `smp_guided_prompt` gates
whether an incoming SMP1 is parked or aborted, and nothing in the XMPP client
ever set it to `True` — the plumbing was written, the switch was not. So Alice
aborted with `NOSECRET` exactly as she had before the feature existed, and Bob
was told to ask her to run `/smp-secret`. Everything in the responder half of
v10.15.0 was unreachable on a real device. Now set where the manager is
built, with a behavioural test that feeds a real SMP1 to a real session and
asserts the phase becomes `SECRET_REQUIRED`.

**2. Simultaneous initiation could never recover.** When both sides run `/smp`
at once, the higher-fingerprint side yields, rebuilds its engine and rebinds
the secret from the vault. `initialize_smp()` constructs a **new**
`RustSMPVault` whenever `rust_smp is None`, so clearing the engine threw away
the `smp_secret` entry the rebind then looked for. It failed every time:

```
🔐 SMP · ❌ SMP error: SMP race-recovery: vault rebind failed
```

This predates v10.15.0 — the recovery path has never worked — and it is not
rare over I2P, because "both people are told to verify and both do" is the
normal case. The vault is now preserved across the rebuild, and a rebind that
still fails falls through to the no-secret handling instead of raising, so a
setup problem is not reported as an internal error.

**3. An abort was reported as a possible MITM.** One abort produced both of
these, three lines apart:

```
SMP stopped: your peer has not stored the passphrase yet.
   ...This is not a wrong-passphrase failure.
*** SMP FAILED - secrets did NOT match. Possible MITM. ***
```

The second contradicts the first and is the thing v10.15.0's error
classification was supposed to prevent — it was fixed in the session and
missed in the client's own status reporter. An `ABORT` is now its own branch
with its own wording; the MITM warning is kept for a genuine comparison
failure, which is what it is for.

**On the tests that missed all three.** Every v10.15.0 responder test called
`_check_smp_secret_required` directly with a fake `otr` returning `True`.
That tests the display and nothing else. The new tests bind the real
`_enh_handle_smp_tlv` to a minimal session with a real `RustSMP`, feed it a
real SMP1, and assert on the engine's phase and the queued response; the
abort/mismatch split is driven through the real `_report_smp`. All three
fixes were then mutation-tested by reverting them: all three now fail.

Python 2404 passed, 43 skipped, 1 xfailed. Rust 111 passed.

**Live-tested to here:** DAKE, pinning and the initiator prompt all worked on
two handsets. The responder prompt has still never been seen working, because
of defect 1 — both phones need this build before step 3 of
`docs/SMP_UX_AUDIT.md` §8.3 can be run at all.

---

## v10.15.0 — guided SMP verification, and the core-API regression behind it

*2026-09-04.  `VERSION → 10.15.0`, `otrv4_core 0.10.27`.  No wire format change: SMP messages, the 0x03 Argon2id derivation and the abort TLV are byte-identical.  `SMP_ABORT` gains one optional diagnostic payload, which older peers ignore exactly as they ignored the last one.*

**The reported failure was not an SMP bug.**

```
[smp] start error: SMP start failed: 'builtins.RustSMPVault'
      object has no attribute 'store_from_bytearray'
```

`store_from_bytearray` is the correct method and it has existed since `otrv4_core 0.10.25`.  The handset was running client 10.14.0 against an older compiled core: `git pull` updates the Python, only `pip install ./Rust` updates the core, and nothing checked that the two agreed.  The mismatch surfaced as an `AttributeError` inside an executor thread at the first verification attempt, wrapped in two `RuntimeError`s, worded as though the protocol had failed.

The fix is `otrv4plus_coreapi.py`: the clients declare the core methods they require, with the version each arrived in, and the check runs at startup and names both the missing method and the command to rebuild.  A Python shim restoring the old `store(bytes(raw))` call was rejected — that call made an immutable copy of the passphrase the caller could not wipe, which is the whole reason `store_from_bytearray` replaced it.  `tests/test_smp_guided_flow.py::TestTheCoreApiContract` fails if a client calls a vault method the manifest does not declare, so the next regression of this shape is caught in CI rather than on a phone.

**Verification is now one command.**  `/smp` prompts for the passphrase (hidden) if none is stored, then verifies.  `/smp-secret` remains as the store-without-verifying form and is documented as the advanced one.  Nobody needs to know it exists.

**The responder no longer sees a failure when the truth is "you have not set a passphrase".**  A new engine phase, `SECRET_REQUIRED`, holds the received SMP1 instead of aborting on it, so once the passphrase is supplied the message that already arrived is answered — no restart, no second round trip over I2P.  `hold_smp1`, `resume_held_smp1_generate_smp2` and `discard_held_smp1` are in `Rust/src/smp.rs`, at the shared engine, so both clients see the same state.

**A peer can now open a prompt, which needed the security property re-stated rather than re-asserted.**  INV-06 used to read "no remote protocol message can arm local secret-input capture", and the simplest way to keep it true was for an SMP1 to arm nothing at all.  Making the responder flow automatic means a peer's message does put a prompt on the screen, so the invariant is now:

> Remote SMP messages may request local user interaction but can never capture arbitrary local input.

`otrv4plus_smpflow.py` is that boundary as a state machine.  A peer's SMP1 reaches `AWAITING_LOCAL_CONSENT` and stops.  The only edges into `AWAITING_SECRET` — the state in which a typed line is read as a passphrase — are `local_secret_needed` (the user typed `/smp`) and `local_consent` (the user typed `y`).  A chat message typed at a consent prompt is not `y`, so it falls through and is **sent as a message**.  That case is a test, because it is the one that matters: `test_an_ordinary_message_at_the_consent_prompt_is_just_a_message`.

**The IRC client still had the original defect.**  INV-06's test walked `otrv4plus_xmpp.py` only.  In `otrv4+.py`, completing a DAKE — which a *peer* initiates — armed `_set_pending("smp_secret", peer, …)`, and the next line typed became the shared secret, unmasked, into scrollback.  Removed, along with the dispatch branch that consumed it, so reintroducing it takes two edits and either one fails a test.

**Six states, six messages, and none of them lying about the others.**  Secret required, cancelled, declined, aborted, wrong passphrase, internal error.  An internal failure now says so and says "no secret was transmitted or stored" instead of reading like a mismatch; a wrong passphrase is still a genuine cryptographic failure and is still reported as one.

**Not live-tested.**  Every claim here is from the test suite on a development machine.  Two-handset validation over I2P — including the reversed roles and the ordinary-message case — is in `docs/SMP_UX_AUDIT.md` §8 and has not been run.

Python 2386 passed, 43 skipped, 1 xfailed.  Rust 111 passed.

---

## v10.14.0 — /sendfile

*2026-09-01.  `VERSION → 10.14.0`, `otrv4_core 0.10.26`.  New capability; the encrypted-file format carries its own version byte, currently `1`.*

**XMPP only.**  The IRC client has no file transfer, imports nothing from the transfer module, and its OTR and TLV behaviour is untouched.  That is not a promise, it is `tests/test_file_transfer_boundary.py::TestTheFeatureIsXmppOnly`, which walks `otrv4+.py`'s AST for the import, greps it for the command and the prefix, and asserts `otrv4plus_xmpp.py` is the only file in the repository that references the module.

**Both peers need this build** to exchange files: a peer without `RustFileSender` cannot key a transfer.  Chat and voice with a v10.13.3 peer are unaffected.

**No second cryptographic system, and that was the main design decision.**  The audit's question was whether the existing session already provides an authenticated secret suitable for a transfer key.  It does: the double ratchet's brace key already folds ML-KEM-1024 shared secrets, so session state is already post-quantum and already DAKE-authenticated.  Running a second KEM exchange would have added a handshake, a transcript and a failure mode to reach a level the session already had.  The transfer key is derived from the session's **extra symmetric key** — the value OTRv4 reserves for exactly this kind of out-of-band use — with domain separation and the transfer id in the derivation.

**That key was being thrown away.**  `DakeSessionKeys.extra_sym_key` existed, was derived at KDF usage `0x1F`, and was zeroized inside `from_dake_keys` along with everything else the ratchet did not need.  It is now retained on the PyO3 wrapper as a `SecretBytes<32>`; the inner `DoubleRatchet` and all its derivations are untouched, so IRC behaviour is bit-identical.

**The Python side of the extra symmetric key was dead code, and weaker than it looked.**  `OTRv4TLV.EXTRA_SYMMETRIC_KEY` (`0x0009`) has a receive handler that derives its own key in Python — `sha3_512(session_id + b"OTRv4-EXTRA-SYM" + tlv.value)[:32]` — with no reference to the DAKE-derived value.  Nothing sends that TLV, `_extra_sym_key_cb` is never assigned, and `_last_extra_sym_key` is never read.  It was **not** built on: a Python-side key derivation is what INV-08 and INV-14 exist to prevent.  It is left in place for now because deleting it would change shared IRC/XMPP code for an XMPP feature; it is recorded here as a follow-up.

**`aead.rs` was the wrong tool and was not used.**  Its AES-256-GCM binding takes the key as a parameter, because it was written to replace `cryptography.AESGCM` in the storage classes where Python already held the key.  Using it here would have put the FileKey across the FFI on every chunk.  The new `Rust/src/filetransfer.rs` follows `voice.rs` instead: a Rust-owned `SecretBytes<32>` with no getter, `seal_chunk`/`open_chunk`, and `zeroize`.  Same `aes-gcm` crate; the difference is who owns the key.

**The format.**  64 KiB plaintext chunks, so a 1 GB file is 16384 chunks rather than 1 GB of RAM.  Nonce is `0x00000000 || UINT64BE(index)` — deterministic rather than random, which is safer here because the key is fresh per transfer and a counter cannot collide, where 96-bit random nonces have a birthday bound a large file could approach.  The AAD binds the format version, the transfer id, the chunk index and a **final flag**, so a chunk cannot be reordered, duplicated at another index, replayed into another transfer, or presented as the last one to truncate the file.  A zero-length file is still one authenticated chunk.

**Verification before placement, in six steps**, and the file is never decrypted into its destination: chunk tags, the final flag, the chunk count, SHA-256 of the ciphertext, SHA-256 of the plaintext, and the size on disk — then an atomic rename.  Any failure deletes the temporary file and drops the transfer.  A chunk that fails its tag aborts immediately rather than leaving a partial file waiting for chunks that can never verify.

**The filename is never a path.**  The output directory is fixed locally (`~/.otrv4plus/files/`, 0700, with `.incoming/` for partial work) and only a sanitised basename comes from the offer, so there is no peer-supplied path to traverse out of.  `../../private.key` becomes a filename, not a location.  A second file of the same name gets a suffix rather than replacing the first.

**Transport-independent by construction.**  The engine takes its byte pump as a parameter and is driven in tests by a plain list, not by XMPP — if that test ever needs slixmpp, the independence has been lost.  Phase A passes the OTR channel; a SAM-stream pump can be substituted later without touching the protocol, the format, the integrity checks or the storage handling.

**The transport boundary is explicit, and that is the part the torrent phase depends on.**  `ChunkTransport` has two methods, deliberately separate: `send_control` for offer/accept/decline/done/cancel, and `send_chunk` for one already-sealed chunk.  Splitting them means a bulk transport cannot accidentally carry signalling, or the reverse.  Inbound, every transport funnels through one `deliver_chunk` seam, so the ordering rule and the authentication are defined once and cannot diverge.  `OtrChunkTransport` is Phase A — both channels on the OTR channel, chunks base64'd into control messages, which is why its chunk size is 16 KiB rather than the format's 64 KiB.  **Replacing that one class is the whole of a transport upgrade.**  `tests/test_file_transfer_boundary.py` drives the same engine through a second transport that shares no framing with it, and asserts the plaintext hash is identical, that no chunk touched the control path, and that the engine's executable code names nothing XMPP.

**Three mutants survived the first pass.**  Two turned out to be equivalent — the separator strip is redundant with the character filter, and the chunk-count check is unreachable because the authenticated final flag fails first — and both are now marked as deliberate redundancy in the code rather than papered over with a contorted test.  The third was a real gap: nothing tested a **lying offer**.  Four tests were added for a sender that seals honestly and then misstates the plaintext hash, the ciphertext hash, the chunk count or the size.  Nine of eleven mutations are killed; the two equivalents are documented.

**Found while writing the tests, not fixed here.**  `DAKE1RateLimiter` documents itself as per-peer, but both call sites invoke `process_dake1(dake1_msg)` without the `peer_key` argument, so every peer shares the default bucket `"unknown"`.  It is a **global** limiter of 5 attempts per 60 seconds, and one peer exhausting it locks out DAKE1 from every other peer.  That is engine-wide behaviour affecting IRC and XMPP alike; file transfer has no business changing session establishment, so it is recorded rather than patched.

**`/sendfile` with no path opens the Android file picker.**  You have `termux-api`, so there is no reason to make anyone type `~/storage/dcim/Camera/20260901_143022.jpg`.  The picker runs in an executor because it waits for a human scrolling a gallery, which is far longer than anything else in this client may block for.  Two honest caveats, both surfaced in the client rather than buried: `termux-storage-get` hands over bytes and **not a name**, so the file is renamed from its magic number and a timestamp — cosmetically worse, marginally better for privacy, and `/sendfile <path>` still preserves a name exactly; and the apt package is only shell shims, so a missing **Termux:API app** is reported as the missing half rather than as a timeout.  The staged copy is plaintext, lives at 0600 under a `.picked/` directory separate from received files, and is unlinked as soon as the file is sealed — including when sealing raises.

**Termux cannot see your photos until you tell it to.**  Termux's home is inside the app's private data directory and has no view of Android storage, so `/sendfile photo.jpg` on a fresh install reports "no such file" and the fix is `termux-setup-storage` — a command a user has no reason to have heard of.  Nothing in the repository mentioned it.  The error now names it, but only on Android and only when `~/storage` is genuinely absent, so it never nags someone who simply mistyped.  `docs/FILE_TRANSFER_TEST_PLAN.md` covers both directions: getting a file in (`~/storage/dcim/Camera/...`, or `termux-storage-get` for the graphical picker) and getting a received one back out — with what that costs, since copying from a 0700 private directory into shared storage makes the file readable by every app holding the storage permission.

**Verification.**  Python 2283 passed, 43 skipped, 1 xfailed (was 2109).  Rust 101 passed (was 87).  `tests/test_file_transfer_crypto.py` runs against real ratchets from a real DAKE, not stubs.  **No live XMPP or device testing** — nothing here has moved a file between two phones.

---

## v10.13.3 — the channel user list, and what its blue marker does not mean

*2026-08-31.  `VERSION → 10.13.3`, `otrv4_core` unchanged at `0.10.25`.  No wire change.*

**`/names` printed "[IRC line suppressed]" for every line.**  Not a policy, a bug: `Pager.display` measured each line, truncated it, and then printed a literal string instead of it.  One wrong argument, present since v10.11.0.  Every pager consumer was affected — **`/list` and `/help` were equally broken**, which is why the fix is one line and covers all three.  The NAMES rendering itself already existed and was never reached; it has been reworked rather than replaced.

**A second bug the first one was hiding.**  The pager truncates at `TERMINAL_WIDTH` using `len()`, which counts ANSI escape bytes as visible characters.  Now that coloured lines actually print, a long one would be cut about ten columns early *and* lose its reset sequence, bleeding colour into the rest of the terminal.  `_truncate_visible` measures visible columns and re-appends the reset.

**The user list.**  A summary line (`🔵 3 OTRv4+ • 94 other clients`), then Operators / Voiced / Users, with detected OTRv4+ users in blue and sorted to the top of their group so the actionable names are together.  **The total is the server's count, not the number of rows drawn** — the list is capped locally at 500 and the header says what it is a slice of.  Multi-prefix entries (`@+nick`) parse correctly; entries carrying a space, a NUL or a newline are dropped individually rather than costing the whole render.

**Selecting a user.**  Detected OTRv4+ users are numbered, and pressing 1–9 in the pager runs the normal `/otr <nick>` entry point.  It is a shortcut for typing the command, and it starts a DAKE like any other — it confers nothing by itself.

**Detection uses the mechanism the project already had, and two gaps in it.**  CTCP VERSION is deliberately refused, so the realname (gecos) sent at USER registration is this client's only identification channel; the server relays it in `RPL_WHOREPLY`, and `/names` sends `WHO` before `NAMES` to collect it.  Two of the three realname paths did not carry the version: a 27 Club nick advertised `Kurt Cobain (Nirvana) - 27 Club` and a NickServ-registered nick advertised the bare nick, so **two whole classes of OTRv4+ user were invisible to their own peers**.  Both now end with VERSION.  A detection mechanism the client does not consistently feed is not a detection mechanism.  The match also tightened from a bare `"OTRv4+" in realname` substring — which fires on `I don't use OTRv4+` typed into a gecos — to the tag plus a dotted version.

**The marker is identification, not authentication, and INV-20 is what keeps it that way.**  Anyone can put `OTRv4+ 10.13.3` in their own gecos; the server does not check it and neither can we.  It answers "is this peer likely to understand `/otr`".  The DAKE authenticates, TOFU pins identity, SMP authorises voice — the marker does none of those.  `format_names_list` is a pure function with no client to promote anything on, the voice module cannot see the map at all, and tests fail if any of that changes.

**`/whois` was reporting a claim it had made up.**  `Client:` printed our own `VERSION` whatever the peer was running, and `Name:` printed `TwentySevenClubNick.real_name(target)` — the *local* formatting of their nick, which returns `<nick> - OTRv4+ <version>` for any nick at all and is never equal to the bare nick, so the peer's actual realname was never displayed.  `/whois` on a mIRC user therefore reported them as an OTRv4+ client, which is precisely the nick-derived inference this release exists to avoid.  Both fields now come off the wire: `Client:` shows the version the peer advertises or `not advertised`, and `Name:` shows their realname.  `RPL_WHOISUSER` is the same reliable metadata as `RPL_WHOREPLY`, so a `/whois` now also refreshes that nick's marker — including clearing a stale one.

**Two smaller correctness fixes.**  A nick change now carries the OTRv4+ marker across (it is keyed by nick, so a rename would strip it from the person and leave it on a name nobody holds), and a QUIT drops it (someone else may take the nick, and a stale entry would mark them as an OTRv4+ client on no evidence).  `RPL_ENDOFNAMES` now clears its accumulator even when it arrives unsolicited on JOIN, where it previously grew for the life of the process and inflated the next `/names` total.

**Three mutants survived the first pass** and each was a real gap: nothing covered the NickServ realname branch, nothing checked that a malformed NAMES token failed to inflate the header count, and the truncation test was passing on a near-equivalent mutant.  Two tests added, one sharpened.  Fifteen mutations, all killed.

**Verification.**  Python 2109 passed, 43 skipped, 1 xfailed (was 2027).  Rust 87 passed, unchanged — no Rust was touched.  `tests/test_irc_names_list.py`, 79 tests.  **Not tested against a live IRC server.**

---

## Unreleased — transport policy

*Documentation, specification and tests only.  No code change, no wire change, no version bump: a peer on v10.13.2 is unaffected.*

**Why now.**  Three transports exist (I2P, Tor, clearnet TLS) and each was added under a different set of assumptions, written down in a different place or not at all.  Two more routes are wanted — a SOCKS5 proxy and a proxy chain under clearnet TLS — and the point of writing the rules before that code is that the rules are what the code will be built against.

**[docs/TRANSPORT_POLICY.md](docs/TRANSPORT_POLICY.md)** is the new authoritative document.  Five modes, a transition matrix, and the separation the rest of it hangs from: `TransportClass {I2P, TOR, CLEARNET_TLS}` is security-relevant and is what the UI reports; `Route {direct, proxy, proxy_chain}` is operational and sits *underneath* a class.  A proxy is not a fourth privacy tier next to I2P and Tor — it is a route beneath clearnet — and only the class would ever reach the cryptographic transcript, because two peers who chose different proxies must still be able to talk.

**The rule, stated once:** the transport class is fixed for the lifetime of a call; an endpoint may change within a class if the change is authenticated; a class change requires ending the call.  `MEDIAPATH` is the authenticated endpoint change, and it is what recovered the Wi-Fi-to-mobile transition — so "nothing may change mid-call" would have been the wrong rule.  I2P→TLS, Tor→TLS and TLS→I2P are forbidden, the last of those included because a silent *upgrade* is still a class change the peer did not agree to.  The matrix is an allowlist: an unlisted transition is forbidden, not undefined.

**Two sequences named so they stay forbidden:** `I2P fails → try Tor → try clearnet`, and `I2P is slow → switch to UDP`.  The second is the more dangerous, because it triggers on degraded rather than failed and therefore fires hardest on exactly the congested networks where nobody is watching.

**Encryption is not anonymity is not routing.**  Clearnet TLS 1.3 is strong encryption with no anonymity; calling it "less secure" is wrong.  Tor is not "the NSA one" and I2P is not "the most secure one".  A proxy operator can log, identify, inject or be compromised, so a proxy mode is never labelled anonymous — INV-19 fails if any document says otherwise.

**Voice over Tor is recorded as a decision with a reason, not as a gap.**  Tor carries TCP; voice here is constant-rate datagrams on a latency budget, and the SAM *stream* version was already unusable for speech.  A mode that connects and does not work is worse than no mode, because users select it and conclude the application is broken.  The condition for revisiting it is a real-time media transport for Tor, not a demonstration that packets traverse it.  Clearnet UDP media is refused on the same grounds in the other direction: the only reason to reach for it is latency, and latency is not worth anonymity.

**Three invariants added.**  INV-17 no fallback ladder (ENFORCED), INV-18 the class is fixed for the call (PARTIAL — enforced today by there being exactly one media class, with the transcript binding specified and deferred), INV-19 honest wording (ENFORCED).  `tests/test_transport_policy.py`, 29 tests.

**One existing test was wrong and is now right for a different reason.**  `test_xmpp_has_no_tor_path` asserted the absence of PySocks and was named for a fact that stopped being true when Tor XMPP landed.  The assertion is correct and the reason is better than the old one: PySocks routes by assigning `socket.socket` process-wide, so in this process it would capture the I2P SAM bridge and every voice media socket — a Tor XMPP session would silently drag the media path through Tor too.  Renamed to `test_tor_is_not_applied_process_wide`.

**Deferred, deliberately:** binding `TransportClass` into the voice key derivation (a wire break, needs its own version bump and cross-version tests), the `TransportClass`/`Route` Rust types, and proxy-chain media.  The proven I2P voice path is not destabilised to make the matrix symmetrical.

---

## v10.13.2 — the voice key path moves into Rust

*2026-08-28.  `VERSION → 10.13.2`, `otrv4_core 0.10.25`.  No wire change.*

**Both peers need this build.**  Not because the format moved — it did not — but because the media path is Rust-only from here: a peer whose `otrv4_core` predates `RustVoiceCipher` cannot make a call, and fails at startup rather than mid-call.  There is deliberately no Python fallback, since falling back would restore the thing this release fixes.

**Media keys.**  `VoiceFrameCrypto` kept its keys in a `bytearray` so they could be wiped, then handed each one to OpenSSL as `AESGCM(bytes(key))` — an immutable copy nothing could overwrite, which the AESGCM object retained anyway.  One per direction per sub-epoch: at `RATCHET_INTERVAL = 500` frames and 60 ms per frame, about 276 unwipeable copies over a 69-minute call.  Calling the existing `aes256gcm_encrypt(key, ...)` helper per frame would have been worse, putting the key into Python on every frame instead of every 500.  The keys are now `SecretBytes<32>` inside `RustVoiceCipher`, which rebuilds its cipher from the single copy that exists and zeroizes on drop.  No getter, and adding one would defeat the module.

**The voice X448 private scalar** was a `cryptography` object Python could neither wipe nor reach — the one private value in the voice path with no cleanup at all.  It is now `SecretBytes<56>` in `RustVoiceKex`: single-use, spent even when the agreement is refused (retrying with a different peer key is the shape of a small-subgroup probe), and carrying every check the Python version had — reflection, all-zero peer key, on-curve validation, and the RFC 7748 requirement that a degenerate shared secret abort rather than be used.

**The SMP passphrase wipe was being defeated one line before it ran.**  `set_smp_secret` built a wipeable bytearray, passed `bytes(raw)` to the vault, and then zeroed the bytearray in a `finally` — wiping the object that no longer mattered while the copy survived.  `RustSMPVault.store_from_bytearray` now takes the bytearray and zeroes the caller's buffer, including on the error path.

**Byte-for-byte compatible.**  Same HKDF-SHA512, same labels, same four-byte length prefixes.  Verified in both directions.

**Two things worth recording about how this went.**  The first Rust draft length-prefixed with eight bytes instead of four; every cross-implementation frame failed its tag, with no error and no clue — just silence on the call.  The parity test caught it.  Then, once `VoiceFrameCrypto` began delegating to Rust, that same test became Rust-against-Rust: a deliberately reintroduced eight-byte prefix passed clean.  Mutation testing found that, not reading.  The reference derivation is now rebuilt inside the test from primitives, and ten of its thirty-five tests fail on that mutant.

**The epoch root moved too.**  It is the input every media key derives from, so a copy of it is a copy of every key for that epoch — and it sat in a Python `bytearray` for the whole call.  `RustVoiceRoot` now owns it as `SecretBytes<64>`: Python holds a handle that can produce a cipher, a confirmation pair or an endpoint tag, and cannot produce the root.  The initial derivation, the rekey chaining, the confirmations and the endpoint tags all happen inside Rust, and the X448 / ML-KEM shared secrets are zeroed by Rust before the call returns rather than by a `finally` the caller has to remember.

**What did NOT move, deliberately.**  The rekey STATE MACHINE stays in Python: it is protocol logic, it owns the convergence properties fixed at v10.13.1, and putting freshly-audited behaviour through an unnecessary rewrite is how stable systems break.  Same for the frame header, AAD construction, replay window, jitter buffer and call state machine — none touch key material, all are proven on real calls.

**Tests that read secrets had to change, and are better for it.**  Assertions like "the committed root is unchanged" used to compare root bytes directly.  They now compare the confirmation pair, which is a deterministic function of the root and travels on the wire anyway — so equal confirmations mean equal roots and nothing else is revealed.  Where even that was not available, the property is asserted through its consequence: two calls that shared a media key would produce identical ciphertext for identical plaintext, so the test seals and compares.

**Verification.**  Python 1992 passed, 43 skipped, 1 xfailed (was 1934).  Rust 87 passed (was 77).  Android 82 passed, 37 skipped.  **No live XMPP or I2P testing** — everything was exercised through the PyO3 boundary and over loopback, and this release changes what encrypts every audio frame.

---

## v10.13.1 — security hardening: input capture, log boundary, rekey divergence

*2026-08-28.  `VERSION → 10.13.1`, `otrv4_core 0.10.24`.  No wire change.*

A hardening pass driven by a repository-wide security inventory.  Five findings, three of them real defects; sixteen invariants now enforced by tests rather than by prose.

**A remote peer could decide what your next keystroke meant.**  Completing a DAKE armed `_pending[peer] = "smp_secret"`, and `dispatch_line` consumed that state ahead of all command parsing with only `/quit` exempt.  The arming path ran from the inbound message handler, so a peer who started an OTR session could make the next line the user typed be swallowed and stored as a passphrase.  Masked and never transmitted, so not exfiltration — but a remote party choosing the meaning of local input.  Supplying the secret now needs `/smp-secret`, typed locally, and the request is single-use.  `tests/test_no_remote_input_capture.py` walks the inbound call graph transitively rather than checking a hand-maintained allow-list, because the previous test allowed `_apply_tofu` in its "local flows" set and passed while the property was false.

**A hand-rolled Python cipher, deleted.**  `otrv4plus_log.py` carried its own AEAD — a SHAKE-256 keystream XORed over the plaintext with a truncated HMAC-SHA3-512 tag — and a `persistent=True` mode that kept every line anyone typed, and its key, across sessions.  No caller ever set it; the docstring said XMPP did.  Deleted rather than re-based onto the Rust AES-256-GCM: in-memory scrollback that dies with the process has nothing to protect at rest, so removing the disk removes the cipher too.  Also removes the crash-remnant case, where ephemeral mode left files behind.

**The session transcript writes only what it recognises.**  It used to redact one line shape and write everything else verbatim, which fails open.  Now an allowlist: message bodies dropped, structural rules and known diagnostic tags kept, anything else recorded as `<unlogged line: N chars>`.  A sweep found no call site printing a secret value, so this closed a latent hole rather than an active leak.  `tests/test_log_boundary.py` drives realistic passphrases, keys, seeds and tokens through nine carrier shapes; a mutant that fails open fails 75 of its 97 tests.

**Credentials were in the config's `repr()`.**  `OTRConfig` is a dataclass, so `repr(cfg)` printed `sasl_pass` and `nickserv_pass`.  Found by a test doing exactly that and printing it in the failure message.  Both fields are now `repr=False`.  The residual limit is unchanged: Python `str` cannot be zeroized, and that is recorded as a limitation rather than papered over.

**Media rejections are classified by cause.**  Every rejection incremented `auth_fail` unless its exception text contained "replay", so `authfail=87` could mean a forged frame, a peer that had rekeyed ahead, a retired epoch, or a lost byte stream.  `FrameError` now carries a `reason` set at the raise site.  Only a failed AES-256-GCM tag counts as authentication failure.  Nothing is accepted that was not accepted before.

**Two rekey defects that could strand a call permanently.**  `abort_rekey` removed the pending epoch's cipher from the *receive* set — but the initiator commits as soon as the responder's tag verifies and only then sends REKEYCOMMIT, so it is already sending on the new epoch while the responder still has it pending.  A responder aborting on a timeout could no longer decrypt anything the peer sent.  Separately, an incoming REKEY had to name exactly `ours + 1`, so a responder that missed one REKEYCOMMIT was rejected forever — including the messages that would have repaired it.  A timeout abort now keeps the receive cipher (silence is not evidence; a failed tag still discards, because that is), and a bounded forward jump is accepted as a catch-up.  Committing still requires a valid confirmation tag, the epoch still only moves forward, and a jump beyond `VOICE_REKEY_MAX_CATCHUP` is still refused.

**Not fixed, and stated as such:** there is no positive acknowledgement proving both peers switched epochs.  Closing that needs a fourth message and therefore a wire change.  What replaces it is convergence rather than proof.

**One premise corrected.**  The brief for this work stated that IRC had Argon2-based SMP protection and XMPP did not.  That asymmetry has never existed: both transports call the same `SMPAutoRespondStorage` and the same `_derive_key`, and no commit in history wrote SMP secrets in plaintext on either.  The real defect was terminal echo, fixed at `a687ff2`.

**New:** `docs/SECURITY_INVARIANTS.md` and `tests/security_invariants.py` — sixteen invariants, each naming the test that enforces it.  `tests/test_invariant_registry.py` fails if an invariant has no test, if a named test module does not exist, or if the document and the registry disagree.

**Verification.**  Python 1932 passed, 43 skipped, 1 xfailed (was 1633).  Rust 77 passed.  Mutation-tested: the input-capture, log-boundary and rekey fixes each fail their tests when reverted.  **No live XMPP or I2P testing** — everything here was exercised through the PyO3 boundary and over loopback.

---

## v10.13.0 — Argon2id SMP secret derivation (wire version 0x03)

*2026-08-26.  `VERSION → 10.13.0`, `otrv4_core 0.10.23`.*

**Both peers must be updated together.**  SMP wire version `0x03` derives a different secret scalar from the same passphrase than `0x02` did.  A pair where one side has pulled and the other has not aborts at the version check with a message that says so — it does **not** report a passphrase mismatch, because the passphrase is probably fine.  There is no negotiation and no downgrade.

**What was wrong.**  The SMP passphrase was stretched by 50,000 rounds of SHAKE-256 over the passphrase **alone**; the session ID and both fingerprints were bound in afterwards by a single HMAC.  Two problems, and the second is the worse one.  The work was CPU-only, so it parallelised freely on a GPU.  And because nothing user-specific entered the expensive part, `stretch(candidate)` was computable once and reusable against every OTRv4Plus user and every session that had ever run — after which testing a candidate against a captured SMP transcript cost one HMAC.  50,000 rounds bought far less than the number suggested.

**What replaced it.**  `Rust/src/smp.rs::stretch_argon2id`: Argon2id, m=64 MiB / t=3 / p=4, salted with `SHA3-512("OTRv4+SMP-ARGON2-SALT-v3" || 0x00 || LEN(session_id) || session_id || LEN(first_fp) || first_fp || LEN(second_fp) || second_fp)`.  Every salt field is length-prefixed, so `(session_id, fp, fp)` triples cannot be re-split into a colliding one.  The salt is deterministic and must be — both peers have to reach the same scalar and SMP has no message in which to carry a salt — but `session_id` is per-DAKE, so even the same two peers re-running SMP derive under a fresh salt.  Argon2 failure does not fall back to the weaker stretch; failing open there would undo the entire point.

**What did NOT change.**  The `0x02` derivation is retained byte-for-byte, pinned by a frozen test vector that was cross-checked against an independent Python implementation rather than against the Rust code.  Message layouts are identical between `0x02` and `0x03` — measured wire sizes unchanged at 5849 / 12096 / 6248 / 5472 bytes.  No other key schedule, no message authentication rule, no replay window, no ratchet, no DAKE, no voice cryptography.  Cost on this hardware: 0.192 s per derivation, run once per verification.

**Documentation retraction.**  `docs/FEATURES.md` and `README.md` had both claimed an "Argon2id KDF protecting the SMP vault" running inside `otrv4_core`, and audit finding 6 was recorded closed on the same premise.  None of it was true: `argon2` was not a crate dependency, no Rust source referenced it, and `src/smp_vault.rs` is an in-memory zeroizing store with no key derivation in it.  The only real Argon2id was Python-side and at-rest.  The claim survived a documentation-synchronisation pass because the table was read and not checked.  Retracted in `dc82681`, then made true where it mattered here.  `tests/test_kdf_claims_are_true.py` now reads `Cargo.toml` and the Rust sources instead of the prose, and SECURITY.md carries the retraction as caveats 14 and 15.

**At-rest KDF downgrade is no longer silent.**  `otrv4+.py::_derive_key` caught every Argon2 failure with a bare `except Exception: pass` and fell through to scrypt, with the only notice an import-time print.  A 64 MiB allocation genuinely can fail on a pressured handset, so this was reachable.  The fallback is kept — losing access to your own SMP secrets is worse than a weaker KDF at rest, and the load path already tries both — but it warns once with the reason, and `kdf_backend()` reports which KDF actually ran.

**Also.**  The SMP wire byte is now pinned by `tests/test_protocol_version.py`, which `docs/VERSIONING.md` had claimed for it without it being true.

**Verification.**  Python 1633 passed, 43 skipped, 1 xfailed.  Rust 77 passed (was 65).  Twelve new Rust tests cover the derivation directly — that the salt binds the session ID, that it binds the fingerprints, that it is role-independent, that field boundaries cannot collide, that Argon2 and the legacy stretch disagree, and that a mixed-version pair aborts with an actionable error.  Sixteen new Python tests in `tests/test_smp_argon2_wire_v3.py` drive the real compiled extension through all four SMP steps, plus three in `tests/test_protocol_version.py` pinning the wire byte.  **Not yet live-tested between two handsets** — the derivation is exercised through the PyO3 boundary and over loopback only.

---

## v10.12.0 — voice media liveness, authenticated endpoint recovery, documentation sync

*2026-08-25.  `VERSION → 10.12.0`, `otrv4_core 0.10.22`.*

**Encrypted voice over I2P now detects, diagnoses and recovers from a media path that stops.**  Before this release a call whose inbound media died stayed "up" indefinitely: the transmit side kept succeeding, because a datagram handed to the local SAM UDP bridge is accepted whether or not the session behind it still exists, so no counter anywhere went wrong.  The call looked healthy and carried nothing.

**Detection.**  A liveness watchdog runs in both transport modes, checking at the media probe cadence (5 s) and measuring silence since the last frame that *authenticated* — not since the last datagram that arrived, which a dead path can still produce.  A new `dgram_in` counter, incremented before every filter, disambiguates the previously ambiguous `rx=0`: `rx=0 dg=0` is a dead path, `rx=0 dg>0` is a live path with the fault above it.

**Recovery.**  When nothing is arriving at all, the endpoint is replaced: the old SAM session is closed, a new one built, and the new destination announced to the peer in a new `MEDIAPATH` control message.  The announcement is authenticated from the committed epoch root (`derive_endpoint_tag` over call_id, epoch, sequence, destination and role), so a stale, forged or rolled-back address is rejected.  No media key derives from the destination, so moving the address invalidates no key: the epoch, replay windows, ratchet and call identity all survive recovery untouched, and a packet already accepted stays rejected afterwards.  Recovery is confirmed by inbound media resuming, never by the clock.

**SAM-session-aware backoff (`b12c802`).**  A SAM session lives exactly as long as its control socket.  Measured on a real Wi-Fi→mobile transition, the diagnosis already read `SAM control socket open` — the session had never been destroyed, the router was rebuilding tunnels under a destination that was still ours — and rebuilding anyway cost 21.2 s plus ~20 s of our own `tx` at zero.  The rebuild is now held for `VOICE_RX_SESSION_HOLD_S` (30 s) while the control socket is open.  The user warning is **not** delayed, the dead horizon moves with the hold so the recovery window can never shorten, a closed or unknown socket is treated as gone and behaves exactly as before, and `OTRV4PLUS_RX_SESSION_HOLD_MS=0` disables it.

**Cold paths are no longer mistaken for broken ones (`09f800d`).**  Media first flowed at t=96 s on a live call while the watchdog fired at 26.6 s and rebuilt an endpoint that was merely still coming up, costing ~70 s of silence.  Until one frame has authenticated, `VOICE_RX_START_GRACE_S` (120 s) replaces the warning threshold and the dead horizon moves with it.

**Bounded.**  Worst case from media death to teardown is 465 s for a proven path and 795 s for one that never carried audio.  All four figures (held and unheld) are computed from the constants by `TestTheWorstCaseIsBounded`, which fails if `docs/VOICE_MEDIA_PATH.md` and the code disagree.

**PyO3 thread-affinity crash fixed (`c98ba9b`).**  `DakeOutput` is `#[pyclass(unsendable)]`: it records its creating thread and panics if touched from another.  The OTR executor was a `ThreadPoolExecutor(max_workers=2)` directly contradicting its own "single thread" comment, so a DAKE could be started on one worker and continued on the other — `DakeOutput is unsendable, but sent to another thread`, a hard crash.  Serialised to one worker.  This protects more than the PyO3 requirement: OTR session processing is stateful, and two messages for one peer must not be processed concurrently regardless — ratchet state, skipped-message-key accounting, SMP state and DAKE state all depend on it.  The dead synchronous fallback `_handle_otr_in`, which would have re-introduced engine calls on the event loop, was deleted in `df7349d`; `tests/test_otr_thread_affinity.py` asserts it stays gone.

**XMPP keepalive no longer disconnects working streams (`5e8d4e8`).**  XEP-0199 IQ pings with a 30 s timeout over three I2P hops were declaring dead a stream that was carrying traffic — proved from logs showing rekeys committing 3.2–22 s before a "dead" verdict.  Quiet threshold 180 s, ping timeout 60 s, two consecutive failures required, and an inbound-stanza filter that counts *any* traffic as liveness.  Field-verified: 0 disconnects and 0 keepalive lines across a 31-minute call.

**Rekey no longer wedges on one lost message (`f129578`).**  A responder that lost a `REKEYACK` previously left both sides unable to rekey for the rest of the call.  Field-verified: 14 rekeys committed, 0 timeouts.

**Termux incoming-call UX (`d0bfa11`).**  Notification, ringtone and ACCEPT/DECLINE actions wired to the existing call state machine over a FIFO, with single-use call-bound tokens.  No UI string is a security predicate.

**Terminal and session UX (`648f089`).**  Mouth-to-ear readout colour-banded against ITU-T G.114 (green ≤400 ms, yellow ≤800 ms, red above); wrong login passwords re-prompt instead of failing the session; an OTR session whose peer leaves and does not return is cleared automatically, so `/otr` works on their return.

**Documentation synchronised and versioning made explicit.**  `docs/VERSIONING.md` added.  Version strings, which had drifted to five different values across `otrv4+.py`, `otrv4plus_xmpp.py`, `Rust/Cargo.toml`, `Rust/pyproject.toml` and the README badge, were reconciled to one.  Stale wire figures corrected across the README (the Opus frame default moved 40 ms → 60 ms and the packet 199 B → 279 B in an earlier cycle without the documentation following).  `docs/FEATURES.md` still listed voice as out of scope and is rewritten.  **Correction:** the "no Python `cryptography` dependency" claim from v10.7 no longer holds — `otrv4plus_voice.py` uses that library for the media AES-256-GCM, HKDF-SHA512 and X448.  The chat path remains Rust-only; the voice path does not, and every document that claimed otherwise now says so.

**XMPP gets a persistent identity and real TOFU; IRC deliberately does not.**  Both protocols regenerated their Ed448 identity every launch, and both wrote to the same `~/.otrv4plus/trust.json`.  For IRC that is correct — a nick is ephemeral, so a fingerprint pinned to one is pinned to nothing.  For XMPP it was not: a JID is durable, so a fingerprint that changed every restart carried no information, and because `add_trust` raises `FingerprintMismatchError` when the stored value differs, the *second* session with any peer you had trusted printed "This may indicate a MITM attack".  Every reconnect.  A warning shown that often is a warning that will be ignored the once it is real.  A complete TOFU implementation, `TrustDatabase.check_or_pin()`, had been sitting in the tree with zero callers because it could not work against an identity that never persisted.

  * **XMPP identity persists.**  One sealed Ed448 identity, reloaded every run.  It reuses the Android B1 mechanism rather than inventing a second one: `Rust/src/identity.rs` seals and unseals inside Rust, so the seed never becomes a Python object and no `get_seed()` accessor exists.  `otrv4plus_identity.py` adds only the Termux-side key custody and file handling.  **The at-rest protection is filesystem permissions, not a passphrase** — the DEK is a 0600 file, because Termux has no keyring — and that limit is stated wherever the feature is described rather than glossed as "encrypted at rest".  Loading fails closed: a record that will not open is never silently replaced, because regenerating would change our fingerprint with no signal and every peer holding a pin would see it as an attack we caused.
  * **XMPP trust is pinned.**  First contact shows the fingerprint and asks once.  A match afterwards asks nothing.  A **change** is reported, does not replace the stored pin, offers no `y`-answerable prompt, does not continue into SMP setup, and refuses voice for that peer until `/trust-reset <jid>` is typed deliberately.  TOFU is identity *continuity*: a matching pin authorises nothing, SMP remains the authentication mechanism, and `_smp_verified` remains the only gate on a call — the mismatch refusal is layered on top of it, never an alternative route through.
  * **IRC is unchanged and now writes nothing.**  Fresh identity every run, trust held in memory for the session so a `y` still sticks across a reconnect within one run, nothing on disk.  Removing the write is also what removes the false mismatch — the warning was not suppressed, the record that caused it stopped being created.
  * **The stores are separate.**  XMPP owns `~/.otrv4plus/xmpp/`; stored SMP passphrases are migrated there once, with the `.smp_seed` that decrypts them, and the legacy copies are left for IRC.

**SMP says why it stopped, without letting a peer capture your typing.**  A responder with no stored passphrase queued `SMP_ABORT` and returned in silence: it told its own user nothing, and the initiator saw a generic abort indistinguishable from a wrong passphrase — so the one failure a user can actually fix looked like the one they cannot.  The responder is now told what happened and which command fixes it, and the abort carries an optional `NOSECRET` reason so the initiator can say "your peer has not stored the passphrase yet" rather than "aborted".  The payload was previously empty and ignored, so an older peer drops it exactly as before; it is a diagnostic that only chooses wording, never a predicate, because it is text a peer controls.

  The obvious fix — prompting the responder for the secret — was deliberately **not** implemented.  `_pending[peer] = "smp_secret"` makes `dispatch_line` swallow the next line typed ahead of every command except `/quit`, so letting an inbound SMP1 arm it would let a peer decide that the user's next sentence, possibly meant for a different conversation, becomes a stored secret.  The secret is supplied only by an explicit local `/smp-secret <secret>`, and tests assert that nothing in the protocol engine can reach the prompt.

**Verification.**  Python `1483 passed, 43 skipped, 1 xfailed` (3.12, repo root).  Rust `65 passed`.  52 new tests across `tests/test_identity_and_tofu.py` and `tests/test_smp_no_secret.py`, mutation-tested with 13 mutations: 12 killed, and the 13th shown to be an equivalent mutant (the ephemeral-trust guard is deliberately duplicated in `__init__` and `_load`; removing *both* is killed, removing either alone changes nothing).  The SAM-session-hold invariants were mutation-tested: removing the hold, applying it when the session is gone, delaying the warning with it, failing to move the dead horizon, removing the rebuild gate, and changing the constant or the documented bound without the other each make the suite fail.

---

## v10.10.0 – v10.11.1 — released without changelog entries

These releases shipped the XMPP transport, its security hardening, the Tor
control-plane route, and the first working encrypted voice path, but no
changelog sections were written at the time.  Rather than reconstruct them after
the fact, they are recorded here as a gap.  The contemporaneous record is:

* **XMPP transport and hardening (v10.10.4)** — README *"XMPP transport"* and *"Security hardening"*.
* **Voice calling, hybrid voice key exchange, two-phase rekey, AAudio backend (v10.11.0)** — README *"Encrypted voice calls"*; `docs/VOICE_AUDIT_REPORT.md`.
* **Voice security fixes (v10.11.1)** — README *"Security fixes in v10.11.1"*.
* Commit range `da691d1..624bbca` and the audit documents dated in that window.

---

## v10.9.2 — formal protocol specification + documentation pass

**`docs/SPEC.md` added.**  A complete byte-level wire specification: exact field offsets and sizes for DAKE1/2/3 and the ClientProfile, the KDF construction with the full usage-ID table, the normative session-key derivation order, the hybrid PQC SMP construction (group params, length-prefixed wire encoding, group-element validation bounds, the 50,000-round secret derivation, the Schnorr ZKP construction, and the PQ binding layer), the fragmentation format, the DAKE/SMP state machines, normative security requirements, and the RFC 3526 prime in full.  The goal is that a qualified developer can write a compatible implementation in any language from this document alone, without reading the source.

**Documentation updated** for the hybrid PQC SMP across `README.md` (added a "Why OTRv4+ vs alternatives" comparison table and a 30-second pitch, and linked `docs/SPEC.md` prominently), `SECURITY.md` (MITM and quantum-adversary rows note hybrid PQC SMP; memory table adds the SMP ML-KEM secret key, ML-DSA signing key, and `pq_binding_key` rows; new caveat documenting the construction and the variable-time ZKP scalar limitation), and `docs/WHY.md` (SMP description rewritten, I2P timing corrected to the measured ~15–16 min).  `termux_install.sh` rewritten Rust-only.

Version strings aligned to 10.9.2 across `otrv4+.py` and `smp.rs`.  No protocol or wire change from v10.9.1.

---

## v10.9.1 — hybrid PQC SMP timeout + I2P transport tuning

**SMP session timeout raised 600 s → 2700 s (45 minutes).**  The hybrid PQC SMP wire overhead over I2P is substantial — SMP2 is 49 fragments of ML-KEM and ML-DSA material — and the initiator was timing out milliseconds before receiving SMP4 on a slow I2P path.  Measured end-to-end: full DAKE + SMP VERIFIED over I2P SAM (irc.postman.i2p) in ~15–16 minutes; under 6 minutes over TLS clearnet.

**I2P transport tuning (live-tested against irc.postman.i2p).**  Fragment payload reduced 450 → 380 bytes after the stricter postman line limit truncated the DAKE1 tail ("Invalid wire format"; reassembled 5310 vs 5940 chars on TLS confirmed truncation).  Send pacing changed from per-fragment delay to a batch strategy — 2 fragments then a 6-second pause (~0.33 lines/sec) — after 200 ms / 600 ms / 1200 ms per-fragment all still triggered Excess Flood disconnection.  Tor stays at 200 ms; TLS uses the token bucket.

**Per-panel scroll fix.**  `_scroll_history` was a single global list mixing all channels' terminal output, so Ctrl+P scrollback in one channel showed another channel's messages.  It is now rebuilt from the active panel's own history on every tab switch.

**IRCv3 typing notifications (P2P).**  `@+typing=active/done TAGMSG` sent on keypress/submit in private panels; received TAGMSG shows a transient "✍ is typing…" line.  Channel panels unaffected.

---

## v10.9.0 — hybrid post-quantum SMP

**The Socialist Millionaire Protocol is now hybrid post-quantum.**  The classical OTRv4 four-step Schnorr ZKP over the 3072-bit MODP group (RFC 3526 Group 15) is preserved verbatim and now runs alongside an ML-KEM-1024 + ML-DSA-87 binding layer.  Forging a false "verified" result requires breaking the 3072-bit discrete log, ML-KEM-1024, and ML-DSA-87 **simultaneously**; the construction is never weaker than classical SMP against a classical adversary.

**Construction.**  In SMP1 the initiator generates an ML-KEM-1024 keypair and an ML-DSA-87 keypair and appends the encapsulation key (1568 B) and ML-DSA-87 public key (2592 B) to the classical payload.  In SMP2 the responder encapsulates to derive `kem_ss`, derives `pq_binding_key = KDF(PQ_BRACE_KEY, domain || kem_ss || transcript_tag, 32)`, generates its own ML-DSA-87 keypair, and signs the entire SMP2 wire body under `pq_binding_key` as context.  SMP3/4 each verify the previous step's ML-DSA-87 signature before processing the classical fields, then sign their own output.  All KEM/DSA secret material is `ZeroizeOnDrop` and wiped immediately after use.

**Wire versioning.**  Byte 0 of each SMP message is `0x01` (classical) or `0x02` (hybrid PQ).  A version mismatch aborts the session — no silent downgrade.

**Critical bug fixed during development — KEM key mixing.**  The first hybrid implementation derived the SMP secret scalar from the KEM key as well as the passphrase.  But the initiator called `set_secret` **before** generating its ML-KEM keypair, so the KEM key was absent on the initiator side, while the responder received it in SMP1 and applied a re-bind step — so the two sides derived **different** secret scalars from the same passphrase and SMP failed with a false negative on every attempt, even though the ML-DSA-87 signatures all verified.  Unit tests missed it because they set up keypairs before `set_secret`; only live two-session testing caught it.  **Fix:** the KEM key was removed from the secret-scalar derivation entirely.  PQ security comes from `pq_binding_key` and the per-step ML-DSA-87 signatures; the secret scalar stays purely classical/symmetric.  After the fix, SMP VERIFIED over both TLS and I2P.

**Tests.**  15 hybrid-PQC SMP unit tests added (classical roundtrip, hybrid roundtrip, mismatched secrets in both modes, version-mismatch rejection, ML-DSA-87 context sign/verify, wrong-context rejection, ML-KEM-1024 encaps/decaps roundtrip, `pq_binding_key` determinism, PQ SMP with question field).  Combined suite 30+ Rust tests.

---

## v10.7.6 — Phase 5.4: constant-time SMP modular exponentiation

**The SMP modular exponentiation is now constant-time.**  SMP's `modpow` migrated from `num-bigint` (whose `modpow` running time depends on the exponent's bit pattern) to `crypto-bigint`'s `DynResidue` (Montgomery-form, constant-time in the exponent).  This closes a timing side-channel on the secret SMP exponents: the blinding scalars (a2/a3/b2/b3), the SMP secret itself, and the ZKP randomisers (r4b/r5b/r6b…).  This was the last open security-hardening item on the ROADMAP.

**Spec unchanged.**  The 3072-bit group (OTRv4 §5.3 — same prime, same order (p-1)/2, same generator g=2) is identical; only the *implementation* of exponentiation changed.  The wire format is byte-for-byte the same and interop with prior OTRv4+ versions is preserved.  Verified live: full DAKE + SMP VERIFIED over I2P with a peer running the previous build.

**Scope.**  All 15 secret-dependent `modpow` call sites now route through a constant-time `mod_exp` that internally uses `DynResidue`; `mod_inv` (Fermat `a^(p-2)`) inherits constant-time from it.  Public-value arithmetic (ZKP challenge/response reconstruction with `*`/`%`/`+`) and random sampling stay on `num-bigint` — there is no secret-dependent timing in those paths, so moving them would add risk for no security gain.  `num-bigint` therefore remains a dependency.

**Dependency.**  `crypto-bigint 0.5` promoted from a transitive dependency (already pulled in by the pqcrypto stack) to a direct `pq-rust`-gated dependency — no new crate compiled into the tree.

**Tests.**  Six SMP unit tests added (the crate had none before): `SMP_PRIME_CT` byte-equality against `SMP_PRIME`; `mod_exp` small known-answer (2¹⁰); `mod_exp` cross-checked against `num-bigint`'s reference `modpow` at full 384-byte width; `mod_inv` roundtrip; full SMP1→4 matching-secret VERIFIES; mismatched-secret FAILS.  These are build-time correctness gates — they caught a wrong-group-size bug during development (see below) before it could reach a live session.

**Bug fixed during development.**  `SMP_PRIME_BYTES` was declared `256` but the SMP prime is 3072-bit = **384 bytes**.  The first migration attempt used a 2048-bit `Uint`, which silently truncated the top 1024 bits of the prime; the `mod_exp` reference-cross-check and full-roundtrip tests failed deterministically and exposed it.  Corrected to `U3072` / `Uint<48>` / 384-byte width throughout.  The prior `num-bigint` code was never affected by the `256` mislabel because its `fixed_bytes` helper only pads up to a floor and never truncates, and real group elements already exceed 256 bytes.

`cargo test`: 26 passed (20 prior + 6 SMP), 0 warnings.  Live: DAKE + SMP VERIFIED over I2P with peer QuartzRoot.  VERSION → 10.7.6, otrv4_core 0.10.23.

---

## v10.7.5 — ClientProfile validity tightened to 14 days

The OTRv4 spec §4.1 recommends short ClientProfile lifetimes (weeks rather than years).  Earlier versions used a 365-day expiry that was inherited from the pre-ephemeral design and never revisited.  For OTRv4+, where the long-term identity key is regenerated at every launch, a 1-year profile validity widened the impersonation window without buying anything — peers see a fresh profile on every DAKE1 anyway.

**Changed.**  `ClientProfile.expires = self.created + 365 * 24 * 3600` → `self.created + self.VALIDITY_SECONDS`, where `VALIDITY_SECONDS = 14 * 24 * 3600`.  Two sites (constructor and `renew()`) now reference the single class-level constant, so they can't drift again.  Matches `otr4j`'s default.

No protocol or wire change.  Existing offline-cached profiles older than 14 days now require a fresh DAKE1 (which OTRv4+ would have done anyway because of session ephemerality).

---

## v10.7.4 — Phase 5.3k + 5.3i-D: Rust-core-only, the architectural finish line

**All C extensions retired.**  OTRv4+ now has a single cryptographic implementation surface: the Rust `otrv4_core` PyO3 module.  No second backend, no compile-time conditionals selecting between paths, no Python-vs-Rust comparison checks at boot.

**Phase 5.3k — file deletions and import removal.**
- `otrv4+.py`: the `otr4_ed448_ct` import block deleted.  A grep for `_ed448_ct.` member access was empty before deletion — the import was a defensive ground-truth that had no live callers anywhere in the codebase.  `ED448_CT_AVAILABLE` removed.  The `_sys.path.insert(...)` line was retained (still needed for `otrv4_core` import resolution).
- `git rm`: `otr4_crypto_ext.c`, `otr4_crypto_ext.so`, `otr4_crypto_ext.cpython-313-aarch64-linux-android.so`, `otr4_ed448_ct.c`, `otr4_ed448_ct.so`, `otr4_mldsa_ext.c`, `otr4_mldsa_ext.so` (the last set was orphaned since v10.6.18), `setup_otr4.py`.
- Test migration: seven test files in `tests/` (`test_mlkem_kat.py`, `test_property.py`, `test_differential.py`, `fuzz_harnesses.py`, `test_ratchet_torture.py`, `test_ring_android.py`, `test_attacks.py`) migrated from `import otr4_crypto_ext as _ossl` to `import otrv4_core as _ossl`.  The Rust module exposes `mlkem1024_keygen` / `_encaps` / `_decaps` with identical signatures, so the migration was a one-line import swap for six of them.  `test_attacks.py` additionally uses `_ossl.cleanse`, so it received a small `_OsslShim` providing the Rust ML-KEM functions plus a `ctypes.memset` cleanse.
- `git rm tests/test_otr.py` — this was a smoke test for all three retired C extensions' surfaces (bignum ops, `ring_sign`, `ed448_scalarmult`, `mldsa87_*`); after the migration it tested only deleted code.
- Documentation updated across `README.md`, `SECURITY.md`, `docs/ROADMAP.md`, `CHANGELOG.md`, `docs/FEATURES.md`, `docs/DEVELOPMENT.md`, `docs/MIGRATION.md`, `CONTRIBUTING.md`, and both `prebuilt/` READMEs.

**Phase 5.3i-D — `aead.rs` warning cleanup.**
The 13 deprecation warnings emitted by `aead.rs` since v10.6.19 were all uses of `aes-gcm 0.10`'s deprecated `GenericArray::from_slice` helper.  Fix: production sites now use `Aes256Gcm::new_from_slice(key)` (from the `KeyInit` trait, takes `&[u8]`, returns `Result<Self, InvalidLength>`) and convert the nonce slice to `&[u8; 12]` via `try_into()` then `Nonce::from(*nonce_arr)` (matching the actual `impl From<[u8; 12]> for GenericArray<u8, U12>` in `generic-array 0.14.7`).  Test sites use `Nonce::from(n)` directly since `n` is already `[u8; 12]`.  Restored the zero-warning Rust build that v10.6.18 originally achieved.

**Verified.**  `cargo test` 20 passed, 0 failed.  `cargo build` 0 warnings.  Live DAKE + SMP VERIFIED + multi-epoch ratchet across an I2P channel with peer `CopperFox`.

---

## v10.7.3 — Phase 5.3i-C: ML-KEM-1024 brace KEM moved to Rust

`MLKEM1024BraceKEM` (the double ratchet's post-quantum brace-key KEM) migrated from `_ossl.mlkem1024_*` to Rust `pqcrypto-mlkem 0.1.1`.  Same crate that already backs the DAKE KEM in `dake.rs`; the new `src/mlkem.rs` PyO3 module exposes three functions (`mlkem1024_keygen` / `_encaps` / `_decaps`) wrapping it.

**Subtlety.**  pqcrypto's `encapsulate(public_key)` returns `(SharedSecret, Ciphertext)` — the *opposite* tuple ordering from the C extension's `(ciphertext, shared_secret)`.  The Rust wrapper inverts the tuple to match the existing Python contract exactly; the existing Python callers and tests are unchanged.  Three Rust unit tests cover byte sizes against FIPS 203, full keygen→encaps→decaps shared-secret matching, and wrong-key rejection.

After this commit, `otr4_crypto_ext` had no remaining callers anywhere in the codebase.  The import block in `otrv4+.py` was removed; the `.c`/`.so` files were left in place for Phase 5.3k to delete.

`Rust/Cargo.toml`: `otrv4_core` version bumped 0.10.21 → 0.10.22 to reflect the new module.

---

## v10.7.2 — Phase 5.3i-B: `_ossl.cleanse` replaced with `ctypes.memset`

The OpenSSL-backed `_ossl.cleanse(bytearray)` zeroization helper replaced with a module-level `_secure_wipe(bytearray)` using `ctypes.memset` via a `c_char * len` view into the bytearray's buffer.  This is the standard dead-store-resistant wipe technique (memset through a `volatile`-ish indirection so LLVM cannot prove the writes are unobservable and elide them).

**Sites updated.**  Eight `_ossl.cleanse(...)` calls repointed to `_secure_wipe(...)`.  Two were deleted as redundant (`SecureMemory.zeroize` already wiped via `ctypes`; `_secure_file_destroy` already wiped its key buffer manually).

No third-party-library dependency for memory wiping anywhere in the codebase now — `ctypes` is stdlib, `zeroize::Zeroize` is in Rust.

---

## v10.7.1 — Phase 5.3i-A: dead bignum wrappers + `disable_core_dumps` migration

Four dead Python wrappers around the C extension's bignum surface deleted as part of the 5.3i lead-in.  All four were leftovers from the pre-Rust-SMP era when SMP arithmetic lived in Python and called into `otr4_crypto_ext.bn_*`.  Since the v10.6.x Rust SMP migration, SMP modular arithmetic has lived entirely inside `src/smp.rs` (using `num-bigint`); the wrappers had no callers.

- `_ct_mod_exp` (wrapper around `_ossl.bn_mod_exp_consttime`) — deleted.
- `_ct_mod_inv` (wrapper around `_ossl.bn_mod_inverse`) — deleted.
- `_ct_rand_range` (wrapper around `_ossl.bn_rand_range`) — deleted.
- `SHA3_512.hash_to_int` — deleted.  Referenced the long-removed `SMPConstants` class.

`disable_core_dumps()` migrated from `_ossl.disable_core_dumps` to Python `resource.setrlimit(RLIMIT_CORE, (0, 0))`.  Pure stdlib; no C extension call.

Python-only change; no Rust rebuild required.

---

## v10.7 — Phase 5.3h-D complete: Python cryptography library fully removed

**The Python `cryptography` library is no longer imported or used in any code path. Every asymmetric and symmetric cryptographic operation runs in the Rust `otrv4_core` core.**

v10.7 is the final stage of Phase 5.3h-D. Stages 1 and 2 (v10.6.20, v10.6.21) moved the last two live cryptography-library uses — Ed448 verification and the X448 ratchet DH — into Rust. v10.7 removes the dead code that still referenced the library and deletes the import.

### What was removed

**The pure-Python `OTRv4DAKE` fallback class — 863 lines.** This class was the original Python DAKE implementation, kept as a fallback for builds without the Rust core. It was already uninstantiable in practice:

- `RustDAKEAdapter.__init__` either succeeds with the Rust backend or raises `RuntimeError`. It never constructs `OTRv4DAKE`. The `_use_rust` flag was always `True` by the time any adapter method ran.
- The Rust ratchet (`RUST_RATCHET_AVAILABLE`) and Rust SMP have been mandatory since v10.6.11 — a build without the Rust core raises long before any DAKE fallback could matter. The Python DAKE could never actually carry a session to completion.

So `OTRv4DAKE` was ~860 lines of unreachable code plus, in `RustDAKEAdapter`, 12 dead `if not self._use_rust: return self._py_fallback.…` branches. All deleted.

**The `_use_rust` / `_py_fallback` machinery.** 12 dead guard blocks, the `self._use_rust` / `self._py_fallback` field declarations, the dangling end-of-`__init__` fail-fast block, and the `MLDSA87_AVAILABLE and self._use_rust` guard simplified to `MLDSA87_AVAILABLE`. Three debug-tag sites that read `_use_rust` for a "🦀/🐍" label are hardcoded to Rust.

**The cryptography library import.** The top-of-file block

```python
try:
    from cryptography.hazmat.primitives.asymmetric import ed448, x448
    from cryptography.hazmat.primitives import serialization
    ...
```

is gone, replaced by a comment recording that all crypto is now Rust-side.

### What was rescued and rewritten

**`_safe_b64decode`** was a `@staticmethod` on `OTRv4DAKE` with five callers (three inside the deleted class, two elsewhere — `_handle` paths around lines 11116 and 12497). It is lifted to a module-level function defined before `class DAKE1RateLimiter:`. All five callers repointed from `OTRv4DAKE._safe_b64decode(...)` to the bare `_safe_b64decode(...)`.

**`ClientProfile.__init__`** previously accepted legacy `ed448.Ed448PrivateKey` / `x448.X448PrivateKey` arguments and converted them to Rust handles via `isinstance` branches (a test-only path). Those branches are deleted (option B1): `ClientProfile` now accepts only `None` (generate a fresh Rust handle) or an already-constructed handle. The cryptography-library type hints on the `__init__` signature are stripped. Every runtime `ClientProfile()` call site constructs with no arguments, so nothing in production is affected.

**Four `serialization.Raw` sites removed.** `remote_long_term_pub` has held raw 57-byte Ed448 public-key bytes since v10.6.19 (Phase 5.3h-C), so the `.public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)` calls in `get_fingerprint()`, `_get_remote_fp()`, and the two `pub_key_data` extraction sites were operating on raw bytes anyway (their surrounding `try/except` swallowed the `AttributeError`). Replaced with direct `bytes(...)` use. The `remote_long_term_pub` type hint changed from `Optional[ed448.Ed448PublicKey]` to `Optional[bytes]`.

### Net effect

883 lines removed from `otrv4+.py`. No Rust changes — the Rust core was already complete at the v10.6.21 state. The crypto surface of the project is now Rust (`otrv4_core`) plus two C extensions (`otr4_crypto_ext`, `otr4_ed448_ct`) slated for removal in Phase 5.3i / 5.3k. There is no OpenSSL-backed Python crypto anywhere.

### Files touched

- `otrv4+.py`: deleted `OTRv4DAKE` class and `_use_rust`/`_py_fallback` machinery; rescued `_safe_b64decode` to module scope; rewrote `ClientProfile.__init__` (B1); removed four `serialization.Raw` sites; removed the `from cryptography...` import; VERSION → `10.7`
- `README.md`: chip → v10.7; architecture box notes the library is removed; caveat about the cryptography library replaced; Quick start drops the `pip install cryptography` step
- `SECURITY.md`: known-issue 3 rewritten — the cryptography library is gone, with the v10.6.18→v10.7 removal sequence documented; memory-safety model updated
- `docs/ROADMAP.md`: Phase 5.3h-D marked complete; 5.3i is now the largest remaining hardening item
- `docs/FEATURES.md`: primitive table no longer lists any cryptography-library implementation
- `CHANGELOG.md`: this entry

### Build verification

```
cargo test --release --no-default-features --features pq-rust
# expected: 17 passed (5 ring_sig + 1 RFC 8032 Ed448 + 3 mldsa + 3 aead
#                      + 3 key_handles Ed448 + 2 X448)
```

`python otrv4+.py --debug` boots to the connect screen with no `NameError` or `ImportError` — the boot-check that confirms every reference to the deleted class and removed imports was caught. Live: DAKE + SMP verified over I2P.

---

## v10.6.21 — Phase 5.3h-D stage 2: X448 ratchet DH moved to Rust

**The double ratchet's X448 Diffie-Hellman now runs in the Rust core. No Python cryptography-library X448 remains in the message path.**

`RustBackedDoubleRatchet` performed its DH ratchet steps with `cryptography.x448` — `X448PrivateKey.generate()`, `.exchange()`, `X448PublicKey.from_public_bytes()` — running on every message after the first. These now use the Rust `otrv4_core` `X448KeyHandle`.

**No new Rust crypto.** `generate_x448_keypair()` and `X448KeyHandle.dh()` already existed (used by `ClientProfile` since the v10.6.12 handle work) and were already registered in `lib.rs`. Stage 2 was a Python swap plus two Rust test vectors.

### Python changes (seven edits in `RustBackedDoubleRatchet`)

- `__init__` and `from_dake_output`: `dh_ratchet_local` is now an `X448KeyHandle` from `generate_x448_keypair()`; `dh_ratchet_local_pub` from `handle.public_bytes()`.
- `_decrypt_new_dh`: receive-side and send-side DH via `handle.dh(peer_pub_bytes)`, which takes the raw 56-byte peer key directly.
- `_ratchet`: send-side forced ratchet step, same swap.
- The first-message remote-pub record stores raw 56 bytes only; `dh_ratchet_remote` (the object) is set to `None` — it was never read anywhere, every consumer uses `dh_ratchet_remote_pub` (the bytes).

### Correctness

X448 is RFC 7748 and fully deterministic — a given (clamped scalar, u-coordinate) pair has exactly one correct output. The `x448` crate clamps the scalar inside `Secret::from` (RFC 7748: `byte0 &= 252`, `byte55 |= 128`) and rejects low-order points, matching OpenSSL's behaviour. A v10.6.21 peer and an older cryptography-library peer therefore derive byte-identical DH secrets and the ratchet stays in sync.

Two Rust tests added to `key_handles.rs` as the build-time desync guard:

- `x448_rfc7748_known_answer` — the `x448` crate reproduces RFC 7748 §5.2's published X448 test vector. Since OpenSSL also implements RFC 7748, matching the vector means the two agree.
- `x448_handle_dh_is_symmetric` — two generated handles derive the same shared secret from each other.

### Files touched

- `Rust/src/key_handles.rs`: added `x448_rfc7748_known_answer` and `x448_handle_dh_is_symmetric` tests
- `Rust/Cargo.toml`: version 0.10.20 → 0.10.21
- `otrv4+.py`: seven ratchet edits; VERSION → `10.6.21`

### Build verification

```
cargo test --release --no-default-features --features pq-rust
# expected: 17 passed (15 prior + 2 X448)
```

Live: DAKE + sustained multi-message exchange both directions over I2P, across 5+ DH-ratchet epochs (DATA ratchet counter stepped 0→5). Every message decrypted clean — the proof that the Rust X448 swap is byte-correct against a live peer. The test spanned multiple I2P transport disconnects; the ratchet stayed in sync across them.

---

## v10.6.20 — Phase 5.3h-D stage 1: ClientProfile Ed448 verify moved to Rust

**The last security-critical Ed448 operation that used the Python cryptography library now runs in Rust.**

`ClientProfile.decode()` verified incoming-peer profile signatures with `ed448.Ed448PublicKey.from_public_bytes(pub).verify(sig, signed_data)`. It now calls a new Rust PyO3 function, `otrv4_core.verify_ed448_sig(pub_bytes, msg, sig_bytes) -> bool`.

### Correctness

`verify_ed448_sig` wraps `VerifyingKey::verify_raw` — the inherent pure-Ed448 verifier from `ed448-goldilocks-plus` 0.16. This is the exact counterpart of `Ed448KeyHandle::sign`, which calls `SigningKey::sign_raw`. ClientProfile signatures are produced by that same handle's `sign()` method (`encode()`, the `self.identity_key.sign(...)` call), so signer and verifier now use identical RFC 8032 pure-Ed448 framing with an empty context. A profile signed by any v10.6.x build verifies unchanged.

`verify_ed448_sig` returns `False` on a failed verification (bad signature, public key not a valid curve point) and raises `ValueError` only on structurally malformed input (wrong public-key or signature length), so the Python caller can distinguish a forged profile from malformed bytes.

### Crate API note

The `ed448-goldilocks-plus` 0.16 `VerifyingKey` is constructed via `VerifyingKey::from_bytes(&[u8; 57])`, not a `TryFrom<&[u8; 57]>` impl (the `TryFrom<PublicKeyBytes>` impl the compiler suggests is a pkcs8 wrapper). `Signature` is built from a slice via `Signature::try_from(&[u8])`, which checks length internally. Both were confirmed against the installed crate source rather than assumed.

### Files touched

- `Rust/src/key_handles.rs`: added `verify_ed448_sig` PyO3 function, a `#[cfg(test)]` module with three tests (`ed448_sign_then_verify_roundtrip`, `ed448_verify_rejects_tampered_msg`, `ed448_verify_rejects_bad_lengths`), and the `VerifyingKey` / `Signature` imports
- `Rust/src/lib.rs`: registered `verify_ed448_sig`
- `Rust/Cargo.toml`: version 0.10.19 → 0.10.20
- `otrv4+.py`: `ClientProfile.decode()` swaps to `_RustDAKE_module.verify_ed448_sig`; `_check_rust_requirements` requires it; VERSION → `10.6.20`

The `ed448` cryptography-library import was **not** removed at v10.6.20 — the legacy non-Rust DAKE paths still referenced it. It was removed at v10.7 when the dead `OTRv4DAKE` class that contained those paths was deleted.

### Build verification

```
cargo test --release --no-default-features --features pq-rust
# expected: 15 passed (12 prior + 3 key_handles Ed448)
```

Live: DAKE completes; the peer's ClientProfile signature verifies through the Rust path.

---

## v10.6.19 — Phase 5.3h, parts A2 + B + C

**Three of four production `cryptography` library use-classes retired. New Rust AEAD module. Startup migration for legacy orphan files.**

### Phase 5.3h scope reality check

Phase 5.3h was originally scoped as "one focused session, ~100-150 lines." Diagnostic showed this estimate was off by an order of magnitude: the `cryptography` library has 4 use classes (AESGCM, Ed448PublicKey, X448PrivateKey/PublicKey, serialization.Raw), totalling 40+ call sites with deep coupling to the ratchet's DH path.

v10.6.19 ships the three smaller sub-phases (A2 + B + C). The fourth (Part D — drop Ed448 verify, X448, and serialization.Raw) was multi-session and rescheduled; it shipped across v10.6.20, v10.6.21, and v10.7.

### Part A2 — legacy on-disk file cleanup

Startup migration in `main()` securely destroys orphan files from pre-`~/.otrv4plus/` builds:

- `~/.otrv4_vault` (633 bytes, no current code references it)
- `~/.otrv4_smp_secrets.json` (97 bytes, legacy SMP-secrets file at home root)
- `~/.otrv4_keys/` (legacy keys directory)

Uses the existing `_secure_file_destroy()` NIST SP 800-88r1 primitive: encrypt zeros with a fresh AES-256-GCM key, overwrite the file with ciphertext + tag, fsync, zeroize the key via `_ossl.cleanse`, then unlink. No-op for new installs.

### Part B — AES-256-GCM moved to Rust

New `Rust/src/aead.rs` exposes two PyO3 functions:

- `otrv4_core.aes256gcm_encrypt(key, nonce, plaintext, aad) -> bytes`
- `otrv4_core.aes256gcm_decrypt(key, nonce, ct_and_tag, aad) -> bytes`

Wraps the `aes-gcm` 0.10 crate. Wire-identical to `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Three live AESGCM call sites swapped: `SMPAutoRespondStorage._load/_save`, `SecureKeyStorage._encrypt_key/_decrypt_key`, and `_secure_file_destroy`. Files written by v10.6.18 decrypt cleanly under v10.6.19. Three new Rust unit tests.

### Part C — Ed448PublicKey wrap removed at six live sites

Six `Ed448PublicKey.from_public_bytes(...)` call sites (three in `RustDAKEAdapter`, three in `OTRv4IRCClient`) swapped from cryptography-library wrapping to raw bytes. `remote_identity_key` and `remote_long_term_pub` now hold raw bytes; the SHA3-512 fingerprint path uses the bytes mirror directly.

### `cryptography` library import diet

Dropped `AESGCM` (replaced by Rust) and `hashes` (confirmed unused). The `ed448` and `x448` imports remained at v10.6.19; they were removed later in Phase 5.3h-D.

### Files touched

- `Rust/src/aead.rs`: new file, ~165 lines including tests
- `Rust/src/lib.rs`: added `pub mod aead;` and two `add_function` registrations
- `Rust/Cargo.toml`: version 0.10.18 → 0.10.19
- `otrv4+.py`: AESGCM/hashes imports dropped; three AESGCM sites swapped; six Ed448PublicKey wrap sites replaced; `_check_rust_requirements` requires the aead functions; startup orphan-file migration; VERSION → `10.6.19`
- `README.md`, `SECURITY.md`, `docs/ROADMAP.md`, `CHANGELOG.md`, `docs/FEATURES.md`: updated

### Build verification

```
cargo test --release --no-default-features --features pq-rust
# expected: 12 passed (5 ring_sig + 1 RFC 8032 + 3 mldsa + 3 aead)
```

---

## v10.6.18 — Phase 5.3j + Phase 5.3g (ephemeral-by-design decided)

**`otr4_mldsa_ext` C extension retired; ML-DSA-87 now runs entirely on `pqcrypto-mldsa 0.1.2` via Rust PyO3 bindings.**

The Python `MLDSA87Auth` class is unchanged externally — same `PUB_BYTES = 2592`, `SIG_BYTES = 4627`, same wire-format guards across the four parse sites in `EnhancedOTR.{_handle_dake1, _handle_dake2, _handle_dake3_initiator, _handle_dake3_responder}`. Three call sites internal to the class now delegate to `_RustDAKE_module.mldsa87_keygen / mldsa87_sign / mldsa87_verify` instead of the deleted `_mldsa.mldsa87_*` C extension entry points.

The new Rust module `Rust/src/mldsa.rs` is a thin PyO3 wrapper over `pqcrypto-mldsa::mldsa87::{keypair, detached_sign, verify_detached_signature}`. Three unit tests in the same file: round-trip, tampered-message rejection, FIPS 204 byte-size assertions (2592 / 4896 / 4627).

### Wire format

Byte-identical to v10.6.17. Both v10.6.17 and v10.6.18 peers can DAKE with each other — same FIPS 204 ML-DSA-87 parameter set, same PQClean reference implementation underneath.

### Cargo.toml hardening

`pqcrypto-mldsa` is pinned to `default-features = false, features = ["std"]` to disable AVX2 and NEON SIMD code paths. Same trap that hit `pqcrypto-mlkem` in v10.6.16: the NEON path triggers `SIGILL` on Termux/aarch64 at first `mldsa87_keygen()` call.

### Phase 5.3g — ephemeral identity (DECIDED)

After consideration, OTRv4+ keeps ephemeral identities by design. Fingerprints regenerate at every launch; no persistent vault. Rationale documented in docs/ROADMAP.md and SECURITY.md.

### Files touched
- `Rust/src/mldsa.rs`: new file, ~120 lines including tests
- `Rust/src/lib.rs`: added `pub mod mldsa;` and three `add_function` registrations
- `Rust/Cargo.toml`: pqcrypto-mldsa pinned to `default-features = false`, version 0.10.17 → 0.10.18
- `otrv4+.py`: removed `import otr4_mldsa_ext as _mldsa` block; `MLDSA87_AVAILABLE` reduced to a hardcoded `True`; three `_mldsa.*` calls in `MLDSA87Auth` swapped to `_RustDAKE_module.*`; `_check_rust_requirements` now requires `mldsa87_keygen/sign/verify`; VERSION → `10.6.18`
- `README.md`, `SECURITY.md`, `docs/ROADMAP.md`, `docs/FEATURES.md`: updated

### Build verification

```
cargo test --release --no-default-features --features pq-rust
# expected: 9 passed (5 ring_sig + 1 RFC 8032 + 3 mldsa)
```

---

## v10.6.17 — Phase 5.3f-narrow

**Boot-time cross-verify removed; RFC 8032 vectors now build-time gate.**

The Python boot helpers `_verify_ed448_rust_compat()` and `_verify_ring_sig_rust_compat()` are deleted. They previously generated a fresh Ed448 keypair via the cryptography library at every program start, signed a test message with both Rust and OpenSSL, and compared byte-for-byte.

Both functions and all four call sites are removed. Replacement: `Rust/src/test_vectors.rs` contains the RFC 8032 §7.4 "Blank" Ed448 vector as `const` arrays and a `#[cfg(test)]` harness that signs with `ed448-goldilocks-plus::SigningKey` and asserts byte-equality.

**Boot is faster** (saves ~200ms). Six obsolete boot-print lines no longer appear.

### Files touched
- `otrv4+.py`: deleted ~150 lines. VERSION → `10.6.17`.
- `Rust/src/test_vectors.rs`: new file, ~100 lines.
- `Rust/src/lib.rs`: added `pub mod test_vectors;`.
- `Rust/Cargo.toml`: version 0.10.16 → 0.10.17.

---

## v10.6.16 — ML-KEM migration

**`pqcrypto-kyber 0.8` (round-3 Kyber) replaced by `pqcrypto-mlkem 0.1.1` (FIPS 203 ML-KEM-1024).**

NIST finalised FIPS 203 in August 2024. The standard differs from round-3 Kyber in the Fujisaki-Okamoto domain-separator constants; algorithms and parameter sizes are otherwise identical. The `pqcrypto-mlkem` Rust API is drop-in compatible with `pqcrypto-kyber`.

### Cargo.toml carve-out

Pinned to `default-features = false, features = ["std"]` to select the portable PQClean C reference — the NEON path caused SIGILL at first `keypair()` call on Termux/aarch64.

### Wire compatibility

Wire-incompatible with v10.6.15 and earlier. Both peers must run v10.6.16+.

### Files touched
- `Rust/Cargo.toml`: dependency swap, version 0.10.14 → 0.10.16.
- `Rust/src/dake.rs`: 7 call sites renamed `pqcrypto_kyber::kyber1024::` → `pqcrypto_mlkem::mlkem1024::`.

---

## v10.6.15.5 — Cargo.toml: restore signing+pkcs8 features

**Latent silent build break exposed by `cargo clean`.**

An earlier hardening pass had set `ed448-goldilocks-plus` to `default-features = false, features = ["alloc"]`, silently dropping `signing` (which gates `SigningKey`) and `pkcs8`. The break was latent because the live `.so` kept running until a `cargo build` was forced. Fix restored `features = ["alloc", "signing", "pkcs8"]`.

---

## v10.6.15 — SMP race fix

**Tie-break by fingerprint when both peers run `/smp start` simultaneously.**

If both peers run `/smp start` near-simultaneously, each generates SMP1 locally before either receives the other's. Resolution: at SMP1 receive, if the engine is non-Idle, compare identity public bytes — lower fingerprint keeps initiator role, higher fingerprint yields, aborts its own `RustSMP`, rebuilds fresh, rebinds the secret from the `RustSMPVault`, and processes the incoming SMP1 as responder.

---

## v10.6.14 — `lazy_static` → `std::sync::LazyLock`

RustSec lists `lazy_static 1.5` as unmaintained. Replaced with stdlib `LazyLock` (stable since Rust 1.80). Three statics in `smp.rs` converted; all 31 call sites unchanged. MSRV raised to 1.80+.

---

## v10.6.13

**SMP regression fix from v10.6.12.**

v10.6.12 left seven Python call sites using the legacy `.public_key().public_bytes(...)` chain on what was now a Rust handle. One site, `EnhancedOTRSession.set_smp_secret`, read the local fingerprint through the broken chain and silently fell back to an empty bytes literal, diverging the SMP secret hash. All seven sites converted to `bytes(handle.public_bytes())`. No Rust changes.

---

## v10.6.12

**Phase 5.3e: long-term identity keys owned by Rust.**

`ClientProfile.identity_key` and `.prekey` are now `Ed448KeyHandle` and `X448KeyHandle` opaque PyO3 classes. Private bytes live inside Rust `SecretBytes<N>` (ZeroizeOnDrop). New Rust file `src/key_handles.rs` with `Ed448KeyHandle`, `X448KeyHandle`, `generate_ed448_keypair()`, `generate_x448_keypair()`. New `dake::PyDake::sign_profile_body_and_construct_with_handles` takes the handles directly. Wire-compatible with v10.6.11.

---

## v10.6.11

**Phase 5.4: Rust-only, no fallbacks, regression fix.**

OTRv4+ is now a thin Python wrapper around the `otrv4_core` Rust crate. No production codepath falls back to the C extension or the cryptography library for ring sig, Ed448 sign, DAKE, SMP, or ratchet. `_check_rust_requirements()` runs at module load and raises `ImportError` if the Rust core is missing or incomplete.

Note: the pure-Python `OTRv4DAKE` class was retained as nominal fallback code at v10.6.11, but `RustDAKEAdapter` already raised rather than constructing it — it was effectively dead from this version onward. It was formally deleted at v10.7.

---

## v10.6.10

**Phase 5.3d.** Bytearray + wipe in `RingSignature.sign()`. Contained a regression that broke DAKE3 (`_rust_ring_sign` called with a bare bytearray, rejected by PyO3). Fixed in v10.6.11.

---

## v10.6.9

**Phase 5.3c: Rust DAKE3 ring signature.** New file `src/ring_sig.rs` (~407 lines) implementing OTRv4 §4.3.3 Schnorr ring signature in pure Rust using `ed448-goldilocks-plus` and `sha3`.

---

## v10.6.8

**Phase 5.3b: dead-code disk persistence removal.** `_store_identity()` previously wrote encrypted private-key blobs to disk that nothing read back. Removed; one-shot migration overwrites and unlinks legacy `identity.ed448.bin` / `prekey.x448.bin`.

---

## v10.6.7

**Phase 5.3a-cleanup.** Added `ClientProfile.encode_unsigned()`. `RustDAKEAdapter.__init__` uses `sign_profile_body_and_construct` in a single FFI call.

---

## v10.6.6

**Phase 5.3a (Option A2): Ed448 sign via Rust.** Added `sign_profile_body_and_construct` and `ed448_sign_test` to the Rust DAKE class.

---

## v10.6.5

**Phase 5.2: `new_from_bytearrays`.** Rust constructor takes `Bound<PyByteArray>`, copies into `SecretBytes<N>`, then wipes the source bytearray in-place.

---

## v10.6.4

**Phase 5.1.** `RustDAKEAdapter.__init__` extracts identity and prekey private bytes into mutable bytearrays, wipes them after Rust copies into `SecretBytes`.

---

## v10.6.3

**Phase 4: DakeOutput opaque handle. 11/11 audit findings closed.**

DAKE session keys never cross the Python heap. The `DakeOutput` PyO3 handle holds them in a private `RefCell<Option<DakeSessionKeys>>` with no Python-visible accessor. `consume_into_ratchet()` moves them directly into the ratchet's owned `SecretBytes` fields, taking the actual `is_initiator` flag.

---

## Older versions

Earlier v10.6.x and v10.5.x focused on Rust SMP, Rust double ratchet, X448 ratchet bugs, fragment buffer collision fixes, and the C extension constant-time Ed448 path. See git history for detail.
