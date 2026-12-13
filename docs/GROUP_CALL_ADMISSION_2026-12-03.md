# MLS+ group calls: admission and lifecycle (2026-12-03)

Two reports from the owner on build `9bd015bf` (Android rc.217, desktop
0.17.1, core 0.16.0):

1. **Security.** An existing, verified group; two newly created accounts
   invited into it, still shown as needing verification; the administrator
   could call them anyway.
2. **Reliability.** A new group, three devices (Linux desktop, Pixel 7,
   25028RN03Y). The first call was refused on every side
   (`join_refused_unverified`); the 25028RN03Y joined with `peers=0`,
   claimed the microphone and never ended its call. In the second call the
   desktop and the Pixel talked; the 25028RN03Y logged no new start or join,
   then `participant_added` twice, then a media line with `peers=0`, and kept
   capturing.

This was first written without the diagnostic reports: from the code, with
every defect reproduced by a test against the real Rust MLS and SMP
(`tests/test_group_call_admission.py`), mapped to the timeline the owner gave.
The two phones' reports arrived on 2026-12-04 (both from build `9bd015bf`,
before this fix). They show that the two reports are one session, and that
the second call was in a different group from the first. R3 and R4 below are
corrected to them, and *What the phone reports show* gives the sequence. The
desktop's report is still not available.

## What the phone reports show (added 2026-12-04)

Times are each phone's own clock. Identities in the reports are per-file
labels; here they are named by device.

| Time | Pixel 7 | 25028RN03Y |
| --- | --- | --- |
| 11:06 | 1:1 session with the desktop; joins the **old group**, invitation over OTRv4+ | the same |
| 11:07:16 | the desktop rings and joins call A in the old group; its join is held, **unverified** | the same |
| 11:07 | 11:07:32 joins call A anyway (R1); microphone claimed | 11:07:26 joins call A anyway (R1); microphone claimed |
| 11:07 | 11:07:28 the other phone's join held, unverified | 11:07:33 the other phone's join held, unverified |
| 11:07-11:09 | `peers=0`, `rx=0`, `tx=0`: nothing sent or received | the same |
| 11:08-11:09 | the old group is deleted. **No deletion notice, removal or room destroy is recorded on either phone** (`deleted_by_creator`, `removed_us`, `muc room_destroyed`: all three are traced on this build) | the same |
| 11:09:10 | | joins the **new group**, still in call A |
| 11:09:32 | call A ends; its `leave` bounces off the deleted room (`gone`), and only that tells the Pixel the old group is gone (`room_gone`) | stays in call A; nothing ever tells it the old group is gone |
| 11:09:39 | joins the new group | |
| 11:11:31 | the desktop rings call B in the new group; the Pixel joins it and admits the desktop (`peers=1`); they talk | call B's ring and the desktop's and Pixel's joins reach it (`participant_added`, `peers=1`, `peers=2`); it cannot join, being in call A (`call_in_progress`) |
| to 11:17:48 | call B, then ended at 11:14:42 | still in call A of the deleted group: microphone on for over ten minutes, `peers=0`, `rx=0`, `tx=0` |

So in the old group neither phone held anybody verified (every join refused
there), and in the new group everyone was verified: the 25028RN03Y admitted
both others into its record of call B. "3/3 verified" and
`join_refused_unverified` were about different groups. The R6 side paths
were not needed to explain this run, and R2 did not occur in it. Neither
phone received a single datagram in call A (`rx=0` and `rx_bad=0`; `rx_bad`
counts datagrams refused), so the desktop was not sending to them either: it
had most likely not admitted them. The desktop's report would confirm it.

Two things in this run are not call defects and are not changed here:

- **The deletion of the old group reached neither phone.** The creator's
  Delete says it four ways: in the group before the removal
  (`deleted_by_creator` on a member), the removal commit (`removed_us`), the
  room's destroy (`muc room_destroyed`), and over each member's OTRv4+
  session. None of the first three is in either report. The fourth, had it
  come from the group's creator, would have ended the group on the
  25028RN03Y, which it did not. The desktop's report shows which of them were
  sent. With this fix an empty call no longer depends on it (R3; but see
  *Open*, item 2), but a group deleted this way stays listed on the phone
  until it next sends to the room or reconnects.
- **`group_keys_missing` at 11:06 and 11:09** is the room's history arriving
  during the join that accepting an invitation makes, a few milliseconds
  before the invitation is marked as awaiting its Welcome
  (`accept_group_invite` joins first, then `groups.accept`). The keys came
  seconds later and the group worked. It is a false alarm.

## What "verified" means, and why the badge and the call agree

A member is verified on a device when that device holds a binding for the
member's **current group key** (their MLS leaf signature key) marked verified
(`SecureGroups.members()`). A binding comes from the group passphrase SMP
with the creator, from the creator's vouch, or from the member's group key
arriving over an SMP-verified 1:1 OTRv4+ session (the documented 1:1 path:
`GroupText.memberLine`, `group_call.py`). It is per group, per member, per
key: a newcomer has none; a new leaf under an old name (a re-invite, a new
device) has none; only the member's own key update, signed by the key that was
verified, carries it over (`_on_commit`).

The "n/m users verified" line (Android `GroupText.verifiedCount`, desktop the
same) counts `members()[verified]`. Call admission judges a control message
with the same test on the sender's current key (`on_room_body`), and the late
admission path (`_admit_pending`) calls `members()` itself. **On one device at
one moment they cannot disagree.** "3/3 verified" next to
`join_refused_unverified` therefore means verification changed between the
two moments, the badge and the refusal were on different devices, or they
were about different groups. The phone reports show the last: the refusals
were in the old group, the 3/3 in the new one. The paths that remove or
withhold verification without anyone typing a wrong passphrase are a
member's leaf being replaced (R2: a re-invite, for instance after
`group_keys_missing`, or a new device) and the side paths in R6. None of them
was needed in this run. Verification changes were not recorded in the trace.
They are now (`groups member_verified` with how, `member_bound`,
`group_verify verify_stale`, `vouch_ignored`).

## Root causes

**R1 — Answering a call was not checked (security; report 1, and the first
call of report 2).** `GroupCalls.join` checked only that a ring had arrived.
A ring is an MLS application message, so every member of the group receives
it, and the screens offered Join for any ring (`ringing()` had no
verification filter). An unverified member could answer: derive the call's
keys (`group_voice`, from the MLS exporter), open its microphone and announce
its I2P destination. Verified members refused its join, so no audio passed
between them, but it sat "in the call". Sequence: the administrator starts a
call (allowed: older members are verified, `start` needs one) → the ring
reaches the two new accounts → they press Join → joined, keys derived,
microphone on → their joins are refused everywhere else. This is how the new
accounts became "callable". If the administrator's 1:1 sessions with them were
SMP-verified, the administrator held them verified through the documented 1:1
path and audio flowed between them by design; their own screens still asked
for the group verification because they had verified nobody else. The
timeline could not tell which of the two applied. The phone reports point to
the first: neither phone received a datagram in the call.

Layers: call initiation was correct (needs a verified member); incoming join
admission on verified devices held (`join_refused_unverified`); media went
only to verified participants and their frames only were played; **keys**
and **participation** were open to any member on its own device.

**R2 — Admission was checked once, at join time (security).** A participant
stayed in `call.peers` until they left. A member whose leaf was replaced (a
re-invite: same name, new key, nobody verified it) kept receiving the call's
audio and having their frames played, because frames are matched by name;
`_on_epoch` removed only non-members.

**R3 — A call never ended by itself (report 2, the 25028RN03Y).** Nothing
ended a joined call when everyone else had left, or when nobody was ever
admitted. The phone that answered the first call stayed joined with `peers=0`
after the desktop (11:08:08) and the Pixel (11:09:32) hung up; the microphone
stayed claimed (Android claims it while `in_call`). The only other way out,
the group being gone (`tick`), never came, because the deletion of the old
group never reached it (above). A device takes part in one call at a time, so
call B in the new group could not be joined while call A held it
(`call_in_progress`). That is what the reports show. The code had a second
way to lose a later call, not exercised in this run: within the same group,
every later ring was ignored, because `_on_control` replaced only a call
record that had not been joined, and its `join`/`here` messages, carrying the
new call id, were dropped. The starter of a call nobody answered stayed in it
the same way. With this fix, the 25028RN03Y would not have joined call A
(R1). Had it been in an empty call, the call would have ended after 90 s.

**R4 — Two calls in two groups read as one (report 2, `peers=2` then
`peers=0`).** The media line's `peers` is the participant count of the call
the device is in (`active()`). `participant_added` counts the call whose
message it was. The old traces named neither call. On the 25028RN03Y the two
`participant_added` at 11:11:31-32 were the desktop's and the Pixel's joins
of call B, in the new group, filling a record the phone had not joined. The
media line after them was call A's, in the deleted old group, where nobody
had been admitted. Nothing was removed. (An earlier version of this section,
written before the reports, guessed a removal that was not recorded; the
reports rule it out.) The old code also recorded no removal by `leave` or by
commit. Since this fix every `group_call` trace carries an 8-character label
of its call (`call=`) and every removal and end is recorded with its reason.
The 10-second media line does not carry the label yet.

**R5 — Media released on only two paths (report 2, the microphone).**
`GroupCallBridge` closed the microphone, speaker and I2P session in its own
`hangup()` and when its tick saw `active()` go to `None` within one tick. A
call ending any other way, a join refused after the tunnel was built, or an
audio failure at start (the call stayed joined, "deaf and mute") left them
open.

**R6 — Verification lost or forged on side paths (bears on "3/3" next to
refusals).**
- `_on_fingerprint` overwrote a binding with the 1:1 session's status. A
  member who had verified someone with the passphrase lost that verification
  when that someone sent their group key over a 1:1 session that is only
  encrypted, for instance by pressing **Verify members (for calls)**, which
  every member sees. That member then refused the other's joins while its
  screen had shown them verified.
- An SMP finishing after the member's leaf was replaced verified the **new**
  key (`mark_member_verified` bound whatever key was current). This is a late
  verification of an older membership generation applied to a newer one.
- A member accepted the creator's vouch without having verified the creator
  itself. This includes one whose passphrase did not match, and one who had
  not typed it yet. It took the creator's word about everyone else and could
  answer their calls.

**Relationship.** The two reports are one session, and share one root, R1
plus R3: **a call was open, from the answering side, to a device that had
verified nobody in it, and stayed open after everyone left.** In the old
group that let the unverified newcomers sit in the administrator's call. On
the 25028RN03Y the same call (call A) outlived its group, whose deletion it
never heard of. That kept it from joining call B in the new group. R4 and R5
explain the media line and the microphone. R6 is hardening: it explains how
verification shown earlier can be missing at call time without a wrong
passphrase, but the reports do not show it in this run.

## Policy, as implemented

- **Who may be in a call:** a member this device holds verified, in both
  directions. A device joins only a call whose caller it holds verified, or
  whose participants include one it holds verified (`join`:
  `caller_not_verified`). A ring from anyone else is not offered (`ringing`);
  it is said once (`call_ringing_unverified`). Remotes are admitted only if
  verified (unchanged). Every admitted participant is checked again on every
  commit, atomically with the move to the new epoch's keys (`_on_epoch`), and
  on every tick (`_revalidate`). Removed, re-keyed by a new leaf, or no longer
  verified, they leave the call and are kept pending (re-admitted if verified
  again).
- **Unverified members added during a call** are not in it: nothing is sent
  to them, their frames are refused, their own honest client refuses to join,
  and a crafted join is refused by every verified member. The call is not
  ended for them.
- **Limit (unchanged, inherent to MLS):** any member of the epoch can compute
  the call's keys from the exporter. An unverified member that does so gets
  no audio, because no verified member sends to its destination (I2P
  delivers a datagram only to the destination it is addressed to), and its
  frames are refused.
- **One call per group, one active call per device.** `start` is refused
  while an answerable call rings in the group (`call_ringing`). A newer call
  rung while ours has nobody admitted supersedes ours (`_for_another_call`,
  `_take_up`). A member ringing or joining another call has left ours, even
  if their `leave` was lost to a commit in the room (MLS keeps no past epoch,
  `max_past_epochs(0)`). Two calls rung at once settle on the lower call id
  on every device. Calls are never merged.
- **How a call ends:** hung up; its group gone; its keys unable to follow the
  epoch (`rekey_failed`; formerly it went on with keys a removed member
  held); nobody admitted for `ALONE_SECONDS` (90 s); superseded. Messages of
  an ended call change nothing afterwards (`_ended`). The app releases
  microphone, speaker and I2P session on every end (`call_ended` →
  `GroupCallBridge._release_media`), on a refused join, on an audio failure
  (the call is left cleanly) and on a hang-up pressed while the tunnel is
  still being built (`cancelled`). Media from an ended call is never reused.
- **Verification:** a key sent over an unverified 1:1 session no longer
  downgrades a verification held for that same key. An SMP result applies
  only to the key it was run over, or that key's own signed updates
  (`SecureGroups._resolves`); otherwise `verify_stale`, and the member can be
  verified again. A vouch counts only from a creator this device holds
  verified. A member whose own attempt with the creator failed has nothing
  left to do in that run (`settled`).

## Changes

- `android_bridge/group_call.py`: the policy above; diagnostics `call_rung`,
  `call_entered`, `join_refused` (reason), `ring_not_offered`,
  `participant_removed` (reason: left, moved_to_newer_call, unverified,
  not_member, unreadable), `call_closed` (reason), `control_for_ended_call`,
  `control_for_other_call`, `ring_while_in_call`, `ring_taken_up`,
  `ring_not_taken`; each with an 8-character call label (`_tag`: a hash of
  the call id, the same on every device). Identities go through the trace's
  aliasing (`jid=`); no destination, key or call id is recorded.
- `android_bridge/group_call_bridge.py`: media released on every end path;
  one start/join at a time (`_go_lock`); a hang-up during set-up cancels it;
  no reuse of media from an ended call; `status()["ringing_unverified"]`; the
  media line says `in_call` and closed media says why.
- `android_bridge/groups.py`: no downgrade over an unverified session;
  self-update chains for late results (memory only, bounded); verification
  changes recorded in the trace (identity labels, never a key).
- `android_bridge/group_verify.py`: SMP results bound to the key they were
  run over; vouches only from a verified creator; `settled` for a member who
  failed with the creator.
- `client/otrv4plus_groupcall.py`: `audio_running` (read-only).
- `client/otrv4plus_groups.py` (terminal): the same release of media when a
  call ends between ticks; messages for the new reasons.
- `android/.../GroupText.kt`: text for `caller_not_verified`,
  `call_keys_unavailable`, `call_ringing`, `call_ringing_unverified`,
  `verify_stale`.

No Rust change, no wire change: the same control messages and fields; an
older client interoperates (an rc.217 phone can still answer a ring from a
caller it has not verified, which this build's members refuse to admit as
before). Nothing new is persisted.

## Security analysis

Nothing is admitted that was not before: every new check removes admission or
refuses a join. The verified predicate itself is unchanged except where it
was weaker than intended: a downgrade no longer happens, and the two
over-grants (a late SMP, a vouch from an unverified creator) are closed. No
key is derived earlier or kept longer. A refused join derives nothing. Keys
are zeroized on every end (`hangup`), including the new endings. The epoch
move and the participant check are one critical section, so no frame is
accepted from someone the commit took out. MLS, SMP, the call key schedule,
AEAD framing, `max_past_epochs(0)` and every Rust path are untouched.
Diagnostics carry reasons, counts and hashed call labels, never identities
in clear, destinations, keys or call ids.

## Tests

`tests/test_group_call_admission.py` (real MLS, real SMP, deterministic clock
and mesh). Before the fix, 10 of the first 21 failed, each on its defect:
unverified invitees offered and joining, an invitee of another member
joining, a replaced leaf kept in the call, phones joining a call they could
not be in, a lonely call never ending (joiner and starter), the third device
ignoring the new call, no retry after refusal, the fingerprint downgrade, and
a late SMP verifying a new leaf. They all pass now, with crafted joins,
removed-member replay, commits mid-call, reconnect, five members, glare, late
messages of an ended call, duplicates, twelve start/join/hang-up cycles, and
the app's media released on every end path (fake media, no device).

Existing tests changed (assertions added, none removed): a member who failed
verification is now refused when joining (`test_group_call_membership`); two
vouch tests first establish that the member verified the creator, and assert
that before that the vouch is ignored (`test_secure_groups`,
`test_group_verify_once`).

## Not covered here, and the device test

Android background/foreground and service/activity recreation are not
exercised by these tests. The engine state lives in the foreground service,
and the Kotlin side only polls it and claims the microphone while the engine
says `in_call`. Neither is the real I2P/AAudio/PulseAudio path. To be checked
on the desktop, the Pixel 7 and the 25028RN03Y:

1. Old group, two new unverified accounts: the administrator calls. The new
   accounts see "…is calling…, but is not verified on this device" and no
   Join; their microphones stay off. Verify them (creator's passphrase), call
   again: everyone is in it.
2. New group, all three verified: call, all three hear each other. Hang up on
   two; the third ends by itself within 90 s and its microphone indicator
   goes off.
3. Repeat, but put the third phone in airplane mode while the other two hang
   up and start a new call. Take it out of airplane mode: the old call ends
   and the new one rings on it, without restarting the app.
4. Start a call from two devices at the same moment: all end up in one call.
5. In a call, re-invite one member (or have them reinstall): they drop out of
   the call until verified again.
6. Lock the phone and switch apps during a call; rotate the screen: the call
   stays, and the microphone is released when it ends.
7. Regression: a 1:1 call (normal and masked voice), a file, an image with
   metadata stripped and kept, voice notes (normal and masked).
8. Delete a group on the desktop while both phones are in it, in a call: each
   phone's report should show `deleted_by_creator`, `removed_us` or
   `muc room_destroyed`, the group gone from its list and the call ended. If
   none does (as on 2026-12-03), keep the desktop's report of the same
   minutes: it shows which notices were sent.

## Found in the phone reports, and what became of it (2026-12-07)

Each touches group chat or voice, so each waited for the owner (owner's go-ahead,
2026-12-07):

1. **Deletion not reaching members** (above). Done. The room's destroy
   presence never reached the transport once a room had been joined
   through slixmpp's MUC plugin. The plugin marks the room
   `ignore_updates`, and the core presence events, the only ones the
   transport listened on, then skip every later presence from that room.
   Reproduced through slixmpp's own dispatch: the destroy reached nobody.
   The transport (Android, desktop) and the terminal client now also listen
   on the plugin's `groupchat_presence` event, and report a destroy there
   once, only when the core events skipped it. Which notices were sent and
   received is now recorded on both sides (`deleted_announced` /
   `deleted_announce_skipped`, `delete_room_only`, `deleted_by_notice` /
   `deleted_notice_refused`). The deletion flow is unchanged. Why the
   creator's word in the group, the removal and the OTRv4+ notice did not
   reach the phones either is still not known without the desktop's report
   for the same minutes. The code points to two likely causes. Either the
   desktop was not the group's creator (the member at its first leaf), and
   its Delete then destroys the room only, by design. Or the desktop's
   Delete was refused (an earlier commit unconfirmed) and the room was
   removed another way. The next device test's reports will say which: each
   notice is now recorded, sent or not.
2. **A call held up by a deleted group.** Done. A call nobody reaches is
   probed: no participant admitted, or none of those who have not paused
   heard for `ORPHAN_SILENT` (20 s). It then sends one "here" into its room
   every `PROBE_GAP` (30 s). A deleted room answers `<gone/>`; the group
   ends (`on_room_rejected`), and the call ends at once with it
   (`SecureGroups.set_gone_listener` -> `GroupCalls._on_group_gone`,
   microphone released). A live room only hears the destination again.
3. **The media line has no call label.** Done. `call=` (the call's label,
   the same on every device) and `room=` (aliased per report) are on every
   media line, the closing one included.
4. **`group_keys_missing` while accepting an invitation.** Done. While an
   invitation to the room is held (`SecureGroups.invited_to`), the warning
   is not raised. It is raised once the invitation has been declined or has
   expired and a message still finds no keys. The room is still marked
   keyless at once, so nothing is sent into it as plaintext. The accept
   order is unchanged.
5. **One call per device, across groups.** Done. A call nobody reaches (as
   in 2) ends when a call in another group is joined or started
   (`make_room_for`, reason `answered_elsewhere`). The phone's auto-join
   takes such a ring (`yields_to`), and fresh media is opened for the new
   call. A call with someone in it, or one this device is still ringing out
   (waiting for answers), is still `call_in_progress`. The app's
   tick no longer hangs up from a thread when a call ends under it; that
   could cancel or end a call just joined in another group. It releases
   media, after any join in progress, and only while no call is up.

Tests: `tests/test_group_call_admission.py` sections 6 (real MLS, two
groups, a room that bounces once deleted, the app's tick on a real event
loop) and `tests/test_group_keys_banner.py`.

## Three devices' reports, and what became of them (2026-12-10)

Desktop (build 9bd015bf, before the fixes above), Pixel 7 and 25028RN03Y
(both 36eeac4f). A 1:1 call between the two phones (9 min), then a group call
of all three (call 9a06097a, 18:01:48–18:05:19).

**The 25028RN03Y lost its connection mid-call.**

- Its server link went quiet at about 18:02:41, and audio stopped arriving
  at 18:03:20. Its router then logged "Network is unreachable", and the
  server closed the stream at 18:04:44 (quiet for 124 s).
- The call stayed up, with nothing going in or out, until it was hung up at
  18:05:02. Its control messages failed (`group_send_failed`), and its leave
  never reached the others.
- Fixed:
  - When the stream drops during a call, the call says it is reconnecting
    (`GroupCalls.connection_lost`, from `OtrApp.forget_rooms`, or the
    terminal's disconnect handler). The call bar says so (`reconnecting` in
    the call state).
  - The call stays up, because audio between members does not pass through
    the server.
  - While away, nothing is tried in the room: no probe, no forced rekey. The
    media watchdog spends none of its rebuilds.
  - When the room is joined again (`SecureGroups.on_room_rejoined` -> the
    rejoined listener -> `GroupCalls.room_back`), the device sends the
    call's existing "join" again. Each participant takes its destination
    again and answers with "here", so one that rebuilt its media meanwhile
    is reached again even if the room's history no longer holds its
    announcement.
  - If nobody's audio is arriving then, the app rebuilds its media session
    at once (`GroupCallBridge._after_reconnect`). This rebuild is not
    counted against `MAX_REOPENS`.
  - A hang-up while away ends the call at once, and its leave goes once the
    room is back.
  - After `RECONNECT_GRACE` (120 s) away with nobody heard, the call ends
    (`connection_lost`), with a notice saying so. A call still carrying
    audio stays up.
- What this cannot do: the app learns of the drop when the XMPP stream
  ends. Here that was 124 s after the link went quiet, set by the server.
  Android's network callback could say it sooner. It is not wired to the
  engine, and that is not part of this change.

**The Pixel heard almost nothing for its first ~25 s.**

- The proposal made on 2026-12-10 was to hold back a device's media address
  until its session is reachable, "as the 1:1 call does". The logs, read
  closely, do not support it, so it was not made:
  - The Pixel joined on a pre-built session (`warm=1`) about 11 minutes old,
    already settled (the warm path's "ready").
  - That session carried audio both ways for about 2 s: the desktop and the
    25028RN03Y each counted two senders by their first line. Then it went
    silent both ways: the others' `jb_gaps` jumped by ~360–420 frames when
    the Pixel's stream came back, and the Pixel's `rx` stayed at 10.
  - The Pixel's watchdog rebuilt it 22 s after the silence began (another
    pre-built session, 64 ms), and audio flowed at once.
  - The 1:1 call has no such check either: its caller's destination goes in
    the invitation, and both phones' 1:1 sessions were pre-built too.
- The evidence points elsewhere, for the owner to decide:
  - Both rebuilds that helped (the Pixel at 18:02:14, the desktop at
    18:04:41) came when every participant had gone silent at once (the
    Pixel's `rx` stopped for both; the desktop heard neither phone). That
    is our side failing.
  - The two that could not help (the desktop and the Pixel at
    18:03:40–41) came when one participant of two went silent: the phone
    that had lost its network.
  - A watchdog that rebuilds sooner when everyone goes silent at once, and
    spends no rebuild when only one of several does, would match all four.
    Done 2026-12-11 with the owner's go-ahead: `QUIET_WINDOW` (5 s) and
    `RX_ALL_QUIET` (10 s) in `group_call_bridge.py`; one participant quiet
    while another is heard spends nothing. In the same change, a call that
    everyone else has left ends `ALL_LEFT_SECONDS` (5 s) after the last of
    them, once its ring is over, rather than after the 90 s alone timeout
    (the desktop's ~95 s tail on 2026-12-10). Tests:
    `tests/test_group_call_quiet.py`.

Tests: `tests/test_group_call_admission.py` section 7 (real MLS: away and
back, history kept or not, a leave while away, the grace; the app's bridge
on a real event loop; the app's drop handler; the terminal).
