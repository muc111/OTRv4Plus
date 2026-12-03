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

The three diagnostic reports were not available in this session. What follows
is from the code, with every defect reproduced by a test against the real Rust
MLS and SMP (`tests/test_group_call_admission.py`), mapped to the timeline the
owner gave. Where the timeline alone cannot say which of several paths was
taken, this says so.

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
two moments, or the badge and the refusal were on different devices. The
paths that remove or withhold verification without anyone typing a wrong
passphrase are a member's leaf being replaced (R2: a re-invite, for instance
after `group_keys_missing`, or a new device) and the side paths in R6. Which
one ran at 11:06-11:07 is not in the timeline, and may not be in the reports
either: verification changes were not recorded in the trace. They are now
(`groups member_verified` with how, `member_bound`, `group_verify
verify_stale`, `vouch_ignored`).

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
timeline cannot tell which of the two applied.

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
stayed claimed (Android claims it while `in_call`). Every later ring in that
group was then ignored: `_on_control` replaced only a call record that had not
been joined. So the second call never rang on that phone (no start, no join in
its report), and its `join`/`here` messages, carrying the new call id, were
dropped. The starter of a call nobody answered stayed in it the same way.

**R4 — Removals were not recorded (report 2, `peers=2` then `peers=0`).**
The media line's `peers` is the participant count of the call the device is
in (`active()`). The old code recorded `participant_added`, including late
admissions of pending joiners (`via=verified_later`), but recorded nothing
when a participant left through their `leave` message or was dropped by a
commit (`_on_epoch`). So the report's "no participant-removal event" does not
mean nothing was removed. One sequence consistent with the timeline: the
desktop and the Pixel had been refused into the first call as unverified
(11:07) and kept as pending. At 11:11:31-32 they were admitted into that same
first call, once verified on the phone. Their `leave` messages for it then
arrived late, or a commit dropped them, and they were removed without a
trace. This could happen because a message waits on its sender while that
sender's group is syncing or its own commit is pending. Either way, the
phone was still in the first call, and its media counted on from it (R3).
Every removal and every end is now recorded with its reason.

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

**Relationship.** The two reports share one root, R1 plus R3: **a call was
open, from the answering side, to a device that had verified nobody in it,
and stayed open after everyone left.** In the old group that let unverified
newcomers sit in the administrator's call. In the new group it let the
25028RN03Y join a call it could not take part in and keep it, which then hid
the next call from it. R4 and R5 explain the media line and the microphone.
R6 explains how verification shown earlier can be missing at call time
without a wrong passphrase. This is proven at the code level; which R6 path
ran is in the reports.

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
