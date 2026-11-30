# Deniability layers

For an external reviewer of SPEC §5.8 who does not want to read
`Rust/src/ratchet.rs`. Three mechanisms, three different things they aim to
deny. None is claimed as a property in docs/SECURITY_ISSUES.md: all three
are RESOLVED-CODE or a stated limitation, and the app's words describe the
mechanisms only. Since rc.214 (protocol v3) the 1:1 handshake carries no
long-term signature, and group chats are not offered as deniable: the apps
have no group key-release action, and say a group's messages are signed. J is a third party shown a transcript by a participant or
by the server. The precise questions for the reviewer are
docs/CRYPTOGRAPHER_QUESTIONS.md.

| Layer | Mechanism | What J can no longer establish | What J can still establish | Residual | Gate |
|---|---|---|---|---|---|
| **L1: 1:1 content** (SPEC §5.8) | Each message's MAC key is retired by its receiver (R1 received, R2 skipped key deleted, R3 close) and published in the `revealed_mac_keys` field, outside the ciphertext. Closing messages carry the rest; our server is asked to confirm them before the new session starts (it starts either way, and the app says whether it was confirmed). | Who wrote any given line of a closed session. Anyone holding the traffic can re-MAC it, and both parties always held the keys. | From the transcript, nothing more than from the handshake (row 3). The ciphertext, timing and size of each line, and that the session was closed. What the server recorded as it relayed them. | Expert review of the rule. A **partial close**: a lost closing part leaves its range provable until re-sent. The **kill-to-confirmation window**: a crash after `retire_all`, before confirmation, leaves that close provable. A **peer that never closes**: our last lines it received stay provable. An **unanswered confirmation**: re-sent up to 40 times while the app runs. TOFU (shared residual). | `tests/test_l1_revelation_gate.py` (T1-T8), `ratchet::l1_retirement`, `tests/test_deniability_wire_audit.py` (outsider audit, incl. `TestMultiPartClose`), `tests/test_deniable_confirmation.py`, `TestCrashDuringClose`, the asserted residuals in docs/AUDIT_TEST_INTEGRITY.md |
| **F4: group content** (MLS_SECURITY_HARDENING §1). **Not offered as deniability** (rc.214): the "Publish Group Keys" action is removed and the apps say a group's messages are signed. The automatic mechanism is unchanged. | Each rekey rotates the member's composite Ed448 + ML-DSA-87 leaf key. The retired key, both halves, is published inside the group once every other member has acknowledged the rotation, no sooner than 10 min after it. | From the release on: who signed any message of that epoch. Any member who received the publication could have made the signature; a non-member could not (it is encrypted to the members). | **Any signature captured and verified before the release**, for ever. That the member was in the group (the MLS tree, the room). | **Permanent and cryptographic**: a capture before release stays attributable. Release needs the member online. Past 16 retired keys the oldest go unpublished. No copy may say "past messages are deniable". | `retired_key_tests` (incl. `a_publication_carries_both_halves_of_the_composite_key`, `residual_a_signature_checked_before_release_still_checks_after_it`, `residual_only_the_groups_members_receive_the_published_key`), `f4_containment_tests`, `tests/test_f4_group_key_publication.py`, `DeniableChatTest`, `tests/test_deniable_wording.py` |
| **V3: 1:1 participation** (SPEC §4.3, rc.214) | The handshake carries no long-term signature. The initiator is authenticated by a 2-member Ed448 ring signature over the transcript, which the responder can equally produce (`ring_sig::deniability`); the responder by a MAC under a key both parties derive. v2's long-term ML-DSA-87 signatures are gone, and a v2 peer is refused. | From the handshake: that the two identities ran it with each other. Every value in it is one the other party could have produced alone. | That each identity published a signed profile (as in OTRv4). What the server recorded as it relayed the messages: which accounts, when, how much. | Expert review of the claim (question 3 below). **Authentication is classical**: an active adversary who breaks Ed448 or X448 during a handshake can impersonate (SPEC §10.1), the price of the change. The device's own pins (below). | `dake::deniable_handshake_tests`, `ring_sig::deniability`, `tests/test_deniable_handshake_v3.py`, `tests/test_dake3_rust_authority.py` |

**Reading the table.**
- L1 makes 1:1 content unprovable; V3 does the same for 1:1 participation,
  as far as the handshake goes. F4 runs in groups but is not offered as
  deniability: a group's messages are signed.
- None of the three can make an already-verified capture unverified.
- After a release, forgery is open to anyone holding the keys, including
  someone fabricating "evidence". The transcript then proves neither
  authorship nor fabrication.
- **The device keeps a record of participation too (P1).** Each account's
  contact pins (fingerprints) are kept sealed on the device, so a handset or
  desktop account that is opened shows whom the account has talked to under
  which key. That is participation, outside what the protocol can deny: the
  device itself is the record. v3 stops writing v2's ML-DSA key hashes.
  Wipe & Exit destroys it (docs/SECURITY_ISSUES.md P1).
- **What a published group key cannot do (F4 containment).** It is one
  member's retired leaf key in one group, in use from that member's
  self-update to its next one (one or several epochs). It verifies only
  under its own retired public key, so it can forge a transcript of what
  it signed and nothing else. Nothing a member accepts after the
  retirement is signed with it; no later key is derived from it; a member
  in a later epoch refuses a message it signed earlier, because no past
  epoch is kept (`max_past_epochs(0)`, set in the code); it is no key in
  any other group. **Conditional:** a member that has not yet processed the
  rotation would still accept such a message
  (`residual_a_member_that_has_not_processed_the_rotation_accepts_the_retired_key_until_it_does`),
  so the key is published only once every other member has acknowledged
  the rotation (SPEC §10, requirement 11;
  `publication_waits_until_every_member_has_acknowledged_the_rotation`).
  Cost: publication waits for every member to come online. Demonstrated
  by `client::f4_containment_tests`, 2026-10-27.
- TOFU sits under all three. See "Shared residual" in SECURITY_ISSUES.md;
  no primitive closes it (PQC_DECISIONS.md (e)).

**What a reviewer is asked to settle** (CRYPTO_AUDIT_2026-09 §7):
1. That R1-R3 retire a key only when nothing can be verified with it any
   more, under loss, reordering and DH steps, so that no published key is
   still live.
2. That publishing MKmac while AES-GCM stays keyed by the unpublished
   message key gives the OTR notion of transcript deniability, and no more.
3. Whether the v3 DAKE -- the 2-member ring signature, the DAKE2 MAC, the
   prekey DH and the signed profiles, with no other signature -- is
   offline-deniable in the classical setting, as OTRv4's DAKE is meant to be.
