# Maths review, 2026-12-03

A second pass over the cryptographic mathematics of the Rust core, after the
same day's Rust code review. The question was not "is the code tidy" but "are
the equations right, do the two sides agree, and does the specification say
what the code does". Not an independent audit: the same AI-assisted process
that wrote the code, applied adversarially (README).

## Method

1. Every equation read against its definition: the 3072-bit SMP group and
   its proofs, the Ed448 ring signature, the DAKE and ratchet KDFs, the voice
   and group-voice key schedules, HPKE and the hybrid KEM, the composite
   signature, and each AES-GCM key/nonce pairing.
2. **Where the spec defines a derivation, an implementation written from the
   spec alone, run against the core.** Each borrows only FIPS 203/204
   primitives from the core; everything else (group maths, Ed448, X448, KDFs,
   transcripts, AEAD framing) is written independently:
   - `tests/test_smp_from_spec.py`: SMP (wire `0x04`) in both roles against
     `RustSMP`, same and different passphrases.
   - `tests/test_dake_from_spec.py`: an initiator against the Rust
     responder: DAKE1, the profile, the key agreement, ssid, the DAKE2 MAC,
     DAKE3, the session keys and the first message each way, ratchet v1 and
     v2, with the outer MAC.
   - `tests/test_ring_sig_from_spec.py`: Ed448 from RFC 8032 (both §7.4
     vectors reproduced), the ring signature either way, either member
     signing, and a degenerate ring refused.
   - `smp::tests::the_pq_binding_is_what_the_spec_says` (Rust): the SMP
     binding key and SMP2's signed input rebuilt from §6.7.
   Each was checked to fail when one spec detail is changed (a domain string,
   the order of a hash input, the Ed448 clamp).
3. A test for each finding, and the spec corrected to the deployed code
   wherever correcting the code would change the wire.

## Results

| Area | Equations | Spec vs code | Finding |
|---|---|---|---|
| SMP | correct: group, generator, subgroup checks, proofs 1-8, the `0x04` defence, the final test, the secret | wrong in places (below) | doc only |
| Ring signature (DAKE3) | correct: OR-proof, challenge, RFC 8032 clamp, hedged nonce, canonical scalars, prime-order keys | agrees | informational (non-canonical point encodings) |
| DAKE key schedule | correct: DH pairing, roles, KDF domain separation | wrong in places | **K1, fixed 2026-12-30** |
| Double ratchet | correct: root/chain/message/MAC KDFs, brace folding, nonces | wrong in places | doc only |
| 1:1 and group voice | correct: directions, nonces, confirmations, rekey chaining, per-sender keys | gaps | doc only |
| MLS | correct: HPKE = RFC 9180 base mode, hybrid combiner, composite signature | agrees | none |
| Files, containers, at rest | correct: fresh keys or random nonces everywhere, AAD bound | agrees | none |

### K1 (Medium, fixed 2026-12-30): the responder can be wrong about who the initiator is

The DAKE2 MAC covers DAKE2 alone. An attacker who can rewrite the traffic
between two parties (a malicious server, for instance), with an identity of
its own, signs a profile naming its own identity and the initiator's
**public** prekey, puts it in place of the initiator's in DAKE1, and answers
DAKE2 with a DAKE3 it signs itself. No key material changes, so the
initiator's MAC check passes. The initiator holds a session with the
responder; the responder holds one with the attacker; both hold the same
keys. The attacker reads nothing. The responder credits the initiator's
messages to the attacker, and what the responder writes to the attacker the
initiator reads. SMP and calls between the two fail, because each side binds
the identities it sees.

The audit of 2026-11-29 tested the swap with the attacker's own prekey (which
the MAC catches) and wrote "Held"; it is corrected. Asserted by
`dake::deniable_handshake_tests::residual_k1_a_swapped_initiator_identity_is_not_seen_by_the_initiator`.

**Fixed 2026-12-30 (the owner: "Fix"), as proposed here:** the DAKE2 MAC
is computed over `DAKE1 || DAKE2 body` (both sides already hold DAKE1 in the
transcript), as OTRv4's Auth-R signature covers both profiles. The residual
test is now `k1_a_dake1_swapped_in_transit_is_refused_by_the_initiator`;
SPEC §4.2.1, docs/SECURITY_ISSUES.md K1. As first proposed: it changes the wire, so it
needs a new profile capability byte and the clean-break policy used for v3:
every device updates together. The residual test then becomes the regression
gate (the initiator refuses that DAKE2).

### Spec corrections (the code is what is deployed; no wire change)

Three of these were introduced by the v10.10.4 "spec fixes", which defined
values no build had used:

- §5.4: the AEAD associated data `ad` is the constant `"OTRv4-DATA"`, not
  the ssid.
- §6.7 and §6.10: the SMP binding domain is `"OTRv4+SMP-PQ-BIND-v1\0"` (21
  bytes, not 12), the transcript MAC is keyed by `session_id` itself
  zero-padded to 64 bytes (not SHA3-512 of it), and only the tag after SMP1
  is ever used; the signed input is `INT(32) || pq_binding_key || wire`,
  pure ML-DSA-87 with an empty context.

Undefined or incomplete until now: §4.4 the initiator's DH formulas and the
session keys; §6.4 SMP's `session_id` (ssid and 24 zero bytes) and
"fingerprints" (the raw Ed448 keys); §6.3 the subgroup check; §9.4 the voice
`otr_binding` (a fixed label), rekey and confirmation formulas; §2.2 the
per-message MAC key (it is derived and published).

**SMP's post-quantum layer** was described as forcing an outside attacker to
break the 3072-bit group, ML-KEM-1024 and ML-DSA-87. Its keys are per run and
unsigned, so they authenticate no one and need not be broken; what keeps an
outsider out is the session SMP runs in. Corrected in SPEC §6.7, SECURITY.md
item 10, docs/TECHNICAL.md and smp.rs.

### Informational (no change made; each is the owner's call)

1. **SMP: forming Qa and Qb** multiplies the secret powers `g^r4` and `g2^x`
   with variable-time `num-bigint` (SECURITY.md item 10). A constant-time
   product in Montgomery form gives the same values; it is on the device's
   SMP path, so it was not landed.
2. **Ed448 point decoding** (the `ed448-goldilocks-plus` crate) accepts a
   non-canonical encoding (y ≥ p). Only points with y below 2^224 have one,
   and nobody knows the discrete log of such a point, so no key that signs
   can have two encodings: not exploitable. A re-encode check in
   `ring_sig::decode_point` would align with RFC 8032.
3. **SMP proof fields** with leading zero bytes, up to 384 bytes, are
   accepted as the same value; the test that claimed "exactly one accepted
   encoding" now asserts what holds.
4. **1:1 voice reordering**: after a receive chain jumps more than one
   sub-epoch, the kept "previous" key is not the one just before, so a
   reordered frame from between them fails to open. Availability only.
