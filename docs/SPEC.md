# OTRv4+ Protocol Specification

**Version:** 10.34.12
**Status:** Draft / Research Prototype
**Repository:** github.com/muc111/OTRv4Plus

**Licence:** [CC BY-SA 4.0](../LICENSES/CC-BY-SA-4.0.txt) (from 2026-09-24;
earlier revisions remain available under the repository's software licence).
Implement it, quote it and adapt it freely with attribution; code excerpts are
also available under `AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial`. See
[`LICENSING.md`](../LICENSING.md).

---

## 0. Preface

### 0.1 Scope

This document is the formal wire-level and cryptographic specification for OTRv4+, a
post-quantum hardened extension of the OTRv4 protocol. It is intended to be precise
enough that an independent implementation can be written from this document alone,
without reference to the source code.

OTRv4+ is **not** wire-compatible with stock OTRv4. The two protocols cannot
interoperate. A stock OTRv4 client and an OTRv4+ client cannot complete a handshake
with each other.

### 0.2 Relationship to OTRv4

OTRv4+ extends the OTRv4 Internet Draft (Goldbeck, de Moura, et al.). Where this
document does not explicitly override OTRv4, the OTRv4 specification applies.
That draft is its authors' work and is referenced here, not reproduced; where a
passage follows it, the credit is theirs. OTRv4+ is an independent project, not
affiliated with or endorsed by the OTR developers. The
extensions defined here are:

1. ML-KEM-1024 (FIPS 203) encapsulation key transport in the DAKE.
2. ML-KEM-1024 brace-key contribution to session key derivation.
3. ML-KEM-1024 brace-key rotation in the Double Ratchet.
4. No long-term signature in the DAKE (protocol v3, §4.3): the handshake is
   authenticated by a deniable Ed448 ring signature and prekey DH alone.
   (v2 added ML-DSA-87 signatures under long-term keys; removed in rc.214.)
5. Hybrid post-quantum Socialist Millionaire Protocol (SMP) using ML-KEM-1024
   and ML-DSA-87 wrapping the classical Schnorr ZKP.
6. An encrypted voice protocol (§9), keyed by a hybrid X448 + ML-KEM-1024
   exchange negotiated inside the OTR channel and carried over I2P datagrams.

### 0.3 Terminology

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT,
RECOMMENDED, MAY, and OPTIONAL are to be interpreted as described in RFC 2119.

### 0.4 Notation

- All multi-byte integers are **big-endian** (network byte order) unless stated otherwise.
- `||` denotes byte-string concatenation.
- `BYTE` is an 8-bit unsigned integer.
- `INT` is a 32-bit unsigned big-endian integer (4 bytes).
- `x[a..b]` denotes bytes from offset `a` (inclusive) to `b` (exclusive), zero-indexed.
- Lengths are in bytes.

---

## 1. Cryptographic Primitives

| Primitive | Algorithm | Parameters |
|-----------|-----------|------------|
| Identity signature | Ed448 | RFC 8032, 57-byte keys |
| Ephemeral key exchange | X448 | RFC 7748, 56-byte keys |
| Deniable authentication | Ed448 ring signature | OTRv4 §, 228-byte signature |
| Post-quantum KEM | ML-KEM-1024 | FIPS 203, Level 5 |
| Post-quantum signature | ML-DSA-87 | FIPS 204, Level 5 |
| Hash / XOF | SHAKE-256, SHA3-512 | FIPS 202 |
| MAC | HMAC-SHA3-512 | RFC 2104 + FIPS 202 |
| AEAD | AES-256-GCM | NIST SP 800-38D, 96-bit nonce, 128-bit tag |
| SMP group | 3072-bit MODP | RFC 3526 Group 15 |

### 1.1 Fixed Sizes

| Element | Size (bytes) |
|---------|-------------|
| Ed448 public key | 57 |
| Ed448 private seed | 57 |
| X448 public key | 56 |
| X448 private key | 56 |
| ML-KEM-1024 encapsulation key (ek) | 1568 |
| ML-KEM-1024 ciphertext (ct) | 1568 |
| ML-KEM-1024 decapsulation key (dk) | 3168 |
| ML-KEM-1024 shared secret | 32 |
| ML-DSA-87 public key | 2592 |
| ML-DSA-87 signature | 4627 |
| Ring signature (sigma) | 228 |
| HMAC-SHA3-512 MAC | 64 |
| SMP prime / group element | 384 |
| SSID | 8 |
| AES-256-GCM nonce | 12 |
| AES-256-GCM authentication tag | 16 |
| Ratchet (data-message) header | 64 |

---

## 2. Key Derivation Function

### 2.1 Core KDF

All key derivation uses `KDF_1`, defined as:

```
KDF_1(usage_id, value, output_len) =
    SHAKE-256( "OTRv4" || usage_id || value )  truncated/expanded to output_len bytes
```

Where:
- `"OTRv4"` is the 5-byte ASCII domain separator `0x4F 0x54 0x52 0x76 0x34`.
- `usage_id` is a single BYTE (see §2.2).
- `value` is the input keying material.
- The SHAKE-256 XOF output is read for exactly `output_len` bytes.

The domain separator is `"OTRv4"` (not `"OTRv4+"`) for compatibility with the
underlying OTRv4 KDF construction. The OTRv4+ extensions are distinguished by
**usage IDs**, not by the domain string.

### 2.2 Usage IDs

| Name | usage_id | Purpose |
|------|----------|---------|
| SSID | 0x01 | Session ID derivation |
| BRACE_KEY | 0x02 | Brace key derivation |
| SHARED_SECRET | 0x03 | Mixed shared secret |
| AUTH_R_MAC | 0x04 | Reserved: OTRv4's Auth-R name. Unused: the DAKE2 MAC key is DAKE_MAC_KEY (0x15, §4.2.1) |
| AUTH_I_MSG | 0x05 | DAKE3 Auth-I |
| AUTH_R_PQ_MSG | 0x06 | Reserved: v2 DAKE2, the message the responder's ML-DSA-87 signature covered. Unused since v3 (§4.3) |
| ROOT_KEY | 0x11 | Ratchet root key |
| CHAIN_KEY | 0x12 | Ratchet chain key advance |
| MESSAGE_KEY | 0x13 | Per-message key |
| MAC_KEY | 0x14 | Per-message MAC key `MKmac` (§5.3) |
| DAKE_MAC_KEY | 0x15 | DAKE handshake MAC key |
| BRACE_KEY_ROTATE | 0x16 | Brace key rotation |
| EXTRA_SYM_KEY | 0x1F | Extra symmetric key (TLV 7) |
| PQ_BRACE_KEY | 0x20 | SMP post-quantum binding key |
| NONCE_DERIVE | 0x21 | Nonce derivation (reserved; see §5.4) |
| FILE_TRANSFER_WRAP | 0x22 | File-transfer wrapping key (§9A.2) |
| AT_REST_SMP_STORE | 0x23 | Local only, never on the wire: key for the terminal clients' SMP auto-respond store, from its random `.smp_seed` (`Rust/src/at_rest.rs`) |

`MAC_KEY` (0x14) is in use: every data message's `MKmac` is derived with it
(§5.3), keys the outer OTRv4 MAC (§5.4), and is published once retired (§5.8).
(This paragraph said until 2026-12-03 that no per-message MAC key was derived
or transmitted; that has not been true since the L1 fix of 2026-10-26.)
`NONCE_DERIVE` (0x21) is reserved: the data-message AEAD draws a fresh random
96-bit nonce per message from the system CSPRNG rather than deriving it (§5.4).
Implementations targeting wire compatibility with this specification MUST
follow §5.4 and MUST NOT derive the nonce from `NONCE_DERIVE`.

Every usage ID in use takes exactly one shape of input, so no two derivations
can be fed the same bytes (review of 2026-12-03): `0x01` the 64-byte
`mixed_secret`; `0x02` 32 zero bytes and the 32-byte ML-KEM secret; `0x03` the
200-byte DH and ML-KEM concatenation; `0x05` the DAKE transcript; `0x11` the
64-byte `mixed_secret` (DAKE, 96 bytes out) or a 32-byte root key and the step's
input (ratchet, 64 out); `0x12`, `0x13` a 32-byte chain key; `0x14` a 32-byte
message key; `0x15`, `0x1F` the 64-byte `mixed_secret`; `0x16` a 32-byte brace
key and a 32-byte ML-KEM secret; `0x20` the 21-byte SMP domain, an ML-KEM
secret and a transcript tag (§6.7); `0x22` §9A.2; `0x23` a 32-byte local seed.
The one shared ID, `0x11`, takes inputs of different lengths in its two uses
(64 bytes against 32 + 56 or 32 + 56 + 32), so they never coincide.

### 2.3 Derived KDF Functions

**Chain key advance** (per message):
```
new_chain_key = KDF_1(0x12, chain_key, 32)
message_key   = KDF_1(0x13, chain_key, 32)
MKmac         = KDF_1(0x14, message_key, 64)     // from the message key, §5.3
```

**Root key step** (32-byte variant):
```
tmp           = KDF_1(0x11, root_key || dh_output, 64)
new_root_key  = tmp[0..32]
new_chain_key = tmp[32..64]
```

**Brace key rotation:**
```
new_brace_key = KDF_1(0x16, brace_key || mlkem_shared_secret, 32)
```

**Brace key derivation** (from ML-KEM only, zero seed in DAKE):
```
brace_key = KDF_1(0x02, [0x00 * 32] || mlkem_shared_secret, 32)
```

**SSID:**
```
ssid = KDF_1(0x01, shared_secret, 8)
```

**HMAC-SHA3-512:**
```
hmac_sha3_512(key, data) = HMAC-SHA3-512(key, data)   // 64-byte output
```

**Fingerprint:**
```
fingerprint(pubkey_bytes) = SHA3-512(pubkey_bytes)   // 64-byte output
```

---

## 3. ClientProfile

The ClientProfile carries the long-term Ed448 identity key and is exchanged
during the DAKE. Its structure (as parsed by the wire decoder):

```
Offset  Size           Field
------  -------------  --------------------------------------------
0       1              profile_type (BYTE)
1       1              num_versions (BYTE, value V, 1..8)
2       V              versions[] (V bytes, e.g. 0x04 for OTRv4)
2+V     57             Ed448 identity public key
...     56             X448 prekey public key
...     8              expiry timestamp (INT64, big-endian, unix seconds)
...     114            Ed448 signature over the profile body
```

**Total ClientProfile size** = `1 + 1 + V + 57 + 56 + 8 + 114 = 237 + V` bytes.

This release lists four versions (`V = 4`: the bytes `0x04`, `0x50`, `0x52`,
`0x53`: OTRv4, the v2 ratchet of §5, the v3 handshake of §4.3, and the DAKE2
MAC over DAKE1 of §4.2.1), so its ClientProfile is **241 bytes** and a DAKE1
is 1866 bytes (§4.1). Before the K1 fix (2026-12-30) profiles listed three
(`0x04`, `0x50`, `0x52`; 240 bytes). A profile listing `0x04` alone (`V = 1`,
238 bytes) is historical: it was the typical case before `0x50` and `0x52`
existed. A peer whose profile lacks any of `0x50`, `0x52` or `0x53` is
refused (§4.3, "a clean break").

The Ed448 identity public key is located at offset `2 + V`. Implementations MUST
parse `num_versions` to locate it; the offset is not fixed.

`num_versions` MUST be in the range 1..8 inclusive. A value of 0 or > 8 MUST
cause the message to be rejected.

### 3.1 One identity per account (F2, F3)

The ClientProfile travels in DAKE1 in a message body the XMPP server relays,
so the identity key in it is visible to the server and to every peer. An
identity MUST therefore belong to exactly one account: two accounts presenting
the same Ed448 identity key can be linked by anyone who sees a DAKE
from each. The fingerprint stays `SHA3-512(Ed448 identity public key)`, a
public value; it is not re-derived from the account name, because a derived
display value would change only what people compare, not the key on the wire.
Nor is the key derived from the account name and a device value: a private
key computed from inputs that are not secret belongs to whoever learns them.

Each account's identity is random (Ed448 and its X448 prekey, from the usual
Rust generation code), created on the account's first sign-in on an install,
and kept in one sealed record named `identity.<h>.sealed` (a v2 build also
kept `identity.<h>.sealed.mldsa`; v3 neither reads nor removes it, and Wipe &
Exit removes it with the rest), with
`h = hex(SHA3-256("OTRv4+ identity record v1" || 0x00 || lowercase bare JID))[0..32]`
so no name contains the JID. Records are sealed and opened inside Rust under
the install's key file (`FileDek`, 0600); only ciphertext reaches Python.
The same account on the same install therefore presents the same identity on
every sign-in; another account, install or reinstall, or a Wipe & Exit,
presents an unrelated one.

- **Android.** The records are kept in the Keystore vault (a second AES-GCM
  layer under a key in the AndroidKeyStore), in a vault directory of their
  own. Wipe & Exit deletes the Keystore key and the key file. Where the
  Keystore cannot be opened the vault keeps nothing and the identity is new
  each start, still one per account.
- **Desktop.** The records are 0600 files under `~/.otrv4plus/identity`,
  beside the key file, protected by file permissions; Wipe & Exit destroys
  them.
- **Terminal.** The records are files in its own state directory; the single
  record from before this rule is kept by the first account to sign in
  afterwards.

When a connection is prepared for an account (sign-in or account creation),
before any byte is sent as it, the identity presented until then is replaced
by the account's: every session and handshake of the old identity ends
(§5.8), its handles are zeroized in Rust (its sealed record stays), and
in-memory trust pins are discarded. A record that exists and does not open is
refused (`identity_unavailable`), never replaced.

A device fingerprint is shown only once a login has succeeded, and never
across an account switch (docs/SECURITY_ISSUES.md U1, F2).

---

## 4. Deniable Authenticated Key Exchange (DAKE)

The DAKE is a three-message handshake: DAKE1 (initiator → responder),
DAKE2 (responder → initiator), DAKE3 (initiator → responder).

Message type bytes:

| Message | Type byte |
|---------|-----------|
| DAKE1 | 0x35 |
| DAKE2 | 0x36 |
| DAKE3 | 0x37 |

### 4.1 DAKE1 (Identity Message)

Sent by the initiator. Wire layout (protocol v3):

```
Offset    Size      Field
--------  --------  ------------------------------------------
0         1         message_type = 0x35
1         56        initiator X448 ephemeral public key
57        1568      initiator ML-KEM-1024 encapsulation key (ek)
1625      237+V     initiator ClientProfile
```

Where `P = 237 + V` is the ClientProfile size. Nothing follows the profile: a
DAKE1 is exactly `1 + 56 + 1568 + P` bytes, and a receiver MUST refuse any
other length. (v2 followed the profile with a flag byte and an ML-DSA-87
public key; such a DAKE1 is refused by its length.) With the four-version
profile of this release (`V = 4`), a DAKE1 is `1 + 56 + 1568 + 241 = 1866`
bytes.

### 4.2 DAKE2 (Auth-R Message)

Sent by the responder after processing DAKE1. Wire layout:

```
Offset    Size      Field
--------  --------  ------------------------------------------
0         1         message_type = 0x36
1         56        responder X448 ephemeral public key
57        1568      ML-KEM-1024 ciphertext (ct), encapsulated to
                    the initiator's ek from DAKE1
1625      237+V     responder ClientProfile
1625+P    64        MAC (HMAC-SHA3-512), see §4.2.1
```

Exactly the profile and then the MAC: a receiver MUST refuse anything between
them (v2 put an ML-DSA-87 key and signature there).

#### 4.2.1 DAKE2 MAC

The MAC covers the **DAKE1 being answered**, whole, followed by the **entire
DAKE2 wire body** preceding the MAC field (since the K1 fix, 2026-12-30;
profile capability `0x53`):

```
wire_body = message_type || responder_X448_pub || ct || ClientProfile
mac_key   = KDF_1(0x15, mixed_secret, 64)       // DAKE_MAC_KEY
MAC       = HMAC-SHA3-512(mac_key, DAKE1 || wire_body)
```

`DAKE1` is the message as the responder received it and as the initiator
sent it: each side uses its own copy, so the two agree only if the DAKE1 was
not changed in transit. A DAKE1's length follows from its own `num_versions`
(§3, §4.1), so `DAKE1 || wire_body` splits only one way. The receiver MUST
compute the MAC over its DAKE1 and `data[0..offset_of_mac]` and compare using
a constant-time equality function. A MAC mismatch MUST abort the handshake.
`mixed_secret` includes `dh3`, which needs the private half of the prekey in
the responder's signed profile (§4.4): a valid MAC is what authenticates the
responder, and covering DAKE1 binds that to the initiator's profile the
responder saw (K1, §4.3). Before the fix the MAC covered `wire_body` alone;
the two never agree, so a build before it and a build after it never complete
a handshake.

### 4.3 DAKE3 (Auth-I Message)

Sent by the initiator after processing DAKE2. Wire layout:

```
Offset    Size      Field
--------  --------  ------------------------------------------
0         1         message_type = 0x37
1         228       Ed448 ring signature (sigma), §4.5
```

A DAKE3 is exactly `1 + 228 = 229` bytes, and a receiver MUST refuse any
other length (v2 followed sigma with an ML-DSA flag and, when set, a 4627-byte
signature).

**v3: no long-term signature in the handshake (rc.214).** When both signed
ClientProfiles list `DENIABLE_VERSION` (`0x52`):

1. No message of the handshake carries an ML-DSA key or signature, and no
   party has a long-term ML-DSA key. The initiator is authenticated by the
   ring signature in DAKE3 and by `dh2` (its prekey); the responder by the
   DAKE2 MAC, through `dh3` (its prekey). Both prekeys are in profiles signed
   by the Ed448 identity keys.
2. Neither authentication is transferable. The ring signature verifies under
   the pair of identity keys and either holder can produce it
   (`ring_sig::deniability`); the MAC is keyed by a secret both parties hold.
   A transcript shows a third party nothing that the other party could not
   have made alone: the handshake no longer proves *that two identities
   talked*. Signed profiles prove only that an identity published a profile,
   as in OTRv4.
3. ML-KEM-1024 still enters the key derivation (§4.4), so the session keys
   resist an adversary who records the handshake now and breaks X448 later.
4. **What v3 gives up** (stated in §10.1): authentication is classical. An
   adversary able to forge Ed448 or break X448 *during* the handshake (an
   active quantum adversary) can impersonate either party. This is the posture
   of Signal's PQXDH. v2's ML-DSA-87 signatures resisted that, at the cost of
   participation deniability; the owner chose deniability (2026-11-29).
5. **Pins** are the peer's Ed448 fingerprint alone. v2's ML-DSA pin (`pq`) is
   neither checked nor carried forward. Pins outlive a run of the client:
   the terminal client keeps them sealed in a file of its own; the Android and
   desktop apps keep them per account, sealed in a store of their own, and
   check the fingerprint pin when a session comes up: a changed key is
   reported (FINGERPRINT_MISMATCH) and never auto-accepted
   (docs/SECURITY_ISSUES.md P1). An Android device without a working Keystore
   keeps them for one run. Resetting trust for the peer clears the pin; in the
   apps, if the open session is the one whose key changed, its key is pinned in
   place of the old one instead.

**Resolved: the responder could be wrong about who the initiator is (K1,
found 2026-12-03, fixed 2026-12-30).** While the DAKE2 MAC covered DAKE2
alone, an attacker who could rewrite the messages between two parties, and
had an identity of its own, signed a profile naming its own identity and the
initiator's *public* prekey, put it in place of the initiator's in DAKE1, and
answered DAKE2 with a DAKE3 it signed itself. No key material changed (`dh2`
uses the same prekey), so the initiator's MAC check passed: the initiator
held a session with the responder, the responder one with the attacker, both
under the same keys, and the responder credited the initiator's messages to
the attacker. OTRv4's Auth-R signature covers both profiles, which that MAC
lacked. The MAC now covers the DAKE1 answered (§4.2.1): a responder shown a
swapped DAKE1 MACs that one, and the initiator, MACing the DAKE1 it sent,
refuses the DAKE2 before anything is established. Regression gates:
`dake::deniable_handshake_tests::k1_a_dake1_swapped_in_transit_is_refused_by_the_initiator`
and `tests/test_k1_dake2_mac_binds_dake1.py` (docs/SECURITY_ISSUES.md K1).

**Reflection.** A receiver MUST refuse a DAKE1 or DAKE2 whose profile carries
its own identity key, and a DAKE3 MUST NOT verify under a ring of one key
repeated (rc.215).

**Policy: a clean break.** An implementation refuses a peer whose profile lacks
`0x50` (the v2 ratchet, §5), `0x52` or `0x53` (`old_protocol`): the responder
before answering DAKE1, the initiator before sending DAKE3. A v2 build
(`0x50`, `0x51`) is refused, and so is a v3 build from before the K1 fix
(`0x50`, `0x52` without `0x53`); there is no fallback to the signed
handshake, to the v1 ratchet or to the MAC over DAKE2 alone. A v2 DAKE1 or
DAKE2 is already refused by its length (§4.1, §4.2), and a DAKE2 from a v3
build before the fix by its MAC (§4.2.1); an implementation MAY then read the
unauthenticated version list to tell the user why, but MUST NOT decide
anything on it. The negotiation byte sits in the
signed profile and cannot be removed by an attacker who cannot forge Ed448.

### 4.4 Session Key Derivation

After DAKE2 is generated (responder) or processed (initiator), both parties
compute three X448 Diffie-Hellman shared secrets and one ML-KEM shared secret.

**DH computations.** Each is fixed by whose keys meet, not by who computes
it, so the two sides' formulas differ:
```
                Responder                               Initiator
dh1 = X448(our_ephemeral_priv, peer_ephemeral_pub)   X448(our_ephemeral_priv, peer_ephemeral_pub)
dh2 = X448(our_ephemeral_priv, peer_prekey_pub)      X448(our_prekey_priv,    peer_ephemeral_pub)
dh3 = X448(our_prekey_priv,    peer_ephemeral_pub)   X448(our_ephemeral_priv, peer_prekey_pub)
```
That is: `dh1` = the two ephemerals, `dh2` = the responder's ephemeral with the
initiator's prekey, `dh3` = the responder's prekey with the initiator's
ephemeral. (Until 2026-12-03 this gave the responder's column only, as
"initiator is symmetric"; read literally from the initiator's side, that
swaps `dh2` and `dh3`.) Every agreement refuses a peer key of low order
(u = 0, 1, p - 1) and any all-zero result (RFC 7748 §6.2); the second check
alone catches every low-order input, in any encoding, because the clamped
scalar is a multiple of the cofactor 4 (`Rust/src/rfc7748.rs`).

**ML-KEM shared secret:**
- Responder: `(ct, mlkem_ss) = ML-KEM-1024.Encapsulate(initiator_ek)`
- Initiator: `mlkem_ss = ML-KEM-1024.Decapsulate(our_dk, ct)`

**Mixed secret** (order is normative):
```
combined      = dh1 || dh2 || dh3 || mlkem_ss
mixed_secret  = KDF_1(0x03, combined, 64)        // SHARED_SECRET
```

The classical DH secrets are concatenated **first**, in the order dh1, dh2, dh3,
followed by the ML-KEM shared secret. This ordering is normative and both parties
MUST use it identically.

**Derived keys:**
```
ssid           = KDF_1(0x01, mixed_secret, 8)
mac_key        = KDF_1(0x15, mixed_secret, 64)          // DAKE2's MAC, §4.2.1
brace_key      = KDF_1(0x02, [0x00 * 32] || mlkem_ss, 32)
seed           = KDF_1(0x11, mixed_secret, 96)          // ROOT_KEY
root_key       = seed[0..32]
chain_key_A    = seed[32..64]   // the initiator's sending chain, the responder's receiving
chain_key_B    = seed[64..96]   // the responder's sending chain, the initiator's receiving
extra_sym_key  = KDF_1(0x1F, mixed_secret, 32)
```
Both sides compute the same `seed`; each takes its sending and receiving chain
by role, as marked. The brace key is not an input to these keys (ML-KEM
enters them through `mixed_secret`); it seeds the ratchet's brace (§5.1).
(Until 2026-12-03 this block said only "derived per OTRv4 §".) Reference:
`DakeState::derive_session_keys` in `Rust/src/dake.rs` and the role swap in
`DoubleRatchet::new` in `Rust/src/ratchet.rs`; `tests/test_dake_from_spec.py`
is an initiator written from this section, run against the Rust responder.

A quantum adversary who recovers all three X448 DH secrets still cannot compute
`mixed_secret` without also recovering `mlkem_ss`, which requires breaking
ML-KEM-1024.

### 4.5 DAKE Transcript and Ring Signature

**Transcript.** Both parties maintain a running DAKE transcript `t`, the in-order
byte concatenation of every DAKE wire message as it is sent or received. After
DAKE2, `t = DAKE1_bytes || DAKE2_bytes`. DAKE3's one signature (sigma, below)
signs `m = KDF_1(0x05, t, 64)` (`AUTH_I_MSG`, §2.2; OTRv4's Auth-I message)
with `t` as it stands at that point; `t` does NOT include DAKE3 itself at
signing time. After a DAKE3 is verified, its bytes are appended to `t` for any
later binding. Both peers MUST accumulate the transcript identically, byte for
byte.

**Ring signature (sigma).** DAKE3 carries an Ed448 Schnorr ring signature that
proves the signer holds the private key for one of two long-term identity keys:
its own and the peer's. Because either identity-key holder could have produced it,
the signature authenticates the handshake while remaining deniable to any third
party. This is a 1-out-of-2 OR proof, encoded as four 57-byte scalars, total
**228 bytes**.

**Ring order (normative).** The ring is the ordered pair `(A1, A2)` of Ed448
identity public keys with `A1` = the **initiator's** key and `A2` = the
**responder's**: role order, not lexicographic order, the same on both sides.
Only the initiator signs (DAKE3), so the signer always knows `a1` (its own
key) and simulates the `A2` clause. The responder verifies with `A1` = its
peer's key and `A2` = its own. (Reference implementation: `generate_dake3` and
`verify_dake3` in `Rust/src/dake.rs`, over `ring_sign_bytes` /
`ring_verify_bytes` in `Rust/src/ring_sig.rs`.)

Let `G` be the Ed448 base point, `Q` the group order, `seed` the initiator's
57-byte identity seed, `a1` its secret scalar (RFC 8032 §5.2.5:
`SHAKE-256(seed, 114)`, the low 57 bytes clamped, read little-endian, reduced
mod `Q`; `A1 = a1·G`), `m = KDF_1(0x05, t, 64)` as above, and `usage = 0x1C`.
`||` is plain concatenation (no length prefixes), and a 57-byte SHAKE-256
output is read as a little-endian integer and reduced mod `Q`:

```
Sign (initiator):
  t1     = fresh secret scalar mod Q, never reused     # see "The nonce" below
  T1     = t1 · G
  c2, r2 = uniform random scalars in [0, Q-1]         # simulated clause
  T2     = r2 · G + c2 · A2
  c      = SHAKE-256(0x1C || m || A1 || A2 || T1 || T2, 57) mod Q
  c1     = (c - c2) mod Q
  r1     = (t1 - c1 · a1) mod Q
  sigma  = c1 || r1 || c2 || r2                        # 4 x 57 = 228 bytes

Verify (responder):
  refuse if A1 == A2, or if either key does not decode to a point of prime
         order (small order or a torsion component is refused)
  parse (c1, r1, c2, r2) from sigma                    # each 57-byte LE scalar
  refuse unless each is canonical: below Q, i.e. reducing it mod Q and
         re-encoding gives back the same 57 bytes
  T1'    = r1 · G + c1 · A1
  T2'    = r2 · G + c2 · A2
  c'     = SHAKE-256(0x1C || m || A1 || A2 || T1' || T2', 57) mod Q
  ACCEPT iff c' == (c1 + c2) mod Q
```

Scalars are 57-byte little-endian (the high byte is `0x00` for canonical scalars
reduced mod `Q`, which is below 2^446). Points are 57-byte compressed Edwards
encodings per RFC 8032. Verification accepts regardless of which clause the signer
simulated, so the verifier need not know which party signed; both peers MUST,
however, place the two identity keys in the **same order** in the challenge
hash: the role order above.

**The nonce.** `t1` MUST be uniform and fresh for every signature. Two
signatures with the same `t1` and different `m` give away the identity key:
`a1 = (r1 - r1')·(c1' - c1)^-1 mod Q`. An earlier revision of this section
gave `t1 = SHAKE-256(seed || 0x01, 57) mod Q`, a function of the seed alone,
so every signature an identity made used the same `t1`. That was the
reference implementation's own bug before audit C1, and it MUST NOT be
implemented. The reference implementation now hedges:
`prefix = SHAKE-256("OTRv4-ringsig-nonce-prefix-v1" || seed, 57)`,
`rnd` = 32 bytes from the operating system's RNG, and
`t1 = SHAKE-256("OTRv4-ringsig-nonce-v1" || prefix || rnd || m, 114) mod Q`
(`derive_ephemeral_scalar` in `Rust/src/ring_sig.rs`). The verifier never
sees how `t1` was made, so any derivation with that property interoperates.

**Nothing else signs the transcript** (v3). v2 also signed it with each side's
long-term ML-DSA-87 key, which was attributable; v3 has no such signature
(§4.3, §10.1).

---

## 5. Double Ratchet

OTRv4+ uses the OTRv4 Double Ratchet (OTRv4 §) with one extension: in ratchet v2
(§5.1), an ML-KEM-1024 brace-key contribution folded into every DH ratchet step.
The reference engine forces the first DH step at the rekey boundary (100 messages
in one direction, or 24 hours); until then both parties use the chains the DAKE
derived, whose root already includes the DAKE's ML-KEM secret. Only the DAKE
initiator forces it: when it has sent 100 messages since its last step, when
the responder's current chain has carried more than 100, or after 24 hours. The
responder steps only on receiving a new key. Two forced steps crossing in flight
(each toward the key the other had just replaced) could be followed by neither
side (docs/SECURITY_ISSUES.md P3). The engine takes at most
one send step toward each remote key: a second step toward a key the peer has
not replaced cannot be followed, because the peer's receive step uses the key it
made after the first. After a step, the next one comes from the peer's reply
(docs/SECURITY_ISSUES.md P2). A receiver accepts a new key from either side
whichever rule its peer follows, so engines that differ here interoperate.

The ratchet combines two mechanisms. The **symmetric-key ratchet** governs
individual messages: each direction has a 32-byte chain key, and sending or
receiving a message advances that chain key by one KDF step (§5.3), yielding a
single-use message key and overwriting the previous chain key. Because the KDF
runs only forward, a compromised chain key does not expose earlier messages
(forward secrecy). The **DH ratchet** governs the longer-term key material: every
data message header (§5.4) carries the sender's current X448 ratchet public key,
and when a receiver sees a public key it has not used before, it performs an X448
exchange against its own current ratchet secret, folds the result (together with
the brace key, §5.2) into the root key to derive a fresh receiving chain, then
generates a new X448 ratchet key pair of its own and folds again to derive a fresh
sending chain. Fresh DH contributions periodically inject entropy that no prior
state can predict, which is what gives the ratchet post-compromise (self-healing)
security. Each peer holds two chains at any time (`chain_key_send`,
`chain_key_recv`), a root key, a brace key, and the skipped-key and replay state of
§5.5.

State variables per direction: `prev_chain_len` (the number of messages sent under
the previous sending chain, transmitted as the header field `prev_chain_len`) and
`msg_num` (the index of the current message within its chain). Both are 32-bit.
`msg_num` bounds skipped-key derivation within a chain (§5.5). The reference
implementation carries `prev_chain_len` but does not use it on receipt (§5.5).

### 5.1 Brace Key Rotation

Two ratchet versions exist; by default only v2 is accepted (§4.3, Policy).
Which one a session runs is fixed when the ratchet
is built, before its first message, and both ends decide it from the same two
signed ClientProfiles (§4.1): **v2** when both version lists contain
`PQ_RATCHET_VERSION` (`0x50`), **v1** otherwise. The profiles are signed by
their identity keys and are part of the DAKE transcript, so the byte cannot be
removed in transit; a decoder that predates it accepts the profile because
`0x04` is still listed.

**v1** (peers that do not list `0x50`). After a DH step the stepping party
sends an ML-KEM-1024 encapsulation key in the data message's optional `kem_ek`
field, the other party answers with `kem_ct`, and both set
`brace_key = KDF_1(0x16, brace_key || mlkem_ss, 32)`. The brace key is not an
input to any message key (§5.2), so in v1 this exchange protects nothing. It is
kept only so v1 peers still interoperate.

**v2.** Every message of a sending chain carries one KEM item in the data
message's `kem_ek` / `kem_ct` fields (at most one is present), fixed at the
send step that started the chain:

| Item | When | Effect at that send step |
|---|---|---|
| `Ct` | we hold the peer's encapsulation key | `(ct, ss) = Encapsulate(peer_ek)`; `brace_key = KDF_1(0x16, brace_key \|\| ss, 32)`; the peer's key is spent |
| `Ek` | we have no key of ours outstanding | a fresh ML-KEM-1024 keypair; its `ek` is advertised |
| none | our key is outstanding, unanswered | nothing |

The receiver acts on the item at the receive step for that chain (§5.2), the
first time it decrypts any message of the chain: a `Ct` is decapsulated with
our outstanding keypair and folds the same secret into the brace key (a `Ct`
with no key outstanding is refused); an `Ek` is remembered and answered at our
next send step. The item is bound into the AEAD (§5.4), so an item that is
altered, added or removed fails GCM and changes nothing: a keypair is spent
only after the message carrying its `Ct` has authenticated. Because every
message of the chain carries the item, losing a chain's first message loses
nothing. Each new key is answered once, so in a conversation a fresh ML-KEM
secret enters the root roughly every round trip once the first DH step has
happened.

*Residual (reworded by the audit of 2026-10-26).* An `Ek` is advertised on the
chain that starts after it is generated, on every message of that chain. This
used to say that if every message of that chain is lost and our side then takes
a forced step, the key stays outstanding for the rest of the session, with the
X448 ratchet unaffected. That forced step was a second send step toward the same
remote key, which the peer could not follow at all (docs/SECURITY_ISSUES.md P2).
The engine no longer takes it: a new sending chain starts only after the peer
has stepped, and the peer steps only on receiving a message of our current
chain, which carries the `Ek`. So the key is delivered with the first message
the peer receives. What remains is that an adversary who drops every message in
one direction stops the ratchet in that direction altogether, X448 included;
that is a denial of service, not a quieter loss of PQ secrets. The combiner
itself is a review item (docs/CRYPTOGRAPHER_QUESTIONS.md Q4).

### 5.2 Root Key Folding

> **v1 (audit 2026-09, A1):** derives `kdf_root(root_key, dh_secret)` without
> the brace key, so a brace rotation changes no message key. Unchanged, because
> v1 peers derive that way; pinned by
> `ratchet::audit_brace_folding::v1_still_derives_from_the_dh_secret_alone`.

In **v2** the brace key is folded into the root key derivation at every ratchet
step, receive and send alike, after that step's KEM item (§5.1) has updated it:

```
root_key_input = dh_secret || brace_key
seed           = KDF_1(0x11, root_key || root_key_input, 64)    // ROOT_KEY
new_root_key   = seed[0..32]
new_chain_key  = seed[32..64]
```

Pinned by `ratchet::audit_brace_folding::v2_folds_the_brace_key_into_the_root_and_chain`
and, end to end, by `ratchet::pq_ratchet` and `tests/test_pq_ratchet_v2.py`.

### 5.3 Per-Message Keys

```
message_key   = KDF_1(0x13, chain_key, 32)        // MESSAGE_KEY
new_chain_key = KDF_1(0x12, chain_key, 32)        // CHAIN_KEY
```

The message key is consumed once, by the AEAD of §5.4, and the chain key is then
overwritten by `new_chain_key`. Each message also has a MAC key derived from its
message key alone, `MKmac = KDF_1(0x14, message_key, 64)` (OTRv4 §4.4.2): it keys
the outer OTRv4 MAC of that one message, and is retired and published by its
receiver as §5.8 defines.

### 5.4 Data Message Format and AEAD

Each application message is encrypted under its single-use `message_key` with
AES-256-GCM (NIST SP 800-38D). GCM is the primary authenticator of a data
message. The OTRv4 DATA envelope also carries the outer MAC,
`SHA3-512(MKmac || auth_region)`, over everything from the protocol version to
the ciphertext; the `revealed_mac_keys` field (§5.8) follows the MAC and is not
covered by it.

**Header.** The ratchet header is 64 bytes, big-endian:

```
Offset  Size  Field
------  ----  ---------------------------------------------
0       56    dh_pub          (sender's current X448 ratchet public key)
56      4     prev_chain_len  (INT, messages in the previous sending chain)
60      4     msg_num         (INT, index of this message in its chain)
```

**Associated data (AAD).** The GCM associated data is the 64-byte ratchet header
followed by a fixed `ad` component, the same for every session:

```
ad  = "OTRv4-DATA"                   // the 10 ASCII bytes, no terminator
aad = header_bytes(64) || ad         // 74 bytes total
```

`ad` is the constant every build has used (`AD_DEFAULT` in `Rust/src/ratchet.rs`,
passed by `client/otrv4+.py`). From v10.10.4 until 2026-12-03 this section said
`ad = ssid`; no build has done that, and a message sealed that way does not
open (`tests/test_dake_from_spec.py`). Binding to the session comes from the
keys, which are the session's own.

In **v2** the KEM item (§5.1) is appended, so it is authenticated with the
message:

```
binding = 0x00                              // no item
        | 0x01 || SHA3-256(kem_ek)          // Ek
        | 0x02 || SHA3-256(kem_ct)          // Ct
aad     = header_bytes(64) || ad || binding
```

`ad` is fixed (it does not change per session, message or ratchet step). An
implementation MUST use exactly the bytes above; any deviation causes
decryption failure with no distinguishable error.

The header is authenticated but NOT encrypted: the receiver needs `dh_pub`,
`prev_chain_len`, and `msg_num` in the clear to select or derive the correct key
before decrypting. Binding them as AAD means any alteration of the header, or any
attempt to replay a message under a different ratchet position, causes the tag to
fail.

**Encryption.**

```
nonce       = 12 random bytes from the system CSPRNG     // 96-bit, fresh per message
ct_with_tag = AES-256-GCM-Encrypt(key = message_key, nonce, plaintext, aad)
ciphertext  = ct_with_tag[0 .. len-16]
tag         = ct_with_tag[len-16 .. len]                 // 128-bit
```

The message key is 32 bytes (AES-256). The nonce is fresh and random per message.
Because each message key is itself used exactly once, nonce uniqueness under a
given key holds regardless; the random nonce is defence in depth, not a uniqueness
requirement. The nonce MUST be transmitted with the message, since the receiver
cannot reconstruct it. The values placed in the data message are therefore the
64-byte header, the 12-byte nonce, the ciphertext, and the 16-byte tag, carried
inside the OTRv4 DATA message envelope (the outer envelope, instance tags, and
flags follow OTRv4 §).

**Decryption.** The receiver reconstructs `aad = received_header || ad`, appends
the tag to the ciphertext, and calls AES-256-GCM-Decrypt with the message key for
that header position. Any failure (wrong key, wrong nonce, AAD mismatch, or
tampered ciphertext) MUST return a single generic decryption error that does not
distinguish the cause.

The same AES-256-GCM construction (32-byte key, 12-byte nonce, `ciphertext || tag`
output, AAD label) is reused, non-normatively for interop, to seal secrets at rest:
the SMP secret vault and the on-device key store both encrypt their contents with
it under a separately derived key.

### 5.5 Out-of-Order, Skipped Keys, and Replay

Messages may arrive out of order or be lost. The receiver uses the header fields to
recover without compromising forward secrecy.

**Skipped keys.** When an arriving `msg_num` is ahead of the receiver's position in
the current receiving chain, the receiver advances the chain to catch up and stores
each intermediate message key, indexed by `(dh_pub, msg_num)`, so a later-arriving
message can still be decrypted. When a header presents a new `dh_pub` (a DH ratchet
step), the reference implementation performs the DH ratchet (§5.2) and derives and
stores, within the same bounds, the keys of the new chain up to `msg_num`. It does
**not** first store the rest of the previous receiving chain: `prev_chain_len` is
carried in the header but not used on receipt, so a message of the previous chain
that arrives after the first message of the next one is refused (no state changes)
unless its key was already stored. That costs availability only, not security
(CRYPTO_AUDIT_2026-09 A10). An implementation MAY store up to `prev_chain_len`
keys of the previous chain first, within the bounds below; the two interoperate.

**Bounds (REQUIRED).**

| Constraint | Value | Behaviour on breach |
|------------|-------|---------------------|
| Max skip per chain advance (`MAX_SKIP`) | 1000 | reject message (MaxSkipExceeded) |
| Max stored skipped keys (`MAX_MESSAGE_KEYS`) | 2000 | evict oldest stored key |

A skip request exceeding `MAX_SKIP` MUST be rejected rather than serviced, to
prevent a peer from forcing unbounded KDF work with a single large `msg_num`. The
stored-key set is capped at `MAX_MESSAGE_KEYS`; on overflow the oldest entry is
evicted.

**Replay.** The receiver maintains a cache of recently accepted `(dh_pub, msg_num)`
pairs and MUST reject any message whose pair is already present. Every stored
skipped key, like every chain, root, and brace key, MUST be zeroized as soon as it
is consumed or evicted.

---

### 5.6 TLV Records

The plaintext of a data message (§5.4) is a sequence of TLV records. This
registry was absent from earlier revisions of this document; it is normative.

```
TLV = uint16 type || uint16 length || byte[length] value
```

All multi-byte fields are big-endian. A message MAY carry any number of TLVs,
including none; the human-readable message body, when present, precedes them
and is terminated by a single `0x00` byte.

| TLV type | Name | Value | Reference |
|----------|------|-------|-----------|
| 0x0000 | PADDING | arbitrary, ignored | §5.6.1 |
| 0x0001 | DISCONNECTED | empty | OTRv4 |
| 0x0002 | SMP_MSG_1 | SMP message 1 | §6 |
| 0x0003 | SMP_MSG_2 | SMP message 2 | §6 |
| 0x0004 | SMP_MSG_3 | SMP message 3 | §6 |
| 0x0005 | SMP_MSG_4 | SMP message 4 | §6 |
| 0x0006 | SMP_ABORT | optional reason code | §6 |
| 0x0007 | SMP_MSG_1Q | SMP message 1 with question | §6 |
| 0x0009 | EXTRA_SYMMETRIC_KEY | key request context | §4.4 |
| 0x0020 | TIP | address relay payload | §5.6.2 |
| 0x0021 | MESSAGE_META | message id, correction, deletion, reaction, reply | §5.6.3 |

`0x0008` is **not allocated** by this specification. OTRv4 assigns it to a
client-profile TLV; OTRv4+ carries the client profile in the DAKE (§3) and
never as a TLV, so a receiver MUST treat 0x0008 as unknown.

Types `0x000A`–`0x001F` are reserved for future OTRv4 allocation and MUST NOT
be used by OTRv4+ extensions. OTRv4+ extension types begin at `0x0020`.

#### 5.6.1 Unknown and padding types

A receiver MUST silently discard TLV type `0x0000`, and MUST silently ignore
any type it does not recognise. Neither is an error and neither aborts the
session: this is what allows a peer that predates an extension to interoperate
with one that implements it.

An implementation MUST NOT let an unknown TLV influence session state. In
particular it MUST NOT be counted toward SMP progress, MUST NOT reset a
timeout, and MUST NOT be echoed back.

#### 5.6.2 TIP (0x0020)

Relays a payment address between two peers. The value is UTF-8 JSON:

```
{"cmd": "address_request" | "address_response",
 "address": <string, <= 256 bytes>,      // response only
 "amount":  <string, <= 32 bytes>,       // optional
 "note":    <string, <= 100 bytes>}      // optional
```

The whole value MUST be at most 2048 bytes. A receiver MUST drop a TLV that
exceeds any of these bounds, and MUST drop one whose `cmd` it does not know
rather than inferring intent from the other fields.

This TLV carries no key material and is protected by the data message's AEAD
like any other TLV. It is an application-layer courtesy, not part of the
security construction: an implementation MAY omit it entirely and remain
conformant.

#### 5.6.3 MESSAGE_META (0x0021)

Carried with a typed message (or alone, with an empty body, for a deletion
or a reaction). The value is UTF-8 JSON, at most 2048 bytes and nested no
deeper than 32 arrays or objects (a deeper value is malformed; a JSON parser
that recurses per level is not to be handed one unbounded):

```
{"v": 1,
 "id": <the message's own id>,
 "edit" | "retract" | "react": <id of the message acted on>,   // at most one
 "emoji": [<string, <= 32 chars>, ...],                       // react: <= 16
 "reply": <id of the message replied to>}                     // optional
```

Ids are 1-128 characters from `[A-Za-z0-9._:+/=-]`. A receiver MUST drop a
value that is malformed, carries two actions, or exceeds a bound -- the body
is then shown as ordinary text. A receiver MUST apply `edit` and `retract`
only to a message by the same author as the frame that carries them; a
`react` replaces the sender's previous set on that message, and an empty
set removes it.

Inside the data message's AEAD, these are as authentic as the text and
invisible to the server, unlike their XMPP counterparts (XEP-0308, -0424,
-0444, -0461), which an implementation MUST NOT attach to an encrypted
message. An implementation MAY omit this TLV and remain conformant; a peer
that does not know it shows the text, which for a correction or a reply is
the intended fallback.

---

### 5.7 Application-Layer Message Prefixes

Several OTRv4+ features travel as a marked message body rather than as a TLV,
and are recorded here so that an implementer reading a transcript is not
surprised by them. Each is the body of an ordinary data message (§5.4), so it
goes through the double ratchet like typed text.

| Prefix | Feature | Carried in |
|--------|---------|------------|
| `?OTRv4-CALL:` | voice control: INVITE … MEDIAPATH, END (§9.3) | data message body |
| `?OTRv4-FILE:` | file transfer: OFFER, ACCEPT, DECLINE, DONE, CANCEL, RECEIVED, and the sealed chunks (DATA; §9A.6) | data message body |
| `?OTRv4-MLS:` | secure-group setup with one contact: INVITE, ROOMPW, KP (KeyPackage), WELCOME, DECLINE, FP, JOINED, DELETED; also PUBLISHED, the 1:1 notice that the sender ended the chat and published its keys (§5.8) | data message body |
| `?OTRv4-TRADE:` | trade courier | data message body |

The prefix is inside the encrypted body and is therefore invisible on the
network; it is a convention between the two endpoints, not a wire marker. A
receiver MUST act on one of these only when it came out of a data message
that decrypted; the same text in a plaintext message is refused (it would let
a server, or anyone able to send a message under the peer's address, steer a
call, a transfer or a group join). A receiver that does not implement the
feature MUST display or discard the message as ordinary text and MUST NOT
treat the prefix as protocol.

Not in this table, and not inside the OTR channel: `?OTRv4MLS1:`, the body of
a secure group's room message. It carries MLS ciphertext (RFC 9420
`PrivateMessage`) to the room and never passes through the double ratchet;
the group's own keys protect it.

Like the TIP TLV (§5.6.2), the trade courier is application-layer and carries
no key material. An implementation MAY omit it and remain conformant.

---

### 5.8 MAC-Key Retirement and Revelation (L1)

A MAC key authenticates exactly one message (§5.3). Publishing it once nothing
can be verified with it any more lets anyone forge that message's outer MAC, so
a transcript of MACs stops being evidence of who wrote what. That is the
transcript half of deniability; the handshake half is the ring signature (§4.5),
and §10.1 states what the v2 signatures give up.

**What authenticates a 1:1 message: deniable, with no ML-DSA in it.** A data
message is authenticated only by keys both parties hold: its AES-GCM tag under
its message key and its outer MAC under its MAC key, both from the shared
ratchet (§5.3). The receiver derives exactly the keys the sender used, so it
could have made any message it received; once it publishes the MAC key, anyone
can make a valid outer MAC. The handshake is authenticated by the Ed448 ring
signature, which either party can produce (§4.5), and by prekey DH. **No
ML-DSA-87 key or signature takes part in authenticating a 1:1 message**: not
the handshake (§4.3), the ratchet (§5), MESSAGE_META (§5.6.3), file control
(§9A) or voice signalling (§9.3), which are all data messages. So releasing the
keys ("End chat & publish keys", §5.8 R3) does what it says: afterwards a third
party cannot tell the real sender of a message from the other party (reference
tests: `ratchet::l1_retirement::after_release_a_third_party_cannot_tell_the_sender_from_the_other_party`,
`tests/test_release_keys_indistinguishable.py`). SMP is the one place a 1:1
session uses ML-DSA-87, and it signs SMP steps, not messages; §6.7 says what
those signatures do and do not prove.

**Retirement rule (normative).** A MAC key MAY be retired -- moved into the
ratchet's private retired queue -- only at one of these points, each of which
ends every use the key can have:

| | When | Why nothing can be verified with it any more |
|-|------|-----------------------------------------------|
| R1 | the message it authenticated has been received and its AEAD tag verified | the receive commit consumed its message key and the replay cache (§5.5) refuses a second copy |
| R2 | its message never arrived and the stored skipped message key is deleted: evicted at `MAX_MESSAGE_KEYS` (§5.5) or discarded at close | without the message key that message can never be decrypted |
| R3 | the session closes (`retire_all`) | R2 for every skipped key still held; the ratchet then decrypts nothing more |

A sender MUST NOT retire the MAC key of a message it SENT: only the receiver
knows when that message is finished with (it may be in flight, or held as a
skipped key). No MAC key derived from a chain key that has not yet keyed a
message is ever retired; DH ratchet steps use no MAC key. Until retired, a MAC
key MUST stay inside the ratchet and MUST NOT appear on the wire or in any
structure outside it.

This is the four-part predicate of docs/SECURITY_ISSUES.md L1, made exact: a
key at R1-R3 is not a current receiving key; no skipped key depends on it (each
MAC key depends only on its own message key); its peer has sent the one
message that used it and it has been received (R1) or can never be (R2, R3);
and no DH step depends on any MAC key.

**Publication.** Retired keys are published oldest first in the
`revealed_mac_keys` field (uint32 count, then 64-byte keys) of outgoing DATA
messages: at most 50 per ordinary message, at most 2000 (the decoder's limit)
per closing message. The queue holds at most 4000; past that the oldest is wiped
unpublished, which loses deniability for that one message and publishes nothing
early. A key is wiped from the queue as it is written into the field, and the
field is the only form in which retired keys leave the ratchet.

**A long file transfer received without a reply (residual).** File chunks
are data messages (§9A.6), so each chunk received retires one MAC key, and
the reference implementation's receiver sends nothing while a transfer runs
until it has checked the whole file (`RECEIVED`). With B retired keys already waiting when a transfer starts, a file of
more than 4000 − B chunks pushes the oldest out unpublished: first those of
the messages received before the transfer that the receiver had not yet
answered, then the earliest chunks'. At the reference implementation's 16 KiB
chunks, 4000 chunks is 62.5 MiB. End chat & publish keys does not cover the
messages whose keys were pushed out. Any message the receiver sends during
the transfer publishes up to 50 of the waiting keys
(`ratchet::l1_retirement::residual_past_max_retired_unanswered_the_oldest_key_is_never_published`).

**Partial close (residual).** A close with more retired keys than one
closing message may carry is split into parts, each with its own contiguous
range, oldest first. Once a part is made, the ratchet no longer holds its
keys, so a part lost on the way leaves exactly its range unpublished until
the client sends that frame again. A client SHOULD keep every part until
its server confirms it (Confirmation, below).

**Close.** End chat & publish keys, sign-out, Wipe & Exit, quit, the peer's
DISCONNECTED, an error or expiry: before any session key is destroyed the
ratchet runs `retire_all`, then encrypts closing messages (`encrypt_final`)
until the queue is empty, flagged IGNORE_UNREADABLE; when this side ends the
session the last carries the DISCONNECTED TLV. The ratchet is then closed: it
encrypts and decrypts nothing more. Without a network the closing messages are
kept in memory only (Confirmation, below) and sent when it is back; if the
client ends first they are lost, and the keys are retired and wiped all the same. A new handshake
always creates a new session: nothing of an ended one -- ratchet, instance tags
-- is reused, so the new session shares no key with the old one. Both
handshakes are signed by the same long-term identities (§10.1), so they are
linked by who ran them.

**Confirmation.** A closing message counts as published only once the
sender's own server has confirmed receiving it. A server reads a stream in
order and answers in order, so either of two answers confirms everything sent
before it:
- the server's end of stream, after ours (sign-out, Wipe & Exit);
- the answer to a XEP-0199 ping (End chat & publish keys, where the stream stays
  up).

End chat & publish keys starts the new session only after asking, whatever the
answer, and reports whether the server confirmed. A closing message not
confirmed is kept in memory and sent again until it is, or until the client
gives it up (the reference clients: 40 sends on Android and the desktop, 5 in the
terminal). A client SHOULD NOT write closing messages to disk to send them
after a restart: one on disk is a record, on the device, of whom the chat
was made deniable with. The reference clients keep them in memory only. A client MUST NOT report the keys as published before
confirmation. Confirmation is by the sender's server, not by the peer.

**Late messages.** A message from an older chain whose skipped key is still held
is not a DH ratchet step: it is decrypted on the skipped-key path (R1), which
authenticates before it consumes anything.

Implementation: `ratchet.rs` (`retire`, `retire_skipped`, `take_reveal_field`,
`retire_all`, `encrypt_final`), tests `ratchet::l1_retirement` and
`tests/test_l1_revelation_gate.py`. The rule wants expert review before any
claim of deniable messaging is made (docs/SECURITY_ISSUES.md L1).

---

## 6. Socialist Millionaire Protocol (SMP): Hybrid Post-Quantum

SMP provides out-of-band identity verification by proving both parties hold the
same shared secret, without revealing it. OTRv4+ implements a hybrid construction:
the classical four-step Schnorr ZKP over the 3072-bit MODP group runs alongside an
ML-KEM-1024 and ML-DSA-87 binding layer.

### 6.1 Group Parameters

- **Prime `p`:** the 3072-bit MODP prime from RFC 3526, Group 15 (384 bytes).
- **Order `q`:** `(p - 1) / 2` (Sophie Germain / safe-prime subgroup order).
- **Generator `g`:** `2`.

Group elements are encoded as **384-byte big-endian** fixed-width integers.

### 6.2 Wire Encoding of Group Elements

Each SMP message is a sequence of length-prefixed fields:

```
field = length (INT, 4 bytes, big-endian) || value (length bytes)
message = field_1 || field_2 || ... || field_n
```

The number of fields per message is fixed (see §6.5). The decoder reads exactly
`n` fields. Each field's length prefix is a 32-bit big-endian integer.

### 6.3 Group Element Validation

Every received group element MUST be validated before use:

```
v = big-endian integer of the field bytes
REJECT if the field is empty
REJECT if v < 2
REJECT if v > p - 2
REJECT if v^q mod p != 1          // not in the order-q subgroup
```

`p - 1` is the element of order 2, and anything that fails the last test is a
non-residue, outside the subgroup `g` generates. Every value an honest peer
sends is a power of `g`, so these tests refuse only hostile input; they close
the small-subgroup route without leaning on the proofs alone. The shares `g2a`,
`g3a`, `g2b`, `g3b` and `Pa`, `Qa`, `Pb`, `Qb`, `Ra`, `Rb` are all checked.
Reference: `Rust/src/smp.rs`, `validate_group_elem`.

A field failing validation MUST abort the SMP session and zeroize all state.

### 6.4 Secret Derivation

The SMP secret scalar is derived from the user's shared passphrase, the session
ID, and both fingerprints. This is purely classical and symmetric (it does NOT
incorporate ML-KEM material; see §6.7 for the rationale).

The inputs of a 1:1 session's SMP, exactly as the clients pass them
(`client/otrv4+.py`, `RustDAKEAdapter.generate_dake2` and `process_dake2`;
`client/otrv4plus_session_smp.py`):

- **`session_id`** = the DAKE's 8-byte `ssid` (§4.4) followed by 24 zero bytes:
  32 bytes. It is used in this form everywhere in §6: the salt, Step 2 and the
  transcript (§6.10).
- **`our_fp`, `peer_fp`** = the two 57-byte Ed448 long-term identity public
  keys from the DAKE, raw. Not a hash of them, despite the name.

Group verification (`android_bridge/group_verify.py`) runs the same SMP with
its own inputs: `session_id` = SHA3-256(`"OTRv4+/GroupSMP/v1"` || 0x00 ||
room || 0x00 || run id), and the two members' group-key fingerprints.

**Step 1 depends on the negotiated wire version** (§6.1). Wire versions `0x03`
and `0x04` stretch with Argon2id; `0x01` and `0x02` use the iterated SHAKE-256
construction. The two produce different scalars from the same passphrase, which
is why this required a version byte rather than a silent upgrade: a peer pair
that disagrees MUST abort at the version check (§6.1) and MUST NOT proceed to
report a passphrase mismatch, because the passphrase may well be correct.

#### Step 1a: Argon2id stretch (wire versions 0x03, 0x04)

```
(first, second) = (our_fp, peer_fp) if our_fp <= peer_fp
                  else (peer_fp, our_fp)              // lexicographic ordering

salt = SHA3-512( "OTRv4+SMP-ARGON2-SALT-v3" || 0x00
               || LEN(session_id) || session_id
               || LEN(first)      || first
               || LEN(second)     || second )[0..32]  // LEN = 8-byte BE length

state = Argon2id( password = raw_secret,
                  salt     = salt,
                  m        = 65536 KiB,   // 64 MiB
                  t        = 3,
                  p        = 4,
                  outlen   = 64 )         // Argon2 version 0x13
```

Where `"OTRv4+SMP-ARGON2-SALT-v3"` is the 24-byte ASCII literal followed by a
`0x00` byte.

Every field entering the salt is length-prefixed. Without this, a
`(session_id, first, second)` triple could be re-split into a different triple
with the same concatenation and derive the same salt.

The Argon2 cost parameters are part of the wire format. Both peers MUST use
identical values; differing parameters yield different scalars and SMP fails
with an ordinary "no match", indistinguishable from a wrong passphrase.
Changing any of them requires a new wire version byte.

The salt is deterministic rather than random, and MUST be. Both peers have to
arrive at the same scalar, and SMP has no message in which to carry a salt. The
salt's role in Argon2 is domain separation between derivations, not secrecy;
`session_id` is per-DAKE, so even the same two peers re-running SMP derive
under a fresh salt.

Implementations MUST NOT fall back to Step 1b if Argon2id fails. Every length
involved is fixed by the constants above, so a failure is an implementation
bug; degrading to the weaker stretch would require both peers to make the same
mistake in order to still interoperate, and would silently undo the property
this version exists to provide.

#### Step 1b: SHAKE-256 iterated KDF, 50,000 rounds (wire versions 0x01, 0x02)

```
state = SHAKE-256( "OTRv4+SMP-v2" || 0x00 || raw_secret )   // 64-byte output
for i in 0 .. 49998:                                          // KDF_ROUNDS - 1
    state = SHAKE-256( INT(i) || state )                      // INT = 4-byte BE
```
Where `"OTRv4+SMP-v2"` is the 12-byte ASCII literal followed by a `0x00` byte.

This construction is retained verbatim for interoperability with peers that
have not been updated, and implementations MUST NOT alter it while they still
speak `0x02`.

Its weakness is not the round count. Nothing user-specific enters the expensive
part: the session ID and fingerprints are mixed in afterwards by Step 2, a
single HMAC. An attacker therefore computes `state` once per candidate
passphrase and reuses it against every user and every session, after which
testing a candidate against a captured SMP transcript costs one HMAC. The
iteration count buys far less than it appears to. Wire version `0x03` addresses
this by moving the session ID and fingerprints into the Argon2id salt, and adds
memory-hardness on top.

Note that SMP transcripts permit an offline dictionary attack on the shared
passphrase by any party who completes SMP with the user. A memory-hard,
per-session-salted KDF raises the cost of that attack; it does not remove it.
Passphrases SHOULD still be chosen accordingly.

**Step 2: HMAC-SHA3-512 session binding:**
```
hmac_key = SHA3-512(session_id)
(first, second) = (our_fp, peer_fp) if our_fp <= peer_fp
                  else (peer_fp, our_fp)              // lexicographic ordering
binding = HMAC-SHA3-512(hmac_key, first || second || state)
```

The fingerprints are ordered lexicographically so both parties derive the same
secret regardless of role. Implementations MUST NOT use role-dependent ordering.

Under `0x03` the session ID and fingerprints are already bound into the salt, so
Step 2 is redundant there. It is retained for all versions so that the path from
`state` to the scalar is identical regardless of which stretch produced it.

**Step 3: reduce mod order:**
```
secret_int = big-endian-integer(binding) mod q
if secret_int == 0: secret_int = 1
secret = 384-byte big-endian encoding of secret_int
```

### 6.5 Classical SMP Messages

The classical SMP four-step protocol fields (each a length-prefixed group element
or scalar per §6.2):

**SMP1 (initiator → responder), 6 fields:**
```
g2a, c2, d2, g3a, c3, d3
```
Where `g2a = g^a2`, `g3a = g^a3`, and `(c2,d2)`, `(c3,d3)` are Schnorr ZKPs of
knowledge of `a2`, `a3` respectively.

**SMP2 (responder → initiator), 11 fields:**
```
g2b, c2b, d2b, g3b, c3b, d3b, Pb, Qb, cP, d5, d6
```
Where `g2 = g2a^b2`, `g3 = g3a^b3`, `Pb = g3^r4`, `Qb = g^r4 · g2^y` (y the
responder's secret scalar) and `(cP, d5, d6)` proves that Pb and Qb were built
from one exponent and the responder's secret (§6.6.2, version 5).

**SMP3 (initiator → responder), 8 fields (wire `0x04`):**
```
Pa, Qa, cP, d5, d6, Ra, cR, d7
```
Where `Pa = g3^r4`, `Qa = g^r4 · g2^x`, `(cP, d5, d6)` is the same proof for
Pa and Qa (§6.6.2, version 6), `Ra = (Qa/Qb)^a3`, and `(cR, d7)` proves that
the exponent of Ra is the `a3` of `g3a` (§6.6.3, version 7).

**SMP4 (responder → initiator), 3 fields:**
```
Rb, cR, d7
```
Where `Rb = (Qa/Qb)^b3` and `(cR, d7)` proves that its exponent is the `b3` of
`g3b` (§6.6.3, version 8).

Each side then compares `Pa/Pb` with `Rab` (`Ra^b3` for the responder, `Rb^a3`
for the initiator), in constant time.

**Why every proof is needed (rc.216).** Wire `0x03` sent SMP3 as five fields,
`Pa, Qa, Ra, cR, d7`, with no proof for Pa and Qa, and its proof for Ra (and
Rb) was a one-base proof of knowledge of `log_{Qa/Qb}(Ra)`. The responder's
comparison reads Pa, Qa and Ra, all chosen by the initiator, so an initiator
who did not know the secret could pick `Qa = Qb · g^t`, `Pa = Pb · g3^t` and
`Ra = (Qa/Qb)^a3 = g3a^t` for any t: then `Ra^b3 = g3^t = Pa/Pb`, and the
responder reported the run as verified. A man in the middle could make the
victim's app show the session as verified. The proof for Pa and Qa makes the
initiator commit to Qa through its own secret, and the two-base proofs bind
Ra and Rb to the exponents in `g3a` and `g3b`, as the OTRv4 specification's
SMP does.
`Rust/src/smp.rs` (`hostile_smp_tests`) carries the forged SMP3 as a test.

The ZKP for each statement uses a per-statement version byte in the challenge
hash (see §6.6).

### 6.6 Schnorr ZKP Construction

For a statement proving knowledge of exponent `x` such that `base^x = value`:

**Prove** (given random nonce `r`):
```
commitment = base^r mod p
c = SHA3-512( version_byte || commitment_bytes || base_val_bytes ) mod q
d = (r - c*x) mod q          // computed as (r + q - (c*x mod q)) mod q
output (c, d)
```

**Verify:**
```
gd = base^d mod p
gc = value^c mod p
commitment' = (gd * gc) mod p
c' = SHA3-512( version_byte || commitment'_bytes || base_val_bytes ) mod q
ACCEPT iff c' == c
```

The `version_byte` is a per-statement domain separator (1, 2, 3, 4, ... assigned
per ZKP within the protocol) preventing cross-protocol proof reuse. This form
(one base) is used for the shares `g2a`, `g3a` (versions 1, 2) and `g2b`, `g3b`
(versions 3, 4).

All `base^exp mod p` operations on secret exponents MUST be constant-time
(Montgomery-form modular exponentiation is RECOMMENDED).

### 6.6.1 Local state: SMP1 received with no secret

A responder that receives SMP1 before a shared secret has been configured
locally has three options, and the choice is observable to the initiator:

1. abort, which is what this implementation did before v10.15.0 and which is
   indistinguishable from a real failure to anyone reading the initiator's
   screen;
2. answer with an empty or default secret, which is never acceptable — it
   completes the protocol and reports a mismatch that means nothing;
3. **hold the message and ask the local user.**

Implementations SHOULD take (3), and MUST NOT take (2).

The holding state is **local**. Nothing about it appears on the wire, no
message is emitted while a message is held, and the peer observes only the
delay. This implementation names it `SECRET_REQUIRED` and permits exactly two
exits: answer the held SMP1 once a secret has been set, or discard it and send
`SMP_ABORT`. A held message MUST be answered at most once.

An implementation that holds MUST bound both what it holds and how long it
holds it: a held SMP1 is attacker-supplied, and a request that never expires
is a prompt the user may answer long after they have forgotten what it was
about.

**Holding MUST NOT change what supplies the secret.** A received message may
cause an implementation to *ask* for the passphrase; it MUST NOT cause the
next input the user provides for any other purpose to be consumed as one. See
SECURITY_INVARIANTS.md INV-06.

**Abort reasons.** `SMP_ABORT` MAY carry an optional payload naming why. This
implementation defines `NOSECRET` (nothing was configured and nobody was
asked) and `DECLINED` (the user was asked and said no). The payload is a
diagnostic that selects local wording; it is attacker-controlled text and MUST
NOT be used as a security predicate. Implementations that do not recognise a
payload MUST ignore it and treat the message as a plain abort.

### 6.6.2 Proof that P and Q share one exponent (versions 5, 6)

For `P = g3^r`, `Q = g^r · g2^x`, with fresh nonces `r5`, `r6`:
```
t1 = g3^r5,  t2 = g^r5 · g2^r6
cP = SHA3-512( version_byte || t1 || t2 || P || Q ) mod q   // each 384 bytes
d5 = (r5 - cP·r) mod q,  d6 = (r6 - cP·x) mod q
Verify:  t1' = g3^d5 · P^cP,  t2' = g^d5 · g2^d6 · Q^cP,
         ACCEPT iff cP == SHA3-512( version_byte || t1' || t2' || P || Q ) mod q
```

### 6.6.3 Proof that R carries the exponent of a g3 share (versions 7, 8)

For `R = B^x` with `B = Qa/Qb` and the sender's share `G = g^x` (`g3a` with
x = a3 for Ra, `g3b` with x = b3 for Rb), with a fresh nonce `r7`:
```
t1 = g^r7,  t2 = B^r7
c  = SHA3-512( version_byte || t1 || t2 || G || B || R ) mod q   // each 384 bytes
d  = (r7 - c·x) mod q
Verify:  t1' = g^d · G^c,  t2' = B^d · R^c,
         ACCEPT iff c == SHA3-512( version_byte || t1' || t2' || G || B || R ) mod q
```
Every challenge and response must be in `[0, q)` and at most 384 bytes (§6.6),
and every received group element passes the range and subgroup checks (§6.3)
before any proof is computed.

### 6.7 Post-Quantum Binding Layer

The hybrid PQ layer wraps the classical SMP with ML-KEM-1024 and ML-DSA-87.

**Wire version byte:** every hybrid-PQ SMP message is prefixed conceptually with
a version indicator:
- `0x01` = classical SMP only
- `0x02` = hybrid post-quantum, iterated SHAKE-256 secret derivation (§6.4 Step 1b)
- `0x03` = hybrid post-quantum, Argon2id secret derivation (§6.4 Step 1a)
- `0x04` = as `0x03`, with SMP3 carrying the proof for Pa and Qa and the proofs
  for Ra and Rb binding them to `g3a` and `g3b` (§6.5, §6.6.2, §6.6.3; rc.216)

`0x04` is the only version a build sends or accepts: `0x03`'s SMP3 could be
forged by a peer that did not know the secret (§6.5). Implementations MUST NOT
select a lower version.

`0x02` and `0x03` have **identical message layouts**; both carry the ML-KEM and
ML-DSA payloads described below, and message sizes are unchanged between them.
They differ only in §6.4 Step 1, and therefore derive different secret scalars
from the same passphrase. `0x04` derives the scalar as `0x03` does; its SMP3 has
three more fields.

A version mismatch between peers MUST abort the session, at the version check
and before any comparison of secrets. No silent downgrade to classical mode, and
no silent downgrade from `0x03` to `0x02`, is permitted.

Because `0x02` and `0x03` derive different scalars, a mismatched pair that was
allowed to continue would complete the protocol and report that the passphrases
do not match, when they may be identical. Implementations MUST therefore
distinguish the two conditions in anything shown to the user: a version mismatch
means the peers are running different builds, not that the passphrase is wrong.

**SMP1 (hybrid):** the initiator additionally generates an ML-KEM-1024 keypair and
an ML-DSA-87 keypair. The encapsulation key (1568 bytes) and the ML-DSA-87 public
key (2592 bytes) are appended to the classical SMP1 payload.

**SMP2 (hybrid):** the responder:
```
(ct, kem_ss)   = ML-KEM-1024.Encapsulate(initiator_ek)
transcript_tag = HMAC-SHA3-512(pad64(session_id), smp1_wire_bytes)   // §6.10; see below
pq_binding_key = KDF_1(0x20, domain || kem_ss || transcript_tag, 32)  // PQ_BRACE_KEY
```
generates its own ML-DSA-87 keypair, and signs the entire SMP2 wire body with
ML-DSA-87 under `pq_binding_key`. It appends `ct` (1568), its ML-DSA-87 public
key (2592), and the ML-DSA-87 signature (4627).

Every SMP signature, here and in SMP3 and SMP4, is pure ML-DSA-87 (FIPS 204)
with an **empty** FIPS 204 context, over this message:
```
signed_input = INT(32) || pq_binding_key || wire_bytes   // INT = 4-byte BE length of the key
```
`pq_binding_key` is carried in the signed message, not as the FIPS 204 `ctx`
(which would be encoded `0 || len(ctx) || ctx || M` inside the algorithm and
gives a different signature). Reference: `Rust/src/smp.rs`,
`mldsa_sign_with_context`, `mldsa_verify_with_context`.

The terms in the `pq_binding_key` derivation are defined as follows:

- **`domain`** = the 20-byte ASCII literal `"OTRv4+SMP-PQ-BIND-v1"` followed by
  a `0x00` byte: 21 bytes. This is a domain separator that distinguishes this
  key from all other `KDF_1(0x20, ...)` outputs. Its size and encoding are
  normative. (Before this revision the text said 12 bytes, `"OTRv4+SMP-PQ"`;
  no build has ever used that.)

- **`kem_ss`** = the 32-byte ML-KEM-1024 shared secret produced by
  `ML-KEM-1024.Encapsulate(initiator_ek)` above. Only the two ends of the run
  know it, but see the security argument below for what that is worth: the
  key it is encapsulated to is not authenticated.

- **`transcript_tag`** = the 64-byte SMP transcript MAC (§6.10) after SMP1 and
  nothing else: `HMAC-SHA3-512(pad64(session_id), smp1_wire_bytes)`, where
  `pad64` appends zero bytes to make 64 (`session_id` is 32 bytes, §6.4). Both
  ends use this one value, the responder at SMP2 and the initiator at SMP3, and
  `pq_binding_key` is derived once per run from it. Nothing later in the
  transcript enters any key or signature (§6.10). (Before this revision the
  text keyed the MAC with `SHA3-512(ssid)` and described a tag that moved on at
  each step; no build has done either.)

The KDF input is therefore 21 + 32 + 64 = 117 bytes.

**SMP3 / SMP4 (hybrid):** each side verifies the previous step's ML-DSA-87
signature **before** it computes with the classical fields, then signs its own
output under `pq_binding_key`. Each signature covers its own message (the
version byte and the classical fields, and in SMP2 also `ct` and the public
key) and nothing else; the run's earlier messages enter only through
`pq_binding_key`. SMP3 decapsulates to derive the same `pq_binding_key`:
```
kem_ss         = ML-KEM-1024.Decapsulate(initiator_dk, ct)
transcript_tag = HMAC-SHA3-512(pad64(session_id), smp1_wire_bytes)   // same as SMP2
pq_binding_key = KDF_1(0x20, domain || kem_ss || transcript_tag, 32)
```
The initiator MUST use the same `transcript_tag` value (over SMP1 only) at SMP3
as the responder used at SMP2, so both derive the same `pq_binding_key`.

**What the ML-DSA-87 signatures prove, and to whom.** They sign SMP steps,
never messages (§5.8). To the other end of a run they show that each step came
from whoever put the key into that run's SMP1 or SMP2, and no more: the key is
tied to no identity (see the security argument below). They are not evidence
to anyone else. Each side's ML-DSA-87 key pair is made fresh for the run and
wiped after it; no long-term ML-DSA key exists since v3. Every signed input
also carries `pq_binding_key` in front of the message, a secret only the two
ends derive. So a third party cannot even check one of
these signatures without that secret, and either end could have produced a
whole run on its own. An SMP transcript is therefore no more attributable than
the messages around it: SMP verifies the peer to you, it does not prove to
anyone else that the two of you ran it. Reference: `Rust/src/smp.rs`,
`PqBundle::generate` / `generate_responder` (keys per run),
`mldsa_sign_with_context` (the binding key in the signed input).

**Security argument.** The run's ML-KEM-1024 and ML-DSA-87 keys are made
fresh for the run and travel unsigned: the initiator's in SMP1, which nothing
signs, the responder's in SMP2, beside the signature they are used to check.
So they authenticate no one. They tie the four messages of one run to each
other and to that run's SMP1, and nothing more. Whoever can rewrite SMP
messages in flight puts its own keys into SMP1 and SMP2 and then holds both
ends' `pq_binding_key`, without breaking ML-KEM-1024 or ML-DSA-87. (Before
this revision this paragraph said that an attacker who is not an endpoint
must break the 3072-bit discrete logarithm, ML-KEM-1024 and ML-DSA-87 all
three; the last two are not needed, for the reason just given.)

What keeps an attacker who is **not an endpoint** out of SMP is the session
it runs in. SMP messages are TLVs inside data messages (§5), so reading or
changing one means breaking the session's encryption, which needs X448 and
ML-KEM-1024 both broken (§4). Inside the session, forging the equality proof
needs the 3072-bit discrete logarithm (§6.5, §6.6). Group verification runs
inside MLS application messages, and the same holds with the group's
encryption in place of the session's.

None of this holds against an attacker who **is** an endpoint: a man in the
middle who completed a handshake with each of you (anyone on the path at a
first contact, before a key is pinned; since v3, also an active quantum
adversary against a contact you know, §10.1). It runs each SMP leg with its
own fresh ML-KEM-1024 and ML-DSA-87 keys, so the binding layer constrains
nothing it does not control. Without discrete logarithms in the 3072-bit
group it still gets one online guess at the passphrase per run, and the
attempt limit applies (§6.9). With them, it recovers the secret scalar of
each run from the values it receives (Pa, Qa or Pb, Qb) and tests passphrase
guesses offline against Argon2id (§6.4 Step 1a), then passes both legs. So
against an active quantum adversary SMP is only as strong as the passphrase,
and the 3072-bit group adds nothing post-quantum.

### 6.8 Equality Test

The final comparison determines whether the secrets match. Given the classical SMP
computation yielding `Pa/Pb` and `Rab`:

```
matched = constant_time_equal( fe_bytes(pa_over_pb), fe_bytes(rab) )
```

The comparison MUST be constant-time. The result is a single boolean: match
(secrets equal, identity verified) or no-match (secrets differ). It is made
only after every proof of §6.6, §6.6.2 and §6.6.3 has verified: Pa, Qa and Ra
come from the other side, and without those proofs a match proves nothing
(§6.5).

### 6.9 Lifecycle and Rate Limiting

| Parameter | Value |
|-----------|-------|
| Maximum attempts | 3 |
| Session timeout | 2700 seconds (45 minutes) |
| Retry cooldown | 30 seconds |
| KDF rounds (Step 1b, wire `0x01`/`0x02` only; `0x04` uses Argon2id) | 50,000 |

The session timeout accommodates high-latency transports (I2P) with the large
hybrid-PQ wire overhead. On expiry or attempt-limit exhaustion, the SMP session
MUST abort and zeroize all secret state.

### 6.10 Transcript Binding

Each SMP message is fed into a running HMAC-SHA3-512 transcript keyed by the
session ID itself, not a hash of it:
```
pad64(session_id) = session_id || 0x00 * (64 - len(session_id))   // 32 + 32 zero bytes
transcript_mac    = HMAC-SHA3-512(pad64(session_id), all_wire_bytes_in_order)
```
Only one value of it is used: the tag after SMP1, as `transcript_tag` in
`pq_binding_key` (§6.7). Implementations go on feeding SMP2, SMP3 and SMP4
into it, but no later tag enters any key or signature; a compatible
implementation need not compute them. That one tag binds the run's
`pq_binding_key` to its SMP1 and to the session, so a signature from one run
or session does not verify in another. Within a run, each message is
accepted only in its own phase and has its own field count. (Before this
revision this section keyed the MAC with `SHA3-512(session_id)`; no build has
done that.) Reference: `Rust/src/smp.rs`, `SmpTranscript`.

---

## 7. Message Fragmentation

OTRv4+ messages frequently exceed the IRC line length limit and are fragmented
per OTRv4 §, using the pipe-delimited format:

```
?OTRv4|sender_tag|receiver_tag|fragment_index|fragment_total|fragment_data
```

Where:
- `sender_tag`, `receiver_tag` are 8-hex-digit instance tags.
- `fragment_index` is the 1-based index (5-digit zero-padded).
- `fragment_total` is the total count (5-digit zero-padded).
- `fragment_data` is the Base64-encoded chunk of the underlying message.

### 7.1 Reassembly Constraints

| Constraint | Value |
|------------|-------|
| Reassembly state key | (sender_nick, fragment_total) |
| Reassembly timeout | 120 seconds |
| Maximum in-flight fragments per sender | 50 |
| Maximum reassembled payload | 1 MiB |

A receiver MUST discard a fragment set exceeding the in-flight limit, and MUST
reject a reassembled payload exceeding 1 MiB, to prevent memory exhaustion.

### 7.2 Transport-Specific Fragment Sizing

| Transport | Fragment payload size | Send pacing |
|-----------|----------------------|-------------|
| TLS clearnet (IRC) | 450 bytes | Token bucket (4 tokens, 2/fragment, 1/sec refill) |
| I2P SAM (IRC) | 380 bytes | 2 fragments then 6-second pause |
| Tor (IRC) | 450 bytes | 200 ms fixed inter-fragment delay |
| XMPP (any) | fragment only above ~6 KiB | none |

Fragment sizing is a transport-layer concern and does not affect the
cryptographic payload. The IRC I2P sizing reflects the stricter line-length and
flood policies of `irc.postman.i2p`. XMPP carries multi-kilobyte stanzas directly,
so it fragments only payloads exceeding a conservative ~6 KiB threshold and applies
no send pacing; the underlying cryptographic messages (DAKE, SMP, data) are
byte-identical across all transports.

---

## 8. State Machines

### 8.1 DAKE State Machine

```
Initiator:                          Responder:
  Idle                                Idle
   │ generate_dake1()                  │ process_dake1()
   ▼                                   ▼
  SentDake1                          ReceivedDake1
   │ process_dake2()                   │ generate_dake2()
   ▼                                   ▼
  (assemble_dake3)                   SentDake2
   │ send DAKE3                        │ process_dake3()
   ▼                                   ▼
  Established                        Established
```

#### 8.1.1 A DAKE1 in any state

A DAKE1 is answered in every session state, because every state is one a real
network produces (a lost frame, a VPN switch, a peer that restarted with a new
identity). The per-peer DAKE1 rate limit applies in each case.

WHETHER A DAKE1 FROM SOMEBODY WITH NO SESSION IS ANSWERED AT ALL is the
client's choice, not the protocol's, because a DAKE2 comes from the device's
full address and tells the sender it is online (docs/SECURITY_ISSUES.md J7).
The XMPP clients answer at once only a peer they hold a session with, or one
who sees their presence already (roster "from" or "both"); anybody else gets
nothing back until the user writes to them, which starts the client's own
DAKE1. The IRC client, where who is online is public, answers everybody.
Nothing on the wire changes: the other side simply sees no DAKE2 until ours
arrives.

| Receiver's state | Action |
|------------------|--------|
| No session, or Failed/Finished | Answer with DAKE2. |
| Responder, waiting for DAKE3 | The same DAKE1 again is a duplicate and is ignored, spending no allowance. A different DAKE1 supersedes the run: its keys are zeroized and the new DAKE1 is answered. |
| Initiator, waiting for DAKE2 (glare) | Compare the two decoded DAKE1s as byte strings. If our own is greater, keep the initiator role and resend it; otherwise zeroize our run and answer theirs. Both sides compare the same two values, so exactly one yields. |
| Encrypted | Answer from a **pending** session. The live session keeps encrypting and decrypting until the new DAKE3 verifies, and only then is it replaced and its keys destroyed. SMP state starts unverified in the replacement. |

A client that receives a DATA frame for which it has no encrypted session MAY
start a DAKE (never plaintext). The reference clients do so at most once per
peer in 30 seconds (the apps) or a minute (the terminal client), and only to a
contact whose OTRv4Plus capability is confirmed (the apps) or who sees their
presence (the terminal client, J7) -- a DAKE1 is an answer too, and junk from
a stranger must not draw one.

### 8.2 SMP Phase Machine

```
Idle
 │
 ├─ generate_smp1()              → AwaitingMsg2   (initiator)
 ├─ process_smp1_generate_smp2() → AwaitingMsg3   (responder)
 │
AwaitingMsg2
 │ process_smp2_generate_smp3()  → AwaitingMsg4
AwaitingMsg3
 │ process_smp3_generate_smp4()  → Verified | Failed
AwaitingMsg4
 │ process_smp4()                → Verified | Failed

Final states: Verified; Aborted once the attempt limit is reached
Restartable:  Failed, Aborted (below the limit) → Idle via restart_after_failure()
```

Any protocol error, validation failure, ZKP verification failure, ML-DSA
verification failure, or version mismatch transitions to **Failed** or **Aborted**
and zeroizes all SMP secret state. A failed run also forgets its secret, so a
wrong passphrase cannot silently answer the next SMP1.

A new run may begin from Failed, or from Aborted (a cancel or decline), by
returning to Idle. The attempt count and the 30-second cooldown belong to the
lifecycle and survive the restart. Once the attempt limit is reached the state
machine stays Aborted for the rest of the session. An SMP1 received on a
Verified session is refused with SMP_ABORT, and an SMP_ABORT received on a
Verified session is ignored: a completed verification is not undone by a later
message.

---

## 9. Encrypted Voice

Voice is a separate protocol keyed from, and authenticated by, an established
OTR session. It has its own wire version, its own key schedule, and its own
transport. Nothing in this section changes anything in §1–§8.

### 9.1 Preconditions

A voice call MUST NOT be offered or accepted unless, in this order:

1. the transport is connected;
2. an OTR session is established (DAKE complete, §4);
3. SMP has completed and the engine's own verification predicate reports
   VERIFIED (§6).

The predicate MUST be the cryptographic state, never a UI string, a log line,
or any peer-supplied text. There is no shortcut and no downgrade: if the
predicate is false the call is refused.

### 9.2 Roles

Roles are fixed by who sent the INVITE and never change for the life of the
call. INITIATOR is the caller; RESPONDER is the callee. The initiator generates
the ephemeral ML-KEM-1024 keypair and decapsulates; the responder encapsulates.
That direction is chosen so the 1568-byte encapsulation key rides the INVITE and
the 1568-byte ciphertext rides the ACCEPT — neither side sends both.

### 9.3 Control Messages

Control messages travel **inside** the established OTR channel and are never
sent in the clear. If the OTR channel is unavailable the message is dropped, not
downgraded. Each is a text body:

```
"?OTRv4-CALL:" || VERB || ":" || field ("|" field)*
```

| Verb | Fields |
|---|---|
| `INVITE` | call_id, dest_b64, x448_pub, mlkem_ek |
| `ACCEPT` | call_id, x448_pub, mlkem_ct, confirm_responder |
| `CONFIRM` | call_id, confirm_initiator |
| `REJECT` | call_id, reason |
| `REKEY` | call_id, epoch, x448_pub, mlkem_ek |
| `REKEYACK` | call_id, epoch, x448_pub, mlkem_ct, confirm_responder |
| `REKEYCOMMIT` | call_id, epoch, confirm_initiator |
| `MEDIAPATH` | call_id, epoch, seq, destination, tag |
| `END` | call_id |

Every message carries the call_id and MUST be discarded if it does not match
the receiver's current call. Key confirmation is two-way and role-labelled: the
responder proves possession first (ACCEPT), the initiator second (CONFIRM).
Neither side starts audio before the exchange completes, so a key mismatch can
never cause a frame to be emitted under a key the peer does not hold.

### 9.4 Key Derivation

`LP(x)` is a 4-byte big-endian length prefix followed by `x`. `u64(n)` is an
8-byte big-endian integer. Every field is length-prefixed, so no two distinct
field sets serialise to the same byte string.

```
transcript = LP("OTRv4+Voice/v3")
          || LP(call_id)
          || LP(otr_binding)
          || LP(fp_low) || LP(fp_high)            # sorted — symmetric
          || LP(initiator_x448_pub)
          || LP(responder_x448_pub)
          || LP(mlkem_ek) || LP(mlkem_ct)
          || u64(epoch)

ikm  = LP(x448_shared) || LP(mlkem_shared)        # BOTH mandatory
salt = SHA-512("OTRv4+Voice/Salt/v3" || transcript)
root = HKDF-SHA512(ikm, salt, info = "OTRv4+Voice/Initial/v1" || transcript)
```

`root` is 64 bytes. The construction is a concatenation KDF: an adversary MUST
break X448 **and** ML-KEM-1024 to recover it, and it is not weakened if either
primitive is later broken. An implementation MUST NOT derive the root from
either input alone.

The fingerprints are sorted before hashing so both endpoints produce identical
bytes; the X448 publics are ordered by role rather than by local/remote for the
same reason.

`otr_binding` is the fixed 22-byte ASCII label `"OTRv4+Voice/session/v3"`, not
the session ID: a session ID is not guaranteed to be identical on both sides
everywhere a call can start, and one that differs gives two roots that do not
agree. What ties a call to its session is that every control message travels
inside it (§9.3), the two fingerprints above, and SMP (§9.1); the fresh hybrid
exchange gives the keys. (Until 2026-12-03 this section did not say what
`otr_binding` was. Reference: `_otr_material` in `client/otrv4plus_voice.py`.)

Directional media keys:

```
K_dir = HKDF-SHA512(root, salt = call_id,
                    info = "OTRv4+Voice/Media/v1" || LP(call_id)
                           || u64(epoch) || dir_byte)

dir_byte = 0x01  initiator -> responder
           0x02  responder -> initiator
```

The two directions never share a key, so both counters may start at zero.

Confirmation tags, one per role:

```
tags = HKDF-SHA512(root, salt = call_id,
                   info = "OTRv4+Voice/Confirm/v1" || LP(call_id) || u64(epoch))   // 64 bytes
confirm_initiator = tags[0..32],  confirm_responder = tags[32..64]
```

Rekey (epoch `e` to `e + 1`) chains the new root onto the old, with the
transcript of the new epoch:

```
ikm  = LP(old_root) || LP(x448_shared) || LP(mlkem_shared)
salt = SHA-512("OTRv4+Voice/Salt/v3" || transcript)
root = HKDF-SHA512(ikm, salt, info = "OTRv4+Voice/Rekey/v1" || transcript)
```

Reference: `Rust/src/voice.rs` (`derive_initial`, `derive_next`,
`confirmations`).

### 9.5 Media Frame

```
off  0  sync        u8      0xA7
off  1  version     u8      0x04
off  2  frame_type  u8      0x01 AUDIO | 0x02 PING | 0x03 PONG
off  3  epoch       u64 BE
off 11  counter     u64 BE
off 19  length      u16 BE  (sealed length; constant for the call)
off 21  ciphertext || GCM tag
```

Header length is 21 bytes. The AEAD is AES-256-GCM.

```
AAD   = "OTRv4+Voice/AAD/v3" || LP(call_id) || dir_byte || header[0..21]
nonce = u32BE(epoch mod 2^32) || u64BE(counter)
```

The nonce is **derived, not transmitted**: it costs no bytes and cannot be
tampered with independently of the header. `dir_byte` is **not** on the wire —
the receiver supplies the peer's direction locally, so a frame reflected back at
its own sender fails authentication.

Every security-relevant header field is inside the AAD. Flipping the epoch,
counter, length or frame type causes a tag failure.

A receiver MUST reject a frame whose version byte is not `0x04`. Version
mismatch MUST be reported as a version error, distinguishable from a
cryptographic failure.

**Wire geometry** is fixed for the call and MUST match on both endpoints. With
the defaults — Opus 24 kHz mono (16 kHz before rc.61; the rate is not part of
the wire format), 60 ms frames, 24 kbit/s CBR — the Opus slot is
232 bytes, the plaintext 242 bytes, the sealed body 258 bytes, and the packet
279 bytes, sent at 16.7 packets/s. The slot is derived from bitrate and frame
duration, not hand-set; peers configured differently establish a call, report it
healthy, and carry no audio.

Packet size and rate are **constant for the whole call**. Muting encodes digital
silence rather than suspending transmission. DTX and variable packet sizing MUST
NOT be enabled in the privacy profile: both make packet timing and size depend
on speech.

### 9.6 Replay, Ordering, and the Symmetric Ratchet

Each epoch runs a symmetric ratchet every 500 frames (30 s at the 60 ms
default), giving forward secrecy within an epoch:
`K' = HKDF-SHA512(K, salt = "", info = "OTRv4+Voice/Ratchet/v1")`, 32 bytes,
the old key dropped; a frame's sub-epoch is `counter / 500`. The counter does
not restart at a ratchet, so the nonce never repeats under a key. The ratchet cannot provide
post-compromise security; that comes only from a successful hybrid rekey.

A sliding replay window rejects a counter already accepted. A limited number of
sub-epochs is retained for reordering; the forward-hashing jump from a single
bad frame is bounded. A frame that fails authentication MUST NOT advance any
state.

### 9.7 Endpoint Announcement (`MEDIAPATH`)

An endpoint MAY move mid-call — an I2P SAM session can be lost while the OTR
channel survives. The new destination is announced with:

```
tag = HKDF-SHA512(root, salt = call_id,
                  info = "OTRv4+Voice/Endpoint/v1" || LP(call_id)
                         || u64(epoch) || u64(seq)
                         || LP(destination_ascii)
                         || u8(1 if from_initiator else 0))
```

32 bytes, from the **committed epoch root**. A receiver MUST, in this order:

1. reject unless the call is ACTIVE;
2. reject `seq` less than or equal to the highest already seen — this covers
   replay, control-channel reordering, and any attempt to reinstate a
   destination already moved past;
3. reject an unparseable destination;
4. verify the tag, and only then adopt the destination.

No state may move before the tag verifies, so a forged or replayed announcement
costs nothing and changes nothing. Announcements MUST be rate-limited.

**No media key derives from the destination.** The transcript in §9.4 covers the
call_id, the OTR binding, both fingerprints, the X448 and ML-KEM material and
the epoch, and nothing else. Moving the address therefore invalidates no key:
epoch, replay window, ratchet state and call identity all survive an endpoint
change, and a packet already accepted stays rejected afterwards. An
implementation MUST NOT tie an address change to a rekey.

### 9.8 Transport

Media is carried over I2P SAM v3 repliable datagrams under a transient
destination created for the call. Signalling is carried over the OTR channel on
whatever transport that session uses.

An implementation MUST NOT fall back from I2P to a less private transport for
media, silently or otherwise. Failure MUST be closed, not downgraded. Voice over
Tor is not specified: there is no Tor UDP transport here, and carrying media
over TCP is out of scope.

The transport class carrying a call MUST NOT change while the call is running.
An implementation MAY move the media endpoint within a class when the change is
authenticated by §9.7; it MUST NOT change class, in either direction, including
to a more private one. A class change requires ending the call.

Binding the transport class into the key derivation of §9.4 — so that two peers
who disagree about the class cannot derive the same media key — is specified in
`TRANSPORT_POLICY.md` §5 and is NOT part of this version of the wire format. It
requires a voice wire-version bump.

### 9.9 What This Protocol Claims

Claimed:

* Confidentiality and integrity of media against a classical adversary,
  contingent on X448.
* Confidentiality against a store-now-decrypt-later quantum adversary,
  contingent on ML-KEM-1024. Both are required; neither alone suffices.
* Forward secrecy within a call from the symmetric ratchet, and across rekeys
  from the ephemeral hybrid exchange.
* Post-compromise recovery at each successful hybrid rekey.
* Authentication of the media endpoint address against forgery, replay and
  rollback.

Not claimed:

* **Real-time authentication is only as post-quantum as the DAKE.** The
  ephemeral voice keys are authenticated by the surrounding OTR channel. A
  quantum adversary able to forge that authentication *live* could MITM a call
  in progress; recorded calls remain protected by ML-KEM-1024.
* **Metadata is reduced, not eliminated.** Constant-rate shaping removes
  speech-dependent size and timing. Call start, end, duration, loss, congestion
  and tunnel behaviour remain observable, and the signalling server still sees
  that two identities exchanged encrypted stanzas.
* Anything about latency. See §9.5 for the shape of the traffic, not its speed.

---

## 9A. Encrypted File Transfer (XMPP only)

Optional. An implementation may omit it entirely; a peer that does not
implement it simply never sends an offer.

### 9A.1 Scope

File transfer is defined for the XMPP transport only. It is not defined for
IRC, and an implementation MUST NOT carry it there.

### 9A.2 Transfer key establishment

The transfer key is derived from the session, not from a new key agreement.
The extra symmetric key is derived from the DAKE mixed secret, which includes
the DAKE's ML-KEM-1024 shared secret (§4.4), so it is already post-quantum
protected and already authenticated by the DAKE. (It does not depend on the
ratchet's brace key, which §5.2 notes is not folded into any key today.) An implementation MUST NOT perform a second KEM exchange for a file
transfer.

Let `esk` be the 32-byte extra symmetric key from §4.4 (KDF usage `0x1F`), and
`tid` a 16-byte transfer identifier chosen at random by the sender.

```
FT_DOMAIN   = "OTRv4Plus_FileTransfer_v2" || 0x00
FT_VERSION  = 0x01

wrap_key = KDF_1(0x22, FT_DOMAIN || FT_VERSION || LEN(esk) || esk
                                 || LEN(tid) || tid, 32)
```

`LEN(x)` is a 4-byte big-endian length prefix.

`esk` is fixed for the lifetime of the session. A transfer therefore survives
the ratchet advancing, which it MUST: a file in flight cannot depend on a key
state that moves underneath it.

### 9A.3 FileKey and envelope

```
FileKey  = 32 random bytes, fresh per transfer, never reused
envelope = nonce || AES-256-GCM(wrap_key, nonce, FileKey, aad_env)
aad_env  = FT_DOMAIN || FT_VERSION || "envelope" || LEN(tid) || tid
```

`nonce` is 12 random bytes. The envelope is 60 bytes: 12 || 32 || 16.

The plaintext FileKey MUST NOT appear in the offer, in any log, or across any
scripting boundary.

### 9A.4 Chunk format

The file is split into chunks of at most 65536 plaintext bytes. Chunk `i`
(zero-based) is sealed as:

```
nonce_i = 0x00000000 || UINT64BE(i)
aad_i   = FT_DOMAIN || FT_VERSION || LEN(tid) || tid
                    || UINT64BE(i) || final_i
sealed_i = AES-256-GCM(FileKey, nonce_i, plaintext_i, aad_i)
```

`final_i` is `0x01` for the last chunk and `0x00` otherwise.

A zero-length file is one chunk carrying the final flag, whose sealed form is
the 16-byte tag alone.

Because the FileKey is fresh per transfer and the nonce is a function of the
index, a (key, nonce) pair cannot repeat. An implementation MUST NOT seal two
chunks at the same index.

The index and the final flag are authenticated, so a chunk cannot be
reordered, duplicated at another index, replayed into another transfer, or
presented as the last chunk to truncate the file.

### 9A.5 Offer

The offer travels inside the OTR channel and carries: protocol version,
format version, `tid`, filename, plaintext size, encrypted size, chunk count,
SHA-256 of the concatenated ciphertext, SHA-256 of the plaintext, and the
envelope.

Only the envelope is self-authenticating. Every other field is a claim by the
sender and MUST be verified against what actually arrives.

### 9A.6 Transport

Two kinds of file-transfer message are distinguished:

* **Control** — offer, accept, decline, done, cancel, received. Small,
  ordered, and MUST be authenticated.
* **Bulk** — sealed chunks (`DATA`), encrypted and authenticated under §9A.4
  before they are sent.

Both MUST travel inside the OTR channel, each as the body of a double-ratchet
data message (`?OTRv4-FILE:`, §5.7), and over no other path. The server
cannot tell a file from chat, and a chunk is authenticated twice: by the
ratchet as part of the session and by §9A.4 as part of its file. Each chunk
received retires one MAC key (§5.8), which is why a long transfer received
without a reply has a residual there.

An implementation MUST NOT make the chunk format, the transfer-key
derivation, the hashes or the receiver obligations depend on how the chunks
are framed. The chunk size is a parameter, bounded above by 65536 (the
reference implementation uses 16384); changing it changes the number of
chunks and nothing else about the file.

### 9A.7 Receiver obligations

A receiver MUST NOT place a file until all of the following hold:

1. every chunk authenticated under §9A.4;
2. the final chunk authenticated as final;
3. the number of chunks received equals the offered count;
4. SHA-256 of the received ciphertext equals the offered value;
5. SHA-256 of the decrypted plaintext equals the offered value;
6. the size on disk equals the offered plaintext size.

On any failure the receiver MUST delete its temporary output and MUST NOT
present a partial file as a completed transfer.

The filename is untrusted. A receiver MUST construct the output path from a
locally fixed directory and a sanitised basename, so that no value in the
offer can select a directory.

---

## 10. Security Requirements for Implementations

An implementation claiming conformance MUST:

1. Hold all private key material (Ed448 seed, X448 private keys, ML-KEM
   decapsulation keys, ML-DSA signing keys, SMP exponents, derived chain/root/brace
   keys) in memory that is zeroized on drop. Private key bytes MUST NOT be exposed
   across an FFI or scripting boundary.

2. Use a cryptographically secure RNG seeded from the operating system entropy
   source for all key generation, all SMP blinding scalars, and all ZKP nonces.

3. Perform all secret-dependent modular exponentiation in constant time.

4. Compare all secrets, MACs, and equality-test values using constant-time
   comparison.

5. Validate every received group element per §6.3 before use.

6. Verify the Ed448 ring signature in DAKE3 (§4.5), in the ring order
   (initiator, responder). It is the only signature in the handshake
   (protocol v3, §4.3). There is no ML-DSA-87 check: v2's long-term ML-DSA-87
   key and signature are gone, and a v2 handshake message that carries them
   is refused by its length before anything in it is used (DAKE1 §4.1,
   DAKE2 §4.2, DAKE3 §4.3).

7. Reject any SMP version mismatch without downgrade.

8. Enforce the fragment reassembly limits in §7.1.

9. Encrypt each data message under its single-use message key with AES-256-GCM,
   bind the 64-byte ratchet header as associated data, transmit the fresh per-message
   nonce, and return a single generic error on any decryption failure (§5.4).

10. Enforce the skipped-key bounds (`MAX_SKIP`, `MAX_MESSAGE_KEYS`) and reject
    replayed `(dh_pub, msg_num)` pairs (§5.5).

11. In a secure group (MLS+: MLS, RFC 9420, on the private ciphersuite
    `0xF0A1`, `MLS_256_X448MLKEM1024_AES256GCM_SHA384_ED448MLDSA87`. The
    code point's name keeps a historical `SHA384` token; the suite hashes
    and HKDFs with **SHA-512**. Its signature scheme `0xFEA1` is the
    Ed448 + ML-DSA-87 composite: both halves must verify. F4: publication
    of retired leaf signing keys):
    - delete each epoch's secrets when a commit moves the group past it, and
      keep no past epoch (OpenMLS: `max_past_epochs(0)`, set explicitly in
      every group configuration), so that no message of a closed epoch is
      accepted;
    - publish a retired signing key only after every other current member
      has shown, by a message from it that verified in the epoch the key was
      retired in or a later one, that it has processed the rotation. A member
      that joined at or after that epoch needs to show nothing. Each member
      sends such a message (an acknowledgement) after processing a commit
      that rotated another member's key.

    Reason: a member still in the old epoch accepts a message signed with the
    old key and encrypted under that epoch's secrets, which every member
    holds. Publishing first would hand any member a key to impersonate the
    publisher to that lagging member.

### 10.1 Known Limitations (Non-Normative)

- The SMP Schnorr ZKP scalar arithmetic (the `d = r - c*x` computation) uses
  variable-time big-integer arithmetic in the reference implementation. The
  exponentiation is constant-time but the surrounding scalar multiply is not. A
  fully constant-time ZKP is future work.
- Authentication is NOT post-quantum (since v3, §4.3): the ring signature,
  the profile signatures and the prekeys are Ed448 and X448. An active
  adversary who can break them during a handshake can impersonate a party;
  one who records a handshake and breaks X448 later still faces ML-KEM-1024
  in the key derivation (§4.4). v2's long-term ML-DSA-87 signatures gave
  post-quantum authentication but made a transcript prove that the two
  identities took part in a handshake; v3 removes them, so neither the
  handshake nor any message (§5: authenticated only by symmetric keys both
  parties hold) is proof to a third party. Post-quantum authentication that
  stays deniable is KEM-based implicit authentication (long-term KEM keys
  instead of signatures, as studied for the Signal handshake by Hashimoto et
  al. and Brendel et al.); adopting it is a protocol change that needs
  expert review.
- What a server sees is not deniable by any protocol: it relays the messages
  and knows which accounts exchanged them, when, and how much.
- ClientProfile signatures are Ed448 only, not hybrid.
- Group chats are NOT deniable: every MLS message carries its sender's
  Ed448 + ML-DSA-87 signature. Since rc.214 the apps offer no key release for
  groups (the "Publish Group Keys" action is gone); the automatic F4
  publication below still runs and is not offered as deniability.
- Group content (F4): publishing a retired group signing key makes what
  it signed forgeable by the members who received the publication, from
  then on. A copy captured and verified before the publication stays
  attributable. Requirement 11 relies on every member's client deleting
  past epochs; an honest member cannot verify that another member's client
  did, and a modified client may keep them. That client can forge only
  toward members still in the old epoch, and requirement 11 waits until
  there are none.

---

## 11. Test Vectors

Conforming implementations SHOULD validate against:

- **RFC 8032** Ed448 test vectors (signature correctness).
- **RFC 7748** X448 test vectors (DH correctness).
- **FIPS 203** ML-KEM-1024 known-answer tests.
- **FIPS 204** ML-DSA-87 known-answer tests.
- **RFC 3526** Group 15 prime (the SMP prime MUST equal this value exactly).

The reference implementation includes a build-time assertion that the
`crypto-bigint` and `num-bigint` representations of the SMP prime are byte-for-byte
identical, and known-answer tests for the constant-time modular exponentiation
against a reference `modpow`.

---

## Appendix A: SMP Prime (RFC 3526 Group 15)

The 3072-bit MODP prime `p`, hexadecimal, big-endian:

```
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AAAC42D AD33170D 04507A33 A85521AB DF1CBA64
ECFB8504 58DBEF0A 8AEA7157 5D060C7D B3970F85 A6E1E4C7
ABF5AE8C DB0933D7 1E8C94E0 4A25619D CEE3D226 1AD2EE6B
F12FFA06 D98A0864 D8760273 3EC86A64 521F2B18 177B200C
BBE11757 7A615D6C 770988C0 BAD946E2 08E24FA0 74E5AB31
43DB5BFC E0FD108E 4B82D120 A93AD2CA FFFFFFFF FFFFFFFF
```

Order `q = (p - 1) / 2`. Generator `g = 2`.

---

*End of specification. This document describes OTRv4+ v10.34.12 as implemented. It is
a research prototype specification and has not undergone formal cryptographic
review.*
