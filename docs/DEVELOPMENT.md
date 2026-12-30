# DEVELOPMENT.md

Build environment, architecture, and test plan for OTRv4+ as of v10.31.0.

There are no C extensions to compile and no prebuilt binaries in the repository.
Everything is built from source with `cargo`. (Earlier versions used three C
extensions; they were retired at v10.7.4–v10.7.5 and are mentioned below only
for historical context.)

Chat and voice are both Rust-core-only: the Python `cryptography` library was
removed from chat at v10.7, and voice's AES-256-GCM, HKDF-SHA512 key schedule
and X448 moved into the core at v10.13.2. Nothing needs `pip install
cryptography`. See [SECURITY.md](../SECURITY.md) caveat 11.

---

## Architecture overview

OTRv4+ has two layers:

1. **Rust core (`otrv4_core`)** — a PyO3 native module (`libotrv4_core.so`,
   installed into the project `.venv`). All cryptography lives here.
   Private key material is held in Rust-owned `SecretBytes` / `SecretVec` with
   `ZeroizeOnDrop` and is never exposed to Python as `bytes`.

2. **Python orchestration (`client/`)** — the engine, `otrv4+.py` (OTR
   sessions, the DAKE and SMP adapters over the Rust core, trust storage),
   the modules split out of it (below), and the two terminal clients built
   on it: `otrv4plus_irc.py` (IRC; `python otrv4+.py` starts it) and
   `otrv4plus_xmpp.py` with the `otrv4plus_xmpp_*.py` modules its class is
   mixed from. None of it holds private key material; every crypto operation
   is delegated to the Rust core.

   `otrv4+.py` re-exports every name it used to define, so
   `otrv4+.I2PSAMConnection` and the like still work. A test that patches
   one of these patches the module that owns it (`otr._i2p`, `otr._panels`),
   and terminal state is changed on `otrv4plus_tty.TTY`, never through the
   old module-level names.

   | Module | What it holds |
   |---|---|
   | `otrv4plus_states.py` | Session and DAKE states, UI constants, colours |
   | `otrv4plus_tlv.py` | The TLV record |
   | `otrv4plus_wire.py` | The data message on the wire, instance tags, TLV handlers |
   | `otrv4plus_session_smp.py`, `otrv4plus_manager_dake.py` | The SMP and DAKE mixins of the session and its manager |
   | `otrv4plus_i2p.py` | I2P short names and the SAM v3.1 client |
   | `otrv4plus_tty.py` | The raw-mode terminal: input line, prompt, scrollback; its state is one object, `TTY`, and the hooks a client registers on it |
   | `otrv4plus_panels.py` | The full-screen UI: tabs, panels, pager, the debug panel |
   | `otrv4plus_sanitise.py` | The one filter for untrusted text before it reaches a terminal |
   | `otrv4plus_irc_fragment.py` | The IRC fragment format (`?OTRv4|...`) |
   | `otrv4plus_config.py`, `otrv4plus_logging.py`, `otrv4plus_debug.py` | Settings, the log and protocol trace, the debug switches (`FLAGS`) |

   The XMPP client's class, `OTRv4PlusXMPP` in `otrv4plus_xmpp.py`, keeps
   the session itself: starting OTR, sending, and receiving (`_on_message`,
   `_handle_otr_in_async`). The rest comes from one mixin per module:

   | Module | What it holds |
   |---|---|
   | `otrv4plus_xmpp_commands.py` | What a typed line does: `dispatch_line`, its command families, `/help` |
   | `otrv4plus_xmpp_contacts.py` | The roster, `/people`, blocking, `/ping`, `/status` |
   | `otrv4plus_xmpp_presence.py` | Presence, delivery receipts, contact requests, bounces |
   | `otrv4plus_xmpp_trust.py` | Fingerprints pinned on first use, and SMP |
   | `otrv4plus_xmpp_connection.py` | The stream: keepalive, sign-in failures, reconnecting |
   | `otrv4plus_xmpp_files.py`, `otrv4plus_xmpp_trade.py` | File transfer and voice notes; tips and courier trades |
   | `otrv4plus_xmpp_admin.py`, `otrv4plus_xmpp_tui.py` | `/admin`; the inline terminal UI |
   | `otrv4plus_termsync.py` | Carbons, history, blocking, replies and reactions |

   A mixin module does not import the client. What it needs from it (the
   engine, the SMP tag) is handed over by `bind_engine()`, which
   `otrv4plus_xmpp.py` calls once those exist.

The Rust core (`Rust/src`) is about 18,000 lines, including tests, across:

| File | Responsibility |
|---|---|
| `dake.rs` | Three-message DAKE handshake state machine |
| `ratchet.rs` | Double ratchet (X448 DH + ML-KEM-1024 brace rotation) |
| `smp.rs` | Hybrid PQC Socialist Millionaire Protocol |
| `smp_vault.rs` | SMP secret storage (`ZeroizeOnDrop`) |
| `ring_sig.rs` | Ed448 Schnorr ring signature (deniable auth) |
| `mlkem.rs` | ML-KEM-1024 (FIPS 203) via the pure-Rust `ml-kem` |
| `mldsa.rs` | ML-DSA-87 (FIPS 204) via the pure-Rust `ml-dsa` (hedged signing) |
| `aead.rs` | AES-256-GCM via `aes-gcm` |
| `kdf.rs` | SHAKE-256 KDF, HMAC-SHA3-512, fingerprints |
| `key_handles.rs` | Opaque Ed448 / X448 key handles |
| `secure_mem.rs` | `SecretBytes` / `SecretVec`, constant-time compare |
| `os_random.rs` | The only source of secret randomness: the OS CSPRNG |
| `header.rs`, `error.rs`, `aead.rs` | Wire headers, error types |
| `test_vectors.rs` | RFC 8032 / 7748 / FIPS KAT build-time gates |

For the byte-level protocol definition, see [SPEC.md](SPEC.md).

---

## Development history (phases)

The project moved through several architectural phases. The short version:

- **Phase 1 — pure Python + OpenSSL (months 1–4).** Earliest working versions
  used the Python `cryptography` library (OpenSSL-backed) for all EC operations.
  Chosen because OpenSSL is heavily audited.
- **Phase 2 — Python + C extensions (months 5–12, retired by v10.7.5).**
  Performance and side-channel concerns forced secret-dependent arithmetic into
  three C extensions (`otr4_crypto_ext`, `otr4_ed448_ct`, `otr4_mldsa_ext`).
  All three have since been replaced by pure-Rust equivalents and deleted;
  documented here for history only.
- **Phase 5.3 — migration to a Rust core via PyO3.** The driving requirement was
  memory safety: `ZeroizeOnDrop` on secret key material cannot be reliably
  achieved from Python. Each primitive was moved into Rust and live-tested in
  isolation before the next. The `cryptography` library was removed at v10.7;
  the last C extension at v10.7.4.
- **Phase 5.4 (v10.7.6).** SMP modular exponentiation made constant-time via
  `crypto-bigint` `DynResidue` (Montgomery form).
- **v10.9.0.** SMP made hybrid post-quantum (ML-KEM-1024 + ML-DSA-87 wrapping the
  classical Schnorr ZKP).

---

## Build

### Python version requirement

**Python 3.12 or newer is required.** This is not a preference:

```
otrv4+.py:4268  raise ValueError(f"Key component empty or too long: {s !r }")
                SyntaxError on 3.11 -- f-string: expecting '}'
```

The codebase uses a `{expr !r }` spacing style that is only legal under PEP 701
(Python 3.12+). On 3.11 or earlier `otrv4+.py` does not parse at all, so the
failure appears as a SyntaxError during import rather than as a clear version
error. `Rust/pyproject.toml` declares `requires-python = ">=3.12"` for this
reason, and `android_bridge/bootstrap.py` checks it before attempting the
import so the Android host fails with an explanatory message instead.

The Rust extension is built `abi3-py39` and would technically load on 3.9; the
constraint comes from the Python application layer, not the wheel.

### Prerequisites

On Termux (Android), as the README says (CI runs that line on a clean
Termux: `.github/workflows/terminal.yml`):

```bash
pkg install python rust openssl clang git cmake
```

`cmake` because there is no Android wheel of pycares, slixmpp's DNS library:
pip builds it, and its build needs CMake.

On Debian/Ubuntu, the README's line, also run by CI on a clean Ubuntu. It has
a C compiler (`build-essential`: rustc links through it) and Python's
development files (`python3-dev`: the Rust tests link `libpython3.X.so`), and
takes Rust from rustup, since the distribution's is older than the core needs:

```bash
sudo apt install git python3 python3-venv python3-dev build-essential curl libopus0 pulseaudio-utils
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
```

Rust 1.91 or newer is required (`rust-version` in `Rust/Cargo.toml`; openmls
0.9 needs it). On Termux, check with `rustc --version` and `pkg upgrade rust`
if needed.

### Rust core

`bash Rust/build.sh` is the build: it compiles the core with maturin into the
project's `.venv`, runs the Rust tests and Clippy, and ends with `BUILD OK`
(TECHNICAL, "build.sh in detail"). The old `cargo build` and
`cp ../otrv4_core.so` recipe is gone: such a copy at the repository root
shadows the module in `.venv`, and build.sh removes it. The test build the
Python suite needs is below.

The post-quantum primitives are the pure-Rust `ml-kem` / `ml-dsa` crates,
which have no platform-specific code of their own; the SHA-3 under them (the
`keccak` crate) uses the ARMv8 SHA-3 instructions on a CPU that reports them
(docs/SECURITY_ISSUES.md D1). (The former `pqcrypto-mlkem` /
`pqcrypto-mldsa` C bindings needed `--no-default-features` on Termux/aarch64
to dodge a `SIGILL` from their AVX2/NEON paths; that concern is gone.)

---

## Test plan

```bash
cd Rust
cargo test --release              # the core; build.sh runs this too
(cd mls && cargo test --release)  # the MLS group crate
# The pass count for each release is recorded in CHANGELOG.md; a
# figure pinned here rots every time a test is added, and a stale one
# reads as a failure. What matters is: 0 failed.
```

Expected: **0 failures.** The suite includes:

- RFC 8032 Ed448 known-answer vectors (`test_vectors.rs`)
- RFC 7748 X448 known-answer vector (`key_handles.rs`) — ratchet desync guard
- FIPS 203 ML-KEM-1024 byte-size + roundtrip + wrong-key rejection (`mlkem.rs`)
- SMP prime byte-equality (`crypto-bigint` vs `num-bigint` representations)
- Constant-time `mod_exp` small KAT + full-width cross-check against a reference
- Hybrid PQC SMP: classical roundtrip, hybrid roundtrip, mismatched secrets in
  both modes, version-mismatch rejection, ML-DSA-87 context sign/verify, wrong-
  context rejection, ML-KEM-1024 encaps/decaps roundtrip, `pq_binding_key`
  determinism
- Argon2id SMP derivation (wire `0x03`, v10.13.0): that the salt binds the
  session ID and both fingerprints, that it is role-independent, that salt
  field boundaries cannot collide, that Argon2id and the legacy SHAKE stretch
  derive different scalars, that a mixed `0x02`/`0x03` pair aborts with an
  actionable error, and a frozen vector for the `0x02` stretch cross-checked
  against an independent Python implementation

Python suite — run from the repository root, not from `tests/`, or the root-level
voice and audio suites are silently skipped. The suite needs the TEST build of
the core, which adds the raw-key entry points that known-answer and fixed-key
tests use (Cargo feature `raw-key-test-api`, never in a release artifact):

```bash
cd Rust && OTRV4PLUS_ALLOW_RAW_KEY_TEST_API=1 cargo build --release \
    --features extension-module,raw-key-test-api
cp target/release/libotrv4_core.so ../otrv4_core.so && cd ..
python3.12 -m pytest -q
# The variable is needed to BUILD the test core, not to run the suite: the
# core says what it was built with (otrv4_core.TEST_FEATURES) and the
# release guard stands down for a test build on a developer's machine. In a
# CI pipeline a test build must be declared with the same variable, or the
# guard fails; tests/README.md has the table.
# Rebuild without the feature before running the client for real.
# As above: CHANGELOG.md records the count per release (3360 passed,
# 44 skipped, 1 xfailed at v10.30.0). Skips are environment-gated,
# never failures.
```

The skips are environment-gated (no audio device, no Termux:API, no live SAM
bridge), not failures. Every suite lives under `tests/`; the four voice and
MAC suites that used to sit at the top level (and that CI therefore never
ran) moved there in October 2026.

### The real-server tests

`tests/test_real_prosody.py` signs the client the apps build in to a real
Prosody, and runs `prosody/install-server-limits.sh` against one. It needs
`prosody`, `prosodyctl` and `openssl` on PATH (`sudo apt-get install
prosody`), and `ss` (iproute2) for the install-script test; without them it
skips, and says which is missing. Nothing is installed or changed outside a
temporary directory, and the server listens on a loopback port.

- CI sets `OTRV4PLUS_REQUIRE_REAL_SERVER=1`, which turns a missing server
  from a skip into a failure.
- To run against another Prosody than the one on PATH (one built from
  source, say), name the pair: `OTRV4PLUS_PROSODY=/path/bin/prosody
  OTRV4PLUS_PROSODYCTL=/path/bin/prosodyctl`. Run with `-s` to see which
  version a run was against.
- If a Prosody of your own is running on the machine, the install-script
  test stands down: it would be reading that server's sockets.

### A module must not end the process when imported

`otrv4plus_xmpp.py` is a program you run *and* a module the tests, the Android
bridge and the packaging tooling import. When the OTR engine or slixmpp was
missing it used to call `sys.exit(1)` at module level. `SystemExit` derives
from `BaseException`, not `Exception`, so nothing that handles import failures
handles it — importing the module on a host without the Rust core terminated
the interpreter that imported it. Under pytest that was an `INTERNALERROR`
during collection, and the whole suite stopped, not just the tests needing the
core.

Both guards now go through `_fatal_dependency`, which branches on `__name__`:

- **Run as a program** — the same advice on stderr, the same exit status 1.
- **Imported** — raises, so the importer decides.

Two exception classes, and the difference matters: `DependencyMissing` (a
`ModuleNotFoundError`) when the dependency is simply not installed, so
`pytest.importorskip` skips with nothing passed at the call site; and
`DependencyUnavailable` (a plain `ImportError`) when it is installed and
raising — a broken core, an interpreter older than 3.12, a half-built `.so`.

**How far that distinction carries depends on the pytest in front of it.**
Since 9.1 `importorskip` skips on `ModuleNotFoundError` alone, so a broken core
reaches the run as an error. Older pytest — including the one in Termux —
skips on *any* `ImportError`, and there a broken core makes every module that
needs it skip: a large skip count and no failures, which reads as success. No
exception class can change that, so the property is enforced separately, by a
test that imports the engine directly and fails when it is present and
raising. Do not make that test go through `importorskip`.

`tests/test_import_does_not_exit.py` covers both guards, that check, and a scan
of every project module for the same pattern. One file is allow-listed there —
`weechat_otrv4plus.py`, which nothing imports and nothing can.

Its subprocess tests drive the program path through
`runpy.run_path(..., run_name="__main__")` with an import blocker, not by
launching the file and hoping the host lacks the engine. A test that depends on
the host's state measures the host.

### Warnings are findings, not noise

The suite carries **no warning filters**, and none may be added. A warning that
is filtered is a warning nobody reads, and two of the ones this project has
actually hit were pointing at real defects in the tests that raised them. Where
a warning is genuinely somebody else's, the workaround is written down at the
place it is applied and guarded by a test that fails when it stops being
needed — so it can be deleted rather than inherited.

Two are worth knowing about, because both will look mysterious if met cold:

**`PytestUnraisableExceptionWarning` from `XMLStream.__del__`.** Many tests
exercise a single `OTRv4PlusXMPP` method without an event loop or a socket, so
they build the object with `__new__` and skip slixmpp's constructor. That
constructor is also what assigns `_run_out_filters`, which the inherited
`__del__` reads — so the object raised `AttributeError` when the garbage
collector reached it. Nothing failed (an exception in `__del__` cannot
propagate), and the warning was attributed to whichever test happened to be
running at collection time rather than the one that built the object; on one
run it was blamed on `test_final_boss.py`, which does not import the XMPP
module at all. **This was a test-double defect, not a lifecycle bug**:
production reaches `XMLStream.__init__` through `ClientXMPP` and has the
attribute from its first line. Every such double now goes through
`tests/xmpp_double.py`; `tests/test_xmpp_double.py` checks both that the
workaround works and that slixmpp still needs it.

**`HypothesisDeprecationWarning` for `assume` outside a property-based test.**
Two mutation tests in `tests/test_attacks.py` called `assume()` on a
deterministic value. There was no generated example to discard, and the
failure mode was backwards: an empty ciphertext should make a mutation test
fail loudly, not skip quietly. They are plain `assert`s now. Genuine
property-based `assume()` calls inside `@given` — `tests/test_property.py` has
six — are correct and stay.

Python syntax gate:

```bash
python3 -c "import ast; ast.parse(open('otrv4+.py').read()); print('AST OK')"
```

### Live testing

Unit tests do not catch protocol-level desynchronisation between two peers.
**Every release is live-tested between two concurrent sessions** (typically two
Termux instances, or one Termux + one desktop) over both TLS clearnet and I2P
SAM before commit. Several real bugs — including the v10.9.0 KEM-key-mixing
false-negative — were only discoverable this way.

For voice this is not optional. Every voice defect fixed in v10.12.0 was found
in a live call and none of them could have been: a rekey that wedged on one lost
message, a keepalive declaring a working stream dead, a media path that died
while every counter stayed healthy, and a PyO3 thread-affinity crash that needed
two concurrent DAKEs to reproduce. A green suite says the pieces are correct; it
does not say the call works.

New production invariants are mutation-tested rather than trusted to a passing
count: write the test, remove or invert the production behaviour, confirm the
test fails, restore, confirm it passes. The v10.12.0 session-hold work records
seven such mutations in its changelog entry.

Run with debug logging:

```bash
PYTHONMALLOC=malloc python otrv4+.py --debug                    # I2P default
PYTHONMALLOC=malloc python otrv4+.py -s irc.libera.chat --debug # clearnet TLS
```

`PYTHONMALLOC=malloc` is recommended so freed Python buffers are less likely to
retain sensitive data in the small-object arenas.

---

## Dependency notes

- `ml-kem` 0.3 (FIPS 203), `ml-dsa` 0.1 (FIPS 204) — pure-Rust RustCrypto,
  `#![forbid(unsafe_code)]`, hedged ML-DSA signing. NIST ACVP vectors pinned
  against them in `Rust/audit`.
- `crypto-bigint` 0.7 — constant-time modular exponentiation for SMP
  (`FixedMontyForm`). A direct dependency since v10.7.6; 0.5 until 2026-10-25
  (RUSTSEC-2026-0387). Whether its constant-time guarantee covers the release
  build's overflow checks is docs/SECURITY_ISSUES.md D2.
- `num-bigint` — still used for public-value ZKP arithmetic and random sampling
  (no secret-dependent timing in those paths). See the known limitation in
  [SECURITY.md](../SECURITY.md) regarding the ZKP scalar response.
- `ed448-goldilocks-plus` 0.18 — pure-Rust Ed448 and its RFC 7748 X448 (`kex`).
- `aes-gcm` 0.11, `sha3` 0.12, `zeroize`, `subtle` — AEAD, hashing, wiping,
  constant-time comparison.

- `pyo3` 0.30 — the Python/Rust boundary itself. See the upgrade procedure
  below; this one does not get bumped casually.

`cargo audit` checks both shipped lockfiles (`Rust/Cargo.lock`,
`Rust/mls/Cargo.lock`) against the RustSec database in CI
(`.github/workflows/rust-audit.yml`: on every manifest or lockfile change and
weekly). Run it locally with `cargo install cargo-audit`.

The Python packages get the same check: `.github/workflows/python-audit.yml`
runs pip-audit against the advisories PyPI publishes, on the APK's lock
(`android/app/python-lock.txt`, by hash) and every version the Qubes fetcher
pins, on every change to a pin and weekly (docs/SECURITY_ISSUES.md C4). The
places that pin a Python package (that lock, `qubes/packaging/fetch-sources.sh`
and its two locks, `Rust/build.sh`, `android.yml` and `python.yml`) name the
same version, held by `tests/test_python_pins_agree.py`, maturin included: a
version moves in all of them at once, and is at least two weeks old unless a
newer one fixes an advisory.

The Gradle builds verify every dependency they download against a committed
checksum list: `desktop/gradle/verification-metadata.xml` for the desktop and
`android/gradle/verification-metadata.xml` for the APK (strict, added by
`.github/scripts/gradle.sh`; docs/SECURITY_ISSUES.md C2). So a Gradle
dependency upgrade, Dependabot's included, has to refresh the list, in two
pushes (C7). First the version change with a committed
`gradle/verification-metadata.refresh` (in `android/`, `desktop/` or both;
its text says what is being upgraded): each Gradle job then ADDS the
checksums of what it downloads to the committed list instead of verifying,
Android's `checksums` job prints the merged file in its log, and the desktop
job prints its own. That run is never published (android.yml's release job
refuses a refresh, an uncommitted list and an unpinned Gradle). Review the
new entries, then push the lists with the markers removed: that run is
verified, and its APK is the one published, under the rc bump. The writing
runs can miss an imported BOM's `.pom` that strict verification then reads
(three in round 5; `groovy-bom` 4.0.29, for lint's tool classpath, in D6):
the verified run names it and publishes nothing, and its SHA-256 is added by
hand. An entry added by hand must be checked against the checksum its
repository publishes, and say so in its `origin`.

Gradle itself is pinned too: `android/gradle/wrapper/gradle-wrapper.properties`
carries the distribution's `distributionSha256Sum`, the value Gradle publishes
beside the release, and `.github/workflows/gradle-wrapper.yml` fails unless
the two agree (C6). Moving to another Gradle means changing both lines in one
commit, the checksum copied from that workflow's output or from Gradle's
published `.sha256`, never computed from a download alone: dispatch
`gradle-wrapper.yml` with `candidate` set to the new version and it prints
the published value, so the push that moves Gradle already pins it.

### Upgrading PyO3

PyO3 is the boundary between the Python client and the Rust cryptographic core,
so an upgrade can change object ownership, conversions, lifetimes or exception
behaviour without changing a line of our code. **A dependency upgrade is not
complete until the whole boundary has been rebuilt and re-tested. Never resolve
an advisory by changing only `Cargo.lock`.**

The order, and none of it is optional:

```bash
# 1. audit — what is actually resolved, not what the manifest asks for
grep -A2 'name = "pyo3"' Rust/Cargo.lock

# 2. bump the manifest, then the lock
#    (edit Rust/Cargo.toml, then:)
cd Rust && cargo update -p pyo3

# 3. read the whole dependency diff.  New crates?  Downgrades forced by
#    resolution?  Check the new MSRV against `rust-version` in Cargo.toml,
#    and that the abi3-pyXX feature you rely on still exists.
git diff Rust/Cargo.lock

# 4. build and test the Rust side
cargo check --all-targets && cargo clippy --all-targets && cargo test

# 5. rebuild the artifact Python actually loads — the source tree passing
#    proves nothing about the .so
cargo build --release --features extension-module
cp target/release/libotrv4_core.so ../otrv4_core.so

# 6. regenerate NOTICE: the attribution list is derived from the graph
python3 tools/generate_notice.py > NOTICE

# 7. the boundary tests, then everything else
python3.12 -m pytest tests/test_pyo3_boundary.py tests/test_dependency_advisories.py -q
python3.12 -m pytest tests/ -q
```

If the advisory turns out not to apply, **document why** in `SECURITY.md` rather
than ignoring it — see the GHSA-36hh-v3qg-5jq4 entry for the shape: which
versions, whether the vulnerable path was reachable and on what evidence, the
exact dependency change, and whether the API needed compatibility changes.

### IRC buffer management

Two rules for anything touching `ChatPanel` or the panel manager:

1. **Nothing accumulates without a ceiling.** `ChatPanel.MAX_HISTORY` bounds
   retained messages; a new buffer needs its own bound or it becomes the next
   unbounded one.
2. **Every connection boundary purges.** `_purge_scrollback()` is the single
   place this happens — disconnect, reconnect, `/quit`, process exit. Add a new
   way for the client to lose its connection and you must add the call;
   `tests/test_irc_history_privacy.py` asserts the existing three call sites so
   they cannot be edited away, but it cannot know about a fourth.

Be accurate about zeroization in comments and docs. A Python `str` cannot be
wiped — it is immutable and may be interned — so "zeroized" is the wrong word
for a chat buffer and `tests/security_invariants.py` records INV-24 as
`PARTIAL` for exactly that reason. Anything that genuinely must be destroyed
belongs in Rust behind `zeroize()`, not in a panel.

---

## Native APK

The Android app is in `android/`: a Compose UI, with the Python engine and
`android_bridge/` embedded by Chaquopy, and the Rust core built as a Python
extension for arm64-v8a and x86_64. `.github/workflows/android.yml` builds,
tests and publishes it: one APK on the Releases page, numbered as
[VERSIONING.md](VERSIONING.md) describes. How it is put together:
[ANDROID_ARCHITECTURE_AUDIT.md](ANDROID_ARCHITECTURE_AUDIT.md) and the other
`docs/ANDROID_*.md`.
