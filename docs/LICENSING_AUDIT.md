# Licensing audit

Pre-Phase-3 mandatory investigation (decision 4). Records the licence position of
the whole dependency graph so the commercial-distribution question can be
decided on evidence.

**This is an engineering audit, not legal advice.** Where a licence text clearly
supports a conclusion it is stated; where it does not, the question is flagged
for qualified legal review rather than answered. Nothing was removed or
relicensed during this task.

**Method.** Rust licences from `cargo license --avoid-build-deps` over the full
resolved graph in `Cargo.lock` (134 packages **as that graph stood when this
section was written**; see "Counting the dependencies" below for what the
various figures in this document count and what they are today). Python licences
from the PyPI JSON API (`license_expression` field). Android licences from the
published project terms. The repository licence from the `LICENSE` file itself.

### Counting the dependencies

Four different numbers for "how many Rust dependencies" appear across this
document, the README and `NOTICE`, and they are not interchangeable. They count
different things, and the graph has also changed over time. Stated once, here:

| Figure | What it counts | How to reproduce |
|---|---|---|
| **104** | **Shipped crates** — reachable from `otrv4_core` through *normal* dependency edges only, so build-script helpers and dev/test-only crates are excluded. This is what is compiled into the artifact, and therefore exactly the set `NOTICE` §1 must attribute. | `tools/generate_notice.py` → `shipped_packages()` |
| **133** | Third-party crates in the **full resolved graph**, including build and dev dependencies. Larger than 104 because a `cc` or a `criterion` is resolved but not shipped. | `cargo metadata --all-features`, minus `otrv4_core` |
| **134** | The same full resolved graph **including `otrv4_core` itself**. This is the raw package count, and the figure the Method paragraph above quotes. | `grep -c '^name = ' Rust/Cargo.lock` |
| **117** | **Shipped crates today** (2026-09-28), with the `mls` feature linked: the same definition as 104, measured by `tools/generate_notice.py` over `SHIPPED_FEATURES` for both shipped targets. This is the figure NOTICE §1 states, and a test pins the heading to the generator. | `tools/generate_notice.py` |
| **333** | Raw `Cargo.lock` entries today. Much larger than the shipped set because `Cargo.lock` is feature-independent: openmls's optional reference providers (hpke-rs, libcrux, the RustCrypto provider) are locked though no shipped build enables them. | `grep -c '^name = ' Rust/Cargo.lock` |
| **137** | The third-party full-graph count **at v10.17.0**, when the dual-licence decision was taken. The graph has since lost four packages, so the equivalent figure today is 133. | `git show 080a60d:Rust/Cargo.lock \| grep -c '^name = '` → 138, minus `otrv4_core` |

The number that matters for attribution is the **shipped** count -- **104**
before MLS, **117** since the `mls` feature was linked: those are the crates
whose notices must travel with a binary. The number that mattered for the licensing
decision is the full-graph one, because a copyleft build dependency would still
have been a problem to think about — and, as §2–§5 record, there were none in
either set.

`NOTICE` states 104 and regenerates it from the graph, so it cannot drift.
Prose figures can, which is why the README points at `NOTICE` rather than
restating a count of its own.

---

## 0. Decision, taken at v10.17.0

This audit ended by saying the licensing question could not be settled from the
repository and was the author's to decide. It has now been decided.

**OTRv4+ is dual-licensed: AGPL-3.0 for everyone, plus a commercial licence for
anyone who cannot or will not comply with it.** Option 3 of the three set out
in §1 below.

| | |
|---|---|
| Default licence | AGPL-3.0-only ([LICENSE](../LICENSE)) |
| Commercial terms | [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md) |
| Contributions | [CLA.md](../CLA.md) — dual grant, sign-off per commit |
| Paid work | [CONTRACTOR-IP.md](../CONTRACTOR-IP.md) — assignment, not licence |
| SPDX in `Cargo.toml` / `pyproject.toml` | `AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial` |

**What the audit's own finding made possible.** §2-§5 establish that no
dependency imposes copyleft — 137 Rust packages at the time (133 today, of
which 104 actually ship; see "Counting the dependencies" below), the Python
layer, Chaquopy (MIT since 12.0.1) and i2pd (BSD-3-Clause) are all permissive. The only
copyleft in play was the project's own. That is precisely the condition under
which dual licensing works: a sole copyright holder with an all-permissive
dependency graph can grant both halves. Had one AGPL or GPL dependency been in
the tree, the commercial half would have been unsellable and this decision
could not have been taken.

**Why AGPL rather than GPL.** The GPL's source obligation attaches to
distribution. An operator can run a modified version as a hosted service and
distribute nothing, so the obligation never triggers — for a messaging client
with a server side, that is the loophole that matters. AGPL §13 closes it.

**Why not a non-commercial licence.** A licence forbidding all commercial use
(PolyForm Noncommercial, BUSL) would match the plain intent more literally, and
was considered and rejected: it would make the project source-available rather
than open source, and F-Droid — where this project's Termux/I2P audience
actually installs software — does not distribute non-open-source apps. For a
security tool, being genuinely auditable and genuinely redistributable is worth
more than closing the "comply with the AGPL instead of paying" route.

**What this does NOT do.** It does not withdraw anything. Releases up to and
including v10.16.2 went out under GPL-3.0 from a public repository, and every
person who received them keeps those rights permanently, including the right to
fork from those commits. Relicensing applies going forward only.

### Re-measured at v10.17.2, and the NOTICE built from it

The figures in §2 below came from `cargo license` over the whole resolved
graph. That number answers "what is in the lockfile", which is the right
question for *this* audit and the wrong one for attribution — a build-script
helper or a test framework is in the lockfile and is not in the artifact, and
attributing it pads the file that a reviewer actually has to read.

So the graph was walked again, from the root, following **normal dependency
edges only**:

| | |
|---|---|
| Packages in the resolved graph | **137** |
| Packages actually compiled into `otrv4_core` | **109** |
| Build- and dev-only, not shipped | 28 |

Licences of the 109 that ship, as **offered** and as **taken** — because a
disjunction (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`) is a choice, and a
choice not recorded anywhere has not really been made:

| Offered | Count | Taken |
|---|---|---|
| `MIT OR Apache-2.0` (either order, incl. the old `/` form) | 85 | MIT |
| `MIT` | 10 | MIT |
| `BSD-3-Clause` | 4 | BSD-3-Clause |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 3 | MIT |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 | MIT |
| `MIT OR Apache-2.0 OR BSD-1-Clause` | 1 | MIT |
| `Unlicense OR MIT` | 1 | MIT |
| **`MIT OR Apache-2.0 OR LGPL-2.1-or-later`** (`r-efi`) | 1 | **MIT** |
| `Apache-2.0 WITH LLVM-exception` (`target-lexicon`) | 1 | Apache-2.0 + exception |
| `(MIT OR Apache-2.0) AND Unicode-3.0` (`unicode-ident`) | 1 | MIT **and** Unicode-3.0 |

**Taken totals: 104 MIT, 4 BSD-3-Clause, 1 Apache-2.0 (with the LLVM
exception), 1 Unicode-3.0.** The `r-efi` LGPL option that §2 flagged is
declined explicitly and in writing, which is what that note asked for.
`unicode-ident`'s conjunction is not a choice: both halves apply and both are
reproduced.

**[NOTICE](../NOTICE) now exists**, generated by
[`tools/generate_notice.py`](../tools/generate_notice.py) from that same walk. It
carries every shipped crate with its version, its offered and taken licence,
its source and its copyright holders — read from each crate's own licence
files, falling back to the manifest's `authors` only where a crate ships none,
and saying which it did. The full text of every licence actually taken is
reproduced, and only those: printing the LGPL text for a crate taken under MIT
would imply an obligation not accepted, and would suggest a copyleft
dependency that is not there.

Two defects in the generator's first run, both caught before it was
committed and both worth recording because they are the failure modes of any
attribution tool: it matched `(c) You must retain, in the Source form...` out
of the Apache-2.0 body and attributed that sentence to every crate shipping
that licence — attribution naming the wrong holder is worse than none — and it
split `(MIT OR Apache-2.0) AND Unicode-3.0` on `OR` first, producing `(MIT` as
an identifier. Both are pinned by tests.

### MLS, HPKE and MPL-2.0 (2026-09-28)

Linking `otrv4-mls` (OpenMLS 0.9, MIT) brought the question of HPKE. The
obvious crate, `hpke-rs`, is **MPL-2.0**: file-level copyleft, which in a
product that is also sold under a commercial licence would have meant
publishing any modified MPL files and carrying their notices -- manageable,
but an obligation the project had until then avoided entirely.

What was done instead, and what is true now:

* `Rust/mls/src/hpke.rs` implements the one HPKE mode MLS uses (RFC 9180
  base mode, single-shot seal/open and export) on the primitives the core
  already ships. It is written from the RFC; it is cross-checked against
  `hpke-rs` byte for byte by `Rust/mls/tests/hpke_cross.rs`.
* `hpke-rs` and `hpke-rs-crypto` are **dev-dependencies of `otrv4-mls`
  only**. `cargo tree -e normal --features pyo3/extension-module,android-opus,mls`
  for both shipped targets (`aarch64-linux-android`,
  `x86_64-unknown-linux-gnu`) contains no `hpke-rs` and **no MPL, GPL, LGPL
  or EPL crate at all**; every third-party crate is MIT, Apache-2.0, BSD,
  Unlicense or Unicode-3.0, alone or as an OR choice. They appear in
  `Cargo.lock` because the lockfile is feature-independent.
* `Rust/mls/src/storage.rs` is ported from `openmls_memory_storage` 0.6.0
  (MIT) and attributed as derived code in NOTICE §1.

**For legal review, not settled here:** whether a test that links an MPL-2.0
crate and compares outputs creates any obligation for the tested file. On the
MPL's terms it should not -- nothing of `hpke-rs` is copied into
`hpke.rs` or distributed -- but that is the one place MPL code touches the
build, so it is recorded.

### Still open

* ~~**Attribution/NOTICE file.**~~ Done at v10.17.2 — see above.
* ~~**NOTICE delivery: the APK must render it on a licences screen.**~~ Done
  2026-09-14. `:app:syncNoticeAsset` copies `NOTICE` into the APK's assets and
  fails the build if it is missing or empty; `ui/AboutScreen.kt` renders it,
  reachable from both the connection screen and the contact list. The same
  screen carries the AGPL §5(d) Appropriate Legal Notices — copyright line,
  warranty disclaimer, which licence applies, and where the source is.
  i2pd and the OpenSSL and Boost linked into it are bundled since
  2026-10-10 and attributed in `NOTICE` §4; see §5 below.
* ~~**No copyleft guard on the Android dependency graph.**~~ Done 2026-09-14.
  `:app:checkRuntimeDependencyLicences` resolves the debug and release runtime
  classpaths, reads each module's POM (following `<parent>` where licences are
  inherited), and fails on any module with no permissive option — or on any
  module whose licence it cannot determine. Test-only dependencies are outside
  the runtime classpaths and are not checked, which is why JUnit's EPL is not
  a finding. It is wired into `check` and runs in the `configure` CI job.
* **Copyrightability of AI-generated code.** The README states the codebase is
  AI-generated under the author's direction. Several jurisdictions require
  human authorship for copyright to subsist. This does not affect the AGPL side
  in any way that matters, but the commercial side presumes there is an
  exclusive right to sell. See [CONTRACTOR-IP.md](../CONTRACTOR-IP.md) §"The
  awkward one". **Qualified advice before taking money, not before posting a
  job.**
* **App-store terms versus AGPL §6.** Unchanged from §1 below, and the reason
  the commercial licence exists: a store build that cannot satisfy the AGPL
  takes the commercial route instead.
* **Documentation licence — DECIDED (2026-09-24).** The author chose
  CC BY-SA 4.0 for the project's documentation and specifications, so that
  independent implementations can quote the protocol freely. Scope is in
  `LICENSING.md` and, per path, `REUSE.toml`: documents and README
  screenshots are CC BY-SA 4.0 (code in them also under the software licence);
  source code keeps the software licence; legal instruments, licence texts,
  third-party material and the icon are outside both. Earlier revisions
  remain available under the software licence. The CLA's relicensing grant
  covers contributed documents.
* **Icon provenance — ESTABLISHED (2026-09-24); placeholder.** The author
  stated that `icon.png` was generated by them with Grok (xAI) on their
  personal free-tier account. That closes the provenance blocker: the source
  is known and it is not third-party artwork. It does not give the project a
  copyright it can license — AI-generated imagery may not be protected at all,
  and use of the output is governed by the xAI terms the author accepted — so
  no licence is asserted in it (`REUSE.toml`: `LicenseRef-OTRv4Plus-NoLicense`).
  It is a **placeholder for development and the author's own testing**, and
  must be replaced with artwork the project can license **before any public or
  store release**. `ASSETS.md` holds the record and hashes; a test keeps it
  current.

---

## 1. The finding that governed the decision (pre-v10.17.0 — historical)

> **Superseded by §0. Read that first.**
>
> Everything in this section describes the position **before v10.17.0**, when
> the project was licensed GPL-3.0 and the licensing question was still open.
> The GPL-3.0 statements below — in the prose, in the evidence table, and in
> the three options at the end — are a record of what was true at the time and
> of the reasoning that led to the decision. They are **not** a description of
> the project's current licence.
>
> **The project is now dual-licensed: AGPL-3.0-only, or
> `LicenseRef-OTRv4Plus-Commercial`.** `LICENSE`, `Rust/Cargo.toml` and
> `Rust/pyproject.toml` all declare that, and `LICENSE-COMMERCIAL.md` sets out
> the commercial terms. Option 3 below is the one that was taken.
>
> This section is kept rather than rewritten because it is the working. A
> decision with its reasoning deleted is indistinguishable from a decision
> taken at random, and the copyleft-dependency finding in §2–§5 is what made
> the commercial half possible at all.

**[Historical, pre-v10.17.0.] The project is GPL-3.0, and that is the binding
constraint — not any dependency.**

| Evidence **as it stood before v10.17.0** | Value at that time |
|---|---|
| `LICENSE` (repository root) | GNU General Public License v3, full 674-line text |
| `Rust/Cargo.toml` | `license = "GPL-3.0"` |
| `cargo license` classification of the crate itself | `GPL-3.0 (1): otrv4_core` |

*(All three now read AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial. See §0.)*

Every third-party dependency examined is permissive. **No dependency imposes
copyleft on this project.** The copyleft in play is the project's own, chosen by
its author.

That reverses the concern carried since the Phase 1 report, which flagged
"GPL-3.0 core versus commercial distribution" as a risk from the outside. The
risk is from the inside.

### What GPL-3.0 does and does not mean here

Stated only where the licence text is clear:

- **GPL-3.0 does not prohibit commercial distribution.** It is not a
  non-commercial licence. Selling GPL software is permitted; §4 explicitly
  allows charging a fee.
- **GPL-3.0 does require corresponding source.** Anyone who receives the binary
  is entitled to the complete corresponding source of the whole work, under
  GPL-3.0, including the Kotlin application layer if that layer forms a single
  combined work with the GPL core. That is the substantive commercial question.
- **GPL-3.0 §6 imposes Installation Information** ("anti-tivoisation")
  requirements for "User Products", which a consumer phone app plausibly is.
- **App-store distribution is a known area of friction.** The specific issue is
  whether store terms impose usage restrictions the GPL forbids adding. This has
  been contested for the Apple App Store; Google Play's terms differ. **This
  needs qualified legal advice** — it turns on the interaction of store terms
  with GPL §6 and §10, not on anything in this repository.

**Options, stated without recommending one** — this is the author's decision and
partly a legal one:

1. **Ship under GPL-3.0.** Publish complete corresponding source, including the
   Android layer. Compatible with the project's existing posture and with the
   "reviewers welcome" stance in the README. Resolve the app-store question with
   counsel.
2. **Relicense.** Possible only if the author holds or can obtain rights to all
   contributions. `README.md` states the project is single-author, which makes
   this more tractable than usual, but that must be verified, and any outside
   contribution needs its contributor's agreement.
3. **Dual-license.** The author, as copyright holder, may offer the same code
   under both GPL-3.0 and a commercial licence. This is the conventional route
   for a proprietary app over an own-copyleft core.

**None of these can be settled by this audit.** Option 2 and 3 depend on
copyright ownership facts not verifiable from the repository; option 1 depends on
store terms. **Qualified legal advice is recommended before Phase 3 concludes**,
because the answer changes what the Android layer may be.

---

## 2. Rust dependency graph

> **As first measured, before v10.17.0** (like §1, §6 and §7). The graph was
> re-measured at v10.17.2 (§0), and [NOTICE](../NOTICE) is the current list. Since
> the tables below, `x448` and the PQClean-based `pqcrypto-*` crates were replaced
> (2026-11) by `ed448-goldilocks-plus`'s own X448 and RustCrypto's `ml-kem` /
> `ml-dsa`, under the same kinds of licence (BSD-3-Clause; Apache-2.0 OR MIT), and
> the project's own licence is AGPL-3.0-only OR commercial (§0), not GPL-3.0.

134 resolved packages. Full classification:

| Licence | Count | Copyleft? | Compatible with proprietary distribution? |
|---|---|---|---|
| Apache-2.0 OR MIT | 97 | No | Yes |
| MIT | 10 | No | Yes |
| Apache-2.0 OR Apache-2.0 WITH LLVM-exception OR MIT | 5 | No | Yes |
| BSD-3-Clause | 4 | No | Yes |
| Apache-2.0 OR BSD-2-Clause OR MIT | 2 | No | Yes |
| (Apache-2.0 OR MIT) AND Unicode-3.0 | 1 | No | Yes |
| Apache-2.0 OR BSD-1-Clause OR MIT | 1 | No | Yes |
| **Apache-2.0 OR LGPL-2.1-or-later OR MIT** | 1 | Optional | Yes — see note |
| Apache-2.0 WITH LLVM-exception | 1 | No | Yes |
| MIT OR Unlicense | 1 | No | Yes |
| **GPL-3.0** | 1 | **Yes** | **This project itself** |

### The security-critical dependencies specifically

| Component | Version | Licence | Relationship | Obligations |
|---|---|---|---|---|
| `ed448-goldilocks-plus` | 0.16 | BSD-3-Clause | direct, static | attribution |
| `ed448-goldilocks` | (transitive) | BSD-3-Clause | transitive, static | attribution |
| `x448` | 0.6 | BSD-3-Clause | direct, static | attribution |
| `subtle` | 2.5 | BSD-3-Clause | direct, static | attribution |
| `aes-gcm` | 0.10 | Apache-2.0 OR MIT | direct, static | attribution |
| `sha3` | 0.10 | Apache-2.0 OR MIT | direct, static | attribution |
| `pqcrypto-mlkem` | 0.1.1 | Apache-2.0 OR MIT | direct, static | attribution |
| `pqcrypto-mldsa` | 0.1.2 | Apache-2.0 OR MIT | direct, static | attribution |
| `pqcrypto-traits` | 0.3 | Apache-2.0 OR MIT | direct, static | attribution |
| `crypto-bigint` | 0.5 | Apache-2.0 OR MIT | direct, static | attribution |
| `zeroize` | 1.8 | Apache-2.0 OR MIT | direct, static | attribution |
| `pyo3` | 0.24 | Apache-2.0 OR MIT | direct, static | attribution |

**Note on `r-efi`** (`Apache-2.0 OR LGPL-2.1-or-later OR MIT`): a disjunctive
licence — the recipient chooses. Selecting Apache-2.0 or MIT avoids LGPL
entirely. It is a UEFI support crate reached transitively through the
`getrandom`/`wasi` chain and is not compiled into an Android target. **No action
needed**, but the selected licence should be recorded in the attribution file.

**Note on `unicode-ident`** (`(Apache-2.0 OR MIT) AND Unicode-3.0`): conjunctive
— the Unicode-3.0 terms apply in addition. Unicode-3.0 is permissive and
attribution-only. **No action needed**, include its notice.

**Every Rust dependency is statically linked into `otrv4_core`**, which matters
for attribution (all notices must be reproduced) but not for copyleft, since none
of them is copyleft.

---

## 3. Python dependencies

| Component | Version | Licence | Direct/transitive | Relationship | Compatible? |
|---|---|---|---|---|---|
| `PySocks` | 1.7.1 | BSD-3-Clause | direct, required | bundled in APK | Yes |
| `slixmpp` | 1.17.0 | MIT | direct, required | bundled in APK | Yes |
| `pyasn1` | 0.6.5 | BSD-2-Clause | transitive (slixmpp) | bundled in APK | Yes |
| `pyasn1-modules` | 0.4.2 | BSD-2-Clause | transitive (slixmpp) | bundled in APK | Yes |
| CPython | 3.12 (Chaquopy 3.12.12-0) | PSF-2.0 | bundled by Chaquopy | bundled in APK | Yes |
| OpenSSL | 3.x (Chaquopy's CPython) | Apache-2.0 | bundled by Chaquopy | bundled in APK | Yes |
| SQLite | 3.x (Chaquopy's CPython) | public domain | bundled by Chaquopy | bundled in APK | Yes |

Not in the APK: `aiodns`/`pycares` (excluded by design, see the pip block),
and, since 0.7.0, `argon2-cffi` with `argon2-cffi-bindings`, `cffi`,
`pycparser` and `chaquopy-libffi` (the at-rest KDF moved into the Rust core).
All versions are pinned in `android/app/build.gradle.kts`, and each bundled
package's own licence text is reproduced in `NOTICE` from `third_party/python/`.

Licences read from the PyPI `license_expression` metadata field, not inferred.

**The full transitive Python graph is now enumerated**: `.github/scripts/verify_python_closure.py` resolves the pinned roots with dependencies on and fails CI unless every resolved package is either installed or excluded with a reason.

**CPython's PSF-2.0 licence** is permissive and permits redistribution in a
proprietary product, with attribution. Chaquopy bundles the interpreter, so the
PSF licence notice must appear in the app's attribution screen.

---

## 4. Android / JVM dependencies

| Component | Version | Licence | Relationship | Compatible? |
|---|---|---|---|---|
| Chaquopy Gradle plugin + runtime | 16.0.0 | **MIT** | bundled (plugin + runtime in APK) | **Yes** |
| Android Gradle Plugin | 8.7.3 | Apache-2.0 | build tool, not shipped | Yes |
| Kotlin stdlib / compiler | 2.4.21 | Apache-2.0 | stdlib bundled | Yes |
| AndroidX Core KTX | 1.15.0 | Apache-2.0 | bundled | Yes |
| AndroidX Lifecycle | 2.8.7 | Apache-2.0 | bundled | Yes |
| AndroidX Activity Compose | 1.9.3 | Apache-2.0 | bundled | Yes |
| Jetpack Compose (BOM) | 2025.02.00 | Apache-2.0 | bundled | Yes |
| Compose Material 3 | via BOM | Apache-2.0 | bundled | Yes |
| Navigation Compose | 2.8.9 | Apache-2.0 | bundled | Yes |
| kotlinx-coroutines | 1.8.1 / 1.9.0 | Apache-2.0 | bundled / test | Yes |
| JUnit 4 | 4.13.2 | **EPL-1.0** | **test only, not shipped** | Yes |
| Hamcrest Core | 1.3 | BSD-3-Clause | test only | Yes |
| AndroidX Test / Espresso | 1.2.1 / 3.6.1 | Apache-2.0 | test only | Yes |

**Chaquopy correction.** Earlier phase reports flagged Chaquopy as requiring a
commercial licence. **That is out of date.** Chaquopy became open source under
the **MIT licence**, and all licence restrictions were removed as of version
12.0.1; older closed-source versions displayed a licence warning and ran for only
five minutes at a time. This project targets 16.0.0, so **no Chaquopy licence
purchase is required**, and the earlier "budget for it" note is withdrawn.

**JUnit's EPL-1.0 is weak copyleft**, but it is a test-only dependency and is not
in the shipped artifact, so its reciprocity obligations are not triggered by
distribution of the app. Keep it out of `implementation` configurations.

---

## 5. Bundled i2pd (decision 3)

| Component | Version | Licence | Relationship | Compatible? |
|---|---|---|---|---|
| i2pd | 3.0.0.1 | **BSD-3-Clause** | separate executable in the APK (`lib/<abi>/libi2pd.so`), run as a child process | Yes |
| OpenSSL | 3.5.9 | **Apache-2.0** | statically linked into i2pd | Yes |
| Boost (filesystem, program_options, atomic, headers) | 1.88.0 | **BSL-1.0** | statically linked into i2pd | Yes |
| zlib | Android's own | — | system library, not bundled | — |

Bundled since 2026-10-10, built in CI from source by
`.github/scripts/build-i2pd-android.sh`, each source checked against a pinned
commit. The OpenSSL question this section used to leave open is settled:
the build links OpenSSL **3.x**, which is Apache-2.0, not the 1.x
OpenSSL/SSLeay licence. All three are permissive and attribution-only, so
**the router does not constrain the project's licensing** in either
direction. Their notices and full licence texts (`third_party/licences/BSL-1.0.txt`
is new) are in `NOTICE` §4, which the APK carries and the licences screen shows.

i2pd runs as its own process and talks to the app only over the SAM socket on
loopback; it is not linked into any of this project's code.

---|---|---|---|
| i2pd | **BSD 3-Clause** | to be bundled as a native library | Yes |

Verified from the upstream repository. i2pd exposes `libi2pd_wrapper` for
embedding. BSD-3 imposes attribution only and no copyleft, so **i2pd does not
constrain the project's licensing** in either direction.

**Not yet verified**: i2pd's own dependency graph as built for Android —
typically Boost (Boost Software License, permissive) and OpenSSL (Apache-2.0 for
3.x; **OpenSSL 1.x used the OpenSSL/SSLeay licence, which has a known
advertising-clause incompatibility with GPL-2.0**). Since this project is
GPL-3.0 and OpenSSL 3.x is Apache-2.0, the classic conflict is unlikely to
apply — but **the actual OpenSSL version i2pd links on Android must be confirmed
before bundling**, and if it turns out to be 1.x, this needs legal review.

That check is a Phase 3 task, gated behind building `libi2pd` for arm64-v8a.

---

## 6. Attribution obligations (pre-v10.17.2 -- historical)

*Superseded.* Written before NOTICE existed; kept for the reasoning. What
happened: `tools/generate_notice.py` generates NOTICE from the shipped graph
(v10.17.2), the APK carries it as an asset and renders it with the AGPL §5(d)
notices (2026-09-14), and the Android runtime classpath has a copyleft gate.
The crate figure below is the one of its time; today's is in "Counting the
dependencies". The licence it calls "the project's" (GPL-3.0) is the one
replaced at v10.17.0 by AGPL-3.0-only OR the commercial licence (§0).


Regardless of the licensing route chosen, the shipped app must reproduce notices
for every bundled component. Concretely:

- **104 shipped Rust crates** (the §count table's authoritative figure; the
  full resolved graph is 133 third-party packages, `Cargo.lock` lists 134
  including `otrv4_core`) — Apache-2.0 requires the NOTICE file where one
  exists; MIT and BSD require the copyright notice and permission text.
- **CPython** — PSF-2.0 notice.
- **AndroidX / Compose / Kotlin** — Apache-2.0 notices.
- **Chaquopy** — MIT notice.
- **slixmpp, PySocks, pyasn1, pyasn1-modules** — MIT / BSD notices, full texts.
- **OpenSSL, SQLite** (inside Chaquopy's CPython) — Apache-2.0 / public-domain notices.
- **i2pd**, if bundled — BSD-3 notice.

**Recommended mechanism**: generate the attribution set from
`cargo license --json` plus the Gradle `licenses` plugin at build time, so it
cannot drift from what actually ships. A hand-maintained list will go stale.

This is **not yet implemented**; it belongs with the release build (Phase 12) but
the generator should be wired earlier so the list is never wrong.

---

## 7. Summary (pre-v10.17.0 -- historical)

*Superseded by §0.* The table answers the questions as they stood when the
project was GPL-3.0; the licence decision it calls "the actual blocker" was
taken at v10.17.0.


| Question | Answer |
|---|---|
| Does any dependency impose copyleft on this project? | **No.** Every third-party component is permissive. |
| Is Chaquopy a commercial-licence blocker? | **No** — MIT since 12.0.1. Earlier flag withdrawn. |
| Does i2pd constrain licensing? | **No** — BSD-3. Its own OpenSSL version still needs confirming. |
| Can the app be distributed commercially? | **Not answerable here.** GPL-3.0 permits commercial distribution but requires corresponding source, and the app-store interaction needs legal advice. |
| What is the actual blocker? | **The project's own GPL-3.0 licence**, and the author's decision about it. |

### Recommended for qualified legal advice

1. Whether the Kotlin/Compose application layer forms a single combined work with
   the GPL-3.0 core, and therefore must be released under GPL-3.0.
2. Whether GPL-3.0 §6 Installation Information obligations apply to a consumer
   Android app distributed through a store.
3. Whether Google Play's distribution terms are compatible with GPL-3.0 §6/§10.
4. If relicensing or dual-licensing is contemplated: whether the author holds all
   necessary rights, given that the README describes the codebase as AI-generated
   and single-author.

### Verified here, no action needed

- No copyleft dependency in the Rust, Python, or Android graphs.
- Disjunctive licences (`r-efi`) can be satisfied by selecting a permissive option.
- JUnit's EPL-1.0 is test-scope only and not distributed.
