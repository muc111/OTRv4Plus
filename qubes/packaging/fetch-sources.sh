#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
#
# STEP 1 of the Qubes build: fetch everything the offline build needs.
#
# Runs in a DISPOSABLE qube that has network (netvm = sys-firewall or
# sys-whonix). It never runs in the build template. Its output is one
# directory, checked here and checked AGAIN in the build qube, handed over
# with qvm-copy:
#
#   bundle/
#     OTRv4Plus/            the repository at the tag you verified
#     wheels/               Python wheels, each matching lock-cp313.sha256
#     cargo-vendor/         every Rust crate in Rust/Cargo.lock, vendored
#     rust/                 the official Rust toolchain tarball + signature
#
#   qubes/packaging/fetch-sources.sh --tag android-v0.7.0-experimental.rc.63
#   qvm-copy bundle            # -> otr-build: ~/QubesIncoming/<this-dvm>/
#
# Trust anchors, all checked here and none fetched blind:
#   * the git tag: compare `git rev-parse <tag>^{commit}` with the commit
#     published in the release notes, out of band
#   * Python wheels: SHA-256 pinned in lock-cp313.sha256 (in the repo)
#   * crates: SHA-256 in Rust/Cargo.lock, which cargo vendor checks
#   * Rust toolchain: the Rust project's release signing key
#     (85AB96E6FA1BE5FE), fingerprint compared by hand the first time
set -euo pipefail

TAG=""
REPO_URL="https://github.com/muc111/OTRv4Plus.git"
RUST_VERSION="1.91.0"
OUT="$PWD/bundle"
while [ $# -gt 0 ]; do
    case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        --repo) REPO_URL="$2"; shift 2 ;;
        --rust) RUST_VERSION="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ -n "$TAG" ] || { echo "--tag is required (a release tag you have checked)" >&2; exit 2; }
die() { echo "fetch-sources: $*" >&2; exit 1; }
mkdir -p "$OUT"

# 1. The source, at the tag.
git clone --quiet --branch "$TAG" --depth 1 "$REPO_URL" "$OUT/OTRv4Plus"
echo "source: $TAG = $(git -C "$OUT/OTRv4Plus" rev-parse HEAD)"
echo "        compare this commit with the release notes before going on"

# 2. Python wheels for the template's Python (3.13), exactly as pinned.
#    --no-deps: the lock IS the dependency list. slixmpp's optional DNS
#    chain (aiodns, pycares, cffi, pycparser) is deliberately absent.
LOCK="$OUT/OTRv4Plus/qubes/packaging/lock-cp313.sha256"
mkdir -p "$OUT/wheels"
python3 -m pip download --quiet --disable-pip-version-check --no-deps \
    --only-binary=:all: --python-version 3.13 --implementation cp \
    --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 --platform any \
    --dest "$OUT/wheels" \
    "slixmpp==1.17.0" "PySocks==1.7.1" "pyasn1==0.6.5" "pyasn1-modules==0.4.2"
# opuslib is published as source only. Fetched by its URL, not through pip
# (M7, docs/SECURITY_ISSUES.md): to read an sdist pip builds an environment
# of its own from the index -- the newest setuptools, unhashed -- and runs
# it and the sdist's setup.py, here, after the source was cloned and before
# the check below. build-deb.sh only unpacks it. The URL is PyPI's own for
# the pinned version's file; the lock checks it like every wheel.
OPUSLIB_PIN="opuslib==3.0.1"
OPUSLIB_URL="https://files.pythonhosted.org/packages/46/55/826befabb29fd3902bad6d6d7308790894c7ad4d73f051728a0c53d37cd7/opuslib-3.0.1.tar.gz"
case "$OPUSLIB_URL" in
    https://files.pythonhosted.org/*/"${OPUSLIB_PIN%%==*}-${OPUSLIB_PIN#*==}.tar.gz") ;;
    *) die "OPUSLIB_URL is not the sdist of $OPUSLIB_PIN" ;;
esac
curl --proto '=https' --tlsv1.2 -fsSLo "$OUT/wheels/${OPUSLIB_URL##*/}" "$OPUSLIB_URL"
( cd "$OUT/wheels" && sha256sum --strict --check "$LOCK" ) || die "a wheel does not match the lock"

# 3. The Rust toolchain, signed by the Rust project. Verified before it is
#    used here (for cargo vendor) and again by the build qube.
mkdir -p "$OUT/rust"
base="rust-$RUST_VERSION-x86_64-unknown-linux-gnu.tar.xz"
curl --proto '=https' --tlsv1.2 -fsSLo "$OUT/rust/$base" "https://static.rust-lang.org/dist/$base"
curl --proto '=https' --tlsv1.2 -fsSLo "$OUT/rust/$base.asc" "https://static.rust-lang.org/dist/$base.asc"
curl --proto '=https' --tlsv1.2 -fsSLo "$OUT/rust/rust-key.gpg.ascii" "https://static.rust-lang.org/rust-key.gpg.ascii"
export GNUPGHOME="$(mktemp -d)"
gpg --quiet --import "$OUT/rust/rust-key.gpg.ascii"
# M3 (docs/SECURITY_ISSUES.md): the key comes from the same server as the
# toolchain, so a signature by "a key it served" proves nothing about who
# made the toolchain. The signature must be by the Rust release key, named
# by its WHOLE fingerprint (as https://forge.rust-lang.org/infra/
# other-installation-methods.html publishes it), not by a short key ID.
RUST_KEY_FPR=108F66205EAEB0AAA8DD5E1C85AB96E6FA1BE5FE
gpg --status-fd 1 --verify "$OUT/rust/$base.asc" "$OUT/rust/$base" 2>/dev/null \
    | grep -Eq "^\[GNUPG:\] VALIDSIG [0-9A-F]{40} .* $RUST_KEY_FPR\$" \
    || die "the Rust toolchain is not signed by the Rust release key ($RUST_KEY_FPR)"
echo "rust: signed by the Rust release key $RUST_KEY_FPR"

tmp="$(mktemp -d)"
tar -xJf "$OUT/rust/$base" -C "$tmp"
"$tmp"/rust-*/install.sh --prefix="$HOME/.local/rust" --disable-ldconfig >/dev/null
export PATH="$HOME/.local/rust/bin:$PATH"

# 4. Rust crates, vendored. cargo checks each against Cargo.lock's checksum.
( cd "$OUT/OTRv4Plus/Rust" && cargo vendor --locked --quiet "$OUT/cargo-vendor" \
      > "$OUT/cargo-vendor.config.toml" ) || die "cargo vendor failed"

# 5. Maturin, the wheel builder, pinned like the rest.
python3 -m pip download --quiet --disable-pip-version-check --no-deps \
    --only-binary=:all: --python-version 3.13 --implementation cp \
    --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 \
    --dest "$OUT/wheels-build" "maturin==1.13.3"
# 6. The desktop GUI (desktop/): Gradle, and every jar its build needs, each
#    checked against desktop/gradle/verification-metadata.xml (committed
#    SHA-256s) as it is downloaded. The result is a read-only dependency
#    cache that build-desktop.sh uses offline (GRADLE_RO_DEP_CACHE).
GRADLE_VERSION="8.14.3"
# M3: pinned here, not read from the server the zip comes from (that only
# proved the download was not cut short). Gradle's published value, read by
# gradle-wrapper.yml's `candidate` input on 2026-12-30 (run 52829738403).
GRADLE_SHA256=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531
gz="gradle-$GRADLE_VERSION-bin.zip"
curl --proto '=https' --tlsv1.2 -fsSLo "$OUT/$gz" "https://services.gradle.org/distributions/$gz"
printf '%s  %s\n' "$GRADLE_SHA256" "$gz" > "$OUT/$gz.sha256"
( cd "$OUT" && sha256sum --strict --check "$gz.sha256" ) || die "Gradle does not match its pinned checksum"
gtmp="$(mktemp -d)"
unzip -q "$OUT/$gz" -d "$gtmp"
GRADLE_USER_HOME="$OUT/gradle-home" "$gtmp/gradle-$GRADLE_VERSION/bin/gradle" --no-daemon -q \
    --dependency-verification strict -p "$OUT/OTRv4Plus/desktop" desktopLib \
    || die "the desktop GUI's dependencies did not verify"
mkdir -p "$OUT/gradle-cache"
mv "$OUT/gradle-home/caches/modules-2" "$OUT/gradle-cache/"
rm -rf "$OUT/gradle-home" "$OUT/OTRv4Plus/desktop/build" "$OUT/OTRv4Plus/desktop/.gradle"
rm -f "$OUT/gradle-cache/modules-2/"*.lock "$OUT/gradle-cache/modules-2/gc.properties"

# The manifest catches damage in transit. It is made in this (untrusted,
# networked) qube, so it is NOT a trust anchor: the build qube re-checks the
# lock, the Rust signature and the crate checksums itself, offline.
( cd "$OUT" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum ) > "$OUT/SHA256SUMS"
echo "bundle ready: $OUT"
echo "next: qvm-copy $OUT   (to the build qube)"
