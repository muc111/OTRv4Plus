#!/usr/bin/env bash
# Compile and unit-test the application security layer WITHOUT the Android SDK.
#
# The security layer (LockState, AppLockManager, AttemptThrottle,
# UnlockCredentialService, KeystoreManager, SecureStore) deliberately imports
# nothing from Android, so it builds and runs on a plain JVM. That means the
# lock state machine and the brute-force throttle can be verified on any
# machine, including CI images without the Android toolchain.
#
# `./gradlew :app:testDebugUnitTest` runs the same tests once the Android SDK is
# available; this script exists so they are not blocked on it.
#
# Usage:  bash android/verify-security-layer.sh [cache-dir]
#
# M1 (docs/SECURITY_ISSUES.md): the jars below are RUN -- the Kotlin compiler
# among them -- so they are kept where only this user can write, and each is
# checked against its SHA-256 before anything uses it. The cache used to be
# ${TMPDIR:-/tmp}/otrv4plus-kotlin and a jar already there was used as found:
# on a shared machine anybody could create that directory first and fill it
# with a compiler of their own, which this script then ran as you.
set -euo pipefail
umask 077
KT_VERSION=2.0.21
CACHE="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/otrv4plus-kotlin}"
MAVEN=https://repo1.maven.org/maven2
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$HERE/app/src/main/java/org/otrv4plus/android/security"
TST="$HERE/app/src/test/java/org/otrv4plus/android/security"

mkdir -p "$CACHE"
chmod 700 "$CACHE"
# Ours, and nobody else's to write: a directory somebody else made, or can
# still write to, could have been filled before we looked.
if [ "$(stat -c %u "$CACHE")" != "$(id -u)" ] || [ -n "$(find "$CACHE" -maxdepth 0 -perm /022)" ]; then
  echo "refusing $CACHE: it must belong to $(id -un) and be writable by nobody else" >&2
  exit 1
fi
fetch() { # url dest sha256
  local dest="$CACHE/$2"
  if [ ! -f "$dest" ]; then
    curl --proto '=https' -sSLf -o "$dest.part" "$1"
    mv "$dest.part" "$dest"
  fi
  if ! printf '%s  %s\n' "$3" "$dest" | sha256sum -c --status; then
    rm -f "$dest"
    echo "$2 is not the jar this script pins (SHA-256 $3): removed. Run again to fetch it afresh." >&2
    exit 1
  fi
}
echo "==> fetching Kotlin $KT_VERSION toolchain into $CACHE"
# SHA-256 of each, checked on 2026-12-30 against Maven Central's published
# SHA-1 and MD5, and the five also held in a Gradle cache against those.
fetch "$MAVEN/org/jetbrains/kotlin/kotlin-compiler/$KT_VERSION/kotlin-compiler-$KT_VERSION.jar" kotlin-compiler.jar \
  0e272ff5af49e060b85c4ba7cbdb3518f15f7b2426f591cdf8fd2d704a28c077
fetch "$MAVEN/org/jetbrains/kotlin/kotlin-stdlib/$KT_VERSION/kotlin-stdlib-$KT_VERSION.jar" kotlin-stdlib.jar \
  f31cc53f105a7e48c093683bbd5437561d1233920513774b470805641bedbc09
fetch "$MAVEN/org/jetbrains/kotlin/kotlin-test/$KT_VERSION/kotlin-test-$KT_VERSION.jar" kotlin-test.jar \
  a897b28c6a3ea8ec8f00ed766941a0c0df993d7f65908875879868e08ceb8985
fetch "$MAVEN/org/jetbrains/kotlin/kotlin-test-junit/$KT_VERSION/kotlin-test-junit-$KT_VERSION.jar" kotlin-test-junit.jar \
  49e2b46d14c47417eb2f19eec0ad21c86d90b81fbd84a5cdb118483d380d87f9
fetch "$MAVEN/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.8.1/kotlinx-coroutines-core-jvm-1.8.1.jar" coroutines.jar \
  f3d4f5de1c391bbcc20f3b3435ccbac013521e76b6902d7d59635ec15c1f797e
fetch "$MAVEN/org/jetbrains/intellij/deps/trove4j/1.0.20200330/trove4j-1.0.20200330.jar" trove4j.jar \
  c5fd725bffab51846bf3c77db1383c60aaaebfe1b7fe2f00d23fe1b7df0a439d
fetch "$MAVEN/org/jetbrains/annotations/13.0/annotations-13.0.jar" annotations.jar \
  ace2a10dc8e2d5fd34925ecac03e4988b2c0f851650c94b8cef49ba1bd111478
fetch "$MAVEN/junit/junit/4.13.2/junit-4.13.2.jar" junit.jar \
  8e495b634469d64fb8acfa3495a065cbacc8a0fff55ce1e31007be4c16dc57d3
fetch "$MAVEN/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar" hamcrest.jar \
  66fdef91e9739348df7a096aa384a5685f4e875584cce89386a7a47251c4d8e9

# annotations.jar must be on the COMPILER's own classpath, not just the compile
# classpath: the JVM backend loads org.jetbrains.annotations.NotNull while
# emitting parameter nullability annotations, and fails with a backend internal
# error without it.
COMPILER_CP="$CACHE/kotlin-compiler.jar:$CACHE/coroutines.jar:$CACHE/trove4j.jar:$CACHE/annotations.jar"
COMPILE_CP="$CACHE/kotlin-stdlib.jar:$CACHE/kotlin-test.jar:$CACHE/kotlin-test-junit.jar:$CACHE/junit.jar:$CACHE/hamcrest.jar:$CACHE/annotations.jar"
OUT="$CACHE/out"

echo "==> compiling"
rm -rf "$OUT"; mkdir -p "$OUT"
# The plain-Kotlin part only: AppLock.kt and KeystoreVault.kt use Android's
# own APIs (the Keystore) and are built by Gradle with the SDK. Compiling
# them here failed, so this script had stopped working at all.
mapfile -t SOURCES < <(grep -L '^import android\.' "$SRC"/*.kt)
java -cp "$COMPILER_CP" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
  "${SOURCES[@]}" "$TST"/*.kt -classpath "$COMPILE_CP" -d "$OUT" -no-stdlib -no-reflect

echo "==> running tests"
java -cp "$OUT:$COMPILE_CP" org.junit.runner.JUnitCore \
  org.otrv4plus.android.security.LockStateTransitionTest \
  org.otrv4plus.android.security.AppLockManagerTest \
  org.otrv4plus.android.security.AttemptThrottleTest \
  org.otrv4plus.android.security.ClockRollbackTest \
  org.otrv4plus.android.security.Argon2idParamsTest \
  org.otrv4plus.android.security.RecordTypeTest
