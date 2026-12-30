#!/usr/bin/env bash
#
# Run a Gradle command and, if it fails, print the part of the log that says
# why.
#
# WHY THIS IS NOT JUST "* What went wrong"
# ----------------------------------------
# Gradle's own summary is the last thing in the log, which is convenient, and
# for a task that wraps another process it is close to useless.  Run #5 of this
# workflow ended with:
#
#   * What went wrong:
#   Execution failed for task ':app:generateDebugPythonRequirements'.
#   > Process 'command '.../python'' finished with non-zero exit value 1
#
# The actual cause -- "ERROR: Failed to install pycares<6,>=5.0.0 (from
# aiodns>=3.2.0->slixmpp)" -- was three hundred lines further up, and finding
# it cost a round trip to the runner.  Chaquopy, kotlinc and the test runner
# all behave this way: the diagnosis is upstream of the summary.
#
# So this prints the regions that carry a diagnosis, each only when it has
# something in it, and Gradle's summary last.
#
# Usage:  .github/scripts/gradle.sh ./gradlew :app:assembleDebug
#
set -o pipefail

LOG="${GRADLE_LOG:-$(mktemp)}"

# Dependency verification (docs/SECURITY_ISSUES.md C2), as the desktop build
# does it. Once android/gradle/verification-metadata.xml is committed, every
# artifact Gradle downloads must match its SHA-256 there. Until then each
# run WRITES the file, which the job uploads for review and commit. A file that
# git says is untracked was written by an earlier run of this job (configure
# runs Gradle three times) and is not a reference yet. Any other file that is
# there is verified against, also when git cannot say: fail closed.
#
# A dependency upgrade (2026-12-30, docs/SECURITY_ISSUES.md C7): a committed
# gradle/verification-metadata.refresh makes each run ADD the checksums of
# what it downloads to the committed list instead of verifying, so the
# review is of the new entries alone. Such a run is never published
# (android.yml's release job); the next push commits the reviewed list and
# removes the marker, and is verified again.
WRITING=0
if [ "${1:-}" = "./gradlew" ]; then
    META=gradle/verification-metadata.xml
    if [ -f gradle/verification-metadata.refresh ]; then
        WRITING=1
    elif [ ! -f "$META" ]; then
        WRITING=1
    elif git rev-parse --is-inside-work-tree >/dev/null 2>&1 &&
         ! git ls-files --error-unmatch "$META" >/dev/null 2>&1; then
        WRITING=1
    fi
    if [ "$WRITING" = 1 ]; then
        set -- "$@" --write-verification-metadata sha256
    else
        set -- "$@" --dependency-verification strict
    fi
fi

"$@" 2>&1 | tee "$LOG"
status=$?
# What this run wrote, apart from the committed file, for the job to upload:
# once the file is committed nothing is copied, so nothing stale is uploaded.
if [ "$WRITING" = 1 ] && [ -f gradle/verification-metadata.xml ]; then
    mkdir -p build && cp gradle/verification-metadata.xml build/verification-metadata.written.xml
fi
if [ "$status" -eq 0 ]; then
    exit 0
fi

# Print every line matching $2, with $3 lines of trailing context, under the
# heading $1 -- but only if there was a match, so a failure's output stays the
# size of its actual diagnosis.
section() {
    local heading="$1" pattern="$2" after="${3:-0}"
    if grep -Eq "$pattern" "$LOG"; then
        echo
        echo "================ $heading ================"
        grep -E -A "$after" "$pattern" "$LOG" | head -80
    fi
}

# Chaquopy resolves the APK's Python requirements by shelling out to pip, and
# reports the failure only as an exit status.
section "PYTHON REQUIREMENTS (Chaquopy/pip)" \
    '^(ERROR: |Chaquopy: )|Chaquopy_cannot_compile_native_code|No matching distribution|Could not find a version that satisfies' 2

# kotlinc prefixes errors with "e: ", and the AGP task that runs it reports
# only "Compilation error. See log for more details".
section "KOTLIN / JAVA COMPILATION" '^e: |^\s+error: ' 0

# The test task names the report directory and nothing else.
#
# The pattern allows spaces in the middle because Kotlin test names have them:
#   AttemptThrottleTest > backoff grows after each failure FAILED
# An earlier `^\S+ > \S+ FAILED` matched only single-word test names, which is
# almost none of them.
section "FAILED TESTS" '^\S+ > .*FAILED$|tests completed, .*failed' 0

echo
echo "================ WHAT WENT WRONG ================"
sed -n '/^\* What went wrong:/,/^BUILD FAILED/p' "$LOG" | head -60

exit "$status"
