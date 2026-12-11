// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.connection

/**
 * When to try again, and when not to.
 *
 * Plain Kotlin with no clock, no coroutines and no Android, for the same
 * reason `ChatState` is: reconnect logic that can only run inside a service on
 * a device is reconnect logic that gets checked by reading it, and the bugs it
 * hides -- two attempts racing, a busy loop, reconnecting after the user said
 * stop -- are all invisible until they are happening on someone's phone.
 *
 * The caller owns the waiting. This owns the decision.
 *
 * THE FOUR THINGS IT HAS TO GET RIGHT
 * -----------------------------------
 * 1. **No reconnect after an explicit disconnect.** "Stop" means stop. A
 *    policy that reconnects anyway takes the I2P tunnel back up and the user
 *    cannot tell why. [onUserDisconnect] latches until [onUserConnect].
 * 2. **No overlapping attempts.** Two in flight means two SAM tunnels and two
 *    XMPP streams for one account, and the second one's failure tears down the
 *    first one's success. [beginAttempt] is the single-flight gate and it is
 *    the caller's job to honour it.
 * 3. **No busy loop.** The delay grows, and it is bounded below by
 *    [firstDelayMs] so a failure that returns instantly cannot spin.
 * 4. **Bounded growth.** Capped at [maxDelayMs]; an unbounded backoff
 *    eventually means "never" without saying so.
 *
 * THE NUMBERS
 * -----------
 * A cold I2P tunnel is 30-90 seconds (docs/ANDROID_DEVICE_TEST.md §3 step 7), so
 * retrying after two seconds would simply queue another doomed attempt behind
 * the one still building. The first delay is therefore in the same order as a
 * tunnel build rather than the sub-second figure a clearnet client would use.
 * The terminal client's IRC reconnect settled on 30/60/90/120s for the same
 * reason; this is that shape, as a capped doubling.
 *
 * That is the wait after a FAILED attempt. A connection that worked and then
 * dropped -- a server restart, a Wi-Fi hand-over, the stream ended by the
 * server -- has not failed yet, and is tried again after [dropRetryMs]
 * ([afterDropDelayMs]). Waiting a tunnel build's worth before even trying
 * left phones off-line for half a minute after every such drop (device logs,
 * 2026-12-10: retries 24 s and 31 s after the server restarted).
 */
class ReconnectPolicy(
    private val firstDelayMs: Long = DEFAULT_FIRST_DELAY_MS,
    private val maxDelayMs: Long = DEFAULT_MAX_DELAY_MS,
    private val factor: Double = 2.0,
    /** The wait after a connection that worked dropped ([afterDropDelayMs]). */
    private val dropRetryMs: Long = DEFAULT_DROP_RETRY_MS,
    /** Up this long, a connection "worked"; a shorter one dropping is a failure. */
    private val stableMs: Long = DEFAULT_STABLE_MS,
    /**
     * Spread each delay by up to this fraction either way (0.25: 75-125%).
     * When a server restarts, every phone drops at the same moment; without
     * a spread they would all retry at the same second too, and the
     * server's sign-in pacing (mod_otrv4plus_capacity) would turn most of
     * them away (owner, 2026-10-17: "smooth login without peaking CPU").
     */
    private val jitter: Double = 0.0,
    /** A uniform draw in [0, 1); replaceable so tests are exact. */
    private val random: () -> Double = { kotlin.random.Random.nextDouble() },
) {

    /** Consecutive failures since the last success or user action. */
    var attempts: Int = 0
        private set

    /** True once the user has asked to disconnect, until they ask to connect. */
    var suppressed: Boolean = false
        private set

    /** True while an attempt is in flight. */
    var inFlight: Boolean = false
        private set

    /** The user pressed Connect. Clears the latch and the backoff. */
    fun onUserConnect() {
        suppressed = false
        attempts = 0
    }

    /**
     * The user pressed Disconnect.
     *
     * Latched rather than a one-shot flag: the failure that follows a
     * deliberate disconnect must not be treated as a reason to come back.
     */
    fun onUserDisconnect() {
        suppressed = true
        attempts = 0
    }

    /**
     * An attempt failed with [code]. Returns true, and latches like
     * [onUserDisconnect], when retrying cannot help and must not happen
     * without the user: see [NEEDS_THE_USER].
     */
    fun onFailure(code: String?): Boolean {
        if (code == null || code !in NEEDS_THE_USER) return false
        suppressed = true
        attempts = 0
        return true
    }

    /** A connection succeeded. The next failure starts from the first delay. */
    fun onConnected() {
        attempts = 0
    }

    /**
     * Claim the right to attempt a connection.
     *
     * Returns false when one is already in flight, or when the user has asked
     * to stay disconnected. The caller must not proceed on false.
     */
    fun beginAttempt(): Boolean {
        if (suppressed || inFlight) return false
        inFlight = true
        return true
    }

    /** Release the single-flight gate. Always call this, including on failure. */
    fun endAttempt() {
        inFlight = false
    }

    /**
     * A short, flat wait while the built-in router settles in
     * (ConnectProblem.settling): [SETTLING_RETRY_MS], spread by the jitter.
     * Counted as an attempt like any other, but the delay does not grow --
     * the router is getting better by the minute, not the server worse.
     * Null when the user asked to stay disconnected.
     */
    fun settlingDelayMs(): Long? {
        if (suppressed) return null
        attempts += 1
        val spread = if (jitter > 0) 1.0 + jitter * (2 * random() - 1) else 1.0
        return (SETTLING_RETRY_MS * spread).toLong().coerceAtLeast(1L)
    }

    /**
     * How long to wait after a connection that was up for [upMs] dropped, or
     * null for "do not" (the user asked to stay disconnected).
     *
     * Up [stableMs] or longer, it worked: [dropRetryMs] spread by the jitter
     * (a server restart drops every phone at once, and they must not all
     * come back in the same second), and the backoff starts over -- the drop
     * is not a failure, so if this attempt fails the next wait is
     * [firstDelayMs]. Up for less, it counts as a failure ([nextDelayMs]): a
     * server that lets us in and throws us out at once is not hammered.
     */
    fun afterDropDelayMs(upMs: Long): Long? {
        if (suppressed) return null
        if (upMs < stableMs) return nextDelayMs()
        attempts = 0
        val spread = if (jitter > 0) 1.0 + jitter * (2 * random() - 1) else 1.0
        return (dropRetryMs * spread).toLong().coerceAtLeast(1L)
    }

    /**
     * How long to wait before trying again, or null for "do not".
     *
     * Null means exactly that and nothing else: the user asked to stay
     * disconnected. There is no attempt limit, because a phone that has been
     * out of signal for an hour should still reconnect when it comes back --
     * the bound is on the DELAY, not on the number of tries.
     */
    fun nextDelayMs(): Long? {
        if (suppressed) return null
        val step = attempts
        attempts = step + 1
        var delay = firstDelayMs.toDouble()
        for (i in 0 until step) {
            delay *= factor
            if (delay >= maxDelayMs) break
        }
        val base = delay.coerceIn(firstDelayMs.toDouble(), maxDelayMs.toDouble())
        // After the cap, so phones that have all reached it still spread.
        // Never below (1 - jitter) of the first delay: no busy loop.
        val spread = if (jitter > 0) 1.0 + jitter * (2 * random() - 1) else 1.0
        return (base * spread).toLong().coerceAtLeast(1L)
    }

    companion object {
        /**
         * Failures a retry would only repeat, and where repeating is itself
         * wrong. `i2p_destination_changed` above all (SECURITY_ISSUES X1): the
         * server's I2P name now points at a different key, and a background
         * loop re-attempting it -- five minutes later, unattended -- is the
         * opposite of "do not authenticate after a change without the user".
         * Nothing is sent on any of these attempts, but the decision to go on
         * belongs to the person looking at the warning.
         */
        //
        // Since rc.63 also a wrong password ("auth_failed"): retrying it in the
        // background only repeats the refusal (and a server may lock the
        // account for it). One list, shared with the screen's wording:
        // ConnectProblem.NEEDS_YOU.
        val NEEDS_THE_USER: Set<String> = ConnectProblem.NEEDS_YOU

        /** The flat retry while the built-in router settles in. */
        const val SETTLING_RETRY_MS = 10_000L

        /** In the order of an I2P tunnel build, not of a clearnet retry. */
        const val DEFAULT_FIRST_DELAY_MS = 30_000L

        /** Five minutes. Long enough to be quiet, short enough to recover. */
        const val DEFAULT_MAX_DELAY_MS = 300_000L

        /**
         * After a connection that worked dropped: seconds, not a tunnel
         * build -- the router's tunnels usually outlive the XMPP stream, and
         * when they do not, the attempt fails and the usual backoff follows.
         */
        const val DEFAULT_DROP_RETRY_MS = 5_000L

        /** Up a minute, a connection worked (android_bridge/reconnect.py: STABLE). */
        const val DEFAULT_STABLE_MS = 60_000L
    }
}
