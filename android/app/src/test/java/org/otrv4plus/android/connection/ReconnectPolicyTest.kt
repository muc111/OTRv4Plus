// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.connection

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Reconnect, and the four ways it goes wrong.
 *
 * Executed rather than reasoned about, which is the point of the policy being
 * plain Kotlin: two racing attempts, a busy loop, and a reconnect after the
 * user said stop are all invisible in review and all obvious here.
 */
class ReconnectPolicyTest {

    private fun policy() = ReconnectPolicy(
        firstDelayMs = 1_000, maxDelayMs = 8_000, factor = 2.0)

    // ── no reconnect after an explicit disconnect ───────────────────────────

    @Test
    fun `an explicit disconnect stops reconnecting`() {
        val p = policy()
        p.onUserDisconnect()
        assertNull(p.nextDelayMs())
    }

    @Test
    fun `an explicit disconnect refuses further attempts`() {
        val p = policy()
        p.onUserDisconnect()
        assertFalse(p.beginAttempt())
    }

    @Test
    fun `the disconnect latch survives later failures`() {
        // The failure that follows a deliberate teardown is not a reason to
        // come back.
        val p = policy()
        p.onUserDisconnect()
        repeat(3) { assertNull(p.nextDelayMs()) }
    }

    @Test
    fun `pressing connect clears the latch`() {
        val p = policy()
        p.onUserDisconnect()
        p.onUserConnect()
        assertTrue(p.beginAttempt())
        p.endAttempt()
        assertEquals(1_000L, p.nextDelayMs())
    }

    // ── no overlapping attempts ─────────────────────────────────────────────

    @Test
    fun `a second attempt is refused while one is in flight`() {
        // Two means two SAM tunnels and two XMPP streams for one account.
        val p = policy()
        assertTrue(p.beginAttempt())
        assertFalse(p.beginAttempt())
    }

    @Test
    fun `finishing an attempt allows the next`() {
        val p = policy()
        assertTrue(p.beginAttempt())
        p.endAttempt()
        assertTrue(p.beginAttempt())
    }

    @Test
    fun `ending an attempt that never began is harmless`() {
        val p = policy()
        p.endAttempt()
        assertTrue(p.beginAttempt())
    }

    // ── no busy loop, bounded growth ────────────────────────────────────────

    @Test
    fun `the delay grows`() {
        val p = policy()
        assertEquals(1_000L, p.nextDelayMs())
        assertEquals(2_000L, p.nextDelayMs())
        assertEquals(4_000L, p.nextDelayMs())
    }

    @Test
    fun `the delay is capped`() {
        val p = policy()
        repeat(10) { p.nextDelayMs() }
        assertEquals(8_000L, p.nextDelayMs())
    }

    @Test
    fun `no delay is ever shorter than the first`() {
        // The guard against a failure that returns instantly spinning the CPU
        // and the I2P router together.
        val p = policy()
        repeat(20) {
            val delay = p.nextDelayMs()
            assertTrue(delay != null && delay >= 1_000L, "delay was $delay")
        }
    }

    @Test
    fun `a success resets the backoff`() {
        val p = policy()
        p.nextDelayMs()
        p.nextDelayMs()
        p.onConnected()
        assertEquals(1_000L, p.nextDelayMs())
    }

    @Test
    fun `there is no attempt limit`() {
        // A phone out of signal for an hour must still reconnect when it comes
        // back. The bound is on the delay, not on the number of tries.
        val p = policy()
        repeat(500) { p.nextDelayMs() }
        assertEquals(8_000L, p.nextDelayMs())
    }

    @Test
    fun `attempts are counted`() {
        val p = policy()
        assertEquals(0, p.attempts)
        p.nextDelayMs()
        p.nextDelayMs()
        assertEquals(2, p.attempts)
    }

    // ── the shipped numbers ─────────────────────────────────────────────────

    @Test
    fun `the default first delay is in the order of a tunnel build`() {
        // A cold I2P tunnel is 30-90s. Retrying after two seconds just queues
        // another doomed attempt behind the one still building.
        assertTrue(ReconnectPolicy.DEFAULT_FIRST_DELAY_MS >= 10_000L)
        assertTrue(
            ReconnectPolicy.DEFAULT_MAX_DELAY_MS >
                ReconnectPolicy.DEFAULT_FIRST_DELAY_MS)
    }

    // ── security refusals wait for the user (SECURITY_ISSUES X1) ────────────

    @Test
    fun `a changed I2P destination stops the retry loop`() {
        val p = policy()
        assertTrue(p.onFailure("i2p_destination_changed"))
        assertTrue(p.suppressed)
        assertNull(p.nextDelayMs())
        assertFalse(p.beginAttempt())
    }

    @Test
    fun `an unreadable server pins file stops the retry loop`() {
        // X1 residual 5, closed: refused until the user moves the file aside.
        val p = policy()
        assertTrue(p.onFailure("i2p_server_pins_unreadable"))
        assertTrue(p.suppressed)
        assertNull(p.nextDelayMs())
        assertFalse(p.beginAttempt())
    }

    @Test
    fun `TLS and SASL refusals also wait for the user`() {
        for (code in listOf("tls_required", "no_safe_auth_mechanism",
                            "server_not_proven",
                            "route_refused", "malformed_server",
                            "certificate_failure",
                            // rc.63: a wrong password is the user's to fix;
                            // retrying it only repeats the refusal.
                            "auth_failed")) {
            val p = policy()
            assertTrue(p.onFailure(code), code)
            assertNull(p.nextDelayMs(), code)
        }
    }

    @Test
    fun `ordinary network failures still back off and retry`() {
        for (code in listOf("timeout", "refused", "stream_failed",
                            "tor_unavailable", "dns_failure",
                            "tcp_failure", "server_closed_connection", null)) {
            val p = policy()
            assertFalse(p.onFailure(code), code.toString())
            assertEquals(false, p.suppressed)
            assertTrue(p.nextDelayMs() != null)
        }
    }

    @Test
    fun `pressing Log in again clears a security refusal`() {
        val p = policy()
        p.onFailure("i2p_destination_changed")
        p.onUserConnect()
        assertTrue(p.beginAttempt())
    }

    @Test
    fun `the default policy behaves like the tuned one`() {
        val p = ReconnectPolicy()
        assertEquals(ReconnectPolicy.DEFAULT_FIRST_DELAY_MS, p.nextDelayMs())
        p.onUserDisconnect()
        assertNull(p.nextDelayMs())
    }

    // ── a server restart is not met by every phone at the same second ───────

    @Test
    fun `jitter spreads a delay both ways, around the same backoff`() {
        val low = ReconnectPolicy(1_000, 8_000, 2.0, jitter = 0.25, random = { 0.0 })
        val high = ReconnectPolicy(1_000, 8_000, 2.0, jitter = 0.25, random = { 0.999999 })
        assertEquals(750L, low.nextDelayMs())
        assertEquals(1_249L, high.nextDelayMs())
    }

    @Test
    fun `phones at the cap still spread`() {
        val p = ReconnectPolicy(1_000, 8_000, 2.0, jitter = 0.25, random = { 0.0 })
        repeat(20) { p.nextDelayMs() }
        assertEquals(6_000L, p.nextDelayMs())
    }

    // ── a settling router is retried soon, not backed off ───────────────────

    @Test
    fun `settling retries are short and do not grow`() {
        val p = policy()
        repeat(5) { assertEquals(ReconnectPolicy.SETTLING_RETRY_MS, p.settlingDelayMs()) }
        assertEquals(5, p.attempts)
    }

    @Test
    fun `settling retries still stop when the user stopped`() {
        val p = policy()
        p.onUserDisconnect()
        assertNull(p.settlingDelayMs())
    }

    // ── a connection that worked and dropped is tried again within seconds ──

    private fun dropPolicy(random: () -> Double = { 0.5 }) = ReconnectPolicy(
        firstDelayMs = 1_000, maxDelayMs = 8_000, factor = 2.0,
        dropRetryMs = 100, stableMs = 10_000, jitter = 0.25, random = random)

    @Test
    fun `a drop after a working connection is retried within seconds`() {
        val p = dropPolicy()
        assertEquals(100L, p.afterDropDelayMs(upMs = 10_000))
        assertEquals(0, p.attempts)
    }

    @Test
    fun `the quick retry is spread, so a server restart is not met at once`() {
        assertEquals(75L, dropPolicy { 0.0 }.afterDropDelayMs(60_000))
        assertEquals(124L, dropPolicy { 0.999999 }.afterDropDelayMs(60_000))
    }

    @Test
    fun `if the quick retry fails the backoff starts from the first delay`() {
        val p = dropPolicy()
        repeat(4) { p.nextDelayMs() }                     // failures before
        // No onConnected: the drop of a connection that worked starts the
        // backoff over by itself.
        p.afterDropDelayMs(upMs = 60_000)
        assertEquals(0, p.attempts)
        assertEquals(1_000L, p.nextDelayMs())
    }

    @Test
    fun `a connection thrown out at once counts as a failure`() {
        val p = dropPolicy()
        assertEquals(1_000L, p.afterDropDelayMs(upMs = 9_999))
        assertEquals(2_000L, p.afterDropDelayMs(upMs = 9_999))
        assertEquals(2, p.attempts)
    }

    @Test
    fun `no quick retry after the user stopped`() {
        val p = dropPolicy()
        p.onUserDisconnect()
        assertNull(p.afterDropDelayMs(upMs = 60_000))
    }

    @Test
    fun `the default drop retry is five seconds after a minute up`() {
        val p = ReconnectPolicy()
        assertEquals(ReconnectPolicy.DEFAULT_DROP_RETRY_MS, p.afterDropDelayMs(60_000))
        assertEquals(ReconnectPolicy.DEFAULT_FIRST_DELAY_MS, p.afterDropDelayMs(59_999))
    }
}
