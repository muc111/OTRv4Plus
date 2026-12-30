// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

import org.otrv4plus.android.bridge.ConnectionStatus
import org.otrv4plus.android.bridge.OtrEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * J7 (docs/SECURITY_ISSUES.md, 2026-12-30): a stranger's handshake is held
 * by the engine -- answering it would tell them we are online -- and the
 * chat says so in their conversation, once, within the stranger limits
 * (J2); the device alerts only when that line was kept.
 */
class HandshakeRequestTest {

    private val stranger = "carol@elsewhere.i2p"

    private fun state(): ChatState {
        val s = ChatState()
        s.bindAccount(AccountScope.of("me@otrv4plus.i2p"))
        s.applyConnection(ConnectionStatus(stage = "connected", connected = true))
        return s
    }

    private fun request(s: ChatState, jid: String = stranger): Attention.Kind? {
        val e = OtrEvent.HandshakeRequested(jid)
        s.handle(e)
        return s.attentionFor(e)
    }

    @Test
    fun `a held handshake is said in their conversation and alerts once`() {
        val s = state()
        assertEquals(Attention.Kind.HANDSHAKE, request(s))
        val notes = s.messages(stranger)
        assertEquals(listOf(ChatState.HANDSHAKE_REQUEST_NOTE), notes.map { it.body })
        assertEquals(SecurityLabel.SYSTEM, notes.single().security)
    }

    @Test
    fun `asking again adds nothing and does not alert`() {
        val s = state()
        request(s)
        assertNull(request(s))
        assertEquals(1, s.messages(stranger).size)
    }

    @Test
    fun `past the stranger limits nothing is kept and nothing alerts`() {
        val s = state()
        repeat(ChatState.MAX_STRANGER_CONVERSATIONS) {
            s.receive(OtrEvent.MessageReceived("s$it@evil.example", "hi", 1.0 + it))
        }
        assertNull(request(s))
        assertTrue(s.messages(stranger).isEmpty())
    }

    @Test
    fun `the event alone never alerts`() {
        assertNull(Attention.of(OtrEvent.HandshakeRequested(stranger)))
    }

    @Test
    fun `without an account nothing is kept`() {
        val s = ChatState()
        assertNull(request(s))
        assertTrue(s.messages(stranger).isEmpty())
    }
}
