// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

import org.otrv4plus.android.bridge.Contact
import org.otrv4plus.android.bridge.ConnectionStatus
import org.otrv4plus.android.bridge.OtrEvent
import org.otrv4plus.android.bridge.PeerPresence
import org.otrv4plus.android.bridge.SecurityState
import org.otrv4plus.android.bridge.SmpState
import org.otrv4plus.android.security.InMemoryVault
import org.otrv4plus.android.security.Vault
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * J8 (docs/SECURITY_ISSUES.md, 2026-12-30), the chat side: what anybody's
 * typing notices and messages cost here stays bounded.
 *
 * Every typing notice from a new address was a new entry kept until that
 * address sent a message, and asking whether a sender was a stranger read
 * their conversation from the store -- which the persistent store then
 * remembered having read, one entry per address, for good.
 */
class TypingAndStrangersTest {

    private val alice = "alice@otrv4plus.i2p"
    private var clock = 1_000L

    private fun contact(jid: String) = Contact(
        jid = jid, displayName = jid.substringBefore('@'),
        presence = PeerPresence.ONLINE,
        security = SecurityState.PLAINTEXT, smp = SmpState.NOT_VERIFIED,
        callAvailable = false)

    private fun state(store: MessageStore = InMemoryMessageStore(),
                      vararg roster: Contact): ChatState {
        val s = ChatState(store)
        s.now = { clock }
        s.bindAccount(AccountScope.of("me@otrv4plus.i2p"))
        s.applyConnection(ConnectionStatus(stage = "connected", connected = true))
        s.applyRoster(roster.toList())
        return s
    }

    private fun typing(s: ChatState, jid: String) {
        clock += 1
        s.handle(OtrEvent.ChatStateChanged(peer = jid, state = "composing"))
    }

    @Test
    fun `a contact typing is shown`() {
        val s = state(InMemoryMessageStore(), contact(alice))
        typing(s, alice)
        assertTrue(s.isTyping(alice))
    }

    @Test
    fun `somebody with no conversation here is not tracked typing`() {
        val s = state(InMemoryMessageStore(), contact(alice))
        typing(s, "spam@evil.example")
        assertFalse(s.isTyping("spam@evil.example"))
    }

    @Test
    fun `a stranger who wrote here is shown typing`() {
        val s = state(InMemoryMessageStore(), contact(alice))
        s.receive(OtrEvent.MessageReceived("carol@elsewhere.i2p", "hello", 1.0))
        typing(s, "carol@elsewhere.i2p")
        assertTrue(s.isTyping("carol@elsewhere.i2p"))
    }

    @Test
    fun `typing states are bounded, the stalest going first`() {
        val many = (0 until ChatState.MAX_CHAT_STATES + 40).map { "c$it@otrv4plus.i2p" }
        val s = state(InMemoryMessageStore(), *many.map { contact(it) }.toTypedArray())
        for (jid in many) typing(s, jid)
        assertFalse(s.isTyping(many.first()), "the stalest went")
        assertTrue(s.isTyping(many.last()))
        assertEquals(ChatState.MAX_CHAT_STATES, many.count { s.isTyping(it) })
    }

    /** Records every record the store asks the vault for. */
    private class Counting(private val inner: Vault = InMemoryVault()) : Vault by inner {
        val asked = mutableListOf<String>()
        override fun get(name: String): ByteArray? {
            asked.add(name)
            return inner.get(name)
        }
    }

    @Test
    fun `a stranger with nothing here costs the store nothing`() {
        val vault = Counting()
        val s = state(PersistentMessageStore(vault), contact(alice))
        repeat(ChatState.MAX_STRANGER_CONVERSATIONS) {
            s.receive(OtrEvent.MessageReceived("s$it@evil.example", "hi", 1.0 + it))
        }
        vault.asked.clear()
        repeat(500) {
            assertFalse(s.receive(OtrEvent.MessageReceived("late$it@evil.example", "hi", 100.0 + it)))
        }
        // Record names are not addresses, so: nothing was read at all.
        assertTrue(vault.asked.isEmpty(),
            "${vault.asked.size} records read for 500 refused strangers")
    }
}
