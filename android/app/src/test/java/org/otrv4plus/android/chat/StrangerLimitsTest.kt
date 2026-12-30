// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

import org.otrv4plus.android.bridge.Contact
import org.otrv4plus.android.bridge.ConnectionStatus
import org.otrv4plus.android.bridge.OtrEvent
import org.otrv4plus.android.bridge.PeerPresence
import org.otrv4plus.android.bridge.SecurityState
import org.otrv4plus.android.bridge.SmpState
import org.otrv4plus.android.bridge.Subscription
import org.otrv4plus.android.security.InMemoryVault
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * J2 (docs/SECURITY_ISSUES.md, 2026-12-30): what other people can make this
 * app store is bounded.
 *
 * Before: one conversation held 500 messages of any size the transport
 * accepts (64 Ki characters), anybody could start one, from as many
 * addresses as they liked, and the persistent store rewrites and reloads a
 * conversation whole. Measured with a phone-sized heap (256 MB): 300 such
 * messages from ONE stranger and the app could not load its history at all
 * -- out of memory at every start, until its data (and its keys) were wiped.
 */
class StrangerLimitsTest {

    private val alice = "alice@otrv4plus.i2p"
    private val stranger = "carol@elsewhere.i2p"

    private fun state(vararg roster: Contact): ChatState {
        val s = ChatState()
        s.applyConnection(ConnectionStatus(stage = "connected", connected = true))
        s.applyRoster(roster.toList())
        return s
    }

    private fun contact(jid: String, subscription: Subscription = Subscription.BOTH) = Contact(
        jid = jid, displayName = jid.substringBefore('@'),
        presence = PeerPresence.ONLINE,
        security = SecurityState.PLAINTEXT, smp = SmpState.NOT_VERIFIED,
        callAvailable = false, subscription = subscription)

    private var clock = 1.0
    private fun from(peer: String, body: String) =
        OtrEvent.MessageReceived(peer = peer, body = body, timestamp = clock++)

    private fun message(id: String, body: String, conversation: String = stranger) = Message(
        id = id, conversationId = conversation, body = body, outgoing = false,
        at = 0L, sendState = SendState.NONE, security = SecurityLabel.PLAINTEXT)

    // ── one stranger ────────────────────────────────────────────────────────

    @Test
    fun `a stranger can leave a bounded number of messages`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_MESSAGES) {
            assertTrue(s.receive(from(stranger, "hello $it")), "message $it")
        }
        assertFalse(s.receive(from(stranger, "one too many")))
        assertEquals(ChatState.MAX_STRANGER_MESSAGES, s.messages(stranger).size)
    }

    @Test
    fun `and a bounded number of characters`() {
        val s = state(contact(alice))
        val tenK = "x".repeat(10 * 1024)
        repeat(6) { assertTrue(s.receive(from(stranger, tenK + it)), "message $it") }
        assertFalse(s.receive(from(stranger, tenK)), "the seventh 10 Ki message passes 64 Ki")
        assertTrue(s.messages(stranger).sumOf { it.body.length } <= ChatState.MAX_STRANGER_CHARS)
    }

    @Test
    fun `one message of the largest size the transport accepts still arrives`() {
        val s = state(contact(alice))
        assertTrue(s.receive(from(stranger, "y".repeat(64 * 1024))))
        assertFalse(s.receive(from(stranger, "and nothing after it")))
    }

    @Test
    fun `nothing already kept is removed to make room`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_MESSAGES + 20) { s.receive(from(stranger, "m$it")) }
        assertEquals("m0", s.messages(stranger).first().body)
        assertEquals("m${ChatState.MAX_STRANGER_MESSAGES - 1}", s.messages(stranger).last().body)
    }

    @Test
    fun `the banner says so once`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_MESSAGES) { s.receive(from(stranger, "m$it")) }
        assertNull(s.notice)
        s.receive(from(stranger, "refused"))
        assertEquals(ChatState.STRANGER_LIMIT_NOTE, s.notice)
        s.dismissNotice()
        s.receive(from(stranger, "refused again"))
        assertNull(s.notice, "not once per message")
    }

    // ── many strangers ──────────────────────────────────────────────────────

    @Test
    fun `new strangers past the limit are not kept`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_CONVERSATIONS) {
            assertTrue(s.receive(from("spam$it@evil.example", "hi")), "stranger $it")
        }
        assertFalse(s.receive(from("spam-next@evil.example", "hi")))
        assertEquals(ChatState.MAX_STRANGER_CONVERSATIONS,
            s.conversations().count { it.jid.startsWith("spam") })
    }

    @Test
    fun `contacts are never limited by strangers`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_CONVERSATIONS + 10) {
            s.receive(from("spam$it@evil.example", "hi"))
        }
        repeat(ChatState.MAX_STRANGER_MESSAGES + 50) {
            assertTrue(s.receive(from(alice, "a$it")), "a contact's message $it")
        }
        assertEquals(ChatState.MAX_STRANGER_MESSAGES + 50, s.messages(alice).size)
    }

    // ── the user's choice lifts it ──────────────────────────────────────────

    @Test
    fun `replying lifts the limit`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_MESSAGES) { s.receive(from(stranger, "m$it")) }
        assertFalse(s.receive(from(stranger, "refused")))
        s.setDraft(stranger, "hi there")
        assertTrue(s.beginSend(stranger) != null)
        assertTrue(s.receive(from(stranger, "kept now")))
    }

    @Test
    fun `a stranger the user adds is a contact`() {
        val s = state(contact(alice))
        repeat(ChatState.MAX_STRANGER_MESSAGES) { s.receive(from(stranger, "m$it")) }
        assertFalse(s.receive(from(stranger, "refused")))
        s.applyRoster(listOf(contact(alice), contact(stranger)))
        assertTrue(s.receive(from(stranger, "kept now")))
    }

    @Test
    fun `a stranger the user saves is a contact`() {
        val s = state(contact(alice))
        s.bindAccount(AccountScope.of("me@otrv4plus.i2p"))
        s.applyConnection(ConnectionStatus(stage = "connected", connected = true))
        repeat(ChatState.MAX_STRANGER_MESSAGES) { s.receive(from(stranger, "m$it")) }
        assertFalse(s.receive(from(stranger, "refused")))
        assertTrue(s.savedContacts.save(stranger))
        assertTrue(s.receive(from(stranger, "kept now")))
    }

    @Test
    fun `a roster entry with no relationship does not make a stranger a contact`() {
        // No compliant server shows an unanswered request as a roster entry;
        // a careless one might, and that must not lift the limits.
        val s = state(contact(alice), contact(stranger, Subscription.NONE))
        repeat(ChatState.MAX_STRANGER_MESSAGES) { s.receive(from(stranger, "m$it")) }
        assertFalse(s.receive(from(stranger, "refused")))
    }

    @Test
    fun `somebody we asked to see is a contact`() {
        val s = state(contact(alice), contact(stranger, Subscription.PENDING))
        repeat(ChatState.MAX_STRANGER_MESSAGES + 10) {
            assertTrue(s.receive(from(stranger, "m$it")), "message $it")
        }
    }

    // ── the store's own bound, for everyone ─────────────────────────────────

    @Test
    fun `a conversation keeps a bounded number of characters, oldest going first`() {
        val store = InMemoryMessageStore()
        val big = "z".repeat(64 * 1024)
        repeat(40) { store.append(message("m$it", big, alice)) }
        val kept = store.messages(alice)
        assertTrue(kept.sumOf { InMemoryMessageStore.weight(it) } <=
            InMemoryMessageStore.MAX_CONVERSATION_CHARS)
        assertEquals("m39", kept.last().id, "the newest stays")
        assertFalse(kept.any { it.id == "m0" }, "the oldest went")
        assertTrue(kept.size >= 15, "about 1 Mi of it, not less")
    }

    @Test
    fun `an edit cannot grow a conversation past the bound`() {
        val store = InMemoryMessageStore(perConversationChars = 1000)
        repeat(9) { store.append(message("m$it", "a".repeat(100), alice)) }
        assertTrue(store.update(message("m8", "b".repeat(600), alice)))
        val kept = store.messages(alice)
        assertTrue(kept.sumOf { InMemoryMessageStore.weight(it) } <= 1000)
        assertEquals("m8", kept.last().id)
    }

    @Test
    fun `one message larger than a conversation may hold is refused, edits too (J9)`() {
        val store = InMemoryMessageStore(perConversationChars = 1000)
        store.append(message("ok", "small", alice))
        assertFalse(store.append(message("huge", "h".repeat(2000), alice)))
        assertFalse(store.update(message("ok", "h".repeat(2000), alice)))
        assertEquals(listOf("small"), store.messages(alice).map { it.body })
    }

    @Test
    fun `a full conversation does not touch another`() {
        val store = InMemoryMessageStore(perConversationChars = 1000)
        store.append(message("keep", "mine", alice))
        repeat(50) { store.append(message("s$it", "x".repeat(200), stranger)) }
        assertEquals(listOf("keep"), store.messages(alice).map { it.id })
    }

    @Test
    fun `a flood of the largest messages leaves history that loads again`() {
        val vault = InMemoryVault()
        val scope = AccountScope.of("me@otrv4plus.i2p")
        val first = PersistentMessageStore(vault)
        first.bind(scope)
        val big = "\u20ac".repeat(64 * 1024)
        repeat(60) { first.append(message("m$it", big, alice)) }
        val again = PersistentMessageStore(vault)
        again.bind(scope)
        val loaded = again.messages(alice)
        assertEquals("m59", loaded.last().id)
        assertTrue(loaded.sumOf { InMemoryMessageStore.weight(it) } <=
            InMemoryMessageStore.MAX_CONVERSATION_CHARS)
    }
}
