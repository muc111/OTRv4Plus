// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.unit.Density
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.jetbrains.skia.EncodedImageFormat
import java.io.File
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Owner, 2026-12-17: "we need to be able to delete chats, no method to
 * delete old chats currently". Android has Delete chat (a long press on the
 * row); the desktop now has it on a row's right-click and in the open chat's
 * header, with Android's words (ChatDeletion) and rules: this device's
 * history only, the contact stays, a plain room may be left but is never
 * destroyed, nothing is deleted on the server, and the notice says what the
 * server said it keeps.
 */
class DeleteChatTest {

    private val me = "alice@otrv4plus.i2p"
    private val bob = "bob@otrv4plus.i2p"
    private val room = "lobby@conference.otrv4plus.i2p"
    private val group = "team@conference.otrv4plus.i2p"
    @Volatile private var connected = false
    /** What the server says about keeping history (`archive_support`). */
    @Volatile private var archive =
        """{"ok":true,"code":"ok","detail":"","value":{"mam":true,"retract":false,"moderate":false}}"""

    private fun status(): JsonElement = Json.parseToJsonElement(
        """{"stage":"${if (connected) "connected" else "idle"}","connected":$connected,
            "jid":"$me","server":"otrv4plus.i2p","sam":"127.0.0.1:7656",
            "last":{"code":"${if (connected) "ok" else ""}","detail":""},"worker_alive":$connected}""")

    private fun answers(op: String, args: JsonObject): JsonElement? = when (op) {
        "prepare", "status" -> status()
        "connect" -> { connected = true; status() }
        "contacts" -> Json.parseToJsonElement("""[
            {"jid":"$bob","display_name":"Bob","presence":"online","security":3,"smp":"VERIFIED",
             "call_available":false,"subscription":"both","pending":false}]""")
        "local_fingerprint" -> JsonPrimitive("6338F2F9 F00A1ED0")
        "handshake_status" -> Json.parseToJsonElement("""{"stage":"idle"}""")
        "call_state" -> JsonPrimitive("IDLE")
        "call_gate" -> Json.parseToJsonElement("""{"gate":"available","reason":""}""")
        "transfers" -> Json.parseToJsonElement("[]")
        "secure_groups" -> Json.parseToJsonElement("""{"ok":true,"code":"ok","value":["$group"]}""")
        "otr_capability", "ensure_otr" -> JsonPrimitive("available")
        "archive_support" -> Json.parseToJsonElement(archive)
        "leave_room" -> Json.parseToJsonElement("""{"ok":true,"code":"ok","detail":""}""")
        else -> null
    }

    private fun signedIn(host: FakeHost): AppModel {
        val ui = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        val model = AppModel(host.core, CoroutineScope(SupervisorJob() + ui),
                             Notifier({ "7" }, available = false, play = {}))
        model.jid = me
        host.ready()
        model.start()
        waitFor("connect screen") { model.screen == AppModel.Screen.CONNECT }
        model.connect("pw")
        waitFor("main screen") { model.screen == AppModel.Screen.MAIN }
        waitFor("roster") { model.chat.isContact(bob) }
        return model
    }

    private fun ops(host: FakeHost) = host.requests.map { it["op"]!!.jsonPrimitive.content }

    private fun requests(host: FakeHost, op: String) =
        host.requests.filter { it["op"]!!.jsonPrimitive.content == op }

    private fun roomLine(room: String, body: String, encrypted: Boolean) =
        """{"type":"RoomMessageReceived","peer":"$room","sender":"dana","body":"$body",
            "timestamp":${System.currentTimeMillis() / 1000.0},"encrypted":$encrypted,"source":"live"}"""

    @Test
    fun aChatIsDeletedFromThisDeviceAndTheContactStays() {
        val host = FakeHost(::answers)
        val model = signedIn(host)
        host.event("""{"type":"MessageReceived","peer":"$bob/desk","body":"old test message","timestamp":${System.currentTimeMillis() / 1000.0}}""")
        waitFor("message") { model.messages(bob).isNotEmpty() }
        model.open(bob)
        model.deletingChat = bob                  // the header's button, or Delete chat… on the row
        Thread.sleep(400)
        render(model, "12-delete-chat")
        assertEquals(org.otrv4plus.android.chat.ChatDeletion.Kind.DIRECT, model.deletionKind(bob))
        assertFalse(model.canLeaveOnDelete(bob))

        model.deleteChat(bob)
        assertNull(model.deletingChat, "the question closes")
        assertTrue(model.messages(bob).isEmpty(), "the history is gone from this device")
        assertNull(model.openConversation)
        assertTrue(model.conversations().none { it.jid == bob }, "the row stays gone")
        assertTrue(model.chat.isContact(bob), "the contact stays")
        waitFor("notice") { model.chat.notice?.startsWith("Deleted from this device.") == true }
        assertTrue(model.chat.notice!!.contains("the server keeps a message archive"), model.chat.notice)
        // Asked about our own account's archive; nothing removed or left anywhere.
        assertEquals(listOf(""), requests(host, "archive_support").map {
            (it["args"] as JsonObject)["jid"]!!.jsonPrimitive.content })
        assertTrue(ops(host).none { it in setOf("remove_contact", "leave_room", "destroy_room",
                                                "block_contact", "leave_secure_group") }, ops(host).toString())
        // The roster still lists them: the row stays out until something new comes.
        Thread.sleep(300)
        assertTrue(model.conversations().none { it.jid == bob })
        host.event("""{"type":"MessageReceived","peer":"$bob/desk","body":"new","timestamp":${System.currentTimeMillis() / 1000.0}}""")
        waitFor("back") { model.conversations().any { it.jid == bob } }
        assertEquals(listOf("new"), model.messages(bob).map { it.body })
    }

    @Test
    fun aPlainRoomCanBeLeftButIsNeverDestroyed() {
        val host = FakeHost(::answers)
        val model = signedIn(host)
        host.event(roomLine(room, "hello room", encrypted = false))
        waitFor("room line") { model.messages(room).isNotEmpty() }
        assertEquals(org.otrv4plus.android.chat.ChatDeletion.Kind.ROOM, model.deletionKind(room))
        assertTrue(model.canLeaveOnDelete(room))
        model.open(room)
        model.deletingChat = room
        Thread.sleep(400)
        render(model, "13-delete-room-chat")

        model.deleteChat(room, leaveRoom = true)
        assertTrue(model.messages(room).isEmpty())
        waitFor("notice") { model.chat.notice?.contains("You left the room") == true }
        assertTrue(model.chat.notice!!.contains("it still exists for everyone else"), model.chat.notice)
        val left = requests(host, "leave_room").single()["args"] as JsonObject
        assertEquals(room, left["room"]!!.jsonPrimitive.content)
        assertEquals("", left["nick"]!!.jsonPrimitive.content, "the engine uses the nick it joined with")
        assertEquals(room, (requests(host, "archive_support").single()["args"] as JsonObject)["jid"]!!
            .jsonPrimitive.content, "a room's own archive is asked about")
        assertTrue("destroy_room" !in ops(host), ops(host).toString())
    }

    @Test
    fun anEncryptedGroupIsDeletedHereButNotLeftFromHere() {
        val host = FakeHost(::answers)
        val model = signedIn(host)
        host.event(roomLine(group, "group line", encrypted = true))
        waitFor("group line") { model.messages(group).isNotEmpty() }
        assertFalse(model.canLeaveOnDelete(group), "Leave group is on its members' panel")

        model.deleteChat(group, leaveRoom = true)     // even if asked
        assertTrue(model.messages(group).isEmpty())
        waitFor("notice") { model.chat.notice?.startsWith("Deleted from this device.") == true }
        assertFalse(model.chat.notice!!.contains("left the room"), model.chat.notice)
        assertTrue(ops(host).none { it in setOf("leave_room", "leave_secure_group", "destroy_room",
                                                "delete_secure_group") }, ops(host).toString())
    }

    @Test
    fun whenTheServerDoesNotAnswerTheNoticeSaysSo() {
        archive = """{"ok":false,"code":"timeout","detail":"","value":null}"""
        val host = FakeHost(::answers)
        val model = signedIn(host)
        host.event("""{"type":"MessageReceived","peer":"$bob/desk","body":"x","timestamp":${System.currentTimeMillis() / 1000.0}}""")
        waitFor("message") { model.messages(bob).isNotEmpty() }
        model.deleteChat(bob)
        waitFor("notice") { model.chat.notice?.startsWith("Deleted from this device.") == true }
        assertTrue(model.chat.notice!!.contains("could not be checked"), model.chat.notice)
    }

    private fun waitFor(what: String, timeoutMs: Long = 10_000, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + timeoutMs
        while (!cond()) {
            check(System.currentTimeMillis() < end) { "timed out waiting for $what" }
            Thread.sleep(25)
        }
    }

    private fun render(model: AppModel, name: String, w: Int = 1180, h: Int = 760) {
        val scene = ImageComposeScene(w, h, Density(1f)) { App(model, onWipe = {}) }
        try {
            scene.render(0)
            val image = scene.render(500_000_000)
            val data = image.encodeToData(EncodedImageFormat.PNG) ?: return
            val dir = File("build/screens").apply { mkdirs() }
            File(dir, "$name.png").writeBytes(data.bytes)
        } finally {
            scene.close()
        }
    }
}
