// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

/**
 * Where conversation history lives.
 *
 * WHY THIS IS AN INTERFACE AND NOT A DATABASE
 * -------------------------------------------
 * Message bodies are the most sensitive thing this application handles, and
 * the project has a deliberate position on storing them:
 * `security/SecureStore.kt` declares `RecordType.MESSAGE = "otr.message"` as a
 * category that must be sealed, and `android_bridge/secure_store.py` has the
 * AES-256-GCM implementation with record-bound AAD.
 *
 * That implementation needs a data-encryption key, and on Android the key
 * comes from the app unlock (password or keyfile) that is scheduled for the
 * final build. There is no user-derived key on the device yet. So sealing is
 * not available, and the alternative -- an ordinary Room database or a JSON
 * file of plaintext message bodies -- is precisely the thing a privacy
 * application must not add casually. A plaintext history file is a permanent
 * artefact that outlives the process, survives an uninstall on some devices,
 * and is readable by anything that gets the app's data directory.
 *
 * So: the seam exists now, the in-memory implementation is what ships now, and
 * a `SealedMessageStore` drops in behind this interface when the unlock work
 * lands, with no change above it. Nothing in the UI or the ViewModel knows
 * which implementation it has.
 *
 * WHAT "PERSIST" MEANS TODAY
 * --------------------------
 * [InMemoryMessageStore] is held by the ViewModel, so history survives leaving
 * a conversation, navigating anywhere in the app, Activity recreation
 * (rotation, theme change, locale change) and reconnecting. It does NOT
 * survive the process being killed. That limit is stated rather than hidden;
 * see ANDROID_CHAT_DEVICE_TEST.md.
 *
 * KEPT AWAY FROM COMPOSE AND FROM THE TRANSPORT.
 * This interface mentions neither. A store is a place to put messages; it does
 * not know what draws them or what carries them.
 */
interface MessageStore {

    /** Every message in a conversation, oldest first. */
    fun messages(conversationId: String): List<Message>

    /**
     * Add a message, or return false if its id is already present.
     *
     * Idempotent on [Message.id], which is what makes appends safe from a
     * recomposition, a replayed event or a restarted poll. See [MessageId].
     */
    fun append(message: Message): Boolean

    /**
     * Replace a message in place, by id. Returns false if it is not there.
     *
     * Used to move an optimistic outgoing message from SENDING to its real
     * outcome without appending a second copy of it.
     */
    fun update(message: Message): Boolean

    /** The most recent message in a conversation, or null. */
    fun lastMessage(conversationId: String): Message?

    /** Every conversation id that has at least one message. */
    fun conversationIds(): Set<String>

    /** Unread count for a conversation. */
    fun unread(conversationId: String): Int

    /** Mark everything in a conversation as read. */
    fun markRead(conversationId: String)

    /** Forget everything. Used when the account changes. */
    fun clear()

    /**
     * Delete one conversation's history: every message, its unread count and,
     * for a durable store, its record and its place in the index. Returns
     * whether there was anything to delete. The user's "Delete chat".
     */
    fun delete(conversationId: String): Boolean
}

/**
 * History in memory, bounded per conversation.
 *
 * BOUNDED ON PURPOSE. An unbounded list is a memory leak with a polite name:
 * a long-running session on a phone would grow until Android killed the
 * process, taking the conversation with it. When the cap is reached the oldest
 * messages go, because the recent end is what the user is reading.
 *
 * BOUNDED IN SIZE AS WELL AS IN COUNT (J2, docs/SECURITY_ISSUES.md). A count
 * alone let one conversation hold 500 messages of 64 Ki characters each, and
 * the persistent store rewrites and reloads a conversation whole: measured
 * with a phone-sized heap (256 MB), 300 such messages from one sender left
 * the app unable to load its history at all -- out of memory at every start
 * -- and 368 ran it out of memory as they arrived. So a conversation also
 * keeps at most [MAX_CONVERSATION_CHARS] characters, oldest going first, the
 * same rule as the count; ordinary chat never comes near it (500 messages of
 * 2 Ki characters each). One conversation's sender can only push out that
 * conversation's history, never another's.
 *
 * Not thread-safe by accident -- every method synchronises. Inbound messages
 * arrive on the transport's poll and outbound ones on a ViewModel coroutine,
 * and those are different threads.
 */
class InMemoryMessageStore(
    private val perConversationLimit: Int = DEFAULT_LIMIT,
    private val perConversationChars: Int = MAX_CONVERSATION_CHARS,
) : MessageStore {

    private val lock = Any()
    private val byConversation = linkedMapOf<String, MutableList<Message>>()
    private val ids = linkedMapOf<String, MutableSet<String>>()
    private val unreadCounts = linkedMapOf<String, Int>()
    /** [weight] of everything each conversation holds. */
    private val sizes = HashMap<String, Long>()

    override fun messages(conversationId: String): List<Message> =
        synchronized(lock) {
            byConversation[conversationId]?.toList() ?: emptyList()
        }

    override fun append(message: Message): Boolean = synchronized(lock) {
        // One message larger than a whole conversation may hold is refused,
        // not kept "as the newest": kept, it made the conversation too big to
        // write or read back (J9).
        if (weight(message) > perConversationChars) return false
        val seen = ids.getOrPut(message.conversationId) { linkedSetOf() }
        if (!seen.add(message.id)) return false
        val list = byConversation.getOrPut(message.conversationId) { mutableListOf() }
        list.add(message)
        sizes[message.conversationId] =
            (sizes[message.conversationId] ?: 0L) + weight(message)
        trim(message.conversationId, list, seen)
        if (!message.outgoing && message.security != SecurityLabel.SYSTEM) {
            unreadCounts[message.conversationId] =
                (unreadCounts[message.conversationId] ?: 0) + 1
        }
        true
    }

    override fun update(message: Message): Boolean = synchronized(lock) {
        val list = byConversation[message.conversationId] ?: return false
        val index = list.indexOfFirst { it.id == message.id }
        if (index < 0) return false
        if (weight(message) > perConversationChars) return false     // J9
        val before = list[index]
        list[index] = message
        // An edit can make a conversation larger too: the same bound.
        sizes[message.conversationId] = (sizes[message.conversationId] ?: 0L) -
            weight(before) + weight(message)
        ids[message.conversationId]?.let { trim(message.conversationId, list, it) }
        true
    }

    /** Oldest first, until [conversationId] is within both bounds. The newest
     *  message always stays, however large: it is what just arrived. */
    private fun trim(conversationId: String, list: MutableList<Message>,
                     seen: MutableSet<String>) {
        var size = sizes[conversationId] ?: 0L
        while (list.size > perConversationLimit ||
               (size > perConversationChars && list.size > 1)) {
            val dropped = list.removeAt(0)
            seen.remove(dropped.id)
            size -= weight(dropped)
        }
        sizes[conversationId] = size
    }

    override fun lastMessage(conversationId: String): Message? =
        synchronized(lock) { byConversation[conversationId]?.lastOrNull() }

    override fun conversationIds(): Set<String> =
        synchronized(lock) { byConversation.keys.toSet() }

    override fun unread(conversationId: String): Int =
        synchronized(lock) { unreadCounts[conversationId] ?: 0 }

    override fun markRead(conversationId: String) {
        synchronized(lock) { unreadCounts[conversationId] = 0 }
    }

    override fun clear() {
        synchronized(lock) {
            byConversation.clear()
            ids.clear()
            unreadCounts.clear()
            sizes.clear()
        }
    }

    override fun delete(conversationId: String): Boolean = synchronized(lock) {
        ids.remove(conversationId)
        unreadCounts.remove(conversationId)
        sizes.remove(conversationId)
        byConversation.remove(conversationId) != null
    }

    /**
     * Put back an unread count that was persisted.
     *
     * NOT on [MessageStore], and not for general use: it exists so
     * [PersistentMessageStore] can restore what it wrote, and nothing above
     * the storage layer should be able to set this number directly.
     *
     * Rehydrating replays every message through `append`, which counts each
     * inbound one as unread -- so without this, a conversation the user had
     * already read came back with a badge on it after every restart, and one
     * they had half-read came back fully unread.
     */
    internal fun restoreUnread(conversationId: String, count: Int) {
        synchronized(lock) {
            unreadCounts[conversationId] = count.coerceAtLeast(0)
        }
    }

    companion object {
        /**
         * Messages kept per conversation.
         *
         * Enough that scrolling back through a day's conversation works;
         * small enough that a hundred conversations cannot exhaust a phone.
         */
        const val DEFAULT_LIMIT = 500

        /**
         * Characters kept per conversation, every stored field counted (see
         * [weight]): 1 Mi, at most a few MB in memory and on disk. J2.
         */
        const val MAX_CONVERSATION_CHARS = 1 shl 20

        /** What [message] costs to hold: the characters of every text field
         *  the codec writes, in UTF-16 units. */
        fun weight(message: Message): Long {
            var n = message.id.length + message.conversationId.length +
                message.body.length + message.sender.length +
                message.wireId.length + message.replyTo.length +
                message.replyPreview.length + message.author.length +
                message.voicePath.length + message.filePath.length
            for ((who, emojis) in message.reactions) {
                n += who.length
                for (e in emojis) n += e.length
            }
            return n.toLong()
        }
    }
}
