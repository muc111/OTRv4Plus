// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

import org.otrv4plus.android.crypto.Verification
import org.otrv4plus.android.crypto.TransferUi

import org.otrv4plus.android.bridge.CallState
import org.otrv4plus.android.crypto.CallAlert
import org.otrv4plus.android.bridge.ConnectionStatus
import org.otrv4plus.android.bridge.Contact
import org.otrv4plus.android.bridge.OtrEvent
import org.otrv4plus.android.bridge.PeerPresence
import org.otrv4plus.android.bridge.SecurityState
import org.otrv4plus.android.bridge.SmpState
import org.otrv4plus.android.bridge.Subscription
import org.otrv4plus.android.bridge.SendOutcome

/**
 * What the chat DECIDES, separated from how Android is told about it.
 *
 * Which conversation an inbound message belongs to, whether presence is known,
 * whether a message is appended once, what a send outcome means: plain Kotlin
 * over plain data classes, with no Compose, Looper or coroutines, so JVM tests
 * drive every rule directly (and the desktop app shares it).
 *
 * [ChatViewModel] owns one of these and does the Android half: polling, the
 * coroutine scope, and telling Compose when to look again.
 *
 * SECURITY BOUNDARY
 * -----------------
 * Nothing here decides whether a conversation is secure. Security comes from
 * the engine, via [Contact.security], and is recorded onto a message as it
 * arrives. There is no path from "we are connected" to "this is encrypted".
 */
class ChatState(
    private val store: MessageStore = InMemoryMessageStore(),
) {

    /** Roster entries as the engine reports them, keyed by bare JID. */
    private val contacts = LinkedHashMap<String, Contact>()

    private val drafts = HashMap<String, String>()

    private var outgoingSequence = 0L

    /**
     * Whose conversation this is.
     *
     * The store enforces the boundary for anything that reaches a disk; this
     * field closes it for the state that never does -- the roster, drafts,
     * the open conversation, the unread badge -- so none of it survives a
     * sign-in as another account (this object is a service singleton).
     */
    var account: AccountScope = AccountScope.NONE
        private set

    /**
     * Bind to an account, dropping everything belonging to the last one.
     *
     * ONE CALL, and everything goes in it: the store is rebound, the roster
     * is emptied, the drafts are dropped, the open conversation is closed and
     * the connection view is reset. A partial boundary is not a boundary —
     * leaving the roster behind would show Dave a list of Bob's contacts even
     * with Bob's messages correctly gone.
     *
     * Binding to the same account is a no-op, so a reconnect does not discard
     * a half-typed message.
     */
    fun bindAccount(next: AccountScope) {
        if (next == account) return
        account = next
        rooms.clear()
        joiningRooms.clear()
        ownedRooms.clear()
        serverAdmin = false
        contacts.clear()
        drafts.clear()
        openConversation = null
        connection = ConnectionStatus()
        link = Link.UNKNOWN
        readFailure = null
        notice = null
        strangerLimitNoted = false
        droppedEvents = 0
        outgoingSequence = 0L
        // Who asked to watch BOB is not Dave's business, and a banner left
        // behind here would name a stranger to the new account and offer to
        // grant them Dave's presence.
        subscriptionRequests.clear()
        // Verification is per account AND per peer. Carrying a VERIFIED into
        // the next account would show somebody else's identity check as this
        // account's, which is the one claim this application must never make
        // wrongly.
        smpStates.clear()
        smpSteps.clear()
        sessionStates.clear()
        verifiedAt.clear()
        capabilities.clear()
        chatStates.clear()
        discovery = null
        welcome = org.otrv4plus.android.bridge.WelcomeView.NONE
        // A call belongs to the account that placed it. Carrying one into the
        // next account would show somebody else's conversation as in a call.
        // A call ringing for the old account must stop ringing for the new
        // one: its notification would otherwise sit in the shade inviting a
        // different person to answer somebody else's call.
        if (callStates.values.any { it == CallState.RINGING }) {
            ringChanges.add(CallAlert.Change.STOP)
        }
        callStates.clear()
        // An offer from the last account's peer is not this account's to
        // answer.
        fileOffers.clear()
        postLogin.onSignedOut()
        savedContacts.bind(next)
        deleted.bind(next)
        (store as? PersistentMessageStore)?.bind(next)
    }

    /**
     * Whether a message that arrived for [forAccount] may be accepted.
     *
     * The ingestion guard. A listener belonging to a session that has been
     * replaced can still deliver — the callback is held by the old client, not
     * by us — and without this its message lands in whoever is signed in now.
     */
    fun accepts(forAccount: AccountScope): Boolean =
        account.isAuthenticated && forAccount == account

    /** Which conversation is open, or null for the list. A JID, never an
     *  object: navigation state must not hold anything mutable or live. */
    var openConversation: String? = null
        private set

    /**
     * Whether the user can actually see the screen.
     *
     * Needed because [openConversation] now outlives the UI. This state is
     * owned by the service, so "alice's conversation is open" stays true after
     * the user puts the phone in their pocket -- and a message arriving then
     * was being marked READ, because the only question asked was whether that
     * conversation was open. The unread badge was gone before they ever
     * looked, which is worse than a missing notification: nothing afterwards
     * says a message was there.
     */
    var uiVisible: Boolean = false
        private set

    /** The transport's own view. Only meaningful when [link] is [Link.OK]. */
    var connection: ConnectionStatus = ConnectionStatus()
        private set

    /**
     * Whether we are managing to READ the bridge at all.
     *
     * "We have not heard" is its own answer: failing to ask must never be
     * shown as "Not connected". Only [Link.OK] plus a transport that says so
     * may claim a disconnection.
     */
    var link: Link = Link.UNKNOWN
        private set

    /**
     * A stable code for the last failed read, or null.
     *
     * A CODE, never exception text: a `PyException` crossing Chaquopy carries
     * the engine's own message, which can quote what it was handling. This is
     * for telling a developer which call is failing, and it must not become a
     * route for engine text to reach a screen.
     */
    var linkFailure: String? = null
        private set

    /** How many events the bounded queue discarded. A gap is worth saying. */
    var droppedEvents: Int = 0
        private set

    /** A blocking warning the user must acknowledge, or null. */
    var fingerprintAlert: OtrEvent.FingerprintChanged? = null
        private set

    /**
     * People who have asked to see this account's presence, oldest first.
     *
     * NOT blocking, unlike [fingerprintAlert]. A fingerprint change means the
     * person you are talking to may not be who you think; a subscription
     * request means somebody wants to know when you are online. Treating the
     * second like the first trains people to dismiss the first.
     *
     * A LIST rather than a single slot, because two requests arriving while
     * the screen is away is ordinary and the second must not silently replace
     * the first — that would leave one person waiting forever on a question
     * the user was never shown.
     */
    private val subscriptionRequests =
        ArrayList<OtrEvent.SubscriptionRequested>()

    /** The pending requests, for the screen to render. A copy, not the list:
     *  this object is owned by the service and read from the UI thread. */
    val pendingSubscriptions: List<OtrEvent.SubscriptionRequested>
        get() = subscriptionRequests.toList()

    /**
     * Record a request, unless the same peer already has one outstanding.
     *
     * DEDUPED BY PEER. A `subscribe` presence is retransmitted by servers and
     * resent by clients, and without this one persistent asker becomes a
     * column of identical banners the user has to clear one at a time.
     *
     * Not recorded at all when nothing is signed in: a request arriving in the
     * window between the process starting and an identity being established
     * belongs to no account, and the only safe thing to do with it is nothing.
     *
     * BOUNDED (docs/SECURITY_ISSUES.md P5, 2026-12-30): at most
     * [MAX_PENDING_SUBSCRIPTIONS] askers are held. The engine already reports
     * at most that many per connection; this holds across reconnections too.
     * A request past the cap is not recorded: it stays pending on the server,
     * which offers it again at the next sign-in, and answering one makes room.
     */
    fun noteSubscription(event: OtrEvent.SubscriptionRequested): Boolean {
        if (!account.isAuthenticated) return false
        val jid = bare(event.peer)
        if (jid.isEmpty()) return false
        if (subscriptionRequests.any { bare(it.peer) == jid }) return false
        if (subscriptionRequests.size >= MAX_PENDING_SUBSCRIPTIONS) return false
        subscriptionRequests.add(event)
        return true
    }

    /**
     * Drop a request once it has been answered or dismissed.
     *
     * Removed whatever the answer was, and whether or not the stanza left the
     * device. A request that stays on screen after the user has answered it
     * reads as the answer not having worked, and the remedy for a failed
     * answer is the banner coming back on the next request, not one that never
     * goes away.
     */
    fun clearSubscription(jid: String) {
        val wanted = bare(jid)
        subscriptionRequests.removeAll { bare(it.peer) == wanted }
    }

    // -- what the poll loop feeds in -----------------------------------------

    /** The transport answered: this is its view. */
    fun applyConnection(status: ConnectionStatus) {
        connection = status
        link = Link.OK
        linkFailure = null
    }

    /**
     * The status read itself failed, so we do not know the connection state.
     *
     * The last known [connection] is deliberately KEPT rather than reset to a
     * disconnected default. Overwriting it would be inventing the answer we
     * just failed to obtain, and the direction it invents -- "not connected"
     * -- is the one that stops the user sending.
     */
    fun noteLinkFailure(code: String) {
        link = Link.FAILING
        linkFailure = code
    }

    /**
     * The most recent failing read of ANY of the four, or null if all four
     * answered.
     *
     * Separate from [link] because a roster that will not load is worth
     * telling somebody about even while the connection reads fine -- that is
     * the exact combination that made the contact list look empty on a working
     * stream, and it was invisible because every failure was swallowed.
     */
    var readFailure: String? = null
        private set

    fun noteReadFailure(code: String?) {
        readFailure = code
    }

    /** A notice from the last roster change, or null. Cleared once shown. */
    var notice: String? = null
        private set

    fun note(message: String?) {
        notice = message
    }

    /**
     * What the server's administrator restricts on this account, in a
     * sentence, as the server last answered ("" when nothing, or when the
     * server does not answer the restriction query). For the profile screen.
     */
    var accountRestriction: String = ""
        private set

    fun dismissNotice() {
        notice = null
    }

    fun applyDropped(count: Int) {
        droppedEvents = count
    }

    /**
     * What has finished since authentication. Observed, never gated on.
     *
     * Exists so an empty conversation list can say which empty it is: "the
     * server says you have no contacts" or "the roster has not arrived yet".
     * Without it the two render identically, which is what made a handset
     * report of "contacts do not appear" unanswerable without a log.
     */
    val postLogin = PostLogin()

    /**
     * People this device chose to remember. NOT the roster.
     *
     * The server owns subscription and presence; this owns one local fact,
     * "this account asked to keep this JID". Kept apart so a tap on this
     * phone can never be rendered as something the server confirmed.
     */
    var savedContacts = SavedContacts(null)
        private set

    /** Conversations the user deleted; see [DeletedConversations]. */
    var deleted = DeletedConversations(null)
        private set

    /** Give the saved-contact and deleted-conversation records somewhere to persist. */
    fun bindVault(vault: org.otrv4plus.android.security.Vault?) {
        savedContacts = SavedContacts(vault)
        savedContacts.bind(account)
        deleted = DeletedConversations(vault) { now() }
        deleted.bind(account)
    }

    /**
     * Sign out: forget this account's device-side records other than the
     * history, which the message store forgets itself. Before this, Sign out
     * left the saved-contact list behind although the documentation said it
     * went with the account.
     */
    fun forgetAccountRecords() {
        savedContacts.forgetAccount()
        deleted.forgetAccount()
    }

    /**
     * "Delete chat": this conversation's history, draft and unread count,
     * from memory and from the vault, and the row stays gone until the
     * conversation has something in it again. See [ChatDeletion] for what
     * it does not do -- it removes no contact, destroys no room and deletes
     * nothing on the server. Returns whether there was history to delete.
     */
    fun deleteConversation(jid: String): Boolean {
        val bare = bare(jid)
        if (bare.isEmpty() || !account.isAuthenticated) return false
        val had = store.delete(bare)
        drafts.remove(bare)
        if (openConversation == bare) openConversation = null
        deleted.add(bare)
        return had
    }

    /**
     * This conversation's messages, from memory and from the vault -- after
     * Make Chat Deniable ([org.otrv4plus.android.crypto.DeniableChat.apply]),
     * so that only the new session's messages are shown. Unlike
     * [deleteConversation] the conversation goes on: it stays open, its row
     * and draft stay. Returns whether there was history to delete.
     */
    fun clearHistory(jid: String): Boolean {
        val bare = bare(jid)
        if (bare.isEmpty() || !account.isAuthenticated) return false
        return store.delete(bare)
    }

    /** Whether [jid]'s stored history is room traffic: lines carry a sender nick. */
    private fun storedAsRoom(jid: String): Boolean =
        store.messages(jid).any { it.sender.isNotEmpty() }

    /**
     * Replace the roster with what the engine just reported.
     *
     * Entries that vanished are dropped from the contact map but NOT from the
     * store: a conversation outlives the roster entry, and deleting history
     * because somebody unsubscribed would be destroying data the user did not
     * ask to lose.
     *
     * The ROSTER REMAINS AUTHORITATIVE. Locally saved contacts are not merged
     * in here and do not survive being absent from it as roster entries --
     * they surface through [conversations] as rows with `saved = false`, so
     * somebody remembered on this device but not confirmed by the server is
     * visible and is not described as confirmed.
     *
     * Keyed through [bare], like everything else here: the roster is unioned
     * with the message store in [conversations], and two spellings of one
     * person would be two rows with separate history.
     */
    /**
     * The person behind someone else's message in a SECURE GROUP, for "Add
     * to contacts" and "Message privately" on that message.
     *
     * Only [Message.author]: the bare JID MLS authenticated as the writer.
     * Never the room nickname, which the room assigns and anyone can pick --
     * adding a contact by nickname would add whoever the room says. So an
     * ordinary room's messages, our own, and anything without an
     * authenticated author offer nothing. Null in every such case.
     */
    fun memberOf(m: Message): String? {
        if (m.outgoing || m.retracted || m.security == SecurityLabel.SYSTEM) return null
        val who = bare(m.author)
        if (who.isEmpty() || '@' !in who || who == bare(account.bareJid)) return null
        return who
    }

    /** Whether [jid] is on our roster already. */
    fun isContact(jid: String): Boolean = bare(jid) in contacts

    fun applyRoster(roster: List<Contact>) {
        for (contact in roster) {
            val jid = bare(contact.jid)
            contacts[jid] = contact
            // A poll is a read of the engine, but it may have been taken
            // before an event this side already applied. So it may END a
            // session (PLAINTEXT, a changed key) -- the fail-safe direction --
            // and may pull a verified session back to merely ENCRYPTED once
            // the verification is older than VERIFIED_POLL_GRACE_MS.
            //
            // Not never. Device report 2026-11-11: after "Publish Chat Keys"
            // and the new session that followed, the Chats list still said
            // Verified while the conversation (which asks the engine) said
            // to verify again. A downgrade that did not arrive as an event
            // was refused from every poll after it, so "Verified" stayed for
            // as long as the app ran -- the one claim this app must not make.
            val known = sessionStates[jid]
            val lagging = known == SecurityState.SMP_VERIFIED &&
                contact.security == SecurityState.ENCRYPTED &&
                (verifiedAt[jid]?.let { now() - it < VERIFIED_POLL_GRACE_MS } ?: false)
            if (!lagging) {
                sessionStates[jid] = contact.security
                // Only a downgrade ends a run's VERIFIED: a run that has just
                // finished may be recorded before its level's event arrives.
                if (known == SecurityState.SMP_VERIFIED) invalidateStaleVerification(jid)
            }
            if (contact.security == SecurityState.PLAINTEXT ||
                contact.security == SecurityState.FINGERPRINT_MISMATCH) {
                smpStates.remove(jid)
            }
        }
        val present = roster.map { bare(it.jid) }.toSet()
        contacts.keys.retainAll { it in present }
        if (canSend()) {
            postLogin.onAuthenticated()
            postLogin.onRoster(roster.size)
        }
    }

    /**
     * Apply one event from the engine.
     *
     * Returns whether a NEW inbound message was stored, which is what decides
     * whether the user gets a notification. False for a duplicate the store
     * rejected: a peer who resends must not be able to buzz the phone again,
     * and false for every other kind of event, which the UI shows without
     * interrupting anybody.
     */
    fun handle(event: OtrEvent): Boolean {
        return when (event) {
            is OtrEvent.MessageReceived -> receive(event)
            // Ticks: never a notification.
            is OtrEvent.MessageDelivered -> { markDelivered(event.peer, event.messageId); false }
            // Refused by the server (a restriction on this account): the
            // bubble says "not sent", the conversation and the banner say why.
            is OtrEvent.MessageBlocked -> { markBlocked(event); false }
            // At sign-in, from a server that answers the restriction query:
            // on the profile screen, and on the banner when it says anything.
            is OtrEvent.AccountRestricted -> {
                accountRestriction = event.text
                if (event.text.isNotEmpty()) note(event.text)
                false
            }
            is OtrEvent.RoomMessageAcked -> { ackRoom(event); false }
            is OtrEvent.MessageDisplayed -> { markSeenUpTo(event.peer, event.messageId); false }
            // Written by us elsewhere: stored, never announced.
            is OtrEvent.MessageSentElsewhere -> receiveElsewhere(event)
            is OtrEvent.ChatStateChanged -> {
                noteChatState(event)
                false
            }
            is OtrEvent.HistorySynced -> false
            // A correction, deletion or reaction: shown, never announced.
            is OtrEvent.MessageChanged -> {
                applyChange(event.peer, event.action, event.targetId, event.body,
                            event.emojis, event.outgoing, event.sender, event.senderIdentity)
                false
            }
            // Stored, never announced: a busy room would otherwise buzz the
            // phone for every line strangers type. The unread count still
            // shows it.
            is OtrEvent.RoomMessageReceived -> {
                receiveRoom(event)
                false
            }
            is OtrEvent.FingerprintChanged -> {
                fingerprintAlert = event
                // A changed key ends whatever the old one verified.
                val peer = bare(event.peer)
                sessionStates[peer] = SecurityState.FINGERPRINT_MISMATCH
                invalidateStaleVerification(peer)
                false
            }
            // CONSUMED NOW. The bridge has emitted this on every level change
            // and `ChaquopyOtrCore` has decoded it, and this `when` dropped it
            // -- so the only security this side knew was the ROSTER POLL's.
            // A peer not on the roster was plaintext here however encrypted
            // and verified the session was, which hid the call and file
            // controls; a peer on it lagged by a poll.
            is OtrEvent.SessionChanged -> {
                val peer = bare(event.peer)
                sessionStates[peer] = event.security
                if (event.security == SecurityState.SMP_VERIFIED) verifiedAt[peer] = now()
                invalidateStaleVerification(peer)
                false
            }
            // Returns false: this is not a new message and must not buzz the
            // phone. Somebody asking to see your presence is worth a banner
            // when you next look, not a notification that interrupts you.
            is OtrEvent.SubscriptionRequested -> {
                noteSubscription(event)
                false
            }
            // J7. Not a message: the alert, if any, is [attentionFor]'s.
            is OtrEvent.HandshakeRequested -> {
                noteHandshakeRequest(event)
                false
            }
            // Verification moved: recorded now rather than on the next roster
            // poll, so an incoming request shows at once. Returns false -- not
            // a message, and a peer must not be able to make the phone buzz
            // by running SMP. Keyed through `bare` (see [conversations]).
            is OtrEvent.SmpProgressed -> {
                smpStates[bare(event.peer)] = event.progress.state
                smpSteps[bare(event.peer)] = event.progress.step to event.progress.total
                false
            }
            is OtrEvent.SmpFinished -> {
                smpStates[bare(event.peer)] = event.state
                if (event.state == SmpState.VERIFIED) verifiedAt[bare(event.peer)] = now()
                smpSteps.remove(bare(event.peer))
                false
            }
            // Recorded, and NOT a notification. `ChaquopyOtrCore` has decoded
            // this event since it was written and nothing consumed it, so the
            // call screen had no way to learn that a call had moved. Returns
            // false for the same reason the verification events do: a peer
            // able to buzz the phone by starting a call is a peer with a way
            // to ring somebody at will, and the ringing UI is the ring.
            is OtrEvent.CallChanged -> {
                val peer = bare(event.peer)
                val previous = callStates[peer] ?: CallState.IDLE
                if (event.state == CallState.IDLE) callStates.remove(peer)
                else callStates[peer] = event.state
                // Queued rather than returned: `handle`'s answer means "a new
                // MESSAGE was stored", and a ringing call is not a message.
                // The service reads these separately and rings for them.
                CallAlert.change(previous, event.state)?.let(ringChanges::add)
                false
            }
            // An offer IS announced: it is the one file event the user has
            // to act on, and only an SMP-verified peer can make one (the
            // engine drops offers from anybody else before they exist).
            is OtrEvent.FileTransferChanged -> noteTransfer(event)
            // A voice note is a message, not a file.
            is OtrEvent.VoiceNoteReceived -> receiveVoiceNote(event)
            // An invitation is worth a banner, not a buzz: returned false.
            is OtrEvent.GroupInvited -> {
                val room = bare(event.room)
                // Also for a group we are in: a member invited us again because
                // our copy stopped working for them (see GroupText "reinvited").
                if (room.isNotEmpty()) groupInvites[room] = event
                false
            }
            is OtrEvent.GroupEntryRequested -> {
                noteEntryRequest(event)
                false
            }
            is OtrEvent.GroupChanged -> {
                noteGroupChange(event)
                false
            }
            // A capability, not a security state: stored and shown, never
            // announced.
            is OtrEvent.CapabilityChanged -> {
                capabilities[bare(event.peer)] = event.state
                false
            }
            // Lines that waited for the conversation have gone: the oldest
            // [count] still queued, in order. Labelled with what actually
            // happened -- encrypted, or in the clear for a contact without
            // OTRv4+.
            is OtrEvent.KeysPublished -> {
                keysPublished(event)
                false
            }
            is OtrEvent.QueuedSent -> {
                promoteQueued(bare(event.peer), event.count, event.encrypted)
                true
            }
            // Every failure says something, or is deliberately quiet
            // (FailureText).
            is OtrEvent.Failed -> {
                FailureText.text(event.code, event.peer)?.let { note(it) }
                false
            }
            else -> false
        }
    }

    /**
     * Someone published this conversation's keys on purpose (owner,
     * 2026-10-27: "wipe all chat history behind this print") and they are
     * out. Its messages from before [OtrEvent.KeysPublished.beforeMs] go, from
     * memory and from the vault; one line says so; what came after (the new
     * session's messages) stays, below it.
     */
    private fun keysPublished(event: OtrEvent.KeysPublished) {
        val peer = bare(event.peer)
        if (peer.isEmpty() || !account.isAuthenticated) return
        val keep = store.messages(peer).filter { it.at > event.beforeMs }
        store.delete(peer)
        store.append(Message(
            id = "keys:${event.beforeMs}:${event.by}",
            conversationId = peer,
            body = org.otrv4plus.android.crypto.DeniableChat.published(event.by, event.group),
            outgoing = false,
            at = event.beforeMs,
            sendState = SendState.NONE,
            security = SecurityLabel.SYSTEM,
        ))
        for (m in keep) store.append(m)
        deleted.restore(peer)
    }

    // -- file transfers --------------------------------------------------------

    /** Incoming offers nobody has answered, oldest first. Keyed by transfer id. */
    private val fileOffers = LinkedHashMap<String, OtrEvent.FileTransferChanged>()

    /** What the incoming-file prompt shows. Never auto-accepted. */
    val pendingFileOffers: List<OtrEvent.FileTransferChanged>
        get() = fileOffers.values.toList()

    /** The prompt was answered (Accept or Decline) or put aside. */
    fun dismissFileOffer(transferId: String) {
        fileOffers.remove(transferId)
    }

    /**
     * Record where a transfer has got to. Endings (and SENT) become a line in
     * the conversation, persisted with the history, with a stable id so a
     * repeated event is one line, not two. Returns true only for a NEW
     * incoming offer.
     */
    private fun noteTransfer(event: OtrEvent.FileTransferChanged): Boolean {
        val peer = bare(event.peer)
        // A voice note is taken without asking and becomes a bubble
        // ([receiveVoiceNote], [addOutgoingVoiceNote]): no offer, and no
        // "file received" line. Only a failure is worth a line.
        if (VoiceNotes.looksLikeNote(event.filename)) {
            fileOffers.remove(event.transferId)
            if (event.state != TransferUi.State.FAILED || peer.isEmpty()) return false
            val added = store.append(Message(
                id = "file:${event.transferId}:${event.state}",
                conversationId = peer,
                body = if (event.outgoing) "Voice note not delivered." else "A voice note could not be received.",
                outgoing = false,
                at = now(),
                sendState = SendState.NONE,
                security = SecurityLabel.SYSTEM,
            ))
            if (added) deleted.restore(peer)
            return false
        }
        var announce = false
        if (event.state == TransferUi.State.OFFERED && !event.outgoing) {
            announce = fileOffers.put(event.transferId, event) == null
        } else {
            fileOffers.remove(event.transferId)
        }
        val line = TransferUi.statusLine(event.state, event.outgoing,
                                         event.filename, event.reason)
        if (line != null && peer.isNotEmpty()) {
            val added = store.append(Message(
                id = "file:${event.transferId}:${event.state}",
                conversationId = peer,
                body = line,
                outgoing = false,
                at = now(),
                sendState = SendState.NONE,
                security = SecurityLabel.SYSTEM,
                // A received, verified file: the line opens it (owner,
                // 2026-10-24: "it should allow me to open and view image
                // within the app").
                filePath = if (!event.outgoing && event.state == TransferUi.State.RECEIVED)
                    event.path else "",
            ))
            if (added) deleted.restore(peer)
        }
        return announce
    }

    /** A received voice note, as a message that plays. Announced like any
     *  message: only a verified contact (or a secure group's member) can
     *  send one. */
    private fun receiveVoiceNote(event: OtrEvent.VoiceNoteReceived): Boolean {
        val peer = bare(event.peer)
        if (peer.isEmpty() || event.path.isEmpty()) return false
        val room = isRoom(peer) || isSecureRoom(peer)
        val added = store.append(Message(
            id = "voice:${event.transferId}",
            conversationId = peer,
            body = VoiceNotes.BODY,
            outgoing = false,
            at = now(),
            sendState = SendState.NONE,
            security = SecurityLabel.ENCRYPTED,
            sender = if (room) event.sender.substringBefore('@') else "",
            author = if (room) event.sender.lowercase() else "",
            voicePath = event.path,
        ))
        if (added) deleted.restore(peer)
        if (added && uiVisible && openConversation == peer) store.markRead(peer)
        return added
    }

    /** A voice note we sent, kept (sealed) at [path] so it can be replayed. */
    fun addOutgoingVoiceNote(jid: String, path: String): Message? {
        val peer = bare(jid)
        if (peer.isEmpty()) return null
        val m = Message(
            id = "voice:sent:${path.substringAfterLast('/')}:${now()}",
            conversationId = peer,
            body = VoiceNotes.BODY,
            outgoing = true,
            at = now(),
            sendState = SendState.SENT,
            security = SecurityLabel.ENCRYPTED,
            voicePath = path,
        )
        if (!store.append(m)) return null
        deleted.restore(peer)
        return m
    }

    /**
     * The latest verification state per peer, from events.
     *
     * Not a second source of truth — the engine is, and `contacts` carries
     * its answer on every roster poll. This is the same answer arriving
     * sooner, and [conversations] prefers it for exactly that reason. It is
     * cleared with the account like everything else keyed by peer.
     *
     * NOTHING CRYPTOGRAPHIC IS HELD HERE. A coarse state name per JID, and no
     * passphrase, no proof state, no key material — those never leave Rust.
     */
    private val smpStates = mutableMapOf<String, SmpState>()

    /** The SMP exchange's step (of its total) per peer while it runs, for
     *  the progress bar. Two counters, nothing of the proof. */
    private val smpSteps = mutableMapOf<String, Pair<Int, Int>>()

    /** (step, total) of a verification under way with [jid], or null. */
    fun smpSteps(jid: String): Pair<Int, Int>? = smpSteps[bare(jid)]

    /**
     * The engine's security level per peer: from events as they happen and
     * from every roster poll, whichever is later. Keyed by [bare]. A coarse
     * enum per JID and nothing else.
     */
    private val sessionStates = mutableMapOf<String, SecurityState>()

    /** When each peer's verification last arrived as an EVENT (wall clock,
     *  ms). Only to tell a poll taken just before it from a later one. */
    private val verifiedAt = mutableMapOf<String, Long>()

    /** OTRv4Plus capability per bare JID, from the transport's events. */
    private val capabilities = mutableMapOf<String, String>()

    fun capabilityOf(jid: String): String = capabilities[bare(jid)] ?: "unknown"

    /**
     * The server's last answer to "who is online", or null before one.
     *
     * Only ever what the server said (`OnlineDiscovery`). Dropped when the
     * account changes and whenever our own stream is down: a list of who was
     * online over a connection that has since died is a stale claim.
     */
    var discovery: org.otrv4plus.android.bridge.OnlineDiscovery? = null
        private set

    fun applyDiscovery(result: org.otrv4plus.android.bridge.OnlineDiscovery?) {
        discovery = if (account.isAuthenticated) result else null
    }

    /** The Welcome room, as last read from the bridge. */
    var welcome: org.otrv4plus.android.bridge.WelcomeView =
        org.otrv4plus.android.bridge.WelcomeView.NONE
        private set

    fun applyWelcome(view: org.otrv4plus.android.bridge.WelcomeView) {
        welcome = if (account.isAuthenticated) view
                  else org.otrv4plus.android.bridge.WelcomeView.NONE
        // A room, so it renders as one: plaintext group chat, never OTR.
        if (welcome.joined && welcome.room.isNotBlank()) noteRoom(welcome.room)
    }

    /**
     * Who is discoverably online: the Welcome room's revealed occupants (the
     * primary source for ordinary accounts) plus the server's own list where
     * an admin account may read it. Empty while our stream is down.
     */
    fun discoveredOnline(): Set<String> {
        if (!canSend()) return emptySet()
        val fromServer = discovery?.users?.map { bare(it) } ?: emptyList()
        val fromWelcome = if (welcome.joined) welcome.people.map { bare(it) }
                          else emptyList()
        return (fromServer + fromWelcome).filter { it.isNotEmpty() }.toSet()
    }

    /**
     * The one list of people: roster, requests, and who the server says is
     * online, each once. See [OnlineUsers.directory].
     */
    fun directory(): List<OnlineUsers.Entry> = OnlineUsers.directory(
        conversations = conversations(),
        requests = pendingSubscriptions,
        discovered = discoveredOnline(),
        self = account.bareJid,
        isRoom = { isRoom(it) || isSecureRoom(it) },
    )

    /**
     * A VERIFIED that the session no longer carries is dropped. Verification
     * is a property of the session it ran in: when that session ends
     * (PLAINTEXT), is replaced by a fresh unverified one (ENCRYPTED), or its
     * key changes (FINGERPRINT_MISMATCH), a VERIFIED left in this map would be
     * a stale claim -- the one this app must never make.
     */
    private fun invalidateStaleVerification(peer: String) {
        // Called for EVENTS, which arrive in the engine's order: a level
        // other than SMP_VERIFIED after a verification means that session
        // is over or was replaced.
        if (sessionStates[peer] != SecurityState.SMP_VERIFIED &&
            smpStates[peer] == SmpState.VERIFIED) {
            smpStates.remove(peer)
        }
    }

    /**
     * Where each peer's call has got to, from events.
     *
     * NOT a second state machine. `otrv4plus_voice.VoiceCallManager` owns the
     * call, validates every transition and is the only thing that can move
     * one; this is the latest answer it gave, so the screen has something to
     * render between polls.
     *
     * NOTHING CRYPTOGRAPHIC IS HELD HERE. A coarse state name per JID -- no
     * media key, no epoch, no destination. Those never leave Rust and the I2P
     * destination never leaves the call manager.
     *
     * Entries are REMOVED on IDLE rather than stored, so a finished call
     * leaves no row behind and `callState` falls back to IDLE by absence.
     */
    private val callStates = mutableMapOf<String, CallState>()

    /**
     * Ring changes not yet acted on, oldest first. See [CallAlert] for why
     * a RINGING call may ring the phone when nothing else in this class may.
     */
    private val ringChanges = mutableListOf<CallAlert.Change>()

    /** Take, and clear, the ring changes since the last call. */
    fun takeRingChanges(): List<CallAlert.Change> {
        val taken = ringChanges.toList()
        ringChanges.clear()
        return taken
    }

    /** Where [jid]'s call has got to. IDLE when there is no call. */
    fun callState(jid: String): CallState =
        callStates[bare(jid)] ?: CallState.IDLE

    /** Whether any call is in progress (ringing, connecting or live). */
    fun anyCall(): Boolean = callStates.values.any { it != CallState.IDLE && it != CallState.ENDED }

    /** A call that needs the microphone: a 1:1 call under way, or a group
     *  call we are in and have not paused. */
    fun usingMicrophone(): Boolean =
        anyCall() || groupCalls.values.any { it.inCall && !it.paused }

    /** Who is calling us right now (RINGING is only ever incoming), for a
     *  prompt that shows whichever screen is open. */
    fun ringingPeers(): List<String> =
        callStates.filterValues { it == CallState.RINGING }.keys.sorted()

    /**
     * An inbound message, routed by the SENDER'S JID.
     *
     * Routed, not appended to whatever is open. A message from carol while
     * bob's conversation is on screen belongs to carol, and putting it in bob's
     * would be showing the user someone else's words under the wrong name --
     * and, worse, under bob's security label.
     *
     * Returns whether it was stored, which is false for a duplicate.
     */
    // -- rooms ---------------------------------------------------------------

    /**
     * Conversations that are ROOMS. A room's text is plaintext group chat;
     * the conversation screen shows who wrote each line, says the room is
     * not end-to-end encrypted, and offers no encryption, verification,
     * call or file. Learned when a room is opened and from its messages.
     */
    private val rooms = mutableSetOf<String>()

    fun noteRoom(jid: String) { rooms.add(bare(jid)) }

    /** Joined, or heard from, in this session: leaving has something to do. */
    fun inRoomThisSession(jid: String): Boolean = bare(jid) in rooms

    /** We left [jid]. Its stored history, if any, still reads as a room. */
    fun forgetRoom(jid: String) { rooms.remove(bare(jid)) }

    /**
     * In a room joined this session, OR history that is room traffic. The
     * second half is what keeps a room a room after a restart: membership is
     * forgotten with the stream, and without it a room's stored history came
     * back looking like a one-to-one conversation with the room's address.
     */
    fun isRoom(jid: String): Boolean = bare(jid) in rooms || storedAsRoom(bare(jid))

    // -- secure groups ---------------------------------------------------------

    /** Rooms that are OTRv4Plus secure groups (MLS), as the engine reported. */
    private val secureRooms = mutableSetOf<String>()

    /** Invitations waiting for an answer, by room. Never auto-accepted. */
    private val groupInvites = LinkedHashMap<String, OtrEvent.GroupInvited>()

    fun isSecureRoom(jid: String): Boolean = bare(jid) in secureRooms || bare(jid) in joiningRooms

    /** Each secure group's verification and call, as last read from the engine. */
    private val groupVerify = HashMap<String, org.otrv4plus.android.bridge.GroupVerifyState>()
    private val groupCalls = HashMap<String, org.otrv4plus.android.bridge.GroupCallState>()

    fun groupVerifyState(room: String): org.otrv4plus.android.bridge.GroupVerifyState =
        groupVerify[bare(room)] ?: org.otrv4plus.android.bridge.GroupVerifyState()

    fun groupCallState(room: String): org.otrv4plus.android.bridge.GroupCallState =
        groupCalls[bare(room)] ?: org.otrv4plus.android.bridge.GroupCallState()

    /** A group that ended here: its last-read verification and call state go
     *  with it, so one made again under the same name does not briefly show
     *  the old group's call as live. */
    private fun forgetGroupState(room: String) {
        groupVerify.remove(bare(room)); groupCalls.remove(bare(room))
    }

    /** True when what was read differs from what is held (redraw then). */
    fun noteGroupState(room: String,
                       verify: org.otrv4plus.android.bridge.GroupVerifyState,
                       call: org.otrv4plus.android.bridge.GroupCallState): Boolean {
        val key = bare(room)
        val changed = groupVerify[key] != verify || groupCalls[key] != call
        groupVerify[key] = verify
        groupCalls[key] = call
        return changed
    }

    /** Secure groups catching up after a sign-in or reconnect. */
    private val syncingRooms = mutableSetOf<String>()

    fun isSyncingRoom(jid: String): Boolean = bare(jid) in syncingRooms

    /** Secure groups we accepted whose keys have not arrived. Kept apart
     *  from [secureRooms], which every engine poll replaces with the groups
     *  that exist: a group being joined does not exist yet, and must not
     *  fall back to looking like an ordinary room. */
    private val joiningRooms = mutableSetOf<String>()

    fun isJoiningRoom(jid: String): Boolean = bare(jid) in joiningRooms

    /** Accepting an invitation: the room is a secure group being set up
     *  from this moment, not an ordinary room. */
    fun noteJoiningSecure(room: String) {
        joiningRooms.add(bare(room))
        rooms.add(bare(room))
    }

    /** Rooms the server reports us as owner of (the creator, or a server
     *  admin): only they see "Delete for everyone", which the server refuses
     *  for anyone else. Unknown means not shown. */
    private val ownedRooms = mutableSetOf<String>()

    fun noteOwnedRooms(jids: Collection<String>) {
        ownedRooms.clear()
        jids.forEach { ownedRooms.add(bare(it)) }
    }

    /** A server admin may delete any room. */
    var serverAdmin: Boolean = false
        private set

    fun noteServerAdmin(admin: Boolean) { serverAdmin = admin }

    fun canDeleteRoom(jid: String): Boolean =
        RoomDeletion.mayDelete(owner = bare(jid) in ownedRooms, serverAdmin = serverAdmin)

    fun noteSecureRooms(jids: Collection<String>) {
        secureRooms.clear()
        jids.forEach { secureRooms.add(bare(it)) }
    }

    val pendingGroupInvites: List<OtrEvent.GroupInvited>
        get() = groupInvites.values.toList()

    fun clearGroupInvite(room: String) { groupInvites.remove(bare(room)) }

    /** "X asks to join", by (room, requester), oldest first. At most
     *  [MAX_ENTRY_REQUESTS]: a flood of requests cannot grow it. */
    private val entryRequests = LinkedHashMap<Pair<String, String>, OtrEvent.GroupEntryRequested>()

    private fun noteEntryRequest(event: OtrEvent.GroupEntryRequested) {
        val room = bare(event.room)
        val who = bare(event.requester)
        if (room.isEmpty() || who.isEmpty() || who == bare(account.bareJid)) return
        val key = room to who
        if (key in entryRequests || key in dismissedEntryRequests) return
        entryRequests[key] = event.copy(room = room, requester = who)
        while (entryRequests.size > MAX_ENTRY_REQUESTS) entryRequests.remove(entryRequests.keys.first())
    }

    /** Dismissed this session: history replays them on every sign-in. */
    private val dismissedEntryRequests = mutableSetOf<Pair<String, String>>()

    /** Requests for groups we are in, from people not already members. */
    fun pendingEntryRequests(members: (String) -> Collection<String>): List<OtrEvent.GroupEntryRequested> =
        entryRequests.values.filter { r ->
            isSecureRoom(r.room) && members(r.room).none { bare(it) == r.requester }
        }

    fun clearEntryRequest(room: String, requester: String) {
        val key = bare(room) to bare(requester)
        entryRequests.remove(key)
        dismissedEntryRequests.add(key)
    }

    private fun noteGroupChange(event: OtrEvent.GroupChanged) {
        val room = bare(event.room)
        when (event.change) {
            "created", "joined" -> { secureRooms.add(room); rooms.add(room); joiningRooms.remove(room) }
            "joining" -> { joiningRooms.add(room); rooms.add(room) }
            "join_expired" -> joiningRooms.remove(room)
            // A restored group says so as soon as the app opens it.
            "syncing" -> { secureRooms.add(room); rooms.add(room); syncingRooms.add(room) }
            "synced" -> { secureRooms.add(room); syncingRooms.remove(room) }
            "left", "removed_us" -> {
                secureRooms.remove(room); syncingRooms.remove(room); joiningRooms.remove(room)
                forgetGroupState(room)
            }
            // The room was destroyed by its owner (device report: members
            // were left in it). Gone from the list, its history and draft
            // deleted, an invitation to it dropped, and closed if open.
            "deleted", "room_deleted" -> {
                secureRooms.remove(room); syncingRooms.remove(room); joiningRooms.remove(room)
                forgetGroupState(room)
                forgetRoom(room)
                clearGroupInvite(room)
                deleteConversation(room)
            }
        }
        // The group works now: a "no keys" banner for it, raised by history
        // replayed before the keys arrived, is no longer true.
        if (event.change in setOf("created", "joined", "synced") &&
            notice == GroupText.failure("group_keys_missing", room)) {
            notice = null
        }
        GroupText.describe(event)?.let { note(it) }
    }

    /** The room gave our message [OtrEvent.RoomMessageAcked.stanzaId]: know
     *  it by that from now on, which is what others' reactions name. */
    fun ackRoom(event: OtrEvent.RoomMessageAcked) {
        val room = bare(event.room)
        val m = store.messages(room).lastOrNull { it.outgoing && it.wireId == event.messageId }
            ?: return
        if (event.stanzaId.isNotEmpty()) store.update(m.copy(wireId = event.stanzaId))
    }

    fun receiveRoom(event: OtrEvent.RoomMessageReceived): Boolean {
        val room = bare(event.room)
        rooms.add(room)
        if (event.encrypted) secureRooms.add(room)
        val at = if (event.timestamp > 0) (event.timestamp * 1000).toLong()
                 else now()
        // A rejoin replays the room's history. What was said before the user
        // deleted this chat stays deleted: see DeletedConversations.
        if (deleted.predatesDeletion(room, at)) return false
        // The same message live, replayed on join and in the archive: once.
        if (event.messageId.isNotEmpty() && findByWireId(room, event.messageId) != null) return false
        val quoted = if (event.replyTo.isEmpty()) "" else findByWireId(room, event.replyTo)?.let(::quoteOf).orEmpty()
        val added = store.append(
            Message(
                id = MessageId.room(room, event.sender, at, event.body),
                conversationId = room,
                body = event.body,
                outgoing = event.own,
                wireId = event.messageId,
                replyTo = event.replyTo,
                replyPreview = quoted,
                at = at,
                // ENCRYPTED only when MLS decrypted it (an OTRv4Plus secure
                // group); any other room is plaintext -- XEP-0045 has no
                // end-to-end encryption, whatever the room's settings say.
                security = if (event.encrypted) SecurityLabel.ENCRYPTED
                           else SecurityLabel.PLAINTEXT,
                sendState = if (event.own) SendState.SENT else SendState.NONE,
                sender = if (event.own) "" else event.sender,
                author = if (event.encrypted) event.senderIdentity.lowercase() else "",
            )
        )
        if (added) deleted.restore(room)
        if (added && uiVisible && openConversation == room) store.markRead(room)
        // A room's replayed history (on joining) or its archive is stored,
        // never announced: twenty old lines are not twenty new messages.
        return added && event.source == "live"
    }

    fun receive(event: OtrEvent.MessageReceived): Boolean {
        val jid = bare(event.peer)
        // A blank body is a protocol carrier (SMP TLVs, a heartbeat), never
        // something a person said. The bridge no longer emits one; this holds
        // the line on this side too, because a stored blank is both a blank
        // bubble and -- through `deleted.restore` -- a way to bring back a
        // conversation the user deleted.
        if (event.body.isBlank()) return false
        val at = if (event.timestamp > 0) (event.timestamp * 1000).toLong()
                 else now()
        // A message ends "typing...".
        chatStates.remove(jid)
        val live = event.source == "live"
        // An old message (from the archive) that predates a deletion stays
        // deleted, as a room's replayed history does.
        if (!live && deleted.predatesDeletion(jid, at)) return false
        if (!roomForStranger(jid, event.body)) return false
        val added = store.append(
            Message(
                id = if (event.messageId.isNotEmpty())
                         MessageId.inboundWire(jid, event.messageId, event.body)
                     else MessageId.inbound(jid, at, event.body),
                wireId = event.messageId,
                replyTo = event.replyTo,
                replyPreview = findByWireId(jid, event.replyTo)?.let { quoteOf(it) }.orEmpty(),
                conversationId = jid,
                body = event.body,
                outgoing = false,
                at = at,
                // What the ENGINE says about that peer, captured now. Not
                // inferred from the body's shape, which a peer controls.
                // A COPY (carbon, archive) is plaintext by construction,
                // whatever the session with that peer is now.
                security = if (live) SecurityLabel.forInbound(securityOf(jid))
                           else SecurityLabel.PLAINTEXT,
                sendState = SendState.NONE,
            )
        )
        // Read as it arrives only if the user is actually looking at it.
        // Read as it arrives only if the user is actually looking at it --
        // BOTH that this conversation is the open one and that the screen is
        // in front of them. Either alone is not "they saw it".
        if (added) deleted.restore(jid)
        if (added && uiVisible && openConversation == jid) store.markRead(jid)
        // An announcement from the server's administrator: in its own
        // conversation (named for the server, plaintext, as it is), and on
        // the banner, so it is seen without opening anything.
        if (added && event.source == "server") {
            note("Announcement from the server: " + event.body.take(ANNOUNCEMENT_BANNER_CHARS))
        }
        // Something from while this device was away is history, not news:
        // stored, counted unread, but no sound or notification.
        return added && event.source != "archive"
    }

    /** Whether the banner has said, for this account, that a stranger's
     *  message was not kept. Said once, not once per message. */
    private var strangerLimitNoted = false

    /** Whose handshake request [handle] last put in a conversation (J7). */
    private var handshakeNoted: String? = null

    /**
     * J7: somebody tried to start an encrypted chat and the engine held it
     * (they do not see our presence; an answer would tell them we are
     * online). Said in their conversation -- once in a row, and within the
     * stranger limits (J2) -- so the user knows a reply starts it.
     */
    private fun noteHandshakeRequest(event: OtrEvent.HandshakeRequested) {
        handshakeNoted = null
        val jid = bare(event.peer)
        if (jid.isEmpty() || '@' !in jid || !account.isAuthenticated) return
        val last = if (jid in store.conversationIds()) store.lastMessage(jid) else null
        if (last != null && last.security == SecurityLabel.SYSTEM &&
            last.body == HANDSHAKE_REQUEST_NOTE) return
        if (!roomForStranger(jid, HANDSHAKE_REQUEST_NOTE)) return
        val at = now()
        val added = store.append(Message(
            id = "handshake:$jid:$at", conversationId = jid,
            body = HANDSHAKE_REQUEST_NOTE, outgoing = false, at = at,
            sendState = SendState.NONE, security = SecurityLabel.SYSTEM))
        if (added) {
            deleted.restore(jid)
            handshakeNoted = jid
        }
    }

    /**
     * What [event], just [handle]d, needs from the user: [Attention.of], and
     * a held handshake only when its note was kept -- so a stranger past the
     * limits, or one asking again, cannot make the device alert (J7, J2).
     */
    fun attentionFor(event: OtrEvent): Attention.Kind? = when (event) {
        is OtrEvent.HandshakeRequested ->
            if (handshakeNoted == bare(event.peer)) Attention.Kind.HANDSHAKE else null
        else -> Attention.of(event)
    }

    /**
     * Somebody the user has not chosen: not on the roster, not saved, not a
     * room, and nobody the user has written to here. Anybody can message an
     * address, from as many addresses as they like.
     */
    private fun isStranger(jid: String, held: Set<String> = store.conversationIds()): Boolean {
        if (chose(jid) || savedContacts.isSaved(jid) || jid in rooms) return false
        // No conversation here: nobody written to, no room history -- and
        // nothing read for them either, so an address with nothing here
        // costs the store nothing (J8: the persistent store remembers every
        // conversation it was asked to read).
        if (jid !in held) return true
        return !storedAsRoom(jid) && store.messages(jid).none { it.outgoing }
    }

    /**
     * Whether [jid] is on the roster with a relationship the user made: they
     * asked (PENDING), see them (TO), approved them (FROM), or both. An entry
     * with none -- which no compliant server shows for a request nobody
     * answered, and a careless one might -- does not make a stranger a
     * contact (J2); saving them or writing to them does.
     */
    private fun chose(jid: String): Boolean = when (contacts[jid]?.subscription) {
        Subscription.PENDING, Subscription.TO, Subscription.FROM, Subscription.BOTH -> true
        else -> false
    }

    /**
     * Whether a message from [jid] may be kept (J2, docs/SECURITY_ISSUES.md).
     *
     * From anyone the user has chosen: always (the store's own bounds apply).
     * From a stranger: while their conversation holds fewer than
     * [MAX_STRANGER_MESSAGES] messages and at most [MAX_STRANGER_CHARS]
     * characters with this one, and -- for a new conversation -- while fewer
     * than [MAX_STRANGER_CONVERSATIONS] strangers have one. Past that a
     * stranger's message is not kept, and the banner says so once; nothing
     * already here is removed. Saving them or replying lifts the limit.
     *
     * WHY: with no limit, strangers could store without end, and a store
     * that grows without end takes the app down at every start (measured,
     * the J2 entry).
     */
    private fun roomForStranger(jid: String, body: String): Boolean {
        val held = store.conversationIds()
        if (!isStranger(jid, held)) return true
        val room = if (jid !in held) {
            held.count { isStranger(it, held) } < MAX_STRANGER_CONVERSATIONS
        } else {
            val theirs = store.messages(jid)
            theirs.size < MAX_STRANGER_MESSAGES &&
                theirs.sumOf { it.body.length.toLong() } + body.length <= MAX_STRANGER_CHARS
        }
        if (!room && !strangerLimitNoted) {
            strangerLimitNoted = true
            note(STRANGER_LIMIT_NOTE)
        }
        return room
    }

    // -- what the UI reads ---------------------------------------------------

    /**
     * Every conversation, newest first, then unread, then alphabetical.
     *
     * Built from the union of the roster and the store: a roster entry with no
     * history still gets a row, because you have to be able to start a
     * conversation with somebody you have never spoken to; and history with no
     * roster entry still gets a row, because a message from a stranger is still
     * a message.
     */
    fun conversations(): List<Conversation> {
        // Locally saved people are included so somebody remembered on a
        // previous run has a row before the roster arrives -- but `saved`
        // below still comes from the ROSTER, so a local record can never
        // render as a server-confirmed contact.
        // Every arm of the union is folded, so one person is one row. The
        // store's ids already are (`receive` bares them) and `SavedContacts`
        // already lower-cases, but the union is the place the split would
        // SHOW, so it is the place that states the rule.
        val jids = (contacts.keys.map { bare(it) }.toSet() +
            store.conversationIds().map { bare(it) } +
            savedContacts.all().map { bare(it.jid) } +
            // Anybody who has opened an encrypted OTRv4+ session with us,
            // contact or not, message or not -- so they can be found (and,
            // say, invited to a group).
            sessionStates.filterValues { it != SecurityState.PLAINTEXT }
                .keys.map { bare(it) } +
            // The Welcome room is the landing room: listed once joined, even
            // before anybody has said anything in it.
            (if (welcome.joined && welcome.room.isNotBlank()) setOf(bare(welcome.room))
             else emptySet()))
            // A deleted conversation stays out of the list while it is empty,
            // however the roster or the saved list would bring it back.
            .filterNot { deleted.contains(it) && store.lastMessage(it) == null }
        return jids.map { jid ->
            val contact = contacts[jid]
            Conversation(
                jid = jid,
                displayName = contact?.displayName?.takeIf { it.isNotBlank() }
                    ?: savedContacts.all()
                        .firstOrNull { bare(it.jid) == jid }?.displayName
                        ?.takeIf { it.isNotBlank() }
                    ?: (if (welcome.room.isNotBlank() && jid == bare(welcome.room))
                            "OTRv4Plus Welcome" else jid),
                presence = Presence.of(
                    // The PEER's own state, not a boolean derived from it.
                    // A boolean cannot say "no stanza has arrived for them
                    // yet", so it inferred OFFLINE -- and a just-added
                    // contact read as unknown forever.
                    peer = contact?.presence ?: PeerPresence.UNKNOWN,
                    // Nothing is known about anyone while we are disconnected,
                    // and nothing is known while we cannot read the bridge
                    // either. A stale "online" from before the stream died is
                    // a lie with a timestamp.
                    linkKnown = canSend() && contact != null,
                    // Says WHY it is unknown when it is. A contact who has
                    // not approved the request yet is not a broken app.
                    subscription = contact?.subscription
                        ?: Subscription.UNKNOWN,
                ),
                security = securityOf(jid),
                // An event beats the last roster poll. `SmpProgressed` and
                // `SmpFinished` arrive on the drain loop the moment the
                // engine moves; the roster is re-read on a slower tick, so
                // reading only `contact.smp` would leave an incoming
                // verification request unshown until the next poll caught up.
                smp = effectiveSmp(jid, contact?.smp),
                otrCapability = capabilityOf(jid),
                lastMessage = store.lastMessage(jid),
                unread = store.unread(jid),
                // A conversation with no roster entry is somebody who
                // messaged us and was never added. Their presence is
                // unknowable until they are, which is a thing the screen can
                // say and act on rather than a silent permanent "unknown".
                saved = contact != null,
            )
        }.sortedWith(
            compareByDescending<Conversation> { it.lastAt }
                .thenByDescending { it.unread }
                .thenBy { it.displayName.lowercase() }
        )
    }

    fun conversation(jid: String): Conversation =
        conversations().firstOrNull { it.jid == bare(jid) }
            ?: Conversation(
                jid = bare(jid),
                displayName = bare(jid),
                presence = Presence.UNKNOWN,
                // The ENGINE's word, not a constant: a peer in neither the
                // roster nor the store can still have a live session, and a
                // hard-coded PLAINTEXT here hid its call and file controls.
                security = securityOf(bare(jid)),
                lastMessage = null,
                unread = 0,
                smp = effectiveSmp(bare(jid), null),
                otrCapability = capabilityOf(jid),
                // Nothing is known about this JID at all — it is in neither
                // the roster nor the store. `false` would put a Save button in
                // front of somebody who may already be a contact whose roster
                // entry has simply not arrived, so this branch declines to
                // offer the remedy rather than offering the wrong one.
                saved = true,
            )

    // FOLDED ON THE WAY IN, all four of them. The store and the draft map are
    // written by `receive` and read by the composer, and the two halves have
    // to agree about what "this conversation" is or a reply is filed away from
    // the message it answers.
    fun messages(jid: String): List<Message> = store.messages(bare(jid))

    fun draft(jid: String): String = drafts[bare(jid)] ?: ""

    fun setDraft(jid: String, text: String) {
        drafts[bare(jid)] = text
    }

    /**
     * Whether a message can be sent right now.
     *
     * The transport's own `connected`, not "did the user press Connect". The
     * keepalive clears that flag the moment a round trip stops being answered,
     * so this goes false when the stream actually dies rather than when the
     * user gives up.
     */
    fun canSend(): Boolean = link == Link.OK && connection.connected

    // -- actions -------------------------------------------------------------

    fun open(jid: String) {
        // Folded, because `receive` compares this against `bare(event.peer)`
        // to decide whether an arriving message has been SEEN. Held under a
        // different spelling, the comparison never matches and the badge
        // counts up on the conversation the user is reading.
        openConversation = bare(jid)
        // Opened on purpose, from the contacts or online list: it is wanted.
        deleted.restore(bare(jid))
        // Opening a conversation is looking at it. The service's own signal
        // can lag a frame behind the Activity's onStart, and a badge that
        // lingers on the screen you are reading is its own small bug.
        uiVisible = true
        store.markRead(bare(jid))
    }

    /**
     * The user can, or can no longer, see the screen.
     *
     * Coming back reads whatever landed in the conversation that was left
     * open: it is still on screen, so the composition will not call [open]
     * again, and without this the badge would sit there while the user reads
     * the very messages it counts.
     */
    fun setUiVisible(visible: Boolean) {
        uiVisible = visible
        if (visible) openConversation?.let { store.markRead(it) }
    }

    fun closeConversation() {
        openConversation = null
    }

    fun dismissFingerprintAlert() {
        fingerprintAlert = null
    }

    /**
     * Whether [m] can be sent again: our own one-to-one message that did not
     * go (refused by the server, or the send failed). Rooms have their own
     * send path and are not offered this.
     */
    fun canRetry(m: Message): Boolean =
        m.outgoing && m.sendState == SendState.FAILED && m.security != SecurityLabel.SYSTEM &&
            !isRoom(m.conversationId) && !isServerConversation(m.conversationId) && canSend()

    /**
     * Send [m] again, only because the person asked: the same bubble goes
     * back to "sending" with a new wire id (so its receipt, or a second
     * refusal, matches this attempt), and is returned for the caller to send
     * as [beginSend]'s result is. Null when it cannot be retried.
     */
    fun beginRetry(m: Message): Message? {
        if (!canRetry(m)) return null
        val current = store.messages(m.conversationId).firstOrNull { it.id == m.id } ?: return null
        if (current.sendState != SendState.FAILED) return null
        val again = current.copy(wireId = MessageId.newWireId(), sendState = SendState.SENDING)
        return if (store.update(again)) again else null
    }

    /**
     * The conversation that holds announcements from this account's own
     * server (a bare domain, android_bridge/restrictions.py). The server has
     * no encrypted session with anyone, and this app never sends a 1:1
     * message unencrypted, so nothing typed here could be sent: the screen
     * shows no message box for it.
     */
    fun isServerConversation(jid: String): Boolean {
        val id = bare(jid)
        val own = account.bareJid.substringAfter('@', "")
        return id.isNotEmpty() && '@' !in id && own.isNotEmpty() && id == own.lowercase()
    }

    /**
     * Begin sending the draft for [jid]: validate it, clear it, and record the
     * optimistic message.
     *
     * Returns the message that was stored, or null if there was nothing to
     * send. The caller performs the actual send and hands the result back to
     * [completeSend].
     *
     * Split in two because the send itself is a blocking call into Python and
     * must not happen on the main thread, while everything here must happen
     * before the user can tap again.
     *
     * The draft is cleared BEFORE the call, not after: if it were cleared when
     * the send returned, a second tap during the round trip would find the text
     * still there and send it twice.
     *
     * The message is appended ONCE, with a stable id, and [completeSend]
     * updates it in place. Appending the result as well is how an optimistic
     * echo and its own confirmation become two bubbles.
     */
    fun beginSend(jid: String, replyTo: Message? = null): Message? {
        @Suppress("NAME_SHADOWING") val jid = bare(jid)
        val body = draft(jid)
        if (body.isBlank()) return null
        // Refused here as well as disabled in the composer, because the button
        // is not the only route in: the keyboard's Send action is the other,
        // and a guard on only one of them is a guard on neither. The draft is
        // deliberately NOT cleared on this path -- the user's text stays in
        // the box rather than vanishing into a message that cannot go.
        if (!canSend()) return null
        if (isServerConversation(jid)) return null
        drafts[jid] = ""
        ++outgoingSequence
        val wireId = MessageId.newWireId()
        val message = Message(
            id = MessageId.outgoingWire(jid, wireId),
            wireId = wireId,
            replyTo = replyTo?.wireId.orEmpty(),
            replyPreview = replyTo?.let { quoteOf(it) }.orEmpty(),
            conversationId = jid,
            body = body,
            outgoing = true,
            at = now(),
            sendState = SendState.SENDING,
            // Not ENCRYPTED. We have not sent it yet, and only the engine's
            // answer can promote it.
            security = SecurityLabel.UNKNOWN,
        )
        store.append(message)
        deleted.restore(jid)
        return message
    }

    /**
     * Record what the engine did with [message].
     *
     * QUEUED is not a failure. The engine holds the text until a session
     * exists, exactly as the terminal client reports `[queued] will send once
     * OTR is ready`, and reporting that as "not sent" is what made the first
     * version of this screen look broken during a DAKE.
     */
    fun completeSend(message: Message, outcome: SendOutcome): Boolean {
        // A receipt can beat the send call's own return (the contact's device
        // answered before the bridge did): never step back from DELIVERED/READ.
        val current = store.messages(message.conversationId).firstOrNull { it.id == message.id }
        if (current != null && outcome != SendOutcome.FAILED &&
            current.sendState in setOf(SendState.DELIVERED, SendState.READ)) {
            return store.update(current.copy(
                security = when (outcome) {
                    SendOutcome.ENCRYPTED -> SecurityLabel.ENCRYPTED
                    SendOutcome.PLAINTEXT -> SecurityLabel.PLAINTEXT
                    else -> SecurityLabel.UNKNOWN
                }))
        }
        return store.update(
            message.copy(
                sendState = when (outcome) {
                    SendOutcome.ENCRYPTED -> SendState.SENT
                    SendOutcome.PLAINTEXT -> SendState.SENT
                    SendOutcome.QUEUED -> SendState.QUEUED
                    SendOutcome.FAILED -> SendState.FAILED
                },
                security = when (outcome) {
                    // The engine reported ciphertext. Nothing else here may
                    // set this label.
                    SendOutcome.ENCRYPTED -> SecurityLabel.ENCRYPTED
                    // It went, and it went in the clear. Distinct from
                    // UNKNOWN: we know exactly what happened to this one, and
                    // the user is entitled to be told.
                    SendOutcome.PLAINTEXT -> SecurityLabel.PLAINTEXT
                    else -> SecurityLabel.UNKNOWN
                },
            )
        )
    }

    // -- receipts, read markers, other devices, typing (XEP-0184/0333/0280/0085)

    /** [peer]'s device has our message [wireId]. Only ever moves forward. */
    fun markDelivered(peer: String, wireId: String): Boolean {
        if (wireId.isEmpty()) return false
        val jid = bare(peer)
        val m = store.messages(jid).firstOrNull { it.outgoing && it.wireId == wireId }
            ?: return false
        if (m.sendState !in setOf(SendState.SENDING, SendState.SENT, SendState.QUEUED)) return false
        return store.update(m.copy(sendState = SendState.DELIVERED))
    }

    /**
     * The server refused our message: its administrator restricted this
     * account (muted, or file transfers stopped). The bubble becomes
     * FAILED ("not sent", in red) -- never "sent" -- and nothing retries it.
     * One line in the conversation says why (not one per refused stanza: a
     * message in fragments, or a handshake, is refused many times over),
     * and the app's banner says it wherever the user is.
     */
    fun markBlocked(event: OtrEvent.MessageBlocked): Boolean {
        val jid = bare(event.peer)
        if (jid.isEmpty()) return false
        var changed = false
        if (event.messageId.isNotEmpty()) {
            store.messages(jid).firstOrNull { it.outgoing && it.wireId == event.messageId }
                ?.let { m ->
                    if (m.sendState != SendState.FAILED) {
                        changed = store.update(m.copy(sendState = SendState.FAILED))
                    }
                }
        }
        // Held messages that never went out (no session while muted) are
        // dropped by the bridge and reported here by id; anything still
        // shown as on its way in this conversation is not.
        for (m in store.messages(jid)) {
            if (m.outgoing && m.sendState in setOf(SendState.SENDING, SendState.QUEUED)) {
                changed = store.update(m.copy(sendState = SendState.FAILED)) || changed
            }
        }
        val text = FailureText.restricted(event.reason)
        val last = store.messages(jid).lastOrNull()
        if (last == null || last.security != SecurityLabel.SYSTEM || last.body != text) {
            val at = now()
            changed = store.append(Message(
                id = "restricted:${event.reason}:$at",
                conversationId = jid,
                body = text,
                outgoing = false,
                at = at,
                sendState = SendState.NONE,
                security = SecurityLabel.SYSTEM,
            )) || changed
        }
        note(text)
        return changed
    }

    /** [peer] has seen our messages up to [wireId]: that one and every
     *  earlier one that went out are READ. */
    fun markSeenUpTo(peer: String, wireId: String): Boolean {
        if (wireId.isEmpty()) return false
        val jid = bare(peer)
        val list = store.messages(jid)
        val upTo = list.indexOfLast { it.outgoing && it.wireId == wireId }
        if (upTo < 0) return false
        var changed = false
        for (i in 0..upTo) {
            val m = list[i]
            if (m.outgoing && m.sendState in setOf(SendState.SENT, SendState.DELIVERED)) {
                changed = store.update(m.copy(sendState = SendState.READ)) || changed
            }
        }
        return changed
    }

    /** A message this account wrote to [event.peer] from another device. */
    private fun receiveElsewhere(event: OtrEvent.MessageSentElsewhere): Boolean {
        val jid = bare(event.peer)
        if (event.body.isBlank() || jid.isEmpty()) return false
        // This device's own message coming back from the archive.
        if (event.messageId.isNotEmpty() &&
            store.messages(jid).any { it.outgoing && it.wireId == event.messageId }) return false
        val at = if (event.timestamp > 0) (event.timestamp * 1000).toLong() else now()
        if (deleted.predatesDeletion(jid, at)) return false
        val added = store.append(Message(
            id = if (event.messageId.isNotEmpty())
                     MessageId.elsewhere(jid, event.messageId, event.body)
                 else MessageId.inbound(jid, at, event.body).replaceFirst("in:", "out:"),
            wireId = event.messageId,
            conversationId = jid,
            body = event.body,
            outgoing = true,
            at = at,
            sendState = SendState.SENT,
            // A copy is plaintext by construction: an encrypted message
            // belongs to the device whose session sent it.
            security = SecurityLabel.PLAINTEXT,
        ))
        if (added) deleted.restore(jid)
        return false
    }

    // -- corrections, deletions, reactions, replies (otrv4plus_actions) ------

    /** A short quote of [m] for a reply's header. */
    fun quoteOf(m: Message): String =
        if (m.retracted) "Message deleted" else m.body.lineSequence().firstOrNull().orEmpty().take(80)

    /** The message with wire id [wireId] in [jid]'s conversation, if kept. */
    fun findByWireId(jid: String, wireId: String): Message? =
        if (wireId.isEmpty()) null
        else store.messages(bare(jid)).lastOrNull { it.wireId == wireId }

    /**
     * Apply a change to message [targetId] in [peer]'s conversation.
     *
     * THE AUTHOR RULE. A correction or a deletion applies only to a message
     * by the same author: theirs ([outgoing] false) to theirs, ours to ours.
     * Without it a contact could "correct" what WE said. A reaction may be
     * on anyone's message, and replaces that reactor's previous set.
     */
    fun applyChange(peer: String, action: String, targetId: String, body: String,
                    emojis: List<String>, outgoing: Boolean, sender: String = "",
                    senderIdentity: String = ""): Boolean {
        val jid = bare(peer)
        val target = findByWireId(jid, targetId) ?: return false
        val secure = isSecureRoom(jid)
        // A secure group's changes come out of MLS with the author's JID; one
        // without it (or one from outside MLS) is never applied there.
        if (secure && !outgoing && senderIdentity.isEmpty()) return false
        val sameAuthor = target.outgoing == outgoing && when {
            outgoing -> true
            // Secure group: the EXACT bare JID MLS authenticated, user@server
            // -- the stored author of the target must be that JID.
            secure -> target.author.isNotEmpty() &&
                target.author.equals(senderIdentity, ignoreCase = true)
            // Plain room: the nickname (the room controls it).
            else -> sender.isEmpty() || target.sender == sender
        }
        return when (action) {
            "edit" -> {
                if (!sameAuthor || target.retracted || body.isBlank()) return false
                store.update(target.copy(body = body, edited = true))
            }
            "retract" -> {
                if (!sameAuthor) return false
                store.update(target.copy(body = "", retracted = true, reactions = emptyMap(),
                                         edited = false))
            }
            "react" -> {
                if (target.retracted) return false
                val who = if (outgoing) "me"
                          else if (secure) senderIdentity.lowercase()
                          else sender.ifEmpty { jid }
                val next = LinkedHashMap(target.reactions)
                val clean = emojis.map { it.trim() }.filter { it.isNotEmpty() && it.length <= 32 }
                    .distinct().take(16)
                if (clean.isEmpty()) next.remove(who) else next[who] = clean
                store.update(target.copy(reactions = next))
            }
            else -> false
        }
    }

    /** What our own reaction set on [m] would become if [emoji] is tapped. */
    fun toggledReaction(m: Message, emoji: String): List<String> {
        val mine = m.reactions["me"].orEmpty()
        return if (emoji in mine) mine - emoji else mine + emoji
    }

    /** jid -> (chat state, when) from XEP-0085. */
    private val chatStates = mutableMapOf<String, Pair<String, Long>>()

    /**
     * J8 (docs/SECURITY_ISSUES.md): typing is shown only in a conversation,
     * so it is kept only for somebody who has one here or is a contact, and
     * for at most [MAX_CHAT_STATES] of them, the stalest going first.
     * Anybody can send typing notices from any number of addresses, and
     * each address was one more entry here, kept until a message came.
     */
    private fun noteChatState(event: OtrEvent.ChatStateChanged) {
        val jid = bare(event.peer)
        if (jid !in contacts && jid !in store.conversationIds()) return
        chatStates[jid] = event.state to now()
        if (chatStates.size > MAX_CHAT_STATES) {
            chatStates.minByOrNull { it.value.second }?.key?.let { chatStates.remove(it) }
        }
    }

    /** Whether [jid] is typing now. A "composing" with no follow-up for 30 s
     *  is taken as stopped (XEP-0085 asks senders to send "paused" anyway). */
    fun isTyping(jid: String): Boolean {
        val (state, at) = chatStates[bare(jid)] ?: return false
        return state == "composing" && now() - at < 30_000
    }

    /** Mark the oldest [count] QUEUED outgoing messages to [jid] as sent. */
    fun promoteQueued(jid: String, count: Int, encrypted: Boolean): Int {
        var left = count
        for (m in store.messages(jid)) {
            if (left <= 0) break
            if (!m.outgoing || m.sendState != SendState.QUEUED) continue
            store.update(m.copy(
                sendState = SendState.SENT,
                security = if (encrypted) SecurityLabel.ENCRYPTED else SecurityLabel.PLAINTEXT,
            ))
            left--
        }
        return count - left
    }

    /** Whether [jid] is worth sending to the engine as a contact. */
    fun validContact(jid: String): Boolean {
        val bare = bare(jid.trim())
        return bare.isNotBlank() && bare.contains('@') && !bare.startsWith("@") &&
            !bare.endsWith("@")
    }

    private fun securityOf(jid: String): SecurityState =
        sessionStates[jid] ?: contacts[jid]?.security ?: SecurityState.PLAINTEXT

    /**
     * What verification to show. Never VERIFIED over a session that has
     * ended or whose key changed, whichever source still remembers the run.
     * (A just-finished run may show before the level catches up; the call
     * and file gates read the ENGINE, not this.)
     */
    private fun effectiveSmp(jid: String, polled: SmpState?): SmpState {
        val smp = smpStates[jid] ?: polled ?: SmpState.NOT_VERIFIED
        val security = securityOf(jid)
        val ended = security == SecurityState.PLAINTEXT ||
            security == SecurityState.FINGERPRINT_MISMATCH
        return if (smp == SmpState.VERIFIED && ended) SmpState.NOT_VERIFIED else smp
    }

    /** Overridable so tests are not at the mercy of the wall clock. */
    internal var now: () -> Long = { System.currentTimeMillis() }

    /**
     * How well we can read the bridge, which is not the same question as
     * whether the stream is up.
     */
    enum class Link {
        /** Nothing has been read yet. Say so; do not guess. */
        UNKNOWN,

        /** The last read succeeded, so [connection] means what it says. */
        OK,

        /** The read itself is failing. The connection state is unknown. */
        FAILING,
    }

    companion object {
        /** Most "asks to join" banners held at once. */
        const val MAX_ENTRY_REQUESTS = 20

        /** Most presence requests held at once, as the engine's own
         *  per-connection limit (SUBSCRIPTION_REPORT_LIMIT, P5). */
        const val MAX_PENDING_SUBSCRIPTIONS = 64

        /** Most conversations kept from people the user has not chosen
         *  (J2), as many as presence requests held. */
        const val MAX_STRANGER_CONVERSATIONS = 64

        /** Most messages, and characters, kept from one such person until
         *  the user saves them or replies (J2). One message of the largest
         *  size the transport accepts (64 Ki) fits. */
        const val MAX_STRANGER_MESSAGES = 100
        const val MAX_STRANGER_CHARS = 64 * 1024

        /** Most typing states kept at once (J8). */
        const val MAX_CHAT_STATES = 256

        /** J7's line in a conversation. */
        const val HANDSHAKE_REQUEST_NOTE =
            "Wants to start an encrypted chat. It starts when you reply."

        const val STRANGER_LIMIT_NOTE =
            "Some messages from people not in your contacts were not kept: " +
                "there were too many. Save someone, or reply, to keep " +
                "everything they send."

        /** How much of a server announcement the banner shows; the whole of it
         *  is in the server's conversation. */
        const val ANNOUNCEMENT_BANNER_CHARS = 300

        /** How long after a verification event a roster poll reading
         *  ENCRYPTED is taken as one read before it. A poll is applied before
         *  the events of the same tick, so a few seconds covers it. */
        const val VERIFIED_POLL_GRACE_MS = 15_000L

        /**
         * The bare JID, case-folded. One contact, one key.
         *
         * Resources come and go with each reconnect and device, so a
         * conversation keyed by a full JID would fork per resource. Case is
         * folded because XMPP localparts and domains are case-insensitive and
         * a typed JID may differ from the server's spelling. Folding only
         * merges keys, never splits them; `OtrApp.canonical_peer` applies the
         * same rule in Python.
         */
        fun bare(jid: String): String =
            jid.trim().substringBefore('/').lowercase()
    }
}
