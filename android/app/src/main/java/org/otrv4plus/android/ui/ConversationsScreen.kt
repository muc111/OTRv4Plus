// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import org.otrv4plus.android.BuildConfig
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.otrv4plus.android.bridge.OtrEvent
import org.otrv4plus.android.chat.ChatDeletion
import org.otrv4plus.android.chat.ChatKinds
import org.otrv4plus.android.chat.ChatState
import org.otrv4plus.android.chat.ChatViewModel
import org.otrv4plus.android.chat.Conversation
import org.otrv4plus.android.chat.NewChat
import org.otrv4plus.android.chat.OnlineUsers
import org.otrv4plus.android.chat.Presence
import org.otrv4plus.android.chat.RowSecurity
import org.otrv4plus.android.theme.ThemeTokens

/**
 * The home screen once you are connected: who you can talk to.
 *
 * Conversation-first. The list is the application; everything else --
 * diagnostics, licences, the connection -- is one tap away and not in the way.
 *
 * Every row comes from the real roster and the real message store. Nothing is
 * hard-coded, and a contact with no history still gets a row, because you have
 * to be able to start a conversation with someone you have never messaged.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationsScreen(
    model: ChatViewModel,
    onOpen: (String) -> Unit,
    onOpenConnection: () -> Unit = {},
    onOpenRooms: () -> Unit = {},
    onOpenPeople: () -> Unit = {},
    onOpenDiagnostics: () -> Unit = {},
    onOpenAbout: () -> Unit = {},
    onOpenProfile: () -> Unit = {},
    /** A contact's profile, from their picture in the list. */
    onOpenContactProfile: (String) -> Unit = {},
    onWipeAndExit: ((Boolean) -> Unit)? = null,
    theme: ThemeTokens.Mode = ThemeTokens.DEFAULT,
    onTheme: ((ThemeTokens.Mode) -> Unit)? = null,
) {
    var choosingTheme by rememberSaveable { mutableStateOf(false) }
    val all = model.conversations()
    val kindOf = all.associate { it.jid to ChatKinds.kind(model.isRoom(it.jid), model.isSecureRoom(it.jid)) }
    val chips = ChatKinds.chips(kindOf.values.toList())
    var filterName by rememberSaveable { mutableStateOf(ChatKinds.Filter.ALL.name) }
    // A chip whose kind has gone (its last chat deleted) falls back to All.
    val filter = ChatKinds.Filter.valueOf(filterName).takeIf { it in chips } ?: ChatKinds.Filter.ALL
    val conversations = all.filter { filter.admits(kindOf.getValue(it.jid)) }
    var showAdd by rememberSaveable { mutableStateOf(false) }
    // A JID, not a Conversation: the row can change under an open dialog.
    var deleting by rememberSaveable { mutableStateOf<String?>(null) }

    var wiping by rememberSaveable { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Chats")
                        Text("Off The Record v4 Plus",
                             style = MaterialTheme.typography.labelSmall,
                             color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                },
                actions = {
                    ChatsMenu(model, onOpenConnection, onOpenAbout, onOpenDiagnostics,
                              onChooseTheme = if (onTheme != null) ({ choosingTheme = true }) else null,
                              onWipe = if (onWipeAndExit != null) ({ wiping = true }) else null)
                },
            )
        },
        // The bottom navigation is MainTabs' (MainNavBar.kt), shared by the
        // four top-level screens.
        floatingActionButton = {
            if (model.canSend()) {
                ExtendedFloatingActionButton(onClick = { showAdd = true }) { Text("+  New chat") }
            }
        },
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {

            // Three states, not two. Saying "not connected" when we have
            // merely failed to ASK is a claim the app cannot support, and it
            // is the one that stops the user trying.
            when {
                model.link == ChatState.Link.OK && !model.connection.connected ->
                    DisconnectedBanner(onOpenConnection)

                model.link == ChatState.Link.FAILING ->
                    LinkBanner(
                        "Cannot read the connection state" +
                            // The failure code is for a developer; release
                            // builds say only what the user can act on.
                            (if (BuildConfig.DEV_DIAGNOSTICS)
                                model.readFailure?.let { " ($it)" } ?: "" else "") + ".",
                    )

                model.link == ChatState.Link.UNKNOWN ->
                    LinkBanner("Checking the connection…")
            }

            model.notice?.let { notice ->
                NoticeBanner(notice) { model.dismissNotice() }
            }

            AccountBanners(model)

            // PEOPLE lives on its own screen (PeopleScreen), opened from the
            // button beside the connection state. A request still gets its
            // banner above; the list itself no longer pushes chats down.

            if (conversations.isEmpty()) {
                // `weight(1f)`, NOT the child's own fillMaxSize().
                //
                // THE BUG THIS FIXES. `EmptyConversations` declared
                // `Modifier.fillMaxSize()`, which in a non-scrolling Column
                // takes the whole remaining height -- so the Rooms / Debug /
                // About row below was laid out past the bottom of the screen
                // and could not be reached. The moment any conversation
                // existed the other branch ran instead, and that one IS
                // bounded by weight(1f), so the row reappeared.
                //
                // On a handset that read as "Rooms only works after somebody
                // messages me", which looked like an XMPP initialisation
                // fault and was a layout constraint.
                EmptyConversations(
                    modifier = Modifier.weight(1f),
                    connected = model.canSend(),
                    onAdd = { showAdd = true },
                )
            } else {
                if (chips.isNotEmpty()) {
                    // Jump to one kind of chat (ChatKinds).
                    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (chip in chips) {
                            FilterChip(selected = chip == filter, onClick = { filterName = chip.name },
                                       label = { Text(ChatKinds.chipLabel(chip, kindOf.values.toList())) })
                        }
                    }
                }
                val needs = model.attentionByChat()
                LazyColumn(Modifier.weight(1f)) {
                    items(conversations, key = { it.jid }) { conversation ->
                        ConversationRow(
                            conversation,
                            kind = kindOf.getValue(conversation.jid),
                            attention = needs[conversation.jid],
                            avatar = model.avatar(conversation.jid),
                            group = model.groupBadge(conversation.jid),
                            onClick = { onOpen(conversation.jid) },
                            onLongClick = { deleting = conversation.jid },
                            onAvatarClick = if (model.isRoom(conversation.jid)) null
                                            else ({ onOpenContactProfile(conversation.jid) }),
                        )
                        HorizontalDivider()
                    }
                }
            }
        }
    }

    deleting?.let { jid ->
        val kind = model.deletionKind(jid)
        val name = model.conversation(jid).displayName
        DeleteChatDialog(
            kind = kind,
            name = name,
            canLeave = kind == ChatDeletion.Kind.ROOM && model.inRoom(jid),
            onDelete = { leave -> model.deleteChat(jid, leaveRoom = leave); deleting = null },
            onDismiss = { deleting = null },
        )
    }

    if (wiping && onWipeAndExit != null) {
        // Signed in here, so the server account can be deleted too (opt-in).
        WipeAndExitDialog(onWipe = onWipeAndExit, onDismiss = { wiping = false },
                          offerAccountDeletion = true)
    }

    if (choosingTheme && onTheme != null) {
        ThemeDialog(theme, onTheme, onDismiss = { choosingTheme = false })
    }

    if (showAdd) {
        NewChatDialog(
            model,
            onStart = { jid -> showAdd = false; onOpen(jid) },
            onDismiss = { showAdd = false },
        )
    }
}

/** The connection word and the ⋮ menu: theme, privacy, about, debug, wipe. */
@Composable
private fun ChatsMenu(
    model: ChatViewModel,
    onOpenConnection: () -> Unit,
    onOpenAbout: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onChooseTheme: (() -> Unit)?,
    onWipe: (() -> Unit)?,
) {
    var menuOpen by remember { mutableStateOf(false) }
    // The connection, in one word, and the way to it.
    TextButton(onClick = onOpenConnection) {
        Text(when {
            model.link != ChatState.Link.OK -> "Checking…"
            model.connection.connected -> "\u25CF Online"
            else -> "\u25CB Offline"
        }, color = if (model.connection.connected) MaterialTheme.colorScheme.primary
                   else MaterialTheme.colorScheme.error)
    }
    // Everything that is not a conversation, in one place:
    // the bottom of this screen used to carry six buttons
    // in a sideways-scrolling row.
    Box {
        TextButton(onClick = { menuOpen = true }) {
            Text("\u22EE", style = MaterialTheme.typography.titleLarge)
        }
        DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
            SensitiveWindow()
            if (onChooseTheme != null) {
                DropdownMenuItem(text = { Text("Theme") },
                                 onClick = { menuOpen = false; onChooseTheme() })
            }
            // What this device tells contacts (XEP-0085 and
            // XEP-0333). Delivery receipts are always answered.
            val context = androidx.compose.ui.platform.LocalContext.current
            DropdownMenuItem(
                text = { Text((if (model.sendTyping) "\u2713 " else "    ") + "Send typing notifications") },
                onClick = {
                    model.setPrivacy(!model.sendTyping, model.sendReadReceipts)
                    org.otrv4plus.android.ui.PrivacyStore.save(context, model.sendTyping, model.sendReadReceipts)
                })
            DropdownMenuItem(
                text = { Text((if (model.sendReadReceipts) "\u2713 " else "    ") + "Send read receipts") },
                onClick = {
                    model.setPrivacy(model.sendTyping, !model.sendReadReceipts)
                    org.otrv4plus.android.ui.PrivacyStore.save(context, model.sendTyping, model.sendReadReceipts)
                })
            DropdownMenuItem(text = { Text("About & licences") },
                             onClick = { menuOpen = false; onOpenAbout() })
            // Debug builds only: a release build is for people
            // who want to chat, not to read a transport trace.
            if (org.otrv4plus.android.BuildConfig.DEV_DIAGNOSTICS) {
                DropdownMenuItem(text = { Text("Debug") },
                                 onClick = { menuOpen = false; onOpenDiagnostics() })
            }
            // Reachable from the conversation list without
            // going back to the connection screen. The same
            // confirmation and teardown as everywhere else.
            onWipe?.let { wipe ->
                HorizontalDivider()
                DropdownMenuItem(
                    text = { Text("Wipe & Exit", color = MaterialTheme.colorScheme.error) },
                    onClick = { menuOpen = false; wipe() },
                )
            }
        }
    }
}

/** What is about this account rather than one chat: other sessions,
 *  contact requests, invitations, join requests, a group's room password. */
@Composable
private fun AccountBanners(model: ChatViewModel) {
    // Our own account signed in somewhere else (owner, 2026-10-16).
    // Shown while the server reports it; a server admin can end it.
    val sessionsLine = org.otrv4plus.android.chat.AccountSessions.banner(model.otherSessions)
    if (sessionsLine != null || model.sessionsStatus != null) {
        Surface(color = MaterialTheme.colorScheme.errorContainer) {
            Column(Modifier.fillMaxWidth().padding(12.dp)) {
                sessionsLine?.let {
                    Text(it, style = MaterialTheme.typography.bodyMedium,
                         color = MaterialTheme.colorScheme.onErrorContainer)
                }
                model.sessionsStatus?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall,
                         color = MaterialTheme.colorScheme.onErrorContainer)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (sessionsLine != null && model.isServerAdmin) {
                        TextButton(onClick = { model.endOtherSessions() }) {
                            Text(org.otrv4plus.android.chat.AccountSessions.END_BUTTON)
                        }
                    }
                    if (model.sessionsStatus != null) {
                        TextButton(onClick = { model.sessionsStatus = null }) { Text("OK") }
                    }
                }
            }
        }
    }

    // Questions waiting for the user -- contact requests, secure-group
    // invitations, requests to join a room -- above the conversation list,
    // ONE AT A TIME with a counter (owner, 2026-12-12: "1/10 so users can
    // progress through each invite ... instead of multiple below each other
    // taking up the screen"; AskPager). The counter says how many are
    // waiting, so none hides behind another; each is still answered
    // explicitly, and nothing is accepted without the user. Status banners
    // stay outside it.
    val asks: List<OtrEvent> =
        model.pendingSubscriptions + model.groupInvites() + model.entryRequests()
    if (asks.isNotEmpty()) {
        var shown by rememberSaveable { mutableIntStateOf(0) }
        val at = org.otrv4plus.android.chat.AskPager.at(shown, asks.size)
        when (val ask = asks[at]) {
            is OtrEvent.SubscriptionRequested -> SubscriptionBanner(
                request = ask,
                onAllow = { model.answerSubscription(ask.peer, true) },
                onDecline = { model.answerSubscription(ask.peer, false) },
                onIgnore = { model.dismissSubscription(ask.peer) },
                onRevoke = { model.removeContact(ask.peer) },
            )
            is OtrEvent.GroupInvited -> GroupInviteBanner(model, ask)
            is OtrEvent.GroupEntryRequested -> EntryRequestBanner(model, ask)
            else -> Unit
        }
        if (asks.size > 1) {
            AskPagerRow(
                label = org.otrv4plus.android.chat.AskPager.label(at, asks.size),
                atStart = at == 0,
                atEnd = at == asks.size - 1,
                onPrevious = { shown = org.otrv4plus.android.chat.AskPager.previous(at, asks.size) },
                onNext = { shown = org.otrv4plus.android.chat.AskPager.next(at, asks.size) },
            )
        }
    }

    // A password-protected group's room (device report, 2026-10-16:
    // the join failed with "not_authorized" and nothing asked).
    model.groupRoomPasswordFor?.let { room ->
        // A tone and a buzz when the prompt appears (owner,
        // 2026-10-17), once per room asked about.
        val context = androidx.compose.ui.platform.LocalContext.current
        LaunchedEffect(room) {
            org.otrv4plus.android.connection.AlertFeedback.inApp(context)
        }
        GroupRoomPasswordPrompt(model, room)
    }

    if (BuildConfig.DEV_DIAGNOSTICS && model.droppedEvents > 0) {
        Text(
            "${model.droppedEvents} update(s) were dropped while the " +
                "app was busy.",
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        )
    }
}

/** Pick the theme. */
@Composable
private fun ThemeDialog(
    theme: ThemeTokens.Mode,
    onTheme: (ThemeTokens.Mode) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = { onDismiss() },
        title = { Text("Theme") },
        text = {
            Column {
                for (mode in ThemeTokens.Mode.entries) {
                    Row(
                        Modifier.fillMaxWidth().clickable {
                            onTheme(mode); onDismiss()
                        }.padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = mode == theme,
                                    onClick = { onTheme(mode); onDismiss() })
                        Text(mode.label + if (mode == ThemeTokens.DEFAULT) " (default)" else "")
                    }
                }
            }
        },
        confirmButton = {
            SensitiveWindow()
            TextButton(onClick = { onDismiss() }) { Text("Done") }
        },
    )
}

/**
 * "We do not know", which is not "it is down".
 *
 * Deliberately a different colour and a different sentence from
 * [DisconnectedBanner]. The failure it reports is in this app, not on the
 * network, and offering a Connect button here would send the user to fix
 * something that may not be broken. The code is shown because the alternative
 * -- what shipped -- was a silent failure that took a device round trip and a
 * source audit to identify.
 */
@Composable
private fun LinkBanner(text: String) {
    Surface(color = MaterialTheme.colorScheme.surfaceVariant) {
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth().padding(12.dp),
        )
    }
}

/** The answer to something the user just did. Dismissible, because it is. */
@Composable
private fun NoticeBanner(text: String, onDismiss: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.secondaryContainer) {
        Row(
            Modifier.fillMaxWidth().padding(start = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onDismiss) { Text("OK") }
        }
    }
}

/**
 * Somebody asked to see this account's presence.
 *
 * TWO DIFFERENT BANNERS, because they are two different facts and rendering
 * them the same way would mean lying about one of them.
 *
 * Under `ASK` nothing has been answered: the user decides, and the buttons
 * are Allow and Decline. Under the shipped `ACCEPT` the server library said
 * yes before this app was told anything, so offering "Decline" would be
 * offering to undo something already done — the honest sentence is that they
 * can now see you, and the remedy is revoking.
 *
 * "Not now" is deliberately separate from "Decline". Declining tells the
 * asker no, which is itself a signal that this account exists and is in use;
 * saying nothing leaves them pending on the server. On an anonymity-oriented
 * messenger that difference belongs to the user.
 *
 * WHAT IT DOES NOT SAY. Nothing about encryption. A subscription grants
 * presence, not the ability to read anything: messages stay plaintext until a
 * DAKE runs, and the conversation screen is where that is said.
 */
/** Secure-group invitation: accepting joins the room and sends our key over
 *  OTRv4+; nothing is accepted without the user. */
@Composable
private fun GroupInviteBanner(model: ChatViewModel, invite: OtrEvent.GroupInvited) {
    Surface(color = MaterialTheme.colorScheme.tertiaryContainer) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                org.otrv4plus.android.chat.GroupText.invite(invite),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { model.acceptGroupInvite(invite.room) }) {
                    Text("Join")
                }
                TextButton(onClick = { model.declineGroupInvite(invite.room) }) {
                    Text("Decline")
                }
            }
        }
    }
}

/** "X asks to join" (owner, 2026-10-17: request entry instead of a room
 *  password). Invite sends the usual OTRv4+ invitation to the address they
 *  gave; Later hides it. */
@Composable
private fun EntryRequestBanner(model: ChatViewModel, request: OtrEvent.GroupEntryRequested) {
    Surface(color = MaterialTheme.colorScheme.secondaryContainer) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                org.otrv4plus.android.chat.GroupText.entryRequest(
                    request.requester, request.room),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
            )
            Text(
                org.otrv4plus.android.chat.GroupText.ENTRY_REQUEST_NOTE,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = {
                    model.answerEntryRequest(request.room, request.requester, true)
                }) { Text(org.otrv4plus.android.chat.GroupText.ENTRY_ACCEPT) }
                TextButton(onClick = {
                    model.answerEntryRequest(request.room, request.requester, false)
                }) { Text(org.otrv4plus.android.chat.GroupText.ENTRY_DENY) }
                TextButton(onClick = {
                    model.laterEntryRequest(request.room, request.requester)
                }) { Text(org.otrv4plus.android.chat.GroupText.ENTRY_LATER) }
            }
        }
    }
}

/** Under the one question shown: "2/10" and the way to the others. */
@Composable
private fun AskPagerRow(
    label: String,
    atStart: Boolean,
    atEnd: Boolean,
    onPrevious: () -> Unit,
    onNext: () -> Unit,
) {
    Surface(color = MaterialTheme.colorScheme.surfaceVariant) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.End,
        ) {
            TextButton(onClick = onPrevious, enabled = !atStart) { Text("\u2039 Previous") }
            Text(label, style = MaterialTheme.typography.labelMedium,
                 color = MaterialTheme.colorScheme.onSurfaceVariant)
            TextButton(onClick = onNext, enabled = !atEnd) { Text("Next \u203A") }
        }
    }
}

@Composable
private fun SubscriptionBanner(
    request: OtrEvent.SubscriptionRequested,
    onAllow: () -> Unit,
    onDecline: () -> Unit,
    onIgnore: () -> Unit,
    onRevoke: () -> Unit,
) {
    val peer = ChatState.bare(request.peer)
    Surface(color = MaterialTheme.colorScheme.tertiaryContainer) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text(
                if (request.isQuestion) "$peer wants to see when you are online."
                else "$peer can now see when you are online.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
            Text(
                "This shares your presence, not your messages.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
                modifier = Modifier.padding(top = 2.dp),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (request.isQuestion) {
                    TextButton(onClick = onAllow) { Text("Allow") }
                    TextButton(onClick = onDecline) { Text("Decline") }
                    TextButton(onClick = onIgnore) { Text("Not now") }
                } else {
                    TextButton(onClick = onRevoke) { Text("Revoke") }
                    TextButton(onClick = onIgnore) { Text("OK") }
                }
            }
        }
    }
}

@Composable
private fun DisconnectedBanner(onOpenConnection: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.errorContainer) {
        Row(
            Modifier.fillMaxWidth().padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                "Not connected. Messages cannot be sent or received.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onOpenConnection) { Text("Connect") }
        }
    }
}

@Composable
private fun EmptyConversations(
    modifier: Modifier = Modifier,
    connected: Boolean,
    onAdd: () -> Unit,
) {
    Column(
        modifier.fillMaxWidth().padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("No chats yet",
            style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(8.dp))
        Text(
            if (connected)
                "Your roster is fetched when you connect, so anyone already " +
                    "on it appears here on its own. Start one with someone online, " +
                    "or by address."
            else
                "Connect to fetch your contacts.",
            style = MaterialTheme.typography.bodyMedium,
        )
        if (connected) {
            Spacer(Modifier.height(16.dp))
            Button(onClick = onAdd) { Text("New chat") }
        }
    }
}

/**
 * One row: who, whether they are there, what was last said, and when.
 *
 * The avatar is a letter in a circle. No avatar protocol is implemented and
 * inventing one would be a network request per contact -- which on an
 * anonymity-oriented client is a new place to leak who you talk to.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ConversationRow(
    conversation: Conversation,
    kind: ChatKinds.Kind,
    avatar: ImageBitmap?,
    group: RowSecurity.Badge?,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
    /** The picture opens the person's profile (null for a room). */
    onAvatarClick: (() -> Unit)? = null,
    /** What this chat needs from the user: the row pulses yellow and says so. */
    attention: org.otrv4plus.android.chat.Attention.Kind? = null,
) {
    val hue = Color(kind.hue)
    val pulse = attentionAlpha(attention != null)
    Row(
        Modifier.fillMaxWidth()
            // The kind's colour at 50% behind the row, and a solid stripe
            // down its left edge (ChatKinds). The label below says the
            // same in words.
            .drawBehind {
                drawRect(hue.copy(alpha = ChatKinds.TINT))
                if (pulse > 0f) drawRect(AttentionYellow.copy(alpha = pulse))
                drawRect(hue, size = size.copy(width = 4.dp.toPx()))
            }
            .combinedClickable(
                onClick = onClick,
                onLongClick = onLongClick,
                onLongClickLabel = "Delete chat",
            )
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        AvatarPlaceholder(conversation.displayName, avatar, onClick = onAvatarClick)

        Column(Modifier.weight(1f)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    conversation.displayName,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = if (conversation.unread > 0) FontWeight.Bold
                                 else FontWeight.Normal,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (conversation.lastAt > 0) {
                    Text(
                        formatTimestamp(conversation.lastAt),
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
            }
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    conversation.preview.ifBlank {
                        // "not in your contacts" beats "presence unknown"
                        // here: both are true, and only one of them says
                        // what to do about it.
                        if (conversation.canBeSaved) "not in your contacts"
                        else presenceWord(conversation.presence)
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.weight(1f, fill = false),
                )
                Spacer(Modifier.width(8.dp))
                PresenceDot(conversation.presence)
                if (conversation.unread > 0) {
                    Spacer(Modifier.width(6.dp))
                    UnreadBadge(conversation.unread)
                }
            }
            Text(kind.label, style = MaterialTheme.typography.labelSmall,
                 color = MaterialTheme.colorScheme.onSurface)
            attention?.let {
                Text("⚑ ${it.text}", style = MaterialTheme.typography.labelSmall,
                     fontWeight = FontWeight.Bold,
                     color = MaterialTheme.colorScheme.onSurface)
            }
            SecurityBadge(conversation, group)
        }
    }
}

/**
 * What this row says about its security. A WORD, never a padlock.
 *
 * `ConversationScreen` states the rule this follows: an icon blurs "the
 * network is up" into "this is safe", and a padlock next to a plaintext
 * message is the one claim this project cannot afford to get wrong. The
 * decision lives in [RowSecurity], which is plain Kotlin and driven by
 * `RowSecurityTest`; this maps its three tones onto the theme and nothing
 * else.
 */
@Composable
private fun SecurityBadge(conversation: Conversation, group: RowSecurity.Badge? = null) {
    val badge = group ?: RowSecurity.badge(
        security = conversation.security,
        smp = conversation.smp,
        hasHistory = conversation.lastMessage != null,
    ) ?: return
    Text(
        // Mark first: its SHAPE tells the levels apart without colour.
        if (badge.mark.isEmpty()) badge.text else "${badge.mark} ${badge.text}",
        style = MaterialTheme.typography.labelSmall,
        color = when (badge.tone) {
            RowSecurity.Tone.ALARM -> MaterialTheme.colorScheme.error
            RowSecurity.Tone.NEUTRAL -> MaterialTheme.colorScheme.onSurfaceVariant
            RowSecurity.Tone.GOOD -> VerifiedBlue
        },
    )
}

/**
 * The contact's picture when the bridge holds one -- a bitmap built from
 * PIXELS it decoded and checked (`chat.AvatarPixels`), never from the file
 * the contact sent -- and their initial otherwise.
 */
@Composable
internal fun AvatarPlaceholder(
    name: String,
    avatar: ImageBitmap? = null,
    size: androidx.compose.ui.unit.Dp = 40.dp,
    /** Opens the person's profile; null where there is none (a room). */
    onClick: (() -> Unit)? = null,
) {
    val tap = if (onClick != null)
        Modifier.clickable(onClickLabel = "Profile", onClick = onClick) else Modifier
    if (avatar != null) {
        Image(
            bitmap = avatar,
            contentDescription = if (onClick != null) "$name's picture" else null,
            contentScale = ContentScale.Crop,
            modifier = Modifier.size(size).clip(CircleShape).then(tap),
        )
        return
    }
    Box(
        Modifier
            .size(size)
            .clip(CircleShape)
            .then(tap)
            .background(MaterialTheme.colorScheme.secondaryContainer),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            name.trimStart().take(1).uppercase().ifBlank { "?" },
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
        )
    }
}

/**
 * Presence as a word, not only a colour.
 *
 * A coloured dot alone is unreadable to anyone who cannot distinguish the
 * colours, and "unknown" and "offline" are genuinely different states that no
 * pair of colours makes obvious.
 */
@Composable
internal fun PresenceDot(presence: Presence) {
    Text(
        presenceWord(presence),
        style = MaterialTheme.typography.labelSmall,
        color = when (presence) {
            Presence.ONLINE -> MaterialTheme.colorScheme.primary
            Presence.OFFLINE -> MaterialTheme.colorScheme.onSurfaceVariant
            Presence.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
            // Not an error colour. Nothing is wrong: the other person has
            // simply not answered yet, and red would say otherwise.
            Presence.PENDING -> MaterialTheme.colorScheme.tertiary
        },
    )
}

internal fun presenceWord(presence: Presence): String = when (presence) {
    Presence.ONLINE -> "online"
    Presence.OFFLINE -> "offline"
    // Not "offline". We have not heard, which is a different claim.
    Presence.UNKNOWN -> "presence unknown"
    // Says WHY, which "presence unknown" cannot. A contact who has not yet
    // approved the request stays unknown for as long as they take to answer,
    // and without this the only conclusion available to the user is that the
    // app is broken.
    Presence.PENDING -> "waiting for them to accept"
}

@Composable
private fun UnreadBadge(count: Int) {
    Box(
        Modifier
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.primary)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Text(
            if (count > 99) "99+" else count.toString(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onPrimary,
        )
    }
}

/**
 * "New chat": who is online, one tap each to start an OTRv4+ chat, and the
 * search box doubles as the address for anyone else (NewChat). Owner
 * (2026-10-25): "a list of users who are online ... instead of manually
 * typing names in". Someone not yet a contact is sent the contact request
 * here, so they can accept while you type; nothing is ever sent in the clear.
 */
@Composable
private fun NewChatDialog(model: ChatViewModel, onStart: (String) -> Unit, onDismiss: () -> Unit) {
    var query by rememberSaveable { mutableStateOf("") }
    // Fresh when opened: the Welcome room and the server's list.
    LaunchedEffect(Unit) { model.refreshDiscovery() }
    val online = NewChat.online(model.directory, query)
    val typed = NewChat.address(query, model.ownJid())
        ?.takeIf { jid -> online.none { it.jid == jid } }
    fun start(jid: String) {
        if (!model.isContact(jid)) model.addContact(jid)
        onStart(jid)
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(NewChat.TITLE) },
        text = {
            Column {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text(NewChat.SEARCH_HINT) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (typed != null) {
                    TextButton(onClick = { start(typed) }) { Text(NewChat.startButton(typed)) }
                }
                if (online.isEmpty()) {
                    Text(if (query.isBlank()) NewChat.EMPTY else NewChat.NO_MATCH,
                         style = MaterialTheme.typography.bodySmall,
                         modifier = Modifier.padding(vertical = 8.dp))
                } else {
                    LazyColumn(Modifier.heightIn(max = 360.dp)) {
                        items(online, key = { it.jid }) { e ->
                            Column(Modifier.fillMaxWidth().clickable { start(e.jid) }
                                       .padding(vertical = 8.dp)) {
                                Text(e.displayName, maxLines = 1, overflow = TextOverflow.Ellipsis,
                                     style = MaterialTheme.typography.bodyMedium)
                                Text(e.jid + " · " + NewChat.subtitle(e), maxLines = 1,
                                     overflow = TextOverflow.Ellipsis,
                                     style = MaterialTheme.typography.labelSmall,
                                     color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
                Text(NewChat.NOTE, style = MaterialTheme.typography.labelSmall,
                     color = MaterialTheme.colorScheme.onSurfaceVariant,
                     modifier = Modifier.padding(top = 8.dp))
            }
        },
        confirmButton = { SensitiveWindow() },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

/**
 * Confirm "Delete chat". Every word comes from [ChatDeletion].
 *
 * A room gets "Delete and leave room" only when there is a room to leave, and
 * never anything that destroys it: destroying is an owner action on the
 * Rooms screen, for a room other people are in.
 */
@Composable
private fun DeleteChatDialog(
    kind: ChatDeletion.Kind,
    name: String,
    canLeave: Boolean,
    onDelete: (leave: Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(ChatDeletion.confirmTitle(kind, name)) },
        text = { Text(ChatDeletion.confirmBody(kind)) },
        confirmButton = {
            SensitiveWindow()
            Column(horizontalAlignment = Alignment.End) {
                if (canLeave) {
                    TextButton(
                        onClick = { onDelete(true) },
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.error),
                    ) { Text(ChatDeletion.CONFIRM_AND_LEAVE) }
                }
                TextButton(
                    onClick = { onDelete(false) },
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error),
                ) { Text(ChatDeletion.CONFIRM) }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(ChatDeletion.CANCEL) } },
    )
}

/** The room password for a secure group whose invitation did not carry it.
 *  Held only in this dialog; it goes to the room when joining. */
@Composable
private fun GroupRoomPasswordPrompt(model: ChatViewModel, room: String) {
    var password by androidx.compose.runtime.remember(room) {
        androidx.compose.runtime.mutableStateOf("")
    }
    androidx.compose.material3.AlertDialog(
        onDismissRequest = { model.groupRoomPasswordFor = null },
        title = { Text("Room password") },
        text = {
            Column {
                Text(org.otrv4plus.android.chat.GroupText.outcome("group_password_needed").orEmpty(),
                     style = MaterialTheme.typography.bodySmall)
                androidx.compose.material3.OutlinedTextField(
                    value = password, onValueChange = { password = it },
                    singleLine = true, label = { Text(room) },
                    visualTransformation = androidx.compose.ui.text.input.PasswordVisualTransformation(),
                )
            }
        },
        confirmButton = {
            SensitiveWindow()
            TextButton(enabled = password.isNotEmpty(),
                       onClick = { model.acceptGroupInvite(room, password); password = "" }) {
                Text("Join")
            }
        },
        dismissButton = { TextButton(onClick = { model.groupRoomPasswordFor = null }) { Text("Cancel") } },
    )
}
