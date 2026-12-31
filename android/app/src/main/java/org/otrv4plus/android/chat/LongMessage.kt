// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

/**
 * A long message is drawn as its first [PREVIEW_CHARS] characters until the
 * user asks for the rest (docs/SECURITY_ISSUES.md J9, follow-up).
 *
 * A message may be 256 Ki characters from a contact and 64 Ki from a
 * stranger (J9), and the chat screen lays a bubble's text out whole, on the
 * thread that draws the screen: text built to be costly to lay out -- tens
 * of thousands of combining marks, the class of WhatsApp's "black dot" --
 * could stall it until Android offers to close the app. A preview bounds
 * what arrives unasked; "Show all" draws the rest when the user chooses.
 * Shared by Android and the desktop.
 */
object LongMessage {

    /** More than any ordinary message; a few screens of text. */
    const val PREVIEW_CHARS = 4000

    fun isLong(body: String): Boolean = body.length > PREVIEW_CHARS

    /**
     * The first [PREVIEW_CHARS] characters, cut where no surrogate pair is
     * split, and an ellipsis; a message that is not long, unchanged.
     */
    fun preview(body: String): String {
        if (!isLong(body)) return body
        var end = PREVIEW_CHARS
        if (Character.isHighSurrogate(body[end - 1]) && Character.isLowSurrogate(body[end])) end--
        return body.substring(0, end) + "\u2026"
    }

    /** What the button says: how much more there is. */
    fun showAllLabel(body: String): String =
        "Show all (%,d characters)".format(java.util.Locale.ROOT, body.length)
}
