// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

/**
 * Questions waiting for the user -- contact requests, secure-group
 * invitations, requests to join a room -- shown ONE AT A TIME with a counter
 * (owner, 2026-12-12: "1/10 so users can progress through each invite or
 * notification ... instead of multiple below each other taking up the
 * screen").
 *
 * The counter keeps the promise the stack was there for: a second asker
 * hidden behind the first is a question the user never gets, so the screen
 * always says how many are waiting. Status banners (the connection, other
 * sessions, notices) are not questions and stay outside it (owner, the same
 * day).
 *
 * Answering does not page by itself: the answered one leaves the list and
 * the next takes its place at the same position.
 */
object AskPager {
    /** The position shown for [index] with [size] waiting: kept in range as
     *  they are answered. */
    fun at(index: Int, size: Int): Int = if (size <= 0) 0 else index.coerceIn(0, size - 1)

    /** "2/10"; "" when one or none is waiting (one question needs no counter). */
    fun label(index: Int, size: Int): String =
        if (size <= 1) "" else "${at(index, size) + 1}/$size"

    fun previous(index: Int, size: Int): Int = at(at(index, size) - 1, size)

    fun next(index: Int, size: Int): Int = at(at(index, size) + 1, size)
}
