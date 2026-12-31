// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** J9, follow-up: a long message is drawn as a preview until asked for. */
class LongMessageTest {

    @Test fun anOrdinaryMessageIsDrawnWhole() {
        val body = "x".repeat(LongMessage.PREVIEW_CHARS)
        assertFalse(LongMessage.isLong(body))
        assertEquals(body, LongMessage.preview(body))
    }

    @Test fun aLongMessageIsCutToThePreview() {
        val body = "y".repeat(256 * 1024)
        assertTrue(LongMessage.isLong(body))
        val shown = LongMessage.preview(body)
        assertEquals(LongMessage.PREVIEW_CHARS + 1, shown.length)
        assertTrue(shown.endsWith("\u2026"))
    }

    @Test fun combiningMarksAreCutLikeAnythingElse() {
        // A base letter under tens of thousands of combining marks: the text
        // that is costly to lay out is cut to the preview like any other.
        val body = "a" + "\u0301".repeat(64 * 1024)
        assertEquals(LongMessage.PREVIEW_CHARS + 1, LongMessage.preview(body).length)
    }

    @Test fun noSurrogatePairIsSplit() {
        val emoji = "\uD83D\uDE00"      // one character, two chars
        val body = "z".repeat(LongMessage.PREVIEW_CHARS - 1) + emoji + "tail"
        val shown = LongMessage.preview(body)
        assertFalse(Character.isHighSurrogate(shown[shown.length - 2]))
        assertEquals(LongMessage.PREVIEW_CHARS - 1 + 1, shown.length)
    }

    @Test fun theButtonSaysHowLongTheMessageIs() {
        assertEquals("Show all (262,144 characters)", LongMessage.showAllLabel("q".repeat(262_144)))
    }
}
