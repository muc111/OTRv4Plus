// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.SystemFlavorMap
import java.awt.datatransfer.UnsupportedFlavorException
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * What the desktop puts on the clipboard carries the mark clipboard managers
 * keep no history of, beside the text (docs/SECURITY_ISSUES.md I9). Under a
 * real X server, xclip reads `x-kde-passwordManagerHint` as `secret` and the
 * text as before; this checks the offer and the mapping without a display.
 */
class SecretClipboardTest {

    @Test
    fun theOfferHoldsTheTextAndTheMark() {
        val offer = SecretClipboard.Offer("a private message")
        assertContentEquals(arrayOf(DataFlavor.stringFlavor, SecretClipboard.HINT_FLAVOR),
                            offer.transferDataFlavors)
        assertEquals("a private message", offer.getTransferData(DataFlavor.stringFlavor))
        val hint = offer.getTransferData(SecretClipboard.HINT_FLAVOR) as InputStream
        assertEquals("secret", hint.readBytes().toString(Charsets.US_ASCII))
        assertTrue(offer.isDataFlavorSupported(SecretClipboard.HINT_FLAVOR))
        assertFailsWith<UnsupportedFlavorException> { offer.getTransferData(DataFlavor.imageFlavor) }
    }

    @Test
    fun theMarkGoesOutUnderTheNameTheManagersRead() {
        assertTrue(SecretClipboard.ready())
        val map = SystemFlavorMap.getDefaultFlavorMap() as SystemFlavorMap
        assertTrue("x-kde-passwordManagerHint" in map.getNativesForFlavor(SecretClipboard.HINT_FLAVOR))
        assertEquals("x-kde-passwordManagerHint", SecretClipboard.HINT_NATIVE)
    }
}
