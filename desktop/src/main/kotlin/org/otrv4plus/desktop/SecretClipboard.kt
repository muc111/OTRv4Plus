// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.SystemFlavorMap
import java.awt.datatransfer.Transferable
import java.awt.datatransfer.UnsupportedFlavorException
import java.io.ByteArrayInputStream

/**
 * Copy, marked as a secret for the clipboard history (docs/SECURITY_ISSUES.md
 * I9), as Android marks it sensitive (SensitiveClipboard).
 *
 * A clipboard manager keeps what is copied -- KDE's Klipper, CachyOS's and
 * Plasma's default, in a file that outlives the session -- so a message
 * copied out of a private chat would be written to disk in plain text. The
 * offer carries `x-kde-passwordManagerHint: secret` beside the text, the
 * mark password managers use and Klipper, CopyQ and others honour by keeping
 * no history of it. Pasting is unchanged. A manager that ignores the mark
 * keeps the text as before.
 */
internal object SecretClipboard {

    /** The native clipboard format, exactly as the managers look for it. */
    const val HINT_NATIVE = "x-kde-passwordManagerHint"
    val HINT = "secret".toByteArray(Charsets.US_ASCII)

    /** A MIME type must have a slash; the native name above is mapped to it. */
    val HINT_FLAVOR = DataFlavor("application/x-kde-passwordmanagerhint;class=java.io.InputStream",
                                 "Clipboard history hint")

    private val mapped: Boolean by lazy {
        (SystemFlavorMap.getDefaultFlavorMap() as? SystemFlavorMap)?.let { map ->
            map.addUnencodedNativeForFlavor(HINT_FLAVOR, HINT_NATIVE)
            map.addFlavorForUnencodedNative(HINT_NATIVE, HINT_FLAVOR)
            true
        } ?: false
    }

    /** What is put on the clipboard: the text, and the mark. */
    class Offer(private val text: String) : Transferable {
        override fun getTransferDataFlavors(): Array<DataFlavor> = arrayOf(DataFlavor.stringFlavor, HINT_FLAVOR)
        override fun isDataFlavorSupported(flavor: DataFlavor): Boolean =
            flavor == DataFlavor.stringFlavor || flavor == HINT_FLAVOR
        override fun getTransferData(flavor: DataFlavor): Any = when (flavor) {
            DataFlavor.stringFlavor -> text
            HINT_FLAVOR -> ByteArrayInputStream(HINT)
            else -> throw UnsupportedFlavorException(flavor)
        }
    }

    /** True once the mark's native name is registered with AWT. */
    fun ready(): Boolean = mapped

    fun copy(text: String) {
        ready()
        Toolkit.getDefaultToolkit().systemClipboard.setContents(Offer(text), null)
    }
}
