// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.content.Context
import android.graphics.Bitmap
import android.os.Parcel
import android.os.ParcelFileDescriptor
import java.io.File

/**
 * The app's side of [PdfRenderService]: ask for a page, get its pixels.
 * Binding and the bounded read are [IsolatedRenderer]'s; the page count the
 * renderer reports must be positive.
 */
class IsolatedPdf(context: Context) : IsolatedRenderer(context, PdfRenderService::class.java) {

    class Page(val pages: Int, val bitmap: Bitmap)

    suspend fun render(file: File, page: Int, maxSide: Int = PdfRenderService.MAX_SIDE): Page? {
        val service = bind() ?: return null
        val (read, write) = ParcelFileDescriptor.createPipe()
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { pdf ->
                data.writeFileDescriptor(pdf.fileDescriptor)
                data.writeInt(page)
                data.writeInt(maxSide)
                data.writeFileDescriptor(write.fileDescriptor)
                if (!service.transact(PdfRenderService.RENDER, data, reply, 0)) return null
            }
            write.close()
            val pages = reply.readInt()
            if (pages <= 0) return null
            readPixels(read, maxSide)?.let { Page(pages, it) }
        } catch (_: Exception) {
            null
        } finally {
            data.recycle()
            reply.recycle()
            runCatching { write.close() }
            runCatching { read.close() }
        }
    }
}
