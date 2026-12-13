// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import java.io.File

/**
 * The app's side of [ImageDecodeService]: a picture someone else made is
 * decoded there, never in this process (audit 2026-11-29, F3). Binding and
 * the bounded read of the pixels are [IsolatedRenderer]'s.
 */
class IsolatedImage(context: Context) : IsolatedRenderer(context, ImageDecodeService::class.java) {

    private val resolver = context.contentResolver

    /** The picture in [file], at most [maxSide] on its longer side; null if not shown. */
    suspend fun decodeFile(file: File, maxSide: Int = ImageDecodeService.MAX_SIDE): Bitmap? =
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { input ->
            decodeFrom(input, maxSide)
        }

    /** The picture in [bytes] (a CAPTCHA, say), handed over through a pipe. */
    suspend fun decodeBytes(bytes: ByteArray, maxSide: Int = ImageDecodeService.MAX_SIDE): Bitmap? {
        val (read, write) = ParcelFileDescriptor.createPipe()
        Thread {
            runCatching {
                ParcelFileDescriptor.AutoCloseOutputStream(write).use { it.write(bytes) }
            }
        }.start()
        return read.use { decodeFrom(it, maxSide) }
    }

    /**
     * The user's own picture at [uri] (OwnAvatar): any format the phone
     * reads, the right way up, at most [maxSide] on its longer side. Only a
     * descriptor of the file crosses over; the app decodes nothing.
     */
    suspend fun decodeOwn(uri: Uri, maxSide: Int): Bitmap? =
        resolver.openFileDescriptor(uri, "r")?.use { input ->
            decodeFrom(input, maxSide, ImageDecodeService.DECODE_ANY)
        }

    /** The picture's width and height as its header states them, or null. */
    suspend fun bounds(file: File): Pair<Int, Int>? {
        val service = bind() ?: return null
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { input ->
                data.writeFileDescriptor(input.fileDescriptor)
                if (!service.transact(ImageDecodeService.BOUNDS, data, reply, 0)) return null
            }
            val w = reply.readInt()
            val h = reply.readInt()
            if (w > 0 && h > 0) w to h else null
        } catch (_: Exception) {
            null
        } finally {
            data.recycle()
            reply.recycle()
        }
    }

    private suspend fun decodeFrom(
        input: ParcelFileDescriptor, maxSide: Int, code: Int = ImageDecodeService.DECODE,
    ): Bitmap? {
        val service: IBinder = bind() ?: return null
        val (read, write) = ParcelFileDescriptor.createPipe()
        val data = Parcel.obtain()
        val reply = Parcel.obtain()
        return try {
            data.writeFileDescriptor(input.fileDescriptor)
            data.writeInt(maxSide)
            data.writeFileDescriptor(write.fileDescriptor)
            if (!service.transact(code, data, reply, 0)) return null
            write.close()
            if (reply.readInt() <= 0) return null
            readPixels(read, maxSide)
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
