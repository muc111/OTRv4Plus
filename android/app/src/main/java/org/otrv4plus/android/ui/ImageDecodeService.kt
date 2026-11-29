// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.app.Service
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer

/**
 * Decodes a received picture, in an ISOLATED process (audit 2026-11-29, F3).
 *
 * JPEG, PNG, GIF and WebP are parsed by native code, and a memory bug there
 * is reached by whoever sent the picture: CVE-2023-4863, a heap overflow in
 * libwebp, was exploited through images sent over messengers (BLASTPASS), and
 * Android's BitmapFactory decodes WebP with the same library. So a picture
 * is not decoded where the decrypted messages and keys live. Like
 * [PdfRenderService], this runs with `android:isolatedProcess="true"`
 * (AndroidManifest.xml): no permissions, no access to the app's files, no
 * network. It is handed a read-only descriptor (a file, or a pipe of bytes),
 * reads at most [MAX_INPUT_BYTES] of it, and writes back raw pixels -- a
 * fixed header and width x height x 4 bytes -- which [IsolatedRenderer]
 * bounds. A decoder that a hostile picture breaks breaks here.
 *
 * OtrApplication does not start Python in this process.
 */
class ImageDecodeService : Service() {

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            when (code) {
                BOUNDS -> {
                    val input = data.readFileDescriptor()
                    val size = runCatching { readAll(input)?.let { bounds(it) } }.getOrNull()
                    runCatching { input?.close() }
                    reply?.writeInt(size?.first ?: -1)
                    reply?.writeInt(size?.second ?: -1)
                    return true
                }
                DECODE -> {
                    val input = data.readFileDescriptor()
                    val maxSide = data.readInt().coerceIn(1, MAX_SIDE)
                    val out = data.readFileDescriptor()
                    val result = runCatching { readAll(input)?.let { decode(it, maxSide) } }
                    runCatching { input?.close() }
                    val decoded = result.getOrNull()
                    reply?.writeInt(if (decoded == null) -1 else 1)
                    if (decoded == null || out == null) {
                        runCatching { out?.close() }
                        return true
                    }
                    // Written after the reply, so the caller is already reading.
                    Thread {
                        runCatching {
                            DataOutputStream(ParcelFileDescriptor.AutoCloseOutputStream(out)
                                .buffered(64 * 1024)).use { s ->
                                s.writeInt(decoded.width)
                                s.writeInt(decoded.height)
                                s.write(decoded.pixels)
                            }
                        }
                    }.start()
                    return true
                }
            }
            return super.onTransact(code, data, reply, flags)
        }
    }

    private class Decoded(val width: Int, val height: Int, val pixels: ByteArray)

    /** The whole input, or null when it is larger than [MAX_INPUT_BYTES]. */
    private fun readAll(fd: ParcelFileDescriptor?): ByteArray? {
        fd ?: return null
        val out = ByteArrayOutputStream()
        ParcelFileDescriptor.AutoCloseInputStream(fd).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (out.size() + n > MAX_INPUT_BYTES) return null
                out.write(buf, 0, n)
            }
        }
        return out.toByteArray()
    }

    private fun bounds(bytes: ByteArray): Pair<Int, Int>? {
        val o = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, o)
        return if (o.outWidth > 0 && o.outHeight > 0) o.outWidth to o.outHeight else null
    }

    private fun decode(bytes: ByteArray, maxSide: Int): Decoded? {
        val (w0, h0) = bounds(bytes) ?: return null
        var sample = 1
        while (w0 / sample > maxSide || h0 / sample > maxSide) sample *= 2
        val options = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        var bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options) ?: return null
        if (bmp.width > maxSide || bmp.height > maxSide) {
            val scale = maxSide.toFloat() / maxOf(bmp.width, bmp.height)
            val scaled = Bitmap.createScaledBitmap(
                bmp, (bmp.width * scale).toInt().coerceIn(1, maxSide),
                (bmp.height * scale).toInt().coerceIn(1, maxSide), true)
            if (scaled !== bmp) bmp.recycle()
            bmp = scaled
        }
        if (bmp.config != Bitmap.Config.ARGB_8888) {
            val copy = bmp.copy(Bitmap.Config.ARGB_8888, false)
            bmp.recycle()
            bmp = copy ?: return null
        }
        val buf = ByteBuffer.allocate(bmp.width * bmp.height * 4)
        bmp.copyPixelsToBuffer(buf)
        val out = Decoded(bmp.width, bmp.height, buf.array())
        bmp.recycle()
        return out
    }

    override fun onBind(intent: Intent?): IBinder = binder

    companion object {
        const val DECODE = IBinder.FIRST_CALL_TRANSACTION
        const val BOUNDS = IBinder.FIRST_CALL_TRANSACTION + 1

        /** The largest side either process accepts (the viewer's limit). */
        const val MAX_SIDE = 2048

        /** The most of a picture the decoder reads; a larger one is not shown. */
        const val MAX_INPUT_BYTES = 64 * 1024 * 1024
    }
}
