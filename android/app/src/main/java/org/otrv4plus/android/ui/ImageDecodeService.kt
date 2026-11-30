// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.app.Service
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.graphics.Matrix
import android.media.ExifInterface
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import java.io.ByteArrayInputStream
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
 * [DECODE_ANY] is for the user's OWN picture (OwnAvatar, rc.215): any format
 * the phone reads -- HEIC/HEIF and AVIF through ImageDecoder on Android 9+ --
 * turned the right way up, so the app no longer decodes even a file the user
 * picked (it may be a picture someone sent and the user saved).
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
                DECODE, DECODE_ANY -> {
                    val input = data.readFileDescriptor()
                    val maxSide = data.readInt().coerceIn(1, MAX_SIDE)
                    val out = data.readFileDescriptor()
                    val result = runCatching {
                        readAll(input)?.let {
                            if (code == DECODE_ANY) decodeAny(it, maxSide) else decode(it, maxSide)
                        }
                    }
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

    private fun decode(bytes: ByteArray, maxSide: Int): Decoded? =
        sampled(bytes, maxSide)?.let { toDecoded(it, maxSide) }

    /** BitmapFactory, sampled down to about [maxSide]: received pictures. */
    private fun sampled(bytes: ByteArray, maxSide: Int): Bitmap? {
        val (w0, h0) = bounds(bytes) ?: return null
        var sample = 1
        while (w0 / sample > maxSide || h0 / sample > maxSide) sample *= 2
        val options = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
    }

    /**
     * The user's own picture: any format the phone reads, upright. Android
     * 9+ tries ImageDecoder first (it applies the EXIF orientation itself);
     * what it rejects, and everything on 8.x, goes to BitmapFactory with the
     * orientation applied here. A picture over [MAX_PIXELS] is refused.
     */
    private fun decodeAny(bytes: ByteArray, maxSide: Int): Decoded? {
        val modern: Bitmap? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching {
                ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
                    val w = info.size.width
                    val h = info.size.height
                    require(w > 0 && h > 0 && w.toLong() * h <= MAX_PIXELS) { "size" }
                    decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                    decoder.isMutableRequired = false
                    val long = maxOf(w, h)
                    if (long > maxSide) {
                        val scale = maxSide.toDouble() / long
                        decoder.setTargetSize(maxOf(1, (w * scale).toInt()), maxOf(1, (h * scale).toInt()))
                    }
                }
            }.getOrNull()
        } else {
            null
        }
        val bmp = modern ?: run {
            val (w0, h0) = bounds(bytes) ?: return null
            if (w0.toLong() * h0 > MAX_PIXELS) return null
            val decoded = sampled(bytes, maxSide) ?: return null
            upright(decoded, bytes)
        }
        return toDecoded(bmp, maxSide)
    }

    /** [bmp] turned as the file's EXIF orientation says (BitmapFactory ignores it). */
    private fun upright(bmp: Bitmap, bytes: ByteArray): Bitmap {
        val degrees = runCatching {
            when (ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)) {
                ExifInterface.ORIENTATION_ROTATE_90 -> 90f
                ExifInterface.ORIENTATION_ROTATE_180 -> 180f
                ExifInterface.ORIENTATION_ROTATE_270 -> 270f
                else -> 0f
            }
        }.getOrDefault(0f)
        if (degrees == 0f) return bmp
        val turned = Bitmap.createBitmap(bmp, 0, 0, bmp.width, bmp.height,
                                         Matrix().apply { postRotate(degrees) }, true)
        if (turned !== bmp) bmp.recycle()
        return turned
    }

    /** At most [maxSide] a side, ARGB_8888, as raw pixels. */
    private fun toDecoded(decoded: Bitmap, maxSide: Int): Decoded? {
        var bmp = decoded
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
        /** The user's own picture: any format, upright (see the class doc). */
        const val DECODE_ANY = IBinder.FIRST_CALL_TRANSACTION + 2

        /** Larger than any phone camera; a bigger "picture" is not decoded. */
        const val MAX_PIXELS = 100_000_000L

        /** The largest side either process accepts (the viewer's limit). */
        const val MAX_SIDE = 2048

        /** The most of a picture the decoder reads; a larger one is not shown. */
        const val MAX_INPUT_BYTES = 64 * 1024 * 1024
    }
}
