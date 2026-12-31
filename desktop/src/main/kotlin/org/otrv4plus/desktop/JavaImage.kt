// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import javax.imageio.ImageIO
import javax.imageio.ImageReader
import javax.imageio.stream.MemoryCacheImageInputStream
import kotlin.math.ceil
import kotlin.math.sqrt

/**
 * PNG and GIF pictures from other people, decoded by the JDK's own readers,
 * which are written in Java, rather than by the libpng and GIF code built
 * into Skia (docs/SECURITY_ISSUES.md I8).
 *
 * The desktop's Skia comes with Compose (Skiko 0.8.18, held with it: D6),
 * so its libpng is a 2024 one -- older than libpng 1.6.56, which fixed a
 * use-after-free in the code every decoder runs on a palette or a
 * transparency chunk (CVE-2026-33416). A server's sign-up CAPTCHA arrives
 * before the server has proved anything, and Android decodes it in an
 * isolated process; the desktop has no such process, so it keeps native
 * code away from the formats Java can read itself. JPEG and WebP still go
 * to Skia.
 */
internal object JavaImage {

    /** Decoded at most this many pixels; a larger picture is subsampled. */
    const val DECODED_PIXELS = 16L * 1024 * 1024

    fun handles(head: ByteArray): Boolean = isPng(head) || isGif(head)

    /** Width and height from the header alone, or null. */
    fun size(bytes: ByteArray): Pair<Int, Int>? = withReader(bytes) { reader ->
        val w = reader.getWidth(0)
        val h = reader.getHeight(0)
        if (w > 0 && h > 0) w to h else null
    }

    /**
     * The first frame, at most [maxPixels] pixels after subsampling; null
     * for anything but a PNG or GIF the JDK reads, or past [refusePixels].
     */
    fun decode(bytes: ByteArray, refusePixels: Long, maxPixels: Long = DECODED_PIXELS): BufferedImage? =
        withReader(bytes) { reader ->
            val w = reader.getWidth(0)
            val h = reader.getHeight(0)
            if (w <= 0 || h <= 0 || w.toLong() * h > refusePixels) return@withReader null
            val param = reader.defaultReadParam
            val step = step(w, h, maxPixels)
            if (step > 1) param.setSourceSubsampling(step, step, 0, 0)
            reader.read(0, param)
        }

    /** The smallest whole step that brings w x h within [maxPixels]. */
    fun step(w: Int, h: Int, maxPixels: Long): Int {
        val pixels = w.toLong() * h
        if (pixels <= maxPixels) return 1
        var step = ceil(sqrt(pixels.toDouble() / maxPixels)).toInt()
        while (ceilDiv(w, step) * ceilDiv(h, step) > maxPixels) step++
        return step
    }

    private fun ceilDiv(a: Int, b: Int): Long = ((a.toLong() + b - 1) / b)

    private fun isPng(b: ByteArray): Boolean =
        b.size >= 8 && b[0] == 0x89.toByte() && b[1] == 'P'.code.toByte() && b[2] == 'N'.code.toByte() &&
            b[3] == 'G'.code.toByte() && b[4] == 0x0D.toByte() && b[5] == 0x0A.toByte() &&
            b[6] == 0x1A.toByte() && b[7] == 0x0A.toByte()

    private fun isGif(b: ByteArray): Boolean =
        b.size >= 6 && String(b, 0, 6, Charsets.US_ASCII).let { it == "GIF87a" || it == "GIF89a" }

    /**
     * Only the JDK's own reader for the format the first bytes name: a
     * plugin on the class path, native or not, is never chosen. The bytes
     * stay in memory: ImageIO's default stream for an InputStream caches it
     * in a temporary FILE, and a received picture must not reach the disk.
     */
    private fun <T> withReader(bytes: ByteArray, use: (ImageReader) -> T?): T? {
        val format = when {
            isPng(bytes) -> "png"
            isGif(bytes) -> "gif"
            else -> return null
        }
        val reader = ImageIO.getImageReadersByFormatName(format).asSequence()
            .firstOrNull { it.javaClass.name.startsWith("com.sun.imageio.plugins.$format.") } ?: return null
        return try {
            MemoryCacheImageInputStream(ByteArrayInputStream(bytes)).use { input ->
                reader.input = input
                use(reader)
            }
        } catch (_: Exception) {
            null
        } finally {
            reader.dispose()
        }
    }
}
