// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import javax.imageio.ImageIO
import javax.imageio.stream.MemoryCacheImageOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * PNG and GIF from other people are decoded by the JDK's Java readers, not
 * Skia's native libpng (docs/SECURITY_ISSUES.md I8): told by their first
 * bytes, the size read from the header alone, refused past the limit
 * unread, subsampled within it.
 */
class JavaImageTest {

    private fun encoded(format: String, w: Int, h: Int): ByteArray {
        val image = BufferedImage(w, h, when (format) {
            "gif" -> BufferedImage.TYPE_BYTE_INDEXED
            "jpg" -> BufferedImage.TYPE_INT_RGB          // JPEG has no alpha
            else -> BufferedImage.TYPE_INT_ARGB
        })
        image.setRGB(0, 0, 0xFF00FF00.toInt())
        return ByteArrayOutputStream().use { out ->
            MemoryCacheImageOutputStream(out).use { assertTrue(ImageIO.write(image, format, it), format) }
            out.toByteArray()
        }
    }

    /** A PNG whose header claims [w] x [h] and holds no picture at all. */
    private fun pngClaiming(w: Int, h: Int): ByteArray {
        fun be(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        val body = "IHDR".toByteArray(Charsets.US_ASCII) + be(w) + be(h) + byteArrayOf(8, 6, 0, 0, 0)
        val crc = CRC32().apply { update(body) }.value.toInt()
        return byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(),
                           0x0D, 0x0A, 0x1A, 0x0A) + be(13) + body + be(crc)
    }

    @Test
    fun pngAndGifAreReadInJava() {
        for (format in listOf("png", "gif")) {
            val bytes = encoded(format, 40, 30)
            assertTrue(JavaImage.handles(bytes), format)
            assertEquals(40 to 30, JavaImage.size(bytes), format)
            val image = assertNotNull(JavaImage.decode(bytes, refusePixels = 50_000_000), format)
            assertEquals(40, image.width)
            assertEquals(30, image.height)
        }
    }

    @Test
    fun theReaderIsTheJdksOwn() {
        for (format in listOf("png", "gif")) {
            val names = ImageIO.getImageReadersByFormatName(format).asSequence().map { it.javaClass.name }.toList()
            assertTrue(names.any { it.startsWith("com.sun.imageio.plugins.$format.") }, names.toString())
        }
    }

    @Test
    fun jpegAndWebpAndAnythingElseAreNotTaken() {
        val jpeg = encoded("jpg", 8, 8)
        assertFalse(JavaImage.handles(jpeg))
        assertNull(JavaImage.decode(jpeg, refusePixels = 50_000_000))
        assertFalse(JavaImage.handles("RIFF\u0000\u0000\u0000\u0000WEBPVP8 ".toByteArray(Charsets.ISO_8859_1)))
        assertFalse(JavaImage.handles(ByteArray(0)))
        assertNull(JavaImage.size("GIF89a".toByteArray(Charsets.US_ASCII)), "a header cut short")
    }

    @Test
    fun aHugeClaimIsRefusedUnread() {
        val bomb = pngClaiming(100_000, 100_000)
        assertEquals(100_000 to 100_000, JavaImage.size(bomb), "the size comes from the header alone")
        assertNull(JavaImage.decode(bomb, refusePixels = 50_000_000))
        // A real, readable picture past the limit is refused as well.
        val real = encoded("png", 300, 300)
        assertNotNull(JavaImage.decode(real, refusePixels = 90_000))
        assertNull(JavaImage.decode(real, refusePixels = 89_999))
    }

    @Test
    fun aLargePictureIsSubsampledWithinTheLimit() {
        val bytes = encoded("png", 3000, 2000)
        val image = assertNotNull(JavaImage.decode(bytes, refusePixels = 50_000_000, maxPixels = 1_000_000))
        assertTrue(image.width.toLong() * image.height <= 1_000_000, "${image.width} x ${image.height}")
        assertEquals(1000, image.width, "step 3")
        for ((w, h, max) in listOf(Triple(3000, 2000, 1_000_000L), Triple(4097, 4097, 16L shl 20),
                                   Triple(1, 1, 1L), Triple(50_000, 1_000, 16L shl 20))) {
            val step = JavaImage.step(w, h, max)
            val pixels = ((w + step - 1) / step).toLong() * ((h + step - 1) / step)
            assertTrue(pixels <= max, "$w x $h step $step")
            if (step > 1) {
                val less = step - 1
                assertTrue(((w + less - 1) / less).toLong() * ((h + less - 1) / less) > max, "smallest step")
            }
        }
    }
}
