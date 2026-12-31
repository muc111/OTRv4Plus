// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.util.Base64
import javax.imageio.ImageIO
import javax.imageio.stream.MemoryCacheImageOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.Assume.assumeTrue

/**
 * JPEG and WebP from other people are decoded by the system's djpeg and
 * dwebp in a separate process, in a sandbox where bubblewrap works, never by
 * Skia (docs/SECURITY_ISSUES.md I8): the size read here from the header,
 * refused past the limit before any tool runs, scaled down while decoding,
 * and what comes back read strictly.
 */
class ExternalImageTest {

    private fun b64(s: String) = Base64.getDecoder().decode(s)

    private val lossy = b64("UklGRm4CAABXRUJQVlA4IGICAACQDgCdASolABcAPjEUh0KiIQ1VAgAQAYJbACdMoRz77d+MHsCVF+2fdXaDrAcsB6gPBA9XT1Aea76In909gD9mfYA/QD0o/2R+AP+8/5j9qvZuaIK0FACfE/5RsC/oP2Av4Z/bepn6D36zGBLomm5QqdSBkxMwdh/HHcz5GAD2oTCMXSpCUsYkJrg+QStTfMA1/s8aGTs1YhymGXB+o2bpClGkI59/wYuCsN2PTa2aYCJCjH6xANb0X7w4WDmyjf/uDlncWRE7ZTMEUPA2ypvGYUqmPGGWH/3/FuAREJBnXHbjziwh5vXx1F9k5I0kIbnBbPGx9hP0KBC2j78V9d6BdYGx9pTp7T6Tm08GkQ78aPu+mly45J+/kDt/pUO65HnlY8KH/z3YnKA3P9TDUoA4nyFFkXwsRB4JFU1dbUdABwq/zdPZI3DfUw/PVSdUQ9FLfhH79tD3+RfFPIVqE3xmoK3JWr8XKRgt26uUnZ6JU7bS8E4He4Bdtn6+NkBVOLVOPh+ICawp9mevpyEDMKaF464NpJXZhhZb3K4JDFvOcP/8an3eH9xNVBnG1bk7upu1RnkQj+l+erGZ3qGSmPxfTle7gTr9t3/lJ4HlM7P2vMHtL3YWkpSFn/OL3XUQIk6W14mRMzFMubbzJgVeASm6yL0n6evAcFglUd/uv9AT08sTsDRHbzJt2zEY6rt/NuyzH05ER+46H+4khB+/1/Qnh6eC/9nAbf/I6+0ozpddd/6DE3R22Fv/lfMo59uM1f7+75N6A04c+OF9S1uee/+qZxidB9w57bB/7uXglf+Q/AAA")            // VP8, 37 x 23
    private val lossless = b64("UklGRlIAAABXRUJQVlA4TEYAAAAvHAAEEA9wBcu76F9B+sn/oQVGbSNJgjDPvbegNrSG0hDmec+ERkT/Y7MUuBgcGCpksfkItBhyTBQSbGVCLB4cDYoMfjIC")      // VP8L, 29 x 17, with alpha
    private val extended = b64("UklGRlACAABXRUJQVlA4WAoAAAAQAAAAHgAAEgAAQUxQSD4AAAABD/Dk/4iI4CiSbCmShhQkcNxnWtqX8iX8IztpI6L/8dlj1+1KFCn8eOM1vFo0aRKRsHLHrb/VqFL588VnBFZQOCDsAQAA8AwAnQEqHwATAD4xFIhCoiEhGAQAIAMEtgBOmUI/w8A/GD8M70O3b1y+wDtAbYDmSf5n7APJu6wD0AP1P9H39lvgE/bX9pfZQ/8CfBQTXwD+ibAL6W9gD+L9Mb0Sf1NEUDVrEn2D/XLU40VU98PCAAD6cm2dnYFz6CIyHlaa+4nUCycLQqWrbkmkiQLCz154RExD1Nvl1sY5WqEWSXKz9mtNKFDE9xwrHIzdmWOLUJeiab7v/rhkFHsVuIKQ5aX9jYIDI21X8we42Jsk//cmsSVBRoVPb+PHZxes8JochFnAaQVf3o7io6QK8RVwEBSDdisox4YnuQI9zKRE7gAP94oXU0KSZdInjrC3dPrDU6Gb6G2refN5hSUq+tfEw+t1oJAj57UXVmzSRoEm1NNHice0II4hZg5Ec/vpcL6DTCtTftLuCAI3jPaalxxYxDCwvuw6GIq0VaQ//HbN0KxYgP4UMg2TJUerxWt+zH0s+oM4XGalE79tIGAfeP/otWbTcaO/B7KgPb+2iT3yL4eX+VH8TEP/z7UrHrdzngtkXPR35k9mJLde0f4UVMzZD6v2Av39Q1B0Zns3BlxbVQ1u/hNZ/duggyHlO/vtNAR9BnL573/8Ys/dv7be0JBgPHxMTVlmHw/yXdfxugAA")      // VP8X, 31 x 19, with alpha
    private val progressive = b64("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4RDgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wgARCAAVAC0DASIAAhEBAxEB/8QAFwABAQEBAAAAAAAAAAAAAAAAAAIBA//EABgBAQADAQAAAAAAAAAAAAAAAAADBAYH/9oADAMBAAIQAxAAAAGdvN3zecvSKSdRPQAA/8QAGxAAAgIDAQAAAAAAAAAAAAAAAAIBEQMSIyD/2gAIAQEAAQUC5wUhaHOCkFlZLNjYs2GyQvv/xAAkEQAAAwcEAwAAAAAAAAAAAAABAkEAAxESMYGRICEiUWGhwf/aAAgBAwEBPwGZ5WBs90S3lonBDZQLIOGkfPOAFMI/ajtC/vR//8QAGhEAAQUBAAAAAAAAAAAAAAAAAgABESFhIP/aAAgBAgEBPwGBxVikBuW4/8QAIRAAAQIGAgMAAAAAAAAAAAAAABEhECJBQlGRAfECIIH/2gAIAQEABj8Ct6ElwLLkt6ElwMju0K6K6hXRd88eff8A/8QAHxAAAQQCAwEBAAAAAAAAAAAAAQARIUExwVFhoSCx/9oACAEBAAE/IYKADqAWvESGFmRckbQIZUdFwDpQUAHUAteIkMLMi5I2iBJlAuXB8TXactg8OgJGKWtEQMWtSa7TlsHh0BIxS1oMHEnyPwff/9oADAMBAAIAAwAAABAEEEMMP//EAB8RAAICAQQDAAAAAAAAAAAAAAERITEAIFFhgZHB8P/aAAgBAwEBPxBsG2C1wPp6CKzYYHL5DdUQM5Z9hSfIJAhYTE6P/8QAIBEAAQQCAQUAAAAAAAAAAAAAAREhMUEAgVEgYXGRof/aAAgBAgEBPxBBieEcORO+1riHavFndj38yZANBoDrULpuj//EACAQAQACAgICAwEAAAAAAAAAAAERQQAhMWFRkYGxwSD/2gAIAQEAAT8Q/DYfRN+XjEjRV2bI1OzYvnAhRUy7I3OzRvjPw2H0Tfl4xI0VdmyNTs2L5xAUFIYJCRzJAeusq59NPkiIi+J1zrBiQo9lygr2VcYsWEHpuUNei6nKufTT5IiIvidc6wYkKPZcoK9lXGIjhApWGZI6bqf7/9k=") // a progressive JPEG (SOF2), 45 x 21

    private fun jpeg(w: Int, h: Int, rgb: Int = 0xFF3080C0.toInt()): ByteArray {
        val image = BufferedImage(w, h, BufferedImage.TYPE_INT_RGB)
        for (y in 0 until h) for (x in 0 until w) image.setRGB(x, y, rgb)
        return ByteArrayOutputStream().use { out ->
            MemoryCacheImageOutputStream(out).use { assertTrue(ImageIO.write(image, "jpg", it)) }
            out.toByteArray()
        }
    }

    /** A JPEG that is only its start and a frame header claiming [w] x [h]. */
    private fun jpegClaiming(w: Int, h: Int, marker: Int = 0xC0): ByteArray = byteArrayOf(
        0xFF.toByte(), 0xD8.toByte(),
        0xFF.toByte(), 0xFF.toByte(),                                   // a fill byte
        0xFF.toByte(), 0xE1.toByte(), 0x00, 0x04, 0x41, 0x42,           // an APP1 segment first
        0xFF.toByte(), marker.toByte(), 0x00, 0x0B, 0x08,
        (h ushr 8).toByte(), h.toByte(), (w ushr 8).toByte(), w.toByte(), 0x01, 0x01, 0x11, 0x00,
    )

    @Test
    fun formatsAreToldByTheirFirstBytes() {
        assertEquals(ExternalImage.Format.JPEG, ExternalImage.format(jpeg(4, 3)))
        for (webp in listOf(lossy, lossless, extended)) assertEquals(ExternalImage.Format.WEBP, ExternalImage.format(webp))
        assertNull(ExternalImage.format("GIF89a".toByteArray()))
        assertNull(ExternalImage.format(byteArrayOf(0xFF.toByte(), 0xD8.toByte())))
    }

    @Test
    fun theSizeIsReadFromTheHeader() {
        assertEquals(40 to 30, ExternalImage.size(jpeg(40, 30)))
        assertEquals(45 to 21, ExternalImage.size(progressive))
        assertEquals(37 to 23, ExternalImage.size(lossy))
        assertEquals(29 to 17, ExternalImage.size(lossless))
        assertEquals(31 to 19, ExternalImage.size(extended))
        assertEquals(1000 to 700, ExternalImage.jpegSize(jpegClaiming(1000, 700)))
        assertEquals(1000 to 700, ExternalImage.jpegSize(jpegClaiming(1000, 700, marker = 0xC2)))
    }

    @Test
    fun aHeaderThatSaysNothingUsableGivesNoSize() {
        val whole = jpeg(40, 30)
        for (cut in listOf(3, 10, 20, 40)) assertNull(ExternalImage.jpegSize(whole.copyOf(cut)), "cut at $cut")
        assertNull(ExternalImage.jpegSize(jpegClaiming(0, 700)))           // a height from DNL: not shown
        assertNull(ExternalImage.jpegSize(jpegClaiming(1000, 700, marker = 0xC4)))  // DHT is not a frame
        val scanFirst = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xDA.toByte(), 0x00, 0x02)
        assertNull(ExternalImage.jpegSize(scanFirst))
        for (cut in listOf(12, 20, 25, 29)) assertNull(ExternalImage.webpSize(lossy.copyOf(cut)), "cut at $cut")
        val notVp8 = lossy.copyOf().also { it[23] = 0 }                   // the VP8 start code broken
        assertNull(ExternalImage.webpSize(notVp8))
    }

    @Test
    fun whatComesBackIsReadStrictly() {
        fun pnm(header: String, data: ByteArray) = header.toByteArray(Charsets.US_ASCII) + data
        val p6 = assertNotNull(ExternalImage.netpbm(pnm("P6\n2 1\n255\n", byteArrayOf(10, 20, 30, 40, 50, 60)), 16))
        assertEquals(0xFF0A141E.toInt(), p6.getRGB(0, 0))
        assertEquals(0xFF28323C.toInt(), p6.getRGB(1, 0))
        val p5 = assertNotNull(ExternalImage.netpbm(pnm("P5\n1 2\n255\n", byteArrayOf(7, 9)), 16))
        assertEquals(0xFF070707.toInt(), p5.getRGB(0, 0))
        val pam = "P7\nWIDTH 1\nHEIGHT 1\nDEPTH 4\nMAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n"
        val p7 = assertNotNull(ExternalImage.netpbm(pnm(pam, byteArrayOf(1, 2, 3, 4)), 16))
        assertEquals(0x04010203, p7.getRGB(0, 0))
        // short, long, 16-bit, the wrong tuple type, a field twice, too many pixels, a huge number
        assertNull(ExternalImage.netpbm(pnm("P6\n2 1\n255\n", byteArrayOf(1, 2, 3, 4, 5)), 16))
        assertNull(ExternalImage.netpbm(pnm("P6\n2 1\n255\n", ByteArray(7)), 16))
        assertNull(ExternalImage.netpbm(pnm("P6\n2 1\n65535\n", ByteArray(12)), 16))
        assertNull(ExternalImage.netpbm(pnm(pam.replace("RGB_ALPHA", "GRAYSCALE"), ByteArray(4)), 16))
        assertNull(ExternalImage.netpbm(pnm(pam.replace("WIDTH 1\n", "WIDTH 1\nWIDTH 1\n"), ByteArray(4)), 16))
        assertNull(ExternalImage.netpbm(pnm("P6\n5 4\n255\n", ByteArray(60)), 16))
        assertNull(ExternalImage.netpbm(pnm("P6\n1234567 1\n255\n", ByteArray(3)), 1L shl 40))
        assertNull(ExternalImage.netpbm(pnm("P4\n1 1\n", ByteArray(1)), 16))
    }

    @Test
    fun scalingKeepsWithinTheLimit() {
        val max = JavaImage.DECODED_PIXELS
        assertEquals(emptyList(), ExternalImage.jpegScale(4000, 3000, max))
        assertEquals(listOf("-scale", "4/8"), ExternalImage.jpegScale(8000, 6000, max))
        assertEquals(listOf("-scale", "1/8"), ExternalImage.jpegScale(30000, 30000, max))
        assertEquals(emptyList(), ExternalImage.webpScale(4000, 3000, max))
        val (w, h) = ExternalImage.webpScale(16383, 16383, max).drop(1).map { it.toLong() }
        assertTrue(w * h <= max, "$w x $h")
    }

    @Test
    fun aPictureTooLargeIsRefusedBeforeAnyToolRuns() {
        val r = ExternalImage.decode(jpegClaiming(60000, 60000), refusePixels = 50_000_000)
        assertIs<ExternalImage.Result.TooLarge>(r)
        assertEquals(60000, r.width)
        assertIs<ExternalImage.Result.Failed>(ExternalImage.decode("GIF89a....".toByteArray(), 50_000_000))
    }

    @Test
    fun theSystemsToolsDecodeThemInTheirSandbox() {
        assumeTrue("djpeg and dwebp installed", Notifier.findTool("djpeg") != null && Notifier.findTool("dwebp") != null)
        val j = assertIs<ExternalImage.Result.Image>(ExternalImage.decode(jpeg(40, 30), 50_000_000)).image
        assertEquals(40, j.width)
        assertEquals(30, j.height)
        val rgb = j.getRGB(5, 5)
        assertTrue(kotlin.math.abs(((rgb ushr 16) and 0xFF) - 0x30) < 8 && kotlin.math.abs((rgb and 0xFF) - 0xC0) < 8,
                   Integer.toHexString(rgb))
        assertEquals(45, assertIs<ExternalImage.Result.Image>(ExternalImage.decode(progressive, 50_000_000)).image.width)
        for ((webp, size) in listOf(lossy to (37 to 23), lossless to (29 to 17), extended to (31 to 19))) {
            val image = assertIs<ExternalImage.Result.Image>(ExternalImage.decode(webp, 50_000_000)).image
            assertEquals(size, image.width to image.height)
        }
        // Scaled down while decoding, within the limit asked for.
        val small = assertIs<ExternalImage.Result.Image>(ExternalImage.decode(jpeg(40, 30), 50_000_000, maxPixels = 300)).image
        assertTrue(small.width.toLong() * small.height <= 300, "${small.width} x ${small.height}")
        val tiny = assertIs<ExternalImage.Result.Image>(ExternalImage.decode(lossy, 50_000_000, maxPixels = 100)).image
        assertTrue(tiny.width.toLong() * tiny.height <= 100, "${tiny.width} x ${tiny.height}")
        // A broken picture shows nothing.
        assertIs<ExternalImage.Result.Failed>(ExternalImage.decode(lossy.copyOf(200), 50_000_000))
        if (Notifier.findTool("bwrap") != null && System.getenv("OTRV4PLUS_EXPECT_SANDBOX") == "1") {
            assertEquals(true, ExternalImage.sandboxed(ExternalImage.Format.JPEG))
            assertEquals(true, ExternalImage.sandboxed(ExternalImage.Format.WEBP))
        }
    }
}
