// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Only real WebP, HEIF/HEIC, AVIF and JPEG XL files reach an image tool,
 * told by their first bytes, and every command names the reader it must use
 * (docs/SECURITY_ISSUES.md I7). A file of drawing instructions chosen as
 * one's own picture could otherwise make ImageMagick or ffmpeg read other
 * files on the computer into the picture the app publishes.
 */
class ConvertibleImageTest {

    private fun bytes(vararg parts: Any): ByteArray = buildList {
        for (part in parts) when (part) {
            is String -> part.toByteArray(Charsets.US_ASCII).forEach { add(it) }
            is Int -> add(part.toByte())
            else -> error(part)
        }
    }.toByteArray()

    /** An ISO BMFF `ftyp` box: size, "ftyp", major brand, version, brands. */
    private fun ftyp(major: String, vararg compatible: String): ByteArray {
        val size = 16 + 4 * compatible.size
        return bytes(0, 0, 0, size, "ftyp", major, 0, 0, 0, 0, *compatible)
    }

    @Test
    fun theRasterFormatsAreToldByTheirFirstBytes() {
        assertEquals(ConvertibleImage.Kind.WEBP,
                     ConvertibleImage.kind(bytes("RIFF", 0x14, 0x16, 0, 0, "WEBPVP8 ")))
        assertEquals(ConvertibleImage.Kind.HEIC, ConvertibleImage.kind(ftyp("heic", "mif1", "heic")))
        assertEquals(ConvertibleImage.Kind.HEIC, ConvertibleImage.kind(ftyp("mif1", "heic", "miaf")))
        assertEquals(ConvertibleImage.Kind.AVIF, ConvertibleImage.kind(ftyp("avif", "avif", "mif1")))
        assertEquals(ConvertibleImage.Kind.AVIF, ConvertibleImage.kind(ftyp("mif1", "avif", "miaf")))
        assertEquals(ConvertibleImage.Kind.JXL, ConvertibleImage.kind(bytes(0xFF, 0x0A, 0xF8, 0x3E)))
        assertEquals(ConvertibleImage.Kind.JXL,
                     ConvertibleImage.kind(bytes(0, 0, 0, 0x0C, "JXL ", 0x0D, 0x0A, 0x87, 0x0A)))
    }

    @Test
    fun anythingElseIsRefusedWhateverItIsCalled() {
        // Drawing instructions, SVG, PostScript, a playlist, an MP4 video,
        // nothing at all: no tool sees them.
        for (head in listOf("viewbox 0 0 400 100\nimage over 0,0 0,0 'text:/etc/passwd'",
                            "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\">",
                            "<svg width=\"1\" height=\"1\">", "%!PS-Adobe-3.0", "#EXTM3U\n",
                            "ffconcat version 1.0\nfile /etc/passwd", "")) {
            assertNull(ConvertibleImage.kind(head.toByteArray(Charsets.US_ASCII)), head)
        }
        assertNull(ConvertibleImage.kind(ftyp("isom", "isom", "mp41")), "an MP4 video")
        assertNull(ConvertibleImage.kind(bytes("RIFF", 0, 0, 0, 0, "AVI ")), "an AVI video")
        assertNull(ConvertibleImage.kind(bytes(0, 0, 0, 8, "ftyp")), "an ftyp box too short")
    }

    @Test
    fun brandsPastTheBoxAreNotRead() {
        // The box says 16 bytes: the "heic" after it belongs to the next box.
        val head = ftyp("isom") + bytes("heic")
        assertNull(ConvertibleImage.kind(head))
    }

    @Test
    fun everyCommandNamesItsReader() {
        val path = "/home/someone/Pictures/cat.webp"
        for (kind in ConvertibleImage.Kind.entries) {
            val commands = ConvertibleImage.commands(path, kind)
            for (command in commands) {
                when (command.first()) {
                    "magick", "convert" -> assertEquals("${kind.magick}:$path[0]", command[1])
                    "dwebp" -> assertEquals(ConvertibleImage.Kind.WEBP, kind)
                    "ffmpeg" -> {
                        val input = command.indexOf("-i")
                        assertEquals("file:$path", command[input + 1])
                        assertEquals(kind.ffmpeg, command[command.indexOf("-f") + 1])
                        assertTrue(command.indexOf("-f") < input, "the demuxer is an input option")
                        assertEquals("file", command[command.indexOf("-protocol_whitelist") + 1])
                        assertTrue(command.indexOf("-protocol_whitelist") < input)
                    }
                    else -> error(command)
                }
            }
            assertEquals(listOf("magick", "convert", "ffmpeg"),
                         commands.map { it.first() }.filter { it != "dwebp" }, kind.name)
        }
    }
}
