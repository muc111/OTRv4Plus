// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.io.File

/**
 * Which picture files [Avatars] may hand to an image tool, and how.
 *
 * ImageMagick and ffmpeg choose how to read a file from its contents or its
 * name. Given drawing instructions (MVG, SVG, MSL), PostScript or a playlist
 * (HLS, concat) they follow them, and those can pull other files on this
 * computer into the picture -- which the app then publishes to every
 * contact. A picture somebody sent, saved and chosen as one's own is just
 * such a file, and the chooser takes any file. So a tool only ever sees one
 * of the raster formats this exists for, told by its first bytes (never its
 * name), with the reader named on the command line, so it cannot pick
 * another.
 */
internal object ConvertibleImage {

    /** A format ImageIO cannot read: ImageMagick's coder, ffmpeg's demuxer. */
    enum class Kind(val magick: String, val ffmpeg: String) {
        WEBP("WEBP", "webp_pipe"),
        HEIC("HEIC", "mov"),
        AVIF("AVIF", "mov"),
        JXL("JXL", "jpegxl_pipe"),
    }

    /** Enough to see an ISO BMFF `ftyp` box's brands. */
    const val HEAD_BYTES = 256

    // HEIF's generic brands (mif1, msf1, mif2) too: ImageMagick's HEIC coder
    // reads any HEIF through libheif, AV1 inside as well as HEVC.
    private val HEIC_BRANDS = setOf("heic", "heix", "heim", "heis", "hevc", "hevx", "hevm", "hevs",
                                    "mif1", "msf1", "mif2")
    private val AVIF_BRANDS = setOf("avif", "avis")
    private val JXL_CONTAINER = byteArrayOf(0, 0, 0, 0x0C, 'J'.code.toByte(), 'X'.code.toByte(),
                                            'L'.code.toByte(), ' '.code.toByte(), 0x0D, 0x0A,
                                            0x87.toByte(), 0x0A)

    fun kind(file: File): Kind? =
        runCatching { file.inputStream().use { it.readNBytes(HEAD_BYTES) } }.getOrNull()?.let(::kind)

    fun kind(head: ByteArray): Kind? {
        if (ascii(head, 0, 4) == "RIFF" && ascii(head, 8, 4) == "WEBP") return Kind.WEBP
        if (head.size >= 2 && head[0] == 0xFF.toByte() && head[1] == 0x0A.toByte()) return Kind.JXL
        if (head.size >= JXL_CONTAINER.size &&
            head.copyOfRange(0, JXL_CONTAINER.size).contentEquals(JXL_CONTAINER)) return Kind.JXL
        if (ascii(head, 4, 4) != "ftyp") return null
        // The box's own size bounds its brands: the major brand at 8, the
        // minor version at 12, compatible brands from 16.
        val size = ((head[0].toInt() and 0xFF) shl 24) or ((head[1].toInt() and 0xFF) shl 16) or
                   ((head[2].toInt() and 0xFF) shl 8) or (head[3].toInt() and 0xFF)
        if (size < 16) return null
        val end = minOf(size, head.size)
        val brands = buildList {
            ascii(head, 8, 4)?.let(::add)
            var at = 16
            while (at + 4 <= end) { ascii(head, at, 4)?.let(::add); at += 4 }
        }
        return when {
            brands.any { it in AVIF_BRANDS } -> Kind.AVIF
            brands.any { it in HEIC_BRANDS } -> Kind.HEIC
            else -> null
        }
    }

    /**
     * The commands tried, in order, for a file of [kind] at [path]. Each
     * writes one PNG frame (at most 512 px) to stdout; no shell, the path is
     * one argument, and every one names its reader: ImageMagick's coder
     * prefix, dwebp (WebP only), ffmpeg's demuxer with nothing but local
     * files allowed.
     */
    fun commands(path: String, kind: Kind): List<List<String>> = buildList {
        val input = "${kind.magick}:$path[0]"
        add(listOf("magick", input, "-auto-orient", "-thumbnail", "512x512", "png:-"))
        add(listOf("convert", input, "-auto-orient", "-thumbnail", "512x512", "png:-"))
        if (kind == Kind.WEBP) add(listOf("dwebp", "-quiet", path, "-png", "-o", "-"))
        add(listOf("ffmpeg", "-v", "error", "-protocol_whitelist", "file", "-f", kind.ffmpeg,
                   "-i", "file:$path", "-frames:v", "1", "-vf", "scale='min(512,iw)':-2",
                   "-f", "image2pipe", "-c:v", "png", "-"))
    }

    private fun ascii(bytes: ByteArray, at: Int, length: Int): String? {
        if (at + length > bytes.size) return null
        val part = bytes.copyOfRange(at, at + length)
        if (part.any { it < 0x20 || it > 0x7E }) return null
        return String(part, Charsets.US_ASCII)
    }
}
