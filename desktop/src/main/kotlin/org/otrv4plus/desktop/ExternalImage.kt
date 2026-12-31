// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * JPEG and WebP pictures from other people, decoded by the system's own
 * `djpeg` and `dwebp` in a separate process -- inside a bubblewrap sandbox
 * where that works -- and never by Skia in this one
 * (docs/SECURITY_ISSUES.md I8).
 *
 * The desktop's Skia comes with Compose (Skiko 0.8.18, held with it: D6),
 * and so do its libjpeg-turbo and libwebp: 2024 copies that only a Compose
 * upgrade replaces. The system's copies get the system's security updates.
 * Decoding in another process keeps a decoder bug away from this one --
 * the conversations on screen, the account's password while it is typed --
 * and the sandbox (no network, no home directory, a read-only /usr, an empty
 * environment, no new session) keeps it away from the user's files too.
 * Android decodes every picture in an isolated process for the same reason.
 *
 * The picture goes in on stdin and the pixels come back on stdout as PNM or
 * PAM, which [netpbm] reads strictly; the size is read here first, from the
 * header, in Kotlin. A tool that is missing, slow ([TIMEOUT_SECONDS]) or
 * says more than the pixels it was asked for shows no picture. Without the
 * tool, nothing else is tried: Skia's copy is exactly what this avoids.
 */
internal object ExternalImage {

    enum class Format(val tool: String, val library: String) {
        JPEG("djpeg", "libjpeg-turbo"),
        WEBP("dwebp", "libwebp"),
    }

    sealed interface Result {
        class Image(val image: BufferedImage) : Result
        class TooLarge(val width: Int, val height: Int) : Result
        class Missing(val format: Format) : Result
        object Failed : Result
    }

    /** At most this many pixels come back; a larger picture is scaled down while decoding. */
    const val DECODED_PIXELS = JavaImage.DECODED_PIXELS

    const val TIMEOUT_SECONDS = 10L

    fun format(head: ByteArray): Format? = when {
        head.size >= 3 && head[0] == 0xFF.toByte() && head[1] == 0xD8.toByte() &&
            head[2] == 0xFF.toByte() -> Format.JPEG
        head.size >= 12 && ascii(head, 0, "RIFF") && ascii(head, 8, "WEBP") -> Format.WEBP
        else -> null
    }

    fun handles(head: ByteArray): Boolean = format(head) != null

    /** Width and height from the header alone, read here, or null. */
    fun size(bytes: ByteArray): Pair<Int, Int>? = when (format(bytes)) {
        Format.JPEG -> jpegSize(bytes)
        Format.WEBP -> webpSize(bytes)
        null -> null
    }

    /**
     * The picture, scaled down to at most [maxPixels]; [Result.TooLarge] past
     * [refusePixels], before any tool runs.
     */
    fun decode(bytes: ByteArray, refusePixels: Long, maxPixels: Long = DECODED_PIXELS): Result {
        val format = format(bytes) ?: return Result.Failed
        val (w, h) = size(bytes) ?: return Result.Failed
        if (w.toLong() * h > refusePixels) return Result.TooLarge(w, h)
        val tool = Notifier.findTool(format.tool) ?: return Result.Missing(format)
        val args = when (format) {
            Format.JPEG -> listOf("-pnm") + jpegScale(w, h, maxPixels)
            Format.WEBP -> listOf("-quiet", "-pam") + webpScale(w, h, maxPixels) + listOf("-o", "-", "--", "-")
        }
        val bwrap = sandbox(format, tool)
        val command = (if (bwrap != null) listOf(bwrap.path) + SANDBOX + tool.canonicalPath else listOf(tool.path)) + args
        val out = run(command, bytes, outputCap(maxPixels), format) ?: return Result.Failed
        return netpbm(out, maxPixels)?.let { Result.Image(it) } ?: Result.Failed
    }

    // -- the separate process ----------------------------------------------------

    /**
     * bubblewrap's sandbox: every namespace new (no network), the session
     * new (no TIOCSTI into a terminal), no capabilities, the system's /usr
     * read-only and nothing of the home directory, an empty environment.
     */
    private val SANDBOX = listOf(
        "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--clearenv", "--",
    )

    private val PROBES = mapOf(
        // A 2 x 1 picture of each kind, to see the sandbox decode it before
        // trusting it with a real one.
        Format.JPEG to "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4RDgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCAABAAIDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwD5fooor83P77P/2Q==",
        Format.WEBP to "UklGRh4AAABXRUJQVlA4TBEAAAAvAQAAAAdQ5CqUov+BiOh/AAA=",
    )

    private val sandboxes = HashMap<Format, Pair<File?, Boolean>>()

    /**
     * bubblewrap, if [tool] runs in its sandbox here: bubblewrap installed,
     * user namespaces allowed, the tool under /usr. Found once per format, by
     * decoding a probe; where it does not work the tool still runs, as its
     * own process.
     */
    @Synchronized
    private fun sandbox(format: Format, tool: File): File? = sandboxes.getOrPut(format) {
        val bwrap = Notifier.findTool("bwrap")
        if (bwrap == null || !tool.canonicalPath.startsWith("/usr/")) return@getOrPut null to false
        val args = when (format) {
            Format.JPEG -> listOf("-pnm")
            Format.WEBP -> listOf("-quiet", "-pam", "-o", "-", "--", "-")
        }
        val probe = Base64.getDecoder().decode(PROBES.getValue(format))
        // The tool's real path: a link to it (/etc/alternatives) is not in the sandbox.
        val out = run(listOf(bwrap.path) + SANDBOX + tool.canonicalPath + args, probe, 4096, format)
        bwrap to (out != null && netpbm(out, 16)?.let { it.width == 2 && it.height == 1 } == true)
    }.let { (bwrap, works) -> if (works) bwrap else null }

    /** Whether [format] is decoded in the sandbox here; null until the first decode found out. */
    @Synchronized
    fun sandboxed(format: Format): Boolean? = sandboxes[format]?.second

    /**
     * Runs [command] with [input] on stdin; its stdout, or null if it failed,
     * took longer than [TIMEOUT_SECONDS] or wrote more than [cap] bytes.
     * stderr is discarded; the environment is empty; it starts in /.
     */
    private fun run(command: List<String>, input: ByteArray, cap: Int, format: Format): ByteArray? {
        val builder = ProcessBuilder(command)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .directory(File("/"))
        builder.environment().clear()
        val process = try {
            builder.start()
        } catch (_: IOException) {
            return null
        }
        val feeder = Thread({
            try {
                process.outputStream.use { it.write(input) }
            } catch (_: IOException) {
                // The tool stopped reading: it failed, which its exit says.
            }
        }, "otrv4plus-decode-in").apply { isDaemon = true; start() }
        val watchdog = Thread({
            try {
                if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) process.destroyForcibly()
            } catch (_: InterruptedException) {
                process.destroyForcibly()
            }
        }, "otrv4plus-decode-watch").apply { isDaemon = true; start() }
        try {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            process.inputStream.use { stream ->
                while (true) {
                    val n = stream.read(buffer)
                    if (n < 0) break
                    if (out.size() + n > cap) {
                        process.destroyForcibly()
                        return null
                    }
                    out.write(buffer, 0, n)
                }
            }
            if (!process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                return null
            }
            // djpeg exits 2 for a picture it read with warnings (a few bytes
            // short, say): the pixels are all there, and [netpbm] checks that.
            val ok = process.exitValue() == 0 || (format == Format.JPEG && process.exitValue() == 2)
            return if (ok) out.toByteArray() else null
        } catch (_: IOException) {
            process.destroyForcibly()
            return null
        } finally {
            watchdog.interrupt()
            feeder.join(1000)
        }
    }

    private fun outputCap(maxPixels: Long): Int = (maxPixels * 4 + 1024).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    // -- scaling -----------------------------------------------------------------

    /** djpeg's own scaling, M/8, the largest that brings w x h within [maxPixels]. */
    internal fun jpegScale(w: Int, h: Int, maxPixels: Long): List<String> {
        for (m in 8 downTo 1) {
            if (ceilDiv(w.toLong() * m, 8) * ceilDiv(h.toLong() * m, 8) <= maxPixels) {
                return if (m == 8) emptyList() else listOf("-scale", "$m/8")
            }
        }
        return listOf("-scale", "1/8")
    }

    /** dwebp's scaling to w/step x h/step, the step [JavaImage.step] chooses. */
    internal fun webpScale(w: Int, h: Int, maxPixels: Long): List<String> {
        val step = JavaImage.step(w, h, maxPixels)
        return if (step <= 1) emptyList()
        else listOf("-scale", ceilDiv(w.toLong(), step.toLong()).toString(), ceilDiv(h.toLong(), step.toLong()).toString())
    }

    private fun ceilDiv(a: Long, b: Long): Long = (a + b - 1) / b

    // -- what comes back: PNM (P5, P6) and PAM (P7), 8 bits a sample ----------------

    /**
     * The picture djpeg or dwebp wrote, or null for anything but a complete
     * 8-bit grey, RGB or RGBA picture of at most [maxPixels] pixels, with
     * exactly as many bytes as its header says.
     */
    internal fun netpbm(out: ByteArray, maxPixels: Long): BufferedImage? {
        if (out.size < 3 || out[0] != 'P'.code.toByte() || out[2] != '\n'.code.toByte()) return null
        return when (out[1].toInt().toChar()) {
            '5' -> pnm(out, channels = 1, maxPixels)
            '6' -> pnm(out, channels = 3, maxPixels)
            '7' -> pam(out, maxPixels)
            else -> null
        }
    }

    private fun pnm(out: ByteArray, channels: Int, maxPixels: Long): BufferedImage? {
        val header = HeaderReader(out, 3)
        val w = header.number() ?: return null
        val h = header.number() ?: return null
        val maxval = header.number() ?: return null
        if (maxval != 255 || !header.oneWhitespace()) return null
        return pixels(out, header.at, w, h, channels, maxPixels)
    }

    private fun pam(out: ByteArray, maxPixels: Long): BufferedImage? {
        var at = 3
        val fields = HashMap<String, String>()
        while (true) {
            val end = (at until minOf(out.size, at + 128)).firstOrNull { out[it] == '\n'.code.toByte() } ?: return null
            val line = String(out, at, end - at, Charsets.US_ASCII)
            at = end + 1
            if (line == "ENDHDR") break
            val parts = line.split(' ')
            if (parts.size != 2 || fields.size >= 5 || parts[0] in fields) return null
            fields[parts[0]] = parts[1]
        }
        val w = fields["WIDTH"]?.toIntOrNull() ?: return null
        val h = fields["HEIGHT"]?.toIntOrNull() ?: return null
        val depth = fields["DEPTH"]?.toIntOrNull() ?: return null
        if (fields["MAXVAL"] != "255") return null
        val expected = when (depth) {
            3 -> "RGB"
            4 -> "RGB_ALPHA"
            else -> return null
        }
        if (fields["TUPLTYPE"] != expected) return null
        return pixels(out, at, w, h, depth, maxPixels)
    }

    private fun pixels(out: ByteArray, start: Int, w: Int, h: Int, channels: Int, maxPixels: Long): BufferedImage? {
        if (w <= 0 || h <= 0 || w.toLong() * h > maxPixels) return null
        if (out.size.toLong() - start != w.toLong() * h * channels) return null
        val argb = IntArray(w * h)
        var i = start
        for (p in argb.indices) {
            argb[p] = when (channels) {
                1 -> (out[i].toInt() and 0xFF).let { g -> (0xFF shl 24) or (g shl 16) or (g shl 8) or g }
                3 -> (0xFF shl 24) or ((out[i].toInt() and 0xFF) shl 16) or
                    ((out[i + 1].toInt() and 0xFF) shl 8) or (out[i + 2].toInt() and 0xFF)
                else -> ((out[i + 3].toInt() and 0xFF) shl 24) or ((out[i].toInt() and 0xFF) shl 16) or
                    ((out[i + 1].toInt() and 0xFF) shl 8) or (out[i + 2].toInt() and 0xFF)
            }
            i += channels
        }
        val image = BufferedImage(w, h, if (channels == 4) BufferedImage.TYPE_INT_ARGB else BufferedImage.TYPE_INT_RGB)
        image.setRGB(0, 0, w, h, argb, 0, w)
        return image
    }

    /** Decimal numbers separated by whitespace, as PNM writes its header. */
    private class HeaderReader(private val b: ByteArray, var at: Int) {
        fun number(): Int? {
            while (at < b.size && b[at].toInt().toChar().isWhitespace()) at++
            val start = at
            while (at < b.size && at - start < 6 && b[at] in '0'.code.toByte()..'9'.code.toByte()) at++
            if (at == start || (at < b.size && b[at] in '0'.code.toByte()..'9'.code.toByte())) return null
            return String(b, start, at - start, Charsets.US_ASCII).toInt()
        }

        fun oneWhitespace(): Boolean {
            if (at >= b.size || !b[at].toInt().toChar().isWhitespace()) return false
            at++
            return true
        }
    }

    // -- the size, from the header -----------------------------------------------

    /** A JPEG's size from its frame header (SOF0 to SOF15), found by walking the segments. */
    internal fun jpegSize(b: ByteArray): Pair<Int, Int>? {
        if (format(b) != Format.JPEG) return null
        var i = 2
        repeat(MAX_SEGMENTS) {
            if (i + 1 >= b.size || b[i] != 0xFF.toByte()) return null
            var marker = b[i + 1].toInt() and 0xFF
            i += 2
            while (marker == 0xFF) {                          // fill bytes before a marker
                if (i >= b.size) return null
                marker = b[i].toInt() and 0xFF
                i++
            }
            when {
                marker == 0x01 || marker in 0xD0..0xD8 -> return@repeat     // no length
                marker == 0xD9 || marker == 0xDA -> return null              // no frame before the scan
            }
            if (i + 2 > b.size) return null
            val length = u16(b, i)
            if (length < 2 || i + length > b.size) return null
            if (marker in 0xC0..0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC) {
                if (length < 7) return null
                val h = u16(b, i + 3)
                val w = u16(b, i + 5)
                return if (w > 0 && h > 0) w to h else null
            }
            i += length
        }
        return null
    }

    private const val MAX_SEGMENTS = 4096

    /** A WebP's size from its first chunk: lossy (VP8), lossless (VP8L) or extended (VP8X). */
    internal fun webpSize(b: ByteArray): Pair<Int, Int>? {
        if (format(b) != Format.WEBP || b.size < 30) return null
        val d = 20                                            // the first chunk's data
        val size = when (String(b, 12, 4, Charsets.US_ASCII)) {
            "VP8 " -> {
                if (b[d + 3] != 0x9D.toByte() || b[d + 4] != 0x01.toByte() || b[d + 5] != 0x2A.toByte()) return null
                (u16le(b, d + 6) and 0x3FFF) to (u16le(b, d + 8) and 0x3FFF)
            }
            "VP8L" -> {
                if (b[d] != 0x2F.toByte()) return null
                val bits = u16le(b, d + 1).toLong() or (u16le(b, d + 3).toLong() shl 16)
                ((bits and 0x3FFF) + 1).toInt() to (((bits ushr 14) and 0x3FFF) + 1).toInt()
            }
            "VP8X" -> (u24le(b, d + 4) + 1) to (u24le(b, d + 7) + 1)
            else -> return null
        }
        return if (size.first > 0 && size.second > 0) size else null
    }

    private fun u16(b: ByteArray, i: Int): Int = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
    private fun u16le(b: ByteArray, i: Int): Int = (b[i].toInt() and 0xFF) or ((b[i + 1].toInt() and 0xFF) shl 8)
    private fun u24le(b: ByteArray, i: Int): Int = u16le(b, i) or ((b[i + 2].toInt() and 0xFF) shl 16)

    private fun ascii(b: ByteArray, at: Int, s: String): Boolean =
        b.size >= at + s.length && s.indices.all { b[at + it] == s[it].code.toByte() }
}
