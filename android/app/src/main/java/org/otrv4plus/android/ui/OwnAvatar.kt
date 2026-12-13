// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import java.io.ByteArrayOutputStream
import org.otrv4plus.android.chat.AvatarPixels

/**
 * The user's OWN picture, made into an avatar: decoded small, centre-cropped,
 * scaled to [AvatarPixels.OWN_SIZE] and RE-ENCODED as PNG.
 *
 * Re-encoding is the point. Nothing of the original file is published --
 * no EXIF location or camera serial, no embedded thumbnail, no trailing
 * data -- only the pixels, at 96 x 96. The bridge then checks the result with
 * the same decoder it uses on everybody else's avatar before publishing.
 *
 * DECODED IN THE ISOLATED PROCESS (rc.215; audit 2026-11-29, not-fixed item
 * 3). The file is the user's pick, but it may be a picture someone sent and
 * the user saved, and image formats are parsed by native code. So, like a
 * received picture, it goes to [ImageDecodeService] ([IsolatedImage.decodeOwn]),
 * which reads any format the phone can (HEIC/HEIF, AVIF, WebP, JPEG, PNG,
 * GIF, BMP, DNG on Android 9+; BitmapFactory's formats on 8.x), turns it the
 * right way up, refuses one over 100 megapixels, and hands back at most
 * [DECODE_MAX_SIDE] pixels a side. This process only crops, scales and
 * encodes pixels it never had to parse.
 *
 * (Device report, 2026-10-15, "unable to upload a profile photo": HEIC and
 * the EXIF orientation are why the service tries ImageDecoder first.)
 */
object OwnAvatar {

    /** The longest side the isolated decoder returns; ample for 96 x 96. */
    private const val DECODE_MAX_SIDE = 1024

    /** The PNG, or why not. */
    sealed interface Made {
        data class Png(val bytes: ByteArray) : Made
        data class Refused(val reason: String) : Made
    }

    /** Call off the main thread: it binds the decoder and waits for it. */
    suspend fun make(context: Context, uri: Uri): Made = try {
        val bitmap = IsolatedImage(context.applicationContext).use { it.decodeOwn(uri, DECODE_MAX_SIDE) }
        if (bitmap == null) Made.Refused("That file is not a picture this phone can read, or it is too large.")
        else Made.Png(encode(bitmap))
    } catch (_: OutOfMemoryError) {
        Made.Refused("That picture is too large.")
    } catch (_: SecurityException) {
        Made.Refused("The app was not allowed to read that picture.")
    } catch (_: Exception) {
        Made.Refused("That picture could not be read.")
    }

    /** Centre square, OWN_SIZE x OWN_SIZE, PNG. */
    private fun encode(decoded: Bitmap): ByteArray {
        val (left, top, side) = AvatarPixels.centreSquare(decoded.width, decoded.height)
        val square = Bitmap.createBitmap(decoded, left, top, side, side)
        val size = AvatarPixels.OWN_SIZE
        val scaled = Bitmap.createScaledBitmap(square, size, size, true)
        return ByteArrayOutputStream().use { out ->
            check(scaled.compress(Bitmap.CompressFormat.PNG, 100, out)) { "PNG encoding failed" }
            out.toByteArray()
        }
    }
}
