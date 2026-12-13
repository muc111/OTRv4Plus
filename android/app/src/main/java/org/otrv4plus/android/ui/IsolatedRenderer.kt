// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.graphics.Bitmap
import android.os.IBinder
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.io.DataInputStream
import java.nio.ByteBuffer

/**
 * The app's side of a renderer in an isolated process: [PdfRenderService]
 * for PDFs, [ImageDecodeService] for pictures. Binds the service and reads
 * back what it drew.
 *
 * Everything the isolated process sends back is treated as untrusted: the
 * size must be within `maxSide`, and exactly width x height x 4 bytes are
 * read -- no more. A renderer that crashes or answers out of bounds gives
 * null, and the viewer says the file could not be shown. The app never
 * decodes an image format the renderer made: it gets raw pixels.
 *
 * Blocking calls; use from Dispatchers.IO. [close] unbinds, and Android ends
 * an isolated process once nothing is bound to it: a renderer stuck on a
 * hostile file dies when the viewer closes, and the blocked call fails.
 */
open class IsolatedRenderer(
    private val context: Context,
    private val service: Class<out Service>,
) : AutoCloseable {

    private var binder: IBinder? = null
    private var connection: ServiceConnection? = null

    protected suspend fun bind(): IBinder? {
        binder?.takeIf { it.isBinderAlive }?.let { return it }
        val ready = CompletableDeferred<IBinder?>()
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                binder = service
                ready.complete(service)
            }
            override fun onServiceDisconnected(name: ComponentName?) {
                binder = null
            }
            override fun onBindingDied(name: ComponentName?) {
                binder = null
                ready.complete(null)
            }
        }
        connection?.let { runCatching { context.unbindService(it) } }
        connection = conn
        val ok = context.bindService(Intent(context, service), conn, Context.BIND_AUTO_CREATE)
        if (!ok) return null
        return withTimeoutOrNull(TIMEOUT_MS) { ready.await() }
    }

    /** The renderer's answer: width, height, then exactly width x height x 4 bytes. */
    protected fun readPixels(read: ParcelFileDescriptor, maxSide: Int): Bitmap? {
        DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(read).buffered(64 * 1024)).use { s ->
            val w = s.readInt()
            val h = s.readInt()
            if (w !in 1..maxSide || h !in 1..maxSide) return null
            val pixels = ByteArray(w * h * 4)
            s.readFully(pixels)
            val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            bmp.copyPixelsFromBuffer(ByteBuffer.wrap(pixels))
            return bmp
        }
    }

    override fun close() {
        connection?.let { runCatching { context.unbindService(it) } }
        connection = null
        binder = null
    }

    companion object {
        /** How long to wait for the isolated process to start. */
        const val TIMEOUT_MS = 20_000L
    }
}
