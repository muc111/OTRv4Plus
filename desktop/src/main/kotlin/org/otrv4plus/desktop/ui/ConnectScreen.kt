// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.otrv4plus.android.connection.ConnectProblem
import org.otrv4plus.desktop.AppModel
import org.otrv4plus.desktop.ExternalImage
import org.otrv4plus.desktop.JavaImage
import org.otrv4plus.desktop.SignInForm

/**
 * Sign in. The wording of every problem line is the Android app's
 * (ConnectProblem): quiet "still connecting" while I2P builds tunnels, an
 * error only for what is actually wrong.
 *
 * The password lives in this composable's state until Connect is pressed,
 * is handed to the engine, and is cleared on the same line.
 */
@Composable
fun ConnectScreen(model: AppModel) {
    @Suppress("UNUSED_VARIABLE") val r = model.revision
    var password by remember { mutableStateOf("") }
    var advanced by remember { mutableStateOf(false) }

    val busy = model.connecting || model.registering
    val ready = model.account != null && password.isNotEmpty() && !busy

    fun go() {
        if (!ready) return
        model.connect(password)
        password = ""
    }

    fun create() {
        if (!ready) return
        model.register(password)
        password = ""
    }

    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Card(
            modifier = Modifier.widthIn(max = 460.dp).fillMaxWidth().padding(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        ) {
            Column(Modifier.padding(28.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Shield, null, tint = MaterialTheme.colorScheme.primary,
                         modifier = Modifier.size(36.dp))
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text("Off The Record v4 Plus", style = MaterialTheme.typography.headlineSmall,
                             fontWeight = FontWeight.SemiBold)
                        Text("OTRv4+ · post-quantum encrypted chat over I2P",
                             style = MaterialTheme.typography.bodySmall,
                             color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                // The phone's rule (SignIn): a username alone is on the
                // shipped server; a full address is used as typed.
                OutlinedTextField(model.jid, { model.jid = it }, singleLine = true,
                    label = { Text("Username") },
                    placeholder = { Text("your username") },
                    supportingText = {
                        val account = model.account
                        Text(when {
                            model.jid.isBlank() -> "Or a full address, like you@server.i2p"
                            account != null -> "Signs in as $account"
                            else -> SignInForm.problem(model.jid) ?: ""
                        })
                    },
                    modifier = Modifier.fillMaxWidth())
                OutlinedTextField(password, { password = it }, singleLine = true,
                    label = { Text("Password") }, visualTransformation = PasswordVisualTransformation(),
                    keyboardActions = KeyboardActions(onDone = { go() }),
                    modifier = Modifier.fillMaxWidth())
                TextButton(onClick = { advanced = !advanced }) {
                    Text(if (advanced) "Hide connection settings" else "Connection settings")
                }
                if (advanced) {
                    OutlinedTextField(model.server, { model.server = it }, singleLine = true,
                        label = { Text("Server (blank: the address's domain)") },
                        modifier = Modifier.fillMaxWidth())
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(model.samHost, { model.samHost = it }, singleLine = true,
                            label = { Text("SAM host") }, modifier = Modifier.weight(2f))
                        OutlinedTextField(model.samPort, { model.samPort = it }, singleLine = true,
                            label = { Text("SAM port") }, modifier = Modifier.weight(1f))
                    }
                    Text("On Qubes the I2P router is in sys-i2p and reached at " +
                         "127.0.0.1:7656 through qrexec; leave these as they are.",
                         style = MaterialTheme.typography.bodySmall,
                         color = MaterialTheme.colorScheme.onSurfaceVariant)
                    // N1: a SAM bridge has no authentication. One off this
                    // machine is used only when typed here, and only by IP.
                    val host = model.samHost.trim().lowercase()
                    if (host.isNotEmpty() && host != "localhost" && !host.startsWith("127.") && host != "::1") {
                        Text(SAM_ELSEWHERE_WARNING, style = MaterialTheme.typography.bodySmall,
                             color = MaterialTheme.colorScheme.error)
                    }
                }
                Button(onClick = { go() }, enabled = ready,
                       modifier = Modifier.fillMaxWidth().height(48.dp)) {
                    if (model.connecting) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp,
                                                  color = MaterialTheme.colorScheme.onPrimary)
                        Spacer(Modifier.width(10.dp))
                        Text("Connecting over I2P…")
                    } else Text("Connect")
                }
                // Second and outlined, as on the phone: almost every press is
                // a sign-in. A created account signs in straight away.
                OutlinedButton(onClick = { create() }, enabled = ready,
                               modifier = Modifier.fillMaxWidth().height(48.dp)) {
                    if (model.registering) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(10.dp))
                        Text("Creating the account…")
                    } else Text("Create account")
                }
                model.registration?.let { r ->
                    if (r.needsCaptcha) {
                        CaptchaBlock(
                            captcha = r.captcha!!,
                            onSubmit = { model.submitCaptcha(it) },
                            onCancel = { model.cancelCaptcha() },
                        )
                    } else {
                        Text(if (r.ok) "Account created, signing in…" else "Could not create the account",
                             style = MaterialTheme.typography.titleSmall,
                             color = if (r.ok) MaterialTheme.colorScheme.onSurface
                                     else MaterialTheme.colorScheme.error)
                        if (!r.ok) Text(r.detail.ifBlank { "The server said: ${r.code}" },
                                        style = MaterialTheme.typography.bodySmall)
                        if (r.ok && model.registrationNotice.isNotBlank()) Text(model.registrationNotice,
                                        style = MaterialTheme.typography.bodySmall)
                    }
                }
                model.problemLine()?.let { line ->
                    Text(line.text, style = MaterialTheme.typography.bodyMedium,
                         color = if (line.tone == ConnectProblem.Tone.ERROR) MaterialTheme.colorScheme.error
                                 else MaterialTheme.colorScheme.onSurfaceVariant)
                }
                // U1: no fingerprint on the sign-in screen. It is device-
                // binding material; it is shown under Identity once signed in.
            }
        }
    }
}


/** A server's CAPTCHA larger than this many pixels is not decoded (the engine caps it at 256 KiB). */
private const val CAPTCHA_PIXELS = 4L * 1024 * 1024

/**
 * The server's CAPTCHA, shown inline on the Connect screen. The image is the
 * bytes the server sent over the connection already open
 * ([RegistrationCaptcha.imageBase64]); the bridge refused any image hosted on
 * a web page, so nothing here is fetched and no address is leaked. The
 * registration stream stays open while this is shown.
 */
@Composable
private fun CaptchaBlock(
    captcha: org.otrv4plus.android.bridge.RegistrationCaptcha,
    onSubmit: (String) -> Unit,
    onCancel: () -> Unit,
) {
    var answer by remember { mutableStateOf("") }
    // Off the window's thread: a JPEG or WebP is read by another process.
    val decoded by androidx.compose.runtime.produceState<CaptchaImage?>(null, captcha.imageBase64) {
        value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            CaptchaImage(captchaBitmap(captcha.imageBase64))
        }
    }
    val bitmap = decoded?.bitmap
    Text("Create the account", style = MaterialTheme.typography.titleSmall)
    Text(captcha.instructions.ifBlank {
             "Type the characters shown in the image to prove you are a person."
         },
         style = MaterialTheme.typography.bodySmall)
    if (bitmap != null) {
        Image(bitmap = bitmap, contentDescription = "CAPTCHA challenge image",
              modifier = Modifier.height(96.dp))
    } else if (decoded == null) {
        Text("Reading the CAPTCHA image…", style = MaterialTheme.typography.bodySmall)
    } else {
        Text("The CAPTCHA image could not be shown. Cancel and create the " +
             "account on the server's web page instead.",
             color = MaterialTheme.colorScheme.error,
             style = MaterialTheme.typography.bodySmall)
    }
    OutlinedTextField(
        value = answer,
        onValueChange = { answer = it },
        label = { Text("Characters in the image") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = { onSubmit(answer) },
               enabled = answer.isNotBlank() && bitmap != null) {
            Text("Submit")
        }
        TextButton(onClick = onCancel) { Text("Cancel") }
    }
}

private class CaptchaImage(val bitmap: androidx.compose.ui.graphics.ImageBitmap?)

/**
 * The server's CAPTCHA, or null. The server has proved nothing yet, and
 * Android decodes this in an isolated process: here PNG and GIF, what
 * CAPTCHAs are, go to the JDK's Java readers, JPEG and WebP to the system's
 * djpeg or dwebp in a separate process, and nothing to Skia's decoders (I8).
 */
internal fun captchaBitmap(base64: String): androidx.compose.ui.graphics.ImageBitmap? = runCatching {
    val bytes = java.util.Base64.getDecoder().decode(base64)
    if (JavaImage.handles(bytes)) {
        JavaImage.decode(bytes, CAPTCHA_PIXELS)?.toComposeImageBitmap()
    } else {
        (ExternalImage.decode(bytes, CAPTCHA_PIXELS) as? ExternalImage.Result.Image)?.image?.toComposeImageBitmap()
    }
}.getOrNull()

/** N1: shown under a SAM host that is not this machine. */
internal const val SAM_ELSEWHERE_WARNING =
    "A SAM bridge on another machine has no password: anyone who can reach it " +
        "can use it, and it sees which I2P destinations you connect to. Use only " +
        "one you run yourself, given by its IP address (a name would need DNS)."
