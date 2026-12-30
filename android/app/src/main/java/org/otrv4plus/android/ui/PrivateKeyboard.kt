// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.runtime.Composable
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.PlatformTextInputMethodRequest

/**
 * Every text field under [content] asks the keyboard not to learn from what
 * is typed in it (2026-12-30, owner: "obscure end user device scanning our
 * app").
 *
 * A keyboard is another app, and it sees every character before this one
 * does: a message, a passphrase, an SMP answer, the app-lock code. Most
 * keyboards keep a personal dictionary of what was typed, and some send it
 * to their maker to improve predictions. [EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING]
 * asks the keyboard to keep nothing: no learned words, no typing history.
 * Gboard and the other major keyboards honour it (it is their "incognito
 * mode"); a keyboard written to spy can ignore it, and nothing an app sets
 * can stop that -- only choosing the keyboard can.
 *
 * Set once at the root, through Compose's text-input interceptor, so no text
 * field, now or added later, can forget it. The request is passed on
 * unchanged apart from that one flag.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun PrivateKeyboard(content: @Composable () -> Unit) {
    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            val private = object : PlatformTextInputMethodRequest {
                override fun createInputConnection(outAttributes: EditorInfo): InputConnection {
                    val connection = request.createInputConnection(outAttributes)
                    outAttributes.imeOptions = outAttributes.imeOptions or
                        EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                    return connection
                }
            }
            nextHandler.startInputMethod(private)
        },
        content = content,
    )
}
