// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle

/**
 * Copy [text] to the clipboard marked sensitive (maintenance round 5,
 * 2026-12-29).
 *
 * The app sets FLAG_SECURE so that no screenshot or recents thumbnail shows
 * a conversation (MainActivity). From Android 13 the system shows a preview
 * of whatever is copied, drawn by the system outside the app's window, so a
 * copied message or place was on screen where FLAG_SECURE does not reach.
 * Marked sensitive, the preview shows it hidden; pasting is unchanged.
 *
 * The key is ClipDescription.EXTRA_IS_SENSITIVE, spelled out so that nothing
 * here needs API 33: older systems ignore it, and setExtras is API 24 (the
 * app's minimum is 26).
 */
internal fun copySensitive(context: Context, label: String, text: String) {
    val clip = ClipData.newPlainText(label, text)
    clip.description.setExtras(PersistableBundle().apply {
        putBoolean("android.content.extra.IS_SENSITIVE", true)
    })
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
}

/**
 * Compose's own copies -- Copy in the text toolbar over a selected message,
 * cut or copy in a text field -- go through `ClipboardManager.setText`, which
 * the platform implements with a plain ClipData, not marked. [OtrTheme]
 * provides this in its place, so every copy in the app is marked as
 * [copySensitive] marks it (docs/SECURITY_ISSUES.md I9): the system's
 * preview shows it hidden, and a keyboard's clipboard history keeps no copy.
 * Paste reads the platform's clipboard as before.
 */
internal class SensitiveClipboardManager(
    private val context: Context,
    private val platform: androidx.compose.ui.platform.ClipboardManager,
) : androidx.compose.ui.platform.ClipboardManager {
    override fun setText(annotatedString: androidx.compose.ui.text.AnnotatedString) =
        copySensitive(context, "Text", annotatedString.text)
    override fun getText(): androidx.compose.ui.text.AnnotatedString? = platform.getText()
    override fun hasText(): Boolean = platform.hasText()
}
