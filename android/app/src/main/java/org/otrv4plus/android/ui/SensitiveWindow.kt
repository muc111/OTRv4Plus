// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.ui

import android.os.Build
import android.view.View
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView

/**
 * Marks the window this is composed in accessibility-data-sensitive
 * (Android 14+), as MainActivity marks its own.
 *
 * A dialog, a bottom sheet and a dropdown menu are windows of their own.
 * They take FLAG_SECURE from the activity (Compose's SecureFlagPolicy.Inherit),
 * but not its data-sensitive mark, which is set on the activity's decor view
 * and reaches only that window. Without this, an accessibility service that
 * is not an assistive tool -- the usual way stalkerware reads a messenger --
 * could read what they show and type into them: an SMP question and answer,
 * a place, a contact's address, the account's password. TalkBack and the
 * other assistive tools still read them.
 *
 * Below Android 12, which cannot hide other apps' overlays, the window
 * also drops a touch that reached it through another app's window, as the
 * activity's does (tapjacking: an overlay passing the user's taps to an
 * Accept or Trust button it hides).
 *
 * Called first in the content of every one
 * (tests/test_android_screen_privacy.py checks each call). Both are set
 * before the window's first frame is drawn, when its content has no
 * accessibility nodes yet and has taken no touch.
 */
@Composable
fun SensitiveWindow() {
    val view = LocalView.current
    SideEffect {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            view.rootView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            view.rootView.filterTouchesWhenObscured = true
        }
    }
}
