# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""No other app on the phone reads the app's screens (2026-12-30).

Owner: "obscure end user device scanning our app or screen recording".
Android's own controls, set in MainActivity for every screen before any is
drawn:
- FLAG_SECURE: screenshots, screen recordings, casting and the recents
  thumbnail show the app blank. It hides pixels, not content.
- Accessibility data sensitivity (Android 14+), on the decor view, so on
  every screen: only services that declare themselves assistive tools
  (TalkBack, Switch Access, Voice Access, Braille) can read or act on what is
  shown; any other accessibility service, the usual way stalkerware reads a
  messenger, sees nothing.
- Hidden overlays (Android 12+, HIDE_OVERLAY_WINDOWS): no other app's
  floating window over ours, so no fake prompt and no stolen taps.
- A private keyboard request on every text field
  (IME_FLAG_NO_PERSONALIZED_LEARNING): the keyboard is asked to keep no
  learned words or typing history of anything typed here.
These hold them in the source; whether a phone honours them is the owner's
device test.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "android", "app", "src", "main")
ACTIVITY = os.path.join(APP, "java", "org", "otrv4plus", "android", "MainActivity.kt")
KEYBOARD = os.path.join(APP, "java", "org", "otrv4plus", "android", "ui", "PrivateKeyboard.kt")
MANIFEST = os.path.join(APP, "AndroidManifest.xml")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _on_create(src):
    start = src.index("override fun onCreate(")
    return src[start:]


def test_the_window_protections_are_set_before_any_screen_is_drawn():
    body = _on_create(_read(ACTIVITY))
    first_screen = body.index("setContent {")
    secure = body.index("WindowManager.LayoutParams.FLAG_SECURE")
    sensitive = body.index("window.decorView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)")
    overlays = body.index("window.setHideOverlayWindows(true)")
    assert secure < first_screen and sensitive < first_screen and overlays < first_screen


def test_each_is_gated_on_the_android_version_that_has_it():
    body = _on_create(_read(ACTIVITY))
    assert re.search(r"SDK_INT >= Build\.VERSION_CODES\.UPSIDE_DOWN_CAKE\)\s*\{\s*"
                     r"window\.decorView\.setAccessibilityDataSensitive", body)
    assert re.search(r"SDK_INT >= Build\.VERSION_CODES\.S\)\s*\{\s*"
                     r"window\.setHideOverlayWindows\(true\)", body)


def test_hiding_overlays_has_its_permission():
    assert 'android.permission.HIDE_OVERLAY_WINDOWS' in _read(MANIFEST)


def test_every_screen_asks_the_keyboard_not_to_learn():
    src = _read(ACTIVITY)
    screens = re.findall(r"setContent\s*\{\s*(\w+)", src)
    assert len(screens) >= 4, screens
    assert set(screens) == {"PrivateKeyboard"}, screens
    keyboard = _read(KEYBOARD)
    assert "InterceptPlatformTextInput" in keyboard
    assert "outAttributes.imeOptions or" in keyboard
    assert "EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING" in keyboard


def test_no_other_activity_draws_a_screen():
    """The protections are the one activity's; a second activity, or a
    dialog-style window of its own, would need them too."""
    java = os.path.join(APP, "java")
    others = []
    for folder, _, files in os.walk(java):
        for name in files:
            path = os.path.join(folder, name)
            if not name.endswith(".kt") or path == ACTIVITY:
                continue
            text = _read(path)
            if re.search(r"^\s*setContent\s*\{", text, re.M) or "ComponentActivity()" in text:
                others.append(os.path.relpath(path, ROOT))
    assert not others, others


def test_no_other_app_can_join_this_apps_task():
    """V3 (2026-12-30): task hijacking (StrandHogg). With the default
    affinity (the package name) another app could declare the same affinity
    and have its own look-alike screen placed in this app's task; an empty
    taskAffinity on the application leaves no task to join, and no activity
    may set one back."""
    import re
    manifest = _read(MANIFEST)
    application = re.search(r"<application\b[^>]*>", manifest, re.S).group(0)
    assert 'android:taskAffinity=""' in application
    for activity in re.findall(r"<activity\b[^>]*>", manifest, re.S):
        assert "android:taskAffinity" not in activity or 'android:taskAffinity=""' in activity
        assert "allowTaskReparenting=\"true\"" not in activity
