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
  messenger, sees nothing. A dialog, a bottom sheet and a dropdown menu are
  windows of their own, which the decor view's mark does not reach: each
  marks its own window (SensitiveWindow.kt), first thing in its content.
- Hidden overlays (Android 12+, HIDE_OVERLAY_WINDOWS): no other app's
  floating window over ours, so no fake prompt and no stolen taps. Below
  Android 12, which cannot hide them, a touch that came through another
  app's window is dropped instead (filterTouchesWhenObscured), on the
  activity's window and on each dialog's.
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
SENSITIVE_WINDOW = os.path.join(APP, "java", "org", "otrv4plus", "android", "ui", "SensitiveWindow.kt")
SOURCES = os.path.join(APP, "java")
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


def test_below_android_12_a_touch_through_another_apps_window_is_dropped():
    """Tapjacking: an overlay that cannot be hidden must not pass the
    user's taps to a button it covers."""
    body = _on_create(_read(ACTIVITY))
    first_screen = body.index("setContent {")
    at = body.index("window.decorView.filterTouchesWhenObscured = true")
    assert at < first_screen
    assert re.search(r"SDK_INT < Build\.VERSION_CODES\.S\)\s*\{\s*"
                     r"window\.decorView\.filterTouchesWhenObscured = true", body)
    window = _code_only(_read(SENSITIVE_WINDOW))
    assert re.search(r"SDK_INT < Build\.VERSION_CODES\.S\)\s*\{\s*"
                     r"view\.rootView\.filterTouchesWhenObscured = true", window)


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


# -- windows of their own: dialogs, bottom sheets, dropdown menus ---------------

#: Compose calls that open a window of their own.
OWN_WINDOWS = ("AlertDialog", "Dialog", "ModalBottomSheet", "DropdownMenu",
               "BasicAlertDialog", "DatePickerDialog", "TimePickerDialog", "Popup")


def _code_only(src):
    """src with comments and string literals blanked (lengths kept), so a
    name in a comment or a string is not a call and a brace in a string is
    not a block."""
    out, i, n = list(src), 0, len(src)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif src.startswith('"""', i):
            j = src.find('"""', i + 3)
            j = n if j < 0 else j + 3
            blank(i + 3, j - 3)
            i = j
        elif src[i] == '"':
            j, depth = i + 1, 0
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src.startswith("${", j):
                    depth, j = depth + 1, j + 2
                    continue
                if src[j] == "}" and depth:
                    depth, j = depth - 1, j + 1
                    continue
                if src[j] == '"' and not depth:
                    break
                j += 1
            blank(i + 1, min(j, n))
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _close(code, at, opening, closing):
    depth = 0
    for j in range(at, len(code)):
        if code[j] == opening:
            depth += 1
        elif code[j] == closing:
            depth -= 1
            if depth == 0:
                return j
    raise AssertionError("unbalanced %s at %d" % (opening, at))


def _window_calls():
    """(file, line, name, the call's source with its trailing lambda)."""
    pattern = re.compile(r"(?<![A-Za-z0-9_.])(%s)\s*\(" % "|".join(OWN_WINDOWS))
    for folder, _dirs, files in os.walk(SOURCES):
        for name in files:
            if not name.endswith(".kt"):
                continue
            path = os.path.join(folder, name)
            src = _read(path)
            code = _code_only(src)
            for m in pattern.finditer(code):
                if re.search(r"fun\s+$", code[max(0, m.start() - 12):m.start()]):
                    continue
                end = _close(code, m.end() - 1, "(", ")")
                rest = code[end + 1:]
                if rest.lstrip(" \t").startswith("{"):
                    end = _close(code, end + 1 + (len(rest) - len(rest.lstrip(" \t"))), "{", "}")
                yield (os.path.relpath(path, SOURCES), src.count("\n", 0, m.start()) + 1,
                       m.group(1), code[m.start():end + 1])


def test_every_window_of_its_own_marks_itself_sensitive():
    """The decor view's mark reaches only the activity's window. Each
    dialog, bottom sheet and menu marks its own, or an accessibility
    service that is not an assistive tool reads what it shows."""
    calls = list(_window_calls())
    assert len(calls) >= 40, len(calls)
    unmarked = ["%s:%d %s" % (path, line, name) for path, line, name, call in calls
                if "SensitiveWindow()" not in call]
    assert not unmarked, unmarked


def test_sensitive_window_marks_the_window_root_behind_android_14():
    src = _code_only(_read(SENSITIVE_WINDOW))
    assert re.search(r"SideEffect\s*\{\s*if \(Build\.VERSION\.SDK_INT >= "
                     r"Build\.VERSION_CODES\.UPSIDE_DOWN_CAKE\)\s*\{\s*"
                     r"view\.rootView\.setAccessibilityDataSensitive\("
                     r"View\.ACCESSIBILITY_DATA_SENSITIVE_YES\)", src)
    assert "val view = LocalView.current" in src


def test_the_scanner_sees_a_call_and_skips_comments_and_strings():
    code = _code_only('// AlertDialog(\nval s = "Dialog(x"\nAlertDialog(a = { b("}") })\n')
    assert code.count("AlertDialog(") == 1 and "Dialog(x" not in code
    assert _close(code, code.index("AlertDialog(") + len("AlertDialog"), "(", ")") \
        == code.rindex(")")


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
