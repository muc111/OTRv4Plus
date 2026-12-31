# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I9: every copy in the desktop app is marked for the clipboard history
(x-kde-passwordManagerHint: secret), as Android marks it sensitive, so KDE's
Klipper and the like keep no plain-text history of a private message
(docs/SECURITY_ISSUES.md I9).

The Kotlin unit test (desktop/src/test/.../SecretClipboardTest.kt) checks
the offer and the mapping; under a real X server xclip read the mark. This
checks that the one clipboard Compose copies through is the marking one,
provided at the root of the app, and that nothing writes to the system
clipboard another way."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESKTOP = os.path.join(ROOT, "desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop")


def _read(*parts):
    with open(os.path.join(DESKTOP, *parts), encoding="utf-8") as fh:
        return fh.read()


def _sources():
    for folder, _dirs, files in os.walk(DESKTOP):
        for name in files:
            if name.endswith(".kt"):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8") as fh:
                    yield os.path.relpath(path, DESKTOP), fh.read()


def test_the_theme_provides_the_marking_clipboard_to_the_whole_app():
    theme = _read("ui", "Theme.kt")
    assert "LocalClipboardManager provides clipboard" in theme
    assert "SecretClipboardManager(platformClipboard)" in theme
    wrapper = theme[theme.index("internal class SecretClipboardManager("):]
    assert "SecretClipboard.copy(annotatedString.text)" in wrapper
    main = _read("Main.kt")
    app = main[main.index("fun App("):]
    assert "OtrTheme(model.theme)" in app, "the whole app is inside the theme, and so the clipboard"


def test_nothing_else_writes_to_the_system_clipboard():
    for name, source in _sources():
        if name == "SecretClipboard.kt":
            continue
        assert "systemClipboard" not in source, name
        assert "StringSelection" not in source, name
        assert not re.search(r"\bsetContents\(", source), name


ANDROID_UI = os.path.join(ROOT, "android", "app", "src", "main", "java", "org", "otrv4plus", "android")


def _android(*parts):
    with open(os.path.join(ANDROID_UI, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_android_marks_a_selections_copy_as_its_copy_button_does():
    """Android's Copy button marked the clip sensitive; a selection's Copy
    went through Compose's clipboard, unmarked (I9, follow-up)."""
    theme = _android("ui", "AppTheme.kt")
    assert "LocalClipboardManager provides clipboard" in theme
    assert "SensitiveClipboardManager(context, platformClipboard)" in theme
    clip = _android("ui", "SensitiveClipboard.kt")
    wrapper = clip[clip.index("internal class SensitiveClipboardManager("):]
    assert 'copySensitive(context, "Text", annotatedString.text)' in wrapper
    for folder, _dirs, files in os.walk(ANDROID_UI):
        for name in files:
            if name.endswith(".kt") and name != "SensitiveClipboard.kt":
                with open(os.path.join(folder, name), encoding="utf-8") as fh:
                    assert "setPrimaryClip" not in fh.read(), name


def test_the_copy_actions_use_composes_clipboard():
    pane = _read("ui", "ConversationPane.kt")
    assert pane.count("LocalClipboardManager.current") == 2
    assert pane.count("clipboard.setText(") == 2
