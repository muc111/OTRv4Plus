# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""What the app copies is marked sensitive (maintenance round 5, 2026-12-29).

MainActivity sets FLAG_SECURE so that no screenshot or recents thumbnail
shows a conversation. From Android 13 the system previews whatever is copied,
drawn outside the app's window where FLAG_SECURE does not reach, so a copied
message or location pin was shown on screen in the clear. Both now go
through ui/SensitiveClipboard.kt's copySensitive, which marks the clip
sensitive (ClipDescription.EXTRA_IS_SENSITIVE) so that the preview hides it.

The last test fails on any new clipboard write that does not go through
copySensitive, except the developer screen's two copies of a diagnostic
report, which exist to be shared and are covered by
tests/test_diagnostic_privacy.py.
"""
import glob
import os
import re

from kotlin_parts import with_parts  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KT = os.path.join(ROOT, "android", "app", "src", "main", "java", "org", "otrv4plus", "android")
WRITE = re.compile(r"setPrimaryClip\(|\bclipboard\.setText\(|setClipEntry\(|setClip\(")


def _read(*parts):
    return with_parts(os.path.join(KT, *parts))


def test_the_helper_marks_the_clip_sensitive():
    src = _read("ui", "SensitiveClipboard.kt")
    body = src[src.index("internal fun copySensitive("):]
    assert 'putBoolean("android.content.extra.IS_SENSITIVE", true)' in body
    assert body.index("IS_SENSITIVE") < body.index("setPrimaryClip(clip)")


def test_a_copied_message_and_a_copied_place_are_marked_sensitive():
    assert re.search(r'copySensitive\(context, "Message", message\.body\)',
                     _read("ui", "ConversationScreen.kt"))
    assert re.search(r'copySensitive\(context, "Plus Code", ', _read("ui", "LocationSheet.kt"))


def test_every_clipboard_write_goes_through_the_helper():
    writes = {}
    for path in sorted(glob.glob(os.path.join(KT, "**", "*.kt"), recursive=True)):
        with open(path, encoding="utf-8") as fh:
            count = len(WRITE.findall(fh.read()))
        if count:
            writes[os.path.relpath(path, KT).replace(os.sep, "/")] = count
    assert writes == {"ui/SensitiveClipboard.kt": 1, "ui/DevShellScreen.kt": 2}, (
        "a clipboard write that is not copySensitive: %r" % writes)
