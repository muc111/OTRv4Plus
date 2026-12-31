# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I8: on the desktop, PNG and GIF from other people -- a server's sign-up
CAPTCHA, a received picture and its header -- are decoded by the JDK's Java
readers (JavaImage), never by the libpng and GIF code inside Skia, whose
libpng predates 1.6.56's fixes (docs/SECURITY_ISSUES.md I8).

The Kotlin unit test (desktop/src/test/.../JavaImageTest.kt) checks the
decoder; CI's desktop job runs it. This checks that every Skia decode of
outside data is reached only after JavaImage has declined the bytes."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESKTOP = os.path.join(ROOT, "desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop")
SKIA_DECODE = re.compile(r"Image\.makeFromEncoded|Codec\.makeFromData")


def _read(*parts):
    with open(os.path.join(DESKTOP, *parts), encoding="utf-8") as fh:
        return fh.read()


def _skia_decodes():
    """(file, line) of every Skia decode in the desktop's sources."""
    found = []
    for folder, _dirs, files in os.walk(DESKTOP):
        for name in files:
            if name.endswith(".kt"):
                with open(os.path.join(folder, name), encoding="utf-8") as fh:
                    for number, line in enumerate(fh, 1):
                        if SKIA_DECODE.search(line):
                            found.append((os.path.relpath(os.path.join(folder, name), DESKTOP), number))
    return sorted(found)


def test_every_skia_decode_of_outside_data_comes_after_javaimage():
    decodes = _skia_decodes()
    # The app's own icon, from its own jar, is the one decode of our data.
    outside = [(f, n) for f, n in decodes if f != "Main.kt"]
    assert {f for f, _ in outside} == {os.path.join("ui", "FileViewer.kt"),
                                       os.path.join("ui", "ConnectScreen.kt")}, decodes
    for name, number in outside:
        lines = _read(name).splitlines()
        before = "\n".join(lines[max(0, number - 16):number - 1])
        assert "JavaImage.handles(bytes)" in before, (name, number)
    main = _read("Main.kt")
    assert 'getResourceAsStream("/otrv4plus.png")' in main


def test_the_viewer_and_the_captcha_take_the_java_path_first():
    viewer = _read("ui", "FileViewer.kt")
    body = viewer[viewer.index("private fun ImageBody("):]
    assert body.index("JavaImage.handles(bytes)") < body.index("Codec.makeFromData")
    assert "JavaImage.decode(bytes, MAX_PREVIEW_PIXELS)" in body
    facts = viewer[viewer.index("internal fun readViewerFacts("):]
    assert facts.index("JavaImage.handles(bytes)") < facts.index("Codec.makeFromData")
    connect = _read("ui", "ConnectScreen.kt")
    captcha = connect[connect.index("private fun CaptchaBlock("):]
    assert captcha.index("JavaImage.handles(bytes)") < captcha.index("Image.makeFromEncoded")
    assert "JavaImage.decode(bytes, CAPTCHA_PIXELS)" in captcha


def test_javaimage_takes_only_the_jdks_readers_and_keeps_bytes_in_memory():
    source = _read("JavaImage.kt")
    assert 'startsWith("com.sun.imageio.plugins.$format.")' in source
    assert "MemoryCacheImageInputStream(ByteArrayInputStream(bytes))" in source
    assert "createImageInputStream" not in source, "an InputStream would be cached in a temp file"
    assert "fun handles(head: ByteArray): Boolean = isPng(head) || isGif(head)" in source
