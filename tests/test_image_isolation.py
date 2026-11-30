# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Received pictures are decoded only in an isolated process
(audit 2026-11-29, F3).

JPEG, PNG, GIF and WebP are parsed by native code, and a memory bug there is
reached by whoever sent the picture: CVE-2023-4863, a heap overflow in
libwebp, was exploited through images sent over messengers, and Android's
BitmapFactory decodes WebP with the same library. Received pictures were
decoded in the app's own process, next to the decrypted messages and keys
(RED_TEAM_2026-11, "Known and not fixed" 7). They now go to
`ImageDecodeService`, declared `isolatedProcess` like the PDF renderer, which
hands back bounded raw pixels. So does the sign-up CAPTCHA, which comes from
a server that has proved nothing yet. These checks keep it that way.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JAVA = os.path.join(ROOT, "android", "app", "src", "main", "java", "org", "otrv4plus", "android")
UI = os.path.join(JAVA, "ui")

#: Files that may decode an image format in the app's own process, and why.
#: Only the isolated service: since rc.215 the user's own profile picture is
#: decoded there too (audit 2026-11-29, not-fixed item 3), because a picked
#: file may be a picture someone sent and the user saved.
IN_PROCESS_DECODERS = {
    "ImageDecodeService.kt",
}


def _read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def test_the_decoder_is_declared_isolated_and_private():
    manifest = _read(ROOT, "android", "app", "src", "main", "AndroidManifest.xml")
    block = re.search(r'<service\s+android:name="\.ui\.ImageDecodeService"[^>]*/>', manifest)
    assert block, "ImageDecodeService is not declared"
    assert 'android:isolatedProcess="true"' in block.group(0)
    assert 'android:exported="false"' in block.group(0)
    assert 'android:process=":image"' in block.group(0)
    assert "<intent-filter" not in block.group(0)


def test_nothing_else_decodes_an_image_format_in_the_app():
    users = set()
    for base, _, files in os.walk(JAVA):
        for name in files:
            if not name.endswith(".kt"):
                continue
            code = "\n".join(line for line in _read(base, name).splitlines()
                             if not line.lstrip().startswith(("*", "//", "/*")))
            if re.search(r"\b(BitmapFactory|ImageDecoder)\b", code):
                users.add(name)
    assert users == IN_PROCESS_DECODERS, (
        "image formats decoded in the app process: %s" % sorted(users - IN_PROCESS_DECODERS))


def test_the_viewer_and_the_captcha_use_the_isolated_decoder():
    viewer = _read(UI, "FileViewer.kt")
    body = viewer[viewer.index("private fun ImageBody("):]
    body = body[:body.index("\n}\n")]
    assert "IsolatedImage(" in body and "decoder.decodeFile(File(path)" in body
    assert "it.bounds(File(path))" in viewer           # the Metadata tab's size
    captcha = _read(UI, "ConnectScreen.kt")
    prompt = captcha[captcha.index("private fun CaptchaPrompt("):]
    assert "IsolatedImage(context.applicationContext).use { it.decodeBytes(bytes" in prompt


def test_the_service_bounds_what_it_reads_and_what_it_returns():
    service = _read(UI, "ImageDecodeService.kt")
    assert "if (out.size() + n > MAX_INPUT_BYTES) return null" in service
    assert ".coerceIn(1, MAX_SIDE)" in service
    assert "inSampleSize = sample" in service
    client = _read(UI, "IsolatedRenderer.kt")
    assert "w !in 1..maxSide || h !in 1..maxSide" in client
    assert "readFully(pixels)" in client
    assert "BitmapFactory" not in client, "the app must not decode what the decoder made"


def test_python_never_starts_in_any_isolated_process():
    """OtrApplication tells an isolated process by its UID, so the check
    covers this service without naming it."""
    src = _read(JAVA, "OtrApplication.kt")
    assert "fun isolatedProcess()" in src
    on_create = src[src.index("override fun onCreate()"):]
    assert on_create.index("if (isolatedProcess()) return") < on_create.index("Python.start(")


def test_the_users_own_picture_is_decoded_in_the_isolated_process():
    own = _read(UI, "OwnAvatar.kt")
    code = "\n".join(l for l in own.splitlines() if not l.lstrip().startswith(("*", "//", "/*")))
    assert "IsolatedImage(context.applicationContext).use { it.decodeOwn(uri," in code
    assert "ExifInterface" not in code, "the app parses the picture's metadata itself"
    client = _read(UI, "IsolatedImage.kt")
    assert "decodeFrom(input, maxSide, ImageDecodeService.DECODE_ANY)" in client
    assert 'resolver.openFileDescriptor(uri, "r")' in client
    service = _read(UI, "ImageDecodeService.kt")
    assert "DECODE, DECODE_ANY ->" in service
    any_ = service[service.index("private fun decodeAny("):service.index("private fun upright(")]
    assert "ImageDecoder.ALLOCATOR_SOFTWARE" in any_
    assert "w.toLong() * h <= MAX_PIXELS" in any_ and "w0.toLong() * h0 > MAX_PIXELS" in any_
    assert "upright(decoded, bytes)" in any_, "8.x pictures come out on their side"
    model = _read(JAVA, "chat", "ChatViewModel.kt")
    assert "fun setOwnAvatarFrom(make: suspend () -> Pair<ByteArray?, String>)" in model
