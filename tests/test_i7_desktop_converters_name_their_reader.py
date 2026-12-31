# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I7: the desktop hands its own-picture file to an image tool only through
ConvertibleImage, which admits WebP, HEIF/HEIC, AVIF and JPEG XL by their
first bytes and names each tool's reader (docs/SECURITY_ISSUES.md I7).

The Kotlin unit test (desktop/src/test/.../ConvertibleImageTest.kt) checks
the sniffing and the commands; CI's desktop job runs it. This checks that
Avatars cannot reach a tool another way."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESKTOP = os.path.join(ROOT, "desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop")


def _read(name):
    with open(os.path.join(DESKTOP, name), encoding="utf-8") as fh:
        return fh.read()


def test_avatars_runs_only_the_commands_convertible_image_builds():
    avatars = _read("Avatars.kt")
    assert "ConvertibleImage.kind(file) ?: return null" in avatars
    assert "ConvertibleImage.commands(file.absolutePath, kind)" in avatars
    # No command line of its own: every tool name lives in ConvertibleImage.
    for tool in ("magick", "convert", "dwebp", "ffmpeg"):
        assert not re.search(r'"%s"' % tool, avatars), tool
    assert avatars.count("ProcessBuilder(") == 1, "run() is the one place a tool starts"


def test_every_tool_is_given_its_reader():
    source = _read("ConvertibleImage.kt")
    assert 'val input = "${kind.magick}:$path[0]"' in source
    assert source.count('add(listOf("magick", input,') == 1
    assert source.count('add(listOf("convert", input,') == 1
    assert 'if (kind == Kind.WEBP) add(listOf("dwebp"' in source
    ffmpeg = source[source.index('add(listOf("ffmpeg"'):]
    ffmpeg = ffmpeg[:ffmpeg.index("))") + 2]
    assert '"-protocol_whitelist", "file", "-f", kind.ffmpeg' in ffmpeg
    assert ffmpeg.index("-protocol_whitelist") < ffmpeg.index('"-i"')
    assert '"-i", "file:$path"' in ffmpeg
