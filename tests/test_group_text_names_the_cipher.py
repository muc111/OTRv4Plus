# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The group description names the cipher, and the cipher is that one.

Owner, 2026-12-12: "why does it not mention AES-256-GCM but it mentions
hybrid encryption X448 + ML-KEM". The hybrid KEM agrees the keys; AES-256-GCM
is what encrypts every group message with them. Both apps now say so, and
this ties the words to the code: MLS+ accepts no other AEAD.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def test_android_names_the_cipher():
    text = _read("android", "app", "src", "main", "java", "org", "otrv4plus",
                 "android", "chat", "GroupText.kt")
    header = text[text.index("const val SECURE_HEADER"):text.index("const val PLAIN_HEADER")]
    joined = "".join(re.findall(r'"([^"]*)"', header))
    assert "X448 + ML-KEM-1024" in joined
    assert "AES-256-GCM" in joined


def test_the_desktop_names_the_cipher():
    text = _read("desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop",
                 "ui", "Panes.kt")
    start = text.index("No rooms yet.")
    sentence = "".join(re.findall(r'"([^"]*)"', text[start - 1:start + 200]))
    assert "MLS+" in sentence and "AES-256-GCM" in sentence


def test_mls_plus_accepts_no_other_aead():
    provider = _read("Rust", "mls", "src", "provider.rs")
    assert "AeadType::Aes256Gcm" in provider
    assert "ChaCha20" not in provider
