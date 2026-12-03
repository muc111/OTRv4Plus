# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The terminal client's start-up banner and /version say what is true.

Owner, 2026-12-03: the I2P line read "🧅 I2P (plaintext)" (rc.217), then
"🧄 I2P (encrypted by I2P to the server; no TLS)"; I2P is an encrypted overlay
and the onion is Tor's. The SMP line read "ML-KEM-1024 + ML-DSA-87 hybrid
PQC", which reads as a key exchange; SMP is the Socialist Millionaire check
with a post-quantum layer beside it. Text only: nothing here changes what
the client does.
"""
import re
import types

import pytest

irc = pytest.importorskip("otrv4plus_irc")

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _banner(monkeypatch, server, port=0):
    lines = []
    monkeypatch.setattr(irc, "safe_print", lambda *a, **k: lines.append(" ".join(map(str, a))))
    monkeypatch.setattr(irc, "RUST_RATCHET_AVAILABLE", True)
    monkeypatch.setattr(irc, "RUST_DAKE_AVAILABLE", True)
    monkeypatch.setattr(irc, "TEST_MODE", False)
    monkeypatch.setattr(irc.I2PSAMConnection, "is_available", staticmethod(lambda *a: False))
    config = types.SimpleNamespace(server=server, port=port, use_tls=False, sasl_user=None,
                                   nickserv_login=None, channel="#otr", i2p_sam=("127.0.0.1", 7656))
    assert irc._print_banner(config) is None
    return [ANSI.sub("", line) for line in "\n".join(lines).splitlines()]


def test_the_i2p_line(monkeypatch):
    out = _banner(monkeypatch, "irc.postman.i2p")
    network = [line for line in out if line.startswith("Network :")]
    assert network == ["Network : I2P (encrypted overlay; ISP sees I2P traffic only)"]
    assert not any("🧅" in line and "I2P" in line for line in out)
    assert not any("plaintext" in line for line in network)


def test_the_smp_lines(monkeypatch):
    out = _banner(monkeypatch, "irc.postman.i2p")
    assert "SMP     : 🦀 Rust (Socialist Millionaire + hybrid PQ layer; ZeroizeOnDrop)" in out
    assert "PQC-SMP : ML-KEM-1024 KEM + ML-DSA-87 per-step signatures, Argon2id stretch" in out


def test_the_version_command_says_the_same(monkeypatch):
    source = open(irc.__file__.replace("otrv4plus_irc.py", "otrv4plus_irc_ui.py"),
                  encoding="utf-8").read()
    assert '"SMP    : 🦀 Rust (Socialist Millionaire + hybrid PQ layer; ZeroizeOnDrop)"' in source
    assert '"PQC-SMP: ML-KEM-1024 KEM + ML-DSA-87 per-step signatures, Argon2id stretch"' in source
    assert "hybrid PQC, ZeroizeOnDrop" not in source


def test_clearnet_without_tls_is_still_called_plaintext(monkeypatch):
    """Only the I2P wording changed: a clearnet server on a non-TLS port is
    still plaintext (port 0 on clearnet means the TLS port)."""
    out = _banner(monkeypatch, "irc.example.org", port=6667)
    assert [line for line in out if line.startswith("Network :")] == [
        "Network : 🌐 Clearnet (plaintext)"]
