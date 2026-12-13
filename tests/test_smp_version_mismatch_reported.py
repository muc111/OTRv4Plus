# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""An SMP refused for its version is reported as such, not as a wrong answer.

rc.216 speaks SMP 0x04 only (docs/SPEC.md section 6.5: 0x03's SMP3 could be
forged), so a contact still on rc.215 is refused at the first message. The
terminal prints SMP_VERSION_MISMATCH_HELP; the session keeps the reason for
the apps (`take_smp_failure`), and Android says it in words
(`smp_version_mismatch`) instead of a bare "verification failed", which reads
as a wrong answer.
"""
import os
import types

import pytest

import test_smp_end_to_end as E

otr = E.otr
C = pytest.importorskip("otrv4_core")
B = "bob@example.test"


@pytest.fixture(autouse=True)
def _own_rate_limiter(monkeypatch):
    monkeypatch.setattr(otr, "_dake1_rate_limiter", otr.DAKE1RateLimiter())


def _mismatch():
    """The core's own error for an SMP1 of another version (real bytes)."""
    a = C.RustSMP(True)
    a.set_secret(b"a long enough secret", b"sid", b"fp-a" * 8, b"fp-b" * 8)
    m1 = bytes(a.generate_smp1(None))
    b = C.RustSMP(False)
    b.set_secret(b"a long enough secret", b"sid", b"fp-b" * 8, b"fp-a" * 8)
    with pytest.raises(Exception) as info:
        b.process_smp1_generate_smp2(bytes([m1[0] ^ 0x07]) + m1[1:])
    return info.value


def _session():
    mgr = E._manager()
    sess = mgr.get_or_create_session(B)
    sess._smp_progress_notify = lambda *a, **k: None
    return mgr, sess


def test_the_core_names_a_version_mismatch():
    assert otr._is_smp_version_mismatch(_mismatch())


def test_the_session_keeps_the_reason_once():
    mgr, sess = _session()
    sess._smp_on_error(otr.OTRv4TLV(otr.OTRv4TLV.SMP_MSG_1, b""), _mismatch())
    assert mgr.take_smp_failure(B) == "smp_version_mismatch"
    assert mgr.take_smp_failure(B) is None, "handed out once"


def test_a_failed_proof_is_not_reported_as_a_version_mismatch():
    mgr, sess = _session()
    sess._smp_on_error(otr.OTRv4TLV(otr.OTRv4TLV.SMP_MSG_3, b""),
                       ValueError("Pa/Qa ZKP verification failed"))
    assert mgr.take_smp_failure(B) is None


def test_android_says_it_in_words():
    from android_bridge import codes
    from android_bridge.app import OtrApp
    from android_bridge.events import SmpState
    app = OtrApp.__new__(OtrApp)
    seen = []
    app._emit = seen.append
    app._groups = None
    app._engine = types.SimpleNamespace(take_smp_failure=lambda peer: "smp_version_mismatch")
    app.smp_state = lambda peer: SmpState.CANCELLED
    app._announce_smp_change(B, SmpState.NOT_VERIFIED)
    assert [getattr(e, "code", None) for e in seen] == [None, "smp_version_mismatch"]
    assert "smp_version_mismatch" in codes.CODES
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "android", "app", "src", "main", "java", "org", "otrv4plus",
                        "android", "chat", "FailureText.kt")
    src = open(path, encoding="utf-8").read()
    assert '"smp_version_mismatch" to "Verification stopped: this contact\'s app is a ' \
           'different version' in src


def test_a_verified_run_reports_no_failure():
    from android_bridge.app import OtrApp
    from android_bridge.events import SmpState
    app = OtrApp.__new__(OtrApp)
    seen = []
    app._emit = seen.append
    app._groups = None
    app._accept_key_after_smp = lambda peer: None
    app._engine = types.SimpleNamespace(
        take_smp_failure=lambda peer: pytest.fail("asked after a verified run"))
    app.smp_state = lambda peer: SmpState.VERIFIED
    app._announce_smp_change(B, SmpState.NOT_VERIFIED)
    assert [getattr(e, "code", None) for e in seen] == [None]
