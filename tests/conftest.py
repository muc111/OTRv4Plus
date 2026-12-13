"""
tests/conftest.py — pytest configuration for the tests/ subdirectory.

Responsibilities:
  1. Add the project root to sys.path so `import otrv4_` resolves to otrv4+.py
  2. Patch otrv4_core with missing PyO3 symbols:
       rust_kdf_1        — SHAKE-256 KDF-1 (matches Rust implementation)
       rust_encode_header — ratchet header encoder (matches Rust wire format)
  3. Register hypothesis settings for long-running property tests
"""

import os
import sys
import struct
import hashlib
import types

# ── 1. Path setup ─────────────────────────────────────────────────────────────
HERE   = os.path.dirname(os.path.abspath(__file__))   # .../OTRv4Plus/tests/
PARENT = os.path.dirname(HERE)                         # .../OTRv4Plus/

# client/ last, so it comes first: the launchers at the top level share the
# module names.
for p in (HERE, PARENT, os.path.join(PARENT, "client")):
    if p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)
# The same for the interpreters some tests start.
os.environ["PYTHONPATH"] = os.pathsep.join(
    [os.path.join(PARENT, "client")]
    + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p])

# ── 2. Stub Termux-only imports before anything else loads ────────────────────
def _stub(name):
    if name in sys.modules:
        return sys.modules[name]
    mod = types.ModuleType(name)
    class _Any:
        def __call__(self, *a, **kw): return _Any()
        def __getattr__(self, k):    return _Any()
        def __enter__(self):         return self
        def __exit__(self, *a):      pass
        def __iter__(self):          return iter([])
        def __bool__(self):          return False
        def __int__(self):           return 0
        def __str__(self):           return ''
    _a = _Any()
    mod.__getattr__ = lambda k: _a
    mod.__file__ = os.devnull
    mod.__spec__ = None
    sys.modules[name] = mod
    return mod

for _m in ['socks', 'termios', 'tty', 'readline', 'pty',
           'resource', 'fcntl', 'grp', 'pwd']:
    _stub(_m)

import socket as _rsock
_socks = sys.modules['socks']
_socks.PROXY_TYPE_SOCKS5 = 2
_socks.setdefaultproxy = lambda *a, **kw: None
class _SS(_rsock.socket): pass
_socks.socksocket = _SS

# ── 3. Patch otrv4_core with missing symbols ─────────────────────────────────
#
# rust_kdf_1 and rust_encode_header were used in test_rust_security_adversarial
# but were never exposed in the PyO3 bindings.  Add Python equivalents that
# exactly match what the Rust implementations would do.

def _python_rust_kdf_1(usage_id: int, input_bytes: bytes, output_len: int) -> bytes:
    """
    SHAKE-256 KDF matching otrv4_core::kdf_1:
        KDF_1(usage, input, len) = SHAKE-256("OTRv4" || usage_byte || input, len)
    """
    h = hashlib.shake_256()
    h.update(b"OTRv4")
    h.update(bytes([usage_id & 0xFF]))
    h.update(input_bytes)
    return h.digest(output_len)


def _python_rust_encode_header(
    sender_pub: bytes,
    sending_chain_key_num: int,
    message_num: int,
) -> bytes:
    """
    Ratchet header encoder matching otrv4_core wire format:
        sender_pub (56 bytes, X448 public key)
      + sending_chain_key_num (4 bytes, big-endian uint32)
      + message_num           (4 bytes, big-endian uint32)
    = 64 bytes total
    """
    if len(sender_pub) != 56:
        raise ValueError(
            f"rust_encode_header: sender_pub must be 56 bytes, got {len(sender_pub)}")
    return sender_pub + struct.pack("!II", sending_chain_key_num, message_num)


try:
    import otrv4_core as _core

    if not hasattr(_core, 'rust_kdf_1'):
        _core.rust_kdf_1 = _python_rust_kdf_1

    if not hasattr(_core, 'rust_encode_header'):
        _core.rust_encode_header = _python_rust_encode_header

    if not hasattr(_core, 'kdf_1'):
        _core.kdf_1 = _python_rust_kdf_1

except ImportError:
    # otrv4_core.so not built yet — create a minimal stub module so
    # test_rust_security_adversarial imports without crashing at collection
    _core_stub = types.ModuleType('otrv4_core')
    _core_stub.rust_kdf_1        = _python_rust_kdf_1
    _core_stub.rust_encode_header = _python_rust_encode_header
    _core_stub.kdf_1             = _python_rust_kdf_1
    _core_stub.__file__          = os.devnull
    _core_stub.__spec__          = None

    class _StubRatchet:
        """Minimal stub so RustDoubleRatchet import doesn't crash collection."""
        def __init__(self, *a, **kw): pass
        def encrypt(self, *a, **kw):  raise NotImplementedError("otrv4_core not built")
        def decrypt_same_dh(self, *a, **kw): raise NotImplementedError
        def ratchet_id(self): return 0
        def local_pub(self): return bytes(56)
        def send_ratchet(self, *a): pass

    _core_stub.RustDoubleRatchet = _StubRatchet
    _core_stub.RustSMP           = None
    _core_stub.RustSMPVault      = None
    sys.modules['otrv4_core'] = _core_stub

# ── 4. Load otrv4+.py as otrv4_ and otrv4plus ────────────────────────────────
import importlib.util as _ilu

def _load_main():
    if 'otrv4_' in sys.modules:
        return sys.modules['otrv4_']
    for d in (HERE, PARENT):
        for n in ('otrv4+.py', 'otrv4_.py', 'otrv4_combined.py'):
            p = os.path.join(d, n)
            if os.path.exists(p):
                spec = _ilu.spec_from_file_location('otrv4_', p)
                mod  = _ilu.module_from_spec(spec)
                sys.modules['otrv4_'] = mod
                try:
                    spec.loader.exec_module(mod)
                except Exception as e:
                    print(f"[conftest] Warning loading {p}: {e}")
                return mod
    return None

_main = _load_main()
if _main is not None and 'otrv4plus' not in sys.modules:
    sys.modules['otrv4plus'] = _main

# ── 5. Inject SMPEngine if missing ────────────────────────────────────────────
try:
    from smp_engine_compat import SMPEngine as _SMPEngine
    if _main is not None and not hasattr(_main, 'SMPEngine'):
        _main.SMPEngine = _SMPEngine
except ImportError:
    pass

# ── 6. Hypothesis settings ────────────────────────────────────────────────────
try:
    from hypothesis import settings, HealthCheck
    settings.register_profile(
        "termux",
        max_examples=50,
        suppress_health_check=[HealthCheck.too_slow],
        deadline=None,
    )
    settings.register_profile(
        "ci",
        max_examples=200,
        suppress_health_check=[HealthCheck.too_slow],
        deadline=None,
    )
    settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "termux"))
except ImportError:
    pass


# ── 5. Voice host hooks are process-global; keep each test's to itself ───────
#
# `otrv4plus_voice._HOST` is bound by whichever host imports it: the Termux
# client (`otrv4plus_xmpp`, opuslib) or the Android bridge
# (`android_bridge.android_audio`, the Rust codec and AAudio, pinned through
# OTRV4PLUS_AUDIO_BACKEND). Both run in this one test process. Restored after
# every test so an Android test cannot leave the Termux tests running on the
# Android hooks, or the reverse.
import pytest as _pytest


@_pytest.fixture(autouse=True)
def _restore_voice_host():
    backend = os.environ.get("OTRV4PLUS_AUDIO_BACKEND")
    voice = sys.modules.get("otrv4plus_voice")
    saved = dict(voice._HOST) if voice is not None else None
    yield
    if backend is None:
        os.environ.pop("OTRV4PLUS_AUDIO_BACKEND", None)
    else:
        os.environ["OTRV4PLUS_AUDIO_BACKEND"] = backend
    voice_now = sys.modules.get("otrv4plus_voice")
    if voice_now is not None and saved is not None and voice_now is voice:
        voice_now._HOST.clear()
        voice_now._HOST.update(saved)


# ── X1 server pins: never the real ~/.otrv4plus ──────────────────────────────
#
# android_bridge.server_pins.default_store() persists under the home
# directory. A test that connects to a fake `.i2p` server would otherwise pin
# into the developer's own store -- and a later test would then see a
# "changed" destination left behind by an earlier one. Each test gets a fresh
# in-memory store.
import pytest as _pytest


@_pytest.fixture(autouse=True)
def _isolated_server_pins():
    try:
        from android_bridge import server_pins as _sp
    except Exception:
        yield
        return
    saved = _sp._DEFAULT
    _sp._DEFAULT = _sp.ServerPins(None)
    try:
        yield
    finally:
        _sp._DEFAULT = saved


# ── Secure-group room pacing: off in tests ───────────────────────────────────
#
# SecureGroups paces room fragments (RoomPacer) under mod_muc_limits' rate,
# which in production delays a commit's tail by seconds. The interop tests
# pump a simulated server synchronously, so pacing is off for them; the
# pacing tests mark themselves `room_pacing` and get the real interval.
@_pytest.fixture(autouse=True)
def _no_room_pacing(request, monkeypatch):
    if request.node.get_closest_marker("room_pacing"):
        yield
        return
    try:
        from android_bridge import groups as _groups
    except Exception:
        yield
        return
    monkeypatch.setattr(_groups.SecureGroups, "ROOM_INTERVAL", 0.0)
    # No background maintenance timer either: tests call maintain().
    monkeypatch.setattr(_groups.SecureGroups, "MAINTAIN_SECONDS", 0)
    yield


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "room_pacing: run with SecureGroups' real room pacing")


#: Run first: whether the APK's Python starts at all. rc.217 did not, the
#: suite stayed green, and a failure here should head the run, not arrive
#: thirteen minutes into it.
RUN_FIRST = "test_apk_starts.py"


def pytest_collection_modifyitems(config, items):
    first = [item for item in items if item.path.name == RUN_FIRST]
    if first:
        items[:] = first + [item for item in items if item.path.name != RUN_FIRST]
