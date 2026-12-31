# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J13/J14, defence in depth (docs/SECURITY_ISSUES.md): the thread every
stanza is handled on gets a main thread's stack.

CPython recurses in C once per level of nesting in places -- a deep copy,
the json parser -- and its own limit (about 10,000 levels) assumes an
8 MiB stack. Android gives a new thread 1 MiB, which ran out first: a
segmentation fault where, with room, the same input raises RecursionError
for the handler around it to catch. J13 and J14 bound the inputs found;
this keeps whatever is not yet found an exception rather than a crash.

(Careful when reading the setting: `threading.stack_size()` with no
argument does not only read it -- it resets it to the platform default.)"""
import os
import subprocess
import sys
import textwrap

import pytest

from android_bridge import transport

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_the_size_is_a_main_threads():
    assert transport.TRANSPORT_STACK_BYTES == 8 * 1024 * 1024


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pthread_getattr_np is glibc's")
def test_on_androids_thread_stack_a_deep_parse_is_an_exception_not_a_crash():
    """In a child process: every new thread given 1 MiB, as on Android;
    then the transport's own loop thread, as the app starts it. Its stack
    is 8 MiB, a 20,000-level parse on it raises RecursionError, and the
    process's setting is back at 1 MiB. Without the change the child dies
    of SIGSEGV at about 9,000 levels."""
    script = textwrap.dedent("""
        import asyncio, ctypes, json, sys, threading
        sys.path[:0] = [%r, %r]
        threading.stack_size(1024 * 1024)
        from android_bridge.settings import ConnectionProfile
        from android_bridge.transport import XmppTransport
        libc = ctypes.CDLL(None)
        libc.pthread_self.restype = ctypes.c_ulong

        def stack_kib():
            attr = ctypes.create_string_buffer(256)
            assert libc.pthread_getattr_np(ctypes.c_ulong(libc.pthread_self()), attr) == 0
            addr, size = ctypes.c_void_p(), ctypes.c_size_t()
            libc.pthread_attr_getstack(attr, ctypes.byref(addr), ctypes.byref(size))
            return size.value // 1024

        t = XmppTransport(ConnectionProfile(jid="a@example.test", server="example.test"), "pw",
                          on_payload=lambda *a: None, on_presence=lambda *a: None)
        loop = t._ensure_loop()
        setting = threading.stack_size(1024 * 1024)   # read, and keep it as it was

        async def deep():
            try:
                json.loads("[" * 20000 + "]" * 20000)
                outcome = "parsed"
            except RecursionError:
                outcome = "RecursionError"
            return stack_kib(), outcome

        kib, outcome = asyncio.run_coroutine_threadsafe(deep(), loop).result(60)
        print("stack", kib, "outcome", outcome, "setting", setting)
        loop.call_soon_threadsafe(loop.stop)
    """) % (ROOT, os.path.join(ROOT, "client"))
    done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                          text=True, timeout=120)
    assert done.returncode == 0, (done.returncode, done.stderr[-400:])
    assert "stack 8192 outcome RecursionError setting 1048576" in done.stdout, done.stdout


def test_a_python_that_cannot_size_threads_still_starts_the_loop(monkeypatch):
    """threading.stack_size raises RuntimeError where the platform cannot
    set it: the loop must start on the default stack, not fail -- no
    connection at all would be worse."""
    import threading

    from android_bridge import trace
    from android_bridge.settings import ConnectionProfile

    calls = []

    def refusing(*args):
        calls.append(args)
        raise RuntimeError("setting stack size not supported")

    monkeypatch.setattr(threading, "stack_size", refusing)
    trace.TRACE.clear()
    t = transport.XmppTransport(ConnectionProfile(jid="a@example.test", server="example.test"),
                                "pw", on_payload=lambda *a: None, on_presence=lambda *a: None)
    loop = t._ensure_loop()
    try:
        assert loop.is_running()
        assert calls == [(transport.TRANSPORT_STACK_BYTES,)], "tried once, nothing to put back"
        assert [e["event"] for e in trace.TRACE.events()].count("thread_stack_default") == 1
    finally:
        loop.call_soon_threadsafe(loop.stop)
