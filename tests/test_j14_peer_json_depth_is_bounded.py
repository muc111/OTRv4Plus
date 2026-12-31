# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""J14 (docs/SECURITY_ISSUES.md): JSON another party wrote is parsed only
through otrv4plus_actions.loads_bounded, which refuses nesting deeper than
MAX_JSON_DEPTH before CPython's parser runs.

That parser recurses in C once per level. On a thread with Android's 1 MiB
stack about 9,000 levels -- 18 KB of brackets -- overflowed it and killed
the process. A group member's typed message (up to 62 KiB), a group file or
verification control (64 KiB) and the server's room list could all carry
that much; only `ValueError` was caught, and a stack overflow is not even an
exception."""
import ast
import json
import os
import subprocess
import sys
import textwrap

import pytest

import otrv4plus_actions as actions
from android_bridge import group_call, group_files, group_verify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEEP = "[" * 25_000 + "]" * 25_000          # 50 KB: under every cap below


@pytest.mark.parametrize("text", [
    '{"a": [1, {"b": "x"}], "n": null}',
    "[]",
    '{"t": "' + "[" * 500 + '"}',            # brackets inside a string do not count
    '{"a": "q\\"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["}',   # nor after an escaped quote
    '{"k": ["\\\\", "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["]}',  # an escaped backslash ends
    '"plain"',
])
def test_it_parses_what_json_loads_parses(text):
    assert actions.loads_bounded(text) == json.loads(text)


def test_it_refuses_nesting_past_the_limit_as_malformed_json():
    limit = actions.MAX_JSON_DEPTH
    assert actions.loads_bounded("[" * limit + "]" * limit) is not None
    for deep in ("[" * (limit + 1) + "]" * (limit + 1),
                 '{"a":' * (limit + 1) + "1" + "}" * (limit + 1),
                 "[{" * limit + "}]" * limit,
                 DEEP):
        with pytest.raises(ValueError):
            actions.loads_bounded(deep)


def test_a_deep_group_message_is_dropped_not_parsed():
    assert len(DEEP) <= actions.MAX_GROUP_TEXT + actions.MAX_META
    assert actions.decode_group_message(actions.GROUP_PREFIX + DEEP) is None
    assert actions.decode_meta(("[" * 600 + "]" * 600).encode()) is None


def test_the_group_controls_return_on_a_deep_payload():
    """Each handler, as the MLS receive path calls it: no exception, nothing
    done."""
    files = object.__new__(group_files.GroupFiles)
    assert files._on_control("room", "m", True, DEEP) is None
    verify = object.__new__(group_verify.GroupVerify)
    verify._me = lambda: "me"
    assert verify._on_control("room", "m", True, DEEP) is None
    call = object.__new__(group_call.GroupCalls)
    assert call._on_control("room", "m", True, "[" * 1000 + "]" * 1000) is None


@pytest.mark.parametrize("path", [
    "android_bridge/group_files.py", "android_bridge/group_verify.py",
    "android_bridge/group_call.py", "android_bridge/transport_server.py",
])
def test_no_peer_or_server_json_is_parsed_unbounded(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        source = fh.read()
    assert "json.loads(" not in source, path
    assert "_actions.loads_bounded(" in source, path


def test_the_envelope_parsers_use_the_bound():
    """decode_meta and decode_group_message read what a peer wrote; their
    only parse is loads_bounded. (encode_group_message re-reads meta this
    side just encoded, which is no peer's.)"""
    with open(os.path.join(ROOT, "client", "otrv4plus_actions.py"), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
               and n.name in ("decode_meta", "decode_group_message")]:
        calls = [ast.unparse(c.func) for c in ast.walk(fn) if isinstance(c, ast.Call)]
        assert "json.loads" not in calls, fn.name
        assert "loads_bounded" in calls, fn.name


def test_a_deep_group_message_no_longer_kills_the_process():
    """The crash itself, in a child process on Android's 1 MiB thread stack:
    the decoder every group member's typed message goes through. Without the
    bound the child dies of SIGSEGV (exit -11)."""
    script = textwrap.dedent("""
        import sys, threading
        sys.path[:0] = [%r]
        import otrv4plus_actions as a
        body = a.GROUP_PREFIX + "[" * 25000 + "]" * 25000
        def run():
            print("decoded:", a.decode_group_message(body))
        threading.stack_size(1024 * 1024)
        t = threading.Thread(target=run)
        t.start()
        t.join()
        print("survived")
    """) % os.path.join(ROOT, "client")
    done = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                          text=True, timeout=120)
    assert done.returncode == 0 and "survived" in done.stdout, (done.returncode, done.stderr[-400:])
    assert "decoded: None" in done.stdout
