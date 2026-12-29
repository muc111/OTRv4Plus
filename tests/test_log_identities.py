# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""No peer identity reaches a log file (maintenance round 4, 2026-12-29).

The session transcript has been an allowlist since INV-03
(tests/test_log_boundary.py). The IRC client also writes
~/.otrv4/logs/otrv4plus.log through OTRLogger, outside that boundary, and
with --debug it wrote PEER=<nick> on every protocol step, every incoming
line's IRC prefix (nick!user@host, which can carry a host, an IP address or
an I2P destination), and the engine's debug lines named the peer whose SMP
secret failed to load. That file rotates up to 60 MB and outlives the run.

OTRLogger now writes otrv4plus_logging.peer_label(peer) instead: the same
label for the same peer within a run, a keyed hash under a random key that
is never stored, so it cannot be turned back into a name or matched across
runs. The engine's lines no longer name the peer.

The second test is the regression gate for the code: no logging call in the
clients, the engine or the bridges may format a bare identity-shaped value
(peer, jid, nick, host, password, body, ...). A function of one, such as
peer_label(peer) or len(body), is fine.
"""
import ast
import glob
import logging
import os
import pathlib
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NICK = "alice_the_tester"
HOSTMASK = "alice_the_tester!~alice@203.0.113.77"
JID = "bob.example@chat.example.i2p"
DEST = "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p"
SERVER_NAME = "irc.example-network.org"


@pytest.fixture
def log_file():
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d) / "otrv4plus.log"


def _logger(path):
    from otrv4plus_config import OTRConfig
    from otrv4plus_logging import OTRLogger
    config = OTRConfig(test_mode=True)
    config.log_file_path = str(path)
    config.log_level = "DEBUG"
    return OTRLogger(config)


def _written(logger, path):
    loggers = [logger.security_logger, logger.network_logger, logger.ui_logger, logger.session_logger]
    handlers = {h for lg in loggers for h in lg.handlers}
    for h in handlers:
        h.flush()
    text = path.read_text(encoding="utf-8")
    for lg in loggers:
        for h in list(lg.handlers):
            lg.removeHandler(h)
    for h in handlers:
        h.close()
    return text


def test_the_irc_debug_log_names_no_peer(log_file):
    from otrv4plus_logging import peer_label
    logger = _logger(log_file)
    logger.network_message("IN", HOSTMASK, "PRIVMSG", 42)
    logger.network_message("IN", SERVER_NAME, "001", 10)
    logger.network_message("OUT", "SERVER", "RAW", 7)
    logger.session_transition("PLAINTEXT", "ENCRYPTED", JID, "dake")
    logger.session_transition("ENCRYPTED", "FINISHED", JID, "dake")
    logger.security_event("smp_failed", "s1", DEST, {"reason": "mismatch"})
    text = _written(logger, log_file)
    for identity in (NICK, "203.0.113.77", "~alice", JID, "chat.example.i2p", DEST, SERVER_NAME):
        assert identity not in text, identity
    # Still followable within the run: the same peer, the same label.
    assert text.count(peer_label(JID)) == 2
    assert peer_label(HOSTMASK) in text and peer_label(HOSTMASK) != peer_label(JID)
    assert "PEER=SERVER" in text
    assert "LENGTH=42" in text and "TRANSITION=PLAINTEXT→ENCRYPTED" in text


def test_a_label_is_not_the_name_and_not_a_plain_hash():
    import hashlib
    from otrv4plus_logging import peer_label
    label = peer_label(JID)
    assert JID not in label and label.startswith("peer-")
    assert label[5:] not in hashlib.sha256(JID.encode()).hexdigest()
    assert peer_label(None) == "-" and peer_label("") == "-"


IDENTITY_NAMES = {
    "peer", "peer_jid", "jid", "bare_jid", "full_jid", "nick", "nickname", "account",
    "username", "password", "passphrase", "secret", "plaintext", "body", "host",
    "hostname", "address", "addr", "destination", "dest", "b32", "ip", "hostmask",
}
LOG_LEVELS = {"debug", "info", "warning", "warn", "error", "exception", "critical"}


def _is_logger(node):
    last = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")
    return last == "logging" or last.endswith("logger") or last.endswith("_log") or last in ("log", "LOG")


def _bare_identity(node):
    if isinstance(node, ast.Name):
        return node.id if node.id in IDENTITY_NAMES else None
    if isinstance(node, ast.Attribute):
        return node.attr if node.attr in IDENTITY_NAMES else None
    return None


def _sources():
    patterns = ["client/*.py", "android_bridge/*.py", "desktop_bridge/*.py"]
    seen = set()
    for pattern in patterns:
        for path in sorted(glob.glob(os.path.join(ROOT, pattern))):
            real = os.path.realpath(path)
            if real not in seen:
                seen.add(real)
                yield path


def test_no_logging_call_formats_a_bare_identity():
    found = []
    for path in _sources():
        tree = ast.parse(pathlib.Path(path).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in LOG_LEVELS and _is_logger(node.func.value)):
                continue
            values = list(node.args[1:]) + [k.value for k in node.keywords]
            for arg in node.args[:1]:
                if isinstance(arg, ast.JoinedStr):
                    values += [v.value for v in arg.values if isinstance(v, ast.FormattedValue)]
            for value in values:
                name = _bare_identity(value)
                if name:
                    found.append("%s:%d %s" % (os.path.relpath(path, ROOT), node.lineno, name))
    assert not found, "logging calls that write an identity: %s" % found


def test_the_scan_sees_the_loggers_it_is_meant_to():
    """The gate is only as good as its idea of a logging call."""
    tree = ast.parse('self.security_logger.info(f"x {peer}")\n_log.warning("y %s", jid)\n')
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and _is_logger(n.func.value)]
    assert len(calls) == 2
    assert logging.getLevelName("DEBUG") == 10
