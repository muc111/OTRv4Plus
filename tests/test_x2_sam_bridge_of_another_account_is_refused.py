# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""X2: a SAM bridge another login account holds is refused before a byte is
sent (docs/SECURITY_ISSUES.md X2).

On a computer with more than one account, any of them can listen on the
router's SAM port while the router is down, answer NAMING LOOKUP with the
real destination (so X1's pin matches) and relay the stream: it reads every
stanza, and the SCRAM exchange. Linux's /proc/net/tcp says who owns the far
end of a connection, so the clients look before they speak.

Here: the owner is read from the kernel's real table for a real local
connection; another account is simulated by a copy of that table with the
bridge's uid changed (CI cannot make a second account); the policy; and
the four places a SAM connection is opened -- the client's bridge socket,
its availability probe, the tunnels' sam_open (calls, group calls, the
warm path) and the apps' probe -- each refusing before HELLO. The real
attack, a fake bridge run by a second account, was tried by hand
(SECURITY_ISSUES X2).
"""
import ipaddress
import os
import socket
import sys
import tempfile
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "client"))

import otrv4plus_samguard as guard  # noqa: E402

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux")
                                or not os.path.exists("/proc/net/tcp"),
                                reason="the kernel's socket table is Linux's")


class _Bridge:
    """A listener on 127.0.0.1 that records what it is sent."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.received = b""
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.srv.settimeout(0.2)
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except (socket.timeout, OSError):
                continue
            conn.settimeout(0.5)
            try:
                data = conn.recv(256)
                self.received += data
                if data.startswith(b"HELLO"):
                    conn.sendall(b"HELLO REPLY RESULT=OK VERSION=3.1\n")
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self._stop = True
        self.thread.join(2)
        self.srv.close()


@pytest.fixture
def bridge():
    b = _Bridge()
    yield b
    b.close()


def _table_with_uid(port, uid):
    """A copy of the kernel's tables in which every socket on [port] belongs
    to [uid]: what another account's bridge looks like."""
    paths = []
    for src in guard.TABLES:
        out = tempfile.NamedTemporaryFile("w", suffix=".tcp", delete=False)
        try:
            with open(src, encoding="ascii") as fh:
                for line in fh:
                    parts = line.split()
                    if (len(parts) >= 8 and parts[0].endswith(":")
                            and int(parts[1].split(":")[1], 16) == port):
                        line = line.replace(" %s " % parts[7], " %d " % uid, 1)
                    out.write(line)
        except OSError:
            pass
        out.close()
        paths.append(out.name)
    return paths


def _login_defs(uid_min):
    fh = tempfile.NamedTemporaryFile("w", suffix=".defs", delete=False)
    fh.write("# test\nUID_MIN\t\t\t %d\nUID_MAX 60000\n" % uid_min)
    fh.close()
    return fh.name


@linux_only
def test_the_kernel_table_names_the_owner_of_a_real_connection(bridge):
    sock = socket.create_connection(("127.0.0.1", bridge.port), 3)
    try:
        assert guard.bridge_uid(sock) == os.geteuid()
        assert guard.check(sock, "127.0.0.1") == os.geteuid()
    finally:
        sock.close()


@linux_only
def test_a_bridge_of_another_login_account_is_refused(bridge):
    sock = socket.create_connection(("127.0.0.1", bridge.port), 3)
    other = 1501 if os.geteuid() != 1501 else 1502
    tables = _table_with_uid(bridge.port, other)
    try:
        assert guard.bridge_uid(sock, tables) == other
        with pytest.raises(guard.ForeignBridge) as caught:
            guard.check(sock, "127.0.0.1", tables, _login_defs(1000))
        assert caught.value.uid == other
        assert "another account" in str(caught.value)
    finally:
        sock.close()
        for path in tables:
            os.unlink(path)



@linux_only
def test_the_owner_is_read_from_this_connections_own_row(bridge):
    """The far end of THIS connection, not another socket on the port:
    another client's connection to the same bridge comes first in the table
    here and says a different owner; only this connection's row counts."""
    other = socket.create_connection(("127.0.0.1", bridge.port), 3)
    sock = socket.create_connection(("127.0.0.1", bridge.port), 3)
    here = sock.getsockname()[1]
    paths = []
    try:
        for src in guard.TABLES:
            head, mine, rest = [], [], []
            try:
                with open(src, encoding="ascii") as fh:
                    for line in fh:
                        parts = line.split()
                        if len(parts) >= 8 and parts[0].endswith(":"):
                            lport = int(parts[1].split(":")[1], 16)
                            rport = int(parts[2].split(":")[1], 16)
                            if lport == bridge.port:
                                uid = 1777 if rport == here else 4242
                                line = line.replace(" %s " % parts[7], " %d " % uid, 1)
                                (mine if rport == here else head).append(line)
                                continue
                        rest.append(line)
            except OSError:
                pass
            out = tempfile.NamedTemporaryFile("w", suffix=".tcp", delete=False)
            out.writelines(rest[:1] + head + mine + rest[1:])
            out.close()
            paths.append(out.name)
        assert guard.bridge_uid(sock, paths) == 1777
    finally:
        sock.close()
        other.close()
        for path in paths:
            os.unlink(path)



@linux_only
def test_a_router_account_the_user_names_is_accepted(bridge, monkeypatch):
    """A router under a dedicated ordinary account is refused unless the
    user names that uid; the refusal says how."""
    sock = socket.create_connection(("127.0.0.1", bridge.port), 3)
    tables = _table_with_uid(bridge.port, 1501)
    try:
        monkeypatch.delenv(guard.TRUSTED_UIDS_ENV, raising=False)
        with pytest.raises(guard.ForeignBridge) as caught:
            guard.check(sock, "127.0.0.1", tables, _login_defs(1000))
        assert "%s=1501" % guard.TRUSTED_UIDS_ENV in str(caught.value)
        monkeypatch.setenv(guard.TRUSTED_UIDS_ENV, "1777, 1501")
        assert guard.check(sock, "127.0.0.1", tables, _login_defs(1000)) == 1501
        monkeypatch.setenv(guard.TRUSTED_UIDS_ENV, "1777")
        with pytest.raises(guard.ForeignBridge):
            guard.check(sock, "127.0.0.1", tables, _login_defs(1000))
    finally:
        sock.close()
        for path in tables:
            os.unlink(path)

@linux_only
@pytest.mark.parametrize("uid", [0, 101, 65534])
def test_root_system_accounts_and_nobody_are_accepted(bridge, uid):
    """A packaged router runs as root or as its own system account."""
    sock = socket.create_connection(("127.0.0.1", bridge.port), 3)
    tables = _table_with_uid(bridge.port, uid)
    try:
        assert guard.check(sock, "127.0.0.1", tables, _login_defs(1000)) == uid
    finally:
        sock.close()
        for path in tables:
            os.unlink(path)


def test_what_is_not_checked(monkeypatch):
    assert not guard.applies("192.0.2.7"), "a bridge on another machine"
    assert not guard.applies("sam.example")
    assert guard.applies("127.0.0.1") == sys.platform.startswith("linux")
    monkeypatch.setattr(sys, "getandroidapilevel", lambda: 34, raising=False)
    assert not guard.applies("127.0.0.1"), "Android: every app is its own uid"


@linux_only
def test_an_unreadable_table_leaves_things_as_they_were(bridge):
    sock = socket.create_connection(("127.0.0.1", bridge.port), 3)
    try:
        assert guard.check(sock, "127.0.0.1", ("/nonexistent/tcp",)) is None
    finally:
        sock.close()


def test_ipv6_and_mapped_addresses_are_read():
    v4, port = guard._address("0100007F:1DE8")
    assert str(v4) == "127.0.0.1" and port == 7656
    v6, _ = guard._address("0000000000000000FFFF00000100007F:1DE8")
    assert v6.ipv4_mapped == ipaddress.ip_address("127.0.0.1")
    assert guard._same(v6, "127.0.0.1")
    loop6, _ = guard._address("00000000000000000000000001000000:1DE8")
    assert str(loop6) == "::1"


# -- the four places a SAM connection is opened --------------------------------

def _refuse(monkeypatch):
    def refusing(sock, host, *a, **k):
        raise guard.ForeignBridge(1501)
    monkeypatch.setattr(guard, "check", refusing)


def test_the_clients_bridge_socket_refuses_before_hello(bridge, monkeypatch):
    import otrv4plus_i2p as i2p
    _refuse(monkeypatch)
    sam = i2p.I2PSAMConnection("127.0.0.1", bridge.port)
    with pytest.raises(i2p.SamError) as caught:
        sam._bridge_socket(3)
    assert "another account" in str(caught.value)
    assert bridge.received == b"", "nothing was sent to it"


def test_the_availability_probe_says_no(bridge, monkeypatch):
    import otrv4plus_i2p as i2p
    assert i2p.I2PSAMConnection.is_available("127.0.0.1", bridge.port)
    _refuse(monkeypatch)
    received = bridge.received
    assert not i2p.I2PSAMConnection.is_available("127.0.0.1", bridge.port)
    assert bridge.received == received


def test_sam_open_for_calls_refuses_before_hello(bridge, monkeypatch):
    import otrv4plus_tunnels as tunnels
    _refuse(monkeypatch)
    with pytest.raises(guard.ForeignBridge):
        tunnels._sam_open("127.0.0.1", bridge.port, 3)
    assert bridge.received == b""


def test_the_apps_probe_names_the_reason(bridge, monkeypatch):
    from android_bridge import connection
    _refuse(monkeypatch)
    probe = connection.probe_sam("127.0.0.1", bridge.port, timeout=3)
    assert not probe.reachable and probe.code == "foreign_bridge"
    assert "another account" in probe.detail
    assert bridge.received == b""


# -- Tor's SOCKS port: the same case --------------------------------------------

def test_the_socks_connect_refuses_before_the_greeting(bridge, monkeypatch):
    """A program in Tor's place can run its own Tor and relay the .onion
    stream: refused before the SOCKS greeting."""
    import asyncio

    import otrv4plus_tunnels as tunnels

    def refusing(sock, host, *a, service="sam", **k):
        raise guard.ForeignBridge(1501, service)
    monkeypatch.setattr(guard, "check", refusing)

    async def go():
        await tunnels.socks5_connect("example.onion", 5222, "127.0.0.1", bridge.port, 3)

    with pytest.raises(ConnectionError) as caught:
        asyncio.run(go())
    assert "Tor's SOCKS port" in str(caught.value)
    assert bridge.received == b""


def test_the_apps_tor_probe_names_the_reason(bridge, monkeypatch):
    from android_bridge import connection

    def refusing(sock, host, *a, service="sam", **k):
        raise guard.ForeignBridge(1501, service)
    monkeypatch.setattr(guard, "check", refusing)
    probe = connection.probe_tor("127.0.0.1", bridge.port, timeout=3)
    assert not probe.reachable and probe.code == "foreign_bridge"
    assert "Tor's SOCKS port" in probe.detail
    assert bridge.received == b""


@linux_only
def test_the_owner_is_read_through_asyncios_socket(bridge):
    """socks5_connect hands the check asyncio's wrapper of the socket."""
    import asyncio

    async def go():
        reader, writer = await asyncio.open_connection("127.0.0.1", bridge.port)
        try:
            return guard.bridge_uid(writer.get_extra_info("socket"))
        finally:
            writer.close()

    assert asyncio.run(go()) == os.geteuid()


# -- the SAM datagram port: every datagram names our session --------------------

def _udp_table_with_uid(port, uid):
    paths = []
    for src in guard.UDP_TABLES:
        out = tempfile.NamedTemporaryFile("w", suffix=".udp", delete=False)
        try:
            with open(src, encoding="ascii") as fh:
                for line in fh:
                    parts = line.split()
                    if (len(parts) >= 8 and parts[0].endswith(":")
                            and int(parts[1].split(":")[1], 16) == port):
                        line = line.replace(" %s " % parts[7], " %d " % uid, 1)
                    out.write(line)
        except OSError:
            pass
        out.close()
        paths.append(out.name)
    return paths


@linux_only
def test_the_datagram_ports_owner_is_read(bridge):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    try:
        assert guard.datagram_owners("127.0.0.1", port) == [os.geteuid()]
        assert guard.check_datagram("127.0.0.1", port) == [os.geteuid()]
        tables = _udp_table_with_uid(port, 1501)
        try:
            with pytest.raises(guard.ForeignBridge) as caught:
                guard.check_datagram("127.0.0.1", port, tables, _login_defs(1000))
            assert caught.value.service == "sam_udp"
            assert "datagram port" in str(caught.value)
        finally:
            for path in tables:
                os.unlink(path)
    finally:
        sock.close()


@linux_only
def test_a_socket_on_every_address_counts_too():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    port = sock.getsockname()[1]
    try:
        assert guard.datagram_owners("127.0.0.1", port) == [os.geteuid()]
    finally:
        sock.close()


class _Closable:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _group_media(monkeypatch, refuse):
    import otrv4plus_groupcall as gc

    order = []

    def check(host, port, *a, **k):
        order.append("check")
        if refuse:
            raise guard.ForeignBridge(1501, "sam_udp")
        return []
    monkeypatch.setattr(guard, "check_datagram", check)
    media = gc.GroupCallMedia.__new__(gc.GroupCallMedia)
    media._sam_host = "127.0.0.1"
    made = (None, _Closable(), _Closable(), "sid", "dest")

    async def create():
        order.append("create")
        return made
    media._create = create
    return gc, media, made, order


def test_a_group_call_checks_the_datagram_port_once_its_session_exists(monkeypatch):
    """After the session is made -- Java I2P binds the datagram port with
    its first datagram session, so before that nobody may hold it -- and
    before it is used: a refused session is closed and never kept."""
    import asyncio
    import inspect

    gc, media, made, order = _group_media(monkeypatch, refuse=True)
    media._transport = media._control = None
    with pytest.raises(guard.ForeignBridge):
        asyncio.run(media.open())
    assert order == ["create", "check"]
    assert made[1].closed and made[2].closed
    assert media._transport is None and media._control is None
    assert "check_datagram" not in inspect.getsource(gc.GroupCallMedia.send_datagram)


def test_a_group_call_keeps_a_session_whose_port_is_ours(monkeypatch):
    import asyncio

    _gc, media, made, order = _group_media(monkeypatch, refuse=False)
    assert asyncio.run(media.open()) == "dest"
    assert order == ["create", "check"]
    assert not made[1].closed and media._transport is made[1]


def test_a_group_call_rebuild_checks_its_new_session(monkeypatch):
    """A rebuild refused keeps the session it would have replaced."""
    import asyncio

    _gc, media, made, order = _group_media(monkeypatch, refuse=True)
    current = (_Closable(), _Closable())
    media._transport, media._control = current
    media._session_id = "old"
    with pytest.raises(guard.ForeignBridge):
        asyncio.run(media.reopen())
    assert order == ["create", "check"] and made[1].closed and made[2].closed
    assert (media._transport, media._control) == current and media._session_id == "old"
    assert not current[0].closed


def test_a_call_checks_the_datagram_port_before_its_first_datagram():
    import inspect

    import otrv4plus_voice as voice
    source = inspect.getsource(voice)
    at = source.index("_samguard.check_datagram(*self._dgram_send_addr)")
    assert at < source.index("self._refresh_datagram_header()", at)
