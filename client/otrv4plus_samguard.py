# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Whose SAM bridge, or Tor SOCKS port, a connection reached
(docs/SECURITY_ISSUES.md X2).

On a computer with more than one login account, any of them can listen on
127.0.0.1:7656 while the I2P router is not running -- after a reboot,
before i2pd starts, or once it has stopped. A client that then connects
speaks SAM to that account's program, which can answer NAMING LOOKUP with
the server's real destination (so the X1 pin matches), open the stream to
the server itself and relay it: it reads every stanza the server would,
and the SCRAM exchange, to guess the password offline.

Linux says who owns each end of a TCP connection: /proc/net/tcp and
/proc/net/tcp6 list every socket with its owner's uid. So right after
connect(), before a byte is sent, the far end of THIS connection is looked
up -- the bridge's accepted socket, which carries the uid of the account
that opened the listening socket -- and a bridge that belongs to another
login account is refused. Root and system accounts (a packaged router's
service user) are accepted, and so is our own account (a router the user
runs). Tor's SOCKS port is the same case: a program in its place can run
its own Tor, relay the stream to the .onion server and read it. Off Linux, on Android (every app is its own uid there, and apps may
not read the table) and for a bridge that is not on this machine, nothing
is checked; nor when the table cannot be read, which leaves things as they
were.
"""
from __future__ import annotations

import ipaddress
import os
import struct
import sys
from typing import Iterable, Iterator, List, Optional, Tuple

TABLES = ("/proc/net/tcp", "/proc/net/tcp6")
UDP_TABLES = ("/proc/net/udp", "/proc/net/udp6")
LOGIN_DEFS = "/etc/login.defs"
#: The kernel's overflow uid: no login account, and no unprivileged user can
#: make a socket appear as it to us.
NOBODY = 65534

#: A router run under a dedicated account made as an ordinary user (useradd
#: without -r) is refused like any other; the user who set it up can name
#: that account's uid here, comma-separated, to accept it. Only the user's
#: own environment can set it.
TRUSTED_UIDS_ENV = "OTRV4PLUS_TRUSTED_BRIDGE_UID"


#: What each kind of local bridge is called, and how it is started.
SERVICES = {
    "sam": ("the I2P router's SAM port", "Start the router (sudo systemctl start i2pd)"),
    "tor": ("Tor's SOCKS port", "Start Tor (sudo systemctl start tor)"),
    "sam_udp": ("the I2P router's SAM datagram port",
                "Restart the router (sudo systemctl restart i2pd)"),
}


class ForeignBridge(ConnectionError):
    """The local bridge reached belongs to another login account."""

    def __init__(self, uid: int, service: str = "sam"):
        name, remedy = SERVICES[service]
        super().__init__(
            "%s on this computer belongs to another account (uid %d), not to "
            "a system service or to you: refusing to use it, because whoever "
            "runs it could read and change the connection. %s, or ask the "
            "computer's administrator. If that account runs your own router "
            "and you trust it, start the app with %s=%d."
            % (name, uid, remedy, TRUSTED_UIDS_ENV, uid))
        self.uid = uid
        self.service = service


def applies(host: str) -> bool:
    """Linux, not Android or Termux, and a bridge on this machine."""
    if not sys.platform.startswith("linux"):
        return False
    if hasattr(sys, "getandroidapilevel") or "TERMUX_VERSION" in os.environ \
            or "ANDROID_ROOT" in os.environ:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _uid_min(path: str = LOGIN_DEFS) -> int:
    """The first uid of a login account (UID_MIN), 1000 where unstated."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "UID_MIN" and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        pass
    return 1000


def _address(field: str) -> Tuple[ipaddress._BaseAddress, int]:
    """`0100007F:1DE8` (or 32 hex digits for IPv6) as (address, port). The
    kernel prints each 32-bit word in the machine's order, little-endian on
    every platform this runs on."""
    hexaddr, hexport = field.split(":")
    words = [int(hexaddr[i:i + 8], 16) for i in range(0, len(hexaddr), 8)]
    raw = b"".join(struct.pack("<I", w) for w in words)
    return ipaddress.ip_address(raw), int(hexport, 16)


def _rows(lines: Iterable[str]) -> Iterator[Tuple[Tuple, Tuple, int]]:
    """(local, remote, uid) for each socket in a /proc/net/tcp table."""
    for line in lines:
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        try:
            yield _address(parts[1]), _address(parts[2]), int(parts[7])
        except (ValueError, IndexError):
            continue


def _same(a: ipaddress._BaseAddress, b: str) -> bool:
    """Equal, an IPv4 address and its IPv4-mapped IPv6 form included."""
    try:
        other = ipaddress.ip_address(b.split("%", 1)[0])
    except ValueError:
        return False
    def plain(x):
        mapped = getattr(x, "ipv4_mapped", None)
        return mapped if mapped is not None else x
    return plain(a) == plain(other)


def bridge_uid(sock, tables: Iterable[str] = TABLES) -> Optional[int]:
    """The uid that owns the far end of [sock]'s connection, from the
    kernel's table; None when it cannot be read or the connection is not in
    it."""
    try:
        here_host, here_port = sock.getsockname()[:2]
        there_host, there_port = sock.getpeername()[:2]
    except OSError:
        return None
    for path in tables:
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                lines: List[str] = fh.readlines()
        except OSError:
            continue
        for (local, lport), (remote, rport), uid in _rows(lines):
            if (lport == there_port and rport == here_port
                    and _same(local, there_host) and _same(remote, here_host)):
                return uid
    return None


def _trusted(environ=None) -> set:
    """The uids the user accepted by name (TRUSTED_UIDS_ENV)."""
    raw = (os.environ if environ is None else environ).get(TRUSTED_UIDS_ENV, "")
    return {int(part) for part in raw.replace(" ", "").split(",") if part.isdigit()}


def check(sock, host: str, tables: Iterable[str] = TABLES,
          login_defs: str = LOGIN_DEFS, service: str = "sam") -> Optional[int]:
    """Refuse a bridge on this machine that another login account holds.

    Returns the owner's uid when it was read (None when not checked or not
    readable); raises ForeignBridge when it belongs to somebody else."""
    if not applies(host):
        return None
    uid = bridge_uid(sock, tables)
    if uid is None:
        return None
    if uid in (os.geteuid(), 0, NOBODY) or uid < _uid_min(login_defs) or uid in _trusted():
        return uid
    raise ForeignBridge(uid, service)


def datagram_owners(host: str, port: int, tables: Iterable[str] = UDP_TABLES) -> List[int]:
    """The uids of the sockets bound where datagrams to (host, port) go:
    that address, or every address. UDP keeps no connection to look up, so
    every socket that could receive them counts."""
    owners: List[int] = []
    for path in tables:
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        for (local, lport), _remote, uid in _rows(lines):
            if lport == port and (local.is_unspecified or _same(local, host)):
                owners.append(uid)
    return owners


def check_datagram(host: str, port: int, tables: Iterable[str] = UDP_TABLES,
                   login_defs: str = LOGIN_DEFS) -> List[int]:
    """Refuse to send SAM datagrams to a port another login account holds.

    Every datagram carries our SAM session's name (R7's secret): a program
    there would learn it, and with it could use our session through the
    real bridge. Returns the owners seen; raises ForeignBridge when one
    belongs to somebody else."""
    if not applies(host):
        return []
    owners = datagram_owners(host, port, tables)
    floor = _uid_min(login_defs)
    for uid in owners:
        if not (uid in (os.geteuid(), 0, NOBODY) or uid < floor or uid in _trusted()):
            raise ForeignBridge(uid, "sam_udp")
    return owners
