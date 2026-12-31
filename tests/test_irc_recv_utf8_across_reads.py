# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The IRC receive loop decodes the stream, not each read.

It read 4096 bytes at a time and decoded each read on its own, so a
character whose UTF-8 bytes straddled two reads -- an accent or an emoji in
a burst of lines -- became two replacement marks. One incremental decoder
per connection completes it from the next read. Invalid bytes still become
replacement marks, as before."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "client"))

import otrv4plus_irc_net as net  # noqa: E402


class _Socket:
    def __init__(self, owner, chunks):
        self.owner, self.chunks = owner, list(chunks)

    def recv(self, _n):
        if self.chunks:
            return self.chunks.pop(0)
        self.owner.running = False
        return b""


class _Client(net.IrcNetMixin):
    def __init__(self, chunks):
        self.running, self.shutdown_flag, self.connected = True, False, True
        self.lines = []
        self.sock = _Socket(self, chunks)

    def debug(self, *_a, **_k):
        pass

    def handle_message(self, line):
        self.lines.append(line)


def _lines(chunks):
    client = _Client(chunks)
    client._recv_loop()
    return client.lines


def test_a_character_split_between_two_reads_arrives_whole():
    line = ":nick!u@h PRIVMSG #otr :caf\u00e9 \U0001F600\r\n".encode("utf-8")
    for cut in range(1, len(line)):
        assert _lines([line[:cut], line[cut:]]) == [line.decode("utf-8").strip()], cut


def test_invalid_bytes_still_become_replacement_marks():
    assert _lines([b":n!u@h PRIVMSG #otr :a\xffb\r\n"]) == [":n!u@h PRIVMSG #otr :a\ufffdb"]


def test_several_lines_in_one_read_and_one_line_over_three():
    data = b"PING :x\r\n:n!u@h PRIVMSG #otr :\xc3"
    assert _lines([data, b"\xa9", b"!\r\n"]) == ["PING :x", ":n!u@h PRIVMSG #otr :\u00e9!"]
