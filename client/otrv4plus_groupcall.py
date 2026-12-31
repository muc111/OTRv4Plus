# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Group voice calls for the terminal client: the media side of
`android_bridge.group_call.GroupCalls` (docs/MLS_SECURITY_HARDENING.md §5, M5).

  * One SAM STYLE=DATAGRAM session per call, with a TRANSIENT destination
    and the same tunnel options as 1:1 voice (`otrv4plus_mediapath`). Its
    public destination is what we announce to the group -- inside an MLS
    message, so only group members learn it.
  * Inbound datagrams are forwarded by the router to a local UDP socket;
    each is handed to `GroupCalls.on_datagram`, which decrypts in Rust and
    drops anything not from a verified participant.
  * A rebuild (`reopen`, the watchdog's repair) keeps the session it
    replaces for KEEP_OLD_SECONDS, receiving on it and sending every
    datagram on it too, as the others send to both of our destinations for
    that long: a line that worked keeps working while the new destination is
    found. A datagram that came both ways is played once (`rx_dup`).
  * Audio: the SAME chain as a 1:1 call (rc.62; group calls had a bare
    one -- no jitter buffer, no loss repair, no levelling):
      - send: microphone compressor and gain, Opus at the 1:1 settings
        (`configure_encoder`), the 1:1 padding (every frame the same size);
        the padded frame carries our frame number (as `send_ts_ms`, a
        multiple of the frame length) so receivers can order it;
      - receive, per member: the 1:1 adaptive JitterBuffer (reorders, sizes
        itself to the path's measured jitter, sheds latency after a burst),
        their own Opus decoder, in-band FEC for one lost frame and packet
        loss concealment for longer gaps;
      - mix, then the 1:1 speech clarity, speaker compressor and gain, and
        the device (paced by it).

Nothing here touches a key. Keys, nonces and the replay window are in
`RustGroupVoice`.
"""
from __future__ import annotations

import otrv4plus_repo  # noqa: F401  (android_bridge importable from client/)
import array
import asyncio
import collections
import hashlib
import secrets
import socket
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, Optional

import otrv4plus_voice as _voice

#: A captured frame whose loudest sample is at or below this (about
#: -66 dBFS) carries nothing. A live microphone in a quiet room is well above
#: it; a muted one -- the laptop's mic key, the system mixer, Android's
#: microphone privacy toggle -- delivers zeros, which the call still encodes
#: and sends, so nothing else notices (owner, 2026-11-09: "mic was off on
#: laptop, had to test a second time").
MIC_SILENT_PEAK = 16
#: Seconds of nothing but such frames before the user is told.
MIC_SILENT_WARN = 5.0


def frame_peak(raw: bytes) -> int:
    """The largest absolute 16-bit sample in little-endian PCM [raw]."""
    samples = array.array("h")
    samples.frombytes(bytes(raw[: len(raw) // 2 * 2]))
    if samples.itemsize != 2:                                # pragma: no cover
        return 0
    if sys.byteorder == "big":                               # pragma: no cover
        samples.byteswap()
    if not samples:
        return 0
    return max(max(samples), -min(samples))
import otrv4plus_audio as _audio
import otrv4plus_mediapath as _mediapath
from android_bridge.group_call import KEEP_OLD_SECONDS, mix

__all__ = ["GroupCallMedia", "Playout", "frame_number"]

#: Senders whose decoders and buffers are kept (one per participant).
MAX_DECODERS = 8
#: A sender's frame number jumping BACK this far means their stream started
#: again (they hung up and rejoined): their buffer and decoder start afresh.
RESTART_FRAMES = 100
#: Concealment for a gap: at most this many synthesised frames (as 1:1).
MAX_CONCEAL = 3
#: Datagrams played that are remembered, to tell one that came both ways
#: (KEEP_OLD_SECONDS): about 15 s of four others' frames at 60 ms.
RECENT_PACKETS = 1024


def frame_number(send_ts_ms: int) -> int:
    """The sender's frame number. Ours send exactly n * FRAME_MS; a sender
    before rc.62 sent milliseconds since it started, which rounds to the same
    thing within a frame of capture jitter."""
    return int(round(int(send_ts_ms) / float(_voice.VOICE_FRAME_MS)))


class _Sender:
    """One member's receive side: their buffer and their decoder. The
    decoder is touched only by the playback thread (Opus state is not
    thread-safe); the buffer is locked internally."""

    __slots__ = ("jitter", "decoder", "pending", "highest")

    def __init__(self, decoder):
        self.jitter = _voice.JitterBuffer()
        self.decoder = decoder
        self.pending: Deque[bytes] = collections.deque()
        self.highest = -1


class Playout:
    """Per-sender jitter buffers and decoders, mixed one frame at a time."""

    def __init__(self, frame_bytes: int, make_decoder: Optional[Callable[[], Any]] = None):
        self.frame_bytes = frame_bytes
        self._make_decoder = make_decoder
        self._senders: Dict[str, _Sender] = {}
        self._lock = threading.Lock()
        self.stats = {"queued": 0, "late": 0, "fec": 0, "concealed": 0,
                      "decoded": 0, "restarts": 0, "dropped_senders": 0}

    def push(self, who: str, opus_frame: bytes, number: int,
             kind: int = 0) -> bool:
        """An Opus frame from `who` (network thread). False if refused.
        [kind] is the sender's speech/silence mark (FRAME_KIND_*), so a
        deep buffer shortens a pause rather than dropping a word."""
        with self._lock:
            st = self._senders.get(who)
            if st is not None and st.highest - number > RESTART_FRAMES:
                st = None                       # their stream restarted
                self.stats["restarts"] += 1
            if st is None:
                if who not in self._senders and len(self._senders) >= MAX_DECODERS:
                    self.stats["dropped_senders"] += 1
                    return False
                if self._make_decoder is None:
                    return False
                try:
                    st = _Sender(self._make_decoder())
                except Exception:
                    return False
                self._senders[who] = st
            st.highest = max(st.highest, number)
        ok = st.jitter.push(0, number, bytes(opus_frame), kind)
        self.stats["queued" if ok else "late"] += 1
        return ok

    def _decode(self, st: _Sender, opus_frame, fec: bool = False):
        try:
            if opus_frame is None:
                pcm = st.decoder.decode(None, _voice.VOICE_FRAME_SAMPLES)
            elif fec:
                pcm = st.decoder.decode(bytes(opus_frame), _voice.VOICE_FRAME_SAMPLES,
                                        decode_fec=True)
            else:
                pcm = st.decoder.decode(bytes(opus_frame), _voice.VOICE_FRAME_SAMPLES)
        except Exception:
            return None
        return bytes(pcm)

    def _refill(self, st: _Sender) -> None:
        """Next frame(s) for one sender, as the 1:1 playback worker does: a
        single lost frame is rebuilt from the next frame's FEC copy, a longer
        gap is concealed (bounded)."""
        item = st.jitter.pop()
        if item is None:
            return
        opus_frame, gap = item
        if gap == 1:
            pcm = self._decode(st, opus_frame, fec=True)
            if pcm is not None:
                st.pending.append(pcm)
                self.stats["fec"] += 1
                gap = 0
        for _ in range(min(gap, MAX_CONCEAL)):
            pcm = self._decode(st, None)
            if pcm is None:
                break
            st.pending.append(pcm)
            self.stats["concealed"] += 1
        pcm = self._decode(st, opus_frame)
        if pcm is not None:
            st.pending.append(pcm)
            self.stats["decoded"] += 1

    def next_frame(self) -> bytes:
        """One frame of the mix (playback thread). Silence when idle."""
        with self._lock:
            senders = list(self._senders.values())
        frames = []
        for st in senders:
            if not st.pending:
                self._refill(st)
            if st.pending:
                frames.append(st.pending.popleft())
        if not frames:
            return b"\x00" * self.frame_bytes
        return mix(frames)[: self.frame_bytes].ljust(self.frame_bytes, b"\x00")

    def forget(self, who: str) -> None:
        with self._lock:
            st = self._senders.pop(who, None)
        if st is not None:
            st.jitter.clear()

    def describe(self) -> Dict[str, Any]:
        """Jitter-buffer state per sender, summed (diagnostics)."""
        with self._lock:
            senders = list(self._senders.values())
        out = dict(self.stats)
        out["senders"] = len(senders)
        out["depth"] = sum(st.jitter.depth() for st in senders)
        out["gaps"] = sum(st.jitter.stats.get("gaps", 0) for st in senders)
        out["underrun"] = sum(st.jitter.stats.get("underrun", 0) for st in senders)
        return out


class GroupCallMedia:
    """The SAM datagram session and the audio for one group call."""

    def __init__(self, *, loop: asyncio.AbstractEventLoop, sam_host: str,
                 sam_port: int, printer: Callable[..., None] = print):
        self._loop = loop
        self._sam_host = sam_host
        self._sam_port = sam_port
        self._print = printer
        self._control = None
        self._session_id = ""
        self._dest = ""
        self._sock: Optional[socket.socket] = None
        self._transport = None
        self._calls = None
        self._running = False
        self._threads = []
        self._capture = None
        self._playback = None
        self._encoder = None
        self._playout = Playout(_voice.VOICE_FRAME_BYTES, self._new_decoder)
        #: Our frame number: sent in place of a timestamp so receivers can
        #: order our frames exactly (see `frame_number`).
        self._seq = 0
        # The 1:1 levelling, both ways (otrv4plus_audio): compression and
        # gain on the microphone before Opus; speech clarity, compression
        # and gain on the mix before the speaker.
        self._mic_comp = _audio.make_mic_compressor()
        self._mic_gain = _audio.make_mic_gain()
        #: "Mask my voice" (otrv4plus_audio.LiveMasker): after levelling,
        #: before Opus, so the real voice never leaves this device.
        self._masker = _audio.LiveMasker()
        self._speech = _voice.SpeechDetector()
        self._clarity = _audio.make_speech_clarity()
        self._speaker_comp = _audio.make_speaker_compressor()
        self._speaker_gain = _audio.make_speaker_gain()
        #: tx/rx: datagrams sent and accepted; rx_bad: received but refused
        #: (not a participant, failed authentication, replay); rx_dup: the
        #: same datagram again, come the other way after a rebuild; rx_kept,
        #: tx_kept: of those accepted, how many came in on the session a
        #: rebuild replaced, and datagrams sent on it (KEEP_OLD_SECONDS);
        #: decoded: Opus frames decoded; heard: frames played that had
        #: someone's audio in them; play_err/cap_err: the speaker or
        #: microphone failing. Read by the app's diagnostics to tell which
        #: leg of a call is silent.
        self.stats = {"tx": 0, "rx": 0, "rx_bad": 0, "rx_dup": 0, "rx_kept": 0,
                      "tx_kept": 0, "decoded": 0, "heard": 0,
                      "captured": 0, "play_err": 0, "cap_err": 0, "oversize": 0,
                      "reopened": 0}
        #: The session a rebuild replaced, (transport, control, session id),
        #: until KEEP_OLD_SECONDS after it; and the timer that closes it.
        self._kept: Optional[tuple] = None
        self._kept_timer = None
        #: Digests of the datagrams played, oldest first (RECENT_PACKETS).
        self._recent: "collections.OrderedDict[bytes, None]" = collections.OrderedDict()
        #: member -> monotonic time their last frame arrived (the watchdog's
        #: evidence that a leg of the call is alive; see GroupCallBridge).
        self._heard_at: Dict[str, float] = {}
        #: When the microphone last gave a frame with any sound in it
        #: (monotonic), 0 if never: see mic_silent_seconds.
        self._mic_live_at = 0.0

    def describe(self) -> Dict[str, Any]:
        """Counters and the audio devices, for diagnostics (no addresses)."""
        out = dict(self.stats)
        out["decoded"] = self._playout.stats.get("decoded", 0)
        try:
            for key, value in self._playout.describe().items():
                out["jb_" + key] = value
        except Exception:
            pass
        out["playback"] = getattr(self._playback, "name", "") or ""
        out["capture"] = getattr(self._capture, "name", "") or ""
        out["usage"] = getattr(self._playback, "usage", "")
        out["mic_silent_s"] = int(self.mic_silent_seconds())
        # Where a desktop microphone comes from, and whether the system had
        # it muted: a report of 154 s of silence (2026-12-12) could say
        # neither. No device names.
        try:
            mic = self._capture.diagnostics() if self._capture is not None else {}
        except Exception:
            mic = {}
        if isinstance(mic, dict) and mic.get("route"):
            yes_no = {True: "yes", False: "no"}
            out["mic_route"] = mic["route"]
            out["mic_muted"] = yes_no.get(mic.get("plain_muted"), "-")
            out["ec_muted"] = yes_no.get(mic.get("ec_muted"), "-")
        return out

    def mic_silent_seconds(self, now: Optional[float] = None) -> float:
        """How long the microphone has given only silence (MIC_SILENT_PEAK),
        counted from the start of capture when it never gave sound; 0 while
        not capturing."""
        if not self._running:
            return 0.0
        started = getattr(self, "_started", 0.0)
        since = self._mic_live_at or started
        if not since:
            return 0.0
        return max(0.0, (time.monotonic() if now is None else now) - since)

    @property
    def destination(self) -> str:
        return self._dest

    @property
    def audio_running(self) -> bool:
        """Whether the microphone and speaker are open (start_audio, until
        close)."""
        return self._running

    def last_heard(self, who: str) -> float:
        """When a frame from `who` last arrived (monotonic), 0 if never."""
        return self._heard_at.get(who, 0.0)

    # -- the I2P datagram session --------------------------------------------

    async def open(self) -> str:
        """Create the SAM datagram session. Returns our public destination."""
        made = await self._create()
        self._check_datagram_port(made)
        (self._sock, self._transport, self._control, self._session_id,
         self._dest) = made
        return self._dest

    def _check_datagram_port(self, made: tuple) -> None:
        """X2: every datagram names our SAM session; none goes to a datagram
        port another account on this computer holds. Checked once the session
        [made] exists and before its first datagram: Java I2P binds the port
        with its first datagram session, so before that nobody may hold it
        and another account could take it first. Once per session, not per
        datagram: the kernel's table is read from disk. A refused session is
        closed."""
        import otrv4plus_samguard as _samguard
        try:
            _samguard.check_datagram(self._sam_host, _voice.sam_udp_port())
        except _samguard.ForeignBridge:
            for thing in made[1:3]:              # its transport and control
                if thing is not None:
                    try:
                        thing.close()
                    except Exception:
                        pass
            raise

    async def reopen(self) -> str:
        """A NEW datagram session (new tunnels, new destination) in place of
        the current one -- we keep sending on the old one meanwhile. For a
        call where audio stopped arriving: our inbound tunnels, or the peer's
        cached route to them, are what a fresh destination replaces. The old
        one is kept KEEP_OLD_SECONDS once the new one is up (`_keep`).
        Returns the new destination, which the caller announces to the
        group."""
        made = await self._create()
        self._check_datagram_port(made)
        old = (self._transport, self._control, self._session_id)
        (self._sock, self._transport, self._control, self._session_id,
         self._dest) = made
        self.stats["reopened"] += 1
        self._keep(old)
        return self._dest

    def _keep(self, old: tuple) -> None:
        """On the loop. The session a rebuild replaced still receives, and
        every datagram goes out on it too (`send_datagram`), for
        KEEP_OLD_SECONDS: the others send to it as long (GroupCalls), and
        from some of them the new destination may take that long to reach
        (device test, 2026-12-16 evening). Then it is closed. One at a time:
        a session kept from an earlier rebuild is closed now."""
        self._drop_kept()
        if old[0] is None and old[1] is None:
            return
        self._kept = old
        self._kept_timer = self._loop.call_later(KEEP_OLD_SECONDS, self._drop_kept)

    def _drop_kept(self) -> None:
        kept, self._kept = self._kept, None
        timer, self._kept_timer = self._kept_timer, None
        if timer is not None:
            timer.cancel()
        if kept is None:
            return
        for thing in kept[:2]:
            if thing is not None:
                try:
                    thing.close()
                except Exception:
                    pass

    async def _create(self):
        # A path built before the call (otrv4plus_warmpath) skips the tunnel
        # build; a fresh destination like any other, for this call only.
        try:
            import otrv4plus_warmpath as _warmpath
            spare = _warmpath.WARM.take((self._sam_host, self._sam_port))
        except Exception:
            spare = None
        if spare is not None:
            media = self

            class _WarmProto(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    media._on_datagram(data, spare.session_id)

            transport, _ = await self._loop.create_datagram_endpoint(
                _WarmProto, sock=spare.sock)
            self.stats["warm"] = self.stats.get("warm", 0) + 1
            return spare.sock, transport, spare.control, spare.session_id, spare.dest
        host = _voice._HOST
        sam_open, read_line, parse = host["sam_open"], host["sam_read_line"], host["sam_parse"]
        if not all((sam_open, read_line, parse)):
            raise RuntimeError("SAM helpers not bound")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        port = sock.getsockname()[1]

        def create():
            ctrl = sam_open(self._sam_host, self._sam_port, _voice.SAM_HELLO_TIMEOUT)
            sid = "otrv4gcall_%s" % secrets.token_hex(6)
            ctrl.sendall(("SESSION CREATE STYLE=DATAGRAM ID=%s DESTINATION=TRANSIENT "
                          "SIGNATURE_TYPE=7 PORT=%d HOST=127.0.0.1 %s\n"
                          % (sid, port, _mediapath.tunnel_options())).encode("ascii"))
            fields = parse(read_line(ctrl, _voice.SAM_SESSION_TIMEOUT), "SESSION STATUS ")
            blob = fields.get("DESTINATION")
            if not blob:
                ctrl.close()
                raise RuntimeError("SESSION STATUS carried no DESTINATION")
            ctrl.settimeout(None)
            return ctrl, sid, blob

        try:
            control, session_id, blob = await self._loop.run_in_executor(None, create)
        except BaseException:
            sock.close()
            raise
        # Only the public half is ever announced.
        dest = _voice.i2p_public_destination(blob)
        media = self

        class _Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                media._on_datagram(data, session_id)

        transport, _ = await self._loop.create_datagram_endpoint(_Proto, sock=sock)
        return sock, transport, control, session_id, dest

    def send_datagram(self, dest: str, packet: bytes) -> None:
        if self._transport is None:
            return
        sam = (self._sam_host, _voice.sam_udp_port())
        header = _voice.build_datagram_send_header(self._session_id, dest)
        self._transport.sendto(header + packet, sam)
        self.stats["tx"] += 1
        kept = self._kept
        if kept is not None and kept[0] is not None:
            # The same datagram on the session a rebuild replaced
            # (KEEP_OLD_SECONDS): sealed once, so no nonce is used twice.
            header = _voice.build_datagram_send_header(kept[2], dest)
            kept[0].sendto(header + packet, sam)
            self.stats["tx_kept"] += 1

    def _on_datagram(self, data: bytes, session_id: Optional[str] = None) -> None:
        """A datagram that reached the session [session_id] (None: the one
        we send on)."""
        _source, payload = _voice.split_datagram_receive(data)
        if not payload or self._calls is None:
            return
        # A copy of one already played, come the other way after a rebuild
        # (KEEP_OLD_SECONDS): counted, not refused as bad. Only datagrams
        # that were played are remembered, so a copy of one refused (keys
        # not yet there) still gets its chance; the replay window in Rust
        # stays the check.
        digest = hashlib.blake2b(payload, digest_size=8).digest()
        if digest in self._recent:
            self.stats["rx_dup"] += 1
            return
        if self._calls.on_datagram(payload):
            self.stats["rx"] += 1
            if session_id is not None and session_id != self._session_id:
                self.stats["rx_kept"] += 1
            self._recent[digest] = None
            if len(self._recent) > RECENT_PACKETS:
                self._recent.popitem(last=False)
        else:
            self.stats["rx_bad"] += 1

    # -- audio ------------------------------------------------------------------

    def start_audio(self, calls) -> None:
        """Open microphone and speaker and start moving frames."""
        self._calls = calls
        if not _voice._HOST["load_opus"]():
            raise RuntimeError("opuslib unavailable")
        opus = _voice._HOST["opus"]
        self._opus = opus
        self._encoder = opus.Encoder(_voice.VOICE_SAMPLE_RATE, _voice.VOICE_CHANNELS,
                                     opus.APPLICATION_VOIP)
        # The 1:1 settings: constant 24 kbit/s (frame sizes no longer follow
        # speech), voice tuning, the band the sample rate carries. It used to
        # be left at libopus defaults (variable rate).
        _voice.configure_encoder(self._encoder, opus)
        self._capture, notes = _audio.open_capture()
        for n in notes:
            self._print("[group call] %s" % n)
        self._playback, notes = _audio.open_playback(preferred=self._capture.name)
        for n in notes:
            self._print("[group call] %s" % n)
        self._running = True
        self._started = time.monotonic()
        for target in (self._capture_loop, self._playback_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def _new_decoder(self):
        opus = getattr(self, "_opus", None) or _voice._HOST["opus"]
        return opus.Decoder(_voice.VOICE_SAMPLE_RATE, _voice.VOICE_CHANNELS)

    def on_audio(self, room: str, who: str, frame: bytes) -> None:
        """A decrypted frame from `who` (called by GroupCalls, network
        thread): into their jitter buffer. Decoded on the playback thread."""
        try:
            opus_frame, ts = _voice.unpad_frame(frame)
            kind = _voice.frame_kind(frame)
        except Exception:
            return
        if not opus_frame:
            return
        self._heard_at[who] = time.monotonic()
        self._playout.push(who, opus_frame, frame_number(ts), kind)

    def _capture_loop(self) -> None:
        while self._running:
            try:
                raw = self._capture.read_frame(200)
            except Exception:
                self.stats["cap_err"] += 1
                break
            if not raw or self._calls is None:
                continue
            self.stats["captured"] += 1
            try:
                if frame_peak(raw) > MIC_SILENT_PEAK:
                    self._mic_live_at = time.monotonic()
            except Exception:
                self._mic_live_at = time.monotonic()      # unknown: never warn
            # Levelled before Opus, as in a 1:1 call: the encoder spends its
            # bits on what it is given, so a quiet microphone amplified at
            # the far end amplifies the coding noise with it.
            try:
                pcm = self._mic_gain.process(self._mic_comp.process(raw))
            except Exception:
                pcm = raw
            pcm = self._masker.process(pcm)
            try:
                kind = self._speech.kind(pcm)
            except Exception:
                kind = 0
            try:
                encoded = self._encoder.encode(bytes(pcm), _voice.VOICE_FRAME_SAMPLES)
            except Exception:
                continue
            seq, self._seq = self._seq, self._seq + 1
            padded = _voice.pad_opus(encoded, seq * _voice.VOICE_FRAME_MS, kind)
            if padded is None:
                self.stats["oversize"] = self.stats.get("oversize", 0) + 1
                continue
            try:
                self._loop.call_soon_threadsafe(self._calls.send_audio, padded)
            except RuntimeError:
                break

    def _playback_loop(self) -> None:
        silence = b"\x00" * _voice.VOICE_FRAME_BYTES
        while self._running:
            frame = self._playout.next_frame()
            if frame != silence:
                self.stats["heard"] += 1
                try:
                    frame = bytes(self._speaker_gain.process(
                        self._speaker_comp.process(self._clarity.process(frame))))
                except Exception:
                    pass
            try:
                self._playback.write_frame(frame)
            except Exception:
                self.stats["play_err"] += 1
                break

    # -- the end ------------------------------------------------------------------

    def close(self) -> None:
        self._running = False
        for stream in (self._capture, self._playback):
            if stream is not None:
                try:
                    stream.stop()
                except Exception:
                    pass
        # The audio threads end before anything they use is torn down (the
        # streams themselves are safe to stop under them -- see
        # AAudioStreamBase._io_call). Not from one of those threads.
        current = threading.current_thread()
        for t in self._threads:
            if t is not current and t.is_alive():
                t.join(timeout=2.0)
        self._threads = []
        self._drop_kept()
        if self._transport is not None:
            self._transport.close()
            self._transport = None
        if self._control is not None:
            try:
                self._control.close()
            except Exception:
                pass
            self._control = None
        for who in list(getattr(self._playout, "_senders", {})):
            self._playout.forget(who)
        self._calls = None
