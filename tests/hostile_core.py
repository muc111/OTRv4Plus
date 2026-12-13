# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Hostile input for every entry point of otrv4_core a peer's bytes reach.

The core is built with `panic = "abort"`: a panic on peer input ends the
whole app, which is how a memory-safe crash bug becomes a remote kill switch.
This throws mutated real messages and junk at the handshake (DAKE1-3, v3),
the ratchet, file transfer, SMP, signature and KEM checks, call media, group
chat, the Opus decoder and the `.otrv` container, and reports any panic (pyo3's PanicException, or the
process dying of a signal, which the caller sees). An ordinary exception --
ValueError and the like -- is the right answer to bad input and is only
counted.

Run as a script: `python hostile_core.py TARGET SECONDS SEED`. Exit 0 when
nothing panicked, 1 with the findings printed otherwise.
tests/test_core_hostile_input.py runs every target briefly in CI; run it for
longer by hand after changing a parser (audit 2026-11-29 ran ~160M calls).
"""
import os
import random
import secrets
import sys
import tempfile
import time

import otrv4_core as C

HERE = os.path.dirname(os.path.abspath(__file__))

#: Boundary values for counters and lengths.
EDGES = [0, 1, 2, 255, 256, 65535, 65536, 2**31 - 1, 2**31, 2**32 - 1, 2**32,
         2**63 - 1, 2**63, 2**64 - 1, -1, -2**31]
U32_EDGES = [x for x in EDGES if 0 <= x < 2**32]

#: Lengths around the sizes the protocol uses (X448 56, Ed448 57/114,
#: ML-KEM 1568, ML-DSA 2592/4627/4896, ...).
LENGTHS = [0, 1, 2, 3, 4, 7, 8, 11, 12, 15, 16, 31, 32, 33, 55, 56, 57, 63, 64, 65,
           113, 114, 127, 128, 255, 256, 1568, 1569, 2592, 4627, 4896]


class Hostile:
    def __init__(self, seed):
        self.rnd = random.Random(seed)
        self.calls = self.rejected = 0
        self.findings = []

    def junk(self, n=None):
        r = self.rnd
        if n is None:
            n = r.choice(LENGTHS + [r.randrange(4096), r.randrange(70000)])
        k = r.random()
        if k < 0.15:
            return b"\x00" * n
        if k < 0.25:
            return b"\xff" * n
        return r.randbytes(n)

    def mutate(self, data):
        r, b = self.rnd, bytearray(data)
        for _ in range(r.choice([1, 1, 2, 4, 16])):
            op = r.random()
            if op < 0.35 and b:
                i = r.randrange(len(b)); b[i] ^= 1 << r.randrange(8)
            elif op < 0.5 and b:
                del b[r.randrange(len(b)):]
            elif op < 0.6:
                b += self.junk(r.choice([1, 4, 16, 100]))
            elif op < 0.75 and len(b) >= 4:
                i = r.randrange(len(b) - 3)
                b[i:i + 4] = r.choice([b"\xff\xff\xff\xff", b"\x00\x00\x00\x00",
                                       b"\x7f\xff\xff\xff", b"\x80\x00\x00\x00"])
            elif b:
                i = r.randrange(len(b)); b[i] = r.choice([0, 0xff, 0x7f, 0x80])
        return bytes(b)

    def either(self, valid, p=0.6):
        """A mutation of `valid` with probability `p`, else junk."""
        return self.mutate(valid) if (valid and self.rnd.random() < p) else self.junk()

    def call(self, label, fn, *args, **kwargs):
        self.calls += 1
        try:
            return fn(*args, **kwargs)
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException as e:            # noqa: BLE001 -- pyo3's PanicException
            if type(e).__name__ == "PanicException" or isinstance(e, (SystemError, MemoryError)):
                self.findings.append((label, type(e).__name__, str(e)[:300]))
            else:
                self.rejected += 1
            return None


def _b(x):
    return bytes(x) if isinstance(x, (bytes, bytearray, list)) else x


def _engine():
    """The client engine, for real handshake messages to mutate (the core
    has no profile builder of its own)."""
    client = os.path.join(os.path.dirname(HERE), "client")
    if client not in sys.path:
        sys.path.insert(0, client)
    import otrv4plus
    return otrv4plus


def dake(h, until):
    """Protocol v3's handshake (rc.214): DAKE1 to a responder, DAKE2 to an
    initiator that sent DAKE1, DAKE3 to a responder that sent DAKE2 -- each
    a mutation of a genuine message, or junk. A failed message leaves the
    state where it was, so one pair takes many."""
    E = _engine()

    def adapter(initiator):
        return E.RustDAKEAdapter(client_profile=E.ClientProfile(),
                                 explicit_initiator=initiator, logger=E.NullLogger())

    def raw(msg):
        return bytes(E._safe_b64decode(msg[7:].strip()))

    while time.time() < until:
        E._dake1_rate_limiter.reset("alice")
        a, b = adapter(True), adapter(False)
        d1 = a.generate_dake1()
        if not b.process_dake1(d1, peer_key="alice"):
            continue
        d2 = b.generate_dake2()
        waiting = adapter(True)                  # a second initiator, still in SENT_DAKE1
        waiting.generate_dake1()
        if not a.process_dake2(d2):
            continue
        d1, d2, d3 = raw(d1), raw(d2), raw(a.generate_dake3())
        fresh = adapter(False)._rust

        def dake3(m):
            b._rust.process_dake3(m)
            return True                           # verified: b is established

        for _ in range(40):
            h.call("process_dake1", fresh.process_dake1, h.either(d1, 0.8))
            h.call("process_dake2", waiting._rust.process_dake2_output, h.either(d2, 0.8), None)
            m3 = h.either(d3, 0.8)
            if h.call("process_dake3", dake3, m3):
                if m3 != d3:                      # a "mutation" can leave the bytes as they were
                    h.findings.append(("process_dake3", "accepted",
                                       "a DAKE3 other than the genuine one verified"))
                break                             # established: a new pair
            h.call("py_ring_verify", C.py_ring_verify, h.junk(57), h.junk(57), h.junk(), h.junk())


def ratchet(h, until):
    def pair():
        rk, s, r, br = (secrets.token_bytes(32) for _ in range(4))
        return (C.RustDoubleRatchet(rk, s, r, br, secrets.token_bytes(56), True),
                C.RustDoubleRatchet(rk, s, r, br, secrets.token_bytes(56), False))
    a, bob = pair()
    msgs = [a.encrypt(h.junk(h.rnd.randrange(300))) for _ in range(5)]
    while time.time() < until:
        m = h.rnd.choice(msgs)
        hdr, ct, n, tg = _b(m["header"]), _b(m["ciphertext"]), _b(m["nonce"]), _b(m["tag"])
        k = h.rnd.random()
        if k < 0.3:
            hdr = h.mutate(hdr)
        elif k < 0.4:
            hdr = (hdr[:56] + h.rnd.choice(U32_EDGES).to_bytes(4, "big")
                   + h.rnd.choice(U32_EDGES).to_bytes(4, "big"))
        elif k < 0.55:
            ct = h.mutate(ct)
        elif k < 0.75:
            n, tg = h.junk(), h.junk()
        else:
            hdr, ct, n, tg = h.junk(), h.junk(), h.junk(), h.junk()
        kem = {"kem_ek": h.junk(), "kem_ct": h.junk()} if h.rnd.random() < 0.2 else {}
        h.call("decrypt_same_dh", bob.decrypt_same_dh, hdr, ct, n, tg, **kem)
        if h.rnd.random() < 0.3:
            h.call("decrypt_new_dh", bob.decrypt_new_dh, hdr, ct, n, tg, h.junk(), h.junk(), **kem)
        if h.rnd.random() < 0.1:
            h.call("is_new_dh", bob.is_new_dh, h.junk())
            h.call("brace_encapsulate", bob.brace_encapsulate, h.junk())
            h.call("send_ratchet", bob.send_ratchet, h.junk(), h.junk())
            h.call("MessageMacKey.from_revealed", C.MessageMacKey.from_revealed, h.junk())


def files(h, until):
    sys.path[:0] = [HERE, os.path.join(os.path.dirname(HERE), "client")]
    from test_file_transfer_crypto import _fresh_ratchets
    keep = _fresh_ratchets()                 # the managers own the sessions
    a, bob = keep[0], keep[1]
    while time.time() < until:
        tid = _b(C.file_transfer_new_id())
        sender = a.file_sender(tid)
        envelope = _b(sender.envelope)
        chunks = [_b(sender.seal_chunk(h.junk(h.rnd.choice([0, 1, 100, 4096])), k == 2))
                  for k in range(3)]
        rcv = h.call("file_receiver", bob.file_receiver,
                     tid if h.rnd.random() < 0.7 else h.junk(), h.either(envelope, 0.5))
        if rcv is not None:
            for _ in range(20):
                h.call("open_chunk", rcv.open_chunk, h.either(h.rnd.choice(chunks)),
                       h.rnd.random() < 0.2)


def smp(h, until):
    while time.time() < until:
        sid, fa, fb = secrets.token_bytes(32), secrets.token_bytes(56), secrets.token_bytes(56)

        def parties():
            x, y = C.RustSMP(True), C.RustSMP(False)
            x.set_secret(b"a passphrase", sid, fa, fb)
            y.set_secret(b"a passphrase", sid, fb, fa)
            return x, y
        a, b = parties()
        m1 = _b(a.generate_smp1(None))
        h.call("smp1", parties()[1].process_smp1_generate_smp2, h.either(m1))
        m2 = _b(b.process_smp1_generate_smp2(m1))
        m3 = h.call("smp2", a.process_smp2_generate_smp3, h.either(m2, 0.7))
        if m3 is not None:
            m4 = h.call("smp3", b.process_smp3_generate_smp4, h.either(_b(m3), 0.7))
            if m4 is not None:
                h.call("smp4", a.process_smp4, h.either(_b(m4), 0.7))
        cold = C.RustSMP(h.rnd.random() < 0.5)
        h.call("hold_smp1", cold.hold_smp1, h.junk())
        h.call("smp4-cold", cold.process_smp4, h.junk())


def verify(h, until):
    pub, priv = (_b(x) for x in C.mldsa87_keygen())
    sig = _b(C.mldsa87_sign(priv, b"m"))
    while time.time() < until:
        h.call("mldsa87_verify", C.mldsa87_verify, h.either(pub, .5), h.junk(), h.either(sig, .5))
        h.call("verify_ed448_sig", C.verify_ed448_sig, h.junk(), h.junk(), h.junk())
        h.call("py_ring_verify", C.py_ring_verify, h.junk(), h.junk(), h.junk(), h.junk())
        h.call("mlkem1024_encaps", C.mlkem1024_encaps, h.junk())
        h.call("mlkem1024_decaps", C.mlkem1024_decaps, h.junk(), h.junk())
        h.call("aes256gcm_decrypt", C.aes256gcm_decrypt, h.junk(), h.junk(), h.junk(), h.junk())


def voice(h, until):
    root, call_id = secrets.token_bytes(64), secrets.token_bytes(16)
    while time.time() < until:
        sender = C.RustVoiceCipher(root, call_id, 0, True)
        cipher = C.RustVoiceCipher(root, call_id, 0, False)
        # seal() gives (counter, sealed frame)
        frames = [tuple(reversed(sender.seal(h.junk(h.rnd.choice([0, 20, 160, 1275])), b"aad")))
                  for _ in range(4)]
        for _ in range(50):
            frame, counter = h.rnd.choice(frames)
            h.call("voice.open", cipher.open, h.either(frame), h.either(b"aad", .5),
                   h.rnd.choice([counter] * 4 + EDGES + [h.rnd.randrange(2**32)]))
        h.call("RustVoiceCipher()", C.RustVoiceCipher, h.junk(), h.junk(),
               h.rnd.choice(EDGES), h.rnd.random() < .5)


def mls(h, until):
    gid = b"g1"
    alice, bob = C.RustMlsClient(b"alice@x.i2p"), C.RustMlsClient(b"bob@x.i2p")
    alice.create_group(gid)
    kp = _b(bob.key_package())
    commit = _b(alice.add_members(gid, [kp]))
    welcome = _b(alice.process(gid, commit)["welcome"])
    bob.join(welcome)
    msgs = [commit, _b(alice.encrypt(gid, b"hello")), _b(alice.encrypt(gid, b"x" * 500))]
    while time.time() < until:
        h.call("join", C.RustMlsClient(b"carol@x.i2p").join, h.either(welcome))
        h.call("process", bob.process, gid if h.rnd.random() < .7 else h.junk(),
               h.either(h.rnd.choice(msgs)))
        h.call("add_members", alice.add_members, gid, [h.either(kp)])
        h.call("open_sealed", C.RustMlsClient.open_sealed, h.junk(32), b"a@x", h.junk())


def opus(h, until):
    if not hasattr(C, "OpusDecoder"):          # only the APK's build has it
        return
    while time.time() < until:
        d = C.OpusDecoder(h.rnd.choice([8000, 16000, 48000]), h.rnd.choice([1, 2]))
        for _ in range(200):
            h.call("opus.decode", d.decode,
                   h.junk(h.rnd.choice([0, 1, 2, 3, 10, 100, 1275, 1276, 4000, 70000])),
                   h.rnd.choice([0, 1, 120, 480, 960, 2880, 5760, 5761, 100000, 2**31 - 1]),
                   h.rnd.random() < .2)


def container(h, until):
    d = tempfile.mkdtemp()
    src, dst, plain = (os.path.join(d, n) for n in ("in.otrv", "out", "plain"))
    with open(plain, "wb") as f:
        f.write(os.urandom(5000))
    C.otrv_export_file(b"pw-long-enough", plain, src)
    with open(src, "rb") as f:
        good = f.read()
    while time.time() < until:
        with open(src, "wb") as f:
            f.write(h.either(good, .7))
        h.call("otrv_info", C.otrv_info, src)
        if h.rnd.random() < 0.05:           # Argon2 makes an import slow
            h.call("otrv_import_file", C.otrv_import_file, b"pw-long-enough", src, dst)


TARGETS = {f.__name__: f for f in (dake, ratchet, files, smp, verify, voice, mls, opus,
                                   container)}


def main(target, seconds, seed):
    h = Hostile(seed)
    TARGETS[target](h, time.time() + seconds)
    print("%s: %d calls, %d rejected, %d panics" % (target, h.calls, h.rejected, len(h.findings)))
    for f in dict.fromkeys(h.findings):
        print("PANIC", *f)
    return 1 if h.findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], float(sys.argv[2]), int(sys.argv[3])))
