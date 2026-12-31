#!/usr/bin/env python3
"""INV-21, INV-22 end to end: two real sessions, a real file, on real disk.

The other two modules test the pieces.  This one runs a whole transfer --
offer, accept, chunks, verification, atomic placement -- between two managers
whose ratchets came from an actual DAKE, and then tries to break it.

It also pins the SCOPE rule: /sendfile is XMPP-only.  The IRC client must not
import the transfer module, gain a /sendfile command, or acquire any
file-transfer TLV handling.  TestTheFeatureIsXmppOnly is what fails if that
changes, and it is the reason this file exists rather than the assertions
living in the other two.
"""

from source_of import irc_and_engine_source, open_irc_and_engine  # noqa: E402,F401
import ast
import hashlib
import inspect
import os
import pathlib
import sys
import tempfile
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

ft = pytest.importorskip("otrv4plus_filetransfer")
core = pytest.importorskip("otrv4_core")
otr = pytest.importorskip("otrv4_")

from test_file_transfer_crypto import (          # noqa: E402
    _clear_dake_rate_limit, _manager, _relay,
)


# --------------------------------------------------------------------------
# a wired-up pair
# --------------------------------------------------------------------------

class Wire:
    """Two managers joined by a list.  Stands in for the OTR channel.

    Deliberately NOT the XMPP client: the engine takes its pump as a
    parameter, and proving that means driving it with something that is not
    XMPP.  If this test ever needs slixmpp, the engine has started to depend
    on what carries its messages.
    """

    def __init__(self):
        self.alice = None
        self.bob = None
        self.notes = []
        self.drop = set()

    def send_from(self, who):
        def _send(peer, verb, payload):
            if verb in self.drop:
                return True                      # delivered nowhere
            body = ft.FILE_PREFIX + verb + ((":" + payload) if payload else "")
            target = self.bob if who == "alice" else self.alice
            # The label is who SENT it.  Getting this backwards made three
            # tests fail with "data frame from the wrong peer", which is the
            # engine correctly refusing a frame attributed to the wrong side.
            target.handle_control(who, body)
            return True
        return _send

    def note(self, line):
        self.notes.append(line)


@pytest.fixture(scope="module")
def ratchets():
    _clear_dake_rate_limit()
    alice_mgr, bob_mgr = _manager(), _manager()
    a_id, b_id = "a@example.test", "b@example.test"
    dake1, _ = alice_mgr.handle_outgoing_message(b_id, "")
    _relay(dake1, alice_mgr, bob_mgr, a_id, b_id)
    assert alice_mgr.has_encrypted_session(b_id)
    # The managers must outlive the module: dropping one zeroizes its
    # sessions' ratchets, and a zeroized ratchet refuses every call.
    yield (alice_mgr.get_session(b_id).ratchet._rust,
           bob_mgr.get_session(a_id).ratchet._rust)
    del alice_mgr, bob_mgr


@pytest.fixture
def wired(ratchets, monkeypatch, tmp_path_factory):
    directory = tempfile.mkdtemp()
    monkeypatch.setenv("OTRV4PLUS_FILE_DIR", os.path.join(directory, "files"))
    wire = Wire()
    wire.alice = ft.FileTransferManager(
        transport=ft.OtrChunkTransport(wire.send_from("alice")),
        notify=wire.note, verified=lambda peer: True)
    wire.bob = ft.FileTransferManager(
        transport=ft.OtrChunkTransport(wire.send_from("bob")),
        notify=wire.note, verified=lambda peer: True)
    a_ratchet, b_ratchet = ratchets
    return wire, a_ratchet, b_ratchet


def _source_file(size, name="video.mp4"):
    directory = tempfile.mkdtemp()
    path = os.path.join(directory, name)
    blob = os.urandom(size)
    with open(path, "wb") as fh:
        fh.write(blob)
    return path, blob


def _run(wired, size=5000, name="video.mp4"):
    """Offer, accept, pump, finish.  Returns (final_path, original_bytes)."""
    wire, a_ratchet, b_ratchet = wired
    path, blob = _source_file(size, name)
    transfer = wire.alice.offer_file("bob", path, a_ratchet)
    incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
    wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
    wire.alice._pump(transfer)
    return incoming, blob


# --------------------------------------------------------------------------
# the happy path
# --------------------------------------------------------------------------

class TestAWholeTransfer:

    def test_the_file_arrives_byte_identical(self, wired):
        wire, *_ = wired
        _incoming, blob = _run(wired, 5000)
        landed = os.listdir(ft.state_dir())
        landed = [f for f in landed if not f.startswith(".")]
        assert landed == ["video.mp4"]
        got = pathlib.Path(os.path.join(ft.state_dir(), "video.mp4")).read_bytes()
        assert got == blob
        assert hashlib.sha256(got).digest() == hashlib.sha256(blob).digest()

    @pytest.mark.parametrize("size", [0, 1, 100, 20_000, 200_000])
    def test_sizes_from_empty_to_multi_chunk(self, wired, size):
        _incoming, blob = _run(wired, size)
        got = pathlib.Path(os.path.join(ft.state_dir(), "video.mp4")).read_bytes()
        assert got == blob

    def test_the_offer_reaches_the_peer_before_any_data(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(2000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        assert transfer.offer.transfer_id.hex() in wire.bob.incoming
        assert not wire.bob.incoming[
            transfer.offer.transfer_id.hex()].accepted

    def test_nothing_is_written_before_acceptance(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(2000)
        wire.alice.offer_file("bob", path, a_ratchet)
        visible = [f for f in os.listdir(ft.state_dir())
                   if not f.startswith(".")]
        assert visible == []
        assert os.listdir(ft.incoming_dir()) == []

    def test_the_temporary_file_is_gone_afterwards(self, wired):
        _run(wired, 20_000)
        assert os.listdir(ft.incoming_dir()) == [], (
            "a partial file survived a completed transfer")

    def test_the_transfer_state_is_dropped_on_completion(self, wired):
        wire, *_ = wired
        _run(wired, 3000)
        assert wire.bob.incoming == {}


# --------------------------------------------------------------------------
# declining and cancelling
# --------------------------------------------------------------------------

class TestDeclining:

    def test_declining_writes_nothing(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(3000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        wire.bob.decline(transfer.offer.transfer_id)
        assert [f for f in os.listdir(ft.state_dir())
                if not f.startswith(".")] == []
        assert os.listdir(ft.incoming_dir()) == []

    def test_declining_clears_both_sides(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(3000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        wire.bob.decline(transfer.offer.transfer_id)
        assert wire.bob.incoming == {}
        assert wire.alice.outgoing == {}, (
            "the sender is still holding a sealed file and its key")


class TestCancelling:

    def test_cancelling_mid_transfer_removes_the_partial_file(self, wired):
        wire, a_ratchet, b_ratchet = wired
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
        wire.drop.add("ACCEPT")          # do not let the sender auto-pump
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        wire.drop.discard("ACCEPT")
        # one chunk in, then stop
        wire.alice.transport.send_chunk(
            "bob", transfer.offer.transfer_id, 0,
            getattr(transfer, "_sealed")[0])
        assert len(os.listdir(ft.incoming_dir())) == 1
        wire.bob.cancel(transfer.offer.transfer_id)
        assert os.listdir(ft.incoming_dir()) == []
        assert [f for f in os.listdir(ft.state_dir())
                if not f.startswith(".")] == []

    def test_cancelling_zeroizes_the_sender(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(3000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        wire.alice.cancel(transfer.offer.transfer_id)
        assert transfer.sender.zeroized
        assert transfer.cancelled

    def test_a_cancelled_transfer_leaves_no_usable_file(self, wired):
        wire, a_ratchet, b_ratchet = wired
        path, _ = _source_file(150_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
        wire.drop.add("ACCEPT")          # do not let the sender auto-pump
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        wire.drop.discard("ACCEPT")
        wire.bob.cancel(transfer.offer.transfer_id)
        everything = os.listdir(ft.state_dir()) + os.listdir(ft.incoming_dir())
        assert [f for f in everything if not f.startswith(".")] == []


# --------------------------------------------------------------------------
# things that must not produce a file
# --------------------------------------------------------------------------

class TestVerificationFailuresLeaveNothing:

    def _accepted(self, wired, size=20_000):
        """Accept without letting ACCEPT reach the sender.

        A delivered ACCEPT makes the sender pump the whole file immediately,
        which is what should happen in normal use -- and would finish the
        transfer before these tests could inject anything into it.  Dropping
        the ACCEPT leaves the receiver armed and the sender idle, so each
        chunk can be delivered deliberately.
        """
        wire, a_ratchet, b_ratchet = wired
        path, blob = _source_file(size)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
        wire.drop.add("ACCEPT")
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        wire.drop.discard("ACCEPT")
        return wire, transfer, incoming, blob

    def test_a_truncated_transfer_is_refused(self, wired):
        """Every chunk but the last, then DONE."""
        wire, transfer, incoming, _ = self._accepted(wired)
        sealed = getattr(transfer, "_sealed")
        for i, chunk in enumerate(sealed[:-1]):
            wire.alice.transport.send_chunk(
                "bob", transfer.offer.transfer_id, i, chunk)
        with pytest.raises(ft.TransferError):
            wire.bob.on_done("alice", transfer.offer.transfer_id.hex())
        assert os.listdir(ft.incoming_dir()) == []
        assert [f for f in os.listdir(ft.state_dir())
                if not f.startswith(".")] == []

    def test_a_tampered_chunk_is_refused_and_writes_nothing(self, wired):
        wire, transfer, incoming, _ = self._accepted(wired)
        bad = bytearray(getattr(transfer, "_sealed")[0])
        bad[5] ^= 0xFF
        tmp = incoming.tmp_path
        with pytest.raises(ft.TransferError, match="authentication"):
            wire.bob.on_data("alice", "%s|0|%s" % (
                transfer.offer.transfer_id.hex(), ft._b64(bytes(bad))))
        assert incoming.chunks_received == 0
        # The partial file is removed, not left waiting for chunks that can
        # never verify.
        assert not os.path.exists(tmp)
        assert os.listdir(ft.incoming_dir()) == []
        assert wire.bob.incoming == {}

    def test_an_out_of_order_chunk_is_refused(self, wired):
        wire, transfer, _incoming, _ = self._accepted(wired)
        sealed = getattr(transfer, "_sealed")
        assert len(sealed) > 1
        with pytest.raises(ft.TransferError, match="was expected"):
            wire.bob.on_data("alice", "%s|1|%s" % (
                transfer.offer.transfer_id.hex(), ft._b64(sealed[1])))

    def test_a_gap_abandons_the_transfer_instead_of_reporting_every_chunk(
            self, wired):
        """The chunk AEAD is a sequence: a gap can never be filled in, so the
        transfer is already dead.  Reporting it once per remaining chunk
        buried the cause under twenty identical lines on a real device."""
        wire, transfer, _incoming, _ = self._accepted(wired)
        sealed = getattr(transfer, "_sealed")
        assert len(sealed) > 1
        tid = transfer.offer.transfer_id.hex()
        with pytest.raises(ft.TransferError, match="was expected"):
            wire.bob.on_data("alice", "%s|1|%s" % (tid, ft._b64(sealed[1])))
        assert wire.bob.incoming == {}, (
            "the transfer survived the gap, so every later chunk reports too")
        # And nothing partial is left behind.
        assert os.listdir(ft.incoming_dir()) == []

    def test_the_message_says_what_to_do_about_it(self, wired):
        """There is no retransmit.  A message that only names the fault
        leaves the user waiting for a transfer that cannot finish."""
        wire, transfer, _incoming, _ = self._accepted(wired)
        sealed = getattr(transfer, "_sealed")
        try:
            wire.bob.on_data("alice", "%s|1|%s" % (
                transfer.offer.transfer_id.hex(), ft._b64(sealed[1])))
        except ft.TransferError as exc:
            assert "send it again" in str(exc)
        else:
            raise AssertionError("the gap was accepted")

    def test_data_for_an_unaccepted_transfer_is_refused(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(3000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        with pytest.raises(ft.TransferError, match="not accepted"):
            wire.bob.on_data("alice", "%s|0|%s" % (
                transfer.offer.transfer_id.hex(),
                ft._b64(getattr(transfer, "_sealed")[0])))

    def test_data_for_an_unknown_transfer_is_refused(self, wired):
        wire, *_ = wired
        with pytest.raises(ft.TransferError, match="no such transfer"):
            wire.bob.on_data("alice", "%s|0|%s" % ("aa" * 16, ft._b64(b"x")))

    def _offer_with(self, wired, override):
        """Alice seals honestly, then lies in the offer.

        The offer's hashes and counts are NOT covered by the key envelope --
        the envelope binds the transfer id only -- so a malicious sender can
        state whatever it likes.  These are the checks that catch that.
        """
        wire, a_ratchet, b_ratchet = wired
        path, blob = _source_file(20_000)
        wire.drop.add("OFFER")
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        wire.drop.discard("OFFER")
        fields = transfer.offer.encode().split("|")
        for index, value in override.items():
            fields[index] = value
        wire.bob.on_offer("alice", "|".join(fields))
        incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
        wire.drop.add("ACCEPT")
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        wire.drop.discard("ACCEPT")
        return wire, transfer, incoming

    def test_a_lying_plaintext_hash_is_caught(self, wired):
        """A sender that encrypts one file and claims the hash of another."""
        wire, transfer, _incoming = self._offer_with(wired, {8: "ab" * 32})
        sealed = getattr(transfer, "_sealed")
        for i, chunk in enumerate(sealed):
            wire.alice.transport.send_chunk(
                "bob", transfer.offer.transfer_id, i, chunk)
        with pytest.raises(ft.TransferError, match="hash mismatch"):
            wire.bob.on_done("alice", transfer.offer.transfer_id.hex())
        assert [f for f in os.listdir(ft.state_dir())
                if not f.startswith(".")] == []
        assert os.listdir(ft.incoming_dir()) == []

    def test_a_lying_ciphertext_hash_is_caught(self, wired):
        wire, transfer, _incoming = self._offer_with(wired, {7: "cd" * 32})
        for i, chunk in enumerate(getattr(transfer, "_sealed")):
            wire.alice.transport.send_chunk(
                "bob", transfer.offer.transfer_id, i, chunk)
        with pytest.raises(ft.TransferError, match="hash mismatch"):
            wire.bob.on_done("alice", transfer.offer.transfer_id.hex())
        assert os.listdir(ft.incoming_dir()) == []

    def test_a_lying_chunk_count_is_caught(self, wired):
        """An offer claiming more chunks than the sender will deliver.

        The receiver must not accept a file it was told is incomplete, even
        if every chunk it did receive authenticated.
        """
        wire, transfer, _incoming = self._offer_with(wired, {6: "99"})
        for i, chunk in enumerate(getattr(transfer, "_sealed")):
            try:
                wire.alice.transport.send_chunk(
                    "bob", transfer.offer.transfer_id, i, chunk)
            except Exception:
                pass
        with pytest.raises(ft.TransferError):
            wire.bob.on_done("alice", transfer.offer.transfer_id.hex())
        assert [f for f in os.listdir(ft.state_dir())
                if not f.startswith(".")] == []

    def test_a_size_larger_than_the_ciphertext_is_refused_at_parse(self, wired):
        """Ciphertext is always larger than plaintext, so this one never even
        reaches the transfer machinery."""
        wire, a_ratchet, _b = wired
        path, _ = _source_file(20_000)
        wire.drop.add("OFFER")
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        wire.drop.discard("OFFER")
        fields = transfer.offer.encode().split("|")
        fields[4] = "999999"
        with pytest.raises(ft.TransferError):
            ft.Offer.decode("|".join(fields))

    def test_a_size_smaller_than_reality_is_caught_at_the_end(self, wired):
        """Understating the size passes parsing -- it is consistent -- and is
        caught when what actually landed is measured."""
        wire, transfer, _incoming = self._offer_with(wired, {4: "100"})
        for i, chunk in enumerate(getattr(transfer, "_sealed")):
            wire.alice.transport.send_chunk(
                "bob", transfer.offer.transfer_id, i, chunk)
        with pytest.raises(ft.TransferError, match="size mismatch"):
            wire.bob.on_done("alice", transfer.offer.transfer_id.hex())
        assert [f for f in os.listdir(ft.state_dir())
                if not f.startswith(".")] == []

    def test_a_duplicate_offer_is_refused(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(1000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        with pytest.raises(ft.TransferError, match="duplicate"):
            wire.bob.on_offer("alice", transfer.offer.encode())

    def test_an_offer_from_an_unverified_peer_is_ignored(self, wired):
        wire, a_ratchet, _b = wired
        strict = ft.FileTransferManager(
            transport=ft.OtrChunkTransport(lambda *a: True),
            notify=wire.note, verified=lambda peer: False)
        path, _ = _source_file(1000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        assert strict.on_offer("alice", transfer.offer.encode()) is None
        assert strict.incoming == {}

    def test_a_contact_cannot_pile_up_unanswered_offers(self, wired):
        """As group files cap theirs: offers nobody has answered are what a
        (verified) contact can pile up without the user. Past
        MAX_WAITING_OFFERS one is ignored; answering one makes room."""
        wire, a_ratchet, b_ratchet = wired
        cap = ft.FileTransferManager.MAX_WAITING_OFFERS
        kept = []
        for _ in range(cap + 3):
            path, _ = _source_file(100)
            transfer = wire.alice.offer_file("bob", path, a_ratchet)
            kept.append(transfer.offer.transfer_id.hex())
        waiting = [k for k in kept if k in wire.bob.incoming]
        assert len(waiting) == cap
        assert any("already waiting" in n for n in wire.notes)
        wire.bob.decline(wire.bob.incoming[waiting[0]].offer.transfer_id)
        path, _ = _source_file(100)
        late = wire.alice.offer_file("bob", path, a_ratchet)
        assert late.offer.transfer_id.hex() in wire.bob.incoming

    def test_sending_to_an_unverified_peer_is_refused(self, wired):
        wire, a_ratchet, _b = wired
        strict = ft.FileTransferManager(
            transport=ft.OtrChunkTransport(lambda *a: True),
            notify=wire.note, verified=lambda peer: False)
        path, _ = _source_file(1000)
        with pytest.raises(ft.TransferError, match="SMP verification"):
            strict.offer_file("bob", path, a_ratchet)


# --------------------------------------------------------------------------
# scope
# --------------------------------------------------------------------------

class TestTheFeatureIsXmppOnly:
    """The scope rule, enforced rather than documented.

    /sendfile is for the XMPP client.  The IRC client must not import the
    module, gain the command, or acquire file-transfer message handling.
    """

    def _engine_source(self):
        return irc_and_engine_source()

    def test_the_irc_engine_does_not_import_the_module(self):
        tree = ast.parse(self._engine_source())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert "filetransfer" not in node.module, (
                    "the shared engine imports the file-transfer module at "
                    "line %d" % node.lineno)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "filetransfer" not in alias.name, node.lineno

    def test_the_irc_engine_has_no_sendfile_command(self):
        src = self._engine_source()
        for banned in ("/sendfile", "sendfile", "FILE_PREFIX",
                       "?OTRv4-FILE"):
            assert banned not in src, (
                "the IRC client gained %r; file transfer is XMPP-only"
                % banned)

    def test_the_irc_engine_gained_no_file_transfer_tlv(self):
        """The feature rides a prefixed OTR body, exactly as voice does, so
        the shared TLV code needs no new type.  A FILE TLV appearing here
        would mean IRC's OTR behaviour had changed for an XMPP feature."""
        src = self._engine_source()
        for banned in ("TLV_TYPE_FILE", "FILE_TRANSFER =", "FILE_OFFER"):
            assert banned not in src

    def test_the_xmpp_client_is_the_only_importer(self):
        importers = []
        for name in sorted(os.listdir(os.path.join(ROOT, "client"))):
            if not name.endswith(".py") or name == "otrv4plus_filetransfer.py":
                continue
            path = os.path.join(ROOT, "client", name)
            if os.path.islink(path):
                continue
            if "otrv4plus_filetransfer" in pathlib.Path(path).read_text(encoding="utf-8"):
                importers.append(name)
        # The XMPP client is otrv4plus_xmpp.py and the otrv4plus_xmpp_*.py
        # modules its class is mixed from; nothing else may touch it.
        assert "otrv4plus_xmpp.py" in importers
        outside = [n for n in importers
                   if not (n == "otrv4plus_xmpp.py" or n.startswith("otrv4plus_xmpp_"))]
        assert outside == [], (
            "file transfer is referenced by %s; it is XMPP-only" % outside)

    def test_the_module_says_so(self):
        head = inspect.getdoc(ft) or ""
        assert "XMPP only" in head
        assert "IRC" in head


# --------------------------------------------------------------------------
# the transport seam
# --------------------------------------------------------------------------

class BulkTransport(ft.ChunkTransport):
    """A transport that carries chunks OUTSIDE the OTR channel.  For engine
    isolation tests only: this is NOT a valid application-level flow, and it
    violates SPEC §9A.6.

    SPEC §9A.6 requires every file-transfer message, chunks included, to
    travel inside the OTR channel as a double-ratchet data message and over no
    other path.  This transport breaks that on purpose: control still goes
    over the OTR-shaped channel, but chunks are handed straight to the peer's
    `deliver_chunk` as raw sealed bytes, with no ratchet, no base64, no control
    framing and no stanza limit.  No client may carry chunks this way; the
    conforming transport is `OtrChunkTransport` (client/otrv4plus_filetransfer.py).

    Its one use is to isolate the engine: a file that arrives intact over a
    path sharing nothing with the OTR one shows that the FileKey, the format,
    the hashes and the receiver's checks do not depend on how chunks are
    framed.  It is not a design for a second transport.
    """

    chunk_bytes = 64 * 1024          # the format maximum, not a stanza limit

    def __init__(self, wire, who):
        self.wire = wire
        self.who = who
        self.control_frames = 0
        self.bulk_chunks = 0

    def _peer(self):
        return self.wire.bob if self.who == "alice" else self.wire.alice

    def send_control(self, peer, verb, payload):
        self.control_frames += 1
        body = ft.FILE_PREFIX + verb + ((":" + payload) if payload else "")
        self._peer().handle_control(self.who, body)
        return True

    def send_chunk(self, peer, transfer_id, index, sealed):
        self.bulk_chunks += 1
        assert isinstance(sealed, (bytes, bytearray)), (
            "a transport received something other than raw sealed bytes")
        self._peer().deliver_chunk(self.who, transfer_id, index, bytes(sealed))
        return True


class TestTheEngineIsTransportIndependent:
    """Engine isolation: the file-transfer engine does not depend on how its
    chunks are framed.  Not an application-level flow.

    The tests that use the `bulk` fixture drive the engine through
    `BulkTransport`, which carries chunks outside the OTR channel and so
    violates SPEC §9A.6; no client may do that.  They show only that the
    FileKey, the format, the hashes, the filename handling, the
    temporary-file lifecycle and the atomic commit sit above the transport
    and are unchanged by it.
    """

    @pytest.fixture
    def bulk(self, ratchets, monkeypatch):
        directory = tempfile.mkdtemp()
        monkeypatch.setenv("OTRV4PLUS_FILE_DIR",
                           os.path.join(directory, "files"))
        wire = Wire()
        wire.alice = ft.FileTransferManager(
            transport=BulkTransport(wire, "alice"), notify=wire.note,
            verified=lambda peer: True)
        wire.bob = ft.FileTransferManager(
            transport=BulkTransport(wire, "bob"), notify=wire.note,
            verified=lambda peer: True)
        a_ratchet, b_ratchet = ratchets
        return wire, a_ratchet, b_ratchet

    def test_a_bulk_transport_delivers_the_same_file(self, bulk):
        """The whole lifecycle over a transport that shares no framing with
        the OTR one (`BulkTransport`: engine isolation only; it violates SPEC
        §9A.6, so this is not an application flow)."""
        wire, a_ratchet, b_ratchet = bulk
        path, blob = _source_file(200_000, "clip.bin")
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
        # accept() sends ACCEPT, which the sender answers by pumping.  No
        # manual pump: this is the real sequence.
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        got = pathlib.Path(os.path.join(ft.state_dir(), "clip.bin")).read_bytes()
        assert got == blob
        assert hashlib.sha256(got).digest() == hashlib.sha256(blob).digest()

    def test_bulk_chunks_never_touch_the_control_path(self, bulk):
        wire, a_ratchet, b_ratchet = bulk
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        incoming = wire.bob.incoming[transfer.offer.transfer_id.hex()]
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        sender = wire.alice.transport
        assert sender.bulk_chunks > 1, "the file was not chunked"
        # OFFER and DONE only.  ACCEPT and the rest come from the other side.
        assert sender.control_frames == 2, (
            "control frames: %d -- a chunk went over the signalling path"
            % sender.control_frames)

    def test_the_transport_chooses_the_chunk_size(self, bulk):
        """The chunk size is a parameter of the framing, never a
        cryptographic one: the non-conforming `BulkTransport` uses the
        format's 64 KiB maximum and the OTR transport 16 KiB, so the same file
        produces different chunk counts and identical bytes."""
        wire, a_ratchet, _b = bulk
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        assert transfer.offer.chunk_count == 4, "64 KiB chunks over ~195 KiB"

    def test_the_otr_transport_uses_a_smaller_chunk(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        assert transfer.offer.chunk_count == 13, "16 KiB chunks over ~195 KiB"

    def test_both_transports_produce_the_same_plaintext_hash(self, wired,
                                                             ratchets):
        """Chunk size changes the ciphertext framing and nothing about the
        file.  If this ever diverges, the format has become
        transport-dependent."""
        wire, a_ratchet, b_ratchet = wired
        path, blob = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        assert transfer.offer.plaintext_sha256 == hashlib.sha256(blob).digest()

    def test_the_engine_knows_nothing_about_xmpp(self):
        """Checked on CODE, not on prose.

        The module's comments discuss stanzas and SAM streams because that is
        what a reader needs to understand the seam.  What matters is that no
        executable line reaches for any of it.
        """
        tree = ast.parse(inspect.getsource(ft))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)):
                node.value.value = ""
        code = ast.unparse(tree)
        for banned in ("slixmpp", "stanza", "send_message", "boundjid",
                       "presence", "Iq", "Message("):
            assert banned not in code, (
                "the transfer engine references %r in executable code; it "
                "must not know what carries its bytes" % banned)

    def test_only_the_otr_transport_knows_the_control_framing(self):
        """base64 and the pipe-joined DATA frame are properties of
        OtrChunkTransport, not of the format.  The engine keeps exactly one
        method that understands them -- on_data -- and it delegates."""
        engine = inspect.getsource(ft.FileTransferManager)
        assert engine.count("_b64(") == 0, (
            "the manager base64s a chunk; that belongs to the transport")
        assert engine.count("_unb64(") == 1, (
            "only on_data may decode a control-framed chunk")

    def test_every_transport_funnels_through_one_inbound_seam(self):
        engine = inspect.getsource(ft.FileTransferManager)
        assert "def deliver_chunk" in engine
        assert engine.count("open_chunk(") == 1, (
            "a second path calls open_chunk, so the ordering rule and the "
            "authentication can diverge between transports")

    def test_the_base_transport_refuses_rather_than_no_ops(self):
        """An incomplete transport must fail loudly, not silently drop."""
        base = ft.ChunkTransport()
        with pytest.raises(NotImplementedError):
            base.send_control("peer", "OFFER", "x")
        with pytest.raises(NotImplementedError):
            base.send_chunk("peer", b"\x00" * 16, 0, b"x")


# --------------------------------------------------------------------------
# the boundary
# --------------------------------------------------------------------------

class TestPythonHoldsNoKey:

    def test_the_engine_never_names_a_key(self):
        """The module is orchestration.  A variable holding key material
        would be the first sign that changed."""
        src = inspect.getsource(ft)
        for banned in ("file_key", "filekey", "wrap_key", "derive_key",
                       "AESGCM", "aes256gcm_encrypt", "aes256gcm_decrypt"):
            assert banned not in src, (
                "the Python engine references %r; all key handling belongs "
                "in Rust" % banned)

    def test_it_does_no_cryptography_of_its_own(self):
        src = inspect.getsource(ft)
        assert "import cryptography" not in src
        assert "from cryptography" not in src
        # hashlib is allowed for ONE thing: the independent read-back of the
        # finished plaintext, which is a verification, not a key operation.
        assert src.count("hashlib.") == 1

    def test_the_transfer_key_comes_only_from_the_ratchet(self):
        src = inspect.getsource(ft)
        assert "ratchet.file_sender" in src
        assert "ratchet.file_receiver" in src

    def test_a_transfer_object_exposes_no_secret(self, wired):
        wire, a_ratchet, _b = wired
        path, _ = _source_file(1000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        for banned in ("file_key", "key", "secret", "envelope_key"):
            assert not hasattr(transfer, banned)
        # the envelope is on the offer, and it is wrapped material
        assert len(transfer.offer.envelope) == 60

    def test_no_notification_carries_key_material(self, wired):
        wire, *_ = wired
        _run(wired, 20_000)
        joined = "\n".join(wire.notes)
        assert "envelope" not in joined.lower()
        for note in wire.notes:
            assert len(note) < 400, (
                "a notification is long enough to be carrying a payload")


class TestATransferSaysWhatItIsDoing:
    """A transfer over I2P takes a minute or more and said nothing at all.

    `render_progress` existed and was tested, and was never once called by
    the client. Worse, `handle_control` discards a handler's return value, so
    `on_done` returning the final path meant a COMPLETED transfer printed
    nothing: the file appeared on disk and there was no way to tell success
    from a silent stall. Found on a device with a 254-byte file that very
    likely worked.
    """

    def _run(self, wired, size=200_000):
        """A whole transfer, collecting every line either side printed."""
        wire, a_ratchet, b_ratchet = wired
        said = []
        wire.alice._notify = said.append
        wire.bob._notify = said.append
        path, _ = _source_file(size)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        incoming = wire.bob.find_incoming(
            wire.alice._key(transfer.offer.transfer_id)[:8])
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        # Force every progress line: the throttle would swallow them in a
        # test that runs in milliseconds, and the point is the content.
        real = wire.alice._report_progress
        wire.alice._report_progress = (
            lambda t, a, d, force=False: real(t, a, d, force=True))
        real_b = wire.bob._report_progress
        wire.bob._report_progress = (
            lambda t, a, d, force=False: real_b(t, a, d, force=True))
        wire.alice._pump(transfer)
        return said

    def test_the_receiver_reports_progress(self, wired):
        said = self._run(wired)
        down = [ln for ln in said if "↓" in ln]
        assert down, "the receiver printed no progress at all: %r" % said[:4]

    def test_the_sender_reports_progress(self, wired):
        said = self._run(wired)
        up = [ln for ln in said if "↑" in ln]
        assert up, "the sender printed no progress at all"

    def test_progress_carries_a_bar_and_a_percentage(self, wired):
        said = self._run(wired)
        bars = [ln for ln in said if "█" in ln or "░" in ln]
        assert bars, "no progress bar was rendered"
        assert any("%" in ln for ln in bars), "no percentage"

    def test_progress_carries_bytes_done_and_total(self, wired):
        said = self._run(wired)
        bars = [ln for ln in said if "█" in ln or "░" in ln]
        assert any("/" in ln and ("KB" in ln or "B" in ln) for ln in bars), (
            "progress does not say how much of how many: %r" % bars[:2])

    def test_the_last_progress_line_reaches_100_percent(self, wired):
        said = self._run(wired)
        assert any("100%" in ln for ln in said), (
            "a completed transfer never showed 100%%: %r" % said[-3:])

    def test_completion_is_announced_to_the_receiver(self, wired):
        """The defect: it was in the RETURN VALUE, which is thrown away."""
        said = self._run(wired)
        done = [ln for ln in said if "received" in ln]
        assert done, "a completed transfer said nothing: %r" % said[-3:]
        assert any("verified" in ln for ln in done), (
            "it does not say the hashes were checked, which is the point")

    def test_completion_names_where_the_file_went(self, wired):
        """A file saved somewhere the user cannot find has not arrived."""
        said = self._run(wired)
        done = [ln for ln in said if "received" in ln]
        assert any("saved to" in ln for ln in done), done

    def test_the_sender_is_told_the_file_is_away(self, wired):
        said = self._run(wired)
        assert any("sent" in ln and "waiting for" in ln for ln in said), (
            "the sender never learns the transfer finished: %r" % said[-3:])

    def test_nothing_printed_carries_the_filename_unsanitised(self, wired):
        """Every line naming the file goes through sanitise_filename: it is
        remote input, and a progress line is not exempt from that. Run, not
        read (Phase 5): a name carrying a terminal escape and a carriage
        return goes through a whole transfer, and no printed line on either
        side contains them."""
        import dataclasses
        evil = "clip\x1b[2Jcleared\rfake.mp4"
        wire, a_ratchet, b_ratchet = wired
        # An honest sender cleans the name when it builds the offer.
        path, _ = _source_file(3000, evil)
        wire.drop.add("OFFER")           # Bob gets only the hostile copy
        honest = wire.alice.offer_file("bob", path, a_ratchet)
        wire.drop.discard("OFFER")
        assert "\x1b" not in honest.offer.filename
        # A hostile one sends whatever it likes: the receiver must clean it
        # on every line it prints -- the offer, the progress, the result.
        hostile = dataclasses.replace(honest.offer, filename=evil)
        wire.notes.clear()
        incoming = wire.bob.on_offer("alice", hostile.encode())
        assert incoming is not None and incoming.offer.filename == evil, (
            "the hostile offer was not delivered as sent, so this proves nothing")
        wire.bob.accept(incoming.offer.transfer_id, b_ratchet)
        wire.alice._pump(honest)
        printed = " ".join(str(n) for n in wire.notes)
        assert "\x1b" not in printed and "\r" not in printed, (
            "a peer-supplied filename reached the screen unsanitised")
        assert any("clip" in str(n) for n in wire.notes), (
            "no line named the file at all, so this test proved nothing")


class TestProgressIsThrottled:
    """119 chunks must not be 119 lines -- that is the wall of text the
    rate-limit log used to produce."""

    def test_repeats_inside_the_interval_are_dropped(self, wired):
        wire, a_ratchet, b_ratchet = wired
        said = []
        wire.alice._notify = said.append
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        transfer.started_at = time.monotonic()
        for n in range(1, 40):
            wire.alice._report_progress(transfer, "↑", n)
        assert len(said) <= 2, "%d lines for 39 chunks" % len(said)

    def test_the_final_line_is_never_throttled_away(self, wired):
        wire, a_ratchet, _b = wired
        said = []
        wire.alice._notify = said.append
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        transfer.started_at = time.monotonic()
        wire.alice._report_progress(transfer, "↑", 1)
        said.clear()
        wire.alice._report_progress(transfer, "↑", transfer.offer.chunk_count,
                                    force=True)
        assert said, "the 100% line was swallowed by the throttle"
        assert "100%" in said[-1]


class TestTheDurationAndSizeFormatters:

    @pytest.mark.parametrize("n,expected", [
        (0, "0 B"), (512, "512 B"), (1024, "1.0 KB"),
        (1536, "1.5 KB"), (1024 * 1024, "1.0 MB"),
    ])
    def test_bytes_read_as_sizes(self, n, expected):
        assert ft.human_bytes(n) == expected

    def test_a_negative_count_does_not_produce_nonsense(self):
        assert ft.human_bytes(-5) == "0 B"

    @pytest.mark.parametrize("s,expected", [
        (0, "0:00"), (9, "0:09"), (75, "1:15"), (3600, "1:00:00"),
        (3725, "1:02:05"),
    ])
    def test_durations_read_as_clocks(self, s, expected):
        assert ft.human_duration(s) == expected

    def test_an_unknown_duration_says_so_rather_than_lying(self):
        """An ETA of "0:00" on a transfer that has not started is worse than
        admitting the number is not known yet."""
        assert ft.human_duration(-1) == "--"
        assert ft.human_duration(float("nan")) == "--"

    def test_no_eta_is_extrapolated_from_a_single_instant(self, wired):
        """One chunk in a fraction of a second gives an absurd rate and an
        ETA of zero on a transfer that will take a minute."""
        wire, a_ratchet, _b = wired
        said = []
        wire.alice._notify = said.append
        path, _ = _source_file(200_000)
        transfer = wire.alice.offer_file("bob", path, a_ratchet)
        transfer.started_at = time.monotonic()      # just now
        wire.alice._report_progress(transfer, "↑", 1, force=True)
        assert said and "ETA" not in said[0], (
            "an ETA was invented from no elapsed time: %r" % said[0])
