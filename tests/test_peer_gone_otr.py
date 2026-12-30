"""An abandoned OTR session clears itself so /otr works when the peer returns.

A ratchet is shared state. When the peer's client exits, its half is gone and
ours is not, so the next /otr found a live session on our side only and the
DAKE it started went nowhere. start_otr already force-resets a stuck session,
but only after a failed attempt the user has to notice and interpret.

The hard part is the trigger. "The peer went offline" is the wrong one: over
I2P this client reconnects constantly, and our own stream dropping produces
exactly the same presence for every peer. Tearing down a verified session on
a blip would be far worse than the problem being fixed -- it would throw away
a DAKE and an SMP verification because a tunnel hiccuped. So the timer is
armed by absence and cancelled by any evidence to the contrary, including our
own reconnect.

The 33-minute live call that motivated this had ten disconnects and ten
recoveries. None of them may clear anything.
"""

import asyncio
import time
import types

import pytest

pytest.importorskip("slixmpp")
import otrv4plus_xmpp as xmpp
from xmpp_double import contacts


PEER = "alice@example.i2p"
OTHER = "carol@example.i2p"


class _FakeOTR:
    def __init__(self):
        self.ended = []

    def end_session(self, peer):
        self.ended.append(peer)


class _FakeVoice:
    def __init__(self, active=()):
        self._active = set(active)

    def has_active_call(self, peer):
        return peer in self._active


class _FakeClient:
    PEER_GONE_SECONDS = xmpp.OTRv4PlusXMPP.PEER_GONE_SECONDS

    _peer_is_alive = xmpp.OTRv4PlusXMPP._peer_is_alive
    _arm_peer_gone = xmpp.OTRv4PlusXMPP._arm_peer_gone
    _clear_peer_gone = xmpp.OTRv4PlusXMPP._clear_peer_gone
    _peer_in_call = xmpp.OTRv4PlusXMPP._peer_in_call
    _forget_otr = xmpp.OTRv4PlusXMPP._forget_otr

    def __init__(self, encrypted=(PEER,), in_call=()):
        self.otr = _FakeOTR()
        self._encrypted = set(encrypted)
        self._secret_request = None
        self._secret_purpose = None
        # The guided verification flow.  A real registry: teardown has to
        # clear it, and a stub could not show that it did.
        import otrv4plus_smpflow as _smpflow
        self._smp_flows = _smpflow.SmpFlowRegistry()
        self._smp_consent_shown = None
        self.mask_calls = []
        self._last_dake1 = {}
        self._smp_reported = {(PEER, "SUCCEEDED"), (OTHER, "SUCCEEDED")}
        self._peer_gone_at = {}
        self._peer_gone_task = None
        self._shutting_down = False
        self._voice_manager = _FakeVoice(in_call)

    def _mask_next_input(self, on):
        """Real forget() lifts the echo mask when it drops a request."""
        self.mask_calls.append(bool(on))
        return True

    def _start_peer_gone_sweeper(self):
        pass                       # the sweeper is driven directly in tests


# ---------------------------------------------------------------------------
# arming and cancelling
# ---------------------------------------------------------------------------

class TestArming:

    def test_absence_arms_the_timer(self):
        c = _FakeClient()
        c._arm_peer_gone(PEER)
        assert PEER in c._peer_gone_at

    def test_a_peer_with_no_session_arms_nothing(self):
        c = _FakeClient(encrypted=())
        c._arm_peer_gone(PEER)
        assert c._peer_gone_at == {}

    def test_returning_cancels_it(self):
        c = _FakeClient()
        c._arm_peer_gone(PEER)
        c._peer_is_alive(PEER)
        assert c._peer_gone_at == {}

    def test_our_own_disconnect_cancels_every_timer(self):
        c = _FakeClient(encrypted=(PEER, OTHER))
        c._arm_peer_gone(PEER)
        c._arm_peer_gone(OTHER)
        c._clear_peer_gone("our transport dropped")
        assert c._peer_gone_at == {}

    # Run, not read (Phase 5): the real handlers on the fake client.

    class _From:
        def __init__(self, jid, resource="phone"):
            self.bare, self.resource = jid, resource

    def _presence(self, jid, resource="phone"):
        return {"from": self._From(jid, resource), "show": "", "status": "",
                "caps": {"node": ""}}

    def _wire(self, c):
        c._own_bare = "me@example.i2p"
        c._peer_resources = {}
        c._groups = None
        c.client_roster = contacts(PEER, OTHER)     # asked to see them (J10)
        for name in ("_on_presence_unavailable", "_on_presence_available",
                     "_asked_to_see", "_on_disconnected"):
            setattr(c, name, getattr(xmpp.OTRv4PlusXMPP, name).__get__(c))
        return c

    def test_our_disconnect_handler_calls_it(self, capsys):
        # Ten disconnects in one live call; not one may clear a session.
        c = self._wire(_FakeClient())
        c._peer_gone_at = {PEER: 1.0}
        c._keepalive_task = None
        c._clear_trades = lambda why: None
        c._schedule_reconnect = lambda why: None
        c._on_disconnected(None)
        assert c._peer_gone_at == {}, "our own drop counted against the peer"
        assert PEER in c._encrypted

    def test_presence_handlers_are_wired_both_ways(self, capsys):
        c = self._wire(_FakeClient())
        c._on_presence_available(self._presence(PEER))
        c._on_presence_unavailable(self._presence(PEER))
        assert PEER in c._peer_gone_at, "the peer's last resource leaving armed nothing"
        c._on_presence_available(self._presence(PEER))
        assert PEER not in c._peer_gone_at, "the peer coming back did not disarm it"

    def test_one_resource_leaving_does_not_arm_it(self, capsys):
        c = self._wire(_FakeClient())
        c._on_presence_available(self._presence(PEER, "phone"))
        c._on_presence_available(self._presence(PEER, "laptop"))
        c._on_presence_unavailable(self._presence(PEER, "phone"))
        assert PEER not in c._peer_gone_at

    def test_an_inbound_message_counts_as_proof_of_life(self):
        import inspect
        src = inspect.getsource(xmpp.OTRv4PlusXMPP._on_message)
        assert "_peer_is_alive(peer)" in src
        assert src.index("_peer_is_alive") < src.index("_check_rate_limit")


# ---------------------------------------------------------------------------
# the teardown itself
# ---------------------------------------------------------------------------

class TestForget:

    def test_it_ends_the_engine_session(self):
        c = _FakeClient()
        c._forget_otr(PEER, "offline")
        assert c.otr.ended == [PEER]

    def test_it_clears_every_piece_of_per_session_state(self):
        c = _FakeClient()
        c._secret_request = PEER
        c._last_dake1[PEER] = "?OTRv4..."
        c._forget_otr(PEER, "offline")
        assert PEER not in c._encrypted
        assert c._secret_request is None, (
            "a secret prompt outlived the session it belonged to")
        assert PEER not in c._last_dake1
        assert not [k for k in c._smp_reported if k[0] == PEER]
        # A verification request cannot outlive the session either: the held
        # SMP1 went with the ratchet, so a consent prompt still on screen
        # would be asking about something that no longer exists.
        import otrv4plus_smpflow as _smpflow
        assert c._smp_flows.get(PEER).state == _smpflow.IDLE
        assert c._smp_consent_shown is None

    def test_it_leaves_other_peers_alone(self):
        c = _FakeClient(encrypted=(PEER, OTHER))
        c._forget_otr(PEER, "offline")
        assert OTHER in c._encrypted
        assert (OTHER, "SUCCEEDED") in c._smp_reported

    def test_it_does_not_forget_the_pinned_fingerprint(self):
        # Long-term identity is not session state. Forgetting it would turn
        # every reconnect into a fresh trust-on-first-use decision, which is
        # exactly where a MITM wants the user. Run, not read (Phase 5): the
        # engine's trust database fails the test if it is touched, and the
        # client has no trust handle of its own to reach for.
        class _Untouchable:
            def __getattr__(self, name):
                raise AssertionError("_forget_otr touched the trust database (%s)" % name)

        c = _FakeClient()
        c.otr.trust_db = _Untouchable()
        c._trust = _Untouchable()
        c._forget_otr(PEER, "offline")
        assert PEER not in c._encrypted, "the session itself was not forgotten"

    def test_a_peer_with_nothing_to_clear_is_a_no_op(self):
        c = _FakeClient(encrypted=())
        c._forget_otr(PEER, "offline")
        assert c.otr.ended == []

    def test_an_engine_error_does_not_leave_stale_local_state(self):
        c = _FakeClient()

        def _boom(peer):
            raise RuntimeError("engine is unhappy")

        c.otr.end_session = _boom
        c._forget_otr(PEER, "offline")
        assert PEER not in c._encrypted


# ---------------------------------------------------------------------------
# the sweeper
# ---------------------------------------------------------------------------

def _sweep(client):
    """One pass of the PRODUCTION sweeper (Phase 5: this used to be a copy of
    its loop, so the tests checked the copy). Its sleep returns at once the
    first time and cancels it the second, so exactly one pass runs."""
    import asyncio
    calls = []

    async def _sleep(_seconds):
        calls.append(1)
        if len(calls) > 1:
            raise asyncio.CancelledError

    real = xmpp.asyncio.sleep
    xmpp.asyncio.sleep = _sleep
    try:
        asyncio.run(xmpp.OTRv4PlusXMPP._peer_gone_sweeper(client))
    finally:
        xmpp.asyncio.sleep = real


class TestSweeper:

    def test_a_recent_absence_is_left_alone(self):
        c = _FakeClient()
        c._arm_peer_gone(PEER)
        _sweep(c)
        assert PEER in c._encrypted
        assert PEER in c._peer_gone_at

    def test_a_long_absence_clears_the_session(self):
        c = _FakeClient()
        c._arm_peer_gone(PEER)
        c._peer_gone_at[PEER] -= c.PEER_GONE_SECONDS + 1
        _sweep(c)
        assert PEER not in c._encrypted
        assert c.otr.ended == [PEER]

    def test_a_live_call_is_never_torn_down(self):
        # Media does not use XMPP, so a call can be healthy while presence
        # says the peer is gone. Ending OTR would take rekey and END with it.
        c = _FakeClient(in_call=(PEER,))
        c._arm_peer_gone(PEER)
        c._peer_gone_at[PEER] -= c.PEER_GONE_SECONDS + 1
        _sweep(c)
        assert PEER in c._encrypted
        assert c.otr.ended == []

    def test_a_call_that_ends_lets_the_teardown_proceed(self):
        c = _FakeClient(in_call=(PEER,))
        c._arm_peer_gone(PEER)
        c._peer_gone_at[PEER] -= c.PEER_GONE_SECONDS + 1
        _sweep(c)                                   # deferred: still on a call
        c._voice_manager = _FakeVoice()             # call ended
        c._peer_gone_at[PEER] -= c.PEER_GONE_SECONDS + 1
        _sweep(c)
        assert PEER not in c._encrypted

    # "The production sweeper defers on a call" is now every test in this
    # class: _sweep runs the production sweeper itself (Phase 5).

    def test_no_voice_manager_is_not_a_call(self):
        c = _FakeClient()
        c._voice_manager = None
        assert c._peer_in_call(PEER) is False

    def test_a_broken_voice_manager_does_not_block_the_sweep(self):
        c = _FakeClient()

        class _Broken:
            def has_active_call(self, peer):
                raise RuntimeError("no")

        c._voice_manager = _Broken()
        assert c._peer_in_call(PEER) is False


class TestShutdown:

    def test_cleanup_cancels_the_sweeper(self):
        import inspect
        src = inspect.getsource(xmpp.OTRv4PlusXMPP.cleanup)
        assert "_peer_gone_task" in src
        assert "_peer_gone_at.clear()" in src


# ── One resource leaving is not the peer leaving (device report 2026-09-24) ──

class _Jid:
    def __init__(self, full):
        self.bare, _, self.resource = full.partition("/")


class _ResourceClient(_FakeClient):
    _on_presence_available = xmpp.OTRv4PlusXMPP._on_presence_available
    _on_presence_unavailable = xmpp.OTRv4PlusXMPP._on_presence_unavailable
    _asked_to_see = xmpp.OTRv4PlusXMPP._asked_to_see

    def __init__(self):
        super().__init__()
        self._own_bare = "me@example.i2p"
        # Contacts whose presence the user asked to see (J10).
        self.client_roster = contacts(PEER, OTHER)
        self._peer_resources = {}
        self._start_peer_gone_sweeper = lambda: None


def _pres(full, show=""):
    return {"from": _Jid(full), "show": show, "status": ""}


def test_an_old_resource_timing_out_does_not_arm_the_teardown():
    """Relaunch = new resource; the server times the old one out later."""
    c = _ResourceClient()
    c._on_presence_available(_pres(PEER + "/new"))
    c._on_presence_unavailable(_pres(PEER + "/old"))
    assert PEER not in c._peer_gone_at


def test_the_last_resource_leaving_does_arm_it():
    c = _ResourceClient()
    c._on_presence_available(_pres(PEER + "/a"))
    c._on_presence_available(_pres(PEER + "/b"))
    c._on_presence_unavailable(_pres(PEER + "/a"))
    assert PEER not in c._peer_gone_at
    c._on_presence_unavailable(_pres(PEER + "/b"))
    assert PEER in c._peer_gone_at


def test_our_reconnect_forgets_their_resources():
    c = _ResourceClient()
    c._on_presence_available(_pres(PEER + "/a"))
    c._clear_peer_gone("our transport dropped")
    assert c._peer_resources == {}


# ── our own account signed in elsewhere (owner report 2026-10-16) ────────────

class _OwnClient(_ResourceClient):
    _note_own_session = xmpp.OTRv4PlusXMPP._note_own_session

    def __init__(self):
        super().__init__()
        self.boundjid = _Jid("me@example.i2p/term1")


def test_another_session_of_our_account_is_warned_about(capsys):
    c = _OwnClient()
    c._on_presence_available(_pres("me@example.i2p/term1"))
    assert "WARNING" not in capsys.readouterr().out      # ourselves
    c._on_presence_available(_pres("me@example.i2p/phone"))
    out = capsys.readouterr().out
    assert "also signed in on another device" in out
    assert "me@example.i2p/phone" in out
    c._on_presence_available(_pres("me@example.i2p/phone"))
    assert "WARNING" not in capsys.readouterr().out      # said once
    c._on_presence_unavailable(_pres("me@example.i2p/phone"))
    assert "signed out" in capsys.readouterr().out
    assert c._peer_resources == {}                       # not a peer


def test_the_terminal_names_a_session_limit():
    import otrv4plus_xmpp_connection as _conn
    assert _conn._is_session_limit(
        "policy-violation", "<policy-violation/><text>Too many active "
        "connections to this account</text>")
    assert not _conn._is_session_limit("policy-violation", "rate limited")
    assert "already signed in on another device" in _conn.SESSION_LIMIT_TEXT
