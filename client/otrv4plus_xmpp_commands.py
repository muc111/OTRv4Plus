# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The XMPP client's commands: what a line typed at the prompt does.

A mixin of OTRv4PlusXMPP (otrv4plus_xmpp.py). `dispatch_line` takes a line
and hands it to one family of commands in turn (pending questions, the
session, SMP, contacts, media, calls, the display); the first that claims
it handles it. `/help` lists them all."""
import asyncio
import builtins
import threading
import time

import otrv4plus_tasks as _tasks
import otrv4plus_termux as _termux
from otrv4plus_term import print, _sanitise  # noqa: A004 (the client's print)

# Set by bind_engine(): the client's SMP tag and its audio check.
_SMP = "[smp]"
voice_available = None


def bind_engine(smp_tag, voice_check) -> None:
    """Take the client's SMP tag and voice check; the client calls this once
    it has defined them (this module does not import the client)."""
    global _SMP, voice_available
    _SMP, voice_available = smp_tag, voice_check


def _expand(client, name):
    """`client.expand_jid`, for partial clients (tests) without it too."""
    fn = getattr(client, "expand_jid", None)
    return fn(name) if fn is not None else name


class CommandsMixin:
    """Typed commands and /help. Mixed into OTRv4PlusXMPP."""

    # -------------------------------------------------------------------------
    # Help
    # -------------------------------------------------------------------------

    def show_help(self):
        print(
            "[help] OTRv4+ XMPP commands:\n"
            "  /to <name>           talk to a contact or secure group, then\n"
            "                       just type (/to alice, /to mls3)\n"
            "  /otr [jid]           start OTR session (DAKE); a user name\n"
            "                       alone is enough (/otr bob)\n"
            "  /deniable [jid]      publish the keys used to authenticate this\n"
            "                       chat's messages, ask your server to confirm,\n"
            "                       end the session and start a new one. It does\n"
            "                       not hide that you talked from your server.\n"
            "                       Not independently reviewed. A copy made\n"
            "                       before the keys are\n"
            "                       published, or a close that does not finish,\n"
            "                       can still be proof\n"
            "  /smp start           begin SMP verification\n"
            "  /smp <secret>        set secret and start SMP\n"
            "  /smp                 verify this session — prompts (hidden) for\n"
            "                       the passphrase if none is stored, then\n"
            "                       verifies. The only SMP command you need.\n"
            "  /smp-secret          store a passphrase WITHOUT verifying\n"
            "                       (prompts, hidden; advanced/compat)\n"
            "  /smp-secret <s>      store it inline (ECHOED — prefer the above)\n"
            "  /trust-reset <jid>   clear a pinned fingerprint (deliberate)\n"
            "  /group help          secure groups (MLS+): create, invite,\n"
            "                       accept, say, members, remove, leave\n"
            "  /wipe                destroy ALL local state (secure groups\n"
            "                       too) and exit; /quit keeps your groups\n"
            "  /identity            your identity and every pinned fingerprint\n"
            "  /trust               re-show fingerprint trust prompt\n"
            "  /msg <jid> <text>    send plaintext message\n"
            "  /status              show session state\n"
            "  /roster              list roster contacts\n"
            "  /people  /who        who is in the Welcome room now\n"
            "  /add <jid>           add contact + send subscription\n"
            "  /remove <jid>        remove contact from roster\n"
            "  /pending             show pending subscription requests\n"
            "  /accept <jid>        accept a subscription request\n"
            "  /deny <jid>          deny a subscription request\n"
            "  /block <jid> [spam]  block (and on the server, every device, when\n"
            "                       it can; spam also reports them)\n"
            "  /unblock <jid>       unblock JID\n"
            "  /blocked             list blocked JIDs\n"
            "  /ping <jid>          XMPP ping (XEP-0199)\n"
            "  /call [jid]          start encrypted voice call (requires OTR)\n"
            "  /answer              accept incoming call\n"
            "  /reject              decline incoming call\n"
            "  /hangup              end active call\n"
            "  /mute                toggle microphone mute\n"
            "  /calls               show voice call state and frame counters\n"
            "  /audiotest           test the speaker (a tone) and the microphone\n"
            "  /mask [on|off]       disguise your voice in calls (toggles)\n"
            "  /audioprobe          test each audio backend on this device\n"
            "  /sendfile [path]     send a file (encrypted, verified peer; in a\n"
            "                       group, to the group). Asks y/n to remove\n"
            "                       hidden information (location, camera) first\n"
            "  /voice [mode]        record a voice note in a synthetic voice\n"
            "                       (synthetic = default; natural = your\n"
            "                       own voice);\n"
            "                       /voice again to stop, then play|send|cancel\n"
            "  /transfer            show file transfer state (group files too)\n"
            "  /files               list files received this session\n"
            "  /open [id]           view a received file (sealed at rest;\n"
            "                       decrypted to a copy the viewer reads, then\n"
            "                       cleared on next open and by Wipe & Exit)\n"
            "  /play [id]           play a received voice note; newest if no id\n"
            "  /export <id> <path>  write a decrypted copy where you choose\n"
            + self.TS_HELP +
            "  /sound on|off        message and group-call sounds (y/n answers\n"
            "                       a ringing call or an offered file)\n"
            "  /trade               list open trades\n"
            "  /trade init <terms>  propose a trade to the verified peer\n"
            "  /trade accept        agree to a proposal\n"
            "  /trade decline [why] refuse a proposal\n"
            "  /trade blob <b64>    relay one blob from your Monero wallet\n"
            "  /trade confirm       tell them your side is done\n"
            "  /trade cancel [why]  end a trade\n"
            "  /setxmr <address>    store your Monero address (persisted)\n"
            "  /setxmr clear        forget it and stop auto-answering\n"
            "  /tip                 show tip state\n"
            "  /tip <amt> [note]    ask a verified peer for their address\n"
            "  /tipreply            answer a request that arrived first\n"
            "  /smpstate            show raw SMP verification state\n"
            "  /voicedebug          toggle voice setup + telemetry logging\n"
            "  /admin               list your server's admin commands\n"
            "  /admin <command>     run one (prompts for what it needs)\n"
            "  Ctrl+B               scroll up one page\n"
            "  Ctrl+F               scroll down one page\n"
            "  /up  /b              scroll up one page (text fallback)\n"
            "  /dn  /f              scroll down one page\n"
            "  /top                 jump to top of panel history\n"
            "  /bottom              jump to latest messages\n"
            "  /log  /history       show full encrypted session history for\n"
            "                       the active peer (works in plain and TUI mode)\n"
            "  /next  /prev         switch tabs (TUI)\n"
            "  /win <n|name>        jump to tab by number or name\n"
            "  /tabs                list open tabs\n"
            "  /clear               clear active tab\n"
            "  /close               close active tab\n"
            "  /help                this list\n"
            "  /tui                 toggle between plain scrollback and tabbed panels\n"
            "  /quit                disconnect and exit"
        )

    # -------------------------------------------------------------------------
    # Pending-input dispatch
    # -------------------------------------------------------------------------

    def take_secret_request(self):
        """Consume the locally-armed secret request, if any.

        Always clears.  A request survives exactly one dispatched line, so a
        cancelled or mistyped prompt cannot leave the client quietly waiting
        to swallow something later.
        """
        peer, self._secret_request = self._secret_request, None
        self._secret_purpose_taken, self._secret_purpose = (
            self._secret_purpose, None)
        return peer

    def _pending_consent_peer(self):
        """The peer whose verification request is waiting for a y/n, if any.

        Reads the flow rather than a loose flag so an expired request stops
        answering by itself.
        """
        flow = self._smp_flows.asking() if self._smp_flows else None
        if flow is not None and flow.awaiting_consent():
            return flow.peer
        return None

    def has_pending(self, peer=None):
        """True while a LOCALLY armed /smp-secret prompt is outstanding.

        Kept as a predicate for the front ends, which need to know not to
        echo the line into the transcript panel.  It is deliberately not
        keyed by peer any more: a per-peer map was what let one peer's
        protocol traffic arm capture for a conversation the user was not
        looking at.
        """
        return self._secret_request is not None

    # -------------------------------------------------------------------------
    # Shared command dispatch
    # -------------------------------------------------------------------------

    def dispatch_line(self, peer, line):
        """Handle one input line for `peer` (the active conversation).

        Returns True to keep running, False to quit. Single source of truth
        for command behaviour; both the plain stdin loop and the TUI call this
        so both front-ends behave identically. Each `_dispatch_*` method
        handles one family of commands and answers whether the line was one
        of its own; no two families match the same line."""
        # A prompt or question on screen answers before any command parsing:
        # a passphrase or a form field may legitimately begin with "/".
        if self._dispatch_pending(line):
            return True
        if not line:
            return True

        # Invisible characters a copy from a chat window brings along (zero-
        # width spaces, a byte-order mark, a non-breaking space) made
        # "/otr alice@..." fail to match and go out as a chat message instead
        # (device test, 2026-10-02).
        line = (line.replace("\u200b", "").replace("\u200c", "")
                .replace("\u200d", "").replace("\u2060", "")
                .replace("\ufeff", "").replace("\u00a0", " "))
        lstrip = line.strip()

        # --- TUI toggle ---
        ts_command = getattr(self, "_ts_command", None)
        if ts_command is not None and ts_command(lstrip, peer):
            return True
        if lstrip in ("/sound", "/sound on", "/sound off"):
            if lstrip != "/sound":
                self._alerts().enabled = lstrip == "/sound on"
            print("[sound] message and group-call sounds are %s (/sound on|off; "
                  "a 1:1 call always rings)"
                  % ("on" if self._alerts().enabled else "off"))
            return True
        if lstrip == "/tui":
            if getattr(self, "_tui_enabled", False):
                print("[tui] switching to plain scrollback mode")
                self._tui_quit_to_plain()
            else:
                try:
                    loop = asyncio.get_event_loop()
                    ok = self._start_tui(loop, debug=self._probe)
                    if ok:
                        print("[tui] switched to tabbed panel mode (/tui again to go back)")
                    else:
                        print("[tui] could not start TUI (not a tty?)")
                except Exception as e:
                    print(f"[tui] error: {e}")
            return True

        # --- Quit ---
        if lstrip == "/quit":
            self._clear_trades("/quit")
            return False

        # --- Wipe: /quit that destroys EVERYTHING, secure groups included ---
        if lstrip == "/wipe":
            self._clear_trades("/wipe")
            self._wipe_on_exit = True
            print("[wipe] destroying all local state, secure groups included, "
                  "and exiting")
            return False

        for family in (self._dispatch_session, self._dispatch_smp,
                       self._dispatch_contacts,
                       self._dispatch_media, self._dispatch_calls,
                       self._dispatch_display):
            if family(peer, lstrip):
                return True

        # --- Outbound chat ---
        if lstrip.startswith("/"):
            # A command this client does not have. Never sent as a chat
            # message: a mistyped "/otr" went to the peer as text, and with
            # no --peer it was answered with a message about --peer.
            print("unknown command: %s  (type /help for the list)"
                  % _sanitise(lstrip.split()[0], 40))
        else:
            if peer:
                self.send_user_text(peer, line)
            else:
                print("not talking to anyone yet: /to <name> picks a contact "
                      "or a secure group (e.g. /to alice, /to mls3)")

        return True

    def _dispatch_pending(self, line):
        """True if *line* answered a prompt or question on screen."""
        # A secret prompt that THIS USER armed with /smp-secret consumes the
        # next line.  Taken unconditionally so it can never persist past one
        # line. Nothing a remote peer sends can set this; see
        # _request_smp_secret.
        secret_for = self.take_secret_request()
        if secret_for is not None:
            self._mask_next_input(False)
            groups = getattr(self, "_groups", None)
            tag = getattr(groups, "PASSPHRASE_TAG", None)
            if tag and isinstance(secret_for, str) and secret_for.startswith(tag):
                # A group passphrase the user asked to type (/group verify,
                # their own y, or /group create). At /group create's optional
                # prompt a command means "skip it" and runs as typed.
                creating = secret_for[len(tag):].startswith("new:")
                if not (creating and line.lstrip().startswith("/")):
                    groups.passphrase_entered(secret_for, line)
                    return True
                print("[group] no passphrase set (/group verify sets one later)")
            else:
                self._handle_smp_secret_answer(secret_for, line)
                return True

        # An admin form THIS USER opened with /admin consumes the next line.
        # Checked here, before command parsing, for the same reason as the
        # passphrase above: a field value may legitimately begin with "/".
        # `/cancel` is the way out and is handled inside the answer path.
        if self.take_admin_field():
            self._mask_next_input(False)
            self._handle_admin_answer(line)
            return True

        # A consent request a PEER caused.  Unlike the secret prompt above it
        # does not consume the line: only an exact y/n answers it, and
        # anything else falls through to be treated as what the user typed --
        # a command, or a message that gets sent.  That asymmetry is the
        # point.  A remote peer can put a question on the screen; it cannot
        # make the answer to some other question become a passphrase.
        # Remove a file's hidden information? Asked only by the user's own
        # /sendfile, so it is answered first.
        answer_metadata = getattr(self, "_answer_metadata", None)
        if answer_metadata is not None and answer_metadata(line):
            return True
        consent_for = self._pending_consent_peer()
        if consent_for is not None and line.strip().lower() in (
                "y", "yes", "n", "no"):
            self._handle_smp_consent(consent_for, line.strip().lower())
            return True
        # A call ringing or a file offered asks the same way (QuickAnswer).
        # Before the group questions: a call is the most urgent thing on
        # screen and the newest question there.
        quick = getattr(self, "_quick_answer", None)
        if quick is not None and quick().answer(line):
            return True
        # A group invitation asks the same way: only an exact y/n answers it.
        groups = getattr(self, "_groups", None)
        if groups is not None and getattr(groups, "answer_prompt", None) is not None:
            if groups.answer_prompt(line):
                return True
        if line.strip() and getattr(self, "_alerts", None) is not None:
            self._alerts().seen()
        return False

    def _dispatch_session(self, peer, lstrip):
        """Secure groups, OTR, the conversation, trust, /msg, /status, /identity."""
        # --- Secure groups (MLS) ---
        if lstrip == "/group" or lstrip.startswith("/group "):
            groups = getattr(self, "_groups", None)
            if groups is None:
                print("[group] secure groups are unavailable in this install")
            else:
                _tasks.spawn(groups.command(lstrip[len("/group"):].strip()))
            return True

        # --- L1: publish this session's MAC keys and start afresh ---
        elif lstrip == "/deniable" or lstrip.startswith("/deniable "):
            target = _expand(self, lstrip[len("/deniable"):].strip()) if " " in lstrip else peer
            if target:
                self.make_deniable(target)
            else:
                print("no --peer set; use /deniable <jid>")

        # --- OTR ---
        elif lstrip == "/otr":
            if peer:
                self.start_otr(peer)
            else:
                print("no --peer set; use /otr <jid>")
        elif lstrip.startswith("/otr "):
            self.start_otr(_expand(self, lstrip[5:].strip()))

        # --- The conversation what is typed goes to ---
        elif lstrip in ("/to", "/talk") or lstrip.startswith(("/to ", "/talk ")):
            self._cmd_to(lstrip.split(None, 1)[1] if " " in lstrip else "")
        # --- Trust ---
        elif lstrip == "/trust":
            if peer:
                self.reshow_trust(peer)

        # --- Plain message ---
        elif lstrip.startswith("/msg "):
            rest = lstrip[5:].strip()
            if " " in rest:
                t, txt = rest.split(" ", 1)
                groups = getattr(self, "_groups", None)
                if groups is not None and groups.owns_room(t):
                    # A room this client is in for a secure group. /msg is
                    # PLAINTEXT to one address: it went to the room's JID
                    # unencrypted (device test, 2026-10-02; the server
                    # refused it). Group text is MLS or nothing.
                    print("[group] %s is a secure group room; /msg would "
                          "send plaintext. Use  /group say %s <text>"
                          % (_sanitise(t, 80), _sanitise(t, 80)))
                    return True
                if t in getattr(self, "_otr_capable", ()) or t in self._encrypted:
                    print("[otr] %s uses OTRv4+: /msg would send plaintext. "
                          "Type to them normally; it goes encrypted."
                          % _sanitise(t, 80))
                    return True
                self.send_plain(t, txt)
                print(f"[sent plain] -> {t}")
            else:
                print("usage: /msg <jid> <text>")

        # --- Status ---
        elif lstrip == "/status":
            if peer:
                self.show_status(peer)
            # Ticks are whitespace writes and prove only that the local
            # socket accepts bytes. The round trip is what proves the server
            # is still there, so both are reported and never conflated.
            if self._keepalive_last_ok is not None:
                print("[keepalive] %d ticks, %d round trips, %d timeouts "
                      "(lifetime), %d consecutive, last reply %.0fs ago%s"
                      % (self._keepalive_ticks, self._keepalive_pings,
                         self._keepalive_timeouts,
                         self._keepalive_ping_fails,
                         time.monotonic() - self._keepalive_last_ok,
                         "  DEGRADED" if self._keepalive_degraded else ""))
                print("[reconnect] %d started, %d completed"
                      % (self._reconnects_started,
                         self._reconnects_completed))
            elif self._keepalive_pings:
                print("[keepalive] %d ticks, %d round trips, NO reply yet"
                      % (self._keepalive_ticks, self._keepalive_pings))
            elif self._keepalive_ticks:
                print("[keepalive] %d ticks, first round trip not due yet"
                      % self._keepalive_ticks)
        elif lstrip in ("/identity", "/whoami"):
            self.show_identity()
        else:
            return False
        return True

    def _dispatch_smp(self, peer, lstrip):
        """SMP verification and its passphrase, /trust-reset, /smpstate."""
        # --- SMP ---
        # `/smp` is the normal verb: verify this session, asking for whatever
        # is missing.  `/smp start` still works and is documented as the
        # explicit form for anyone who already has a passphrase stored.
        if lstrip == "/smp":
            groups = getattr(self, "_groups", None)
            if peer and groups is not None and groups.owns_room(peer):
                # In a secure group: verify the whole group with its passphrase.
                groups.start_verify(peer)
            elif peer:
                self.smp_verify(peer)
            else:
                print("no --peer set")
        elif lstrip == "/smp start":
            if peer:
                self.smp_verify(peer)
            else:
                print("no --peer set")
        elif lstrip.startswith("/trust-reset"):
            rest = lstrip[len("/trust-reset"):].strip()
            self.trust_reset(rest or peer)

        elif lstrip in ("/smp-secret", "/smpsecret"):
            # No argument: prompt for it hidden. The argument form below is
            # typed in the clear, so this is the one to reach for.
            if peer:
                self._request_smp_secret(peer)
            else:
                print("usage: /smp-secret            (prompts, hidden)")
                print("       /smp-secret <jid>      (prompts, hidden)")

        elif lstrip.startswith("/smp-secret "):
            rest = lstrip[len("/smp-secret "):].strip()
            first = rest.split(" ", 1)[0]
            if "@" in first and " " in rest:
                t, sec = rest.split(" ", 1)
                self.store_smp_secret(t, sec)
                self._warn_inline_secret()
            elif "@" in first and " " not in rest:
                # A JID and nothing else: they want to be asked, hidden.
                self._request_smp_secret(first)
            elif peer:
                self.store_smp_secret(peer, rest)
                self._warn_inline_secret()
            else:
                print("usage: /smp-secret            (prompts, hidden)")
                print("       /smp-secret <jid>      (prompts, hidden)")
        elif lstrip.startswith("/smp "):
            rest = lstrip[5:].strip()
            if rest in ("start", "verify"):
                if peer:
                    self.smp_verify(peer)
            else:
                first = rest.split(" ", 1)[0]
                if "@" in first and " " in rest:
                    t, s = rest.split(" ", 1)
                    self.smp_start(t, s)
                elif peer:
                    self.smp_start(peer, rest)
                else:
                    print("usage: /smp <jid> <secret>")
        elif lstrip in ("/smpstate", "/smpstatus"):
            if not peer:
                print(_SMP + " no active peer")
            else:
                vm = self._voice_manager
                name = vm._smp_state_name(peer) if vm else "?"
                reported = ((peer, "SUCCEEDED") in self._smp_reported
                            or (peer, "SUCCEEDED") in self._smp_display_hints)
                ok = vm._smp_verified(peer) if vm else False
                print(_SMP + " peer            : %s" % _sanitise(peer, 64))
                print(_SMP + " engine state    : %s" % _sanitise(name or "-", 60))
                print(_SMP + " client recorded : %s" % reported)
                print(_SMP + " call permitted  : %s" % ok)
        else:
            return False
        return True

    def _dispatch_contacts(self, peer, lstrip):
        """Roster, subscriptions, the block list, /ping and /admin."""
        # --- Roster ---
        if lstrip in ("/roster", "/roster list"):
            self.roster_list()
        elif lstrip in ("/people", "/who"):
            self.people_list()
        elif lstrip.startswith("/add "):
            self.roster_add(lstrip[5:].strip())
        elif lstrip.startswith("/remove "):
            self.roster_remove(lstrip[8:].strip())
        # --- Subscriptions ---
        elif lstrip == "/pending":
            if self._pending_subscriptions:
                for jid in self._pending_subscriptions:
                    print(f"[sub] pending: {_sanitise(jid, 128)}")
            else:
                print("[sub] no pending subscription requests")
        elif lstrip.startswith("/accept "):
            self.accept_subscription(lstrip[8:].strip())
        elif lstrip.startswith("/deny "):
            self.deny_subscription(lstrip[6:].strip())

        # --- Block list ---
        elif lstrip.startswith("/block "):
            jid = lstrip[7:].strip()
            if jid:
                self.block_peer(jid)
            else:
                print("usage: /block <jid>")
        elif lstrip.startswith("/unblock "):
            self.unblock_peer(lstrip[9:].strip())
        elif lstrip == "/blocked":
            if self._blocked:
                for jid in sorted(self._blocked):
                    print(f"[block] {_sanitise(jid, 128)}")
            else:
                print("[block] no blocked JIDs")

        # --- Ping ---
        elif lstrip.startswith("/ping "):
            jid = lstrip[6:].strip()
            if jid:
                self.ping_peer(jid)
            else:
                print("usage: /ping <jid>")
        elif lstrip == "/admin" or lstrip.startswith("/admin "):
            parts = lstrip.split(None, 1)
            arg = parts[1].strip() if len(parts) > 1 else ""
            _tasks.spawn(self._cmd_admin(arg))
        else:
            return False
        return True

    def _dispatch_media(self, peer, lstrip):
        """Files, voice notes, trades and tips."""
        # --- File transfer (XMPP only) ---
        if lstrip.startswith("/sendfile"):
            self._cmd_sendfile(peer, lstrip[9:].strip())
        elif lstrip == "/voice" or lstrip.startswith("/voice "):
            self._cmd_voice(peer, lstrip[6:].strip())
        elif lstrip == "/transfer" or lstrip.startswith("/transfer "):
            self._cmd_transfer(lstrip[9:].strip())
        elif lstrip == "/files":
            self._cmd_files()
        elif lstrip == "/open" or lstrip.startswith("/open "):
            self._cmd_open(lstrip[5:].strip())
        elif lstrip == "/play" or lstrip.startswith("/play "):
            self._cmd_play(lstrip[5:].strip())
        elif lstrip == "/export" or lstrip.startswith("/export "):
            self._cmd_export(lstrip[7:].strip())

        # --- Trade courier (XMPP only, same as file transfer) ---
        elif lstrip == "/trade" or lstrip.startswith("/trade "):
            self._cmd_trade(peer, lstrip[6:].strip())

        # --- Tip: relay a Monero address, nothing more ---
        elif lstrip == "/setxmr" or lstrip.startswith("/setxmr "):
            self._cmd_setxmr(lstrip[7:].strip())
        elif lstrip == "/tipreply":
            self._cmd_tipreply(peer)
        elif lstrip == "/tip" or lstrip.startswith("/tip "):
            self._cmd_tip(peer, lstrip[4:].strip())
        else:
            return False
        return True

    def _dispatch_calls(self, peer, lstrip):
        """One-to-one and group calls, and the audio diagnostics."""
        # --- Voice calls ---
        if lstrip == "/call":
            if peer and self._voice_manager:
                if self._voice_blocked_by_tofu(peer):
                    return True
                _tasks.spawn(self._voice_manager.start_call(peer))
            elif not self._voice_manager:
                print("[voice] not initialized — connect first")
            else:
                print("usage: /call (set --peer first) or /call <jid>")
        elif lstrip.startswith("/call "):
            jid = _expand(self, lstrip[6:].strip())
            if jid and self._voice_manager:
                if self._voice_blocked_by_tofu(jid):
                    return True
                _tasks.spawn(self._voice_manager.start_call(jid))
            else:
                print("usage: /call <jid>")
        elif lstrip == "/answer":
            if peer and self._voice_manager:
                if self._voice_blocked_by_tofu(peer):
                    return True
                _tasks.spawn(self._voice_manager.answer_call(peer))
            else:
                print("[voice] no incoming call")
        elif lstrip == "/reject":
            if peer and self._voice_manager:
                _tasks.spawn(self._voice_manager.reject_call(peer))
        elif lstrip == "/hangup" and getattr(getattr(self, "_groups", None),
                                             "in_call", lambda: False)():
            self._groups._hangup()
        elif lstrip == "/pause":
            groups = getattr(self, "_groups", None)
            if groups is not None and groups.in_call():
                groups.pause_call()
            elif self._voice_manager and self._voice_manager.any_active_peer():
                self._voice_manager.toggle_mute(self._voice_manager.any_active_peer())
            else:
                print("[call] no call to pause")
        elif lstrip == "/hangup":
            if self._voice_manager:
                target = peer if self._voice_manager.has_active_call(peer) \
                    else self._voice_manager.any_active_peer()
                if target:
                    _tasks.spawn(self._voice_manager.end_call(target))
                else:
                    print("[voice] no active call")
            else:
                print("[voice] not initialised")
        elif lstrip == "/mute":
            if self._voice_manager:
                target = peer if self._voice_manager.has_active_call(peer) \
                    else self._voice_manager.any_active_peer()
                if target:
                    self._voice_manager.toggle_mute(target)
                else:
                    print("[voice] no active call")
        elif lstrip in ("/calls", "/callstatus"):
            if self._voice_manager:
                print(self._voice_manager.status_line())
            else:
                print("[voice] not initialised")
        elif lstrip in ("/voicedebug", "/vdebug"):
            if self._voice_manager:
                self._voice_manager.debug = not self._voice_manager.debug
                print("[voice] diagnostics %s"
                      % ("ON — call setup and 5s telemetry will be logged"
                         if self._voice_manager.debug else "off"))
                if self._voice_manager.debug:
                    for p_ in list(self._voice_manager._calls):
                        self._voice_manager._start_stats(p_)
            else:
                print("[voice] not initialised")
        elif lstrip in ("/audioprobe", "/audiobackend"):
            # Determines empirically which backend works on THIS device.
            def _probe():
                try:
                    import otrv4plus_audio as _aud
                    builtins.print("[audio] %s" % _aud.backend_summary())
                    _aud.probe(duration=2.0, verbose=True)
                except Exception as exc:
                    builtins.print("[audio] probe failed: %s"
                                   % _sanitise(str(exc), 200))
            threading.Thread(target=_probe, name="audio-probe",
                             daemon=True).start()
        elif lstrip == "/audiotest":
            _tasks.spawn(_termux._audio_selftest_async(voice_available))
        elif lstrip in ("/mask", "/mask on", "/mask off"):
            # "Mask my voice": live calls, 1:1 and group, at once
            # (otrv4plus_audio.LiveMasker; Rust live_mask.rs).
            import otrv4plus_audio as _aud
            if not _aud.live_mask_available():
                print("[voice] voice masking is not in this build's Rust core")
                return True
            on = {"/mask on": True, "/mask off": False}.get(lstrip, not _aud.live_mask_on())
            _aud.set_live_mask(on)
            print("[voice] voice mask %s" % (
                "ON: your voice is disguised in calls (low voices go up, high voices "
                "go down; a new mask each call). You are silent for the first moment "
                "of speech while it finds your pitch. It hides who you sound like, "
                "not what you say." if on else "off: calls carry your own voice"))
        else:
            return False
        return True

    def _dispatch_display(self, peer, lstrip):
        """Scrolling, the log and help."""
        # --- Scroll (Termux software keyboard fallback) ---
        if lstrip in ("/up", "/pgup", "/b"):
            scr = getattr(self, "_screen", None)
            if scr:
                scr.scroll_up(max(1, scr.rows - 3))
            else:
                print("[scroll] TUI not active")
        elif lstrip in ("/dn", "/pgdn", "/f"):
            scr = getattr(self, "_screen", None)
            if scr:
                scr.scroll_down(max(1, scr.rows - 3))
            else:
                print("[scroll] TUI not active")
        elif lstrip == "/top":
            scr = getattr(self, "_screen", None)
            if scr:
                scr.scroll_up(999999)
            else:
                print("[scroll] TUI not active")
        elif lstrip == "/bottom":
            scr = getattr(self, "_screen", None)
            if scr:
                scr.scroll_down(999999)

        # --- Log / History: in-memory scrollback (works in any mode) ---
        elif lstrip in ("/log", "/history"):
            target_peer = None
            if self.panel_manager is not None:
                active = self.panel_manager.active_panel
                target_peer = self._tui_jid_by_label.get(active) if active else None
            if not target_peer:
                target_peer = peer or self.peer
            if not target_peer:
                print("[log] no active conversation — set --peer or open a tab first")
            elif self.channel_log is None:
                print("[log] channel log not available (otrv4plus_log.py not found)")
            else:
                history = self.channel_log.read_recent(target_peer, n=50000)
                builtins.print(
                    f"\n[log] ═══ {len(history)} entries for "
                    f"{_sanitise(target_peer, 128)} ═══"
                )
                for entry in history:
                    if "|" in entry:
                        ts, body = entry.split("|", 1)
                        builtins.print(f"  {ts}  {body}")
                    else:
                        builtins.print(f"  {entry}")
                builtins.print(f"[log] ═══ end ({len(history)} entries) ═══\n")

        # --- Help ---
        elif lstrip in ("/help", "/?"):
            self.show_help()
        else:
            return False
        return True
