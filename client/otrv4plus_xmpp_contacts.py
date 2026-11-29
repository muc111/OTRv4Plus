# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The XMPP client's contacts: the roster, who is around, blocking, ping.

A mixin of OTRv4PlusXMPP (otrv4plus_xmpp.py), behind /roster, /people,
/add, /remove, /accept, /deny, /block, /unblock, /ping and /status."""
import otrv4plus_tasks as _tasks
from otrv4plus_term import print, _sanitise  # noqa: A004 (the client's print)


class ContactsMixin:
    """Contacts and their status. Mixed into OTRv4PlusXMPP."""

    # -------------------------------------------------------------------------
    # Roster management
    # -------------------------------------------------------------------------

    def roster_list(self):
        """Display all roster contacts with subscription state."""
        try:
            roster = self.client_roster
            entries = [jid for jid in roster if jid != self.boundjid.bare]
            if not entries:
                print("[roster] no contacts")
                return
            print(f"[roster] {len(entries)} contact(s):")
            for jid in sorted(entries):
                item = roster[jid]
                sub = item["subscription"]
                name = item["name"] or jid
                groups = ", ".join(item["groups"]) or "none"
                print(f"[roster]   {name} ({jid})  sub={sub}  groups={groups}")
        except Exception as e:
            print(f"[roster] error: {e}")

    def people_list(self):
        """Who is in the OTRv4Plus Welcome room right now -- the easy way to
        find someone to add, message or invite to a group.

        Every app and terminal shows itself online by joining this room, so
        its occupant list is the shared directory. The room is non-anonymous,
        so each occupant's address is readable here; this reads them straight
        from slixmpp's room roster (the same source the apps' People view uses
        on Android, `transport_welcome`) and says what you can do with each.
        """
        room = getattr(self, "_welcome_room", "")
        try:
            muc = self.plugin["xep_0045"]
        except Exception:
            muc = None
        if not room or muc is None:
            print("[people] not in the Welcome room (started with --no-welcome, "
                  "or it is still joining). /roster lists your own contacts.")
            return
        try:
            roster = self.client_roster
        except Exception:
            roster = {}
        me = self._own_bare or str(self.boundjid.bare)
        seen, rows = set(), []
        try:
            nicks = list(muc.get_roster(room) or [])
        except Exception:
            nicks = []
        for nick in nicks:
            try:
                real = str(muc.get_jid_property(room, nick, "jid") or "")
            except Exception:
                real = ""
            bare = real.split("/", 1)[0].strip()
            if not bare or bare == me or bare in seen:
                continue
            seen.add(bare)
            try:
                is_contact = bare in roster
            except Exception:
                is_contact = False
            rows.append((str(nick), bare, is_contact))
        if not rows:
            print("[people] nobody else is in the Welcome room yet. When an app "
                  "or terminal signs in, they show here.")
            return
        print("[people] in the OTRv4Plus Welcome room (%d):" % len(rows))
        for nick, bare, is_contact in sorted(rows, key=lambda r: r[1]):
            mark = "contact" if is_contact else "not a contact — /add %s" % bare
            print("[people]   %s  (%s) — %s"
                  % (_sanitise(nick, 64), _sanitise(bare, 128), mark))
        print("[people] /add <jid> to add a contact; then /to <name> to message, "
              "or /group invite <room> <jid> to invite into a group.")

    def roster_add(self, jid):
        """Add a JID to the roster and send a subscription request."""
        jid = jid.strip()
        if not jid or "@" not in jid:
            print(f"[roster] invalid JID: {_sanitise(jid, 128)}")
            return
        try:
            self.update_roster(jid)
            self.send_presence_subscription(pto=jid)
            print(f"[roster] added {jid} and sent subscription request")
        except Exception as e:
            print(f"[roster] add error: {e}")

    def roster_remove(self, jid):
        """Remove a JID from the roster."""
        jid = jid.strip()
        if not jid or "@" not in jid:
            print(f"[roster] invalid JID: {_sanitise(jid, 128)}")
            return
        async def _do():
            try:
                await self.del_roster_item(jid)
                print(f"[roster] removed {jid}")
            except Exception as e:
                print(f"[roster] remove error: {e}")
        _tasks.spawn(_do())

    def accept_subscription(self, jid):
        """Approve a pending subscription request."""
        jid = jid.strip()
        if jid not in self._pending_subscriptions:
            print(f"[sub] no pending request from {_sanitise(jid, 128)}")
            return
        self.send_presence(pto=jid, ptype="subscribed")
        self.send_presence(pto=jid, ptype="subscribe")
        self.send_presence(pto=jid)
        self._pending_subscriptions.pop(jid, None)
        print(f"[sub] accepted subscription from {jid}")

    def deny_subscription(self, jid):
        """Deny a pending subscription request."""
        jid = jid.strip()
        if jid not in self._pending_subscriptions:
            print(f"[sub] no pending request from {_sanitise(jid, 128)}")
            return
        self.send_presence(pto=jid, ptype="unsubscribed")
        self._pending_subscriptions.pop(jid, None)
        print(f"[sub] denied subscription from {jid}")

    # -------------------------------------------------------------------------
    # Block list
    # -------------------------------------------------------------------------

    def block_peer(self, jid):
        jid = jid.strip()
        self._blocked.add(jid)
        print(f"[block] {_sanitise(jid, 128)} blocked (session-local)")

    def unblock_peer(self, jid):
        jid = jid.strip()
        if jid in self._blocked:
            self._blocked.discard(jid)
            print(f"[block] {_sanitise(jid, 128)} unblocked")
        else:
            print(f"[block] {_sanitise(jid, 128)} was not blocked")

    # -------------------------------------------------------------------------
    # XMPP Ping (XEP-0199)
    # -------------------------------------------------------------------------

    def ping_peer(self, jid):
        """Send an XMPP ping to a peer and print the round-trip time."""
        from slixmpp.exceptions import IqError, IqTimeout

        async def _do():
            try:
                rtt = await self.plugin["xep_0199"].async_ping(jid, timeout=30)
                print(f"[ping] {_sanitise(jid, 128)}: {rtt * 1000:.0f}ms")
            except IqError as e:
                print(f"[ping] {_sanitise(jid, 128)}: error ({e.condition})")
            except IqTimeout:
                print(f"[ping] {_sanitise(jid, 128)}: timeout (30s)")
            except Exception as e:
                print(f"[ping] {_sanitise(jid, 128)}: failed ({e})")
        _tasks.spawn(_do())

    # -------------------------------------------------------------------------
    # Status
    # -------------------------------------------------------------------------

    def show_status(self, peer):
        try:
            enc = self.otr.has_encrypted_session(peer)
        except Exception:
            enc = False
        trusted = False
        try:
            trusted = self.otr.is_peer_trusted(peer)
        except Exception:
            pass
        has_secret = False
        try:
            has_secret = self.otr.has_stored_smp_secret(peer)
        except Exception:
            pass
        blocked = peer in self._blocked
        pending_sub = peer in self._pending_subscriptions
        print(
            f"[status] {peer}:\n"
            f"  encrypted      : {enc}\n"
            f"  trusted        : {trusted}\n"
            f"  smp_secret     : {has_secret}\n"
            f"  blocked        : {blocked}\n"
            f"  pending_sub    : {pending_sub}"
        )
