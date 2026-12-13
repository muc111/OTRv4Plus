<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- Copyright (C) 2025-2026 muc111 -->

# MUC7: seven design goals

The author's handle, muc111, is binary for 7: **MUC7**, Multi-User Chat with
seven design goals, inspired by OTRv4. They are goals, not guarantees: what has
been tested on devices is in the [README](../README.md), and the security status
in [SECURITY.md](../SECURITY.md).

| # | Goal | How |
|---|------|-----|
| 1 | Network privacy | I2P by default, with the router built into the app. Tor or TLS only if you choose them; a connection never falls back from one to another. |
| 2 | End-to-end encryption | 1:1 chats: OTRv4+. Groups: MLS. The server never sees content. |
| 3 | Post-quantum key exchange | X448 + ML-KEM-1024 (hybrid); AES-256-GCM for content. |
| 4 | Forward secrecy | A double ratchet for 1:1 chats; new MLS epochs for groups. |
| 5 | Deniability where the protocol allows it | 1:1 only: the handshake carries no long-term signature, and message keys can be published afterwards. Groups are not deniable: every message is signed (Ed448 + ML-DSA-87, both must verify); retired signing keys are published. |
| 6 | Group consistency | Every member is on the same MLS membership and epoch, or the message is refused. |
| 7 | Call security | Calls are encrypted end to end and rekeyed every 120 s: 1:1 calls from the OTRv4+ session (X448 + ML-KEM-1024), group calls by moving to a new MLS epoch. |
