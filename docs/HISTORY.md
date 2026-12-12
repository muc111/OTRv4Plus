<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- Copyright (C) 2025-2026 muc111 -->

# History

I started OTRv4+ in March 2025. I design it and make its architecture and
security decisions: OTRv4 extended with post-quantum keys, a Rust core that
holds the keys, and XMPP over I2P on servers people run themselves. I also
debug it and test releases on real devices. The code is written with AI
models.

## From an IRC prototype to a messenger

- **2025: Python on IRC.** About ten months of prototypes: an OTRv4-style
  client on P-521 (v4.8.1), then Ed448/X448 (v8.1.0), then the OTRv4
  handshake with IRC fragmentation (v11.0.0). The code came from the free
  tiers of Claude, ChatGPT, Grok and DeepSeek, copied in by hand. For months
  none of them could get the handshake (DAKE1–3) or SMP working; I kept
  debugging until an updated Claude model did.
- **Post-quantum on IRC.** Adding ML-KEM stretched a handshake to as long as
  15 minutes (4–6 without it), because IRC splits large keys into many
  short, rate-limited lines.
- **Python to Rust.** Python cannot reliably wipe secrets from memory, so I
  moved the secret handling into a Rust core: the ratchet first (already in
  the first commit, 2026-04-04), then the handshake and SMP (April 2026),
  ring signatures and ML-KEM (May).
- **XMPP (June 2026).** Moving from IRC to XMPP brought the same handshake
  under a minute.
- **Apps.** An Android app from August 2026, with voice (August) and MLS
  groups (September), then a desktop app on the same engine (October).
  Since August 2026, Claude Code has worked directly on this repository.

Grok also drew the app icon ([ASSETS.md](ASSETS.md)). The Git history begins
on 2026-04-04; the earlier prototypes are not in this repository.
