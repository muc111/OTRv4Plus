# OTRv4Plus desktop

This is the Android app's interface, built for a Linux desktop and for a Qubes
qube with no network. It uses Compose for Desktop with Material 3, the Android
app's dark purple theme, and a two-pane layout: a list on the left and the
conversation on the right.

![A verified conversation](docs/chat.jpg)

![An encrypted group: verification and members](docs/group.jpg)

The screenshots come from `gradle test`, which renders the app driven by
a scripted engine (CI uploads them on every change).

```
┌──────────── this window (JVM, Compose) ────────────┐  JSON lines   ┌──── engine process (Python + Rust) ────┐
│ screens, dialogs, the Android chat rules           │ ───────────▶  │ desktop_bridge.host                    │
│ (ChatState, Verification, CallUi, ...)             │ ◀───────────  │  → android_bridge (OtrApp, controller) │
│ NO keys, NO cryptography                           │   stdin/out   │  → otrv4_core (Rust): every key, every │
└────────────────────────────────────────────────────┘               │    cipher, every proof                 │
                                                                     └────────────────────────────────────────┘
```

* **The window is a separate process from the keys.** The GUI starts the
  engine (`desktop_bridge/host.py`) as a child process, sends it commands,
  and shows the events it reports. It never holds an identity key, a
  ratchet, a session secret or a group key. The only secrets that pass
  through it are the ones you type, the account password and an SMP
  passphrase, and those go straight to the engine. A bug in the user
  interface layer (Compose, Skia, the JVM) therefore cannot read your keys.
* **One engine everywhere.** The engine process runs the same Python and
  Rust as the Android app (through Chaquopy) and as the Termux/Ubuntu
  terminal client. It talks the same wire protocol, so the desktop app,
  the APK and Termux all talk to each other.
* **Shared rules, not copied ones.** About 75 plain-Kotlin files from the
  Android app are compiled straight from `android/` (see the
  `sharedFromAndroid` list in `build.gradle.kts`). They cover:
  * the engine models and events (`OtrCore.kt`);
  * the chat state machine (`ChatState.kt`);
  * the security wording and badges;
  * when verification, calls and files are offered;
  * the connection problem lines;
  * the theme tokens.

  `tests/test_desktop_bridge.py` checks that those files stay free of
  Android imports. It also checks that the desktop reads every engine
  event the same way the Android bridge does.

## Status

Working now:

* **Sign-in**, with the same status wording as the Android Connect screen.
* **Chats**: security badges, unread counts and contact pictures.
* **Conversations**:
  * every message is labelled encrypted or plaintext, with queued and
    failed sends marked;
  * automatic OTRv4+, with handshake progress shown;
  * **Encrypt**;
  * **Verify** (SMP): start a verification or answer one;
  * **Call**, behind the engine's gate, which gives its reason when it
    refuses; answer and hang up;
  * **Files**: a picker, a choice to strip hidden information, and
    accept or decline with progress;
  * **Open** on a received file: the in-app viewer, with the Android
    viewer's three tabs (File, Metadata, Hidden content) and Save to….
    Pictures and text are shown; other kinds are not opened, and their
    Metadata and Hidden content tabs still work.
* **Profiles**: click a contact's picture or name to see their XMPP
  profile (read-only). Settings has your own picture and profile:
  * your picture is cut to a square, scaled to 96 px and re-encoded
    before it is published;
  * the profile fields are the ones `android_bridge/profile.py` defines;
  * the screen says that a profile is public.
* **Pictures**: contacts' avatars are built here from pixels that the
  engine's bounded decoder has already decoded. A received picture is
  decoded only when you click **Open** on it (never on arrival), from a
  transient decrypted copy that is deleted when the viewer closes: a PNG
  or GIF by Java's own readers, a JPEG or WebP by the system's `djpeg` or
  `dwebp` in a separate program, sandboxed by bubblewrap where it works --
  never by Skia's built-in decoders (docs/SECURITY_ISSUES.md I8).
* **Encrypted groups**, working the same way as the Android app:
  * **Verify group**: the group's creator starts it and sets the
    passphrase then; each member types it and runs the full OTRv4+ SMP
    with the creator, who vouches for each success (minutes, not hours,
    for a large group); progress and a time estimate. One attempt per
    member: whoever's passphrase did not match stays unverified, and the
    creator can remove them all at once ("Remove N who failed verification");
  * **Call the group** once members are verified;
  * when someone calls: **Join**;
  * during a call: **Pause** and **Hang up**;
  * a members panel that stays readable at 100 members: a summary line,
    search, sections by verification with counts; invite over OTRv4+,
    remove (the creator only, and it asks), verify members, leave, and
    delete for everyone.
* **Delete chat**: right-click a chat in the list (**Delete chat…**), or
  click the bin in the open chat's header, and confirm. It works as on
  Android ([docs/ANDROID_CHAT_DELETION.md](../docs/ANDROID_CHAT_DELETION.md)):
  * the conversation's messages go from this window, and the contact stays;
  * a plain room you are in can be left at the same time, never destroyed;
  * nothing is deleted on the server, and the notice says what the server
    keeps;
  * the desktop keeps no history on disk, so a contact still on your
    contact list gets an empty row back the next time the app starts.
* **People**: contacts and subscription requests.
* **Rooms**: join a room, create an encrypted MLS group, accept group
  invites.
* **Notifications**, under the Android rules:
  * they say "New message", "N new messages" or "Incoming call", and
    never who or what;
  * messages are announced only while the window is not in front;
    calls (1:1 and group) are announced always;
  * delivered with `notify-send`, which dom0 shows on Qubes.
* **Settings**: fingerprint, theme, joining group calls automatically,
  and Wipe & Exit.

Chat history is kept in memory only, by choice: nothing is written to
disk.

## Install on Linux

On Linux (x86_64), from one line. The installer finds out which system it is
on and installs everything the app needs, the I2P router (i2pd) included,
then starts the router if none is running. It knows Ubuntu 24.04+ and
Debian 13+ (apt), Arch Linux and CachyOS (pacman), Fedora (dnf), openSUSE
(zypper) and Void Linux (xbps), and the systems built on them. Anywhere
else it checks what is installed and names what is missing. Everything is
built from source on your machine; nothing prebuilt is downloaded except
the toolchains. The lines work in bash and in fish (CachyOS's shell):

```bash
# Ubuntu / Debian. dev (newest; matches the current Android test APK):
sudo apt install -y git && git clone -b dev https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
# Ubuntu / Debian. main (the last stable release):
sudo apt install -y git && git clone -b main https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
# Arch Linux / CachyOS:
sudo pacman -S --needed git && git clone -b dev https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
sudo pacman -S --needed git && git clone -b main https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
# Fedora:
sudo dnf install -y git && git clone -b dev https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
sudo dnf install -y git && git clone -b main https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
# openSUSE:
sudo zypper install -y git && git clone -b dev https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
sudo zypper install -y git && git clone -b main https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
# Void Linux:
sudo xbps-install -Sy git && git clone -b dev https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
sudo xbps-install -Sy git && git clone -b main https://github.com/muc111/OTRv4Plus.git ~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh
```

Pick one line: the first of each pair clones `dev`, the second `main`.
Any other Linux: install git, then run the `git clone … && bash …` part.

Not yet: macOS, Linux on ARM (aarch64) or another processor, and Linux with
musl (Alpine). The app's graphics library (Skia) is native code built for
glibc, and the build accepts only the jars listed in
`gradle/verification-metadata.xml`, which lists Skia for Linux x86_64 only.
On macOS the app also lacks a sound path (its calls use PulseAudio's
`parec`/`pacat`) and notifications (`notify-send`). Systems whose own
packages are not installed one at a time (Fedora Silverblue, Kinoite and
Bazzite, SteamOS, openSUSE Aeon) are sent to a distrobox container. In each
case the installer says why and stops before it installs anything. Windows
is not a target.

Both ends of a conversation need the same protocol: v3 since rc.214
(2026-11-29), and a clone from before that is refused by current builds. Already have the clone? `bash ~/OTRv4Plus/desktop/install.sh`.
Running it again later pulls the branch you are on and rebuilds; keys and
settings in `~/.otrv4plus` stay. Switch branch with
`git fetch origin dev && git checkout dev` (or `git checkout main`), then run it again.
`--no-run` installs without starting the app.

[`install.sh`](install.sh) says in its first lines what it changes; read it first if
you like. It asks for sudo (or doas) at the start, before the build, so it
can be left running after that. It:

1. installs the packages it needs:
   * apt: `git python3 python3-venv python3-dev build-essential curl
     libopus0 pulseaudio-utils libnotify-bin libjpeg-turbo-progs webp
     bubblewrap`;
   * pacman: `git python base-devel curl opus libpulse libnotify
     libjpeg-turbo libwebp-utils bubblewrap`, and `rust` if `cargo` is
     missing. It never runs `pacman -Sy` (a partial
     upgrade): if pacman cannot download a package, update the system with
     `sudo pacman -Syu` and run it again;
   * dnf: `git python3 python3-devel gcc opus pulseaudio-utils libnotify
     libjpeg-turbo-utils libwebp-tools bubblewrap`, and `curl` if it is
     missing;
   * zypper: `git python3 python3-devel gcc libopus0 pulseaudio-utils
     libnotify-tools libjpeg-turbo libwebp-tools bubblewrap`, and `curl` if
     it is missing;
   * xbps: `git python3 python3-devel base-devel curl opus
     pulseaudio-utils libnotify libjpeg-turbo-tools libwebp-tools
     bubblewrap`;
   * anywhere else: nothing. It checks for git, Python and its development
     files, a C compiler, curl (or Rust) and JDK 21, and names any that are
     missing (on Gentoo, with the `emerge` line). Calls also need libopus
     and `parec`/`pacat`; `Rust/build.sh` says when they are missing.

   `djpeg` and `dwebp` (libjpeg-turbo's and libwebp's tools) show the JPEG
   and WebP pictures others send: the app runs them as separate programs,
   inside bubblewrap's sandbox where it works, rather than decoding the
   pictures itself (docs/SECURITY_ISSUES.md I8). Without them such a
   picture's preview says which is missing; its other tabs still work.

   Python's development files (`python3-dev`, `python3-devel`) are there
   for `libpython3.X.so`, which the Rust core links when `Rust/build.sh`
   runs its tests; Arch's `python` has it;
2. installs a JDK 21 if there is none: `openjdk-21-jdk`, `jdk21-openjdk`,
   `java-21-openjdk-devel` or `openjdk21`. Recent Fedora releases no longer
   package JDK 21, and Fedora's newer JDK cannot run the build. There it
   installs Temurin 21 from the Adoptium repository that Fedora provides,
   and enables that repository so that Temurin updates with the system:

   ```bash
   sudo dnf install -y adoptium-temurin-java-repository
   sudo dnf config-manager setopt adoptium-temurin-java-repository.enabled=1
   sudo dnf install -y temurin-21-jdk
   ```
3. installs i2pd, the I2P router, if no router is running, and starts it,
   at every boot too (systemd or runit). "Running" means an i2pd or Java
   I2P process, or anything on 127.0.0.1:7656, the SAM bridge the app
   uses. Fedora no longer packages i2pd: there it comes from i2pd's own
   COPR repository, the one i2pd's install guide names for Fedora
   (`sudo dnf copr enable supervillain/i2pd`). A masked `i2pd.service` is
   never started: a machine that hosts the server runs its own router and
   keeps the stock one masked. To keep i2pd off for good, mask it:
   `sudo systemctl mask i2pd`. The first time, i2pd takes a few minutes to
   join the I2P network;
4. installs Rust with rustup if `cargo` is missing (Debian's and Ubuntu's
   `rustc` is too old; with pacman, Arch's own `rust` instead). A rustup
   with no toolchain chosen gets `rustup default stable`;
5. runs `Rust/build.sh`: the Rust core and the engine's `.venv`, ending with
   `BUILD OK`;
6. builds the app with the Gradle wrapper (`desktopLib`) on JDK 21, even
   when the default `java` is newer (Gradle 8.14 does not run on a JDK
   newer than 24); every jar is checked against
   `gradle/verification-metadata.xml`;
7. adds `~/.local/bin/otrv4plus-desktop` and an "OTRv4+" menu entry, then
   starts the app.

The menu entry works at once. Typing `otrv4plus-desktop` works once
`~/.local/bin` is on your PATH: Ubuntu adds it when you next log in, and in
fish you run `fish_add_path ~/.local/bin` once. The installer says which,
when it is missing.

CI runs the same script on GitHub's Ubuntu 24.04 runner (`desktop.yml`,
`install`; with i2pd masked, so that GitHub's machine never runs a router),
and in clean Ubuntu 24.04, Debian 13, Arch Linux, Fedora, openSUSE
Tumbleweed and Void Linux containers, started from fish; on Arch a newer
JDK is the default java (`install-distros`).

## Sending a diagnostic report

**Settings → Diagnostics → Save diagnostic report** writes
`~/Downloads/otrv4plus-log-<date>-<time>.txt` (or the home folder when there
is no Downloads), readable by you only. It is the same redacted report the
Android app's "Save error log" writes: connection steps, call and audio
statistics, and error codes. It contains no keys, passwords or messages, and
every account, contact and address is replaced with a label such as `user-A`.
The event history is held in memory only, so save the report before you
close the app.

## Build and run

```sh
cd desktop
gradle desktopLib        # jars in build/desktop-lib
OTRV4PLUS_ENGINE="python3 -s -m desktop_bridge.host" \
  java -cp 'build/desktop-lib/*' org.otrv4plus.desktop.MainKt   # run from the repo root
```

Set `OTRV4PLUS_ENGINE` to the command that starts the engine. The packaged
default is `/usr/lib/otrv4plus/otrv4plus-engine`.

`gradle test` drives the app against a scripted engine, covering sign-in,
receiving, sending and the boundary rules. It also renders each screen to
`build/screens/*.png` with no display needed. CI
(`.github/workflows/desktop.yml`) runs it on every change and uploads the
screens as the `desktop-screens` artifact.

## Versions

Compose Multiplatform 1.7.3 with Kotlin 2.0.21. The Android app is on
Kotlin 2.5.0 (rc.236; it moved past 2.4.20 for CVE-2026-53914, in the Kotlin
Gradle plugin's build cache). The desktop app cannot follow yet: Kotlin 2.4
refuses `ComposeFeatureFlag.StrongSkipping.disabled()`, and this UI is
redrawn through `AppModel.revision` with strong skipping off (see
`build.gradle.kts`). It moves once every model read observes the revision,
as the Android `ChatViewModel`'s do, and that has been tried on a desktop.
Meanwhile the CVE is out of reach here because no desktop build turns
Gradle's build cache on (`tests/test_desktop_build_cache_off.py`;
docs/SECURITY_ISSUES.md D6).

Two repositories are used:

* Maven Central, for Compose, Skia and kotlinx;
* Google's Maven, restricted to `androidx.*` (Compose for Desktop's JVM
  builds of `androidx.collection`, `androidx.annotation` and
  `androidx.lifecycle` are published only there).

The offline Qubes build takes every jar from the cache the fetch step built.
Each jar is checked against `gradle/verification-metadata.xml`, which holds
the SHA-256 of 125 components. CI wrote it. A strict build in a second
environment, which fetched its Maven Central jars over a different path,
matched every one of them.

On Qubes, `qubes/packaging/build-desktop.sh` builds the
`otrv4plus-desktop` package offline. `qubes/README.md` covers the rest of
the setup.
