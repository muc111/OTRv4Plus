#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
#
# Build and install the OTRv4+ desktop app from the source in this clone, on
# Linux (x86_64): Ubuntu 24.04+ / Debian 13+ (apt), Arch Linux and CachyOS
# (pacman), Fedora (dnf), openSUSE (zypper), and any other distribution
# that has what it needs. Not macOS or Windows. Nothing prebuilt is
# downloaded: the Rust core, the Python engine and the app are all built
# here, on your machine.
#
# Run from a clone (the README has the one-liner that clones and runs this):
#   bash desktop/install.sh            # install, then start the app
#   bash desktop/install.sh --no-run   # install only
# It is a bash script: start it with bash from any shell, fish included.
#
# Re-running it updates: it pulls, rebuilds and keeps your keys and settings
# (they live in ~/.otrv4plus, outside the repository).
#
# What it changes outside this clone:
#   - packages (asks for your sudo password):
#       apt:    git python3 python3-venv python3-dev build-essential curl
#               libopus0 pulseaudio-utils openjdk-21-jdk i2pd
#       pacman: git python base-devel curl opus libpulse jdk21-openjdk i2pd
#               libnotify, and rust if cargo is missing
#       dnf:    git python3 python3-devel gcc opus pulseaudio-utils libnotify
#       zypper: git python3 python3-devel gcc libopus0 pulseaudio-utils
#               libnotify-tools
#       and with dnf and zypper, curl if missing, java-21-openjdk-devel if
#       no JDK 21 is installed (this Fedora may not package it: the error
#       then says how to install Temurin 21), and i2pd where it is packaged
#     Another package manager: none. It checks for git, Python and its
#     development files, a C compiler, curl or Rust, and JDK 21, and names
#     any that are missing.
#   - Rust from rustup in ~/.cargo if cargo is missing (pacman installs
#     Arch's instead), or `rustup default stable` if rustup has no toolchain
#   - ~/.local/bin/otrv4plus-desktop, a menu entry in
#     ~/.local/share/applications/otrv4plus-desktop.desktop and its icon in
#     ~/.local/share/icons/hicolor/192x192/apps/otrv4plus.png
set -euo pipefail

RUN=1
for arg in "$@"; do
    case "$arg" in
        --no-run) RUN=0 ;;
        -h|--help) sed -n '2,/^[^#]/{/^#/p;}' "$0"; exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
step() { printf '\n==> %s\n' "$*"; }
die() { printf '\nINSTALL FAILED: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || die "run this as your own user, not root (it asks for sudo when it needs it)"

# Checked before anything is installed. The app's graphics library (Skia,
# through skiko) is native code, one jar per platform, and the build takes
# no jar that gradle/verification-metadata.xml does not list: today that is
# Linux on x86_64 only.
case "$(uname -s)" in
    Linux) ;;
    Darwin) die "macOS is not supported yet: the app's calls use PulseAudio (parec/pacat), its notifications notify-send, and its build is verified for Linux's libraries only" ;;
    *) die "the desktop app runs on Linux only, and this is $(uname -s)" ;;
esac
case "$(uname -m)" in
    x86_64) skiko=linux-x64 ;;
    aarch64|arm64) skiko=linux-arm64 ;;
    *) skiko="linux-$(uname -m)" ;;
esac
grep -q "\"skiko-awt-runtime-$skiko\"" "$REPO/desktop/gradle/verification-metadata.xml" \
    || die "the desktop app cannot be built on $(uname -m) yet: desktop/gradle/verification-metadata.xml lists no Skia library for $skiko, and the build takes no jar it does not list"

# A JDK 21, not whichever java is the default: Gradle 8.14 does not run on a
# JDK newer than 24, which a rolling system (Arch, Tumbleweed) may have as
# its default. JAVA_HOME if it is one; then where the packages below put it
# (Arch, Fedora: java-21-openjdk; Debian, Ubuntu: java-21-openjdk-<arch>;
# openSUSE: lib64/jvm); then any other in those directories; then the
# default javac's, if that is 21. (Matched anywhere in the output: a
# JAVA_TOOL_OPTIONS setting adds a "Picked up" line before it. And never
# an empty JAVA_HOME: "/bin/javac" is the default javac where /bin is /usr/bin.)
is_jdk21() {
    [ -n "$1" ] && [ -x "$1/bin/javac" ] \
        && case "$("$1/bin/javac" -version 2>&1)" in *"javac 21"*) true ;; *) false ;; esac
}
find_jdk() {
    local jdk
    for jdk in "${JAVA_HOME:-}" /usr/lib/jvm/java-21-openjdk /usr/lib/jvm/java-21-openjdk-* \
               /usr/lib64/jvm/java-21-openjdk /usr/lib/jvm/* /usr/lib64/jvm/*; do
        if is_jdk21 "$jdk"; then JAVA_HOME="$jdk"; return 0; fi
    done
    command -v javac >/dev/null || return 1
    jdk="$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")"
    is_jdk21 "$jdk" && JAVA_HOME="$jdk"
}

step "Installing system packages"
# Python's development files (python3-dev, python3-devel) are libpython3.X.so,
# which the Rust core links when build.sh runs its tests; Arch's python has it.
if command -v apt-get >/dev/null; then
    # Debian, Ubuntu and systems built on them.
    sudo apt-get update -qq
    sudo apt-get install -y git python3 python3-venv python3-dev build-essential curl \
        libopus0 pulseaudio-utils openjdk-21-jdk i2pd
elif command -v pacman >/dev/null; then
    # Arch Linux and systems built on it (CachyOS). parec and pacat are in
    # libpulse; notify-send, which the app's notifications use, in libnotify.
    # Arch's Rust is current, so it comes from pacman when cargo is missing
    # (not when rustup is installed: the two packages conflict). -S and never
    # -Sy: fresh package lists without the upgrade are a partial upgrade.
    pkgs=(git python base-devel curl opus libpulse jdk21-openjdk i2pd libnotify)
    command -v cargo >/dev/null || [ -x "$HOME/.cargo/bin/cargo" ] || pkgs+=(rust)
    sudo pacman -S --needed --noconfirm "${pkgs[@]}" \
        || die "pacman could not install ${pkgs[*]}. If it could not download them, update the system first (sudo pacman -Syu), then run this again"
elif command -v dnf >/dev/null || command -v zypper >/dev/null; then
    # Fedora (dnf) and openSUSE (zypper), and systems built on them. curl
    # only when it is missing: Fedora's curl-minimal provides it too, and
    # conflicts with curl. The JDK only when no JDK 21 is installed: the
    # current Fedora no longer packages it, so the error says how to install
    # Temurin 21 from the Adoptium repository that Fedora provides. i2pd on
    # its own, last: not every release packages it, and the app works with
    # any I2P router.
    if command -v dnf >/dev/null; then
        pm=(dnf install -y)
        pkgs=(git python3 python3-devel gcc opus pulseaudio-utils libnotify)
        no_jdk="dnf could not install java-21-openjdk-devel, the JDK 21 the app's build needs: recent Fedora releases no longer package it. Install Temurin 21 from the Adoptium repository that Fedora provides, then run this again:
    sudo dnf install -y adoptium-temurin-java-repository
    sudo dnf install -y --enablerepo=adoptium-temurin-java-repository temurin-21-jdk"
    else
        pm=(zypper --non-interactive install)
        pkgs=(git python3 python3-devel gcc libopus0 pulseaudio-utils libnotify-tools)
        no_jdk="zypper could not install java-21-openjdk-devel: install a JDK 21 yourself, then run this again"
    fi
    command -v curl >/dev/null || pkgs+=(curl)
    sudo "${pm[@]}" "${pkgs[@]}" || die "${pm[0]} could not install ${pkgs[*]}"
    find_jdk || sudo "${pm[@]}" java-21-openjdk-devel || die "$no_jdk"
    sudo "${pm[@]}" i2pd \
        || echo "(no i2pd package here: install an I2P router yourself, i2pd or another)"
else
    # Any other distribution: nothing is installed. Stop now, before the long
    # build, if something it needs is missing.
    need=()
    command -v git >/dev/null || need+=(git)
    if command -v python3 >/dev/null; then
        python3 -c 'import os, sysconfig as s
raise SystemExit(not os.path.exists(os.path.join(s.get_config_var("LIBDIR") or "", s.get_config_var("LDLIBRARY") or "")))' \
            2>/dev/null || need+=("Python's development files (libpython)")
    else
        need+=("Python 3.12+ with venv and its development files")
    fi
    command -v cc >/dev/null || command -v gcc >/dev/null || command -v clang >/dev/null \
        || need+=("a C compiler")
    command -v cargo >/dev/null || [ -x "$HOME/.cargo/bin/cargo" ] || command -v curl >/dev/null \
        || need+=("curl (or Rust 1.91+)")
    find_jdk || need+=("JDK 21")
    if [ "${#need[@]}" -gt 0 ]; then
        list="$(printf ', %s' "${need[@]}")"
        die "no apt, pacman, dnf or zypper here, so nothing was installed. Install ${list#, } with your package manager, then run this again"
    fi
    echo "(no apt, pacman, dnf or zypper: using what is installed. For calls the app also needs libopus and parec/pacat; for I2P, a router such as i2pd)"
fi
find_jdk || die "no JDK 21 found. Install it: openjdk-21-jdk (apt), jdk21-openjdk (pacman), java-21-openjdk-devel (dnf, zypper)"
export JAVA_HOME
echo "JDK: $JAVA_HOME"

step "Checking Rust"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
if ! command -v cargo >/dev/null; then
    # From rustup: Debian's and Ubuntu's rustc is too old for the core, and
    # rustup's is current everywhere. (pacman installed Arch's above.)
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    . "$HOME/.cargo/env"
fi
# A rustup installed by the package manager has no toolchain until one is
# chosen, and its cargo does not start until then.
if ! cargo --version >/dev/null 2>&1 && command -v rustup >/dev/null; then
    rustup default stable
fi
cargo --version

step "Updating the source"
cd "$REPO"
if [ -z "$(git status --porcelain --untracked-files=no)" ]; then
    git pull --ff-only || echo "(could not pull; building what is here)"
else
    echo "(local changes in $REPO: not pulling; building what is here)"
fi
git log -1 --format='building %h from %ad'

step "Building the Rust core and the engine (ends with BUILD OK)"
(cd Rust && bash build.sh)

step "Building the desktop app (JDK $JAVA_HOME)"
(cd desktop && ../android/gradlew --no-daemon -q -p . desktopLib)

step "Adding the launcher and menu entry"
ICONDIR="$HOME/.local/share/icons/hicolor/192x192/apps"
mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications" "$ICONDIR"
install -m 644 "$REPO/android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png" "$ICONDIR/otrv4plus.png"
LAUNCHER="$HOME/.local/bin/otrv4plus-desktop"
cat > "$LAUNCHER" <<EOF
#!/bin/sh
# Written by desktop/install.sh. Starts the app built in $REPO.
cd "$REPO" || exit 1
export OTRV4PLUS_ENGINE="$REPO/.venv/bin/python -s -m desktop_bridge.host"
export PYTHONMALLOC=malloc
exec "$JAVA_HOME/bin/java" -cp "$REPO/desktop/build/desktop-lib/*" org.otrv4plus.desktop.MainKt "\$@"
EOF
chmod 755 "$LAUNCHER"
cat > "$HOME/.local/share/applications/otrv4plus-desktop.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=OTRv4+
Comment=End-to-end encrypted chat over I2P
Exec=$LAUNCHER
Icon=otrv4plus
# Java names its window after the main class; this is how the desktop matches
# the window to this entry (and shows this icon, not a generic one).
StartupWMClass=org-otrv4plus-desktop-MainKt
Terminal=false
Categories=Network;InstantMessaging;
EOF

step "Done"
echo "Start it from your applications menu (OTRv4+) or with: otrv4plus-desktop"
echo "Update later by running this script again: bash $REPO/desktop/install.sh"
# The command is found by name once ~/.local/bin is on PATH. Ubuntu's login
# adds it when the directory exists; fish (CachyOS's shell) is told once.
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) case "$(ps -o comm= -p "$PPID" 2>/dev/null) ${SHELL:-}" in
           *fish*) echo "Note: ~/.local/bin is not on PATH here, so otrv4plus-desktop is not found by name. In fish, run once: fish_add_path ~/.local/bin" ;;
           *) echo "Note: ~/.local/bin is not on PATH here, so otrv4plus-desktop is not found by name until you log out and back in (or add ~/.local/bin to PATH)." ;;
       esac ;;
esac
# Only when NO router is running at all. A machine that hosts the server runs
# its own router (i2pd-xmpp) and keeps the stock i2pd.service masked, and a
# second router started by hand counts too: telling that owner to enable
# i2pd would start a duplicate router (owner report, 2026-10-20).
if ! pgrep -x i2pd >/dev/null 2>&1 && ! systemctl is-active --quiet i2pd 2>/dev/null; then
    if [ "$(systemctl is-enabled i2pd 2>/dev/null)" = "masked" ]; then
        echo "Note: no I2P router is running (i2pd.service is masked here, so start the router you use)."
    else
        echo "Note: the I2P router is not running yet: sudo systemctl enable --now i2pd"
    fi
fi
if [ "$RUN" = 1 ]; then
    exec "$LAUNCHER"
fi
