#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
#
# Build and install the OTRv4+ desktop app from the source in this clone. It
# finds out which Linux this is, installs everything the app needs, the I2P
# router (i2pd) included, and starts the router when none is running.
# Linux on x86_64, with glibc: Ubuntu 24.04+ / Debian 13+ and their family
# (apt), Arch Linux, CachyOS and their family (pacman), Fedora and its family
# (dnf), openSUSE (zypper) and Void Linux (xbps). Anywhere else it checks
# what is installed and names what is missing. Not macOS or Windows. Nothing
# prebuilt is downloaded: the Rust core, the Python engine and the app are
# all built here, on your machine.
#
# Run from a clone (the README has the one-liner that clones and runs this):
#   bash desktop/install.sh            # install, then start the app
#   bash desktop/install.sh --no-run   # install only
# It is a bash script: start it with bash from any shell, fish included.
#
# Re-running it updates: it pulls, rebuilds and keeps your keys and settings
# (they live in ~/.otrv4plus, outside the repository).
#
# What it changes outside this clone (with sudo, or doas):
#   - packages:
#       apt:    git python3 python3-venv python3-dev build-essential curl
#               libopus0 pulseaudio-utils libnotify-bin libjpeg-turbo-progs
#               webp bubblewrap
#       pacman: git python base-devel curl opus libpulse libnotify
#               libjpeg-turbo libwebp-utils bubblewrap, and rust if cargo is
#               missing
#       dnf:    git python3 python3-devel gcc opus pulseaudio-utils libnotify
#               libjpeg-turbo-utils libwebp-tools bubblewrap
#       zypper: git python3 python3-devel gcc libopus0 pulseaudio-utils
#               libnotify-tools libjpeg-turbo libwebp-tools bubblewrap
#       xbps:   git python3 python3-devel base-devel curl opus
#               pulseaudio-utils libnotify libjpeg-turbo-tools libwebp-tools
#               bubblewrap
#     and curl if it is missing (dnf, zypper)
#   - a JDK 21, if none is installed: openjdk-21-jdk, jdk21-openjdk,
#     java-21-openjdk-devel or openjdk21. Fedora no longer packages it, so
#     there: Temurin 21 from the Adoptium repository Fedora provides
#     (adoptium-temurin-java-repository, enabled so that Temurin updates)
#   - i2pd, the I2P router, if no router is running: from the system's
#     packages, or on Fedora, which no longer packages it, from i2pd's own
#     COPR repository (supervillain/i2pd). Then started, and at every boot
#     (systemd or runit), unless i2pd.service is masked: a server's host
#     runs its own router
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
NOTES=()
note() { NOTES+=("$*"); echo "($*)"; }   # said now, and again at the end

[ "$(id -u)" -ne 0 ] || die "run this as your own user, not root (it asks for sudo when it needs it)"

# What this machine is, checked before anything is installed. The app's
# graphics library (Skia, through skiko) is native code, one jar per
# platform, built for glibc, and the build takes no jar that
# gradle/verification-metadata.xml does not list: today that is Linux on
# x86_64 only.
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
case "$(ldd --version 2>&1)" in
    *musl*) die "this system uses musl libc (Alpine, Chimera, Void's musl edition): the app's graphics library (Skia) runs on glibc only" ;;
esac

os_id=""
os_like=""
if [ -r /etc/os-release ]; then
    os_id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
    os_like="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID_LIKE:-}")"
fi
# Systems whose own packages are not installed one at a time. In a distrobox
# or toolbox container on them, this script works as on Fedora or Arch.
immutable=""
[ -e /run/ostree-booted ] && immutable=1
case "$os_id" in steamos|opensuse-microos|opensuse-aeon|opensuse-kalpa) immutable=1 ;; esac
[ -z "$immutable" ] || die "this system's own packages are not installed one at a time (Fedora Silverblue, Kinoite and Bazzite, SteamOS, openSUSE Aeon and the like). Install in a distrobox container instead: distrobox create -n otr -i fedora:latest && distrobox enter otr, then run the same line there"

# The family, from /etc/os-release (its ID, then ID_LIKE) when that family's
# package manager is here; otherwise from the package manager that is.
# Mageia, OpenMandriva and PCLinuxOS have dnf or apt-get with other package
# names, so they are not taken for Fedora or Debian.
pm_of() {
    case "$1" in
        debian) echo apt-get ;; arch) echo pacman ;; fedora) echo dnf ;;
        suse) echo zypper ;; void) echo xbps-install ;;
    esac
}
family=""
for word in $os_id $os_like; do
    case "$word" in
        mageia|openmandriva|pclinuxos) family=other ;;
        debian|ubuntu) family=debian ;;
        arch|archlinux) family=arch ;;
        fedora|rhel|centos) family=fedora ;;
        suse|sles|opensuse|opensuse-*) family=suse ;;
        void) family=void ;;
        gentoo) family=gentoo ;;
    esac
    [ -z "$family" ] || break
done
pm="$(pm_of "$family")"
if [ -n "$pm" ] && ! command -v "$pm" >/dev/null; then
    family=""
fi
if [ -z "$family" ]; then
    family=other
    for f in debian arch fedora suse void; do
        if command -v "$(pm_of "$f")" >/dev/null; then family=$f; break; fi
    done
fi

if command -v sudo >/dev/null; then
    ROOT=sudo
elif command -v doas >/dev/null; then
    ROOT=doas
else
    ROOT=""
fi
root() {
    [ -n "$ROOT" ] || die "installing packages needs sudo (or doas), and neither is here. As root, install sudo and add yourself to its group, log in again, then run this again (Debian: su -c 'apt install sudo && adduser \$USER sudo')"
    "$ROOT" "$@"
}
pm_install() {
    case "$family" in
        debian) root apt-get install -y "$@" ;;
        arch) root pacman -S --needed --noconfirm "$@" ;;
        fedora) root dnf install -y "$@" ;;
        suse) root zypper --non-interactive install "$@" ;;
        void)
            # Only what is not installed yet, so that a run with nothing to
            # install is never taken for a failure.
            local p missing=()
            for p in "$@"; do xbps-query "$p" >/dev/null 2>&1 || missing+=("$p"); done
            [ "${#missing[@]}" -eq 0 ] || root xbps-install -Sy "${missing[@]}" ;;
        *) return 1 ;;
    esac
}
pm_hint() {
    case "$family" in
        arch) echo " If it could not download them, update the system first (sudo pacman -Syu), then run this again." ;;
        void) echo " If xbps or the system is out of date, update first (sudo xbps-install -Su), then run this again." ;;
    esac
}
# Fedora's plugins for copr and config-manager: dnf5-plugins with dnf5,
# dnf-plugins-core before it.
dnf_plugins() {
    if command -v dnf5 >/dev/null; then pm_install dnf5-plugins; else pm_install dnf-plugins-core; fi
}

# A JDK 21, not whichever java is the default: Gradle 8.14 does not run on a
# JDK newer than 24, which a rolling system (Arch, Tumbleweed) may have as
# its default. JAVA_HOME if it is one; then where the packages put it (Arch,
# Fedora: java-21-openjdk; Debian, Ubuntu: java-21-openjdk-<arch>; openSUSE:
# lib64/jvm); then any other in those directories (Temurin, Void's
# openjdk21); then the default javac's, if that is 21. (Matched anywhere in
# the output: a JAVA_TOOL_OPTIONS setting adds a "Picked up" line before it.
# And never an empty JAVA_HOME: "/bin/javac" is the default javac where /bin
# is /usr/bin.)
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
# Fedora no longer packages JDK 21: Temurin 21 from the Adoptium repository
# that Fedora provides, enabled so that Temurin's updates come with the
# system's.
fedora_temurin() {
    echo "(no java-21-openjdk-devel here: installing Temurin 21 from the Adoptium repository Fedora provides)"
    pm_install adoptium-temurin-java-repository && dnf_plugins \
        && if command -v dnf5 >/dev/null; then
               root dnf config-manager setopt adoptium-temurin-java-repository.enabled=1
           else
               root dnf config-manager --set-enabled adoptium-temurin-java-repository
           fi \
        && pm_install temurin-21-jdk
}

# Anywhere else nothing is installed: stop now, before the long build, if
# something it needs is missing, and say what.
check_other() {
    local need=() list hint=""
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
    [ "$family" != gentoo ] || hint=" On Gentoo: sudo emerge --noreplace dev-vcs/git dev-lang/python media-libs/opus media-libs/libpulse x11-libs/libnotify media-libs/libjpeg-turbo media-libs/libwebp sys-apps/bubblewrap dev-java/openjdk-bin:21 net-vpn/i2pd"
    if [ "${#need[@]}" -gt 0 ]; then
        list="$(printf ', %s' "${need[@]}")"
        die "this system's package manager is not one this script uses (apt, pacman, dnf, zypper, xbps), so nothing was installed. Install ${list#, }, then run this again.$hint"
    fi
    echo "(no apt, pacman, dnf, zypper or xbps here: using what is installed. Calls also need libopus and parec/pacat, received JPEG and WebP pictures djpeg and dwebp (best with bubblewrap), and I2P a router such as i2pd)"
}

step "Installing what the build and the app need ($family)"
# Python's development files (python3-dev, python3-devel) are libpython3.X.so,
# which the Rust core links when build.sh runs its tests; Arch's python has
# it. notify-send, which the app's notifications use: libnotify. parec and
# pacat: pulseaudio-utils, or Arch's libpulse. djpeg and dwebp read the JPEG
# and WebP pictures others send, in a separate process, and bubblewrap
# sandboxes them (docs/SECURITY_ISSUES.md I8): libjpeg-turbo's and libwebp's
# tools, packaged under a different name on each system.
case "$family" in
    debian)
        root apt-get update -qq
        base=(git python3 python3-venv python3-dev build-essential curl libopus0 pulseaudio-utils libnotify-bin
              libjpeg-turbo-progs webp bubblewrap)
        jdk=(openjdk-21-jdk) ;;
    arch)
        # Arch's Rust is current, so it comes from pacman when cargo is
        # missing (not when rustup is installed: the two packages conflict).
        # -S and never -Sy: fresh package lists without the upgrade are a
        # partial upgrade.
        base=(git python base-devel curl opus libpulse libnotify libjpeg-turbo libwebp-utils bubblewrap)
        command -v cargo >/dev/null || [ -x "$HOME/.cargo/bin/cargo" ] || base+=(rust)
        jdk=(jdk21-openjdk) ;;
    fedora|suse)
        # curl only when it is missing: Fedora's curl-minimal provides it
        # too, and conflicts with curl.
        if [ "$family" = fedora ]; then
            base=(git python3 python3-devel gcc opus pulseaudio-utils libnotify
                  libjpeg-turbo-utils libwebp-tools bubblewrap)
        else
            base=(git python3 python3-devel gcc libopus0 pulseaudio-utils libnotify-tools
                  libjpeg-turbo libwebp-tools bubblewrap)
        fi
        command -v curl >/dev/null || base+=(curl)
        jdk=(java-21-openjdk-devel) ;;
    void)
        base=(git python3 python3-devel base-devel curl opus pulseaudio-utils libnotify
              libjpeg-turbo-tools libwebp-tools bubblewrap)
        jdk=(openjdk21) ;;
esac
case "$family" in
    debian|arch|fedora|suse|void)
        pm_install "${base[@]}" || die "could not install ${base[*]}.$(pm_hint)"
        find_jdk || pm_install "${jdk[@]}" || { [ "$family" = fedora ] && fedora_temurin; } \
            || die "could not install a JDK 21 (${jdk[*]}).$(pm_hint)" ;;
    *) check_other ;;
esac
find_jdk || die "no JDK 21 found. Install it: openjdk-21-jdk (apt), jdk21-openjdk (pacman), java-21-openjdk-devel (dnf, zypper), openjdk21 (xbps)"
export JAVA_HOME
echo "JDK: $JAVA_HOME"

# The I2P router. The app reaches it through its SAM bridge, 127.0.0.1:7656.
# Installed and started only when no router is running at all: a machine
# that hosts the server runs its own (i2pd-xmpp) and keeps the stock
# i2pd.service masked, and a router started by hand, or Java I2P, counts
# too (owner report, 2026-10-20). A masked i2pd.service is never started.
router_running() {
    pgrep -x i2pd >/dev/null 2>&1 || pgrep -f net.i2p.router >/dev/null 2>&1 \
        || (exec 3<>/dev/tcp/127.0.0.1/7656) 2>/dev/null
}
# i2pd from the system's packages; Fedora no longer packages it, so there
# from i2pd's own COPR repository, supervillain/i2pd, which i2pd's install
# guide names for Fedora.
install_i2pd() {
    case "$family" in
        debian|arch|suse|void) pm_install i2pd ;;
        fedora)
            pm_install i2pd && return 0
            echo "(no i2pd package here: adding i2pd's own COPR repository, supervillain/i2pd)"
            dnf_plugins && root dnf copr enable -y supervillain/i2pd && pm_install i2pd ;;
        *) return 1 ;;
    esac
}
start_i2pd() {
    if [ -d /run/systemd/system ]; then
        case "$(systemctl show -p LoadState --value i2pd 2>/dev/null)" in
            masked) note "no I2P router is running, and i2pd.service is masked here: start the router you use" ;;
            loaded)
                if root systemctl enable --now i2pd; then
                    echo "(i2pd started, and at every boot; it takes a few minutes to join the I2P network)"
                else
                    note "i2pd did not start: see journalctl -u i2pd"
                fi ;;
        esac
    elif [ -d /run/runit ] && [ -d /etc/sv/i2pd ]; then
        if root ln -sf /etc/sv/i2pd /var/service/; then
            echo "(i2pd started with runit, and at every boot)"
        else
            note "i2pd did not start: sudo ln -s /etc/sv/i2pd /var/service/"
        fi
    elif command -v i2pd >/dev/null || [ -x /usr/sbin/i2pd ]; then
        note "i2pd is installed but not started: start it with your init system (with systemd: sudo systemctl enable --now i2pd)"
    fi
}
step "The I2P router"
if router_running; then
    echo "(an I2P router is running: nothing to install or start)"
else
    install_i2pd || note "no I2P router could be installed here: install one (i2pd, or another with its SAM bridge on 127.0.0.1:7656) and start it"
    start_i2pd
fi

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
# What the window shows stays out of crash dumps: no core file of it or of
# what it starts (systemd-coredump keeps none either), no core from the
# JVM's own abort (apport gets none), its crash report in RAM rather than
# in this folder. And no other program of yours can attach to the JVM and
# read it, which ptrace limits do not stop.
ulimit -c 0
crash=/dev/null
if [ -n "\${XDG_RUNTIME_DIR:-}" ] && [ -d "\$XDG_RUNTIME_DIR" ]; then crash="\$XDG_RUNTIME_DIR/otrv4plus-desktop-crash-%p.log"; fi
exec "$JAVA_HOME/bin/java" -XX:+DisableAttachMechanism -XX:-CreateCoredumpOnCrash -XX:ErrorFile="\$crash" -cp "$REPO/desktop/build/desktop-lib/*" org.otrv4plus.desktop.MainKt "\$@"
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
for n in ${NOTES[@]+"${NOTES[@]}"}; do
    echo "Note: $n"
done
if [ "$RUN" = 1 ]; then
    exec "$LAUNCHER"
fi
