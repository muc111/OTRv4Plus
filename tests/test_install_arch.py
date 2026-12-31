# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""desktop/install.sh on every system it knows: it finds out which Linux it
is on and installs everything the app needs, the I2P router included.

Owner, 2026-12-19: the fourth machine for the next group call test is a
CachyOS desktop (Arch-based: pacman, and fish as its shell), and install.sh
stopped at its first check there: "this script is for Ubuntu/Debian (apt)".
Then: "Installer should try to support all systems but not windows", and
"Installer should auto detect and install on correct system whatsoever is
needed all dependcies etc even i2pd if desktop hasn't got it yet."

The steps before the build run here for real, on a PATH that holds only
stand-ins for sudo, the package managers, uname and the tools a build needs.
Each stand-in writes down how it was called; a failing one (or the stand-in
git, which always fails) stops the script after it has chosen and installed
what it needs. The whole install runs in CI in clean Ubuntu, Debian, Arch,
Fedora, openSUSE and Void containers, started from a fish login
(desktop.yml, `install-distros`); the last test keeps that job.
"""
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "desktop", "install.sh")
BASH = shutil.which("bash")
REAL = ("dirname", "grep", "readlink", "printf", "basename")

# What each family installs first. Python's development files are there for
# libpython3.X.so, which the Rust core's tests link (Arch's python has it);
# notify-send (libnotify) for the app's notifications; parec/pacat for calls;
# djpeg and dwebp, sandboxed by bubblewrap, for others' JPEG and WebP (I8).
# Then a JDK 21 if there is none, then i2pd if no router runs.
BASE = {
    "apt": "git python3 python3-venv python3-dev build-essential curl libopus0 "
           "pulseaudio-utils libnotify-bin libjpeg-turbo-progs webp bubblewrap",
    "pacman": "git python base-devel curl opus libpulse libnotify libjpeg-turbo libwebp-utils "
              "bubblewrap",
    "dnf": "git python3 python3-devel gcc opus pulseaudio-utils libnotify "
           "libjpeg-turbo-utils libwebp-tools bubblewrap",
    "zypper": "git python3 python3-devel gcc libopus0 pulseaudio-utils libnotify-tools "
              "libjpeg-turbo libwebp-tools bubblewrap",
    "xbps": "git python3 python3-devel base-devel curl opus pulseaudio-utils libnotify "
            "libjpeg-turbo-tools libwebp-tools bubblewrap",
}
INSTALL = {
    "apt": "apt-get install -y",
    "pacman": "pacman -S --needed --noconfirm",
    "dnf": "dnf install -y",
    "zypper": "zypper --non-interactive install",
    "xbps": "xbps-install -Sy",
}


@pytest.fixture
def tmp_path():
    # pytest's own tmp_path asks for the user name, which conftest stubs.
    with tempfile.TemporaryDirectory() as d:
        yield pathlib.Path(d)


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _stub(bindir, name, body):
    path = bindir / name
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)


RECORD = 'echo "$(basename "$0") $*" >> "$CALLS"; '
FAIL = "exit 1"
# Every run below stops at "Updating the source": the stand-in git fails.
STOP = {"git": FAIL, "cargo": "exit 0", "curl": ""}


def _install(tmp_path, stubs, *, system="Linux", machine="x86_64", jdk=None,
             home_cargo=False, sudo=True, env=None):
    """Run install.sh with only `stubs` ({name: shell body}) and a few real
    tools on PATH; return (process, the stand-ins' calls in order)."""
    bindir, home = tmp_path / "bin", tmp_path / "home"
    bindir.mkdir()
    home.mkdir()
    calls = tmp_path / "calls"
    for tool in REAL:
        os.symlink(shutil.which(tool), bindir / tool)
    _stub(bindir, "id", "echo 1000")
    if sudo:
        _stub(bindir, "sudo", 'exec "$@"')
    _stub(bindir, "uname", '[ "$1" = -m ] && echo %s || echo %s' % (machine, system))
    for name, body in stubs.items():
        _stub(bindir, name, RECORD + body)
    run_env = {"PATH": str(bindir), "HOME": str(home), "CALLS": str(calls)}
    run_env.update(env or {})
    if jdk:
        # A JDK of that version, named by JAVA_HOME, which is looked at first.
        (tmp_path / "jdk" / "bin").mkdir(parents=True)
        _stub(tmp_path / "jdk" / "bin", "javac", "echo javac %s" % jdk)
        run_env["JAVA_HOME"] = str(tmp_path / "jdk")
    if home_cargo:
        (home / ".cargo" / "bin").mkdir(parents=True)
        _stub(home / ".cargo" / "bin", "cargo", "exit 0")
    done = subprocess.run([BASH, SCRIPT, "--no-run"], env=run_env, capture_output=True,
                          text=True, timeout=120)
    return done, calls.read_text().splitlines() if calls.exists() else []


needs_bash = pytest.mark.skipif(BASH is None or not all(map(shutil.which, REAL)),
                                reason="needs bash and coreutils")

# This machine's own JDKs are looked at too. With an impossible heap size in
# JAVA_TOOL_OPTIONS no real javac starts, so none of them reads as JDK 21
# and the paths for "no JDK 21 installed" run; the stand-in javacs ignore it.
NO_HOST_JDK = {"JAVA_TOOL_OPTIONS": "-Xmxinvalid"}


def _host_jdk21_hidden():
    probe = subprocess.run(
        [BASH or "bash", "-c", 'for j in /usr/lib/jvm/* /usr/lib64/jvm/*; do '
         '[ -x "$j/bin/javac" ] && "$j/bin/javac" -version 2>&1; done; true'],
        env=dict(NO_HOST_JDK, PATH="/usr/bin:/bin"), capture_output=True, text=True, timeout=120)
    return "javac 21" not in probe.stdout


needs_no_host_jdk = pytest.mark.skipif(BASH is None or not _host_jdk21_hidden(),
                                       reason="this machine's JDK 21 cannot be hidden")


def _of(calls, *prefixes):
    return [c for c in calls if c.startswith(prefixes)]


@needs_bash
def test_pacman_installs_what_apt_installs_and_rust(tmp_path):
    done, calls = _install(tmp_path, {"pacman": FAIL})
    assert calls == ["%s %s rust" % (INSTALL["pacman"], BASE["pacman"])]
    assert done.returncode == 1
    # A failed download is most often old package lists: the way out is a full
    # upgrade, never -Sy alone (a partial upgrade).
    assert "INSTALL FAILED: could not install" in done.stderr
    assert "sudo pacman -Syu" in done.stderr


@needs_bash
@pytest.mark.parametrize("where", ["path", "home"])
def test_rust_is_not_installed_over_a_cargo_already_there(tmp_path, where):
    """rust and rustup conflict in pacman: a cargo already there (rustup's
    proxy in /usr/bin, or ~/.cargo/bin) means no rust package."""
    stubs = {"pacman": FAIL}
    if where == "path":
        stubs["cargo"] = "exit 0"
    _, calls = _install(tmp_path, stubs, home_cargo=where == "home")
    assert calls == ["%s %s" % (INSTALL["pacman"], BASE["pacman"])]


@needs_bash
@pytest.mark.parametrize("pm", ["apt", "pacman", "dnf", "zypper", "xbps"])
def test_each_family_installs_its_packages_then_i2pd(tmp_path, pm):
    """With a JDK 21 and no router running: the family's packages, then
    i2pd. A clean Ubuntu container failed without python3-dev (CI's runner
    had it), and openSUSE without python3-devel."""
    tool = INSTALL[pm].split()[0]
    stubs = dict(STOP, **{tool: "exit 0"})
    if pm == "xbps":
        stubs["xbps-query"] = FAIL      # nothing installed yet
    done, calls = _install(tmp_path, stubs, jdk="21.0.5")
    installs = _of(calls, tool + " ")
    expected = ["%s %s" % (INSTALL[pm], BASE[pm]), "%s i2pd" % INSTALL[pm]]
    if pm == "apt":
        expected.insert(0, "apt-get update -qq")
    assert installs == expected
    assert "JDK: %s" % (tmp_path / "jdk") in done.stdout
    assert "==> Updating the source" in done.stdout and done.returncode == 1


@needs_bash
def test_xbps_installs_only_what_is_missing(tmp_path):
    """Nothing to install is not a failure: xbps-install is not even run."""
    done, calls = _install(tmp_path, dict(STOP, **{"xbps-install": FAIL, "xbps-query": "exit 0"}),
                           jdk="21.0.5")
    assert _of(calls, "xbps-install") == []
    assert "==> Updating the source" in done.stdout


@needs_bash
def test_curl_is_installed_only_when_missing(tmp_path):
    """Fedora's curl-minimal provides curl and conflicts with the curl package."""
    done, calls = _install(tmp_path, {"dnf": FAIL})
    assert calls == ["%s %s curl" % (INSTALL["dnf"], BASE["dnf"])]
    assert "INSTALL FAILED: could not install" in done.stderr


@needs_bash
@needs_no_host_jdk
@pytest.mark.parametrize("pm, jdk", [("apt", "openjdk-21-jdk"), ("pacman", "jdk21-openjdk"),
                                     ("zypper", "java-21-openjdk-devel"), ("xbps", "openjdk21")])
def test_a_jdk_21_is_installed_when_there_is_none(tmp_path, pm, jdk):
    tool = INSTALL[pm].split()[0]
    stubs = dict(STOP, **{tool: "exit 0"})
    if pm == "xbps":
        stubs["xbps-query"] = FAIL
    done, calls = _install(tmp_path, stubs, env=NO_HOST_JDK)
    assert "%s %s" % (INSTALL[pm], jdk) in calls
    # The stand-in installed nothing, so there is still no JDK 21.
    assert "INSTALL FAILED: no JDK 21 found" in done.stderr


@needs_bash
@needs_no_host_jdk
@pytest.mark.parametrize("dnf5", [True, False])
def test_fedora_installs_temurin_21_when_it_has_no_jdk_21(tmp_path, dnf5):
    """Fedora 45 (CI, 2026-12-19) has no java-21-openjdk-devel, and Gradle 8.14
    does not run on its JDK 25: Temurin 21 from the Adoptium repository that
    Fedora provides, enabled so that Temurin updates (CI's Fedora job runs
    it for real)."""
    stubs = dict(STOP, dnf='[ "$*" != "install -y java-21-openjdk-devel" ]')
    if dnf5:
        stubs["dnf5"] = "exit 0"
    done, calls = _install(tmp_path, stubs, env=NO_HOST_JDK)
    plugins = "dnf5-plugins" if dnf5 else "dnf-plugins-core"
    enable = ("dnf config-manager setopt adoptium-temurin-java-repository.enabled=1" if dnf5
              else "dnf config-manager --set-enabled adoptium-temurin-java-repository")
    assert _of(calls, "dnf ")[1:6] == [
        "dnf install -y java-21-openjdk-devel",
        "dnf install -y adoptium-temurin-java-repository",
        "dnf install -y " + plugins,
        enable,
        "dnf install -y temurin-21-jdk",
    ]
    assert "installing Temurin 21 from the Adoptium repository Fedora provides" in done.stdout


@needs_bash
def test_fedora_gets_i2pd_from_its_copr_when_fedora_has_none(tmp_path):
    """Fedora 45 has no i2pd package (CI, 2026-12-19). i2pd's install guide
    names the COPR repository supervillain/i2pd for Fedora."""
    dnf = ('case "$*" in "install -y i2pd") [ -e "$CALLS.copr" ] ;; '
           '"copr enable -y supervillain/i2pd") : > "$CALLS.copr" ;; esac')
    done, calls = _install(tmp_path, dict(STOP, dnf=dnf, dnf5="exit 0"), jdk="21.0.5")
    assert _of(calls, "dnf ")[1:] == [
        "dnf install -y i2pd",
        "dnf install -y dnf5-plugins",
        "dnf copr enable -y supervillain/i2pd",
        "dnf install -y i2pd",
    ]
    assert "adding i2pd's own COPR repository, supervillain/i2pd" in done.stdout
    assert "no I2P router could be installed" not in done.stdout


@needs_bash
def test_no_i2pd_while_a_router_runs(tmp_path):
    """A router already running (the server's host runs i2pd-xmpp; or Java
    I2P, or one on the SAM port) is left alone: nothing installed or started."""
    stubs = dict(STOP, pacman="exit 0", pgrep='[ "$1" = -x ] && [ "$2" = i2pd ]',
                 systemctl="exit 0")
    done, calls = _install(tmp_path, stubs, jdk="21.0.5")
    assert _of(calls, "pacman ") == ["%s %s" % (INSTALL["pacman"], BASE["pacman"])]
    assert _of(calls, "systemctl enable") == []
    assert "an I2P router is running: nothing to install or start" in done.stdout


@needs_bash
def test_when_no_router_can_be_installed_it_says_so(tmp_path):
    stubs = dict(STOP, pacman='[ "$*" != "-S --needed --noconfirm i2pd" ]')
    done, _ = _install(tmp_path, stubs, jdk="21.0.5")
    assert "no I2P router could be installed here" in done.stdout


needs_systemd = pytest.mark.skipif(not os.path.isdir("/run/systemd/system"),
                                   reason="i2pd is started with systemd only where it runs")


@needs_bash
@needs_systemd
@pytest.mark.parametrize("state", ["loaded", "masked"])
def test_i2pd_is_started_unless_masked(tmp_path, state):
    """Started, and at every boot; never when masked: a machine that hosts
    the server keeps the stock i2pd.service masked (owner, 2026-10-20)."""
    systemctl = '[ "$1" = show ] && echo %s; exit 0' % state
    done, calls = _install(tmp_path, dict(STOP, pacman="exit 0", systemctl=systemctl),
                           jdk="21.0.5")
    started = _of(calls, "systemctl enable")
    if state == "loaded":
        assert started == ["systemctl enable --now i2pd"]
    else:
        assert started == []
        assert "i2pd.service is masked here" in done.stdout


@needs_bash
def test_doas_when_there_is_no_sudo(tmp_path):
    _, calls = _install(tmp_path, {"doas": 'exec "$@"', "pacman": FAIL}, sudo=False)
    assert calls[0] == "doas pacman -S --needed --noconfirm %s rust" % BASE["pacman"]


@needs_bash
def test_neither_sudo_nor_doas_is_said_plainly(tmp_path):
    done, calls = _install(tmp_path, {"pacman": FAIL}, sudo=False)
    assert calls == [] and done.returncode == 1
    assert "needs sudo (or doas), and neither is here" in done.stderr


@needs_bash
def test_musl_is_refused_before_anything_is_installed(tmp_path):
    done, calls = _install(tmp_path, {"ldd": 'echo "musl libc (x86_64)" >&2; exit 1',
                                      "apk": "", "pacman": ""})
    assert _of(calls, "pacman", "apk") == [] and done.returncode == 1
    assert "musl libc" in done.stderr


def test_image_based_systems_are_sent_to_a_container():
    """Silverblue, Kinoite, Bazzite (rpm-ostree), SteamOS, openSUSE Aeon:
    their packages are not installed one at a time. Checked before any."""
    script = _read(os.path.join("desktop", "install.sh"))
    i = script.index("/run/ostree-booted")
    assert "steamos" in script[i:i + 400] and i < script.index('step "Installing')
    assert "distrobox create" in script


def test_distributions_with_other_package_names_are_not_misread():
    """Mageia and OpenMandriva have dnf, PCLinuxOS apt-get, with other names."""
    script = _read(os.path.join("desktop", "install.sh"))
    assert "mageia|openmandriva|pclinuxos) family=other" in script


@needs_bash
def test_any_other_linux_is_told_what_is_missing(tmp_path):
    done, calls = _install(tmp_path, {})
    assert calls == [] and done.returncode == 1
    msg = done.stderr
    assert "is not one this script uses (apt, pacman, dnf, zypper, xbps), so nothing was installed" in msg
    for what in ("git", "Python 3.12+ with venv and its development files", "a C compiler",
                 "curl (or Rust 1.91+)"):
        assert what in msg, what


@needs_bash
def test_any_other_linux_without_libpython_is_told(tmp_path):
    """The stand-in python3 fails the check for libpython3.X.so."""
    done, _ = _install(tmp_path, {"python3": FAIL, "cc": "", "curl": "", "git": ""},
                       jdk="21.0.5")
    assert "Install Python's development files (libpython), then run this again" in done.stderr


@needs_bash
def test_an_empty_java_home_is_never_taken(tmp_path):
    """With JAVA_HOME unset, the first candidate was "": "/bin/javac" is the
    default javac where /bin is /usr/bin, and when that was JDK 21 the build
    and the launcher got an empty JAVA_HOME (found on openSUSE, CI
    2026-12-19). What this machine's JDKs are decides the rest, so only
    that is asserted."""
    done, _ = _install(tmp_path, dict(STOP, python3="", cc=""))
    assert not re.search(r"^JDK: *$", done.stdout, re.M), done.stdout


@needs_bash
def test_any_other_linux_with_what_it_needs_goes_on(tmp_path):
    done, _ = _install(tmp_path, dict(STOP, python3="", cc=""), jdk="21.0.5")
    assert "using what is installed" in done.stdout
    assert "==> Checking Rust" in done.stdout and "==> Updating the source" in done.stdout


@needs_bash
def test_a_jdk_other_than_21_is_not_taken(tmp_path):
    """JAVA_HOME naming JDK 25 is passed over (the rest of the search looks
    at this machine's own JDKs, so only that much is asserted)."""
    done, _ = _install(tmp_path, dict(STOP, python3="", cc=""), jdk="25.0.1")
    assert "JDK: %s" % (tmp_path / "jdk") not in done.stdout


@needs_bash
@pytest.mark.parametrize("system, machine, said", [
    ("Darwin", "arm64", "macOS is not supported yet"),
    ("FreeBSD", "amd64", "runs on Linux only, and this is FreeBSD"),
    ("MINGW64_NT-10.0", "x86_64", "runs on Linux only"),
    ("Linux", "aarch64", "cannot be built on aarch64 yet"),
    ("Linux", "riscv64", "cannot be built on riscv64 yet"),
])
def test_what_cannot_build_is_told_why_before_anything_is_installed(tmp_path, system,
                                                                       machine, said):
    done, calls = _install(tmp_path, {"apt-get": "", "pacman": ""}, system=system,
                           machine=machine)
    assert calls == [] and done.returncode == 1
    assert said in done.stderr


def test_the_platform_check_follows_the_verified_dependencies():
    """x86_64 passes because the Skia library for it is in the verification
    metadata; adding linux-arm64 there is what lets aarch64 through."""
    meta = _read(os.path.join("desktop", "gradle", "verification-metadata.xml"))
    assert 'name="skiko-awt-runtime-linux-x64"' in meta
    script = _read(os.path.join("desktop", "install.sh"))
    assert 'skiko-awt-runtime-$skiko' in script and "verification-metadata.xml" in script


def test_never_a_partial_upgrade():
    script = _read(os.path.join("desktop", "install.sh"))
    assert not re.search(r"pacman\s+-Sy(?!u)", script)


def test_the_app_is_built_and_run_with_the_jdk_found():
    script = _read(os.path.join("desktop", "install.sh"))
    assert script.index("find_jdk || die") < script.index('step "Checking Rust"')
    assert 'exec "$JAVA_HOME/bin/java"' in script


@needs_bash
def test_the_help_is_the_whole_header():
    """`--help` printed lines 2-21, one short of the header."""
    lines = _read(os.path.join("desktop", "install.sh")).splitlines()
    header = lines[1:lines.index("set -euo pipefail")]
    done = subprocess.run([BASH, SCRIPT, "--help"], capture_output=True, text=True,
                          timeout=60, check=True)
    assert done.stdout.splitlines() == header


GIT_FIRST = {
    "pacman": "sudo pacman -S --needed git",
    "dnf": "sudo dnf install -y git",
    "zypper": "sudo zypper install -y git",
    "xbps": "sudo xbps-install -Sy git",
}


def _one_liners(text):
    return [ln for ln in text.splitlines() if ln.startswith("sudo ") and " git && git clone " in ln]


def test_desktop_readme_gives_each_family_its_line_for_each_branch():
    text = _read(os.path.join("desktop", "README.md"))
    for first in GIT_FIRST.values():
        for branch in ("dev", "main"):
            line = ("%s && git clone -b %s https://github.com/muc111/OTRv4Plus.git "
                    "~/OTRv4Plus && bash ~/OTRv4Plus/desktop/install.sh" % (first, branch))
            assert line in _one_liners(text), line
    # What the script installs, listed as the script has it.
    flat = " ".join(text.split())
    for pm, pkgs in BASE.items():
        assert "`%s`" % pkgs in flat, pm
    for said in ("fish_add_path ~/.local/bin", "supervillain/i2pd", "temurin-21-jdk",
                 "adoptium-temurin-java-repository"):
        assert said in text, said


def test_the_readme_names_the_other_systems():
    readme = _read("README.md")
    desktop = readme[readme.index("### Desktop app"):readme.index("### Termux")]
    for first in GIT_FIRST.values():
        assert "`%s`" % first in desktop, first
    assert "fish_add_path ~/.local/bin" in desktop
    assert "desktop/README.md#install-on-linux" in desktop


def _slug(heading):
    """GitHub's anchor for a heading: lower case, punctuation dropped,
    spaces to hyphens."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def test_the_readme_links_within_itself_resolve():
    """Renaming "Desktop app (Ubuntu, Debian, Qubes OS)" broke the link to it
    at the top of the README, and no test noticed."""
    readme = _read("README.md")
    anchors = {_slug(h) for h in re.findall(r"^#{1,6} (.+)$", readme, re.M)}
    links = re.findall(r"\]\(#([^)]+)\)", readme)
    assert "desktop-app-linux-qubes-os" in links
    assert [a for a in links if a not in anchors] == []


@pytest.mark.skipif(shutil.which("fish") is None, reason="fish is not installed here")
def test_the_one_liners_parse_in_fish(tmp_path):
    lines = _one_liners(_read("README.md")) + _one_liners(_read(os.path.join("desktop", "README.md")))
    assert len(lines) >= 10
    script = tmp_path / "lines.fish"
    script.write_text("\n".join(lines) + "\n")
    subprocess.run(["fish", "--no-execute", str(script)], check=True, timeout=60)


def test_ci_installs_on_each_clean_family_from_fish():
    wf = _read(os.path.join(".github", "workflows", "desktop.yml"))
    job = wf[wf.index("\n  install-distros:"):]
    for image in ("ubuntu:24.04", "debian:13", "archlinux:latest", "fedora:latest",
                  "opensuse/tumbleweed:latest", "ghcr.io/void-linux/void-glibc-full:latest"):
        assert "image: %s" % image in job, image
    assert "fail-fast: false" in job
    # Steps in a container run with sh, which on Debian and Ubuntu is dash:
    # no pipefail (the first clean Ubuntu run failed on that, 2026-12-19).
    assert "defaults:\n      run:\n        shell: bash" in job
    # But the first step runs with sh: Void's image has no bash until that
    # step installs it (CI, 2026-12-19).
    basics = job[job.index("- name: A desktop's basics"):job.index("- uses: actions/checkout")]
    assert "shell: sh" in basics
    assert "xbps-install -y bash " in job
    # On Arch a newer JDK is the default java, as it may be on a desktop.
    assert "jdk-openjdk" in job and "archlinux-java get" in job
    # Fedora's JDK 21 and i2pd come from the installer itself, not the job.
    fedora = job[job.index("image: fedora:latest"):]
    fedora = fedora[:fedora.index("- name:")]
    assert "temurin" not in fedora and "copr" not in fedora
    # The builder's login shell is fish, and the installer is started from it.
    assert "useradd -m -s /usr/bin/fish builder" in job and "su - builder -c" in job
    assert "bash desktop/install.sh --no-run" in job
    assert "fish --no-execute" in job
    for check in ("voice codec: opuslib and libopus load", "parec/pacat not found",
                  "fish_add_path ~/.local/bin", "grep -q 'javac 21'",
                  "import desktop_bridge.host", "command -v i2pd"):
        assert check in job, check


def test_ci_never_starts_a_router_on_githubs_machines():
    """The runner job masks i2pd.service before installing: the installer
    then leaves it stopped, as on a server's host, and says so."""
    wf = _read(os.path.join(".github", "workflows", "desktop.yml"))
    job = wf[wf.index("\n  install:"):wf.index("\n  install-distros:")]
    assert "sudo systemctl mask i2pd" in job
    assert "i2pd.service is masked here" in job
