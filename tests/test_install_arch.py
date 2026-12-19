# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""desktop/install.sh beyond Ubuntu: Arch and CachyOS, Fedora, openSUSE, any
other Linux, and started from fish.

Owner, 2026-12-19: the fourth machine for the next group call test is a
CachyOS desktop (Arch-based: pacman, and fish as its shell), and install.sh
stopped at its first check there: "this script is for Ubuntu/Debian (apt)".
Then: "Installer should try to support all systems but not windows".

The steps before the build run here for real, on a PATH that holds only
stand-ins for sudo, the package managers, uname and the tools a build needs.
Each stand-in writes down how it was called; a failing one stops the script
right after it has chosen what to install. The whole install runs in CI in
clean Arch Linux, Fedora and openSUSE containers, started from a fish login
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
REAL = ("dirname", "grep", "readlink", "printf")

APT = ("git python3 python3-venv python3-dev build-essential curl libopus0 "
       "pulseaudio-utils openjdk-21-jdk i2pd").split()
# The same set, plus notify-send (Ubuntu's desktop has it from the start)
# and, for pacman, Arch's own Rust when cargo is missing. Arch's python has
# libpython3.X.so; the others' are in python3-dev and python3-devel. With dnf
# and zypper, the JDK and i2pd are installed on their own, after.
PACMAN = "git python base-devel curl opus libpulse jdk21-openjdk i2pd libnotify".split()
DNF = "git python3 python3-devel gcc opus pulseaudio-utils libnotify".split()
ZYPPER = "git python3 python3-devel gcc libopus0 pulseaudio-utils libnotify-tools".split()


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


def _install(tmp_path, stubs, *, system="Linux", machine="x86_64", jdk=None, home_cargo=False):
    """Run install.sh with only `stubs` ({name: shell body}) and a few real
    tools on PATH; return (process, the stand-ins' calls in order)."""
    bindir, home = tmp_path / "bin", tmp_path / "home"
    bindir.mkdir()
    home.mkdir()
    calls = tmp_path / "calls"
    for tool in REAL:
        os.symlink(shutil.which(tool), bindir / tool)
    os.symlink(shutil.which("basename"), bindir / "basename")
    _stub(bindir, "id", "echo 1000")
    _stub(bindir, "sudo", 'exec "$@"')
    _stub(bindir, "uname", '[ "$1" = -m ] && echo %s || echo %s' % (machine, system))
    for name, body in stubs.items():
        _stub(bindir, name, RECORD + body)
    env = {"PATH": str(bindir), "HOME": str(home), "CALLS": str(calls)}
    if jdk:
        # A JDK of that version, named by JAVA_HOME, which is looked at first.
        (tmp_path / "jdk" / "bin").mkdir(parents=True)
        _stub(tmp_path / "jdk" / "bin", "javac", "echo javac %s" % jdk)
        env["JAVA_HOME"] = str(tmp_path / "jdk")
    if home_cargo:
        (home / ".cargo" / "bin").mkdir(parents=True)
        _stub(home / ".cargo" / "bin", "cargo", "exit 0")
    done = subprocess.run([BASH, SCRIPT, "--no-run"], env=env, capture_output=True,
                          text=True, timeout=60)
    return done, calls.read_text().splitlines() if calls.exists() else []


needs_bash = pytest.mark.skipif(BASH is None or not all(map(shutil.which, REAL + ("basename",))),
                                reason="needs bash and coreutils")
FAIL = "exit 1"


@needs_bash
def test_pacman_installs_what_apt_installs_and_rust(tmp_path):
    done, calls = _install(tmp_path, {"pacman": FAIL})
    assert calls == ["pacman -S --needed --noconfirm " + " ".join(PACMAN + ["rust"])]
    assert done.returncode == 1
    # A failed download is most often old package lists: the way out is a full
    # upgrade, never -Sy alone (a partial upgrade).
    assert "INSTALL FAILED: pacman could not install" in done.stderr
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
    assert calls == ["pacman -S --needed --noconfirm " + " ".join(PACMAN)]


@needs_bash
def test_apt_systems_get_python3_dev_too(tmp_path):
    """The list as before, plus python3-dev: the Rust core's tests link
    libpython3.X.so, which only the -dev package has. A clean Ubuntu
    container failed without it (CI's runner had it already)."""
    done, calls = _install(tmp_path, {"apt-get": '[ "$1" = update ]', "pacman": FAIL})
    assert calls == ["apt-get update -qq", "apt-get install -y " + " ".join(APT)]
    assert done.returncode != 0


@needs_bash
@pytest.mark.parametrize("pm, args, pkgs", [
    ("dnf", "install -y", DNF),
    ("zypper", "--non-interactive install", ZYPPER),
])
def test_fedora_and_opensuse_then_i2pd_where_it_is_packaged(tmp_path, pm, args, pkgs):
    """The packages, no JDK package while a JDK 21 is installed, then i2pd
    on its own: a system without it still gets the app. The stand-in git
    fails, so the script stops at the source."""
    done, calls = _install(tmp_path, {pm: '[ "$*" != "%s i2pd" ]' % args, "curl": "",
                                      "cargo": "exit 0", "git": FAIL}, jdk="21.0.5")
    assert calls[:2] == ["%s %s %s" % (pm, args, " ".join(pkgs)), "%s %s i2pd" % (pm, args)]
    assert "no i2pd package here" in done.stdout
    assert "JDK: %s" % (tmp_path / "jdk") in done.stdout
    assert "==> Updating the source" in done.stdout and done.returncode == 1


@needs_bash
def test_fedora_is_told_how_to_install_temurin_21():
    """Fedora 45 (CI, 2026-12-19) has no java-21-openjdk-devel, and Gradle
    8.14 does not run on its JDK 25. The package is tried only when no JDK 21
    is installed, and its failure says how to install Temurin 21 from the
    Adoptium repository Fedora provides; CI's Fedora job runs those lines."""
    script = _read(os.path.join("desktop", "install.sh"))
    assert 'find_jdk || sudo "${pm[@]}" java-21-openjdk-devel || die "$no_jdk"' in script
    for line in ("sudo dnf install -y adoptium-temurin-java-repository",
                 "sudo dnf install -y --enablerepo=adoptium-temurin-java-repository temurin-21-jdk"):
        assert line in script, line
        assert line.replace("sudo ", "") in _read(os.path.join(".github", "workflows", "desktop.yml"))
        assert line in _read(os.path.join("desktop", "README.md"))


@needs_bash
def test_curl_is_installed_only_when_missing(tmp_path):
    """Fedora's curl-minimal provides curl and conflicts with the curl package."""
    done, calls = _install(tmp_path, {"dnf": FAIL})
    assert calls == ["dnf install -y " + " ".join(DNF + ["curl"])]
    assert "INSTALL FAILED: dnf could not install" in done.stderr


@needs_bash
def test_any_other_linux_is_told_what_is_missing(tmp_path):
    done, calls = _install(tmp_path, {})
    assert calls == [] and done.returncode == 1
    msg = done.stderr
    assert "no apt, pacman, dnf or zypper here, so nothing was installed" in msg
    for what in ("git", "Python 3.12+ with venv and its development files", "a C compiler",
                 "curl (or Rust 1.91+)"):
        assert what in msg, what


@needs_bash
def test_any_other_linux_without_libpython_is_told(tmp_path):
    """The stand-in python3 fails the check for libpython3.X.so."""
    done, _ = _install(tmp_path, {"python3": FAIL, "cc": "", "curl": "", "git": ""},
                       jdk="21.0.5")
    assert "Install Python's development files (libpython) with your package manager" \
        in done.stderr


@needs_bash
def test_an_empty_java_home_is_never_taken(tmp_path):
    """With JAVA_HOME unset, the first candidate was "": "/bin/javac" is the
    default javac where /bin is /usr/bin, and when that was JDK 21 the build
    and the launcher got an empty JAVA_HOME (found on openSUSE, CI
    2026-12-19). What this machine's JDKs are decides the rest, so only
    that is asserted."""
    done, _ = _install(tmp_path, {"git": FAIL, "python3": "", "cc": "", "curl": "",
                                  "cargo": "exit 0"})
    assert not re.search(r"^JDK: *$", done.stdout, re.M), done.stdout


@needs_bash
def test_any_other_linux_with_what_it_needs_goes_on(tmp_path):
    done, _ = _install(tmp_path, {"git": FAIL, "python3": "", "cc": "", "curl": "",
                                  "cargo": "exit 0"}, jdk="21.0.5")
    assert "using what is installed" in done.stdout
    assert "==> Checking Rust" in done.stdout and "==> Updating the source" in done.stdout


@needs_bash
def test_a_jdk_other_than_21_is_not_taken(tmp_path):
    """JAVA_HOME naming JDK 25 is passed over (the rest of the search looks
    at this machine's own JDKs, so only that much is asserted)."""
    done, _ = _install(tmp_path, {"git": FAIL, "python3": "", "cc": "", "curl": "",
                                  "cargo": "exit 0"}, jdk="25.0.1")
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
    for pkgs in (APT, PACMAN, DNF, ZYPPER):
        assert "`%s`" % " ".join(pkgs) in flat, pkgs
    assert "fish_add_path ~/.local/bin" in text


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
    assert len(lines) >= 8
    script = tmp_path / "lines.fish"
    script.write_text("\n".join(lines) + "\n")
    subprocess.run(["fish", "--no-execute", str(script)], check=True, timeout=60)


def test_ci_installs_on_each_clean_family_from_fish():
    wf = _read(os.path.join(".github", "workflows", "desktop.yml"))
    job = wf[wf.index("\n  install-distros:"):]
    for image in ("ubuntu:24.04", "debian:13", "archlinux:latest", "fedora:latest",
                  "opensuse/tumbleweed:latest"):
        assert "image: %s" % image in job, image
    assert "fail-fast: false" in job
    # Steps in a container run with sh, which on Debian and Ubuntu is dash:
    # no pipefail (the first clean Ubuntu run failed on that, 2026-12-19).
    assert "defaults:\n      run:\n        shell: bash" in job
    # On Arch a newer JDK is the default java, as it may be on a desktop.
    assert "jdk-openjdk" in job and "archlinux-java get" in job
    # The builder's login shell is fish, and the installer is started from it.
    assert "useradd -m -s /usr/bin/fish builder" in job and "su - builder -c" in job
    assert "bash desktop/install.sh --no-run" in job
    assert "fish --no-execute" in job
    for check in ("voice codec: opuslib and libopus load", "parec/pacat not found",
                  "fish_add_path ~/.local/bin", "grep -q 'javac 21'",
                  "import desktop_bridge.host"):
        assert check in job, check
