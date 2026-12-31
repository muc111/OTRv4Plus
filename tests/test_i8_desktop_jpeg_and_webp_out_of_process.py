# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""I8 follow-up: the desktop decodes nobody else's picture with Skia.

PNG and GIF go to the JDK's Java readers (JavaImage.kt). JPEG and WebP --
the rest of what a received file or a server's CAPTCHA can be -- go to the
system's djpeg and dwebp in a separate process, inside bubblewrap's sandbox
where that works (ExternalImage.kt), not to the 2024 libjpeg-turbo and
libwebp Skiko 0.8.18 bundles. These hold that in the source, run the
sandbox's own arguments for real, and check the installer brings the tools
on every system it installs for. ExternalImageTest decodes real pictures.
"""
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESKTOP = os.path.join(ROOT, "desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop")
EXTERNAL = os.path.join(DESKTOP, "ExternalImage.kt")


def _read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


def _sources():
    for folder, _dirs, files in os.walk(DESKTOP):
        for name in files:
            if name.endswith(".kt"):
                yield os.path.join(folder, name)


SKIA_DECODERS = ("org.jetbrains.skia.Codec", "Data.makeFromBytes", "Image.makeFromEncoded")


def test_skia_decodes_only_the_apps_own_icon():
    users = {}
    for path in _sources():
        src = _read(path)
        for call in SKIA_DECODERS:
            if call in src:
                users.setdefault(os.path.basename(path), set()).add(call)
    assert users == {"Main.kt": {"Image.makeFromEncoded"}}, users
    main = _read(DESKTOP, "Main.kt")
    line = next(l for l in main.splitlines() if "makeFromEncoded" in l)
    at = main.index(line)
    assert "getResourceAsStream(\"/otrv4plus.png\")" in main[at - 300:at], "the icon from the jar"


def test_received_pictures_and_captchas_go_to_java_or_the_system_tools():
    viewer = _read(DESKTOP, "ui", "FileViewer.kt")
    body = viewer[viewer.index("private fun ImageBody("):]
    body = body[:body.index("\n}\n")]
    assert body.index("JavaImage.handles(bytes)") < body.index("ExternalImage.decode(bytes, MAX_PREVIEW_PIXELS)")
    assert "is ExternalImage.Result.Missing -> Pair(null, missingDecoder(r.format))" in body
    facts = viewer[viewer.index("JavaImage.size(bytes)?.let { (w, h) -> width = w; height = h }"):]
    assert facts.index("ExternalImage.size(bytes)") < facts.index("ExifReader.read(bytes)")
    connect = _read(DESKTOP, "ui", "ConnectScreen.kt")
    captcha = connect[connect.index("internal fun captchaBitmap("):]
    captcha = captcha[:captcha.index("}.getOrNull()")]
    assert "JavaImage.decode(bytes, CAPTCHA_PIXELS)" in captcha
    assert "ExternalImage.decode(bytes, CAPTCHA_PIXELS)" in captcha
    # Off the window's thread: a JPEG or WebP is read by another process.
    assert "produceState<CaptchaImage?>(null, captcha.imageBase64)" in connect
    assert "Dispatchers.IO" in connect[connect.index("produceState<CaptchaImage?>"):][:400]


def test_the_tools_run_by_path_with_nothing_of_ours():
    src = _read(EXTERNAL)
    assert 'Format.JPEG -> listOf("-pnm")' in src
    assert 'listOf("-quiet", "-pam")' in src
    run = src[src.index("    private fun run("):]
    run = run[:run.index("\n    }\n")]
    assert "builder.environment().clear()" in run
    assert "ProcessBuilder.Redirect.DISCARD" in run
    assert 'directory(File("/"))' in run
    assert "process.destroyForcibly()" in run and "TIMEOUT_SECONDS" in run
    # The tool's own path from findTool; never a shell.
    assert "listOf(tool.path)" in src and "sh -c" not in src and '"/bin/sh"' not in src


def _sandbox_args():
    src = _read(EXTERNAL)
    block = src[src.index("    private val SANDBOX = listOf("):]
    block = block[:block.index("\n    )\n")]
    return re.findall(r'"([^"]*)"', block)


def test_the_sandbox_is_whole():
    args = _sandbox_args()
    for flag in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv"):
        assert flag in args, flag
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert args[-1] == "--"
    binds = [args[i + 1] for i, a in enumerate(args) if a in ("--bind", "--ro-bind", "--bind-try", "--ro-bind-try")]
    assert binds == ["/usr", "/etc/ld.so.cache"], binds
    assert "--bind" not in args and "--share-net" not in args


PROBE = r"""
import os, socket, sys
out = []
nets = [l.split(":")[0].strip() for l in open("/proc/net/dev").read().splitlines()[2:]]
out.append("nets=" + ",".join(sorted(nets)))
try:
    socket.create_connection(("192.0.2.1", 9), timeout=2)
    out.append("connect=yes")
except OSError:
    out.append("connect=no")
out.append("env=" + ",".join(sorted(k for k in os.environ if k not in ("PWD", "SHLVL", "_", "LC_CTYPE"))))
out.append("home=" + str(any(os.path.isdir(p) and os.listdir(p) for p in ("/home", "/root", sys.argv[1]))))
try:
    open("/usr/.otrv4plus-sandbox-probe", "w")
    out.append("usr=writable")
except OSError:
    out.append("usr=read-only")
# The session's leader is inside the sandbox's pid namespace (bwrap's own
# init, which called setsid): seen from outside the namespace it reads 0.
out.append("sid=" + str(os.getsid(0) != 0))
print(" ".join(out))
"""


@pytest.mark.skipif(not shutil.which("bwrap") or not os.path.exists("/usr/bin/python3"),
                    reason="bubblewrap or /usr/bin/python3 is not installed here")
def test_the_sandbox_cuts_off_the_network_the_home_and_the_environment():
    """The arguments ExternalImage.kt holds, run here for real."""
    home = os.path.expanduser("~")
    python = os.path.realpath("/usr/bin/python3")      # as the app runs a tool: its real path
    if not python.startswith("/usr/"):
        pytest.skip("python3 is not under /usr here")
    run = subprocess.run(["bwrap", *_sandbox_args(), python, "-I", "-c", PROBE, home],
                         capture_output=True, text=True, timeout=60,
                         env=dict(os.environ, OTRV4PLUS_SECRET_PROBE="x"))
    if run.returncode != 0 and "namespace" in run.stderr.lower():
        pytest.skip("user namespaces are not allowed here: %s" % run.stderr.strip()[:200])
    assert run.returncode == 0, run.stderr
    facts = dict(item.split("=", 1) for item in run.stdout.split())
    assert facts["nets"] == "lo", facts
    assert facts["connect"] == "no"
    assert facts["env"] == "", facts
    assert facts["home"] == "False", facts
    assert facts["usr"] == "read-only"
    assert facts["sid"] == "True", "a new session: no TIOCSTI into the terminal"


INSTALL_PACKAGES = {
    "debian": ("libjpeg-turbo-progs", "webp", "bubblewrap"),
    "arch": ("libjpeg-turbo", "libwebp-utils", "bubblewrap"),    # Arch's libwebp has no dwebp
    "fedora": ("libjpeg-turbo-utils", "libwebp-tools", "bubblewrap"),
    "suse": ("libjpeg-turbo", "libwebp-tools", "bubblewrap"),
    "void": ("libjpeg-turbo-tools", "libwebp-tools", "bubblewrap"),
}


def test_the_installer_brings_the_tools_everywhere_and_ci_checks_them():
    script = _read(ROOT, "desktop", "install.sh")
    step = script[script.index('step "Installing what the build and the app need'):]
    step = step[:step.index("\nesac\n")]
    lists = re.findall(r"base=\(([^)]*)\)", step)
    assert len(lists) == 5, lists
    by_family = dict(zip(("debian", "arch", "fedora", "suse", "void"), lists))
    for family, names in INSTALL_PACKAGES.items():
        for name in names:
            assert re.search(r"(^|\s)%s(\s|$)" % re.escape(name), by_family[family]), (family, name)
    workflow = _read(ROOT, ".github", "workflows", "desktop.yml")
    assert workflow.count("command -v djpeg") == 2 and workflow.count("command -v bwrap") == 2
    assert "sudo apt-get install -y -qq libjpeg-turbo-progs webp bubblewrap" in workflow
    assert 'OTRV4PLUS_EXPECT_SANDBOX: "1"' in workflow
