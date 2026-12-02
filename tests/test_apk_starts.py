# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""The APK's Python starts. The first test this suite runs (conftest.py).

rc.217 (e9a5f345) could not start on a phone: otrv4_.py imports
otrv4plus_irc_fragment at module scope, syncPythonSources had left that module
out (an exclude meant for the IRC client matched it too), and the app's
diagnostic screen said "engine initialized: false". Every test passed. The
suite imports client/ straight from the repository, where every module is
present, so no test had ever imported what the APK carries.

These do. They copy what syncPythonSources copies (the include list less what
the excludes match, otrv4+.py again as otrv4_.py, android_bridge), put beside
it only the APK's own requirements (slixmpp, PySocks, pyasn1, pyasn1-modules)
and otrv4_core, and run .github/scripts/apk_import_smoke.py on that: an
interpreter that sees nothing else (-I -S) starts the app the way
ChaquopyOtrCore.initialize does, imports every module, builds the XMPP client
and runs OTR, SMP, a file transfer, the call codec and an MLS group.

android.yml runs the same script on the built APK, so a broken APK fails CI
before it reaches the Releases page.
"""

import ast
import importlib.machinery
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SMOKE = os.path.join(ROOT, ".github", "scripts", "apk_import_smoke.py")

#: What build.gradle.kts installs besides otrv4_core, by import name.
APK_REQUIREMENTS = ("slixmpp", "socks", "sockshandler", "pyasn1", "pyasn1_modules")

pytestmark = [
    pytest.mark.skipif(
        not os.path.exists(os.path.join(ROOT, "android", "app", "build.gradle.kts")),
        reason="no android/ project in this checkout"),
    pytest.mark.skipif(
        sys.version_info < (3, 12),
        reason="otrv4+.py needs Python 3.12 to parse (PEP 701 f-strings)"),
]


def _link(names, target):
    """Symlink each importable top-level name, exactly, into `target`.

    Found on disk (PathFinder), not through sys.modules: conftest.py puts
    stand-ins there for some of these, and a stand-in has no file."""
    os.makedirs(target, exist_ok=True)
    for name in names:
        spec = importlib.machinery.PathFinder.find_spec(name)
        if spec is None or not spec.origin or spec.origin in ("built-in", "frozen"):
            pytest.skip("%s is not installed here" % name)
        if spec.submodule_search_locations:
            source = list(spec.submodule_search_locations)[0]
        else:
            source = spec.origin
        os.symlink(source, os.path.join(target, os.path.basename(source)))
    return target


@pytest.fixture(scope="module")
def environment():
    """The APK's requirements and the core, and nothing else of this
    interpreter's site-packages."""
    work = tempfile.mkdtemp(prefix="apk-starts-")
    try:
        yield {"requirements": _link(APK_REQUIREMENTS, os.path.join(work, "requirements")),
               "core": _link(("otrv4_core",), os.path.join(work, "core")),
               "work": work}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _packaged(work, extra_excludes=(), extra_modules=None):
    """A copy of what syncPythonSources puts in the APK's source set."""
    from tests import test_apk_python_sources as sources
    here = os.getcwd()
    os.chdir(ROOT)                      # the helpers read the repository's paths
    try:
        shipped = sorted(f for f in sources.synced_files()
                         if not sources.excluded_by(f)
                         and not any(sources.ant_match(p, f) for p in extra_excludes))
    finally:
        os.chdir(here)
    app = tempfile.mkdtemp(dir=work)
    for name in shipped:
        shutil.copy(os.path.join(ROOT, "client", name), os.path.join(app, name))
    shutil.copy(os.path.join(ROOT, "client", "otrv4+.py"), os.path.join(app, "otrv4_.py"))
    os.makedirs(os.path.join(app, "android_bridge"))
    for name in os.listdir(os.path.join(ROOT, "android_bridge")):
        if name.endswith(".py"):
            shutil.copy(os.path.join(ROOT, "android_bridge", name),
                        os.path.join(app, "android_bridge", name))
    for name, text in (extra_modules or {}).items():
        with open(os.path.join(app, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    return app


def _smoke(environment, app):
    done = subprocess.run(
        [sys.executable, SMOKE, "--app", app,
         "--requirements", environment["requirements"], "--core", environment["core"]],
        capture_output=True, text=True, timeout=300, check=False)
    return done.returncode, done.stdout + done.stderr


def test_the_apk_python_starts_and_runs(environment):
    code, out = _smoke(environment, _packaged(environment["work"]))
    assert code == 0, (
        "\n\nTHE APK WOULD NOT START ON A PHONE, or a feature on it would fail."
        "\nWhat the build packages (syncPythonSources) does not run on its own:"
        "\n\n%s" % out[-6000:])
    for stage in ("startup", "modules", "xmpp", "otr", "smp", "files", "calls", "groups"):
        assert "  ok    %s" % stage in out, out[-3000:]


def test_it_fails_the_way_rc217_failed(environment):
    """The check, shown to catch the defect it exists for: the rc.217
    exclude puts back the phone's own error, at the phone's own line."""
    code, out = _smoke(environment, _packaged(
        environment["work"], extra_excludes=("otrv4plus_irc_*.py",)))
    assert code == 1, out[-3000:]
    assert "No module named 'otrv4plus_irc_fragment'" in out, out[-3000:]
    assert re.search(r'otrv4_\.py", line \d+, in <module>', out), out[-3000:]
    assert "FAIL  startup" in out, out[-3000:]


@pytest.mark.parametrize("module, why", [
    ("pytest", "installed for the tests here, not in the APK"),
    ("curses", "in this Python's standard library, not in Chaquopy's"),
])
def test_it_sees_only_what_the_apk_carries(environment, module, why):
    """A module the APK does not carry fails here as it would on a phone,
    however this interpreter is set up."""
    code, out = _smoke(environment, _packaged(
        environment["work"],
        extra_modules={"otrv4plus_probe.py": "import %s\n" % module}))
    assert code == 1, "%s (%s) was importable in the smoke test" % (module, why)
    assert "otrv4plus_probe: ModuleNotFoundError" in out, out[-3000:]


def test_the_plugin_list_is_what_the_transport_registers():
    """apk_import_smoke.APP_XMPP_PLUGINS, against the source: every slixmpp
    plugin the app registers before it connects."""
    registered = set()
    for path, function in (("android_bridge/transport.py", "_default_client_factory"),
                           ("android_bridge/transport_registration.py",
                            "_enable_registration")):
        tree = ast.parse(open(os.path.join(ROOT, path), encoding="utf-8").read())
        node = next(n for n in ast.walk(tree)
                    if isinstance(n, ast.FunctionDef) and n.name == function)
        registered.update(c.value for c in ast.walk(node)
                          if isinstance(c, ast.Constant) and isinstance(c.value, str)
                          and c.value.startswith("xep_"))
    spec = importlib.util.spec_from_file_location("apk_import_smoke", SMOKE)
    smoke = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(smoke)
    assert set(smoke.APP_XMPP_PLUGINS) == registered
