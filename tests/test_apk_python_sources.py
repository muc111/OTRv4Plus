"""What the APK packages must be what the client actually imports.

`syncPythonSources` in `android/app/build.gradle.kts` copies the orchestration
layer into the Chaquopy source set, and it is a hand-maintained list. It had
drifted by seven modules -- including `otrv4plus_coreapi` and
`otrv4plus_smpflow`, which `otrv4plus_xmpp.py` imports on its first two lines.

Every omission is an ImportError the moment the app starts, and nothing could
catch it: no APK has ever been built, so the list has never been executed. This
computes the import closure and compares, which is a check that runs on every
commit rather than one that waits for a device.

The exclusions matter as much as the inclusions. `smp_engine_compat.py`
re-implements the SMP KDF in pure Python for tests and must never reach a
handset; the TUI, the IRC client and the WeeChat plugin are simply not part of
the app.
"""

import ast
import os
import pathlib
import re
import sys

import pytest

GRADLE = "android/app/build.gradle.kts"
#: Where syncPythonSources copies the modules from.
CLIENT = "client"
ENTRY_POINTS = ("otrv4plus_xmpp.py", "otrv4+.py")

#: Modules that must never be packaged, and why.
FORBIDDEN = {
    "smp_engine_compat.py": "re-implements the SMP KDF in pure Python",
    "otrv4plus_tui.py": "the terminal UI has no place in an APK",
    "otrv4plus_irc.py": "the IRC client; the app is XMPP",
    "weechat_otrv4plus.py": "a WeeChat plugin",
    "otrv4_testlib.py": "test-only helpers",
    # Retired 2026-09-28: the XMPP half of OMEMO 2, never imported, packaged
    # on a false "the bridge imports it". Encrypted groups are MLS.
    "otrv4plus_omemo.py": "retired OMEMO module; groups are MLS",
}

pytestmark = [
    pytest.mark.skipif(
        not os.path.exists(GRADLE),
        reason="no android/ project in this checkout"),
    # import_closure() parses otrv4+.py, which uses PEP 701 f-string syntax
    # (f"{s !r }"). That is a SyntaxError on 3.11, so an older interpreter
    # cannot compute the closure at all and every test here fails for a reason
    # that has nothing to do with the copy list. The app itself requires 3.12
    # for exactly the same reason -- see `version = "3.12"` in the Chaquopy
    # block -- so this is the project's floor, not a concession.
    pytest.mark.skipif(
        sys.version_info < (3, 12),
        reason="otrv4+.py needs Python 3.12 to parse (PEP 701 f-strings)"),
]


def _is_main_guard(node):
    return (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
            and getattr(node.test.left, "id", None) == "__name__")


def import_closure():
    """Every otrv4plus_* module reachable from the two entry points."""
    seen, queue = set(), list(ENTRY_POINTS)
    while queue:
        path = queue.pop()
        if path in seen or not os.path.exists(os.path.join(CLIENT, path)):
            continue
        seen.add(path)
        tree = ast.parse(pathlib.Path(os.path.join(CLIENT, path)).read_text())
        # The `if __name__ == "__main__":` block runs only when the file is
        # started as a program (otrv4+.py hands over to the IRC client
        # there); the app imports the file and never reaches it.
        tree.body = [n for n in tree.body if not _is_main_guard(n)]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            for mod in names:
                if mod.startswith("otrv4plus_"):
                    queue.append(mod + ".py")
    return {p for p in seen if p.startswith("otrv4plus_")}


def _task_source():
    """The syncPythonSources task, with // comments removed.

    Comments are stripped FIRST. The include list carries a worked example of
    how to re-derive it, and that example contains parentheses -- an earlier
    version of this helper looked for the closing paren before stripping and
    ended the block inside the comment, finding two filenames out of twelve.
    """
    src = pathlib.Path(GRADLE).read_text()
    task = src[src.index("val syncPythonSources"):]
    return re.sub(r"//[^\n]*", "", task)


def _quoted_py(task, call):
    block = task[task.index(call):]
    block = block[:block.index(")")]
    return set(re.findall(r'"([^"]+\.py)"', block))


def synced_files():
    """The `include(...)` list inside the syncPythonSources task."""
    return _quoted_py(_task_source(), "include(")


def excluded_files():
    return _quoted_py(_task_source(), "exclude(")


def ant_match(pattern, path):
    """Gradle's pattern rules (Ant's): `*` and `?` stay within one path
    segment, `**/` spans any number of directories, case matters."""
    regex, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            regex, i = regex + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            regex, i = regex + ".*", i + 2
        elif pattern[i] == "*":
            regex, i = regex + "[^/]*", i + 1
        elif pattern[i] == "?":
            regex, i = regex + "[^/]", i + 1
        else:
            regex, i = regex + re.escape(pattern[i]), i + 1
    return re.fullmatch(regex, path) is not None


def excluded_by(name):
    """The task's exclude patterns that match a file it copies.

    A task-level `exclude` applies to every `from` in the task and wins over
    its include list: a file both included and excluded is NOT packaged.
    rc.217 was exactly that. `otrv4plus_irc_*.py`, written for the IRC
    client's mixins, matched otrv4plus_irc_fragment.py, which the include
    list names and otrv4+.py imports at module scope; the APK could not start.
    The tests above compared the closure with the include list alone and
    never saw it.
    """
    return [p for p in excluded_files() if ant_match(p, name)]


def shipped_files():
    """What syncPythonSources really copies from client/: the include list,
    less every file an exclude matches."""
    return {f for f in synced_files() if not excluded_by(f)}


class TestTheAppShipsWhatItImports:

    def test_every_imported_module_is_packaged(self):
        missing = sorted(import_closure() - synced_files())
        assert missing == [], (
            "these are imported at module scope but never copied into the "
            "APK, so the app would ImportError at launch: %s" % missing)

    def test_the_entry_points_themselves_are_packaged(self):
        synced = synced_files()
        for entry in ENTRY_POINTS:
            assert entry in synced, "%s is the app; it must ship" % entry

    def test_nothing_packaged_is_missing_from_the_repository(self):
        for name in sorted(synced_files()):
            assert os.path.exists(os.path.join(CLIENT, name)), (
                "%s is in the copy list but not in the repository" % name)


class TestWhatMustNotShip:

    def test_the_test_only_smp_shim_is_excluded(self):
        # It re-implements the SMP KDF in pure Python. On a device that would
        # be a second cryptographic implementation of the thing the Rust core
        # exists to own. It lives in tests/, outside the folder the build
        # copies from.
        assert os.path.exists(os.path.join("tests", "smp_engine_compat.py"))
        assert not os.path.exists(os.path.join(CLIENT, "smp_engine_compat.py"))
        assert "smp_engine_compat.py" not in synced_files()

    def test_the_forbidden_modules_are_not_in_the_copy_list(self):
        synced = synced_files()
        for name, why in FORBIDDEN.items():
            assert name not in synced, "%s must not ship: %s" % (name, why)

    def test_the_irc_client_is_not_dragged_in(self):
        # otrv4+.py IS the engine and does ship; the IRC front end lives in the
        # same file, which is why the exclusions are by filename rather than by
        # walking imports. If that ever changes this test should be revisited.
        assert "otrv4plus_tui.py" not in synced_files()


class TestTheListIsHonest:

    def test_it_is_not_simply_everything(self):
        """A copy list of every .py in the repo would pass the first test.

        It would also package the test suite and the IRC TUI. The point is
        that the list is the closure, not the directory.
        """
        repo_modules = {f for f in os.listdir(CLIENT)
                        if f.startswith("otrv4plus_") and f.endswith(".py")}
        packaged = synced_files() - set(ENTRY_POINTS)
        assert packaged < repo_modules, (
            "the copy list has stopped being a closure and become a glob")

    def test_a_new_module_would_be_caught(self):
        """The regression this file exists for, stated directly.

        v10.30.0 added otrv4plus_admin.py, imported by otrv4plus_xmpp.py at
        module scope. It was not in the copy list, and no existing test
        noticed.
        """
        assert "otrv4plus_admin.py" in import_closure()
        assert "otrv4plus_admin.py" in synced_files()


class TestTheOrchestrationLayerIsImportable:
    """The APK needs it under a name Python can import.

    `otrv4+.py` cannot be imported by name -- `+` is not legal in an
    identifier -- so the bridge located it by probing the filesystem with
    os.path.isfile(). That cannot work inside an APK: Chaquopy packages
    Python sources into a zip under assets/ and serves them through its own
    importer, so no file exists to find.

    The build therefore copies the same file in again as `otrv4_.py`, which
    Chaquopy's importer serves like any other module. Deleting that rename
    puts the loader back on a path that cannot succeed on a device, and no
    other test would notice.
    """

    def test_the_importable_alias_is_produced(self):
        task = _task_source()
        assert "rename" in task, (
            "syncPythonSources no longer renames otrv4+.py to an importable "
            "name; bootstrap.load_orchestration would fall back to the "
            "filesystem probe, which cannot work inside an APK")

    def test_the_alias_is_one_bootstrap_actually_asks_for(self):
        import ast
        tree = ast.parse(pathlib.Path("android_bridge/bootstrap.py").read_text())
        aliases = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                    getattr(t, "id", None) == "_ORCHESTRATION_ALIASES"
                    for t in node.targets):
                aliases = ast.literal_eval(node.value)
        assert aliases, "_ORCHESTRATION_ALIASES is no longer a literal"
        task = _task_source()
        assert any('"%s.py"' % a in task for a in aliases), (
            "the build produces an alias bootstrap does not import: %s"
            % (aliases,))


def test_the_retired_omemo_module_stays_retired():
    """Not in the repository, not in the copy list, imported by nothing."""
    assert not os.path.exists(os.path.join(CLIENT, "otrv4plus_omemo.py"))
    assert "otrv4plus_omemo" not in _task_source()
    assert not any("omemo" in path for path in import_closure())



def test_what_the_android_bridge_imports_is_packaged():
    """android_bridge modules import terminal modules too -- inside
    functions, where the entry-point closure does not look. The group call
    bridge (rc.43) imports otrv4plus_groupcall that way."""
    needed = set()
    for name in os.listdir("android_bridge"):
        if not name.endswith(".py"):
            continue
        tree = ast.parse(pathlib.Path(os.path.join("android_bridge", name)).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module]
            else:
                continue
            needed.update(m + ".py" for m in mods if m.startswith("otrv4plus_"))
    missing = sorted(needed - synced_files())
    assert missing == [], "android_bridge imports these, the APK lacks them: %s" % missing


class TestTheExcludesTakeNothingTheAppNeeds:
    """What ships is the include list LESS the excludes (rc.217)."""

    def test_no_exclude_matches_a_packaged_module(self):
        clash = {f: excluded_by(f) for f in sorted(synced_files()) if excluded_by(f)}
        assert not clash, (
            "these are in the include list and matched by an exclude, which "
            "wins, so they are NOT in the APK: %s. Name the excluded files "
            "one by one instead of with a pattern." % clash)

    def test_no_exclude_matches_an_android_bridge_module(self):
        # The task-level excludes apply to the android_bridge copy too.
        clash = {f: excluded_by(f) for f in sorted(os.listdir("android_bridge"))
                 if f.endswith(".py") and excluded_by(f)}
        assert not clash, "android_bridge modules the APK would lack: %s" % clash

    def test_every_imported_module_survives_the_excludes(self):
        missing = sorted(import_closure() - shipped_files())
        assert missing == [], (
            "imported at module scope but excluded from the APK, so the app "
            "would ImportError at launch: %s" % missing)

    def test_what_the_android_bridge_imports_survives_the_excludes(self):
        needed = set()
        for name in os.listdir("android_bridge"):
            if not name.endswith(".py"):
                continue
            tree = ast.parse(pathlib.Path(os.path.join("android_bridge", name)).read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods = [node.module]
                else:
                    continue
                needed.update(m + ".py" for m in mods if m.startswith("otrv4plus_"))
        missing = sorted(needed - shipped_files())
        assert missing == [], "android_bridge imports these, the APK lacks them: %s" % missing

    def test_the_irc_client_stays_out_and_the_fragment_format_ships(self):
        irc = sorted(f for f in os.listdir(CLIENT)
                     if f.startswith("otrv4plus_irc") and f.endswith(".py"))
        assert "otrv4plus_irc.py" in irc and len(irc) > 2, irc
        for name in irc:
            if name == "otrv4plus_irc_fragment.py":
                assert name in shipped_files(), "the fragment format otrv4+.py imports must ship"
            else:
                assert name not in shipped_files(), "%s is the IRC client; it must not ship" % name

    def test_the_rc217_pattern_is_recognised(self):
        """The check above, shown to see the exact rc.217 mistake: Gradle's
        rules match that pattern to that file, and the engine needs it."""
        assert ant_match("otrv4plus_irc_*.py", "otrv4plus_irc_fragment.py")
        assert not ant_match("otrv4plus_irc_*.py", "android_bridge/otrv4plus_irc_x.py")
        assert ant_match("**/otrv4plus_irc_*.py", "android_bridge/otrv4plus_irc_x.py")
        assert "otrv4plus_irc_fragment.py" in import_closure()
