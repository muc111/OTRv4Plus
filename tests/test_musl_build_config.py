"""The Rust core must build on musl, not only on glibc.

Two things broke it. The first was PQClean's `compat.h`, which used glibc's
`__GNUC_PREREQ` macro: musl does not define it, so the build died before
compiling any Rust, and `Rust/.cargo/config.toml` supplied the macro. PQClean
left the core in v10.32 (the RustCrypto `ml-kem` / `ml-dsa` replaced it), and
libopus defines its own fallback, so that fix and the tests that held it are
gone (audit 2026-12-01, finding 7). `TestNoPqcleanIsShipped` holds the reason:
if a PQClean crate comes back, so does the failure.

The second is quieter and still real: musl targets default to `crt-static`,
and rustc then drops the cdylib, so no `.so` is produced. The config turns it
off, and `build.rs` says so when the config is bypassed. The rest of this file
holds that.
"""

import io
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "Rust", ".cargo", "config.toml")

#: cc-rs consults CFLAGS_<target> before falling back to plain CFLAGS, which
#: is what keeps a glibc build from ever seeing this.
MUSL_TRIPLES = (
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
)


class TestNoPqcleanIsShipped:
    """The macro fix was removed because nothing it fixed is built: no
    PQClean crate is locked for the core, the MLS crate, the APK's Opus codec
    or the fuzz targets. (`Rust/audit` still locks PQClean as an unshipped
    cross-check; its Cargo.toml says to build it with clang on musl.)"""

    @pytest.mark.parametrize("lock", ["Rust/Cargo.lock", "Rust/mls/Cargo.lock",
                                      "Rust/opus-codec/Cargo.lock",
                                      "Rust/fuzz/Cargo.lock"])
    def test_no_pqclean_crate_is_locked(self, lock):
        with open(os.path.join(ROOT, lock), encoding="utf-8") as fh:
            names = re.findall(r'^name = "([^"]+)"', fh.read(), re.M)
        assert names, "%s lists no packages; the check would be empty" % lock
        back = [n for n in names if n.startswith("pqcrypto")]
        assert not back, (
            "%s locks %s again: PQClean's compat.h fails on musl without "
            "glibc's __GNUC_PREREQ (the fix is in git history, "
            "Rust/.cargo/config.toml before 2026-12-02)" % (lock, back))

    def test_the_config_no_longer_supplies_the_macro(self):
        """An `[env]` CFLAGS entry with nothing to fix would only reach the
        C code that does not need it (libopus defines its own fallback)."""
        import tomllib
        with open(CONFIG, "rb") as fh:
            assert "env" not in tomllib.load(fh)


class TestItIsDocumentedWhereSomeoneWillLook:

    def test_the_readme_explains_the_musl_failure(self):
        readme = io.open(os.path.join(ROOT, "docs/TECHNICAL.md"),
                         encoding="utf-8").read()
        assert "Building on musl" in readme
        assert "__GNUC_PREREQ" in readme
        # And the short README still sends people there.
        short = io.open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
        assert "musl" in short and "docs/TECHNICAL.md" in short

    def test_the_readme_warns_that_cargo_must_run_from_rust(self):
        """cargo finds .cargo/config.toml by walking up from its working
        directory, not from the manifest. `--manifest-path Rust/Cargo.toml`
        run at the repository root silently skips the fix."""
        readme = io.open(os.path.join(ROOT, "docs/TECHNICAL.md"),
                         encoding="utf-8").read()
        assert "manifest-path" in readme

    def test_the_config_says_why_rather_than_just_what(self):
        config = io.open(CONFIG, encoding="utf-8").read()
        assert "glibc" in config and "musl" in config


class TestTheSharedLibraryIsActuallyProduced:
    """The `.so` is the whole point; an `.rlib` is not importable by Python.

    musl targets enable `crt-static` by default, and rustc cannot build a
    cdylib against a statically linked C runtime. It DROPS the crate type,
    prints one line about it among the compile output, and **exits
    successfully**. `target/release/` then holds `libotrv4_core.rlib` and
    `libotrv4_core.d` and no `.so`, so the next documented step --

        cp target/release/libotrv4_core.so ../otrv4_core.so

    -- fails with "No such file or directory", minutes and several steps away
    from the cause. Reported exactly that way.
    """

    # staticmethod because pytest 9 deprecates class-scoped fixtures written as
    # instance methods: the `self` they get belongs to a throwaway instance, so
    # anything stored on it is invisible to the tests. This one only returns a
    # value, so nothing was ever wrong here -- but the shape is what pytest
    # warns about, and the shape is free to correct.
    @pytest.fixture(scope="class")
    @staticmethod
    def target_table():
        if not os.path.exists(CONFIG):
            pytest.fail("Rust/.cargo/config.toml is gone")
        import tomllib
        with open(CONFIG, "rb") as fh:
            return tomllib.load(fh).get("target", {})

    def test_the_crate_still_asks_for_a_cdylib(self):
        """If this ever stops being true, the rest of this class is moot --
        and so is the build step that copies the .so."""
        import tomllib
        with open(os.path.join(ROOT, "Rust", "Cargo.toml"), "rb") as fh:
            cargo = tomllib.load(fh)
        assert "cdylib" in cargo["lib"]["crate-type"]

    @pytest.mark.parametrize("triple", MUSL_TRIPLES)
    def test_crt_static_is_turned_off_for_musl(self, triple, target_table):
        assert triple in target_table, (
            "%s still defaults to crt-static, so it produces no .so" % triple)
        flags = target_table[triple]["rustflags"]
        assert "target-feature=-crt-static" in flags, (
            "%s: %r does not disable crt-static" % (triple, flags))

    def test_no_glibc_target_is_given_rustflags(self, target_table):
        """glibc does not default to crt-static and needs no help. An entry
        here would also silently replace RUSTFLAGS a developer set."""
        for triple in target_table:
            assert "musl" in triple, (
                "%s has rustflags it does not need" % triple)

    def test_the_config_explains_the_silent_failure(self):
        config = io.open(CONFIG, encoding="utf-8").read()
        assert "crt-static" in config
        assert "No such file or directory" in config, (
            "nothing connects the config to the error the user actually sees")


class TestTheBuildScriptWarnsIfThisIsBypassed:
    """`.cargo/config.toml` is found by walking up from the invocation
    directory, so `--manifest-path Rust/Cargo.toml` from the repo root skips
    it. That must not be silent."""

    def _run_build_script(self, target, features, extra_env=None):
        import shutil
        import subprocess
        import tempfile
        if shutil.which("rustc") is None:
            pytest.skip("no rustc")
        build_rs = os.path.join(ROOT, "Rust", "build.rs")
        with tempfile.TemporaryDirectory() as work:
            binary = os.path.join(work, "bs")
            # --edition 2021 to match what cargo uses for this package. Plain
            # rustc defaults to an older edition, where inline format captures
            # like `{fix}` render as that literal text -- so a message that was
            # entirely broken would still have satisfied a test looking only
            # for the "cargo:warning=" prefix. Found exactly that way.
            built = subprocess.run(
                ["rustc", "--edition", "2021", "-O", "-o", binary, build_rs],
                capture_output=True)
            assert built.returncode == 0, built.stderr.decode()[:400]
            assert b"warning" not in built.stderr, (
                "build.rs does not compile cleanly: %s"
                % built.stderr.decode()[:300])
            env = {"PATH": os.environ.get("PATH", ""),
                   "TARGET": target,
                   "CARGO_CFG_TARGET_FEATURE": features}
            env.update(extra_env or {})
            done = subprocess.run([binary], capture_output=True, env=env,
                                  text=True)
            return done

    def test_it_warns_when_crt_static_would_drop_the_cdylib(self):
        done = self._run_build_script("x86_64-unknown-linux-musl",
                                      "crt-static,fxsr,sse,sse2")
        assert "cargo:warning=" in done.stdout
        assert "NO libotrv4_core.so" in done.stdout

    def test_the_warning_names_the_fix(self):
        """A warning that reports a symptom and not a remedy just moves the
        confusion earlier."""
        done = self._run_build_script("x86_64-unknown-linux-musl",
                                      "crt-static,fxsr,sse,sse2")
        assert "target-feature=-crt-static" in done.stdout

    def test_the_warning_names_the_error_the_user_will_hit(self):
        done = self._run_build_script("x86_64-unknown-linux-musl",
                                      "crt-static,fxsr,sse,sse2")
        assert "No such file or directory" in done.stdout

    def test_the_message_is_not_an_unrendered_format_placeholder(self):
        """The message went out as the literal text "{fix}" once, and a test
        that only looked for the "cargo:warning=" prefix passed anyway."""
        done = self._run_build_script("x86_64-unknown-linux-musl",
                                      "crt-static,fxsr,sse,sse2")
        assert "{fix}" not in done.stdout and "{line}" not in done.stdout
        assert "{target}" not in done.stdout
        assert "x86_64-unknown-linux-musl" in done.stdout, (
            "the target name was never substituted in")

    def test_it_is_silent_on_an_ordinary_build(self):
        """It must not fire on glibc or on `cargo test`, or it becomes noise
        on a project that keeps its build silent."""
        done = self._run_build_script("x86_64-unknown-linux-gnu",
                                      "fxsr,sse,sse2")
        assert "cargo:warning=" not in done.stdout
        assert done.returncode == 0

    def test_asking_for_the_extension_module_is_a_HARD_error(self):
        """`--features extension-module` means "build the Python extension".
        Finishing without one is not a success worth reporting, and a warning
        was not enough: it scrolls past in several hundred lines of compile
        output exactly like rustc's own `dropping unsupported crate type`
        line, which is the line that already went unread twice."""
        done = self._run_build_script(
            "x86_64-unknown-linux-musl", "crt-static,fxsr,sse,sse2",
            extra_env={"CARGO_FEATURE_EXTENSION_MODULE": "1"})
        assert done.returncode != 0, (
            "the build still 'succeeds' while producing no .so")
        assert "crt-static is enabled" in done.stderr
        assert "target-feature=-crt-static" in done.stderr

    def test_the_hard_error_does_not_fire_without_the_feature(self):
        """`cargo test` wants only the rlib and must still run."""
        done = self._run_build_script("x86_64-unknown-linux-musl",
                                      "crt-static,fxsr,sse,sse2")
        assert done.returncode == 0

    def test_the_hard_error_is_gated_on_the_feature(self):
        """`cargo test` wants only the rlib; an unconditional hard error would
        take the Rust test suite with it."""
        source = io.open(os.path.join(ROOT, "Rust", "build.rs"),
                         encoding="utf-8").read()
        start = source.index("fn warn_if_cdylib_will_be_dropped")
        # To the closing brace at column 0, not to end-of-file: the OTHER
        # guards in this build script panic on purpose, and slicing past this
        # function picks them up and fails for the wrong reason.
        end = source.index("\n}\n", start) + 3
        fn = source[start:end]
        assert "cargo:warning=" in fn, "the warning path is gone"
        # It DOES panic -- but only behind the feature gate, so `cargo test`
        # is unaffected. That gate is the thing worth pinning.
        assert "CARGO_FEATURE_EXTENSION_MODULE" in fn, (
            "the hard error is no longer conditional on the feature, so it "
            "would take the Rust test suite down with it")
