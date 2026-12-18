"""The README's headline claims, checked against the code they describe.

A README is the only thing most readers will read, and this one makes
cryptographic claims. Two of them had gone stale by v10.16.1: the version
badge still said v10.14.0, and an "honest caveat" still described the voice
path as using the Python `cryptography` library, which stopped being true at
v10.13.2 — while two other sections of the same file said it had moved. A
README that overstates a weakness is as wrong as one that hides it, and one
that contradicts itself gives a reader no way to tell which half to believe.

These are the claims cheap enough to check mechanically. They do not make the
README true; they stop the specific things that have already drifted from
drifting again silently.
"""

from source_of import voice_source  # noqa: E402
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

xmpp = pytest.importorskip("otrv4plus_xmpp")


def _read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        return fh.read()


@pytest.fixture(scope="module")
def readme():
    """The README and the full reference it points to.

    The README was cut to an introduction; the detailed claims (SMP wire
    version, the voice caveat) moved to docs/TECHNICAL.md unchanged. Checking
    both keeps every claim pinned wherever it now lives -- and the
    must-not-say checks apply to both files. The badge tests below still
    read README.md alone."""
    return _read("README.md") + "\n" + _read("docs/TECHNICAL.md")


class TestTheVersionBadge:

    def test_it_matches_the_client(self):
        """The badge is the first line anyone reads; it said v10.14.0 while
        the client reported 10.16.1."""
        badge = _badge(_read("README.md"))
        assert badge.startswith("v" + xmpp.XMPP_VERSION + " "), (
            "README badge says %r, client says %r"
            % (badge.split(" ")[0], "v" + xmpp.XMPP_VERSION))

    def test_it_matches_the_rust_core(self):
        """The badge said "Rust crypto core" with no number while the crate
        moved from 0.10.28 to 0.13.1 (owner, 2026-10-16)."""
        cargo = _read(os.path.join("Rust", "Cargo.toml"))
        core = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M).group(1)
        badge = _badge(_read("README.md"))
        assert "Rust core %s " % core in badge + " ", (
            "README badge does not say Rust core %s" % core)

    def test_it_matches_the_android_app(self):
        """Its major.minor.patch; the rc number rises with every APK."""
        gradle = _read(os.path.join("android", "app", "build.gradle.kts"))
        name = re.search(r'versionName = "(\d+\.\d+\.\d+)', gradle).group(1)
        badge = _badge(_read("README.md"))
        assert "Android %s " % name in badge, (
            "README badge does not say Android %s" % name)

    def test_it_matches_the_desktop_app(self):
        gradle = _read(os.path.join("desktop", "build.gradle.kts"))
        version = re.search(r'^version = "([^"]+)"', gradle, re.M).group(1)
        badge = _badge(_read("README.md"))
        assert "Desktop %s " % version in badge, (
            "README badge does not say Desktop %s" % version)

    def test_the_desktop_version_is_stated_once(self):
        """The package version restated the number, which is how the
        desktop app came to be versioned by the Rust core."""
        gradle = _read(os.path.join("desktop", "build.gradle.kts"))
        assert "packageVersion = project.version.toString()" in gradle
        script = _read(os.path.join("qubes", "packaging", "build-desktop.sh"))
        assert "desktop/build.gradle.kts" in script

    def test_the_technical_reference_has_the_same_badge(self):
        assert _badge(_read("docs/TECHNICAL.md")) == _badge(_read("README.md"))

    def test_it_names_what_encrypts_a_message(self):
        """It listed the AEAD for voice and not for chat, which reads as
        though chat has none -- the question that prompted this file."""
        badge = _badge(_read("README.md"))
        chat = badge.split("·")
        assert any("chat" in seg and "AES-256-GCM" in seg for seg in chat), (
            "the badge does not say what encrypts a chat message")


def _badge(readme):
    m = re.search(r"<code>(v\d+\.\d+\.\d+ .*?)</code>", readme, re.DOTALL)
    assert m, "the README no longer has a version badge"
    return m.group(1)


class TestTheSmpClaims:
    """SMP is where the AES question came from, so the answer is pinned."""

    def test_the_readme_does_not_put_aes_inside_the_smp_primitives(self):
        """`Rust/src/smp.rs` contains no AES.  Listing it among SMP's
        primitives would say the construction uses it."""
        badge = _badge(_read("README.md"))
        smp_segment = [s for s in badge.split("·") if "SMP" in s]
        assert smp_segment, "the badge no longer mentions SMP"
        assert "AES" not in smp_segment[0], (
            "the badge now claims SMP uses AES; smp.rs has none")

    def test_the_engine_really_has_no_aes(self):
        """The claim above is only worth pinning if it stays true."""
        smp_rs = _read(os.path.join("Rust", "src", "smp.rs")).lower()
        for token in ("aes256gcm", "aes_gcm", "aes-256-gcm"):
            assert token not in smp_rs, (
                "smp.rs now uses %s -- the README says it does not" % token)

    def test_the_default_wire_version_is_documented(self, readme):
        """0x04 is the default since v10.33.0 (rc.216: the proofs 0x03's
        SMP3 lacked); 0x03 was from v10.13.0, and the README once said 0x02."""
        smp_rs = _read(os.path.join("Rust", "src", "smp.rs"))
        assert "version: SMP_VERSION_PROVEN" in smp_rs, (
            "the default wire version changed; the README needs rereading")
        assert "`0x04`" in readme
        assert "default since v10.33.0" in readme


class TestTheVoiceCaveatIsNotStale:
    """It described the pre-v10.13.2 arrangement for three releases."""

    def test_no_live_python_aes_gcm_remains(self):
        """The caveat used to say there were two AES-256-GCM implementations
        in the tree.  If one comes back, the caveat has to come back too."""
        offenders = []
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = [d for d in dirnames
                           if d not in (".attic", ".git", "tests", "target",
                                        "__pycache__", "node_modules")]
            for name in filenames:
                if not name.endswith(".py"):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for n, line in enumerate(fh, 1):
                        code = line.split("#", 1)[0]
                        if "AESGCM(" in code:
                            offenders.append("%s:%d"
                                             % (os.path.relpath(path, ROOT), n))
        assert offenders == [], (
            "a Python AES-GCM call site is back: %s" % offenders)

    def test_voice_has_no_python_fallback(self, readme):
        """The caveat's replacement claims this; a fallback would restore
        exactly what was removed."""
        voice = voice_source()
        assert "def _require_rust_voice():" in voice
        assert "RUST_VOICE_AVAILABLE" in voice, (
            "the hard requirement is gone; voice may run without the core")
        flat = " ".join(voice.replace('"', " ").split())
        assert "no Python fallback" in flat, (
            "the error no longer says the requirement is absolute")
        assert "no fallback" in readme

    def test_the_caveat_no_longer_states_the_old_arrangement(self, readme):
        """It must not say, in the present tense, that voice crypto comes
        from the Python library."""
        stale = ("its media AES-256-GCM, HKDF-SHA512 key schedule and X448 "
                 "come from the Python `cryptography` library")
        assert stale not in readme

    def test_the_security_document_agrees(self):
        """README caveat 4 and SECURITY.md's voice table disagreed for three
        releases, each pointing at the other. Then the table went on naming
        the voice ML-KEM decapsulation key and both shared secrets as Python
        buffers from Android 0.6.0, when they moved into Rust, until
        2026-12-18 -- and this test pinned that, as "what genuinely is
        Python-side"."""
        security = _read("SECURITY.md")
        assert "Voice epoch root (64 B) | Rust `SecretBytes<64>`" in security, (
            "SECURITY.md still lists the epoch root as Python-held")
        assert ("decapsulation key (3168 B, the initiator's) | Rust `SecretVec` "
                "in `RustVoiceKex`") in security, (
            "SECURITY.md lists the voice ML-KEM decapsulation key as Python-held")
        assert "| **Python `bytearray`** |" not in security, (
            "the voice table names a Python-held key again")
        assert "No voice key material is a Python object." in security
        # What the table says, the code does: the key pair and both shared
        # secrets are fields of Rust objects that Python only holds handles to.
        voice = _read(os.path.join("Rust", "src", "voice.rs"))
        assert "kem: Option<crate::mlkem::MlKemKeypair>" in voice, (
            "the voice exchange no longer keeps its ML-KEM key pair in Rust")
        assert "x: Option<SecretBytes<56>>" in voice and "k: Option<SecretBytes<32>>" in voice, (
            "the voice agreement no longer keeps both shared secrets in Rust")


class TestTheCryptoChainDiagram:
    """The top-of-README chain, checked against the code it draws.

    A diagram is the part of a README people actually retain, so a wrong one
    is worse than none. Two mistakes are easy to make here and both were
    corrected before it was committed: dropping the Ed448 ring signature (the
    thing that makes the authentication deniable, which is what OTR is for),
    and drawing the KEM as a one-time handshake step when it re-runs at every
    DH ratchet step.
    """

    def test_the_diagram_is_there(self, readme):
        assert "What actually encrypts a message" in readme

    def test_the_summary_does_not_call_aes_part_of_the_hybrid(self, readme):
        """"Hybrid" means a classical asymmetric primitive paired with a
        post-quantum one -- X448 with ML-KEM, Ed448 with ML-DSA.  AES-256-GCM
        is neither half: 256-bit symmetric encryption needs no post-quantum
        partner, so listing it alongside them as a third ingredient of the
        hybrid teaches the wrong meaning of the word.  It is what the hybrid
        keys, and the sentence has to say so.
        """
        summary = readme.split("Hybrid classical + post-quantum cryptography:",
                               1)
        assert len(summary) == 2, "the one-line summary is gone"
        text = " ".join(summary[1][:400].split())
        assert "keying established" in text or "keys established" in text, (
            "AES is no longer described as what the hybrid keys")
        pairing = text.split("keying", 1)[0]
        assert "AES" not in pairing, (
            "AES is listed among the hybrid pairs; it is neither half of one")
        assert "X448 with ML-KEM-1024" in pairing, "the summary no longer names the pair"
        # Protocol v3 (rc.214): no ML-DSA in the 1:1 handshake, so none in
        # the pairs the summary credits it with.
        assert "ML-DSA" not in pairing, "the summary still pairs Ed448 with ML-DSA-87"

    def test_it_credits_authentication_to_the_ring_signature_alone(self, readme):
        """Protocol v3 (rc.214): the ring signature authenticates the 1:1
        handshake, and no ML-DSA-87 signature sits beside it."""
        chain = readme.split("What actually encrypts a message", 1)[1][:900]
        chain = chain.split("```", 2)[1]
        assert "Ed448 ring signature" in chain, "the chain drops the ring signature"
        assert "ML-DSA" not in chain, "the chain still shows an ML-DSA-87 signature"
        dake = _read(os.path.join("Rust", "src", "dake.rs")).split("#[cfg(test)]", 1)[0]
        assert "mldsa::" not in dake, "the DAKE signs or verifies with ML-DSA again"

    def test_the_dake_really_uses_a_ring_signature(self):
        dake = _read(os.path.join("Rust", "src", "dake.rs"))
        assert "ring_sig::ring_verify_bytes" in dake, (
            "DAKE3 no longer verifies a ring signature; the diagram lies")

    def test_the_key_schedule_really_is_shake_256(self, readme):
        kdf = _read(os.path.join("Rust", "src", "kdf.rs"))
        assert "Shake256" in kdf
        assert "SHAKE-256 key schedule" in readme

    def test_the_kem_really_re_runs_per_ratchet_step(self, readme):
        """Ratchet v2 rotates the brace key with KEM shared secrets and folds
        it into the root step. Lose either and the diagram's central claim is
        wrong. (It said "EVERY DH ratchet step" until 2026-10-24: before v2 the
        rotated key fed nothing, audit A1, and the first step only comes at
        the rekey boundary.)"""
        ratchet = _read(os.path.join("Rust", "src", "ratchet.rs"))
        assert "kdf_brace_rotate" in ratchet, (
            "nothing rotates the brace key any more")
        assert "fn fold_input" in ratchet and "input.extend_from_slice(brace)" in ratchet, (
            "the brace key is no longer folded into the root step")
        assert "secrets folded into" in readme and "from the first DH step" in readme

    def test_it_does_not_put_aes_in_the_agreement_layer(self, readme):
        """AES-256-GCM is the last step, not part of the key agreement."""
        chain = readme.split("What actually encrypts a message", 1)[1][:600]
        agreement, _, rest = chain.partition("double ratchet")
        assert "AES" not in agreement, (
            "AES appears above the ratchet, where no AES runs")
        assert "AES-256-GCM" in rest


class TestTheApkIsEasyToFind:
    """The README linked the APK at `releases/tag/android-experimental`, a
    tag the publish script had stopped using and then deleted -- so the one
    link a tester needed was dead. Only the newest Android release is kept,
    under a tag that changes each version, so the stable link is the
    Releases page itself."""

    def test_the_download_is_near_the_top_and_points_at_releases(self):
        readme = _read("README.md")
        section = readme.index("## Android app")
        assert section < readme.index("## Project status")
        assert "https://github.com/muc111/OTRv4Plus/releases)" in \
            readme[section:section + 600]

    def test_no_link_to_a_release_tag_that_gets_deleted(self):
        readme = _read("README.md")
        assert "releases/tag/" not in readme

    def test_it_names_the_file_to_install(self):
        readme = _read("README.md")
        assert "-release.apk" in readme

    def test_the_publish_script_still_keeps_only_the_newest(self):
        script = _read(os.path.join(".github", "scripts",
                                    "publish-experimental-apk.sh"))
        assert "gh release delete" in script

    def test_the_readme_stays_short(self):
        """It was 1,745 lines; the full reference is docs/TECHNICAL.md."""
        assert len(_read("README.md").splitlines()) < 250
