"""Retained acquisition parity and the actual packaging transform, without a device."""
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest

PROVIDER = Path(__file__).resolve().parents[1]
ROOT = PROVIDER.parent
spec = importlib.util.spec_from_file_location("provider_package", ROOT / "package.py")
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)
spec = importlib.util.spec_from_file_location("shark_build_plants", ROOT / "shark/build_plants.py")
build_plants = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_plants)


def profiles_document():
    return json.loads((PROVIDER / "profiles.json").read_text(encoding="utf-8"))


class SourceIntegrationTest(unittest.TestCase):
    @staticmethod
    def function(text, name):
        start = text.index("    private suspend fun " + name + "(")
        following = re.search(r"\n    private (?:suspend )?fun ", text[start + 1:])
        return text[start:start + 1 + following.start()] if following else text[start:]

    @staticmethod
    def without_comments(text):
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        return "\n".join(line.strip() for line in text.splitlines()
                         if line.strip() and not line.strip().startswith("//"))

    def test_acquisition_functions_match_supplied_source(self):
        rel = "me/yuki/fina/adbroot/flow/RootFlow.kt"
        upstream = (PROVIDER / "upstream/app/src/main/java" / rel).read_text(encoding="utf-8")
        derived = (PROVIDER / "src/main/kotlin" / rel).read_text(encoding="utf-8")
        for name in ("checkKernel", "checkManager", "waitBoot", "pushFiles", "ensureTmpWritable",
                     "startFake", "stepTracepoint", "stepKprobe", "stepNotifier", "kallsyms"):
            with self.subTest(function=name):
                if name == "pushFiles":
                    # Acquisition bytes are unchanged; only the local staging comment
                    # explains why no global directory repair is attempted.
                    self.assertEqual(self.without_comments(self.function(upstream, name)),
                                     self.without_comments(self.function(derived, name)))
                elif name == "ensureTmpWritable":
                    # Derived intentionally drops upstream's chmod/restorecon/su repair
                    # of shared /data/local/tmp. It may only create and remove its own
                    # unique probe file, preserving the shared directory untouched.
                    ours = self.function(derived, name)
                    for marker in ("TOUCH_OK", "TOUCH_FAIL", "ENV_DONE", "mktemp ${Device.TMP}/.rf_wtest.XXXXXX"):
                        self.assertIn(marker, ours)
                    for forbidden in ("chmod 777", "restorecon", "chown shell:shell", "su -c"):
                        self.assertNotIn(forbidden, ours)
                else:
                    self.assertEqual(self.function(upstream, name), self.function(derived, name))
        self.assertLess(derived.index("if (!kallsyms(payloadDir, slide))"), derived.index("handover?.let"))
        self.assertLess(derived.index("handover?.let"), derived.index("if (!lateLoad())"))

    def test_packaged_payloads_and_decoded_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            assets = Path(directory)
            inventory = package.stage_maplesu93260(assets)
            self.assertEqual(4, len(inventory["files"]))
            for item in inventory["files"]:
                raw = (assets / item["asset"]).read_bytes()
                decoded = gzip.decompress(raw) if item["gzip"] else raw
                self.assertEqual(item["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(item["decodedSha256"], hashlib.sha256(decoded).hexdigest())
                self.assertEqual(item["decodedBytes"], len(decoded))

    def test_changed_retained_bytes_fail_packaging(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            manifest = json.loads((PROVIDER / "upstream-manifest.json").read_text(encoding="utf-8"))
            copy = fixture / "maplesu-93260"
            for item in manifest["files"]:
                dest = copy / item["path"]
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(PROVIDER / item["path"], dest)
            (copy / "upstream-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            (copy / manifest["files"][0]["path"]).write_bytes(b"changed")
            original = package.HERE
            try:
                package.HERE = fixture
                with self.assertRaises(SystemExit):
                    package.stage_maplesu93260(fixture / "assets")
            finally:
                package.HERE = original

    def test_packaged_catalog_keeps_the_default_and_packages_our_plants(self):
        with tempfile.TemporaryDirectory() as directory:
            assets = Path(directory)
            inventory = package.stage_maplesu93260(assets)
            manifest = json.loads((PROVIDER / "upstream-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["kernelRelease"], inventory["kernelRelease"])
            default = inventory["profiles"][0]
            self.assertEqual(inventory["defaultProfile"], default["id"])
            self.assertEqual("retained", default["engine"])
            self.assertEqual([manifest["kernelRelease"]], default["releases"])
            self.assertEqual(4, len(default["files"]))
            for field in package.MAPLESU93260_ADDRESS_FIELDS:
                self.assertRegex(default["addresses"][field], r"^[0-9a-f]{1,16}$")
            plants = [item for item in inventory["profiles"] if item["engine"] == "plant"]
            self.assertEqual(30, len(plants))
            self.assertEqual([], inventory["declared"])
            for profile in plants:
                self.assertRegex(profile["runner"], r"^plant-\d{5}$")
                self.assertRegex(profile["runnerFile"]["asset"],
                                 r"^maplesu-93260/plant/plant-\d{5}$")
                self.assertNotIn("addresses", profile)
                self.assertNotIn("files", profile)
                self.assertTrue(profile["variant"])
                asset = assets / profile["runnerFile"]["asset"]
                self.assertTrue(asset.is_file())
                self.assertEqual(profile["runnerFile"]["sha256"],
                                 hashlib.sha256(asset.read_bytes()).hexdigest())
            releases = [item["releases"][0] for item in inventory["profiles"]]
            self.assertEqual(len(releases), len(set(releases)))
            self.assertTrue(inventory["catalog"]["url"].startswith("https://"))

    def test_catalog_addresses_match_the_compiled_default(self):
        """profiles.json and KernelProfiles.kt must not drift apart."""
        default = profiles_document()["profiles"][0]
        kotlin = (PROVIDER / "src/main/kotlin/me/yuki/fina/adbroot/core/KernelProfiles.kt") \
            .read_text(encoding="utf-8")
        for field in package.MAPLESU93260_ADDRESS_FIELDS:
            value = default["addresses"][field]
            self.assertIn('u64("%s")' % value, kotlin, field)
        self.assertIn('DEFAULT_RELEASE = "%s"' % default["releases"][0], kotlin)
        self.assertIn('DEFAULT_ID = "%s"' % default["id"], kotlin)

    def test_plants_are_built_from_the_retained_source(self):
        document = json.loads((package.SHARK_MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual("GPL-3.0", document["license"])
        self.assertEqual("d76ae543afb1d605b6666d7befde2e11f8825afc", document["commit"])
        records = document["plants"]
        self.assertEqual(8, len(records))
        for item in records:
            built = package.SHARK_PLANTS / item["name"]
            self.assertRegex(item["name"], r"^plant-[0-9]{5}$")
            self.assertEqual(item["sha256"], hashlib.sha256(built.read_bytes()).hexdigest())
            if item["name"] == "plant-26618":
                self.assertIn("official Shark-en 2.6.4", item["origin"])
            else:
                self.assertEqual(item["sourceSha256"],
                                 hashlib.sha256((package.SHARK_DIR / item["source"]).read_bytes()).hexdigest())
        self.assertIn("compiler", document["build"])
        self.assertEqual("aarch64-linux-android31", document["build"]["target"])
        # The upstream release binaries are not part of this distribution.
        self.assertFalse((package.SHARK_DIR / "runners").exists())
        self.assertTrue((package.SHARK_DIR / "upstream/exploit/src/plant_core.inc").is_file())

    def test_plant_profile_must_name_a_built_plant(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            provider = fixture / "maplesu-93260"
            shutil.copytree(PROVIDER, provider)
            document = profiles_document()
            document["profiles"][1]["runner"] = "plant-99999"
            (provider / "profiles.json").write_text(json.dumps(document), encoding="utf-8")
            original = package.HERE
            try:
                package.HERE = fixture
                with self.assertRaises(SystemExit):
                    package.stage_maplesu93260(fixture / "assets")
            finally:
                package.HERE = original

    def test_profile_without_an_address_is_rejected_at_packaging(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            provider = fixture / "maplesu-93260"
            shutil.copytree(PROVIDER, provider)
            document = profiles_document()
            document["profiles"][0]["addresses"].pop("traceSysExit")
            (provider / "profiles.json").write_text(json.dumps(document), encoding="utf-8")
            original = package.HERE
            try:
                package.HERE = fixture
                with self.assertRaises(SystemExit):
                    package.stage_maplesu93260(fixture / "assets")
            finally:
                package.HERE = original

    def test_profile_payload_names_are_the_retained_device_names(self):
        for profile in profiles_document()["profiles"]:
            if profile.get("engine", "retained") != "retained":
                continue
            self.assertEqual(package.MAPLESU93260_DEVICE_NAMES,
                             set(profile["payload"]["files"].values()))

    def test_oneplus13_profiles_are_exposed_for_oppo_find_x8_parity(self):
        # Shark-en's practical route for the OPPO Find X8 is the OnePlus 13 kernel
        # profile. Both the global (c4127...) and CN (b1422...) builds must be
        # admitted and both are already embedded in the checked-in plant-66118.
        by_id = {item["id"]: item for item in profiles_document()["profiles"]}
        expected = {
            "plant-66118-c4127a25dcf3":
                "6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k",
            "plant-66118-b1422e39c313":
                "6.6.118-android15-8-gb1422e39c313-abogki552867473-4k",
        }
        binary = (package.SHARK_PLANTS / "plant-26618").read_bytes()
        for profile_id, release in expected.items():
            with self.subTest(profile=profile_id):
                profile = by_id[profile_id]
                self.assertEqual("plant-26618", profile["runner"])
                self.assertEqual([release], profile["releases"])
                self.assertIn("OnePlus 13", " ".join(profile["models"]))
                self.assertIn("OPPO Find X8", profile["models"])
                # Observed on the attached PKB110 (OP5A3DL1), ColorOS 17.0.0.120.
                self.assertIn("PKB110", profile["models"])
                self.assertIn(release.encode("ascii"), binary)

    def test_every_upstream_source_profile_is_in_the_catalog(self):
        sources = sorted((package.SHARK_DIR / "upstream/exploit/src").glob("K*_plant.c"))
        self.assertEqual(7, len(sources))
        upstream = set()
        for source in sources:
            upstream |= build_plants.release_literals(source.read_bytes())
        catalog = {release for profile in profiles_document()["profiles"]
                   for release in profile["releases"]}
        self.assertEqual(upstream, catalog)

    def test_only_ci_pending_profiles_are_absent_from_checked_in_plants(self):
        # build_plants.py compiles fresh artifacts in CI before packaging. The
        # checked-in binary files are only refreshed with an authorized build, so
        # this source-only profile is knowingly pending that rebuild.
        pending = {
            "plant-61258-925a103d123c",  # OPPO Find X9 (OPG07)
        }
        missing = set()
        for profile in profiles_document()["profiles"]:
            if profile.get("engine") != "plant":
                continue
            binary = package.SHARK_PLANTS / profile["runner"]
            embedded = build_plants.release_literals(binary.read_bytes())
            if set(profile["releases"]) - embedded:
                missing.add(profile["id"])
        self.assertEqual(pending, missing)

    def test_build_release_literal_guard_detects_a_stale_binary(self):
        literal = "6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k"
        self.assertEqual({literal}, build_plants.release_literals(
            b"\x00" + literal.encode("ascii") + b"\x00"))
        self.assertEqual({literal}, build_plants.release_literals(literal.encode("ascii")))
        self.assertEqual(set(), build_plants.release_literals(b"NO_PROFILE=1\x00"))


if __name__ == "__main__":
    unittest.main()
