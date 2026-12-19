"""Runner-description contract of the packaged 98260 catalog.

These checks run without Gradle and guard the JSON side of the schema-v2
fields consumed by KernelProfile.parse:

    python -m unittest discover -s jailbreak-providers/maplesu-93260/tests
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

PROFILES = Path(__file__).resolve().parents[1] / "profiles.json"
LAUNCHER_TOKEN = re.compile(r"^[A-Za-z0-9_.-]{1,24}$")
RUNNER_KINDS = {"c-plant", "shark-rust-child", "shark-rust-parent", "pinned-native"}
HARDENING_PROFILES = {"none", "oplus-v1"}


class RunnerSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = json.loads(PROFILES.read_text(encoding="utf-8"))
        cls.profiles = cls.document["profiles"]

    def test_declared_values_are_known(self) -> None:
        for profile in self.profiles:
            if "runnerKind" in profile:
                self.assertIn(profile["runnerKind"], RUNNER_KINDS, profile["id"])
            if "hardeningProfile" in profile:
                self.assertIn(profile["hardeningProfile"], HARDENING_PROFILES, profile["id"])
            for token in profile.get("launcher", []):
                self.assertRegex(token, LAUNCHER_TOKEN, profile["id"])

    def test_oplus_k66118_profiles_use_the_264_rust_child(self) -> None:
        rows = [p for p in self.profiles if p.get("runner") == "plant-26618"]
        self.assertEqual(10, len(rows))
        for profile in rows:
            self.assertTrue(
                profile["releases"][0].startswith("6.6.118-")
                or profile["releases"][0].startswith("6.6.127-"),
                profile["id"],
            )
            self.assertEqual("shark-rust-child", profile.get("runnerKind"), profile["id"])
            self.assertEqual(["__plant", "--auto"], profile.get("launcher"), profile["id"])
            self.assertEqual("oplus-v1", profile.get("hardeningProfile"), profile["id"])
            self.assertEqual("k66118", profile.get("chainId"), profile["id"])

    def test_oplus_hardening_is_limited_to_oplus_six_six_builds(self) -> None:
        for profile in self.profiles:
            if profile.get("hardeningProfile") != "oplus-v1":
                continue
            self.assertEqual("plant-26618", profile.get("runner"), profile["id"])
            for release in profile["releases"]:
                self.assertTrue(
                    release.startswith("6.6.118-") or release.startswith("6.6.127-"),
                    f"{profile['id']}: {release}",
                )

    def test_old_c_only_66118_stays_on_honor(self) -> None:
        rows = [p for p in self.profiles if p.get("runner") == "plant-66118"]
        self.assertEqual(["plant-66118-a812a1946391"], [p["id"] for p in rows])
        self.assertIn("ga812a1946391", rows[0]["releases"][0])
        self.assertTrue(any("HONOR" in model for model in rows[0]["models"]), rows[0]["models"])


if __name__ == "__main__":
    unittest.main()
