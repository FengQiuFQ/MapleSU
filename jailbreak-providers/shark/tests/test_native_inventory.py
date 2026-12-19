"""Static consistency checks for the Shark-en 2.6.4 native inventory.

Runs without any Android/Rust toolchain:
    python -m unittest discover -s jailbreak-providers/shark/tests
"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

SHARK = Path(__file__).resolve().parents[1]
if str(SHARK) not in sys.path:
    sys.path.insert(0, str(SHARK))
import build_runners  # noqa: E402  (sibling script, no package)

INVENTORY = SHARK / "native-inventory.json"
UPSTREAM = SHARK / "upstream-2.6.4"

KINDS = {
    "source-built",
    "pinned",
    "source-present-unwired",
    "support",
    "support-optional",
    "excluded",
}
# Libraries that are infrastructure, not exploit chains, and have no feature.
NO_FEATURE = {"support", "support-optional", "excluded", "pinned", "source-present-unwired"}


def features(cargo_toml: Path) -> set[str]:
    text = cargo_toml.read_text(encoding="utf-8")
    section = text.split("[features]", 1)[1].split("\n[", 1)[0]
    return {
        match.group(1)
        for line in section.splitlines()
        if (match := re.match(r"^([A-Za-z0-9_]+)\s*=", line.strip()))
    }


class NativeInventoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inventory = json.loads(INVENTORY.read_text(encoding="utf-8-sig"))
        cls.entries = cls.inventory["entries"]

    def test_schema_and_hashes(self) -> None:
        self.assertEqual(1, self.inventory["schemaVersion"])
        self.assertEqual("arm64-v8a", self.inventory["abi"])
        self.assertEqual(
            "0e2733ddce143a828638d0fddaa4732f13b2542cf1b0472a0c66fcdd322ef62f",
            self.inventory["apk"]["sha256"],
        )
        names = [entry["name"] for entry in self.entries]
        self.assertEqual(len(names), len(set(names)), "duplicate library names")
        for entry in self.entries:
            self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$", entry["name"])
            self.assertGreater(entry["bytes"], 0, entry["name"])
            self.assertIn(entry["kind"], KINDS, entry["name"])

    def test_foreign_manager_is_excluded_and_never_shipped(self) -> None:
        excluded = [entry for entry in self.entries if entry["kind"] == "excluded"]
        self.assertEqual(["libksud_universal.so"], [entry["name"] for entry in excluded])

    def test_source_built_entries_have_a_real_vendored_feature(self) -> None:
        kplant = features(UPSTREAM / "exploit/rust-kplant/Cargo.toml")
        legacy = features(UPSTREAM / "exploit/rust-kplant-legacy/Cargo.toml")
        for entry in self.entries:
            if entry["kind"] != "source-built":
                continue
            if entry["engine"] == "rust-k61821":
                self.assertIsNone(entry["feature"], entry["name"])
                continue
            self.assertIsNotNone(entry["feature"], entry["name"])
            if entry["engine"] == "rust-kplant":
                self.assertIn(entry["feature"], kplant, entry["name"])
            elif entry["engine"] == "rust-kplant-legacy":
                self.assertIn(entry["feature"], legacy, entry["name"])
            else:
                self.fail(f"unknown engine for {entry['name']}: {entry['engine']}")

    def test_non_source_entries_do_not_claim_a_feature(self) -> None:
        for entry in self.entries:
            if entry["kind"] in NO_FEATURE:
                self.assertIsNone(entry["feature"], entry["name"])

    def test_every_chain_library_has_a_launcher(self) -> None:
        for entry in self.entries:
            if entry["kind"] in {"source-built", "pinned", "source-present-unwired"}:
                self.assertTrue(entry["launcher"], entry["name"])
                self.assertTrue(entry["exploitKinds"], entry["name"])
            else:
                self.assertEqual([], entry["launcher"], entry["name"])

    def test_derived_trees_only_differ_as_documented(self) -> None:
        self.assertEqual([], build_runners.check_derived())


if __name__ == "__main__":
    unittest.main()
