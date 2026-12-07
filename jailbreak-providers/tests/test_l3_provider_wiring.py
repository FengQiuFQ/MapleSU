#!/usr/bin/env python3
"""Carrier x L3-family wiring for the built-in legacy provider (host, source-level).

The temporary-jailbreak permission chain (boot SDK -> built-in legacy provider ->
SDK management/HotLoad/authorization) lives inside `maplesu_l3.ko`, and only the
families that were measured far enough to derive `bootSdk` facts can carry it. The
three jailbreak carriers do not have their own provider: they all stage the same
family asset selected by the running kernel release, so "the carrier works" is a
property of (carrier first stage x L3 family) coverage.

This gate pins that coverage without building or touching a device:

  1. the provider sources / defines are compiled only in the L3 `bootSdk` branch,
     together with `MAPLESU_L3_BOOT_SDK`, and nowhere else;
  2. the boot SDK calls the built-in provider only behind
     `MAPLESU_L3_LEGACY_PROVIDER`, and only when the external registry is absent;
  3. every KMI a carrier ships a first stage / profile / catalog entry for has an
     L3 family, except the documented 5.10 second-Android variant (only the measured
     one may be selected).

Run:
    python jailbreak-providers/tests/test_l3_provider_wiring.py
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROVIDERS = HERE.parent
ROOT = PROVIDERS / "root-loader"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class L3ProviderBuildWiringTest(unittest.TestCase):
    """The provider must ship in the same object group as the boot SDK, never alone."""

    def setUp(self) -> None:
        self.builder = read(ROOT / "build_root_module.py")
        self.boot_sdk = read(ROOT / "module/maplesu_boot_sdk.c")
        self.provider_h = read(ROOT / "module/maplesu_legacy_provider_l3.h")
        self.provider_c = read(ROOT / "module/maplesu_legacy_provider_l3.c")

    def test_provider_sources_are_staged_in_the_boot_sdk_branch(self) -> None:
        boot_branch = self.builder.index('if module == L3_MODULE and l3_facts.get("bootSdk")')
        # There is exactly one place that stages the boot SDK sources, and the provider
        # is in that list - a bootSdk family without the provider would compile the
        # SDK against an unresolved external registry (device symptom: management
        # requests FAULT -> SDK -19999).
        # The staging tuple is the one place; the source file name also appears in
        # the MSU_MODULE_UMOUNT flag branch (one conditional flag, not a second
        # compile of the TU), so the count is anchored on the staging tuple.
        stage_loop = 'for name in ("maplesu_boot_sdk.c", "boot_sdk_call.S",'
        self.assertEqual(1, self.builder.count(stage_loop))
        self.assertEqual(1, self.builder.count('"maplesu_legacy_provider_l3.c")'))
        stage = self.builder.index(stage_loop)
        self.assertGreater(stage, boot_branch)
        self.assertIn("maplesu_legacy_provider_l3.c", self.builder[stage:stage + 400])

    def test_provider_define_is_scoped_to_the_boot_sdk_branch(self) -> None:
        flag = "-DMAPLESU_L3_LEGACY_PROVIDER=1"
        positions = [m.start() for m in re.finditer(re.escape(flag), self.builder)]
        self.assertEqual(2, len(positions),
                         "one define for the TU flags, one for the provider source")
        guards = ('if l3_facts.get("bootSdk"):',
                  'if module == L3_MODULE and l3_facts.get("bootSdk"):')
        for position in positions:
            # The define sits under one of the two bootSdk-guarded blocks, not merely
            # later in the file.
            nearest = max(self.builder.rindex(guard, 0, position) for guard in guards)
            between = self.builder[nearest:position]
            self.assertLess(len(between), 2000)
            self.assertNotIn("\ndef ", between)
        # `MAPLESU_L3_BOOT_SDK` is injected under the same facts, so a family that
        # carries the boot SDK always carries the built-in provider with it.
        boot_sdk_define = self.builder.index('"-DMAPLESU_L3_BOOT_SDK=1"')
        guarded = [self.builder.rindex(guard, 0, boot_sdk_define)
                   for guard in guards if guard in self.builder[:boot_sdk_define]]
        self.assertTrue(guarded, "MAPLESU_L3_BOOT_SDK is not guarded by bootSdk facts")
        self.assertLess(len(self.builder[max(guarded):boot_sdk_define]), 400)

    def test_boot_sdk_guards_every_provider_call(self) -> None:
        # The external registry names are resolved in the non-Native build; the
        # built-in fallback must be reachable only when the provider is compiled in.
        self.assertIn("#ifdef MAPLESU_L3_LEGACY_PROVIDER", self.boot_sdk)
        install = self.boot_sdk.index("msu_l3_legacy_provider_install(&l3_provider_core)")
        guard = self.boot_sdk.rindex("#ifdef MAPLESU_L3_LEGACY_PROVIDER", 0, install)
        self.assertLess(guard, install)
        # Only when the external registry (Native host) is absent.
        between = self.boot_sdk[guard:install]
        self.assertIn("if (!legacy_provider_get || !legacy_provider_put)", between)
        # Task-exit retirement is part of the same object group.
        self.assertIn("msu_l3_legacy_provider_task_exit", self.boot_sdk)
        self.assertIn("msu_l3_legacy_provider_task_exit", self.provider_h)

    def test_provider_exports_the_resolver_names_the_boot_sdk_binds(self) -> None:
        for symbol in ("msu_l3_legacy_provider_install", "msu_l3_legacy_provider_get",
                       "msu_l3_legacy_provider_put", "msu_l3_legacy_provider_available"):
            self.assertIn(symbol, self.provider_h)
            self.assertIn(symbol, self.provider_c)
        # The provider is optional at link time; the SDK must keep building without it
        # (the 5.10/5.15 families have no bootSdk and therefore no provider).
        self.assertNotIn("msu_l3_legacy_provider_get(", self.boot_sdk.split(
            "#ifndef MSU_BOOT_SDK_NATIVE")[0])


class L3FamilyCoverageTest(unittest.TestCase):
    """Every carrier's shipped KMI must map to a packaged L3 family (or be documented)."""

    @classmethod
    def setUpClass(cls) -> None:
        import sys
        sys.path.insert(0, str(HERE))
        import test_dirtyfrag_compatibility as compat  # noqa: F401  (loads package/builder)
        cls.builder = compat.builder
        cls.package = compat.package

    def test_l3_family_set_matches_the_builder_table(self) -> None:
        # The L3 asset directories the APK carries are exactly the families the builder
        # can build modules for. DirtyFrag/GhostLock/93260 all read this one set.
        self.assertEqual(
            {"android12-5.10", "android13-5.10", "android13-5.15", "android14-5.15",
             "android14-6.1", "android15-6.6", "android16-6.12", "android17-6.18"},
            {row[3] for row in self.builder.KMI_TABLE})

    def test_every_carrier_first_stage_kmi_has_an_l3_family_or_is_documented(self) -> None:
        # DirtyFrag embeds one dfroot module per KMI it can patch.
        cmake = read(PROVIDERS / "dirtyfrag/adapter.cmake")
        match = re.search(r"set\(ko_kmis ([^)]*)\)", cmake, re.S)
        self.assertIsNotNone(match, "dirtyfrag ko_kmis list is missing")
        dirtyfrag_kmis = set(match.group(1).split())
        # Families the L3 build measures (contracts with an l3 block + the default
        # 6.6 contract whose build output is the selected family).
        l3_families = {"android12-5.10", "android13-5.15", "android14-6.1",
                       "android15-6.6", "android16-6.12", "android17-6.18"}

        def selectable(kmi: str) -> bool:
            # Mirrors IrImages.l3For: exact KMI first, then a same-kernel-minor family
            # for every minor that is not the dual-Android 5.10 one.
            if kmi in l3_families:
                return True
            version = kmi.split("-")[-1]
            return version != "5.10" and any(
                family.split("-")[-1] == version for family in l3_families)

        # The one allowed hard gap: 5.10 has two Android KMIs but only android12-5.10
        # was measured, and IrImages refuses to borrow it for android13-5.10.
        # android14-5.15 is served by the measured 5.15 family (same kernel minor).
        missing = {kmi for kmi in dirtyfrag_kmis if not selectable(kmi)}
        self.assertEqual({"android13-5.10"}, missing)
        self.assertIn("android15-6.6", dirtyfrag_kmis)
        self.assertIn("android15-6.6", l3_families)
        # 6.6.66 (the DirtyFrag failure kernel) and 6.6.89 (reference) are the same
        # KMI; only the KMI is the selection key.
        self.assertEqual("android15-6.6", self.builder.kmi_of(
            "6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k"))

    def test_ghostlock_packaged_profile_and_93260_catalog_have_l3_families(self) -> None:
        l3_families = {"android12-5.10", "android13-5.15", "android14-6.1",
                       "android15-6.6", "android16-6.12", "android17-6.18"}
        profiles = PROVIDERS / "ghostlock/product-profiles"
        releases = [re.match(r"(.+?)-ab", path.name) for path in profiles.glob("*.conf")]
        release_names = [m.group(1) for m in releases if m]
        self.assertIn("6.6.89-android15-8-g7e1f3c083cc6", release_names)
        for name in release_names:
            self.assertIn(self.builder.kmi_of(name), l3_families)
        catalog = json.loads(read(PROVIDERS / "maplesu-93260/profiles.json"))
        catalog_kmis = {profile["kmi"] for profile in catalog["profiles"]}
        self.assertTrue(catalog_kmis)
        self.assertEqual(set(), catalog_kmis - l3_families)

    def test_packaging_keeps_a_distinct_asset_per_family(self) -> None:
        # A packaging regression that collapses every family onto the default module
        # would make DirtyFrag on 6.6 load a 6.12 module. The packager must copy the
        # per-family bytes and record their own digests.
        assets = self.package.stage_ir.__doc__ is not None
        self.assertTrue(assets, "package.stage_ir is not importable")
        stage = read(PROVIDERS / "package.py")
        self.assertIn('for kmi, record in l3.get("modules", {}).items()', stage)
        self.assertIn('"l3Modules": l3_modules', stage)
        self.assertIn("destination = assets_dir / L3_ASSET_DIR / kmi / \"maplesu_l3.ko\"",
                      stage)


if __name__ == "__main__":
    unittest.main()
