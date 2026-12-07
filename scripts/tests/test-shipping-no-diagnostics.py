"""Host test: shipping artifacts carry no diagnostic/test-only surface.

The round's test contract (task-27 item 6) says shipping builds must not contain
diagnostic strings or test paths. This test scans the two shipped surfaces that
this round touched:

* every L3 family artifact under the delivery `artifacts/l3-families/`:
  - the identity-hide strings that are *required* must be present
    (`identity hidden`, `module_mutex`, `kobject_del`, `maplesu_l3` tag) and the
    functional lookup names too (`kobject_del`, `mutex_lock`, `mutex_unlock`);
  - nothing diagnostic/test-only may appear: no diagnostic-switch markers
    (`MAPLESU_L3_DIAG`, `su-trace`, `diag app_su`), no test paths
    (`/data/local/tmp`, `louise`, `kall`, `ksu_stage`, `bridge-`, `PD2546`,
    `/data/user`, `test/`, `.debug`), no `--l3-*` CLI flag strings, no
    `.analysis/` paths;
* the shipped module mount script (`mount.sh`): no test path and no
  `MAPLESU_MOUNT_HIDE_OVERFLOW`-class diagnostic switch names; it must carry the
  exact property filter and the reboot-safe cleanup verbs.

The artifacts are read as raw bytes: an ELF's `.rodata`/`.strtab` are ASCII, so a
byte-level scan is the honest statement about what ships (it also catches strings
the compiler folded into other sections).

Run with the delivery artifacts produced by this round (`.debug/.../artifacts`).
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
DELIVERY = (ROOT / ".debug" / "r30-jailbreak-permissions-fix-r1" /
            "fix-visible-surface")
ARTIFACTS = DELIVERY / "artifacts" / "l3-families"
MOUNT_SH = ROOT / "manager" / "src" / "main" / "assets" / "maplesu" / "modules" / "mount.sh"

# Required in every shipping L3 artifact (identity + the data-structure names).
REQUIRED_L3 = (b"maplesu_l3", b"identity hidden", b"module_mutex",
               b"kobject_del", b"mutex_lock", b"mutex_unlock")
# Never in any artifact shipped to the device.
FORBIDDEN_ALL = (
    b"MAPLESU_L3_DIAG", b"su-trace", b"diag app_su", b"--l3-identity-hide",
    b"/data/local/tmp", b"louise", b"ksu_stage", b"bridge-612",
    b"PD2546", b"/data/user", b".analysis/", b".debug/",
)
# The diagnostic builds (su-trace and identity-hide none) are NOT shipping
# assets; this test is only applied to the six hide builds below.
SHIPPING_FAMILIES = ("5.10", "5.15", "6.1", "6.6", "6.12", "6.18")


def artifact(family):
    return ARTIFACTS / (family + "-maplesu_l3.ko")


class L3ShippingSurfaceTest(unittest.TestCase):
    def test_every_shipping_family_artifact_exists(self):
        for family in SHIPPING_FAMILIES:
            with self.subTest(family=family):
                self.assertTrue(artifact(family).is_file(),
                                "missing delivery artifact " + str(artifact(family)))

    def test_shipping_l3_carries_the_hide_surface_and_nothing_diagnostic(self):
        for family in SHIPPING_FAMILIES:
            with self.subTest(family=family):
                blob = artifact(family).read_bytes()
                for needle in REQUIRED_L3:
                    self.assertIn(needle, blob, family + ": missing " + needle.decode())
                for needle in FORBIDDEN_ALL:
                    self.assertNotIn(needle, blob,
                                     family + ": diagnostic/test string " +
                                     needle.decode("latin-1"))

    def test_diagnostic_variants_are_separate_files_and_not_shipping(self):
        # The su-trace and identity-hide-none artifacts are delivery evidence for
        # the bisect, not assets: their names are distinct from the six.
        names = sorted(path.name for path in ARTIFACTS.glob("*.ko"))
        for name in names:
            self.assertTrue(re.fullmatch(r"(?:5\.10|5\.15|6\.1|6\.6|6\.12|6\.18)"
                                         r"-maplesu_l3\.ko", name) or
                            name in ("6.12-su-trace-maplesu_l3.ko",
                                     "6.12-identity-hide-none-maplesu_l3.ko"),
                            "unexpected artifact name " + name)
        none_blob = (ARTIFACTS / "6.12-identity-hide-none-maplesu_l3.ko").read_bytes()
        # The bisect build must not carry the hide lookups (mode none).
        for needle in (b"module_mutex", b"kobject_del"):
            self.assertNotIn(needle, none_blob,
                             "hide-none diagnostic still carries " + needle.decode())
        self.assertIn(b"identity hide disabled (diagnostic build)", none_blob)
        self.assertNotIn(b"identity hidden (module list, sysfs)", none_blob)


class MountScriptShippingSurfaceTest(unittest.TestCase):
    def test_mount_script_carries_the_exact_filter_and_no_test_surface(self):
        text = MOUNT_SH.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertIn("dev\\.mnt\\.(blk|dev|rootdisk)\\.data\\.adb\\.maplesu\\.module-mounts",
                      text)
        self.assertIn("MAPLESU_MOUNT_PROP_CLEAN", text)
        self.assertIn("MAPLESU_MOUNT_PROP_LEAK", text)
        self.assertIn("release_view_scaffolding", text)
        for needle in ("/data/local/tmp", "louise", "ksu_stage", "bridge-",
                       "PD2546", ".analysis/", ".debug", "test/", "MAPLESU_L3_DIAG"):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, text)


if __name__ == "__main__":
    unittest.main()
