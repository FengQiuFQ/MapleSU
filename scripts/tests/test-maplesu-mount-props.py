"""Host test for the module-mount `dev.mnt.*` property cleanup in mount.sh.

The device audit (PD2505, 93260 Hook) found globally readable properties such as

    dev.mnt.blk.data.adb.maplesu.module-mounts.views.merged-TNJn2c.etc

that Android's init MountHandler creates for the intermediate projection mounts.
`mount.sh` deletes them after a projection; this test pins two properties of that
deletion:

  1. it matches ONLY the exact projection prefix
     `dev.mnt.<blk|dev|rootdisk>.data.adb.maplesu.module-mounts...`;
     a broad `dev.mnt.*maplesu*` match would delete properties another component
     legitimately named;
  2. it really removes those names via `resetprop -d`, verifies no match remains
     and reports CLEAN / LEAK, without touching any other property.

The function body is extracted from the production asset and executed with a
fake `getprop`/`resetprop`/`busybox`, so the test runs the shipped shell text, not
a copy of it.
"""
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MOUNT_SH = ROOT / "manager" / "src" / "main" / "assets" / "maplesu" / "modules" / "mount.sh"
BASH = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else "/bin/bash"


def shell_path(path):
    value = Path(path).resolve().as_posix()
    return "/" + value[0].lower() + value[2:] if os.name == "nt" else value


def extract_function(text, name):
    start = text.index("{}() {{".format(name))
    depth = 0
    index = start
    while index < len(text):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
        index += 1
    raise AssertionError("unterminated function " + name)


BASELINE = [
    "dev.bootcomplete",
    "dev.mnt.blk.data",
    "dev.mnt.blk.vendor",
    "dev.mnt.dev.data",
    "dev.mnt.rootdisk.data",
]
LEAKED = [
    "dev.mnt.blk.data.adb.maplesu.module-mounts.views.merged-TNJn2c.etc",
    "dev.mnt.dev.data.adb.maplesu.module-mounts.views.merged-TNJn2c",
    "dev.mnt.rootdisk.data.adb.maplesu.module-mounts.views.merged-TNJn2c",
]
# Same shape but not the projection root: must survive. A substring match
# (the pattern this test replaced) would delete them.
NEAR_MISSES = [
    "dev.mnt.blk.data.adb.maplesu.other",
    "dev.mnt.dev.data.adb.other.module-mounts.views",
    "dev.mnt.blk.vendor.adb.maplesu.module-mounts",
    "dev.mnt.blk.data.adb.maplesu.module-mounts-other.views",
]

GETPROP = """#!/bin/sh
if [ "$#" -eq 0 ]; then
  cat "${PROPS}"
  exit 0
fi
sed -n "s/^\\[${1}\\]://p" "${PROPS}" 2>/dev/null | sed -n '1p'
exit 0
"""

RESETPROP = """#!/bin/sh
if [ "$1" = "-d" ]; then
  printf '%s\\n' "$2" >> "${DELETED}"
  grep -v "^\\[$2\\]: " "${PROPS}" > "${PROPS}.new" && mv "${PROPS}.new" "${PROPS}"
  exit 0
fi
exit 1
"""

BUSYBOX = """#!/bin/sh
if [ "$1" = "sleep" ]; then sleep 0.01; exit 0; fi
exec "$@"
"""


class MountPropsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="maplesu-mount-props-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = shell_path(self.root)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.props = self.root / "props"
        self.deleted = self.root / "deleted"
        with open(self.props, "w", encoding="utf-8") as handle:
            for name in BASELINE + LEAKED + NEAR_MISSES:
                handle.write("[{}]: [sda29]\n".format(name))
        self.write_bin("getprop", GETPROP)
        self.write_bin("resetprop", RESETPROP)
        self.write_bin("busybox", BUSYBOX)
        self.env = dict(os.environ, MSYS_NO_PATHCONV="1",
                        PROPS=self.shell(self.props),
                        DELETED=self.shell(self.deleted),
                        resetprop=self.base + "/bin/resetprop",
                        busybox=self.base + "/bin/busybox")
        for name in list(self.env):
            if name.startswith(("KSU", "MAPLESU_", "MAGISK")):
                self.env.pop(name)
        self.env["PATH"] = self.base + "/bin:/usr/bin:/bin"

    @staticmethod
    def shell(path):
        return shell_path(path)

    def write_bin(self, name, body):
        path = self.bin / name
        path.write_text(body, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def extracted_function(self):
        text = MOUNT_SH.read_text(encoding="utf-8").replace("\r\n", "\n")
        return extract_function(text, "cleanup_mount_props")

    def run_cleanup(self):
        body = self.extracted_function()
        script = self.root / "run.sh"
        script.write_text("#!/bin/sh\nset -u\n" + body + "\ncleanup_mount_props\n",
                          encoding="utf-8", newline="\n")
        return subprocess.run([BASH, str(script)], capture_output=True, text=True,
                              env=self.env, timeout=120)

    def test_cleanup_deletes_only_the_exact_projection_prefix(self):
        result = self.run_cleanup()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        deleted = [line.strip() for line in self.deleted.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(sorted(LEAKED), sorted(deleted), result.stdout)
        remaining = self.props.read_text(encoding="utf-8")
        for name in BASELINE + NEAR_MISSES:
            self.assertIn("[{}]: ".format(name), remaining, name)
        self.assertIn("MAPLESU_MOUNT_PROP_CLEAN:3", result.stdout)

    def test_a_property_that_survives_fails_the_run_receipt(self):
        # Make resetprop a no-op: the function must report the leak and fail.
        self.write_bin("resetprop", "#!/bin/sh\nexit 1\n")
        result = self.run_cleanup()
        self.assertNotEqual(0, result.returncode)
        self.assertIn("MAPLESU_MOUNT_PROP_LEAK:3", result.stdout)

    def test_source_only_matches_the_exact_prefix(self):
        body = self.extracted_function()
        self.assertIn("dev\\.mnt\\.(blk|dev|rootdisk)\\.data\\.adb\\.maplesu\\.module-mounts",
                      body)
        self.assertIn("resetprop", body)
        self.assertIn('"$resetprop" -d "$name"', body)
        self.assertIn("MAPLESU_MOUNT_PROP_CLEAN", body)
        self.assertIn("MAPLESU_MOUNT_PROP_LEAK", body)
        # The broad substring pattern the audit named must not be used.
        self.assertNotIn("[^]]*maplesu", body)
        self.assertNotIn("maplesu[^]]*", body)

    def test_cleanup_is_invoked_and_can_fail_the_run(self):
        text = MOUNT_SH.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertIn("cleanup_mount_props || overall=1", text)


if __name__ == "__main__":
    unittest.main()
