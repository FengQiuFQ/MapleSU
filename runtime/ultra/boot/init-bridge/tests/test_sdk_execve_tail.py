"""The original-execve sentinel must survive the actual forwarding function."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "native_sdk_imports.c"
CLANG = os.environ.get("BRIDGE_FIXTURE_CLANG") or shutil.which("clang")


@unittest.skipUnless(CLANG, "clang is needed for the ARM64 forwarding check")
class ExecveTailChecks(unittest.TestCase):
    def test_original_return_address_survives_disabled_sibling_optimization(self):
        source = SOURCE.read_text(encoding="utf-8")
        start = source.index("extern long msu_direct_target___arm64_sys_execve(")
        end = source.index("#if defined(MSU_MANAGEMENT_RESIDENT_TEXT_OWNER)", start)
        forwarding = source[start:end]
        prefix = ("struct pt_regs;\n"
                  "#define noinline __attribute__((noinline))\n"
                  "#define __used __attribute__((used))\n")
        for optimization in ("-O0", "-O2"):
            for fallback in (False, True):
                with self.subTest(optimization=optimization, fallback=fallback):
                    body = forwarding.replace("__has_attribute(musttail)", "0") if fallback else forwarding
                    command = [CLANG, "--target=aarch64-linux-gnu", optimization,
                               "-fno-optimize-sibling-calls", "-fno-omit-frame-pointer",
                               "-fsanitize=shadow-call-stack", "-ffixed-x18",
                               "-mbranch-protection=pac-ret+bti", "-Wall", "-Werror",
                               "-S", "-x", "c", "-", "-o", "-"]
                    result = subprocess.run(command, input=prefix + body, text=True,
                                            capture_output=True, check=True, timeout=30)
                    self.assertRegex(result.stdout, r"(?m)^\s*b\s+msu_direct_target___arm64_sys_execve\s*$")
                    self.assertNotRegex(result.stdout, r"(?m)^\s*bl(?:r)?\s+")
                    self.assertRegex(result.stdout, r"(?m)^\s*(?:hint\s+#34|bti\s+c|\.inst\s+0xd503245f)")
        self.assertEqual(source, SOURCE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

