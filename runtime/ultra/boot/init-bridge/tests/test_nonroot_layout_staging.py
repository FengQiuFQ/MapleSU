"""Compile the native mount layout prerequisite with the real staging branch's flags."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

BRIDGE = Path(__file__).resolve().parents[1]
CC = os.environ.get("BRIDGE_FIXTURE_CC") or shutil.which("gcc") or "C:/msys64/ucrt64/bin/gcc.exe"


class NonrootLayoutStaging(unittest.TestCase):
    def test_staged_layout_has_native_header_and_missing_header_is_rejected(self):
        stage = ast.parse((BRIDGE / "stage.py").read_text())
        branches = [node for node in ast.walk(stage) if isinstance(node, ast.If)
                    and isinstance(node.test, ast.Name) and node.test.id == "with_nonroot"
                    and "selected-core.mk" in ast.unparse(node)]
        self.assertEqual(len(branches), 1)
        scope = {"with_nonroot": True, "nonroot_objects": ["host/su_nonroot_mount_source.o"],
                 "content": {"selected-core.mk": b""}}
        exec(compile(ast.Module(body=branches, type_ignores=[]), "stage-native-mounts", "exec"), scope)
        flags = scope["content"]["selected-core.mk"].decode().splitlines()
        layout = (BRIDGE.parents[1] / "identity/kernel/manager_dynamic_layout.c").read_text()
        guard = layout[layout.index("#if __has_include(<fs/mount.h>)"):
                       layout.index('#include "manager_dynamic_layout.h"')]
        with tempfile.TemporaryDirectory(prefix="maplesu-mount-header-") as directory:
            root = Path(directory)
            header = root / "native-private/fs/mount.h"
            header.parent.mkdir(parents=True)
            header.write_text("struct mount { int fixture; };\n")
            source = root / "test.c"
            source.write_text(guard + "\nint fixture;\n")
            for unit in ("manager_dynamic_layout", "su_nonroot_mount_source"):
                selected = [line.split("+=", 1)[1].strip().replace("$(src)", root.as_posix())
                            for line in flags if line.startswith("CFLAGS_host/" + unit + ".o")
                            and "native-private" in line]
                self.assertEqual(len(selected), 1, flags)
                command = [CC, "-std=c11", "-nostdinc", "-I", str(root), "-DMSU_SU_NONROOT_NATIVE=1", *selected,
                           "-c", str(source), "-o", str(root / "test.o")]
                subprocess.run(command, check=True, capture_output=True)
            missing = subprocess.run([CC, "-std=c11", "-nostdinc", "-I", str(root), "-DMSU_SU_NONROOT_NATIVE=1",
                                      "-c", str(source), "-o", str(root / "missing.o")], capture_output=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn(b"private mount layout header", missing.stderr)
            subprocess.run([CC, "-std=c11", "-nostdinc", "-I", str(root), "-c", str(source),
                            "-o", str(root / "optional.o")], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
