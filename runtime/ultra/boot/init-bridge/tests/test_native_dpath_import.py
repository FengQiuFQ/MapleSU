"""Exercise the real __d_path thunk and optional modern-CFI initialization."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

BRIDGE = Path(__file__).resolve().parents[1]
CC = os.environ.get("BRIDGE_FIXTURE_CC") or shutil.which("cc") or shutil.which("gcc")


@unittest.skipUnless(CC, "A host C compiler is required")
class DPathImportChecks(unittest.TestCase):
    def test_body_only_legacy_call_and_modern_missing_entry(self):
        source = (BRIDGE / "native_imports.c").read_text()
        macros = re.findall(r"^#define IMPORT_RETURN\([^\n]*\\\n(?:[^\n]*\\\n)*[^\n]*", source, re.M)
        thunk = re.search(r"IMPORT_RETURN\(char \*, __d_path,.*?\(path, root, buffer, length\)\)", source, re.S).group()
        at = source.index("    IMPORT(__d_path);")
        begin = source.rfind("#if ", 0, at)
        end = source.index('    address = msu_init_bridge_lookup("namespace_sem");', at)
        initializer = source[begin:end]
        for legacy in (0, 1):
            for missing in (0, 1):
                with self.subTest(legacy=legacy, missing=missing), tempfile.TemporaryDirectory(prefix="dpath-import-") as directory:
                    body = """
#include <assert.h>
#include <stddef.h>
#define noinline __attribute__((noinline))
#define __used __attribute__((used))
#define MODULE 1
struct path { int token; };
extern char *__d_path(const struct path *, const struct path *, char *, int);
static unsigned int resolutions, calls;
static __attribute__((unused)) char *native_body(const struct path *path, const struct path *root, char *buffer, int length) {
    assert(path->token == 7 && root->token == 9 && length == -34);
    ++calls; return buffer + 2;
}
""" + "#define MSU_INIT_BRIDGE_CFI_LEGACY " + str(legacy) + "\n" + macros[0 if legacy else 1] + "\n" + thunk + "\n"
                    if legacy:
                        body += "char *msu_direct_target___d_path(const struct path *a,const struct path *b,char *c,int d) { return native_body(a,b,c,d); }\n"
                    body += """
static int __attribute__((unused)) msu_init_bridge_resolve_cfi(const char *name, const void *reference, unsigned long *address) {
    (void)name; assert(reference == (void *)ref___d_path); ++resolutions;
""" + ("    return -2;\n" if missing else "    *address = (unsigned long)native_body; return 0;\n") + """
}
#define IMPORT(name) do { msu_native_##name = ref_##name; } while (0)
int main(void) {
    unsigned long address __attribute__((unused)) = 0;
""" + initializer + """
    struct path path = {7}, root = {9}; char bytes[8];
    (void)path; (void)root; (void)bytes;
""" + ("""
    assert(msu_native___d_path);
    assert(msu_native___d_path(&path, &root, bytes, -34) == bytes + 2);
    assert(calls == 1);
""" if legacy or not missing else "    assert(!msu_native___d_path && !calls);\n") + (
                        "    assert(resolutions == 0);\n" if legacy else "    assert(resolutions == 1);\n") + "    return 0;\n}\n"
                    root = Path(directory)
                    (root / "fixture.c").write_text(body)
                    command = [CC, "-std=gnu11", "-O2", "-Wall", "-Werror", str(root / "fixture.c"), "-o", str(root / "fixture")]
                    compiled = subprocess.run(command, capture_output=True, text=True, timeout=20)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    subprocess.run([str(root / "fixture")], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()
