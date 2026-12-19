#!/usr/bin/env python3
"""Replay current create_entries against an Image and its matching symbol table."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]


def body(text, signature):
    begin = text.index(signature)
    at = text.index("{", begin) + 1
    depth = 1
    while depth:
        depth += (text[at] == "{") - (text[at] == "}")
        at += 1
    return text[begin:at]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--image", type=Path, help="Patched copy of the paired 6.1 Image; symbols retain their original offsets")
    parser.add_argument("--symbols", type=Path, help="Symbols decoded from the supplied Image")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    kernel = ROOT / "runtime/ultra/identity/kernel"
    reference = ROOT / "native-inputs/kernels/android14-6.1-71c55acc/Image"
    image_path = args.image.resolve() if args.image else reference
    symbols_path = args.symbols.resolve() if args.symbols else reference.with_name("symbols.tsv")
    sources = [image_path, symbols_path, Path(__file__), HERE / "su_gate_entry_fixture.cpp",
               kernel / "manager_su_gate.c", kernel / "manager_su_runtime_factory.c",
               kernel / "manager_su_runtime_factory.h", kernel / "manager_su_runtime_target.c",
               kernel / "manager_management.h", ROOT / "runtime/ultra/authorization/request_protocol.h"]
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources}
    image = image_path.read_bytes()
    symbols = {parts[2]: int(parts[0]) for line in symbols_path.read_text().splitlines()
               if not line.startswith("#") and len(parts := line.split("\t")) == 3}
    target = (kernel / "manager_su_runtime_target.c").read_text(encoding="utf-8")
    names = re.findall(r'\{\s*\.name\s*=\s*"([^"]+)"\s*\}', target)
    if len(names) != 5:
        raise ValueError("native target profile declaration changed")
    hooks = []
    def add(name, kind, argument, result, frame, flags=0):
        offset = symbols[name]
        if any(hook["offset"] == offset for hook in hooks):
            return
        hooks.append(dict(name=name, offset=offset, kind=kind, argument=argument,
                          result=result, frame=frame, flags=flags,
                          words=list(struct.unpack_from("<6I", image, offset))))
    for index, name in enumerate(names):
        if index >= 3 and name not in symbols:
            continue
        add(name, 1 if index == 0 else 2 if index in (1, 3) else 3,
            1, 2 if index == 1 else 4 if index == 3 else 0, index != 0, 6 if index == 0 else 0)
    table = symbols["compat_sys_call_table"]
    base = struct.unpack_from("<Q", image, table + 334 * 8)[0] - symbols["__arm64_sys_faccessat"]
    absent = symbols["__arm64_sys_ni_syscall"] + base
    compat = re.findall(r'\{(\d+),\s*MSU_SU_(STAT|ACCESS),\s*(\d+),\s*(\d+),\s*"([^"]+)"\}', target)
    if len(compat) != 8:
        raise ValueError("compat target declaration changed")
    for number, kind, argument, result, name in compat:
        address = struct.unpack_from("<Q", image, table + int(number) * 8)[0]
        if address == absent:
            continue
        if address != base + symbols[name]:
            raise ValueError("actual compat table/symbol identity differs: " + name)
        add(name, 2 if kind == "STAT" else 3, int(argument), int(result), True)
    for name, kind in (("__arm64_sys_setresuid", 4), ("__arm64_sys_setresuid16", 5), ("__arm64_sys_reboot", 6)):
        if name in symbols:
            add(name, kind, 0, 0, True)
    fixture = sources[3].read_text(encoding="utf-8")
    factory = sources[5].read_text(encoding="utf-8")
    replacements = {
        "// EXACT_HOOK_TYPE": body(sources[6].read_text(encoding="utf-8"), "struct msu_su_runtime_hook {") + ";",
        "// EXACT_DESCRIPTOR_TYPE": body(sources[8].read_text(encoding="utf-8"), "struct msu_runtime_service_descriptor {") + ";",
        "// EXACT_GATE_PREDICATE": body(sources[4].read_text(encoding="utf-8"), "bool msu_su_gate_instruction("),
        "// EXACT_ENTRY_FAILURE": body(factory, "static int entry_failure("),
        "// EXACT_CREATE_ENTRIES": body(factory, "static int create_entries("),
        "// ACTUAL_SELECTED_HOOKS": "static selected_hook selected[] = {\n" + "".join(
            '{"%s",0x%x,{%s},{0x%x,%d,%d,%d,0,0,%d,%s,false}},\n' % (
                item["name"], item["offset"], ",".join(hex(word) for word in item["words"]), item["offset"],
                item["kind"], item["argument"], item["result"], item["flags"], str(item["frame"]).lower()) for item in hooks) + "};",
    }
    for marker, value in replacements.items():
        if fixture.count(marker) != 1:
            raise ValueError("fixture seam changed: " + marker)
        fixture = fixture.replace(marker, value)
    generated = out / "su_gate_entries.cpp"
    generated.write_text(fixture, encoding="utf-8", newline="\n")
    command = [str(args.compiler), "-std=c++20", "-O1", "-g", "-static",
               "-I" + str(ROOT / "runtime/ultra/authorization"), str(generated), "-o", str(out / "su-gate-entries.exe")]
    built = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    (out / "compile.log").write_text(built.stdout + built.stderr, encoding="utf-8")
    result = subprocess.run([str(out / "su-gate-entries.exe")], capture_output=True, text=True, timeout=15) if not built.returncode else None
    if result:
        (out / "run.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    unchanged = all(hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest for path, digest in before.items())
    report = dict(passed=unchanged and result is not None and result.returncode == 0,
        inputs=before, inputsUnchanged=unchanged, actualHooks=hooks, compileCommand=command,
        buildExitCode=built.returncode, exitCode=result.returncode if result else None,
        scope="Exact production create_entries/gate predicate; supplied Image prologues and matching compat table; kernel reads/registration are fixtures; target kernel not executed")
    (out / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(dict(passed=report["passed"], hooks=len(hooks), output=result.stdout if result else built.stderr)))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
