#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Clean, self-contained KMI builder & packager for MapleSU Ultra bridge.ko."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[3]

BRIDGE_EXCLUDED_C = {"native_reference_probe.c", "native_work_layout_facts.c"}
SU_UNITS = (
    "su_install_registry",
    "su_profile_apply",
    "su_profile_namespace",
    "su_profile_execution",
    "su_profile_resolve",
)
RUNTIME_FACT_UNITS = (
    "manager_runtime_btf",
    "manager_runtime_accessor",
    "manager_task_profile_runtime",
)
NONROOT_UNITS = (
    "su_nonroot_transition",
    "su_nonroot_transition_work",
    "su_nonroot_mount_source",
)
HOST_RUNTIME_UNITS = (
    "manager_installation_state",
    "manager_su_runtime_factory",
    "manager_su_gate",
    "manager_su_runtime_target",
    "su_observed_install_source",
    "su_durable_authority",
    "su_durable_modern",
)
EARLY_RUNTIME_UNITS = (
    "manager_early_fixed",
    "manager_early_oem",
    "manager_early_root",
    "manager_early_selinux",
    "manager_early_runtime_factory",
    "manager_early_root_backend",
    "manager_early_selinux_backend",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strip_c_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)


def extract_brace_body(text: str, pattern: str, error_code: str) -> str:
    match = re.search(pattern, text)
    if not match:
        raise RuntimeError(error_code)
    depth, idx = 1, match.end()
    while depth and idx < len(text):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
        idx += 1
    if depth != 0:
        raise RuntimeError(error_code + "_UNCLOSED")
    return text[match.end() : idx - 1]


def detect_page_size(config_lines: set[str]) -> int:
    pages = [
        size
        for token, size in (("4K", 4096), ("16K", 16384), ("64K", 65536))
        if f"CONFIG_ARM64_{token}_PAGES=y" in config_lines
    ]
    if len(pages) != 1:
        raise RuntimeError("ULTRA_BRIDGE_PAGE_SIZE_CONFIG")
    return pages[0]


def detect_cfi_mode(kmi: str, config_lines: set[str]) -> str:
    if "CONFIG_CFI_CLANG=y" not in config_lines and "CONFIG_CFI=y" not in config_lines:
        return "none"
    series = kmi.split("-", 1)[1]
    major, minor = (int(x) for x in series.split(".", 1))
    return "legacy-lto-cfi" if (major, minor) < (6, 1) else "kcfi"


def detect_uts_release(kdir: Path) -> str:
    header = (kdir / "include/generated/utsrelease.h").read_text(encoding="utf-8")
    matches = re.findall(r'^#define\s+UTS_RELEASE\s+"([^"\r\n]+)"$', header, re.M)
    if len(matches) != 1:
        raise RuntimeError("ULTRA_BRIDGE_UTS_RELEASE_MISSING")
    return matches[0]


def detect_kernel_features(kmi: str, kdir: Path, ksrc: Path, config_lines: set[str]) -> tuple[dict[str, int], int]:
    fs_text = strip_c_comments((ksrc / "include/linux/fs_struct.h").read_text(encoding="utf-8"))
    fs_body = extract_brace_body(fs_text, r"\bstruct\s+fs_struct\s*\{", "ULTRA_BRIDGE_FS_STRUCT")
    seq_types = re.findall(r"\b([A-Za-z_]\w*)\s+seq\s*;", fs_body)
    if len(seq_types) != 1:
        raise RuntimeError("ULTRA_BRIDGE_FS_SEQ")
    fs_has_lock = int(bool(re.search(r"\bspinlock_t\s+lock\s*;", fs_body)))
    fs_seqlock = int(seq_types[0] == "seqlock_t")

    execmem_hdr = ksrc / "include/linux/execmem.h"
    execmem_rw = 0
    if execmem_hdr.is_file():
        execmem_text = strip_c_comments(execmem_hdr.read_text(encoding="utf-8"))
        execmem_rw = int(bool(re.search(r"\bexecmem_alloc_rw\s*\(", execmem_text)))

    internal_text = strip_c_comments((ksrc / "fs/internal.h").read_text(encoding="utf-8"))
    pm_match = re.search(
        r"\bint\s+path_mount\s*\([^;{}]*?,[^;{}]*?\b(const\s+)?struct\s+path\s*\*",
        internal_text,
        re.S,
    )
    if not pm_match:
        raise RuntimeError("ULTRA_BRIDGE_PATH_MOUNT_SIGNATURE")
    path_mount_const = int(bool(pm_match.group(1)))

    seccomp_locks = 0
    if "CONFIG_SECCOMP_FILTER=y" in config_lines:
        seccomp_path = ksrc / "kernel/seccomp.c"
        if not seccomp_path.is_file():
            seccomp_path = REPO_ROOT / f"kernel/ultra/profiles/policy/{kmi}/source/seccomp.c"
        if not seccomp_path.is_file():
            raise RuntimeError(f"ULTRA_BRIDGE_SECCOMP_SOURCE_MISSING:{kmi}")
        seccomp_text = strip_c_comments(seccomp_path.read_text(encoding="utf-8"))
        seccomp_body = extract_brace_body(
            seccomp_text,
            r"\bvoid\s+seccomp_filter_release\s*\(\s*struct\s+task_struct\s*\*\s*\w+\s*\)\s*\{",
            "ULTRA_BRIDGE_SECCOMP_BODY",
        )
        compact = re.sub(r"\s+", "", seccomp_body)
        seccomp_locks = int("spin_lock_irq(&" in compact and "->sighand->siglock)" in compact)

    cred_text = strip_c_comments((ksrc / "include/linux/cred.h").read_text(encoding="utf-8"))
    cred_body = extract_brace_body(cred_text, r"\bstruct\s+cred\s*\{", "ULTRA_BRIDGE_CRED_STRUCT")
    cred_ucounts = int(bool(re.search(r"\bstruct\s+ucounts\s*\*\s*ucounts\s*;", cred_body)))

    features = {
        "MSU_RESOLVER_FS_HAS_LOCK": fs_has_lock,
        "MSU_RESOLVER_FS_SEQLOCK": fs_seqlock,
        "MSU_MANAGEMENT_EXECMEM_ALLOC_RW": execmem_rw,
        "MSU_MANAGEMENT_TASK_STATE_VERIFIED": 1,
        "MSU_PATH_MOUNT_PATH_CONST": path_mount_const,
        "MSU_TASK_SECCOMP_RELEASE_LOCKS_TASK": seccomp_locks,
        "MSU_MANAGEMENT_CRED_UCOUNTS": cred_ucounts,
        "MSU_SU_NAMESPACE_NATIVE": 1,
        "MSU_MANAGEMENT_RESIDENT_TEXT_OWNER": 1,
    }
    return features, path_mount_const


def stage_sources(
    stage_dir: Path,
    kmi: str,
    kdir: Path,
    ksrc: Path,
    config_lines: set[str],
    page_bytes: int,
    work56_overlay: bool = False,
) -> None:
    bridge_dir = REPO_ROOT / "kernel/ultra/init-bridge"
    for item in sorted(bridge_dir.iterdir()):
        if item.name in BRIDGE_EXCLUDED_C:
            continue
        if item.suffix in (".c", ".h") or item.name in ("Kbuild", "preinit_blob.S"):
            shutil.copyfile(item, stage_dir / item.name)

    (stage_dir / "preinit").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(bridge_dir / "preinit/runner.c", stage_dir / "preinit/runner.c")

    nolibc_root = REPO_ROOT / "kernel/normal/kernel/preinit/runner/nolibc"
    for hdr in sorted(nolibc_root.rglob("*.h")):
        dst = stage_dir / "preinit/nolibc" / hdr.relative_to(nolibc_root)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(hdr, dst)

    (stage_dir / "producer/module").mkdir(parents=True, exist_ok=True)
    boot_sdk_dir = REPO_ROOT / "kernel/ultra/boot-sdk"
    for name in ("maplesu_boot_sdk.c", "boot_sdk_call.S", "boot_sdk_protocol.h", "boot_sdk_allocator.h"):
        shutil.copyfile(boot_sdk_dir / name, stage_dir / "producer/module" / name)
    shutil.copyfile(REPO_ROOT / "kernel/include/boot_sdk_abi.h", stage_dir / "producer/boot_sdk_abi.h")
    abi_include = stage_dir.parents[1] / "include/boot_sdk_abi.h"
    abi_include.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO_ROOT / "kernel/include/boot_sdk_abi.h", abi_include)

    auth_dir = REPO_ROOT / "userspace/runtime/ultra/authorization"
    for name in (
        "request_protocol.h",
        "execution_frame.h",
        "legacy_hook_private.h",
        "publication_return_private.h",
        "legacy_module_credential.h",
    ):
        shutil.copyfile(auth_dir / name, stage_dir / name)
    (stage_dir / "linux/maplesu").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(auth_dir / "legacy_hook_private.h", stage_dir / "linux/maplesu/legacy_hook_private.h")

    identity_dir = REPO_ROOT / "kernel/ultra/identity"
    for src in sorted(identity_dir.rglob("*")):
        if src.is_file() and (src.suffix in (".c", ".h", ".inc")):
            dst = stage_dir / "host" / src.relative_to(identity_dir)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)

    su_dir = REPO_ROOT / "userspace/sdk/sdk/src/module/su_redirect_tu/kernel"
    for unit in SU_UNITS:
        for suffix in (".c", ".h"):
            shutil.copyfile(su_dir / (unit + suffix), stage_dir / "host" / (unit + suffix))
    shutil.copyfile(su_dir / "su_exec_session.h", stage_dir / "host/su_exec_session.h")
    session_c_dst = stage_dir / "sdk/src/module/su_redirect_tu/kernel/su_exec_session.c"
    session_c_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(su_dir / "su_exec_session.c", session_c_dst)

    receipt_dst = stage_dir / "sdk/src/payload/su/su_session_receipt.h"
    receipt_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO_ROOT / "userspace/sdk/sdk/src/payload/su/su_session_receipt.h", receipt_dst)

    (stage_dir / "native-private/fs").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ksrc / "fs/mount.h", stage_dir / "native-private/fs/mount.h")

    with_selinux = "CONFIG_SECURITY_SELINUX=y" in config_lines
    if with_selinux:
        selinux_dst = stage_dir / "native-private/selinux"
        selinux_dst.mkdir(parents=True, exist_ok=True)
        for hdr in sorted((ksrc / "security/selinux/include").glob("*.h")):
            shutil.copyfile(hdr, selinux_dst / hdr.name)
        for gen_name in ("flask.h", "av_permissions.h"):
            gen_src = kdir / "security/selinux" / gen_name
            if not gen_src.is_file():
                gen_src = ksrc / "security/selinux" / gen_name
            if gen_src.is_file():
                shutil.copyfile(gen_src, selinux_dst / gen_name)

    features, path_mount_const = detect_kernel_features(kmi, kdir, ksrc, config_lines)
    qualifier = "const" if path_mount_const else ""
    cfg_lines = ["#ifndef MSU_INIT_BRIDGE_FEATURE_CONFIG", "#define MSU_INIT_BRIDGE_FEATURE_CONFIG"]
    for key, val in features.items():
        cfg_lines.append(f"#define {key} {val}")
    cfg_lines.append(f"#define MSU_PATH_MOUNT_PATH_QUALIFIER {qualifier}".rstrip())
    cfg_lines.append("#endif\n")
    (stage_dir / "host/msu_resolver_build_config.h").write_text("\n".join(cfg_lines), encoding="utf-8")

    (stage_dir / "boot_sdk_layout.h").write_text(
        "#define MSU_BS_STATIC_BOOTSTRAP 0\n"
        "#define MSU_BS_ENVIRONMENT 1\n"
        "#define MSU_BS_EXECVE_REG 1\n"
        "#define MSU_BS_EXECVE_CHAR 0\n"
        "#define MSU_BS_ALLOCATOR_NOPROF 0\n"
        f"#define MSU_BS_PAGE_BYTES {page_bytes}\n",
        encoding="utf-8",
    )

    session_obj = "sdk/src/module/su_redirect_tu/kernel/su_exec_session.o"
    core_units = ("manager_task_state", "manager_credential_domain", "manager_dynamic_layout") + RUNTIME_FACT_UNITS
    core_objs = [f"host/{u}.o" for u in core_units] + [session_obj] + [f"host/{u}.o" for u in NONROOT_UNITS]
    core_mk = ["maplesu_ultra_bridge-y += " + " ".join(core_objs)]
    if with_selinux:
        core_mk.append(
            "CFLAGS_host/manager_credential_domain.o += -DMSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED=1 -I$(src)/native-private/selinux"
        )
    core_mk.append("ccflags-y += -DMSU_SU_EXEC_SESSION_NATIVE=1")
    core_mk.append(f"CFLAGS_{session_obj} += -DMSU_INIT_BRIDGE_HOST_IMPORTS=1 -include $(src)/native_imports.h")
    core_mk.append("ccflags-y += -DMSU_INIT_BRIDGE_RUNTIME_FACTS=1")
    for unit in RUNTIME_FACT_UNITS + ("manager_su_runtime_target",):
        core_mk.append(f"CFLAGS_host/{unit}.o += -DMSU_INIT_BRIDGE_HOST_IMPORTS=1 -include $(src)/native_imports.h")
    core_mk.append("ccflags-y += -DMSU_SU_NONROOT_NATIVE=1")
    for unit in NONROOT_UNITS:
        core_mk.append(f"CFLAGS_host/{unit}.o += -DMSU_INIT_BRIDGE_HOST_IMPORTS=1 -include $(src)/native_imports.h")
    for unit in ("manager_dynamic_layout", "su_nonroot_mount_source"):
        core_mk.append(f"CFLAGS_host/{unit}.o += -I$(src)/native-private")
    (stage_dir / "selected-core.mk").write_text("\n".join(core_mk) + "\n", encoding="utf-8")

    (stage_dir / "native_factory_bind.h").write_text(
        "/* SPDX-License-Identifier: GPL-3.0-only */\n"
        "#ifndef MSU_INIT_BRIDGE_FACTORY_BIND_H\n"
        "#define MSU_INIT_BRIDGE_FACTORY_BIND_H\n"
        '#include "manager_installation_state.h"\n'
        '#include "manager_management.h"\n'
        "int msu_init_bridge_installation_init(const maplesu_host_instance *host, const unsigned char name[16]);\n"
        "#ifdef MSU_INIT_BRIDGE_RESIDENT_FACTORY\n"
        "#define msu_installation_init msu_init_bridge_installation_init\n"
        "#endif\n"
        "#endif\n",
        encoding="utf-8",
    )
    (stage_dir / "native_factory_bind.c").write_text(
        "// SPDX-License-Identifier: GPL-3.0-only\n"
        '#include "native_factory_bind.h"\n'
        '#include "manager_early_runtime_factory.h"\n'
        '#include "manager_su_runtime_factory.h"\n'
        '#include "native_lookup.h"\n'
        "_Static_assert(__builtin_types_compatible_p(typeof(&msu_init_bridge_installation_init),\n"
        '    typeof(&msu_installation_init)), "actual installation constructor prototype");\n'
        "int msu_init_bridge_installation_init(const maplesu_host_instance *host, const unsigned char name[16])\n"
        "{\n"
        "    int error = msu_su_runtime_target_bind(msu_init_bridge_lookup, msu_init_bridge_resolve_cfi);\n"
        "    if (error) return error;\n"
        "    error = msu_early_runtime_target_bind(msu_init_bridge_lookup, msu_init_bridge_resolve_cfi);\n"
        "    return error ? error : msu_installation_init(host, name);\n"
        "}\n",
        encoding="utf-8",
    )

    runtime_units = HOST_RUNTIME_UNITS + ("manager_ksu_compat",) + EARLY_RUNTIME_UNITS
    runtime_objs = [f"host/{u}.o" for u in runtime_units] + ["native_factory_bind.o"]
    runtime_tus = (
        "manager_installation_state",
        "manager_su_runtime_factory",
        "su_observed_install_source",
        "su_durable_authority",
        "su_durable_modern",
        "manager_ksu_compat",
    ) + EARLY_RUNTIME_UNITS
    (stage_dir / "selected-runtime.mk").write_text(
        "maplesu_ultra_bridge-y += " + " ".join(runtime_objs) + "\n"
        "host_tus += " + " ".join(runtime_tus) + "\n"
        "CFLAGS_host/manager_resident_host.o += -DMSU_INIT_BRIDGE_RESIDENT_FACTORY=1 -include $(src)/native_factory_bind.h\n",
        encoding="utf-8",
    )

    if work56_overlay:
        wq_path = find_workqueue_header(ksrc)
        if wq_path is None:
            raise RuntimeError("ULTRA_BRIDGE_WORK56_OVERLAY_ANCHOR_MISSING")
        wq_src = wq_path.read_text(encoding="utf-8")
        pattern = r"(\bstruct\s+work_struct\s*\{[^}]*?\bANDROID_KABI_RESERVE\s*\(\s*2\s*\)\s*;[^}]*?)(\n\};)"
        updated, count = re.subn(
            pattern,
            r"\1\n\tANDROID_OEM_DATA(1);\2\n_Static_assert(sizeof(struct work_struct) == 56, \"work56 size\");",
            wq_src,
            count=1,
            flags=re.S,
        )
        if count != 1:
            pattern = r"(\bstruct\s+work_struct\s*\{[^}]*?\bwork_func_t\s+func\s*;[^}]*?)(\n\};)"
            updated, count = re.subn(
                pattern,
                r"\1\n\tunsigned long msu_oem_work56_pad[3];\2\n_Static_assert(sizeof(struct work_struct) == 56, \"work56 size\");",
                wq_src,
                count=1,
                flags=re.S,
            )
        if count != 1:
            raise RuntimeError("ULTRA_BRIDGE_WORK56_OVERLAY_ANCHOR_MISSING")
        if "#include <linux/android_vendor.h>" not in updated and "ANDROID_OEM_DATA" in updated:
            updated = "#include <linux/android_vendor.h>\n" + updated
        overlay_hdr = stage_dir / "overlay" / wq_path.relative_to(ksrc)
        overlay_hdr.parent.mkdir(parents=True, exist_ok=True)
        overlay_hdr.write_text(updated, encoding="utf-8")
        (stage_dir / "work-layout-variant.mk").write_text(
            "LINUXINCLUDE := -I$(src)/overlay/include $(LINUXINCLUDE)\n",
            encoding="utf-8",
        )


def verify_and_inspect_ko(ko_bytes: bytes, kdir: Path, page_bytes: int, cfi_mode: str) -> int:
    if ko_bytes[:7] != b"\x7fELF\x02\x01\x01":
        raise RuntimeError("ULTRA_BRIDGE_INVALID_ELF")
    e_shoff = struct.unpack_from("<Q", ko_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ko_bytes, 58)
    shstr_off, shstr_sz = struct.unpack_from("<QQ", ko_bytes, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = ko_bytes[shstr_off : shstr_off + shstr_sz]

    symtab_hdr = None
    sections = []
    for idx in range(e_shnum):
        at = e_shoff + idx * e_shentsize
        nm_off, sh_type, sh_flags, _, sh_off, sh_sz, sh_link = struct.unpack_from("<IIQQQQI", ko_bytes, at)
        name = shstr[nm_off:].split(b"\0", 1)[0].decode("latin1")
        sections.append((name, sh_type, sh_flags, sh_off, sh_sz, sh_link))
        if name == ".symtab" and sh_type == 2:
            symtab_hdr = (sh_off, sh_sz, sh_link)

    if symtab_hdr is None:
        raise RuntimeError("ULTRA_BRIDGE_SYMTAB_MISSING")

    sym_off, sym_sz, str_idx = symtab_hdr
    _, _, _, str_off, str_sz, _ = sections[str_idx]
    strtab = ko_bytes[str_off : str_off + str_sz]

    exports = set()
    for line in (kdir / "Module.symvers").read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            exports.add(parts[1])

    ignored_undef = {"__this_module", "_GLOBAL_OFFSET_TABLE_"}
    unexpected_undef = []
    prefix_sym = None
    blr_sym = None

    for cur in range(sym_off, sym_off + sym_sz, 24):
        st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from("<IBBHQQ", ko_bytes, cur)
        name = strtab[st_name:].split(b"\0", 1)[0].decode("latin1")
        if not name:
            continue
        bind = st_info >> 4
        if st_shndx == 0 and bind == 1 and name not in ignored_undef and name not in exports:
            if not (cfi_mode == "legacy-lto-cfi" and name.startswith("msu_direct_target_")):
                unexpected_undef.append(name)
        if name == "msu_sdk_call_prefix":
            prefix_sym = (st_shndx, st_value)
        elif name == "msu_sdk_call_blr":
            blr_sym = (st_shndx, st_value)

    if unexpected_undef:
        raise RuntimeError("ULTRA_BRIDGE_UNEXPECTED_UNDEFINED:" + ",".join(sorted(unexpected_undef)))
    if not prefix_sym or not blr_sym or prefix_sym[0] != blr_sym[0]:
        raise RuntimeError("ULTRA_BRIDGE_METADATA_SYMBOLS_MISSING")

    return page_bytes - (blr_sym[1] - prefix_sym[1])


def compile_ko(stage_dir: Path, kdir: Path, strip_bin: str, objcopy_bin: str) -> bytes:
    cmd = [
        "make",
        "-C",
        str(kdir),
        f"M={stage_dir}",
        "ARCH=arm64",
        "LLVM=1",
        "LLVM_IAS=1",
        "KBUILD_MODPOST_WARN=1",
        f"-j{os.cpu_count() or 4}",
        "modules",
    ]
    subprocess.run(cmd, check=True)
    ko_path = stage_dir / "maplesu_ultra_bridge.ko"
    if not ko_path.is_file():
        raise RuntimeError("ULTRA_BRIDGE_KO_MISSING")
    subprocess.run([strip_bin, "--strip-debug", str(ko_path)], check=True)
    subprocess.run(
        [objcopy_bin, "--remove-section=.BTF", "--remove-section=.BTF.base", str(ko_path)],
        check=True,
    )
    return ko_path.read_bytes()


def find_workqueue_header(ksrc: Path) -> Path | None:
    for rel in ("include/linux/workqueue.h", "include/linux/workqueue_types.h"):
        wq_path = ksrc / rel
        if not wq_path.is_file():
            continue
        wq_src = wq_path.read_text(encoding="utf-8")
        if re.search(r"\bstruct\s+work_struct\s*\{[^}]*?\bANDROID_KABI_RESERVE\s*\(\s*2\s*\)\s*;", wq_src, flags=re.S):
            return wq_path
        if re.search(r"\bstruct\s+work_struct\s*\{[^}]*?\bwork_func_t\s+func\s*;[^}]*?\n\};", wq_src, flags=re.S):
            return wq_path
    return None


def has_work56_anchor(ksrc: Path) -> bool:
    return find_workqueue_header(ksrc) is not None


def build_kmi(kmi: str, kdir: Path, ksrc: Path, out_dir: Path, handoff_path: Path | None) -> None:
    config_lines = set((kdir / ".config").read_text(encoding="utf-8").splitlines())
    page_bytes = detect_page_size(config_lines)
    cfi_mode = detect_cfi_mode(kmi, config_lines)
    release = detect_uts_release(kdir)
    clang_dir = os.environ.get("CLANG_PATH", "")
    strip_bin = str(Path(clang_dir) / "llvm-strip") if clang_dir else "llvm-strip"
    objcopy_bin = str(Path(clang_dir) / "llvm-objcopy") if clang_dir else "llvm-objcopy"

    with tempfile.TemporaryDirectory(prefix=f"msu-bridge-{kmi}-") as tmp:
        tmp_root = Path(tmp)
        base_stage = tmp_root / "base/kernel/ultra/init-bridge"
        base_stage.mkdir(parents=True)
        stage_sources(base_stage, kmi, kdir, ksrc, config_lines, page_bytes, work56_overlay=False)
        ko_bytes = compile_ko(base_stage, kdir, strip_bin, objcopy_bin)
        displacement = verify_and_inspect_ko(ko_bytes, kdir, page_bytes, cfi_mode)

        if has_work56_anchor(ksrc):
            work56_stage = tmp_root / "work56/kernel/ultra/init-bridge"
            work56_stage.mkdir(parents=True)
            stage_sources(work56_stage, kmi, kdir, ksrc, config_lines, page_bytes, work56_overlay=True)
            work56_bytes = compile_ko(work56_stage, kdir, strip_bin, objcopy_bin)
            work56_disp = verify_and_inspect_ko(work56_bytes, kdir, page_bytes, cfi_mode)
            if work56_disp != displacement:
                raise RuntimeError("ULTRA_BRIDGE_WORK56_DISPLACEMENT_MISMATCH")
            header = struct.pack("<8sIIQQ", b"MSUBWV01", 32, 0, len(work56_bytes), 0)
            sec_path = tmp_root / "work56.sec"
            sec_path.write_bytes(header + work56_bytes)
            merged_ko = tmp_root / "bridge.ko"
            merged_ko.write_bytes(ko_bytes)
            subprocess.run(
                [objcopy_bin, "--add-section", f".msu.bridge.work56={sec_path}", str(merged_ko)],
                check=True,
            )
            ko_bytes = merged_ko.read_bytes()

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "bridge.ko").write_bytes(ko_bytes)
    meta = {
        "schemaVersion": 2,
        "kind": "kmi-component",
        "kmi": kmi,
        "architecture": "arm64",
        "pageSize": page_bytes,
        "cfiMode": cfi_mode,
        "kernelRelease": release,
        "credentialMode": "keyless",
        "metadataDisplacement": displacement,
        "runtimeFactsAbi": "maplesu-runtime-facts/1",
        "handoff": "ultra-init",
        "bridge": "bridge.ko",
        "bridgeSha256": sha256_bytes(ko_bytes),
    }
    if handoff_path is not None:
        meta["handoffSha256"] = sha256_bytes(handoff_path.read_bytes())
    (out_dir / "manifest.json").write_text(json.dumps(meta, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def assemble_catalog(components_dir: Path, handoff_path: Path, out_dir: Path) -> None:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    handoff_bytes = handoff_path.read_bytes()
    handoff_sha = sha256_bytes(handoff_bytes)
    (out_dir / "ultra-init").write_bytes(handoff_bytes)

    catalog_rows = []
    for comp_src in sorted(components_dir.iterdir()):
        if not comp_src.is_dir() or not (comp_src / "manifest.json").is_file():
            continue
        manifest = json.loads((comp_src / "manifest.json").read_text(encoding="utf-8"))
        kmi = manifest["kmi"]
        ko_bytes = (comp_src / "bridge.ko").read_bytes()
        manifest["handoff"] = "ultra-init"
        manifest["handoffSha256"] = handoff_sha
        manifest["bridge"] = "bridge.ko"
        manifest["bridgeSha256"] = sha256_bytes(ko_bytes)
        manifest.pop("sourceGenerationSha256", None)
        manifest_bytes = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        manifest_sha = sha256_bytes(manifest_bytes)

        prefix = f"components/{kmi}/"
        comp_dst = out_dir / "components" / kmi
        comp_dst.mkdir(parents=True, exist_ok=True)
        (comp_dst / "bridge.ko").write_bytes(ko_bytes)
        (comp_dst / "manifest.json").write_bytes(manifest_bytes)

        catalog_rows.append(
            {
                "architecture": manifest["architecture"],
                "cfiMode": manifest["cfiMode"],
                "kmi": kmi,
                "manifestSha256": manifest_sha,
                "pageSize": manifest["pageSize"],
                "prefix": prefix,
            }
        )

    if not catalog_rows:
        raise RuntimeError("ULTRA_BRIDGE_CATALOG_EMPTY")

    catalog = {
        "schema": "maplesu-init-bridge-catalog/2",
        "components": sorted(catalog_rows, key=lambda r: r["kmi"]),
    }
    (out_dir / "catalog-kmi.json").write_text(
        json.dumps(catalog, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assemble-catalog", action="store_true")
    parser.add_argument("--kmi")
    parser.add_argument("--kernel-build", type=Path)
    parser.add_argument("--kernel-source", type=Path)
    parser.add_argument("--components-dir", type=Path)
    parser.add_argument("--handoff", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.assemble_catalog:
        if not args.components_dir or not args.handoff:
            raise SystemExit("--assemble-catalog requires --components-dir and --handoff")
        assemble_catalog(args.components_dir.resolve(), args.handoff.resolve(), args.out.resolve())
        return

    if not args.kmi:
        raise SystemExit("--kmi is required for module build")
    kdir = (args.kernel_build or Path(os.environ.get("KDIR", f"/opt/ddk/kdir/{args.kmi}"))).resolve()
    if args.kernel_source:
        ksrc = args.kernel_source.resolve()
    elif Path(f"/opt/ddk/src/{args.kmi}").is_dir():
        ksrc = Path(f"/opt/ddk/src/{args.kmi}").resolve()
    elif (kdir / "source").exists():
        ksrc = (kdir / "source").resolve()
    else:
        ksrc = kdir
    build_kmi(args.kmi, kdir, ksrc, args.out.resolve(), args.handoff.resolve() if args.handoff else None)


if __name__ == "__main__":
    main()
