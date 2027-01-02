#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Clean, self-contained KMI builder & packager for MapleSU Ultra claim.so."""

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_bridge as bridge  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
CLAIM_ASSETS_DIR = REPO_ROOT / "manager/app/src/main/assets/ultra-manager-claim"
RAW_KMIS = ("android14-6.1", "android15-6.6", "android16-6.12", "android17-6.18")

CLAIM_FLAGS = (
    "-Werror -Wno-declaration-after-statement -fno-lto "
    "-fno-sanitize=cfi,shadow-call-stack -fno-stack-protector "
    "-fno-asynchronous-unwind-tables -fno-unwind-tables "
    "-ffixed-x18 -fPIC -mbranch-protection=standard -mno-outline-atomics "
    "-ffunction-sections -fdata-sections -Oz"
)

CLAIM_EXPORTS = (
    "msu_manager_claim_entry",
    "msu_resolver_compiled_layout",
    "msu_manager_owner_claim_entry",
    "msu_manager_owner_init",
    "msu_manager_owner_discard_unpublished",
    "msu_manager_owner_epoch",
    "msu_manager_owner_claim",
    "msu_manager_owner_allowed",
    "msu_manager_owner_invalidate",
    "msu_manager_owner_compiled_layout",
    "msu_manager_owner_watch_compiled_layout",
    "msu_resolver_target_layout",
    "msu_manager_resident_init",
    "msu_manager_resident_discard",
    "msu_manager_resident_dispatch",
    "msu_management_compiled_layout",
    "msu_procattr_compiled_layout",
    "msu_management_owner_invalidated",
    "msu_credential_replace_current",
    "msu_publication_enter",
    "msu_publication_leave",
    "msu_task_state_compiled_layout",
    "msu_credential_domain_compiled_layout",
    "msu_su_runtime_post_fs_data_event",
    "msu_su_runtime_refresh",
    "msu_su_runtime_sync",
    "msu_su_observed_refresh",
    "msu_runtime_layout",
    "msu_su_session_abi_words",
    "msu_boot_events_abi_words",
    "msu_ksu_compat_layout",
    "msu_task_profile_compiled_layout",
    "msu_task_profile_flags_supported",
    "msu_task_profile_check_current",
    "msu_task_profile_apply_current",
    "msu_task_profile_trace_bind",
    "msu_task_profile_trace_open",
    "msu_task_profile_trace_close",
    "msu_task_profile_trace_ready",
    "msu_task_profile_sys_enter",
    "msu_task_profile_marker_entry",
    "msu_task_profile_marker_return",
    "msu_task_profile_trace_compiled_layout",
    "msu_task_profile_target",
    "msu_task_profile_marker_target",
    "msu_su_runtime_profiles",
)

BASE_UNITS = (
    "install_records",
    "protected_install_kernel",
    "manager_apk_identity",
    "manager_claim_entry",
    "manager_owner",
    "manager_owner_watch",
    "manager_resident_host",
    "manager_management",
    "manager_uid_gateway",
    "manager_uid_snapshot",
    "manager_bytes",
    "manager_dynamic_layout",
    "manager_task_state",
    "manager_credential_domain",
)

SU_UNITS = (
    "su_install_registry",
    "su_profile_apply",
    "su_profile_execution",
    "su_profile_namespace",
    "su_profile_resolve",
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

ADDITIONAL_UNITS = (
    "manager_early_fixed",
    "manager_early_oem",
    "manager_early_root",
    "manager_early_selinux",
    "manager_early_runtime_factory",
    "manager_early_root_backend",
    "manager_early_selinux_backend",
    "su_nonroot_transition",
    "su_nonroot_transition_work",
    "su_nonroot_mount_source",
    "native_lookup",
    "native_root",
    "su_exec_session",
    "boot_events",
    "manager_ksu_compat",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class BtfReader:
    """Minimal BTF type-signature formatter byte-compatible with UltraKernelBtf.kt."""

    def __init__(self, btf_bytes: bytes):
        magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
            "<HBBIIIII", btf_bytes, 0
        )
        if magic != 0xEB9F or version != 1:
            raise RuntimeError("ULTRA_CLAIM_BTF_HEADER")
        self.data = btf_bytes
        self.str_base = hdr_len + str_off
        self.str_end = self.str_base + str_len
        self.types = [None]  # 1-indexed
        self.funcs: dict[str, list[int]] = {}
        self.vars: dict[str, list[int]] = {}

        cur = hdr_len + type_off
        end = cur + type_len
        while cur < end:
            name_off, info, size_or_type = struct.unpack_from("<III", btf_bytes, cur)
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            kflag = (info >> 31) & 1
            extra = cur + 12
            idx = len(self.types)
            self.types.append((name_off, kind, vlen, size_or_type, bool(kflag), extra))
            if kind == 1:  # INT
                cur = extra + 4
            elif kind == 3:  # ARRAY
                cur = extra + 12
            elif kind in (4, 5):  # STRUCT, UNION
                cur = extra + vlen * 12
            elif kind == 6:  # ENUM
                cur = extra + vlen * 8
            elif kind == 19:  # ENUM64
                cur = extra + vlen * 12
            elif kind == 13:  # FUNC_PROTO
                cur = extra + vlen * 8
            elif kind == 14:  # VAR
                cur = extra + 4
                vname = self.name(name_off)
                if vname:
                    self.vars.setdefault(vname, []).append(idx)
            elif kind == 15:  # DATASEC
                cur = extra + vlen * 12
            elif kind == 17:  # DECL_TAG
                cur = extra + 4
            else:
                if kind == 12:  # FUNC
                    fname = self.name(name_off)
                    if fname:
                        self.funcs.setdefault(fname, []).append(idx)
                cur = extra

    def u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, off)[0]

    def name(self, off: int) -> str:
        at = self.str_base + off
        nul = self.data.find(b"\0", at, self.str_end)
        if nul < 0:
            raise RuntimeError("ULTRA_CLAIM_BTF_STRING")
        return self.data[at:nul].decode("utf-8")

    def signature(self, index: int, depth: int = 0, pointer: bool = False) -> str:
        if index == 0:
            return "v"
        if depth >= 32:
            raise RuntimeError("ULTRA_CLAIM_BTF_CYCLE")
        tid = index
        rec = None
        for _ in range(64):
            if tid == 0:
                return "v"
            cand = self.types[tid]
            if cand[1] not in (8, 9, 10, 11, 18):
                rec = cand
                break
            tid = cand[3]
        if rec is None:
            raise RuntimeError("ULTRA_CLAIM_BTF_MODIFIER_CYCLE")
        name_off, kind, count, val, kflag, extra = rec
        if kind == 1:
            return f"i{val}:{self.u32(extra)}"
        if kind == 2:
            return "*" + self.signature(val, depth + 1, True)
        if kind == 3:
            return f"a{self.u32(extra + 8)}:" + self.signature(self.u32(extra), depth + 1, False)
        if kind in (4, 5):
            tname = self.name(name_off)
            prefix = ("s" if kind == 4 else "u") + tname
            if not pointer or not tname:
                parts = [f"{prefix}:{val}{{"]
                for i in range(count):
                    fat = extra + i * 12
                    parts.append(f"{self.u32(fat + 8)}={self.signature(self.u32(fat + 4), depth + 1, False)};")
                parts.append("}")
                return "".join(parts)
            return prefix
        if kind in (6, 19):
            stride = 8 if kind == 6 else 12
            parts = [f"e{val}{'s' if kflag else 'u'}{{"]
            for i in range(count):
                fat = extra + i * stride
                low = self.u32(fat + 4)
                ev = low if kind == 6 else (low | (self.u32(fat + 8) << 32))
                parts.append(f"{self.name(self.u32(fat))}={ev};")
            parts.append("}")
            return "".join(parts)
        if kind == 7:
            return ("u" if kflag else "s") + self.name(name_off)
        if kind == 12:
            return self.signature(val, depth + 1, False)
        if kind == 13:
            args = "".join(f"{self.signature(self.u32(extra + i * 8 + 4), depth + 1, False)};" for i in range(count))
            return f"f{self.signature(val, depth + 1, False)}({args})"
        raise RuntimeError(f"ULTRA_CLAIM_BTF_UNSUPPORTED_KIND:{kind}")

    def function_sig(self, fn_name: str) -> str | None:
        ids = self.funcs.get(fn_name, [])
        sigs = list(dict.fromkeys(self.signature(i) for i in ids))
        if len(sigs) > 1:
            raise RuntimeError(f"ULTRA_CLAIM_BTF_AMBIGUOUS_FUNC:{fn_name}")
        return sigs[0] if sigs else None

    def variable_sig(self, var_name: str) -> str | None:
        ids = self.vars.get(var_name, [])
        sigs = list(dict.fromkeys(self.signature(self.types[i][3]) for i in ids))
        if len(sigs) > 1:
            raise RuntimeError(f"ULTRA_CLAIM_BTF_AMBIGUOUS_VAR:{var_name}")
        return sigs[0] if sigs else None

    def type_bytes(self, index: int) -> int:
        tid = index
        for _ in range(64):
            if tid == 0:
                return 0
            cand = self.types[tid]
            if cand[1] not in (8, 9, 10, 11, 18):
                kind, count, val, extra = cand[1], cand[2], cand[3], cand[5]
                if kind == 2:
                    return 8
                if kind in (1, 4, 5, 6, 19):
                    return val
                if kind == 3:
                    return self.u32(extra + 8) * self.type_bytes(self.u32(extra))
                raise RuntimeError(f"ULTRA_CLAIM_BTF_UNSUPPORTED_SIZE_KIND:{kind}")
            tid = cand[3]
        raise RuntimeError("ULTRA_CLAIM_BTF_MODIFIER_CYCLE")

    def struct_layout(self, struct_name: str, member_names: tuple[str, ...]) -> dict:
        wanted = set(member_names)
        matches = []
        for idx in range(1, len(self.types)):
            rec = self.types[idx]
            if rec[1] != 4 or self.name(rec[0]) != struct_name:
                continue
            _, _, count, size_bytes, kflag, extra = rec
            members = {}
            for i in range(count):
                fat = extra + i * 12
                mname = self.name(self.u32(fat))
                if mname not in wanted:
                    continue
                mtype = self.u32(fat + 4)
                raw_off = self.u32(fat + 8)
                bit_off = (raw_off & 0xFFFFFF) if kflag else raw_off
                if bit_off % 8 != 0:
                    raise RuntimeError(f"ULTRA_CLAIM_BTF_BITFIELD:{struct_name}.{mname}")
                members[mname] = {
                    "offset": bit_off // 8,
                    "bytes": self.type_bytes(mtype),
                    "signature": self.signature(mtype),
                }
            if set(members.keys()) == wanted:
                matches.append((size_bytes, self.signature(idx), members))
        if not matches:
            raise RuntimeError(f"ULTRA_CLAIM_BTF_STRUCT_MISSING:{struct_name}")
        dedup = {(sz, sig): mems for sz, sig, mems in matches}
        if len(dedup) != 1:
            raise RuntimeError(f"ULTRA_CLAIM_BTF_STRUCT_AMBIGUOUS:{struct_name}")
        (sz, sig), mems = next(iter(dedup.items()))
        return {
            "bytes": sz,
            "signature": sig,
            "members": {m: mems[m] for m in member_names},
        }

    def all_struct_layout(self, struct_name: str) -> dict:
        matches = []
        for idx in range(1, len(self.types)):
            rec = self.types[idx]
            if rec[1] != 4 or self.name(rec[0]) != struct_name:
                continue
            _, _, count, size_bytes, kflag, extra = rec
            members = {}
            for i in range(count):
                fat = extra + i * 12
                mname = self.name(self.u32(fat))
                if not mname:
                    continue
                mtype = self.u32(fat + 4)
                mbytes = self.type_bytes(mtype)
                if mbytes <= 0:
                    continue
                raw_off = self.u32(fat + 8)
                bit_off = (raw_off & 0xFFFFFF) if kflag else raw_off
                if bit_off % 8 != 0:
                    raise RuntimeError(f"ULTRA_CLAIM_BTF_BITFIELD:{struct_name}.{mname}")
                members[mname] = {
                    "offset": bit_off // 8,
                    "bytes": mbytes,
                    "signature": self.signature(mtype),
                }
            if members:
                matches.append((size_bytes, self.signature(idx), members))
        if not matches:
            raise RuntimeError(f"ULTRA_CLAIM_BTF_STRUCT_MISSING:{struct_name}")
        dedup = {(sz, sig): mems for sz, sig, mems in matches}
        if len(dedup) != 1:
            raise RuntimeError(f"ULTRA_CLAIM_BTF_STRUCT_AMBIGUOUS:{struct_name}")
        (sz, sig), mems = next(iter(dedup.items()))
        return {
            "bytes": sz,
            "signature": sig,
            "members": mems,
        }


def find_oem_work56_header(ksrc: Path) -> Path | None:
    for rel in ("include/linux/workqueue.h", "include/linux/workqueue_types.h"):
        wq_path = ksrc / rel
        if not wq_path.is_file():
            continue
        wq_src = wq_path.read_text(encoding="utf-8")
        if re.search(r"\bstruct\s+work_struct\s*\{[^}]*?\bANDROID_KABI_RESERVE\s*\(\s*2\s*\)\s*;", wq_src, flags=re.S):
            return wq_path
    return None


def extract_elf_btf(elf_path: Path) -> BtfReader:
    raw = elf_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shstr_off, shstr_sz = struct.unpack_from("<QQ", raw, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = raw[shstr_off : shstr_off + shstr_sz]
    for idx in range(e_shnum):
        at = e_shoff + idx * e_shentsize
        nm_off, _, _, _, sh_off, sh_sz = struct.unpack_from("<IIQQQQ", raw, at)
        name = shstr[nm_off:].split(b"\0", 1)[0].decode("latin1")
        if name == ".BTF":
            return BtfReader(raw[sh_off : sh_off + sh_sz])
    raise RuntimeError(f"ULTRA_CLAIM_VMLINUX_BTF_MISSING:{elf_path}")


def parse_claim_elf(elf_bytes: bytes) -> dict:
    if elf_bytes[:7] != b"\x7fELF\x02\x01\x01":
        raise RuntimeError("ULTRA_CLAIM_INVALID_ELF")
    e_entry = struct.unpack_from("<Q", elf_bytes, 24)[0]
    e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf_bytes, 58)
    shstr_off, shstr_sz = struct.unpack_from("<QQ", elf_bytes, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = elf_bytes[shstr_off : shstr_off + shstr_sz]

    sections = []
    symtab_idx = None
    reloc_count = 0
    exec_bytes = 0
    for idx in range(e_shnum):
        at = e_shoff + idx * e_shentsize
        nm_off, sh_type, sh_flags, sh_addr, sh_off, sh_sz, sh_link, sh_info, sh_align, sh_entsz = struct.unpack_from(
            "<IIQQQQIIQQ", elf_bytes, at
        )
        name = shstr[nm_off:].split(b"\0", 1)[0].decode("latin1")
        sections.append(
            {
                "index": idx,
                "name": name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_off,
                "size": sh_sz,
                "link": sh_link,
                "entsize": sh_entsz,
            }
        )
        if name == ".symtab" and sh_type == 2:
            symtab_idx = idx
        if (sh_flags & 6) == 6:
            exec_bytes += sh_sz

    for sec in sections:
        if sec["type"] in (4, 9) and sec["name"].startswith(".rela.") and not sec["name"].startswith(".rela.debug"):
            info_idx = struct.unpack_from("<I", elf_bytes, e_shoff + sec["index"] * e_shentsize + 44)[0]
            if info_idx < len(sections) and (sections[info_idx]["flags"] & 2):
                reloc_count += int(sec["size"] // (sec["entsize"] or 24))

    if symtab_idx is None:
        raise RuntimeError("ULTRA_CLAIM_SYMTAB_MISSING")
    sym_sec = sections[symtab_idx]
    str_sec = sections[sym_sec["link"]]
    strtab = elf_bytes[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]

    imports = []
    exports = {}
    symbols = {}
    for cur in range(sym_sec["offset"], sym_sec["offset"] + sym_sec["size"], 24):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", elf_bytes, cur)
        if not st_name:
            continue
        name = strtab[st_name:].split(b"\0", 1)[0].decode("utf-8")
        if not name:
            continue
        bind = st_info >> 4
        stype = st_info & 0xF
        if st_shndx == 0:
            if name not in imports:
                imports.append(name)
            continue
        if st_shndx >= len(sections):
            continue
        sec = sections[st_shndx]
        file_off = sec["offset"] + (st_value - sec["addr"])
        kcfi = None
        if (sec["flags"] & 4) != 0 and st_value - sec["addr"] >= 4 and file_off >= 4:
            kcfi = struct.unpack_from("<I", elf_bytes, file_off - 4)[0]
        rec = {
            "name": name,
            "bind": bind,
            "type": stype,
            "shndx": st_shndx,
            "section": sec["name"],
            "sectionAddr": sec["addr"],
            "sectionFileOffset": sec["offset"],
            "sectionBytes": sec["size"],
            "sectionFlags": sec["flags"],
            "addr": st_value,
            "fileOffset": file_off,
            "size": st_size,
            "kcfi": kcfi,
        }
        # Prefer global binding if both local and global symbols share a name
        if name not in symbols or bind == 1:
            symbols[name] = rec
        if bind == 1 and (st_other & 3) == 0 and name in CLAIM_EXPORTS:
            exports[name] = st_value

    return {
        "entryOffset": e_entry,
        "executableBytes": exec_bytes,
        "relocationCount": reloc_count,
        "imports": sorted(imports),
        "exports": exports,
        "symbols": symbols,
        "sections": {s["name"]: s for s in sections},
    }


def strip_provenance_bloat(obj):
    if isinstance(obj, dict):
        return {
            k: strip_provenance_bloat(v)
            for k, v in obj.items()
            if k not in ("dependencies",)
        }
    if isinstance(obj, list):
        return [strip_provenance_bloat(x) for x in obj]
    return obj


def read_words_i32(elf_bytes: bytes, file_off: int, byte_len: int) -> list[int]:
    count = byte_len // 4
    return list(struct.unpack_from(f"<{count}i", elf_bytes, file_off))


def read_words_u32(elf_bytes: bytes, file_off: int, byte_len: int) -> list[int]:
    count = byte_len // 4
    return list(struct.unpack_from(f"<{count}I", elf_bytes, file_off))


def file_identity(path: Path) -> dict:
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": sha256_bytes(raw)}


def stage_and_compile_claim(kmi: str, kdir: Path, ksrc: Path, work56_overlay: bool) -> tuple[bytes, dict | None]:
    config_lines = set((kdir / ".config").read_text(encoding="utf-8").splitlines())
    features, path_mount_const = bridge.detect_kernel_features(kmi, kdir, ksrc, config_lines)
    # Raw claim payload disables native namespace direct syscalls (uses Resident ABI)
    features["MSU_SU_NAMESPACE_NATIVE"] = 0
    features["MSU_MANAGEMENT_NATIVE_TEXT_OWNER"] = 0
    features["MSU_MANAGEMENT_RESIDENT_TEXT_OWNER"] = 1

    clang_dir = os.environ.get("CLANG_PATH", "")
    lld_bin = str(Path(clang_dir) / "ld.lld") if clang_dir else "ld.lld"
    objcopy_bin = str(Path(clang_dir) / "llvm-objcopy") if clang_dir else "llvm-objcopy"

    with tempfile.TemporaryDirectory(prefix=f"msu-claim-{kmi}-") as tmp:
        stage = Path(tmp) / "stage"
        stage.mkdir(parents=True)

        identity_dir = REPO_ROOT / "kernel/ultra/identity"
        for src in sorted(identity_dir.rglob("*")):
            if src.is_file() and src.suffix in (".c", ".h", ".inc"):
                dst = stage / src.relative_to(identity_dir)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)

        auth_dir = REPO_ROOT / "userspace/runtime/ultra/authorization"
        for name in (
            "request_protocol.h",
            "execution_frame.h",
            "publication_return_private.h",
            "legacy_hook_private.h",
            "legacy_module_credential.h",
        ):
            shutil.copyfile(auth_dir / name, stage / name)
        (stage / "linux/maplesu").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(auth_dir / "legacy_hook_private.h", stage / "linux/maplesu/legacy_hook_private.h")

        su_dir = REPO_ROOT / "userspace/sdk/sdk/src/module/su_redirect_tu/kernel"
        for unit in (*SU_UNITS, "su_exec_session"):
            for suffix in (".c", ".h"):
                shutil.copyfile(su_dir / (unit + suffix), stage / (unit + suffix))

        rel_inc = stage / "project/runtime/maplesu-sdk/sdk/src/module/su_redirect_tu/kernel"
        rel_inc.mkdir(parents=True, exist_ok=True)
        receipt_dst = stage / "project/runtime/maplesu-sdk/sdk/src/payload/su/su_session_receipt.h"
        receipt_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / "userspace/sdk/sdk/src/payload/su/su_session_receipt.h", receipt_dst)

        bridge_dir = REPO_ROOT / "kernel/ultra/init-bridge"
        for name in (
            "native_lookup.c",
            "native_lookup.h",
            "native_root.c",
            "native_cfi.h",
            "boot_events.c",
            "boot_events.h",
            "preinit.h",
        ):
            shutil.copyfile(bridge_dir / name, stage / name)

        qualifier = "const" if path_mount_const else ""
        cfg_lines = ["#ifndef MSU_CLAIM_FEATURE_CONFIG", "#define MSU_CLAIM_FEATURE_CONFIG"]
        for k, v in features.items():
            cfg_lines.append(f"#define {k} {v}")
        cfg_lines.append(f"#define MSU_PATH_MOUNT_PATH_QUALIFIER {qualifier}".rstrip())
        cfg_lines.append("#endif\n")
        (stage / "msu_resolver_build_config.h").write_text("\n".join(cfg_lines), encoding="utf-8")

        (stage / "manager_callback_types.c").write_text(
            "#include <linux/compiler.h>\n"
            "#include <linux/fsnotify_backend.h>\n"
            "#include <linux/binfmts.h>\n"
            "#include <linux/sched.h>\n"
            "#include <linux/workqueue.h>\n"
            "#include <linux/rcupdate.h>\n"
            "extern typeof(*((struct fsnotify_ops *)0)->handle_inode_event) msu_owner_inode_event;\n"
            "extern typeof(*((struct fsnotify_ops *)0)->freeing_mark) msu_owner_freeing_mark;\n"
            "extern typeof(*((struct fsnotify_ops *)0)->free_mark) msu_owner_free_mark;\n"
            "extern void msu_management_process_exit(void *, struct task_struct *);\n"
            "extern void msu_management_process_exit_group_dead(void *, struct task_struct *, bool);\n"
            "extern void msu_management_process_exec(void *, struct task_struct *, pid_t, struct linux_binprm *);\n"
            "extern void msu_management_cleanup(struct work_struct *);\n"
            "extern void msu_publication_cleanup(struct work_struct *);\n"
            "extern int msu_management_validate_credentials(void *);\n"
            "extern void msu_uid_snapshot_reclaim_rcu(struct rcu_head *);\n"
            "extern void msu_uid_snapshot_reclaim_work(struct work_struct *);\n"
            "__ADDRESSABLE(msu_owner_inode_event);\n"
            "__ADDRESSABLE(msu_owner_freeing_mark);\n"
            "__ADDRESSABLE(msu_owner_free_mark);\n"
            "__ADDRESSABLE(msu_management_process_exit);\n"
            "__ADDRESSABLE(msu_management_process_exit_group_dead);\n"
            "__ADDRESSABLE(msu_management_process_exec);\n"
            "__ADDRESSABLE(msu_management_cleanup);\n"
            "__ADDRESSABLE(msu_publication_cleanup);\n"
            "__ADDRESSABLE(msu_management_validate_credentials);\n"
            "__ADDRESSABLE(msu_uid_snapshot_reclaim_rcu);\n"
            "__ADDRESSABLE(msu_uid_snapshot_reclaim_work);\n",
            encoding="utf-8",
        )

        all_units = list(dict.fromkeys((*BASE_UNITS, *SU_UNITS, *HOST_RUNTIME_UNITS, *ADDITIONAL_UNITS)))
        kcfi_units = [u for u in all_units if u != "manager_bytes"] + ["manager_callback_types"]

        mk = [
            "obj-m += msu_manager_claim.o",
            "msu_manager_claim-y := " + " ".join(f"{u}.o" for u in all_units),
            f"ccflags-y += {CLAIM_FLAGS}",
            "ccflags-y += -I$(src) -include $(src)/msu_resolver_build_config.h",
            "ccflags-y += -DMSU_CLAIM_RAW_RESIDENT=1",
            "ccflags-y += -DMSU_MANAGEMENT_PUBLICATION_GATE_VERIFIED=1",
            "ccflags-y += -DMSU_MANAGEMENT_TASK_STATE_VERIFIED=1",
            "ccflags-y += -DMSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED=0",
            "ccflags-y += -DMSU_SU_NAMESPACE_NATIVE_VERIFIED=0",
            "CFLAGS_manager_bytes.o += -ffreestanding -fno-builtin",
            "CFLAGS_manager_management.o += -mgeneral-regs-only",
            "CFLAGS_manager_task_state.o += -DMSU_TASK_PROFILE_FLAGS_VERIFIED=0",
            "CFLAGS_manager_resident_host.o += -DMSU_RAW_RESIDENT_LOOKUP=1",
            "CFLAGS_boot_events.o += -DMSU_BOOT_EVENTS_RAW_RESIDENT=1",
            "CFLAGS_su_nonroot_transition_work.o += -DMSU_SU_NONROOT_WORK_RAW_RESIDENT=1",
            "CFLAGS_su_exec_session.o += -DMSU_SU_EXEC_SESSION_RAW_RESIDENT=1",
            f"CFLAGS_su_exec_session.o += -I{rel_inc}",
            "CFLAGS_manager_ksu_compat.o += -DMSU_KSU_COMPAT_RAW_RESIDENT=1",
            f"CFLAGS_manager_dynamic_layout.o += -I{ksrc}",
            f"CFLAGS_su_nonroot_mount_source.o += -I{ksrc}",
            "ifneq ($(filter -fsanitize=kcfi,$(KBUILD_CFLAGS)),)",
            "ccflags-y += -fno-sanitize=kcfi",
            *[f"CFLAGS_{u}.o += -fsanitize=kcfi" for u in kcfi_units],
            "msu_manager_claim-y += manager_callback_types.o",
            "endif",
        ]

        overlay_meta = None
        if work56_overlay:
            wq_path = find_oem_work56_header(ksrc)
            if wq_path is None:
                raise RuntimeError(f"ULTRA_CLAIM_WORK56_ANCHOR_MISSING:{kmi}")
            before_bytes = wq_path.read_bytes()
            wq_src = before_bytes.decode("utf-8")
            pattern = r"(\bstruct\s+work_struct\s*\{[^}]*?\bANDROID_KABI_RESERVE\s*\(\s*2\s*\)\s*;[^}]*?)(\n\};)"
            updated, count = re.subn(
                pattern,
                r'\1\n\tANDROID_OEM_DATA(1);\2\n_Static_assert(sizeof(struct work_struct) == 56, "work56 size");',
                wq_src,
                count=1,
                flags=re.S,
            )
            if count != 1:
                raise RuntimeError(f"ULTRA_CLAIM_WORK56_ANCHOR_MISSING:{kmi}")
            if "#include <linux/android_vendor.h>" not in updated:
                updated = "#include <linux/android_vendor.h>\n" + updated
            overlay_hdr = stage / "overlay" / wq_path.relative_to(ksrc)
            overlay_hdr.parent.mkdir(parents=True, exist_ok=True)
            overlay_hdr.write_text(updated, encoding="utf-8")
            after_bytes = overlay_hdr.read_bytes()
            gen_bytes = Path(__file__).resolve().read_bytes()
            overlay_meta = {
                "schema": "maplesu-claim-work-layout-variant/1",
                "id": "android-oem-work56",
                "kernelFamily": kmi,
                "headerPath": str(wq_path),
                "operation": "append-u64-android_oem_data1-to-work_struct",
                "before": {"bytes": len(before_bytes), "sha256": sha256_bytes(before_bytes)},
                "after": {"bytes": len(after_bytes), "sha256": sha256_bytes(after_bytes)},
                "generator": {"bytes": len(gen_bytes), "sha256": sha256_bytes(gen_bytes)},
            }
            (stage / "work56_btf_probe.c").write_text(
                "#include <linux/workqueue.h>\n"
                "#include <linux/user_namespace.h>\n"
                "#include <linux/srcu.h>\n"
                "struct msu_work56_btf_probe {\n"
                "    struct work_struct ws;\n"
                "    struct delayed_work dw;\n"
                "    struct user_namespace uns;\n"
                "    struct srcu_struct srcu;\n"
                "} __msu_work56_btf_probe __attribute__((used));\n",
                encoding="utf-8",
            )
            mk.insert(0, "LINUXINCLUDE := -I$(src)/overlay/include $(LINUXINCLUDE)")
            mk.append("extra-y += work56_btf_probe.o")
            mk.append("CFLAGS_work56_btf_probe.o += -g")

        (stage / "Makefile").write_text("\n".join(mk) + "\n", encoding="utf-8")
        (stage / "exports.map").write_text(
            "{ global: " + "; ".join(CLAIM_EXPORTS) + "; local: *; };\n",
            encoding="utf-8",
        )

        make_targets = ["msu_manager_claim.o"]
        if work56_overlay:
            make_targets.append("work56_btf_probe.o")
        subprocess.run(
            [
                "make",
                "-C",
                str(kdir),
                f"M={stage}",
                "ARCH=arm64",
                "LLVM=1",
                "LLVM_IAS=1",
                f"-j{os.cpu_count() or 4}",
                *make_targets,
            ],
            check=True,
        )
        full_so = stage / "claim.full.so"
        out_so = stage / "claim.so"
        subprocess.run(
            [
                lld_bin,
                "-shared",
                "-m",
                "aarch64elf",
                "--gc-sections",
                "--entry=msu_manager_claim_entry",
                "--strip-debug",
                "-Bsymbolic",
                "-z",
                "norelro",
                "-z",
                "max-page-size=65536",
                "-z",
                "force-bti",
                f"--version-script={stage / 'exports.map'}",
                "-o",
                str(full_so),
                "--whole-archive",
                str(stage / "msu_manager_claim.o"),
                "--no-whole-archive",
            ],
            check=True,
        )
        subprocess.run([objcopy_bin, "--remove-section=.BTF", str(full_so), str(out_so)], check=True)
        work56_facts = None
        if work56_overlay:
            pahole_bin = os.environ.get("PAHOLE") or shutil.which("pahole") or "pahole"
            probe_obj = stage / "work56_btf_probe.o"
            subprocess.run([pahole_bin, "-J", str(probe_obj)], check=True)
            probe_btf = extract_elf_btf(probe_obj)
            req_types = ("work_struct", "delayed_work", "user_namespace", "srcu_struct")
            compiled_structs = {t: probe_btf.all_struct_layout(t) for t in req_types}
            work_sig = compiled_structs["work_struct"]["signature"]
            consumers = {}
            for cname in (
                "manager_management",
                "manager_uid_snapshot",
                "manager_resident_host",
                "manager_su_runtime_factory",
                "su_nonroot_mount_source",
                "su_observed_install_source",
            ):
                consumers[cname] = {
                    "objectIdentity": file_identity(stage / f"{cname}.o"),
                    "commandIdentity": file_identity(stage / f".{cname}.o.cmd"),
                    "workSignature": work_sig,
                }
            work56_facts = {
                "kmi": kmi,
                "overlay": overlay_meta,
                "probeObjectIdentity": file_identity(probe_obj),
                "probeCommandIdentity": file_identity(stage / ".work56_btf_probe.o.cmd"),
                "targetLayouts": {t: compiled_structs[t]["signature"] for t in req_types},
                "targetMembers": {t: compiled_structs[t]["members"] for t in req_types},
                "targetBytes": {t: compiled_structs[t]["bytes"] for t in req_types},
                "consumerObjects": consumers,
            }
        return out_so.read_bytes(), work56_facts


def update_claim_metadata(
    elf_bytes: bytes,
    baseline_xz: Path,
    btf: BtfReader,
    work56_facts: dict | None = None,
) -> tuple[bytes, dict]:
    meta = strip_provenance_bloat(json.loads(lzma.decompress(baseline_xz.read_bytes()).decode("utf-8")))
    elf = parse_claim_elf(elf_bytes)
    elf_sha = sha256_bytes(elf_bytes)

    meta["bytes"] = len(elf_bytes)
    meta["sha256"] = elf_sha
    meta["entryOffset"] = elf["entryOffset"]
    meta["executableBytes"] = elf["executableBytes"]
    meta["relocationCount"] = elf["relocationCount"]
    meta["imports"] = elf["imports"]
    meta["exports"] = {k: elf["exports"][k] for k in CLAIM_EXPORTS if k in elf["exports"]}

    for sym_name, item in meta.get("compiledLayouts", {}).items():
        sym = elf["symbols"].get(sym_name)
        if not sym:
            raise RuntimeError(f"ULTRA_CLAIM_MISSING_LAYOUT_SYMBOL:{sym_name}")
        raw_slice = elf_bytes[sym["fileOffset"] : sym["fileOffset"] + sym["size"]]
        item["offset"] = sym["addr"]
        item["bytes"] = sym["size"]
        item["values"] = read_words_u32(elf_bytes, sym["fileOffset"], sym["size"])
        digest = sha256_bytes(raw_slice)
        if "sha256" in item:
            item["sha256"] = digest
        if "compiledSha256" in item:
            item["compiledSha256"] = digest

    cfi = meta["callbackCfi"]
    cfi["claimSha256"] = elf_sha
    kcfi_mode = cfi.get("mode") == "kcfi"
    for cb_key, cb in cfi.get("callbacks", {}).items():
        fn_name = cb["function"]
        sym = elf["symbols"].get(fn_name)
        if not sym:
            raise RuntimeError(f"ULTRA_CLAIM_MISSING_CALLBACK:{cb_key}:{fn_name}")
        cb["entryOffset"] = sym["addr"]
        if kcfi_mode:
            if sym["kcfi"] is None:
                raise RuntimeError(f"ULTRA_CLAIM_CALLBACK_KCFI_MISSING:{fn_name}")
            cb["prefixOffset"] = sym["addr"] - 4
            cb["prefixWord"] = sym["kcfi"]
            cb["typeid"] = sym["kcfi"]

    for sec_key in ("runtimeLayout", "runtimeProfiles", "sessionAbi", "bootEventsAbi", "ksuCompatAbi"):
        block = meta.get(sec_key)
        if not block:
            continue
        sym_name = block["symbol"]
        sym = elf["symbols"].get(sym_name)
        if not sym:
            raise RuntimeError(f"ULTRA_CLAIM_MISSING_ABI_SYMBOL:{sym_name}")
        raw_slice = elf_bytes[sym["fileOffset"] : sym["fileOffset"] + sym["size"]]
        block["claimSha256"] = elf_sha
        block["offset"] = sym["addr"]
        block["bytes"] = sym["size"]
        block["compiledSha256"] = sha256_bytes(raw_slice)
        block["values"] = read_words_i32(elf_bytes, sym["fileOffset"], sym["size"])
        if sec_key == "ksuCompatAbi" and block["values"] and block["values"][0] == 2:
            block["schemaVersion"] = 2
            fops_members = ("owner", "read", "poll", "unlocked_ioctl", "compat_ioctl", "release")
            if len(block["values"]) > 11 and block["values"][11] == -1:
                fops_members = ("owner", "read", "poll", "unlocked_ioctl", "release")
            fops_layout = btf.struct_layout("file_operations", fops_members)
            fops_layout["alignment"] = 8
            block["layouts"]["file_operations"] = fops_layout
            block["layouts"]["poll_table_struct"] = btf.struct_layout("poll_table_struct", ("_qproc",))
            cbs = block.setdefault("callbacks", {})
            for cb_sym, cb_mem in (
                ("msu_ksu_policy_read", "read"),
                ("msu_ksu_policy_poll", "poll"),
                ("msu_ksu_policy_release", "release"),
            ):
                msig = fops_layout["members"][cb_mem]["signature"]
                if not msig.startswith("*"):
                    raise RuntimeError(f"ULTRA_CLAIM_KSU_CALLBACK_PTR_SIG:{cb_mem}:{msig}")
                cbs[cb_sym] = {
                    "symbol": cb_sym,
                    "member": f"file_operations.{cb_mem}",
                    "signature": msig[1:],
                    "offset": 0,
                    "kcfiPrefix": 0 if kcfi_mode else None,
                    "objectKcfiType": 0 if kcfi_mode else None,
                    "objectKcfiTypeSource": "actual-object-entry-prefix",
                }
        if sec_key == "runtimeLayout":
            vals = block["values"]
            fields = block["fields"]
            if len(vals) != 6 + 3 * len(fields):
                raise RuntimeError("ULTRA_CLAIM_RUNTIME_LAYOUT_SLOTS_MISMATCH")
            for idx, fitem in enumerate(fields):
                base = 6 + idx * 3
                fitem["compiledOffset"] = vals[base]
                fitem["compiledBytes"] = vals[base + 1]
                fitem["compiledOwnerBytes"] = vals[base + 2]
        for _, cb in block.get("callbacks", {}).items():
            csym = elf["symbols"].get(cb["symbol"])
            if not csym:
                raise RuntimeError(f"ULTRA_CLAIM_MISSING_SUB_CALLBACK:{cb['symbol']}")
            cb["offset"] = csym["addr"]
            if kcfi_mode and csym["kcfi"] is not None:
                if cb.get("kcfiPrefix") is not None:
                    cb["kcfiPrefix"] = csym["kcfi"]
                if cb.get("objectKcfiType") is not None:
                    cb["objectKcfiType"] = csym["kcfi"]

    ref = meta["referenceAbi"]
    ref["claimSha256"] = elf_sha
    old_funcs = ref.get("functionAbi", {})
    old_data = ref.get("dataAbi", {})
    old_decls = ref.get("declarationAbi", {})

    new_funcs = {}
    new_data_imports = []
    new_data_abi = {}
    for imp in elf["imports"]:
        fsig = btf.function_sig(imp)
        if fsig is not None:
            new_funcs[imp] = fsig
            continue
        if imp in old_funcs:
            new_funcs[imp] = old_funcs[imp]
            continue
        if imp in old_decls and old_decls[imp].get("kind") == "FUNC":
            new_funcs[imp] = old_decls[imp]["signature"]
            continue
        if imp in old_data:
            new_data_imports.append(imp)
            new_data_abi[imp] = old_data[imp]
            continue
        vsig = btf.variable_sig(imp)
        if vsig is not None:
            new_data_imports.append(imp)
            new_data_abi[imp] = vsig
            continue
        raise RuntimeError(f"ULTRA_CLAIM_UNRESOLVED_IMPORT_BTF:{imp}")

    ref["functionAbi"] = dict(sorted(new_funcs.items()))
    ref["dataImports"] = sorted(new_data_imports)
    ref["dataAbi"] = dict(sorted(new_data_abi.items()))

    core = ref.get("coreLifecycleAbi")
    if isinstance(core, dict):
        cd_sym = elf["symbols"].get("msu_credential_domain_compiled_layout")
        if cd_sym and isinstance(core.get("credentialDomain"), dict):
            cd_bytes = elf_bytes[cd_sym["fileOffset"] : cd_sym["fileOffset"] + cd_sym["size"]]
            core["credentialDomain"]["compiledLayoutSha256"] = sha256_bytes(cd_bytes)
        if isinstance(core.get("sourceQualification"), dict):
            core["sourceQualification"]["claimSha256"] = elf_sha

    mgmt = ref["managementAbi"]
    mgmt["claimSha256"] = elf_sha
    mgmt_sym = elf["symbols"]["msu_management_compiled_layout"]
    mgmt["compiledLayoutSha256"] = sha256_bytes(
        elf_bytes[mgmt_sym["fileOffset"] : mgmt_sym["fileOffset"] + mgmt_sym["size"]]
    )
    enabled = list(mgmt.get("enabledFeatures", []))
    if "publication" not in enabled:
        enabled.append("publication")
    mgmt["enabledFeatures"] = enabled

    for supp_key, supp_sym_name in (
        ("procattrAbi", "msu_procattr_compiled_layout"),
        ("taskStateAbi", "msu_task_state_compiled_layout"),
    ):
        supp = mgmt.get(supp_key)
        supp_sym = elf["symbols"].get(supp_sym_name)
        if isinstance(supp, dict) and supp_sym:
            supp["compiledLayoutSha256"] = sha256_bytes(
                elf_bytes[supp_sym["fileOffset"] : supp_sym["fileOffset"] + supp_sym["size"]]
            )

    host_sym = elf["symbols"].get("host")
    if not host_sym:
        raise RuntimeError("ULTRA_CLAIM_HOST_SYMBOL_MISSING")
    desc = mgmt["descriptorAbi"]
    desc["hostSymbolOffset"] = host_sym["addr"]
    desc["hostBytes"] = host_sym["size"]
    desc["sectionName"] = host_sym["section"]
    desc["sectionOffset"] = host_sym["sectionAddr"]
    desc["sectionBytes"] = host_sym["sectionBytes"]
    desc["sectionFlags"] = host_sym["sectionFlags"]

    tp = ref.get("taskProfileAbi")
    if isinstance(tp, dict):
        tp_sym = elf["symbols"]["msu_task_profile_compiled_layout"]
        tp_raw = elf_bytes[tp_sym["fileOffset"] : tp_sym["fileOffset"] + tp_sym["size"]]
        tp["claimSha256"] = elf_sha
        tp["exportOffset"] = tp_sym["addr"]
        tp["layoutValues"] = read_words_i32(elf_bytes, tp_sym["fileOffset"], tp_sym["size"])
        tp["compiledLayoutSha256"] = sha256_bytes(tp_raw)
        for api_name, api_obj in tp.get("apis", {}).items():
            asym = elf["symbols"][api_name]
            api_obj["entryOffset"] = asym["addr"]
            if kcfi_mode:
                api_obj["typeid"] = asym["kcfi"]
        tp_imps = tp.get("nativeImports", {})
        for imp_name in list(tp_imps.keys()):
            if imp_name in new_funcs:
                tp_imps[imp_name] = new_funcs[imp_name]
        qual = tp.get("qualification", {})
        if isinstance(qual.get("cfi"), dict):
            for vname, vobj in qual["cfi"].get("validators", {}).items():
                vsym = elf["symbols"][vname]
                vobj["entryOffset"] = vsym["addr"]
                if kcfi_mode:
                    vobj["typeid"] = vsym["kcfi"]
        if isinstance(qual.get("syscallTracepoint"), dict):
            st = qual["syscallTracepoint"]
            cb_name = st["callback"]
            csym = elf["symbols"][cb_name]
            st["callbackEntry"]["entryOffset"] = csym["addr"]
            if kcfi_mode:
                st["callbackEntry"]["typeid"] = csym["kcfi"]
        impl = tp.get("implementation")
        if isinstance(impl, dict):
            for fname, fobj in impl.get("functions", {}).items():
                fsym = elf["symbols"][fname]
                fobj["entryOffset"] = fsym["addr"]
                if kcfi_mode:
                    fobj["typeid"] = fsym["kcfi"]
                    fobj["declarationTypeid"] = fsym["kcfi"]
            for tkey, tsym_name in (
                ("traceLayout", "msu_task_profile_trace_compiled_layout"),
                ("targetBinding", "msu_task_profile_target"),
                ("markerTargetBinding", "msu_task_profile_marker_target"),
            ):
                tobj = impl.get(tkey)
                tsym = elf["symbols"].get(tsym_name)
                if isinstance(tobj, dict) and tsym:
                    traw = elf_bytes[tsym["fileOffset"] : tsym["fileOffset"] + tsym["size"]]
                    tobj["offset"] = tsym["addr"]
                    tobj["fileOffset"] = tsym["fileOffset"]
                    tobj["bytes"] = tsym["size"]
                    tobj["values"] = read_words_i32(elf_bytes, tsym["fileOffset"], tsym["size"])
                    tobj["sha256"] = sha256_bytes(traw)

    if work56_facts is not None:
        t_layouts = work56_facts["targetLayouts"]
        t_bytes = work56_facts["targetBytes"]
        for var_name, type_name in (("init_user_ns", "user_namespace"), ("tracepoint_srcu", "srcu_struct")):
            ref["dataAbi"][var_name] = t_layouts[type_name]
            decl = ref["declarationAbi"][var_name]
            decl["signature"] = t_layouts[type_name]
            decl["method"] = "compiled-work-layout-candidate-typed-address"
            decl["expectedCandidateObjectBytes"] = t_bytes[type_name]
            decl["objectIdentity"] = work56_facts["probeObjectIdentity"]
            decl["commandIdentity"] = work56_facts["probeCommandIdentity"]
        ref["layoutVariant"] = {
            "schema": "maplesu-claim-work-layout-variant/1",
            "id": "android-oem-work56",
            "kernelFamily": work56_facts["kmi"],
            "claimSha256": elf_sha,
            "interpretation": "compiled-candidate-expected-layout-not-reference-kernel",
            "baselineBtfSha256": ref["source"]["btfSha256"],
            "overlay": work56_facts["overlay"],
            "objectIdentity": work56_facts["probeObjectIdentity"],
            "commandIdentity": work56_facts["probeCommandIdentity"],
            "targetLayouts": t_layouts,
            "targetMembers": work56_facts["targetMembers"],
            "consumerObjects": work56_facts["consumerObjects"],
            "targetQualified": False,
            "deviceQualified": False,
        }
    elif isinstance(ref.get("layoutVariant"), dict):
        ref["layoutVariant"]["claimSha256"] = elf_sha

    decoded_bytes = json.dumps(meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    xz_bytes = lzma.compress(decoded_bytes, format=lzma.FORMAT_XZ, preset=6)
    summary = {
        "bytes": len(elf_bytes),
        "sha256": elf_sha,
        "decodedBytes": len(decoded_bytes),
        "decodedSha256": sha256_bytes(decoded_bytes),
        "xzBytes": len(xz_bytes),
        "xzSha256": sha256_bytes(xz_bytes),
    }
    return xz_bytes, summary


def build_kmi(kmi: str, kdir: Path, ksrc: Path, out_dir: Path) -> None:
    if kmi not in RAW_KMIS:
        raise RuntimeError(f"ULTRA_CLAIM_UNSUPPORTED_KMI:{kmi}")
    btf = extract_elf_btf(kdir / "vmlinux")

    base_elf, _ = stage_and_compile_claim(kmi, kdir, ksrc, work56_overlay=False)
    base_xz, base_info = update_claim_metadata(
        base_elf, CLAIM_ASSETS_DIR / kmi / "metadata-000.json.xz.part", btf
    )
    kmi_out = out_dir / kmi
    kmi_out.mkdir(parents=True, exist_ok=True)
    (kmi_out / "claim.so").write_bytes(base_elf)
    (kmi_out / "metadata-000.json.xz.part").write_bytes(base_xz)
    shutil.copyfile(CLAIM_ASSETS_DIR / kmi / "bootstrap.bin", kmi_out / "bootstrap.bin")

    receipt = {"kmi": kmi, "base": base_info}

    if find_oem_work56_header(ksrc) is not None:
        var_rel = "variants/android-oem-work56"
        var_elf, work56_facts = stage_and_compile_claim(kmi, kdir, ksrc, work56_overlay=True)
        var_baseline = CLAIM_ASSETS_DIR / kmi / var_rel / "metadata-000.json.xz.part"
        if not var_baseline.is_file():
            var_baseline = CLAIM_ASSETS_DIR / kmi / "metadata-000.json.xz.part"
        var_xz, var_info = update_claim_metadata(
            var_elf, var_baseline, btf, work56_facts=work56_facts
        )
        var_out = kmi_out / var_rel
        var_out.mkdir(parents=True, exist_ok=True)
        (var_out / "claim.so").write_bytes(var_elf)
        (var_out / "metadata-000.json.xz.part").write_bytes(var_xz)
        var_boot = CLAIM_ASSETS_DIR / kmi / var_rel / "bootstrap.bin"
        if not var_boot.is_file():
            var_boot = CLAIM_ASSETS_DIR / kmi / "bootstrap.bin"
        shutil.copyfile(var_boot, var_out / "bootstrap.bin")
        receipt["work56"] = {
            **var_info,
            "targetLayouts": work56_facts["targetLayouts"],
            "targetMembers": work56_facts["targetMembers"],
        }

    (out_dir / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


def apply_payload_summary(descriptor: dict, rel_chunk_path: str, summary: dict) -> None:
    descriptor["bytes"] = summary["bytes"]
    descriptor["sha256"] = summary["sha256"]
    descriptor["metadataEncoding"] = "xz-chunks-v1"
    descriptor["decodedBytes"] = summary["decodedBytes"]
    descriptor["decodedSha256"] = summary["decodedSha256"]
    descriptor["xzBytes"] = summary["xzBytes"]
    descriptor["xzSha256"] = summary["xzSha256"]
    descriptor["chunks"] = [
        {
            "path": rel_chunk_path,
            "bytes": summary["xzBytes"],
            "sha256": summary["xzSha256"],
        }
    ]


def assemble_catalog(components_dir: Path, bridge_catalog_dir: Path | None, out_dir: Path) -> None:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    manifest = json.loads((CLAIM_ASSETS_DIR / "manifest.json").read_text(encoding="utf-8"))
    for support_bin in ("bootstrap.bin", "materializer.bin", "permissions.bin"):
        shutil.copyfile(CLAIM_ASSETS_DIR / support_bin, out_dir / support_bin)

    found = set()
    for receipt_path in sorted(components_dir.rglob("receipt.json")):
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        kmi = receipt["kmi"]
        found.add(kmi)
        comp_root = receipt_path.parent / kmi
        dst_kmi = out_dir / kmi
        shutil.copytree(comp_root, dst_kmi)

        desc = manifest["payloads"][kmi]
        apply_payload_summary(desc, f"{kmi}/metadata-000.json.xz.part", receipt["base"])
        if "work56" in receipt:
            var_rel = f"{kmi}/variants/android-oem-work56"
            boot_support = json.loads(json.dumps(desc["support"]["bootstrap"]))
            boot_support["path"] = f"{var_rel}/bootstrap.bin"
            var_payload = {"support": {"bootstrap": boot_support}}
            apply_payload_summary(
                var_payload,
                f"{var_rel}/metadata-000.json.xz.part",
                receipt["work56"],
            )
            desc["layoutVariants"] = [
                {
                    "id": "android-oem-work56",
                    "assetFamily": var_rel,
                    "targetLayouts": receipt["work56"]["targetLayouts"],
                    "targetMembers": receipt["work56"]["targetMembers"],
                    "payload": var_payload,
                }
            ]

    if found != set(RAW_KMIS):
        raise RuntimeError(f"ULTRA_CLAIM_INCOMPLETE_KMIS:{sorted(found)}")

    if bridge_catalog_dir is not None:
        cat_file = bridge_catalog_dir / "catalog-kmi.json"
        if not cat_file.is_file():
            cat_file = bridge_catalog_dir / "catalog.json"
        if cat_file.is_file():
            cat_bytes = cat_file.read_bytes()
            cat_json = json.loads(cat_bytes.decode("utf-8"))
            routes = manifest.get("moduleRoutes")
            if isinstance(routes, dict):
                routes["catalog"] = {"bytes": len(cat_bytes), "sha256": sha256_bytes(cat_bytes)}
                if "sourceGenerationSha256" in cat_json:
                    routes["sourceGenerationSha256"] = cat_json["sourceGenerationSha256"]
                for row in cat_json.get("components", []):
                    rkmi = row.get("kmi")
                    if rkmi in routes.get("families", {}):
                        fam = routes["families"][rkmi]
                        fam["manifestSha256"] = row["manifestSha256"]
                        fam["prefix"] = row["prefix"]

    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, separators=(",", ":"), ensure_ascii=False),
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kmi", help="Target raw KMI (android14-6.1..android17-6.18)")
    parser.add_argument("--kdir", type=Path, help="Kernel build directory (defaults to $KDIR)")
    parser.add_argument("--ksrc", type=Path, help="Kernel source directory")
    parser.add_argument("--assemble-catalog", action="store_true")
    parser.add_argument("--components-dir", type=Path)
    parser.add_argument("--bridge-catalog", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.assemble_catalog:
        if not args.components_dir:
            raise SystemExit("--assemble-catalog requires --components-dir")
        assemble_catalog(
            args.components_dir.resolve(),
            args.bridge_catalog.resolve() if args.bridge_catalog else None,
            args.out.resolve(),
        )
        return 0

    if not args.kmi:
        raise SystemExit("Specify --kmi or --assemble-catalog")
    kdir = (args.kdir or Path(os.environ["KDIR"])).resolve()
    if args.ksrc:
        ksrc = args.ksrc.resolve()
    elif (kdir / "source").exists():
        ksrc = (kdir / "source").resolve()
    elif (kdir / "include/linux/fs_struct.h").is_file():
        ksrc = kdir
    else:
        ksrc = Path(f"/opt/ddk/src/{args.kmi}").resolve()

    build_kmi(args.kmi, kdir, ksrc, args.out.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
