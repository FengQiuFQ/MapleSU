"""Bound the shipped AArch64 UID-sync frames before filesystem/OEM calls.

This inspects compiled production functions, including their inlined callees;
it does not infer a kernel-stack budget from source-level local declarations.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile


UID_SYNC_TRACE = (
    'sdk_execve', 'msu_manager_resident_dispatch', 'msu_owner_request',
    'msu_management_dispatch', 'msu_management_runtime_uid_sync',
    'msu_su_runtime_sync_held', 'msu_su_observed_sync', 'msu_observed_scan',
    'msu_durable_grant', 'msu_su_modern_authority_grant',
    'msu_auth_modern_read', 'msu_auth_one_store', 'msu_auth_read',
    'msu_kernel_read_protected_document',
)
# The failing device has a 16 KiB task stack. Leave at least 12 KiB for the
# syscall entry, VFS/F2FS/block I/O, scheduler and its OEM vendor hooks.
UID_SYNC_BUDGET = 4096


def a64_entry_stack(code):
    """Read fixed stack reservations before the first control-flow edge.

    ARM64 kernel C functions use immediate SUB SP and pre-indexed 64-bit STP
    prologues. Reject dynamic/other SP writes rather than silently counting 0.
    No function body or presumed source layout supplies a frame size.
    """
    total = 0
    words = []
    for (word,) in struct.iter_unpack('<I', code[:min(len(code), 512)]):
        words.append(f'{word:08x}')
        if (word & 0x7c000000 == 0x14000000 or
                word & 0xff000010 == 0x54000000 or
                word & 0x7e000000 in (0x34000000, 0x36000000) or
                word & 0xfe000000 == 0xd6000000):
            if not total and any(
                    later & 0xff8003ff == 0xd10003ff or later & 0xffc003e0 == 0xa98003e0
                    for (later,) in struct.iter_unpack('<I', code)):
                raise ValueError('Trace function has a delayed stack reservation')
            return total, words
        if word & 0xff8003ff == 0xd10003ff:  # sub sp, sp, #imm{, lsl #12}
            total += ((word >> 10) & 0xfff) << (12 if word & (1 << 22) else 0)
        elif word & 0xffc003e0 == 0xa98003e0:  # stp Xt, Xt2, [sp, #imm]!
            immediate = (word >> 15) & 127
            if immediate >= 64:
                immediate -= 128
            if immediate >= 0:
                raise ValueError('Unexpected nonnegative entry stack write')
            total -= immediate * 8
        elif word & 0x1f == 31 and word & 0x1f000000 in (0x11000000, 0x0b000000):
            # ADDS/SUBS with Rd=31 set flags, not SP.
            if not word & (1 << 29):
                raise ValueError(f'Unsupported entry SP arithmetic: {word:08x}')
    raise ValueError('No bounded entry control-flow edge in function prologue')


def inspect(bridge):
    rows = []
    with bridge.open('rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_AARCH64' or not elf.little_endian:
            raise ValueError('Expected a little-endian AArch64 production ELF')
        symbols = elf.get_section_by_name('.symtab')
        if symbols is None:
            raise ValueError('Production function symbol table is required')
        build_id = None
        for section in elf.iter_sections():
            if section['sh_type'] == 'SHT_NOTE':
                for note in section.iter_notes():
                    if note['n_type'] == 'NT_GNU_BUILD_ID':
                        build_id = note['n_desc']
        for name in UID_SYNC_TRACE:
            found = [symbol for symbol in symbols.get_symbol_by_name(name) or []
                     if symbol['st_info']['type'] == 'STT_FUNC' and symbol['st_size']]
            if len(found) != 1:
                raise ValueError('Expected one compiled trace function: ' + name)
            symbol = found[0]
            section = elf.get_section(symbol['st_shndx'])
            start = symbol['st_value'] - section['sh_addr']
            size = symbol['st_size']
            frame, prologue = a64_entry_stack(section.data()[start:start + size])
            rows.append(dict(function=name, frameBytes=frame, prologue=prologue))
    total = sum(row['frameBytes'] for row in rows)
    return dict(schema='maplesu-native-stack-budget/1',
                bridge=dict(path=str(bridge), bytes=bridge.stat().st_size,
                            sha256=hashlib.sha256(bridge.read_bytes()).hexdigest(), buildId=build_id),
                route='UID sync -> protected authority read -> kernel_read',
                frames=rows, nativeBytes=total, budgetBytes=UID_SYNC_BUDGET,
                passed=total <= UID_SYNC_BUDGET,
                scope='Compiled native-frame bound; Android kernel execution is separate')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bridge', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.bridge)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2), flush=True)
    if not report['passed']:
        raise SystemExit('UID_SYNC_NATIVE_STACK_BUDGET_EXCEEDED')


if __name__ == '__main__':
    main()
