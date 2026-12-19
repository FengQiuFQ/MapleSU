"""Execute original and fragmented build-owned A64 support with identical loader fixtures."""
import argparse
import json
from pathlib import Path
import struct
import zlib
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as R

BASE, SOURCE, TARGET, STACK, STOP = 0x10000000, 0x30000000, 0x40000000, 0x50000000, 0x60000000
IMAGE_BYTES = 0x4000000


def machine(code):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for address, size in [(BASE, IMAGE_BYTES), (SOURCE, 0x10000), (TARGET, 0x10000), (STACK, 0x10000), (STOP, 0x1000)]:
        uc.mem_map(address, size)
    uc.mem_write(BASE, code)
    uc.reg_write(R.UC_ARM64_REG_SP, STACK + 0x8000)
    uc.reg_write(R.UC_ARM64_REG_LR, STOP)
    uc.reg_write(R.UC_ARM64_REG_X18, 0x12345678)
    for reg in range(19, 30):
        uc.reg_write(getattr(R, f'UC_ARM64_REG_X{reg}'), 0x100000 + reg)
    return uc


def invoke(uc, entry, args):
    for index, value in enumerate(args):
        uc.reg_write(getattr(R, f'UC_ARM64_REG_X{index}'), value)
    uc.emu_start(BASE + entry, STOP, count=2000000)
    assert uc.reg_read(R.UC_ARM64_REG_PC) == STOP, 'SUPPORT_DID_NOT_RETURN'
    assert uc.reg_read(R.UC_ARM64_REG_SP) == STACK + 0x8000
    assert uc.reg_read(R.UC_ARM64_REG_X18) == 0x12345678
    for reg in range(19, 30):
        assert uc.reg_read(getattr(R, f'UC_ARM64_REG_X{reg}')) == 0x100000 + reg, reg
    value = uc.reg_read(R.UC_ARM64_REG_W0)
    return value - 2**32 if value >= 2**31 else value


def materialize(code, entry, first, end, source_protocol, scenario):
    uc = machine(code)
    raw = struct.pack('<II', 0xd503201f, 0xd65f03c0) + b'payload!'
    file_offset = 0 if source_protocol else 0x9000
    version = 4 if source_protocol else 3
    header_bytes = 56 if source_protocol else 52
    sections = struct.pack('<IIII', 0, 8, 8, 5) + struct.pack('<IIII', 8, 8, 24, 3)
    imports = struct.pack('<I', 0xa000)
    relocations = struct.pack('<IIII', 8, 1, 0, 0) + struct.pack('<IIII', 16, 2, 0, 0)
    chunks = struct.pack('<IIII', file_offset, 8, file_offset + 8, 8)
    descriptor_bytes = header_bytes + len(sections) + len(imports) + len(relocations)
    header = struct.pack('<13I', 0x4355534d, version, descriptor_bytes, IMAGE_BYTES, 32, 4,
                         2, 2, 1, 2, zlib.crc32(raw), IMAGE_BYTES, 0x3000)
    if source_protocol:
        header += struct.pack('<I', len(raw))
    descriptor = header + sections + imports + relocations
    if scenario == 'bad-relocation':
        descriptor = descriptor[:-4] + struct.pack('<I', 1)
    crc = zlib.crc32(descriptor + chunks)
    binding = struct.pack('<6I', IMAGE_BYTES, 0x2000, descriptor_bytes,
                          crc ^ (1 if scenario == 'bad-crc' else 0), first, end - first)
    uc.mem_write(BASE + 0x1000, binding)
    uc.mem_write(BASE + 0x2000, descriptor)
    uc.mem_write(BASE + 0x3000, chunks)
    uc.mem_write(SOURCE if source_protocol else BASE + file_offset,
                 bytes([raw[0] ^ 1]) + raw[1:] if scenario == 'bad-payload' else raw)
    uc.mem_write(TARGET, b'\xa5' * 64)
    capacity = 1 if scenario == 'short-output' else 64
    args = [BASE + 0x1000, BASE, SOURCE, len(raw), TARGET, capacity] if source_protocol else [BASE + 0x1000, BASE, TARGET, capacity]
    result = invoke(uc, entry, args)
    output = bytes(uc.mem_read(TARGET, 64))
    if scenario == 'valid':
        assert result == 5, result
        assert output[:8] == raw[:8]
        assert struct.unpack_from('<Q', output, 8)[0] == TARGET
        assert struct.unpack_from('<Q', output, 16)[0] == BASE + 0xa000
        assert output[24:32] == bytes(8)
    else:
        assert result < 0, result
        assert output == b'\xa5' * 64, 'INVALID_INPUT_MODIFIED_DESTINATION'
    return result, output


def bootstrap(code, entry, scenario, name=b''):
    uc = machine(code)
    uc.mem_write(BASE + 0xb000, name + b'\0')
    if scenario == 'name':
        invoke(uc, entry, [0, BASE + 0xb000])
        return None
    if scenario == 'null':
        return invoke(uc, entry, [0, 0, 0])
    # The v3 entry can observe an already-published slot without allocating or
    # touching any init-only source; exercise the real validation and READY path.
    anchor = struct.pack('<14I', 0x4143534d, 3, 0x4000, 12, 0x9000, 0, 0x9010, 0x9020,
                         0x9030, 0x9040, 0x9050, 0x9060, 0x9070, 0)
    anchor += struct.pack('<6I', IMAGE_BYTES, 0x2000, 52, 0, 0x9000, 4)
    anchor += struct.pack('<4I', 0x6000, 0x9080, 0, 0)
    header = struct.pack('<13I', 0x4355534d, 3, 52, IMAGE_BYTES, 64, 4, 1, 1, 0, 0, 0, IMAGE_BYTES, 0x3000)
    resident = struct.pack('<8I', 0x8000, IMAGE_BYTES, 0, 4, 8, 0x7000, 54, 0)
    slot = struct.pack('<II', 0x5242534d if scenario != 'unpublished' else 0,
                       2 if scenario == 'ready' else 1) + bytes(56)
    uc.mem_write(BASE + 0x2000, header)
    uc.mem_write(BASE + 0x4000, anchor)
    uc.mem_write(BASE + 0x6000, resident)
    uc.mem_write(BASE + 0x8000, slot)
    result = invoke(uc, entry, [BASE + 0x4000, 0, 0])
    assert bytes(uc.mem_read(BASE + 0x8000, 64)) == slot
    return result


def retire(code, entry, scenario, types, derive_fixture_abi=False):
    uc = machine(code)
    anchor, slot, job = BASE + 0x10000, BASE + 0x11000, BASE + 0x12000
    # Fake kernel imports must have the ORIGINAL blob's actual compiled ABI.
    # Normalized and non-normalized KCFI families have different type IDs.
    callbacks = {name: (offset, types.get(name, 0)) for name, offset in
                 {'discard': 0x20100, 'nx': 0x20200, 'rw': 0x20300,
                  'release': 0x20400, 'free': 0x20500, 'queue': 0x20600}.items()}
    calls = []
    for name, (offset, typeid) in callbacks.items():
        value = -115 if name == 'discard' and scenario == 'discard-pending' else (
            -5 if name in ['nx', 'rw'] and scenario == name + '-failed' else (1 if name == 'queue' else 0))
        instruction = 0x52800000 | ((value & 65535) << 5) if value >= 0 else 0x12800000 | (((~value) & 65535) << 5)
        uc.mem_write(BASE + offset - 4, struct.pack('<III', typeid ^ (1 if scenario == 'bad-cfi' and name == 'nx' else 0),
                                                   instruction, 0xd65f03c0))
    lookup = {BASE + offset: name for name, (offset, _) in callbacks.items()}
    uc.hook_add(UC_HOOK_CODE, lambda machine, address, size, data: calls.append(lookup[address]) if address in lookup else None)
    header = bytearray(96)
    struct.pack_into('<II', header, 8, 0x10000, 12)
    struct.pack_into('<I', header, 28, callbacks['release'][0])
    struct.pack_into('<II', header, 32, callbacks['nx'][0], callbacks['rw'][0])
    uc.mem_write(anchor, bytes(header))
    memory = TARGET + 0x8000
    slot_bytes = struct.pack('<IIQQIi4Q', 0x5242534d, 3, memory, 0, 4096, -22, job, 0, 0, 0)
    job_bytes = struct.pack('<10QIIiIIi', anchor, slot, memory, 4096, 1, 16, BASE + 0x13000,
                            BASE + callbacks['queue'][0], BASE + callbacks['free'][0], BASE + callbacks['discard'][0],
                            1 if scenario == 'caller-active' else 0, 0, 0, 0, 0, 0)
    uc.mem_write(slot, slot_bytes); uc.mem_write(job, job_bytes)
    try:
        invoke(uc, entry, [job + 104])
    except UcError as error:
        pc = uc.reg_read(R.UC_ARM64_REG_PC)
        trap = struct.unpack('<I', uc.mem_read(pc, 4))[0] & 0xffe0001f == 0xd4200000
        if derive_fixture_abi and trap:
            # Capture only the immutable baseline's expected import type; then
            # restart from a fresh machine. Never skip a check, modify code/PC,
            # or learn a type from the relocated image under test.
            targets = {lookup[value] for value in [uc.reg_read(R.UC_ARM64_REG_X8), uc.reg_read(R.UC_ARM64_REG_X16)] if value in lookup}
            assert len(targets) == 1, (targets, hex(pc))
            target = targets.pop(); expected = uc.reg_read(R.UC_ARM64_REG_W17)
            assert target not in types and expected
            types[target] = expected
            return 'FIXTURE_ABI_CAPTURED'
        if scenario != 'bad-cfi':
            pc = uc.reg_read(R.UC_ARM64_REG_PC)
            raise AssertionError(dict(scenario=scenario, pc=hex(pc), word=bytes(uc.mem_read(pc, 4)).hex(),
                x16=hex(uc.reg_read(R.UC_ARM64_REG_X16)), x17=hex(uc.reg_read(R.UC_ARM64_REG_X17)), calls=calls)) from error
        assert scenario == 'bad-cfi'
        pc = uc.reg_read(R.UC_ARM64_REG_PC)
        assert struct.unpack('<I', uc.mem_read(pc, 4))[0] & 0xffe0001f == 0xd4200000, hex(pc)
        assert 'release' not in calls and 'free' not in calls
        return 'KCFI_TRAP'
    assert scenario != 'bad-cfi', 'BAD_CFI_WAS_ACCEPTED'
    state = struct.unpack('<I', uc.mem_read(slot + 4, 4))[0]
    if scenario == 'complete':
        assert state == 0 and calls == ['discard', 'nx', 'rw', 'release', 'free'], calls
        assert struct.unpack('<i', uc.mem_read(slot + 28, 4))[0] == -22
    else:
        assert state == 3 and calls[-1] == 'queue' and 'release' not in calls and 'free' not in calls
        assert struct.unpack('<I', uc.mem_read(job + 92, 4))[0] == 1
    return bytes(uc.mem_read(slot, 64)), bytes(uc.mem_read(job, 104)), calls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path)
    args = parser.parse_args()
    count = 0
    for metadata in sorted(args.fixtures.glob('*.json')):
        facts = json.loads(metadata.read_text())
        stem = metadata.name[:-5]
        original = (args.fixtures / (stem + '.original.bin')).read_bytes()
        original_at = 0x2000000
        baseline = bytes(original_at) + original
        fragmented = (args.fixtures / (stem + '.fragmented.bin')).read_bytes()
        entries = {int(k): v for k, v in facts['entries'].items()}
        if facts['name'] == 'materializer':
            for old, new in entries.items():
                for scenario in ['valid', 'bad-crc', 'bad-payload', 'bad-relocation', 'short-output']:
                    before = materialize(baseline, original_at + old, original_at, original_at + len(original), old != 0, scenario)
                    after = materialize(fragmented, new, facts['first'], facts['end'], old != 0, scenario)
                    assert before == after, (stem, old, scenario)
                    count += 1
        else:
            for name in [b'', b'not-claim', b'/.msu-ultra-identity-v1/' + b'a' * 48,
                         b'MapleSU:owner:v3:UID:epoch:host:0000000000000000' + b'a' * 36, b'a' * 87]:
                bootstrap(baseline, original_at, 'name', name)
                bootstrap(fragmented, entries[0], 'name', name)
                count += 1
            for old, new in entries.items():
                if old == 0 or old == max(entries):
                    continue  # max is the independently typed retirement callback, not a boot entry.
                assert bootstrap(baseline, original_at + old, 'null') == bootstrap(fragmented, new, 'null') == -22
                count += 1
            retirement = max(entries)
            types = {}
            for fixture_scenario in ['complete', 'caller-active']:
                for attempt in range(8):
                    if retire(baseline, original_at + retirement, fixture_scenario, types, True) != 'FIXTURE_ABI_CAPTURED':
                        break
                else:
                    raise AssertionError('FIXTURE_ABI_DID_NOT_CONVERGE')
            assert len(types) == 6
            for scenario in ['complete', 'caller-active', 'discard-pending', 'nx-failed', 'rw-failed', 'bad-cfi']:
                assert retire(baseline, original_at + retirement, scenario, types) == retire(fragmented, entries[retirement], scenario, types), (stem, scenario)
                count += 1
            print('PASS native retirement ABI', stem, {key: hex(value) for key, value in types.items()}, flush=True)
            boot = min(k for k in entries if k > 0)
            for scenario, expected in [('ready', 0), ('unpublished', -11), ('initializing', -16)]:
                assert bootstrap(baseline, original_at + boot, scenario) == expected
                assert bootstrap(fragmented, entries[boot], scenario) == expected
                count += 1
        print('PASS A64 differential', stem, flush=True)
    (args.fixtures / 'A64-RESULT.json').write_text(json.dumps(dict(passed=True, comparisons=count,
        emulator='Unicorn A64', actualCompiledSupport=True, deviceExecuted=False), indent=2) + '\n')
    print('PASS', count, 'A64 support comparisons')


if __name__ == '__main__':
    main()
