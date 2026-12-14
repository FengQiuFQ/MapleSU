"""Explicit compiled workqueue-layout candidate; the reference kernel stays unchanged.

Only the android14-6.1 work_struct tail extension is admitted. Its by-value
closure is taken from actual compiler BTF, proved against the original graph,
and checked against target BTF again before a payload is linked into an Image.
"""
from pathlib import Path
import argparse
import hashlib
import json
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from policy_btf_abi import Btf
from policy_reference_abi import ReferenceAbi

VARIANT = 'android-oem-work56'
SCHEMA = 'maplesu-claim-work-layout-variant/1'
SELECTOR_TYPES = ('work_struct', 'delayed_work', 'user_namespace', 'srcu_struct')
EXPECTED_BYTES = dict(zip(SELECTOR_TYPES, (56, 144, 664, 488)))
WORK_CONSUMERS = ('manager_management', 'manager_uid_snapshot', 'manager_resident_host',
                  'manager_su_runtime_factory', 'su_nonroot_mount_source', 'su_observed_install_source')


def require(value, message):
    if not value:
        raise ValueError('Claim work layout: ' + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def overlay_bytes(data):
    """One named trailing field, never a generated struct/size-only forgery."""
    text = data.decode('utf-8')
    matches = list(re.finditer(r'\bstruct\s+work_struct\s*\{', text))
    require(len(matches) == 1, 'unique work_struct definition required')
    start = matches[0].end()
    at, depth = start, 1
    while depth and at < len(text):
        depth += (text[at] == '{') - (text[at] == '}')
        at += 1
    require(depth == 0, 'unterminated work_struct')
    body = text[start:at - 1]
    require('android_oem_data1' not in body, 'OEM field already present')
    require(re.search(r'ANDROID_KABI_RESERVE\s*\(\s*1\s*\)', body) and
            re.search(r'ANDROID_KABI_RESERVE\s*\(\s*2\s*\)', body),
            'expected two existing Android KABI reserves')
    return (text[:at - 1] + '\tu64 android_oem_data1;\n' + text[at - 1:]).encode('utf-8')


def install_overlay(header, target):
    header, target = Path(header), Path(target)
    before = header.read_bytes()
    after = overlay_bytes(before)
    archive = target / 'layout-variant'
    archive.mkdir(parents=True, exist_ok=True)
    for name, data in (('workqueue.before.h', before), ('workqueue.after.h', after)):
        path = archive / name
        require(not path.exists() or path.read_bytes() == data, 'overlay input changed between compilation phases')
        path.write_bytes(data)
    receipt = dict(schema=SCHEMA, id=VARIANT, kernelFamily='android14-6.1',
        headerPath=str(header), operation='append-u64-android_oem_data1-to-work_struct',
        before=dict(bytes=len(before), sha256=digest(before)),
        after=dict(bytes=len(after), sha256=digest(after)),
        generator=dict(bytes=Path(__file__).stat().st_size, sha256=digest(Path(__file__).read_bytes())))
    path = target / 'work-layout-variant.json'
    require(not path.exists() or json.loads(path.read_text()) == receipt, 'overlay receipt changed')
    path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8', newline='\n')
    header.write_bytes(after)
    return receipt


def overlay_command(kernel, fs_header):
    require(kernel == 'android14-6.1', 'variant belongs to android14-6.1 only')
    header = fs_header.rsplit('/', 1)[0] + '/workqueue.h'
    return ('python3 /source/scripts/claim_work_layout.py overlay --header ' + header +
            ' --target /output/' + kernel + '\n')



def probe_source():
    # This TU is never linked. Definitions retain complete by-value debug types,
    # including global data declarations which the kernel BTF may omit as VARs.
    return ('\n/* Explicit unlinked compiler candidate layout closure. */\n' +
        ''.join('static struct ' + name + ' msu_work_candidate_' + name + ' __used;\n'
                for name in SELECTOR_TYPES))


def named_index(btf, name):
    indexes = [i for i, row in enumerate(btf.types) if row and row[1] == 4 and btf.name(row[0]) == name]
    require(indexes and len({btf.signature(i) for i in indexes}) == 1,
            'missing/ambiguous compiler/reference structure ' + name)
    return indexes[0]


def members(btf, index):
    _, kind, count, _, bits, at = btf.types[btf.resolve(index)]
    require(kind in (4, 5), 'aggregate required')
    result = []
    for ordinal in range(count):
        pos = at + ordinal * 12
        raw = btf.u32(pos + 8)
        result.append((btf.name(btf.u32(pos)), btf.u32(pos + 4),
            raw & 0xffffff if bits else raw, raw >> 24 if bits else 0))
    return result


class CompiledWorkContract(Btf):
    """Expected compiled graph, explicitly not the original vmlinux BTF graph.

    data/types retain their original identities for symbol/declaration provenance.
    A by-value layout is projected only from a compiler-produced definition whose
    entire graph differs solely by the one proven work_struct trailing field.
    """
    def __init__(self, original, compiled):
        self.__dict__.update(original.__dict__)
        self.original, self.compiled = original, compiled
        self.changed, self.proofs, self.required = {}, {}, {}
        self._proof(named_index(original, 'work_struct'), named_index(compiled, 'work_struct'))
        for name in SELECTOR_TYPES:
            row = self.named_structure_members(name)
            require(row['bytes'] == EXPECTED_BYTES[name], 'unexpected compiled ' + name + ' size')

    def _needs(self, index, active=frozenset()):
        index = self.original.resolve(index)
        if not index:
            return False
        if index in self.required:
            return self.required[index]
        require(index not in active and len(active) < 32, 'by-value type cycle')
        label, kind, count, value, _, at = self.original.types[index]
        if kind == 4 and self.original.name(label) == 'work_struct':
            found = True
        elif kind in (4, 5):
            found = any(self._needs(i, active | {index}) for _, i, _, _ in members(self.original, index))
        elif kind == 3:
            found = self._needs(self.original.u32(at), active | {index})
        else:
            found = False
        self.required[index] = found
        return found

    def _proof(self, old_index, new_index, active=frozenset()):
        old_index, new_index = self.original.resolve(old_index), self.compiled.resolve(new_index)
        key = old_index, new_index
        if key in self.proofs:
            return self.proofs[key]
        require(key not in active and len(active) < 32, 'projection cycle')
        old, new = self.original.types[old_index], self.compiled.types[new_index]
        require(old[1] == new[1], 'type kind changed')
        kind = old[1]
        if kind not in (3, 4, 5):
            require(self.original.signature(old_index) == self.compiled.signature(new_index),
                    'unrelated scalar/pointer/function ABI changed')
            return 0
        if kind == 3:
            require(self.original.u32(old[5] + 8) == self.compiled.u32(new[5] + 8), 'array length changed')
            self._proof(self.original.u32(old[5]), self.compiled.u32(new[5]), active | {key})
            return self.compiled.type_size(new_index) - self.original.type_size(old_index)
        name = self.original.name(old[0])
        require(name == self.compiled.name(new[0]), 'aggregate name changed')
        left, right = members(self.original, old_index), members(self.compiled, new_index)
        if kind == 4 and name == 'work_struct':
            require(old[3] == 48 and new[3] == 56 and len(left) == 5 and len(right) == 6,
                    'work_struct must be the exact 48 to 56 byte candidate')
            require([x[0] for x in left] == ['data', 'entry', 'func', 'android_kabi_reserved1', 'android_kabi_reserved2'],
                    'work_struct prefix names changed')
            require(right[-1][0] == 'android_oem_data1' and right[-1][2:] == (384, 0) and
                    self.compiled.type_size(right[-1][1]) == 8 and
                    self.compiled.signature(right[-1][1]) == self.original.signature(left[-1][1]),
                    'OEM tail is not the existing u64 reserve type')
            prefix = right[:-1]
        else:
            require(len(left) == len(right), 'unrelated aggregate member count changed: ' + name)
            prefix = right
        shift, union_delta = 0, 0
        for before, after in zip(left, prefix):
            require(before[0] == after[0] and before[3] == after[3], 'member name/bitfield changed: ' + name)
            delta = self._proof(before[1], after[1], active | {key})
            require(after[2] == before[2] + (shift * 8 if kind == 4 else 0),
                    'unproved member offset changed: ' + name + '.' + before[0])
            shift += delta
            union_delta = max(union_delta, self.compiled.type_size(after[1]) - old[3])
        delta = 8 if name == 'work_struct' else shift if kind == 4 else max(0, union_delta)
        require(new[3] == old[3] + delta, 'unproved aggregate extent changed: ' + name)
        self.proofs[key] = delta
        if delta:
            self.changed[old_index] = new_index
        return delta

    def _candidate(self, index):
        index = self.original.resolve(index)
        if not self._needs(index):
            return None
        if index not in self.changed:
            name = self.original.name(self.original.types[index][0])
            candidate = named_index(self.compiled, name)
            self._proof(index, candidate)
        return self.changed.get(index)

    def signature(self, index, depth=0, pointer=False):
        resolved = self.original.resolve(index)
        row = self.original.types[resolved] if resolved else None
        if row and row[1] in (4, 5) and not (pointer and self.original.name(row[0])):
            candidate = self._candidate(resolved)
            if candidate is not None:
                return self.compiled.signature(candidate, depth, pointer)
        return super().signature(index, depth, pointer)

    def type_size(self, index):
        resolved = self.original.resolve(index)
        if resolved and self.original.types[resolved][1] in (4, 5):
            candidate = self._candidate(resolved)
            if candidate is not None:
                return self.compiled.type_size(candidate)
        return super().type_size(index)

    def structure_members(self, index):
        candidate = self._candidate(index)
        return self.compiled.structure_members(candidate) if candidate is not None else super().structure_members(index)

    def named_structure_selected(self, name, selected):
        candidate = self._candidate(named_index(self.original, name))
        return self.compiled.named_structure_selected(name, selected) if candidate is not None else super().named_structure_selected(name, selected)


class WorkVariantReferenceAbi(ReferenceAbi):
    def variable(self, name):
        local = self.base.compiled
        probes = local.variables.get('msu_reference_decl_' + name, [])
        if not probes:
            return super().variable(name)
        pointees = set()
        for variable in probes:
            pointer = local.resolve(local.types[variable][3])
            require(local.types[pointer][1] == 2, 'data probe is not a typed address')
            pointees.add(local.resolve(local.types[pointer][3]))
        require(len(pointees) == 1, 'ambiguous data probe ' + name)
        pointee = pointees.pop()
        row = local.types[pointee]
        if row[1] != 4:
            return super().variable(name)
        owner = local.name(row[0])
        original = named_index(self.base.original, owner)
        if not self.base._needs(original):
            return super().variable(name)
        self.base._proof(original, pointee)
        extent = self._reference(name, 'OBJECT')
        require(extent['bytes'] == self.base.original.type_size(original), 'baseline data symbol extent changed: ' + name)
        path = self.target / 'manager_management_facts.o'
        relocations = []
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name('.symtab')
            pointer_symbols = table.get_symbol_by_name('msu_reference_decl_' + name) or []
            for section in elf.iter_sections():
                if not isinstance(section, RelocationSection):
                    continue
                linked = elf.get_section(section['sh_link'])
                for relocation in section.iter_relocations():
                    symbol = linked.get_symbol(relocation['r_info_sym'])
                    if symbol.name == name and symbol['st_shndx'] == 'SHN_UNDEF' and any(
                            p['st_shndx'] == section['sh_info'] and p['st_size'] == 8 and
                            p['st_value'] == relocation['r_offset'] for p in pointer_symbols):
                        require(relocation['r_info_type'] == 257 and relocation['r_addend'] == 0,
                                'data pointer relocation changed: ' + name)
                        relocations.append(dict(section=section.name, offset=relocation['r_offset'], type=257, addend=0))
        require(relocations, 'data declaration has no actual import relocation: ' + name)
        proof = self.provenance(self.target, 'manager_management_facts')
        signature = local.signature(pointee)
        self.evidence[name] = dict(kind='OBJECT', signature=signature,
            method='compiled-work-layout-candidate-typed-address', baselineReferenceExtent=extent,
            baselineTypeSignature=self.base.original.signature(original),
            expectedCandidateObjectBytes=local.type_size(pointee),
            objectIdentity=self.identity(path), commandIdentity=self.identity(self.target / '.manager_management_facts.o.cmd'),
            dependencyReceiptIdentity=self.identity(self.target / 'build-dependencies/manager_management_facts.json'),
            sourceIdentity=proof['sourceIdentity'], externalSymbolRelocations=relocations,
            deviceValidated=False, executionQualified=False)
        return signature


def reference_abi(btf, target, source, symbols, provenance, object_btf, identity, variant, claim_sha):
    if variant is None:
        return ReferenceAbi(btf, target, source, symbols, provenance, object_btf, identity), None
    require(variant == VARIANT and source['kernelFamily'] == 'android14-6.1', 'candidate family/id mismatch')
    target = Path(target)
    overlay = json.loads((target / 'work-layout-variant.json').read_text())
    require(overlay['schema'] == SCHEMA and overlay['id'] == VARIANT, 'overlay receipt schema/id')
    before = (target / 'layout-variant/workqueue.before.h').read_bytes()
    after = (target / 'layout-variant/workqueue.after.h').read_bytes()
    require(overlay_bytes(before) == after and overlay['before'] == dict(bytes=len(before), sha256=digest(before)) and
            overlay['after'] == dict(bytes=len(after), sha256=digest(after)) and
            overlay['generator'] == dict(bytes=Path(__file__).stat().st_size, sha256=digest(Path(__file__).read_bytes())),
            'overlay source/provenance differs')
    proof = provenance(target, 'manager_management_facts')
    headers = [row for row in proof['dependencies'] if Path(row['path']).name == 'workqueue.h']
    require(len(headers) == 1 and headers[0]['sha256'] == digest(after), 'compiler did not consume OEM workqueue header')
    local = object_btf(target / 'manager_management_facts.o')
    contract = CompiledWorkContract(btf, local)
    consumers = {}
    for name in WORK_CONSUMERS:
        consumer = provenance(target, name)
        headers = [row for row in consumer['dependencies'] if Path(row['path']).name == 'workqueue.h']
        require(len(headers) == 1 and headers[0]['sha256'] == digest(after),
                'embedded work consumer did not compile the same header: ' + name)
        work = object_btf(target / (name + '.o')).named_structure_members('work_struct')
        require(work == contract.named_structure_members('work_struct'),
                'embedded work consumer layout differs: ' + name)
        consumers[name] = dict(objectIdentity=identity(target / (name + '.o')),
            commandIdentity=identity(target / ('.' + name + '.o.cmd')),
            dependencyReceiptIdentity=identity(target / 'build-dependencies' / (name + '.json')),
            workSignature=work['signature'])
    record = dict(schema=SCHEMA, id=VARIANT, kernelFamily='android14-6.1', claimSha256=claim_sha,
        interpretation='compiled-candidate-expected-layout-not-reference-kernel',
        baselineBtfSha256=digest(btf.data), overlay=overlay,
        objectIdentity=identity(target / 'manager_management_facts.o'),
        commandIdentity=identity(target / '.manager_management_facts.o.cmd'),
        dependencyReceiptIdentity=identity(target / 'build-dependencies/manager_management_facts.json'),
        targetLayouts={name: contract.named_structure_members(name)['signature'] for name in SELECTOR_TYPES},
        targetMembers={name: {field: fact for field, fact in contract.named_structure_members(name)['members'].items()
                              if fact['bytes'] > 0} for name in SELECTOR_TYPES},
        consumerObjects=consumers, deviceQualified=False, targetQualified=False)
    return WorkVariantReferenceAbi(contract, target, source, symbols, provenance, object_btf, identity), record



def publish_variant(builder, out, assets, inputs):
    """Keep the six standard families; attach one exact independently built candidate."""
    import copy
    import lzma
    import shutil
    import tempfile
    from policy_payload_publish import publish_existing

    out, assets = Path(out), Path(assets)
    manifest_path = assets / 'manifest.json'
    original_manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(original_manifest_bytes)
    require(manifest.get('schemaVersion') == 2 and manifest.get('inputs') == inputs,
            'base publication must use the same frozen current source generation')
    require(manifest['payloads']['android14-6.1'].get('layoutVariants') is None,
            'base already contains a candidate; coordinate its existing result first')
    require(builder.WORK_LAYOUT_VARIANT == VARIANT and builder.MODULE_ROUTE_BINDING is None,
            'only the explicit independent work candidate may be attached')
    report = json.loads((out / 'results.json').read_text())
    require(len(report['results']) == 1 and report['results'][0]['kernel'] == 'android14-6.1',
            'candidate build must contain only its actual kernel family')
    row = report['results'][0]
    abi = row['payload']['referenceAbi']
    target = out / 'android14-6.1'
    symbols = {name: {entry['kind']} for name, entries in
               json.loads((target / 'reference-symbol-extents.json').read_text()).items()
               if len(entries) == 1 for entry in entries}
    selected, proof = reference_abi(Btf((target / 'reference.btf').read_bytes()), target, abi['source'],
        symbols, builder.object_provenance, builder.object_btf, builder.identity,
        VARIANT, row['payload']['sha256'])
    require(proof == abi['layoutVariant'], 'compiled candidate receipt changed since metadata collection')
    for name in ('init_user_ns', 'tracepoint_srcu'):
        require(selected.variable(name) == abi['dataAbi'][name] and selected.evidence[name] == abi['declarationAbi'][name],
                'compiled data contract changed: ' + name)
    asset_family = 'android14-6.1/variants/' + VARIANT
    destination = assets / asset_family
    require(not destination.exists(), 'candidate destination already exists')
    with tempfile.TemporaryDirectory(prefix='verified-work-candidate-', dir=out) as temporary:
        checked_assets = Path(temporary) / 'assets'
        globals_for_candidate = dict(vars(builder), KERNELS=['android14-6.1'])
        require(publish_existing(globals_for_candidate, out, checked_assets, inputs) == 0,
                'existing-generation object/dependency/runtime validation failed')
        checked = json.loads((checked_assets / 'manifest.json').read_text())
        require(checked['inputs'] == inputs and all(
            manifest['support'][name][key] == checked['support'][name][key]
            for name in checked['support'] for key in ('bytes', 'sha256')),
            'candidate and standard support binaries differ')
        payload = json.loads((target / 'runtime-payload-metadata.full.json').read_text())
        if payload.get('support', {}).get('bootstrap'):
            require(payload['support']['bootstrap']['path'] == 'android14-6.1/bootstrap.bin',
                    'unexpected candidate support path')
            payload['support']['bootstrap']['path'] = asset_family + '/bootstrap.bin'
        decoded = (json.dumps(payload, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
        compressed = lzma.compress(decoded, format=lzma.FORMAT_XZ, preset=6)
        require(0 < len(decoded) <= 32 * 1048576 and 0 < len(compressed) <= 4 * 1048576,
                'candidate metadata bounds')
        destination.mkdir(parents=True)
        shutil.copyfile(checked_assets / 'android14-6.1/claim.so', destination / 'claim.so')
        if (checked_assets / 'android14-6.1/bootstrap.bin').is_file():
            shutil.copyfile(checked_assets / 'android14-6.1/bootstrap.bin', destination / 'bootstrap.bin')
        chunks = []
        for index, start in enumerate(range(0, len(compressed), 524288)):
            data = compressed[start:start + 524288]
            name = f'metadata-{index:03d}.json.xz.part'
            (destination / name).write_bytes(data)
            chunks.append(dict(path=asset_family + '/' + name, bytes=len(data), sha256=digest(data)))
        descriptor = dict(bytes=payload['bytes'], sha256=payload['sha256'], metadataEncoding='xz-chunks-v1',
            decodedBytes=len(decoded), decodedSha256=digest(decoded), xzBytes=len(compressed),
            xzSha256=digest(compressed), chunks=chunks)
        if payload.get('support'):
            descriptor['support'] = payload['support']
        candidate = dict(id=VARIANT, assetFamily=asset_family, targetLayouts=proof['targetLayouts'],
            targetMembers=proof['targetMembers'], payload=descriptor)
        updated = copy.deepcopy(manifest)
        updated['payloads']['android14-6.1']['layoutVariants'] = [candidate]
        output = (json.dumps(updated, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8')
        require(len(output) <= 1048576 and manifest_path.read_bytes() == original_manifest_bytes,
                'base manifest changed during candidate publication')
        manifest_path.write_bytes(output)
    (out / 'work-layout-publication.json').write_text(json.dumps(dict(schema=SCHEMA,
        manifestBeforeSha256=digest(original_manifest_bytes), manifest=builder.identity(manifest_path),
        candidate=candidate, standardFamiliesRetained=sorted(manifest['payloads']),
        compiledCandidate=True, deviceExecuted=False), indent=2) + '\n', encoding='utf-8')
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=('overlay',))
    parser.add_argument('--header', type=Path, required=True)
    parser.add_argument('--target', type=Path, required=True)
    args = parser.parse_args()
    install_overlay(args.header, args.target)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
