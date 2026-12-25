"""Bind an independent OEM bridge to real compiler objects and a named BTF graph."""
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'scripts'))
from elftools.elf.elffile import ELFFile
from policy_btf_abi import Btf
from claim_work_layout import (CompiledWorkContract, WORK_CONSUMERS, VARIANT,
                               explicit_dwarf_alignments, overlay_bytes)
from bridge_work_layout import type_graphs, variant_section

CONSUMERS = ('boot_events', 'producer/module/maplesu_boot_sdk') + tuple('host/' + name for name in WORK_CONSUMERS)
DELAYED_CONSUMERS = {'host/manager_resident_host', 'host/manager_su_runtime_factory',
                     'host/su_observed_install_source'}


def require(value, code):
    if not value:
        raise ValueError('ULTRA_NATIVE_WORK_' + code)


def identity(path):
    data = Path(path).read_bytes()
    return dict(path=str(Path(path).resolve()), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def checked(row):
    path = Path(row['path'])
    require(identity(path) == row, 'ARCHIVED_IDENTITY:' + str(path))
    return path


def object_btf(path):
    with Path(path).open('rb') as stream:
        section = ELFFile(stream).get_section_by_name('.BTF')
        require(section is not None, 'OBJECT_BTF')
        return Btf(section.data())


def compiler_work_header(command, header):
    text = Path(command).read_text().replace('\\\n', ' ')
    match = re.search(r'^deps_[^\n]*? := (.*)$', text, re.M)
    require(match is not None, 'COMPILER_DEPENDENCIES')
    candidates = [Path(token) for token in match.group(1).split() if token.endswith('/workqueue.h')]
    require(header.is_absolute() and header in candidates, 'COMPILED_WORKQUEUE_HEADER')


def collect(module, build, facts_build, kernel, overlay, output, llvm, source_selection):
    """Run after the actual module link, retaining original bitcode/ELF unchanged."""
    module, build, facts_build, kernel, overlay, output, llvm = map(Path, (module, build, facts_build, kernel, overlay, output, llvm))
    output.mkdir(parents=True, exist_ok=False)
    commands = []

    def run(label, command):
        with (output / (label + '.log')).open('xb') as stream:
            result = subprocess.run(list(map(str, command)), stdout=stream, stderr=subprocess.STDOUT)
        commands.append(dict(command=list(map(str, command)), exitCode=result.returncode))
        require(result.returncode == 0, 'COMMAND:' + label)

    record = dict(schema='maplesu-native-work-layout/1', id=VARIANT, kernelFamily='android14-6.1',
                  status='FAILED', commands=commands, deviceQualified=False, targetQualified=False)
    try:
        declaration = json.loads(overlay.read_bytes())
        before = overlay.parent / 'layout-variant/workqueue.before.h'
        after = overlay.parent / 'layout-variant/workqueue.after.h'
        require(overlay_bytes(before.read_bytes()) == after.read_bytes(), 'EXPLICIT_OVERLAY')
        require(all(identity(path)[key] == declaration[label][key]
                    for path, label in ((before, 'before'), (after, 'after'))
                    for key in ('bytes', 'sha256')), 'OVERLAY_BYTES')
        header = Path(declaration['headerPath'])
        require(header.read_bytes() == after.read_bytes(), 'ACTIVE_HEADER')
        strict = json.loads(build.read_bytes())
        require(strict.get('exitCode') == 0 and strict.get('inputsUnchanged') is True, 'STRICT_BUILD')
        require(any(row['path'] == str(header) and
                    all(row[key] == declaration['after'][key] for key in ('bytes', 'sha256'))
                    for row in strict['sources']), 'STRICT_HEADER_INPUT')
        baseline_path = output / 'reference.btf'
        with (kernel / 'vmlinux').open('rb') as stream:
            baseline_path.write_bytes(ELFFile(stream).get_section_by_name('.BTF').data())
        baseline = Btf(baseline_path.read_bytes())
        objects = {}
        for name in ('native_work_layout_facts',) + CONSUMERS:
            original = module / (name + '.o')
            command = original.with_name('.' + original.name + '.cmd')
            compiler_work_header(command, header)
            raw = identity(original)
            target = output / (name.replace('/', '-') + '.o')
            if original.read_bytes()[:4] == b'\x7fELF':
                run(name.replace('/', '-') + '-debug', [llvm / 'llvm-objcopy', '--decompress-debug-sections', original, target])
            else:
                require(original.read_bytes()[:4] in (b'BC\xc0\xde', b'\xde\xc0\x17\x0b'), 'COMPILER_OBJECT_FORMAT')
                linked = target.with_suffix('.lto.o')
                run(name.replace('/', '-') + '-lto', [llvm / 'ld.lld', '-EL', '-maarch64elf', '-r', '-o', linked, original])
                run(name.replace('/', '-') + '-debug', [llvm / 'llvm-objcopy', '--decompress-debug-sections', linked, target])
            run(name.replace('/', '-') + '-btf', [shutil.which('pahole') or 'pahole', '-J',
                '--btf_features_strict=var,global_var', target])
            require(identity(original) == raw, 'COMPILER_OBJECT_CHANGED')
            objects[name] = dict(original=raw, command=identity(command), analysis=identity(target))
        facts = Path(objects['native_work_layout_facts']['analysis']['path'])
        candidate = object_btf(facts)
        contract = CompiledWorkContract(baseline, candidate, explicit_dwarf_alignments(facts, candidate))
        expected = contract.named_structure_members('work_struct')
        for name in CONSUMERS:
            actual = object_btf(objects[name]['analysis']['path'])
            require(actual.named_structure_members('work_struct') == expected, 'CONSUMER_WORK:' + name)
            if name in DELAYED_CONSUMERS:
                require(actual.named_structure_members('delayed_work') == contract.named_structure_members('delayed_work'),
                        'CONSUMER_DELAYED_WORK:' + name)
        graphs = type_graphs(candidate.data)
        section = output / 'section.bin'
        bridge = module / 'maplesu_ultra_bridge.ko'
        section.write_bytes(variant_section(bridge.read_bytes(), graphs))
        record.update(status='COMPILED', overlay=identity(overlay), beforeHeader=identity(before),
            afterHeader=identity(after), baselineBtf=identity(baseline_path),
            factsSource=identity(Path(__file__).with_name('native_work_layout_facts.c')),
            stagedFactsSource=identity(module / 'native_work_layout_facts.c'),
            sourceSelection=identity(source_selection), strictBuild=identity(build), factsBuild=identity(facts_build),
            module=identity(bridge), compilerObjects=objects, namedGraphs=graphs, section=identity(section),
            targetLayouts={name: contract.named_structure_members(name) for name in graphs})
        verify(record)
    except BaseException:
        record.update(status='FAILED', error=traceback.format_exc())
        raise
    finally:
        (output / 'PROOF.json').write_text(json.dumps(record, indent=2) + '\n')
    return output / 'PROOF.json'


def verify(proof):
    require(proof.get('schema') == 'maplesu-native-work-layout/1' and proof.get('id') == VARIANT and
            proof.get('kernelFamily') == 'android14-6.1' and proof.get('status') == 'COMPILED', 'PROOF_SCHEMA')
    require(proof.get('commands') and all(row['exitCode'] == 0 for row in proof['commands']), 'COMMAND_RECEIPTS')
    overlay = json.loads(checked(proof['overlay']).read_bytes())
    before, after = checked(proof['beforeHeader']), checked(proof['afterHeader'])
    require(overlay_bytes(before.read_bytes()) == after.read_bytes(), 'PROOF_OVERLAY')
    for name, path in (('before', before), ('after', after)):
        require(all(overlay[name][key] == identity(path)[key] for key in ('bytes', 'sha256')), 'PROOF_HEADER')
    strict = json.loads(checked(proof['strictBuild']).read_bytes())
    require(strict.get('exitCode') == 0 and strict.get('inputsUnchanged') is True, 'PROOF_BUILD')
    require(any(row['path'] == overlay['headerPath'] and
                all(row[key] == overlay['after'][key] for key in ('bytes', 'sha256'))
                for row in strict['sources']), 'PROOF_STRICT_HEADER')
    selection = checked(proof['sourceSelection'])
    require(any(all(row.get(key) == proof['sourceSelection'][key] for key in ('path', 'bytes', 'sha256'))
                for row in strict['sources']), 'PROOF_STRICT_SOURCE_SELECTION')
    require(json.loads(selection.read_bytes()).get('runtimeFactsSelected') is True, 'PROOF_RUNTIME_SOURCE')
    bridge = checked(proof['module'])
    require(any(all(row.get(key) == proof['module'][key] for key in ('bytes', 'sha256'))
                for row in strict.get('artifacts', [])), 'PROOF_BUILD_MODULE')
    objects = proof['compilerObjects']
    require(set(objects) == {'native_work_layout_facts', *CONSUMERS}, 'CONSUMER_SET')
    for row in objects.values():
        checked(row['original']); checked(row['analysis'])
        compiler_work_header(checked(row['command']), Path(overlay['headerPath']))
    facts_build = json.loads(checked(proof['factsBuild']).read_bytes())
    require(facts_build.get('exitCode') == 0 and facts_build.get('inputsUnchanged') is True and
            facts_build.get('nativeComponentsOnly') is True and
            any(all(row.get(key) == objects['native_work_layout_facts']['original'][key]
                    for key in ('path', 'bytes', 'sha256')) for row in facts_build.get('artifacts', [])),
            'PROOF_FACTS_BUILD')
    facts_source, staged_facts = checked(proof['factsSource']), checked(proof['stagedFactsSource'])
    require(facts_source.read_bytes() == staged_facts.read_bytes() and
            all(any(all(row.get(key) == proof['stagedFactsSource'][key]
                        for key in ('path', 'bytes', 'sha256')) for row in receipt.get('sources', []))
                for receipt in (strict, facts_build)), 'PROOF_FACTS_SOURCE')
    facts = checked(objects['native_work_layout_facts']['analysis'])
    candidate = object_btf(facts)
    contract = CompiledWorkContract(Btf(checked(proof['baselineBtf']).read_bytes()), candidate,
                                   explicit_dwarf_alignments(facts, candidate))
    require(proof['targetLayouts'] == {name: contract.named_structure_members(name) for name in type_graphs(candidate.data)},
            'COMPLETE_COMPILED_GRAPH')
    for name in CONSUMERS:
        actual = object_btf(checked(objects[name]['analysis']))
        require(actual.named_structure_members('work_struct') == contract.named_structure_members('work_struct'),
                'PROOF_CONSUMER_WORK:' + name)
        if name in DELAYED_CONSUMERS:
            require(actual.named_structure_members('delayed_work') == contract.named_structure_members('delayed_work'),
                    'PROOF_CONSUMER_DELAYED:' + name)
    graphs = type_graphs(candidate.data)
    require(graphs == proof['namedGraphs'] and
            checked(proof['section']).read_bytes() == variant_section(bridge.read_bytes(), graphs), 'PACKAGED_SECTION')
    return proof


def inspect_embedded(module):
    sections = [row for row in ELFFile(io.BytesIO(module)).iter_sections()
                if row.name == '.msu.bridge.work56']
    require(len(sections) <= 1, 'EMBEDDED_DUPLICATE')
    if not sections:
        return None
    section, = sections
    require(section['sh_type'] == 'SHT_PROGBITS' and section['sh_flags'] == 0, 'EMBEDDED_STORAGE')
    data = section.data()
    require(len(data) >= 32 and data[:8] == b'MSUBWV01' and int.from_bytes(data[8:12], 'little') == 32 and
            not any(data[24:32]), 'EMBEDDED_HEADER')
    count, size = int.from_bytes(data[12:16], 'little'), int.from_bytes(data[16:24], 'little')
    require(count <= 256 * 1024 and size <= 64 * 1024 * 1024 and 32 + count + size == len(data), 'EMBEDDED_EXTENT')
    return dict(data=data, module=data[32 + count:])


def verify_embedded(module, proof):
    verify(proof)
    embedded = inspect_embedded(module)
    require(embedded is not None and embedded['data'] == checked(proof['section']).read_bytes() and
            embedded['module'] == checked(proof['module']).read_bytes(), 'EMBEDDED_PROOF')
    return embedded['module']


def proof_dependencies(proof):
    rows = [proof[name] for name in ('overlay', 'beforeHeader', 'afterHeader', 'baselineBtf',
            'factsSource', 'stagedFactsSource', 'sourceSelection', 'strictBuild', 'factsBuild', 'module', 'section')]
    rows += [row[name] for row in proof['compilerObjects'].values()
             for name in ('original', 'command', 'analysis')]
    return [(checked(row), row) for row in rows]


