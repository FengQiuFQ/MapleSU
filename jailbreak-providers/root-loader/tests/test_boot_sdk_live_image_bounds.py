"""Every CONFIGURE carrier derives image_bytes from the live image bounds.

The final ARM64 mapping can omit the boot header before _stext, so a reader of
"_text" can observe a mapped page that is not the ARM64 image header. The L3
carrier (non-Native) used to require that header; on the target 6.6.66 GKI image
that read is not the header and CONFIGURE failed with BOOT_SDK_CONFIG_IMAGE_HEADER
(-95) even though `_end` was published and `_end - _text` equals the header's
image_size. CONFIGURE must therefore prefer the live bounds for every carrier and
keep the header read, with its original stages and errno, only as the fallback for
kernels that do not publish `_end`.
"""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'jailbreak-providers/dirtyfrag/tests'))
from test_l3_arm import definition, host_compiler


class LiveImageBoundsTest(unittest.TestCase):
    def test_non_native_prefers_live_bounds_and_keeps_header_fallback(self):
        source = (HERE.parent / 'module/maplesu_boot_sdk.c').read_text()
        functions = '\n'.join(definition(source, name) for name in (
            'sdk_observation_entry', 'msu_boot_sdk_allocator_pre',
            'sample_allocator', 'configure', 'msu_boot_sdk_control'))
        fixture = (HERE / 'boot_sdk_configuration_test.c').read_text()
        fixture = fixture.replace(
            'static char root_key[49];',
            'static char root_key[49];\n'
            'static uptr image_end;\n'
            'static unsigned int image_header_reads;\n'
            'static int end_missing, header_unreadable;')
        fixture = fixture.replace(
            'static uptr lookup_name(const char *name){\n',
            'static uptr lookup_name(const char *name){\n'
            '    if(!strcmp(name,"_end"))return end_missing?0:image_end;\n')
        fixture = fixture.replace(
            '    if((uptr)from==kernel_base&&n==sizeof(header)){\n'
            '        if(failed_read==1)return -14;\n'
            '        memcpy(to,header,n);\n',
            '    if((uptr)from==kernel_base&&n==sizeof(header)){\n'
            '        ++image_header_reads;\n'
            '        if(header_unreadable)return -14;\n'
            '        memcpy(to,header,n);\n')
        # A live `_end` makes the boot header irrelevant. Only the four cases
        # whose names start with "fallback-" (and "missing-end") exercise the
        # header contract; they run with `_end` unpublished.
        for name in ('bad-header', 'zero-image', 'oversize-image', 'image-read'):
            fixture, count = re.subn(
                r'\{"' + name + r'",-\d+,MSU_BS_CONFIG_IMAGE_(?:HEADER|READ),0,0\}',
                '{"' + name + '",0,MSU_BS_CONFIG_NONE,1,1}', fixture)
            self.assertEqual(count, 1, name)
        fixture = fixture.replace(
            '    {"busy",-16,MSU_BS_CONFIG_NONE,0,0},\n',
            '    {"busy",-16,MSU_BS_CONFIG_NONE,0,0},\n'
            '    {"missing-end",0,MSU_BS_CONFIG_NONE,1,1},\n'
            '    {"equal-end",-95,MSU_BS_CONFIG_IMAGE_HEADER,0,0},\n'
            '    {"reversed-end",-95,MSU_BS_CONFIG_IMAGE_HEADER,0,0},\n'
            '    {"oversize-end",-95,MSU_BS_CONFIG_IMAGE_HEADER,0,0},\n'
            '    {"four-gib-end",0,MSU_BS_CONFIG_NONE,1,1},\n'
            '    {"fallback-image-read",-14,MSU_BS_CONFIG_IMAGE_READ,0,0},\n'
            '    {"fallback-bad-header",-95,MSU_BS_CONFIG_IMAGE_HEADER,0,0},\n'
            '    {"fallback-zero-image",-95,MSU_BS_CONFIG_IMAGE_HEADER,0,0},\n'
            '    {"fallback-oversize-image",-95,MSU_BS_CONFIG_IMAGE_HEADER,0,0},\n')
        fixture = fixture.replace(
            '    probe_layout=request.layout;\n',
            '    image_end=kernel_base+0x10000000;\n'
            '    header_unreadable=1;\n'
            '    if(!strcmp(name,"missing-end")){end_missing=1;header_unreadable=0;}\n'
            '    if(!strncmp(name,"fallback-",9)){end_missing=1;header_unreadable=0;}\n'
            '    if(!strcmp(name,"fallback-image-read")){end_missing=1;header_unreadable=1;}\n'
            '    if(!strcmp(name,"fallback-bad-header"))header[56]^=1;\n'
            '    if(!strcmp(name,"fallback-zero-image"))msu_sdk_store(header+16,0,8);\n'
            '    if(!strcmp(name,"fallback-oversize-image"))\n'
            '        msu_sdk_store(header+16,0x100000001ULL,8);\n'
            '    if(!strcmp(name,"equal-end"))image_end=kernel_base;\n'
            '    if(!strcmp(name,"reversed-end"))image_end=kernel_base-4096;\n'
            '    if(!strcmp(name,"oversize-end"))image_end=kernel_base+0x100000001UL;\n'
            '    if(!strcmp(name,"four-gib-end"))image_end=kernel_base+0x100000000UL;\n'
            '    probe_layout=request.layout;\n')
        fixture = fixture.replace(
            'sdk_vm.image_bytes!=0x10000000',
            'sdk_vm.image_bytes!=(end_missing?0x10000000UL:(image_end-kernel_base))')
        fixture = fixture.replace(
            '    printf("PASS %s;',
            '    if(image_header_reads!=(unsigned)(end_missing?1:0))return 1;\n'
            '    printf("PASS %s;')
        cases = re.findall(r'^\s*\{"([^"\n]+)",', fixture, re.MULTILINE)
        compiler = host_compiler()
        if compiler is None:
            self.skipTest('No LP64 host C compiler configured')
        with tempfile.TemporaryDirectory(prefix='sdk-live-bounds-') as directory:
            path = Path(directory)
            (path / 'configuration.inc').write_text(functions)
            (path / 'fixture.c').write_text(fixture)
            for page in (4096, 16384, 65536):
                executable = path / ('live-' + str(page))
                subprocess.run([compiler, '-std=c11', '-Wall', '-Wextra', '-Werror',
                    '-Wno-unused-function', '-fsanitize=address,undefined',
                    '-fno-omit-frame-pointer',
                    '-DMSU_BS_PAGE_BYTES=' + str(page), '-I' + str(path),
                    '-I' + str(HERE.parent / 'module'), str(path / 'fixture.c'),
                    '-o', str(executable)], check=True)
                for case in cases:
                    with self.subTest(case=case, page=page):
                        result = subprocess.run([executable, case],
                            capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIn('PASS ' + case + ';', result.stdout)


if __name__ == '__main__':
    unittest.main()
