"""Boot the production raw-kernel carrier and inspect its resident slot after init memory retirement."""
import argparse
import gzip
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)

    def run(name, command):
        command = list(map(str, command))
        result = subprocess.run(command, cwd=ROOT, capture_output=True)
        (out / (name + '.log')).write_bytes(result.stdout + result.stderr)
        (out / (name + '.command.json')).write_text(json.dumps(dict(command=command, exitCode=result.returncode), indent=2))
        if result.returncode:
            print((result.stdout + result.stderr).decode(errors='replace')[-16000:])
            raise RuntimeError(name + '_FAILED')

    spec = importlib.util.spec_from_file_location('native_cloud', Path(__file__).with_name('ultra_native_cloud.py'))
    cloud = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cloud)
    image = 'ghcr.io/ylarod/ddk-min@sha256:' + cloud.IMAGES['android16-6.12']
    run('pull', ['docker', 'pull', image])
    docker = ['docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL', '--user', f'{os.getuid()}:{os.getgid()}',
              '--mount', f'type=bind,source={ROOT},target=/source,readonly', '--mount', f'type=bind,source={out},target=/output',
              '--entrypoint', 'sh', image, '-c']
    run('prepare', docker + ['set -eu; llvm-objcopy -O binary -R .note -R .note.gnu.build-id -R .comment -S '
        '/opt/ddk/kdir/android16-6.12/vmlinux /output/stock.Image; '
        'cp /opt/ddk/kdir/android16-6.12/.config /output/kernel.config; '
        'for name in init probe child; do clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Wl,-e,_start '
        '/source/.github/scripts/qemu_raw_$name.S -o /output/$name; done'])
    config = (out / 'kernel.config').read_text()
    features = {key: key + '=y' in config for key in ['CONFIG_CFI_CLANG', 'CONFIG_ARM64_PTR_AUTH', 'CONFIG_ARM64_BTI_KERNEL']}
    if not features['CONFIG_CFI_CLANG'] or not features['CONFIG_ARM64_PTR_AUTH']:
        raise ValueError('QEMU_REFERENCE_HARDENING_CONFIG_MISMATCH:' + str(features))
    print('QEMU reference hardening facts:', features, flush=True)
    sys.path.insert(0, str(ROOT / 'tools/specgen'))
    from specgen import product
    product.HOST_CACHE = out / 'host-cache'
    java, host, dependencies = product._host_runtime()
    compiler = product.cached_jar('org.jetbrains.kotlin', 'kotlin-compiler-embeddable', '2.4.20')
    coroutines = product.cached_jar('org.jetbrains.kotlinx', 'kotlinx-coroutines-core-jvm', '1.11.0')
    cp = str(host) + os.pathsep + dependencies
    jar = out / 'qemu-driver.jar'
    run('compile', [java, '-Xmx768m', '-cp', os.pathsep.join([str(compiler), str(coroutines), cp]),
        'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', *product.JVM_FLAGS,
        '-Xfriend-paths=' + str(host), '-classpath', cp, '-d', jar, Path(__file__).with_name('FragmentedKernelQemu.kt')])
    run('generate', [java, '-Xmx1400m', '-cp', str(jar) + os.pathsep + cp,
        'dev.maplesu.manager.ultrakernel.FragmentedKernelQemuKt', out / 'stock.Image', ROOT / 'manager/src/main/assets', out / 'kernels'])
    facts = json.loads((out / 'kernels/KERNEL.json').read_text())
    cpio = bytearray()

    def member(name, mode, raw=b'', major=0, minor=0):
        encoded = name.encode() + b'\0'
        fields = [1, mode, 0, 0, 1, 0, len(raw), 0, 0, major, minor, len(encoded), 0]
        cpio.extend(b'070701' + b''.join(('%08x' % value).encode() for value in fields) + encoded)
        cpio.extend(bytes((-len(cpio)) % 4)); cpio.extend(raw); cpio.extend(bytes((-len(cpio)) % 4))

    member('dev', 0o40755); member('dev/console', 0o20600, major=5, minor=1)
    for name in ['init', 'probe', 'child']:
        member(name, 0o100755, (out / name).read_bytes())
    member('TRAILER!!!', 0)
    (out / 'initramfs.gz').write_bytes(gzip.compress(cpio, mtime=0))
    results = []
    for name in ['stock', 'contiguous', 'fragmented']:
        kernel = out / 'stock.Image' if name == 'stock' else out / ('kernels/' + name + '.Image')
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0)); port = reservation.getsockname()[1]
        monitor = out / ('qemu-' + name + '.qmp')
        command = ['qemu-system-aarch64', '-machine', 'virt,gic-version=3', '-cpu', 'max', '-m', '2048',
            '-smp', '2', '-nographic', '-no-reboot', '-kernel', str(kernel), '-initrd', str(out / 'initramfs.gz'),
            '-gdb', f'tcp:127.0.0.1:{port}', '-qmp', f'unix:{monitor},server=on,wait=off', '-append',
            'console=ttyAMA0 earlycon=pl011,0x9000000 nokaslr rdinit=/init panic=-1']
        log = out / ('qemu-' + name + '.log')
        with log.open('wb') as stream:
            process = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT)
            try:
                deadline = time.monotonic() + 180
                while time.monotonic() < deadline:
                    data = log.read_bytes()
                    if b'MAPLESU_RAW_POST_INIT_EXEC_STRESS_OK count=128' in data:
                        break
                    if process.poll() is not None or b'Kernel panic' in data or b'MAPLESU_RAW_EXEC_STRESS_FAILED' in data:
                        raise RuntimeError('QEMU_BOOT_FAILED:' + name)
                    time.sleep(0.25)
                else:
                    raise RuntimeError('QEMU_BOOT_TIMEOUT:' + name)
                result = dict(name=name, postFreeInitmemExecReached=True, postFreeInitmemChildExecs=128, command=command, residentKoLoaded=False)
                if name != 'stock':
                    # Halt through QMP first: an unsolicited GDB interrupt before its
                    # initial protocol handshake is not a reliable stop acknowledgement.
                    with socket.socket(socket.AF_UNIX) as control:
                        control.settimeout(10); control.connect(str(monitor))
                        channel = control.makefile('rwb', buffering=0)
                        assert 'QMP' in json.loads(channel.readline())
                        for action in ['qmp_capabilities', 'stop']:
                            channel.write(json.dumps({'execute': action}).encode() + b'\n')
                            while True:
                                reply = json.loads(channel.readline())
                                if 'return' in reply:
                                    break
                                assert 'error' not in reply, reply
                    with socket.create_connection(('127.0.0.1', port), timeout=10) as client:
                        client.settimeout(10)

                        def response():
                            while True:
                                byte = client.recv(1)
                                if not byte:
                                    raise EOFError('GDB_CLOSED')
                                if byte == b'$':
                                    break
                            body = bytearray()
                            while True:
                                byte = client.recv(1)
                                if byte == b'#':
                                    break
                                body.extend(byte)
                            checksum = client.recv(2)
                            if int(checksum, 16) != sum(body) % 256:
                                raise ValueError('GDB_RESPONSE_CHECKSUM')
                            client.sendall(b'+')
                            return bytes(body)

                        def request(value):
                            body = value.encode(); client.sendall(b'$' + body + b'#' + ('%02x' % (sum(body) % 256)).encode())
                            return response()

                        request('qSupported')
                        assert request('?').startswith((b'T', b'S'))
                        assert request('Qqemu.PhyMemMode:1') == b'OK'
                        raw_header = kernel.read_bytes()[:64]
                        text_offset = struct.unpack_from('<Q', raw_header, 8)[0]
                        # QEMU's direct Image loader may align the load above DRAM start.
                        # Establish the actual physical base from the complete unique header.
                        bases = [address for address in range(0x40000000, 0x41000000, 0x10000)
                                 if request('m%x,40' % address) == raw_header.hex().encode()]
                        assert len(bases) == 1, bases
                        physical = bases[0] + facts['slotOffset']
                        slot = bytes.fromhex(request('m%x,40' % physical).decode())
                        magic, state, memory, dispatch, allocated, error = struct.unpack_from('<IIQQIi', slot)
                        result.update(actualKernelPhysicalBase=bases[0], imageTextOffset=text_offset, slotPhysical=physical, slotHex=slot.hex(), state=state, lastError=error)
                        (out / ('SLOT-' + name + '.json')).write_text(json.dumps(result, indent=2))
                        assert magic == 0x5242534d and state == 2 and memory and dispatch and allocated and not error, result
                results.append(result)
                print('PASS QEMU raw carrier', name, flush=True)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
                (out / ('qemu-' + name + '.command.json')).write_text(json.dumps(dict(command=command, exitCode=process.returncode,
                    stoppedByHarness=True), indent=2))
    (out / 'RESULT.json').write_text(json.dumps(dict(passed=True, kernels=results, config=features,
        ddkImage=image, nativeModuleLoaded=False, scope='QEMU generic 6.12 raw-kernel boot, post-free_initmem exec and actual READY slot',
        deviceExecuted=False), indent=2) + '\n')


if __name__ == '__main__':
    main()
