"""Build a separate file-only Android instrumentation fixture in the cloud."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parent
OUT = Path('.build/device-init-replay')
OUT.mkdir(parents=True, exist_ok=False)
tools = Path(os.environ['ANDROID_HOME']) / 'build-tools/37.0.0'
android = Path(os.environ['ANDROID_HOME']) / 'platforms/android-37.0/android.jar'
manifest = OUT / 'AndroidManifest.xml'
manifest.write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.maplesu.acceptance.image.r4">
<uses-sdk android:minSdkVersion="26" android:targetSdkVersion="28"/>
<application android:debuggable="true" android:largeHeap="true"/>
<instrumentation android:name="dev.maplesu.acceptance.image.Replay" android:targetPackage="dev.maplesu.acceptance.image.r4"/>
</manifest>''')
(OUT / 'classes').mkdir()
(OUT / 'dex').mkdir()
commands = []


def run(name, command):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=180)
    (OUT / (name + '.log')).write_bytes(result.stdout + result.stderr)
    commands.append(dict(name=name, command=list(map(str, command)), exitCode=result.returncode))
    if result.returncode:
        raise RuntimeError(name + ': ' + result.stderr.decode(errors='replace'))


run('javac', ['javac', '--release', '17', '-classpath', android, '-d', OUT / 'classes', ROOT / 'Replay.java'])
run('d8', [tools / 'd8', '--lib', android, '--min-api', '26', '--output', OUT / 'dex', *(OUT / 'classes').rglob('*.class')])
run('aapt', [tools / 'aapt2', 'link', '-I', android, '--manifest', manifest, '-o', OUT / 'unsigned.apk'])
with zipfile.ZipFile(OUT / 'unsigned.apk', 'a') as archive:
    archive.write(OUT / 'dex/classes.dex', 'classes.dex')
run('keytool', ['keytool', '-genkeypair', '-keystore', OUT / 'fixture.jks', '-storepass', 'fixture123',
    '-keypass', 'fixture123', '-alias', 'fixture', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '2',
    '-dname', 'CN=MapleSU File Producer Fixture'])
run('sign', [tools / 'apksigner', 'sign', '--ks', OUT / 'fixture.jks', '--ks-key-alias', 'fixture',
    '--ks-pass', 'pass:fixture123', '--key-pass', 'pass:fixture123', '--out', OUT / 'fixture.apk', OUT / 'unsigned.apk'])
run('verify', [tools / 'apksigner', 'verify', '--verbose', OUT / 'fixture.apk'])
record = dict(status='BUILT', commands=commands, sourceSha256=hashlib.sha256((ROOT / 'Replay.java').read_bytes()).hexdigest(),
    fixtureSha256=hashlib.sha256((OUT / 'fixture.apk').read_bytes()).hexdigest(),
    productionCodeModified=False, productionSignerUsed=False, deviceExecuted=False,
    scope='File producer and inverse only; arguments bind the exact signed APK and its own R8 mapping')
(OUT / 'BUILD.json').write_text(json.dumps(record, indent=2) + '\n')
print(json.dumps(record, indent=2))
