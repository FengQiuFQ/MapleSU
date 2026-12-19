"""Execute the production carrier/SDK continuation at explicit Android/SDK boundaries."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[5]
FIXTURES = Path(__file__).resolve().parent


def function(text, signature):
    start = text.index(signature)
    opening = text.index('{', start)
    depth, end = 1, opening + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--overlay', type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    root = args.root.resolve()

    def product(relative):
        overlay = args.overlay / relative if args.overlay else None
        return overlay if overlay is not None and overlay.is_file() else root / relative

    base = 'manager/src/main/java/dev/maplesu/manager/'
    upgrade_path = product(base + 'runtime/ultra/UltraEnvironmentUpgrade.kt')
    auto_path = product(base + 'runtime/ultra/UltraEnvironmentAutoSetup.kt')
    transaction = product(base + 'runtime/ultra/UltraInstallTransactions.kt')
    stock = product(base + 'installer/StockInstallFlow.kt')
    action = product(base + 'runtime/ultra/UltraEnvironmentAction.kt')
    lock = product(base + 'runtime/AuthorizationTransactionLock.kt')
    upgrade, auto = upgrade_path.read_text(encoding='utf-8-sig'), auto_path.read_text(encoding='utf-8-sig')
    inputs = [upgrade_path, auto_path, transaction, stock, action, lock, Path(__file__), FIXTURES / 'Continuation.kt']
    inputs += sorted((FIXTURES / 'fixtures').glob('*.kt'))
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    # This producer boundary must record unsigned as well as signed final candidates.
    producer = stock.read_text(encoding='utf-8-sig').split('}, produce = { input ->', 1)[1].split('}, beforeCommit =', 1)[0]
    wiring = 'UltraInstallTransactions.retainCandidate(' in producer and 'target == InstallTargetMode.ULTRA' in producer
    methods = [function(upgrade, signature) for signature in (
        'internal fun resumeFullInstall(', 'internal fun fullInstallContinuation(',
        'internal fun fullInstallPendingThisBoot(', 'internal fun failedPreparationThisBoot(saved:',
        'private fun finishFullInstall(', 'private fun submittedThisBoot(',
        'internal fun reconcileCompletedFullInstall(')]
    methods += [function(upgrade, signature) for signature in (
        'internal fun recordVerifiedCarrier(', 'internal fun cancelVerifiedCarrier(',
        'private fun claimedCarrierSubmission(') if signature in upgrade]
    constants = '\n'.join(line for line in upgrade.splitlines() if line.startswith('    private const val'))
    projection = '''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import java.util.concurrent.CancellationException
import dev.maplesu.manager.compat.ultraPreferences
import dev.maplesu.manager.runtime.withPageDeadline
object ModeRuntime { val activation=Any() }
object UltraIdleEnvironmentRecovery { fun submittedThisBoot(context:Context)=false }
object UltraRootKeyStore { fun clearLegacy(context:Context) {} }
object UltraEnvironmentProbe { fun invalidateAvailability() {} }
object UltraHookAutoSetupGate {
 fun blocked(context:Context)=false
 fun note(context:Context,path:String,detail:String="")=""
}
object Fixture {
 var boot="boot-write";var installs=0;var verifies=0;var prepares=0;var protected=true
 var verifyHook:((()->Boolean)->UltraEnvironmentUpgrade.Result)?=null
}
object UltraEnvironmentUpgrade {
''' + constants + '''
 enum class Result { SUBMITTED,FAILED,REFUSED }
 fun isPreparationFailure(reason:String)=reason.startsWith("SDK:POLICY_BACKEND_PREPARATION_FAILED")
 // The downstream SDK boundary records one real intent; it does not execute SDK/device code here.
 fun installBundled(context:Context):Result {
  Fixture.installs++;Fixture.prepares++;Fixture.protected=false
  check(context.ultraPreferences(PREFS,0).edit().putString(KEY_SUBMITTED_BOOT,Fixture.boot)
   .putString(KEY_FULL_INSTALL_ENV_BOOT,Fixture.boot).putString(KEY_FULL_INSTALL_STAGE,"VERIFY").commit())
  return Result.SUBMITTED
 }
 fun fixtureFinishOld(context:Context) { finishFullInstall(context) }
 fun fixtureSubmittedThisBoot(context:Context)=submittedThisBoot(context)
 private fun requireBackground() {}
 private fun verifyCompletedFullInstall(context:Context, transactionCurrent:()->Boolean):Result {
  Fixture.verifies++
  Fixture.verifyHook?.let { return it(transactionCurrent) }
  if(Fixture.protected || !transactionCurrent()) return Result.FAILED
  finishFullInstall(context)
  return Result.SUBMITTED
 }
''' + '\n'.join(methods) + '''
}
object UltraEnvironmentAutoSetup {
 data class Result(val attempted:Boolean,val installed:Boolean,val reason:String)
 fun currentBootId()=Fixture.boot
''' + function(auto, 'internal fun resumedInstallResult(') + '\n}\n'
    generated = out / 'Projection.kt'
    generated.write_text(projection, encoding='utf8')
    sources = [transaction, action, lock, generated, FIXTURES / 'Continuation.kt']
    sources += sorted((FIXTURES / 'fixtures').glob('*.kt'))
    cache = Path(os.environ.get('GRADLE_USER_HOME', Path.home() / '.gradle')) / 'caches/modules-2/files-2.1'

    def jar(group, artifact, version):
        matches = sorted((cache / group / artifact / version).glob('*/*.jar'))
        if not matches:
            raise RuntimeError('MISSING_JVM_DEPENDENCY:' + artifact)
        return str(matches[0])

    libs = [jar('org.jetbrains.kotlin', 'kotlin-stdlib', '2.4.20'), jar('org.jetbrains', 'annotations', '13.0'),
            jar('org.jetbrains.kotlinx', 'kotlinx-coroutines-core-jvm', '1.11.0')]
    compiler = jar('org.jetbrains.kotlin', 'kotlin-compiler-embeddable', '2.4.20')
    java = shutil.which('java')
    if os.environ.get('JAVA_HOME'):
        java = str(Path(os.environ['JAVA_HOME']) / 'bin' / ('java.exe' if os.name == 'nt' else 'java'))
    classpath = os.pathsep.join(libs)
    executable = out / 'tests.jar'
    commands = [('compile', [java, '-Xmx384m', '-cp', os.pathsep.join([compiler, *libs]),
        'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect', '-nowarn', '-jvm-target', '17',
        '-classpath', classpath, '-d', str(executable), *map(str, sources)]),
        ('test', [java, '-cp', str(executable) + os.pathsep + classpath,
                  'dev.maplesu.manager.runtime.ultra.ContinuationKt', str(out)])]
    environment = os.environ.copy()
    environment.update(TMP=str(out), TEMP=str(out))
    results, output = [], ''
    for label, command in commands:
        completed = subprocess.run(command, capture_output=True, text=True, encoding='utf8', errors='replace',
                                   timeout=60, env=environment)
        output = completed.stdout + completed.stderr
        (out / (label + '.log')).write_text(output, encoding='utf8')
        results.append(dict(label=label, argv=command, exitCode=completed.returncode))
        print(label, completed.returncode, output, flush=True)
        if completed.returncode:
            break
    stable = all(hashlib.sha256(Path(path).read_bytes()).hexdigest() == value for path, value in before.items())
    count = re.search(r'checks=(\d+) failures=(\d+)', output)
    passed = wiring and stable and len(results) == 2 and not any(row['exitCode'] for row in results)
    receipt = dict(utc=datetime.now(timezone.utc).isoformat(), passed=passed, inputHashes=before,
        inputBytesUnchanged=stable, unsignedStockProducerRetainWiring=wiring, commands=results,
        checks=int(count[1]) if count else None, failures=int(count[2]) if count else None,
        scope='Complete production UltraInstallTransactions, real shared SDK action/transaction locks, exact complete '
              'Upgrade continuation/reconciliation/record/cancel/finish/submission-read methods and AutoSetup result projection. Android preferences, '
              'SDK submit/verification, RootKey cleanup and unused signing dependencies are boundary fixtures. '
              'No SDK/helper/native installation or hardware execution.')
    (out / 'RESULT.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())