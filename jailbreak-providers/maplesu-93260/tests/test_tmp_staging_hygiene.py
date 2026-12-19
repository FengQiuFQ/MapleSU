"""Host test: the 93260 jailbreak runtime cleans its own /data/local/tmp staging.

Device audit (PD2505, boot 5e66c83e, 93260 Hook) found the runtime's staging
leftovers readable by other processes: `louise`, `louise.log`, `louise_cmd.sh`,
`kall`, `ksu_stage.sh`, `chan/`, plus the plant work directory. The runtime has to
remove exactly what it created on every exit path -- handover success, unload, and
failure before/after dispatch -- without deleting anything that is not ours.

This is a source-level test of the shipped Kotlin (the devices' shell is only
executable there): it checks that

  * `Device.TMP_JUNK` / `TMP_JUNK_DIRS` / `TMP_JUNK_GUARDED` name every audit
    leftover, that generic names (`probe`, `ksud`) are size-guarded, and that no
    `rm -rf /data/local/tmp` appears anywhere;
  * `cleanupScript(rootContext=true)` is embedded in the handover batch's EXIT
    trap after the receipt/restore, so a root-context run cleans itself;
  * the retained engine runs `runWithCleanup` at the end, so a pre-dispatch
    failure still cleans the shell-side staging;
  * the plant engine has a finally-cleanup plus the batch-tail cleanup.

Run: python -m unittest discover -s jailbreak-providers/maplesu-93260/tests -p "test_*.py"
"""
from pathlib import Path
import re
import unittest

HERE = Path(__file__).resolve().parent
PROVIDERS = HERE.parent
MANAGER = PROVIDERS.parents[1] / "manager"
DEVICE_KT = (PROVIDERS / "src/main/kotlin/me/yuki/fina/adbroot/flow/Device.kt")
ROOT_FLOW_KT = (PROVIDERS / "src/main/kotlin/me/yuki/fina/adbroot/flow/RootFlow.kt")
ATTEMPT_KT = (MANAGER / "src/main/java/dev/maplesu/manager/jailbreak/MapleSu93260Attempt.kt")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TmpStagingHygieneTest(unittest.TestCase):
    def setUp(self):
        self.device = read(DEVICE_KT).replace("\r\n", "\n")
        self.attempt = read(ATTEMPT_KT).replace("\r\n", "\n")

    # -- the name list ----------------------------------------------------- #
    def test_every_audited_leftover_is_in_the_cleanup_list(self):
        for needle in (
                'add(EXP_PATH)',                       # louise
                'add(LOG)',                            # louise.log
                'add("$TMP/louise_cmd.sh")',
                'add("$TMP/kall")',
                'add("$TMP/ksu_stage.sh")',
                'add("$TMP/mgr_ksud_path")',
                'add("$TMP/PD2546-symbols.json")',
                'add("$TMP/fake_shell.sh")',
                'add("$TMP/ksud_p")',
                'add("$TMP/kallsyms.json")',
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.device)

    def test_staging_directories_are_named_and_bounded(self):
        self.assertIn('listOf(CHAN, PLANT, "$TMP/auto")', self.device)
        # /data/local/tmp itself is never removed.
        self.assertNotIn('rm -rf "$TMP" 2>/dev/null', self.device)
        self.assertNotIn('rm -rf $TMP 2>/dev/null', self.device)
        self.assertNotIn('rm -rf /data/local/tmp', self.device)
        self.assertNotIn('rm -rf "$TMP/"', self.device)

    def test_generic_names_are_size_guarded(self):
        self.assertIn('"$TMP/probe" to listOf(1_059_616L)', self.device)
        self.assertIn('"$TMP/ksud" to listOf(', self.device)
        self.assertIn("TMP_JUNK_GUARDED", self.device)
        # `probe`/`ksud` must not be in the unconditional exact-name list.
        junk_list = self.device[self.device.index("val TMP_JUNK: List<String>"):
                                self.device.index("val CLEAN_FILES")]
        self.assertNotIn('add("$TMP/probe")', junk_list)
        self.assertNotIn('add("$TMP/ksud")', junk_list)

    def test_cleanup_script_has_a_root_context_and_a_shell_context(self):
        self.assertIn("fun cleanupScript(rootContext: Boolean)", self.device)
        self.assertIn('val CLEAN_SCRIPT: String get() = cleanupScript(rootContext = false)',
                      self.device)
        # Only the shell context re-runs the core through su (root files).
        self.assertIn('if (!rootContext) append("/system/bin/su -c', self.device)

    # -- the exit paths ---------------------------------------------------- #
    def test_batch_exit_trap_cleans_after_receipt_and_stop(self):
        finish = self.attempt.index("finish() {")
        trap = self.attempt.index("trap finish EXIT", finish)
        body = self.attempt[finish:trap]
        # Receipt write, SELinux restore and dispatcher stop all precede cleanup.
        for earlier in ('"schema":"maplesu.93260.source.v1"',
                        "RESTORE",
                        "DISPATCHER"):
            self.assertIn(earlier, body)
            self.assertLess(body.index(earlier),
                            body.index("${Device.cleanupScript(rootContext = true)}"))
        self.assertEqual(1, body.count("${Device.cleanupScript(rootContext = true)}"))

    def test_retained_engine_uses_run_with_cleanup(self):
        self.assertIn("flow.runWithCleanup(payload)", self.attempt)
        self.assertNotIn("flow.run(payload)", self.attempt)

    def test_plant_engine_has_a_finally_cleanup(self):
        self.assertIn("shell.exec(Device.cleanupScript(rootContext = false), 20_000)",
                      self.attempt)
        plant = self.attempt.index("private suspend fun runPortedPlant(")
        finally_at = self.attempt.index("} finally {", plant)
        self.assertIn("Device.cleanupScript", self.attempt[finally_at:
                                                           finally_at + 1200])

    def test_undispatched_attempt_cleans_from_the_shell_context(self):
        finally_at = self.attempt.index("} finally {")
        tail = self.attempt[finally_at:]
        # A stale-plant refusal is not an undispatched ordinary failure: that
        # attempt must leave the existing credential-holder staging untouched.
        self.assertIn("if (!dispatched && !preserveStaging) {", tail)
        self.assertIn("raw.exec(Device.cleanupScript(rootContext = false), 20_000)", tail)

    def test_stale_plant_preserves_staging_before_any_delete(self):
        plant = self.attempt.index("private suspend fun runPortedPlant(")
        scan = self.attempt.index("STALE_PLANT_SCAN", plant)
        stale = self.attempt.index("MAPLESU_93260_STALE_PLANT", scan)
        delete = self.attempt.index("rm -rf $dir", stale)
        self.assertIn("onStalePlant()", self.attempt[scan:delete])
        self.assertLess(scan, stale)
        self.assertLess(stale, delete)

    # -- what deliberately stays out of the automatic cleanup -------------- #
    def test_no_broad_globs_in_the_cleanup(self):
        core = self.device[self.device.index("private fun cleanupCore()"):
                           self.device.index("fun cleanupScript(")]
        # No wildcard deletes: exact names, size-guarded generic names, named dirs.
        self.assertNotIn('rm -f $TMP/*', core)
        self.assertNotIn("rm -rf $TMP/*", core)
        self.assertNotRegex(core, r"rm -rf\s+\"?\$TMP/?\*")


RUNBOOK = (PROVIDERS.parents[1] / ".debug" /
           "r30-jailbreak-permissions-fix-r1" / "fix-visible-surface" /
           "DEVICE-RUNBOOK.md")


@unittest.skipUnless(RUNBOOK.is_file(),
                     "delivery runbook lives under .debug/ (not committed)")
class RunbookDocumentationTest(unittest.TestCase):
    """The historical leftovers are removed by the runbook, not by the runtime."""

    def test_runbook_exists_and_names_the_test_time_leftovers(self):
        text = RUNBOOK.read_text(encoding="utf-8")
        for name in ("bridge-612.ko", "ksu_stage.sh", "kall", "louise",
                     "/data/local/tmp"):
            with self.subTest(name=name):
                self.assertIn(name, text)


if __name__ == "__main__":
    unittest.main()
