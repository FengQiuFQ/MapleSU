"""Detector contract and crash-safety wiring for the one-shot SELinux status view.

The Maple 检测 rule bodies are replicated from the detector source (see
DETECTION-CHECKS.md). The production status backend is compiled and driven by the
dynamic harness; this file asserts:

* the OFF/ON/toggled pages pass every status/epoch rule on every kernel mode;
* the backend installs no kprobe and touches no kernel text (crash-safety
  requirement from the 6.12 vivo panic regression);
* normalization runs exactly once, in process context, under the native status
  mutex, writing only the sequence field.
"""
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))
import test_jailbreak_dynamic_status as dyn  # noqa: E402

HIDE = ROOT / "jailbreak-providers/root-loader/module/maplesu_selinux_hide.h"
ABI = ROOT / "jailbreak-providers/root-loader/selinux_hide_abi.h"
POLICY = ROOT / "jailbreak-providers/root-loader/module/maplesu_policy_control.h"
L3C = ROOT / "jailbreak-providers/root-loader/module/maplesu_l3.c"
BUILDER = ROOT / "jailbreak-providers/root-loader/build_root_module.py"


def kernel_mode(release):
    match = re.match(r"(\d+)\.(\d+)", release or "")
    if not match:
        raise ValueError(release)
    major, minor = int(match.group(1)), int(match.group(2))
    return 1 if (major > 6 or (major == 6 and minor > 9)) else 0


def chunqiu_anomalies(page, access_seqno, release):
    mode = kernel_mode(release)
    status_mismatch = (page["sequence"] != 4 or page["policyload"] != 1) if mode == 1 else \
        (page["sequence"] != 0 or page["policyload"] != 0)
    labels = []
    if status_mismatch:
        labels.append("SELinux status page count anomaly")
    if access_seqno != 1:
        labels.append("SELinux policy access sequence anomaly")
    return labels


def dirty_sepolicy_warnings(page, access_seqno, release):
    warnings = []
    if page["version"] != 1:
        return ["unknown status version=%d" % page["version"]]
    if page["enforcing"] != 1:
        warnings.append("enforcing=%d" % page["enforcing"])
    if page["deny_unknown"] != 1:
        warnings.append("deny_unknown=%d" % page["deny_unknown"])
    if kernel_mode(release):
        if page["policyload"] != 1 or page["sequence"] != 4:
            warnings.append("sequence=%d policyload=%d" % (page["sequence"], page["policyload"]))
    else:
        if page["policyload"] != 0 or page["sequence"] != 0:
            warnings.append("sequence=%d policyload=%d" % (page["sequence"], page["policyload"]))
    if access_seqno != 1:
        warnings.append("avdSeqNo=%d" % access_seqno)
    return warnings


def policyload_seqno_state(page, access_seqno):
    if page["sequence"] % 2 != 0:
        return "INCONCLUSIVE"
    if page["policyload"] > 0 and access_seqno > 0 and page["policyload"] == access_seqno:
        return "CLEAN"
    if page["sequence"] > 0 and page["policyload"] == 0 and access_seqno > 0:
        return "SUSPICIOUS"
    if page["policyload"] > 0 and access_seqno > 0 and page["policyload"] != access_seqno:
        return "SUSPICIOUS"
    return "INCONCLUSIVE"


def parse_page(stdout):
    for line in stdout.splitlines():
        if line.startswith("PAGE "):
            version, sequence, enforcing, policyload, deny = (int(v) for v in line.split()[1:])
            return {"version": version, "sequence": sequence, "enforcing": enforcing,
                    "policyload": policyload, "deny_unknown": deny}
    raise AssertionError("harness printed no PAGE line:\n" + stdout)


def definition(source, name):
    start = source.index(name)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    raise AssertionError(name)


class DetectorContractTest(unittest.TestCase):
    MODERN_RELEASES = ("6.12.58-android16-6-gdd6fd5c98918", "6.18.20-android17")
    LEGACY_RELEASES = ("6.6.118-android15", "6.1.75-android14")

    @classmethod
    def setUpClass(cls):
        cls.binary, cls.tmp = dyn.build(dyn.HARNESS, prefix="msu-status-detector-")
        cls.addClassCleanup(cls.tmp.cleanup)

    def page_of(self, case):
        result = subprocess.run([str(self.binary), case], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return parse_page(result.stdout)

    def assert_detector_clean(self, page, access_seqno, release):
        self.assertEqual([], chunqiu_anomalies(page, access_seqno, release), page)
        self.assertEqual([], dirty_sepolicy_warnings(page, access_seqno, release), page)
        self.assertNotEqual("SUSPICIOUS", policyload_seqno_state(page, access_seqno), page)

    def test_hide_off_never_initialized_settles_to_the_stock_page(self):
        # The module settles on the first authenticated control even without the
        # hide switch; the OFF page is the stock one.
        page = self.page_of("settle-stock")
        self.assertEqual([1, 4, 1, 1, 1], [page["version"], page["sequence"],
                         page["enforcing"], page["policyload"], page["deny_unknown"]])
        for release in self.MODERN_RELEASES:
            with self.subTest(release=release):
                self.assert_detector_clean(page, 1, release)

    def test_hide_on_and_toggle_share_the_same_page(self):
        off = self.page_of("window-leftover")
        on = self.page_of("query-set")
        self.assertEqual(off, on)
        for release in self.MODERN_RELEASES:
            with self.subTest(release=release):
                self.assert_detector_clean(on, 1, release)

    def test_legacy_page_passes_the_legacy_rules(self):
        page = self.page_of("legacy")
        self.assertEqual([1, 0, 1, 0, 1], [page["version"], page["sequence"],
                         page["enforcing"], page["policyload"], page["deny_unknown"]])
        for release in self.LEGACY_RELEASES:
            with self.subTest(release=release):
                self.assert_detector_clean(page, 1, release)

    def test_the_rule_bodies_are_not_vacuous(self):
        dirty = {"version": 1, "sequence": 6, "enforcing": 1, "policyload": 1, "deny_unknown": 1}
        self.assertEqual(["SELinux status page count anomaly"],
                         chunqiu_anomalies(dirty, 1, "6.12.58-android16"))
        self.assertIn("sequence=6 policyload=1",
                      dirty_sepolicy_warnings(dirty, 1, "6.12.58-android16"))
        self.assertEqual("SUSPICIOUS", policyload_seqno_state(dirty, 2))
        self.assertEqual(["SELinux policy access sequence anomaly"],
                         chunqiu_anomalies(self.page_of("stock"), 2, "6.12.58-android16"))

    def test_a_later_stray_notification_is_not_masked_by_the_one_shot_settle(self):
        # `settle` runs once; a later non-jailbreak write is real evidence and is
        # deliberately not hidden again (documented residual risk).
        page = self.page_of("settle")
        page["sequence"] = 5
        self.assertEqual(["SELinux status page count anomaly"],
                         chunqiu_anomalies(page, 1, "6.12.58-android16"))


class NoHookSafetyTest(unittest.TestCase):
    def test_status_backend_installs_no_kprobe_and_names_no_hook_targets(self):
        text = HIDE.read_text(encoding="utf-8")
        for forbidden in ("register_kprobe", "unregister_kprobe", "pre_handler",
                          "post_handler", ".symbol_name", "sel_read_handle_status",
                          "selinux_status_update_setenforce", "fetch_add",
                          "maplesu_status_read_pre", "maplesu_status_update_pre"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, text)

    def test_module_init_touches_no_page_and_no_mutex(self):
        text = HIDE.read_text(encoding="utf-8")
        init = definition(text, "static MAPLESU_NOCFI void maplesu_status_init")
        for forbidden in ("vm_map_ram(", "mutex_lock(", "store_sequence(", "status_control("):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, init)
        # Only the accessor prologue snapshot and the verified-layout install run here.
        self.assertIn("msu_status_layout_from_anchors", init)
        self.assertIn("maplesu_status_install", init)

    def test_normalization_writes_only_the_exact_sequence_under_the_mutex(self):
        text = HIDE.read_text(encoding="utf-8")
        normalize = definition(text, "static MAPLESU_NOCFI int maplesu_status_normalize")
        self.assertRegex(normalize, r"mutex_lock")
        self.assertRegex(normalize, r"mutex_unlock")
        self.assertIn("msu_status_stock_sequence(before.policyload)", normalize)
        self.assertNotRegex(normalize, r"->(policyload|deny_unknown|version|enforcing)\s*=")
        store = definition(text, "static MAPLESU_NOCFI void maplesu_status_store_sequence")
        self.assertNotRegex(store, r"->(policyload|deny_unknown|version|enforcing)\s*=")
        # No relative delta and no toggle-time page write anywhere.
        self.assertNotIn("fetch_add", text)
        self.assertNotIn("msu_status_delta", text)

    def test_one_shot_settle_never_masks_an_open_window_or_repeats(self):
        text = HIDE.read_text(encoding="utf-8")
        settle = definition(text, "static MAPLESU_NOCFI void maplesu_status_settle")
        self.assertIn("before.enforcing == 1", settle)
        self.assertIn("maplesu_status_settled", settle)
        self.assertRegex(settle, r"if \(before.sequence != target\)")
        # Settle is reachable only from an explicit status QUERY: it must never
        # run inside another control op (boot-SDK/policy gateway transport).
        control = definition(text, "static MAPLESU_NOCFI int maplesu_status_control")
        self.assertIn("if (packet.command == MSU_STATUS_QUERY) maplesu_status_settle();", control)

    def test_control_dispatch_runs_in_the_existing_process_context_listener(self):
        policy = POLICY.read_text(encoding="utf-8")
        control = definition(policy, "long maplesu_policy_control")
        self.assertIn("maplesu_status_matches(args)", control)
        self.assertIn("maplesu_status_control((uptr)args->regs[4])", control)
        # Gateway isolation: boot-SDK and policy-hook control are tail-dispatched
        # exactly as before the status view existed; no status-view work (settle)
        # may sit between a control request and its reply.
        self.assertIn("return msu_boot_sdk_control((uptr)args->regs[4]);", control)
        self.assertIn("return msu_policy_ioctl(", control)
        self.assertNotIn("maplesu_status_settle", control)
        pre = definition(policy, "int maplesu_policy_control_pre")
        self.assertIn("maplesu_status_matches(args)", pre)
        # The SU-gate prctl handler must not run the sleepable status path itself.
        l3 = L3C.read_text(encoding="utf-8")
        gate = definition(l3, "int maplesu_l3_pre")
        self.assertNotIn("maplesu_status_control", gate)

    def test_compiled_out_diagnostic_mode_exists(self):
        text = HIDE.read_text(encoding="utf-8")
        self.assertIn("MAPLESU_L3_STATUS_VIEW", text)
        self.assertIn("#else", text)
        # A diagnostic build identifies itself on dmesg so the installed asset
        # can be verified on device (and a build-cache mismatch is impossible to
        # mistake for a kernel regression).
        none_tail = text[text.index("#else"):]
        self.assertIn("SELinux status view disabled (diagnostic build", none_tail)
        self.assertIn("_printk", none_tail)
        builder = BUILDER.read_text(encoding="utf-8")
        self.assertIn('STATUS_VIEW_MODES = ("none", "oneshot")', builder)
        self.assertIn("--l3-status-view", builder)
        self.assertIn('"MAPLESU_L3_STATUS_VIEW": 1', builder)
        self.assertIn('"MAPLESU_L3_STATUS_VIEW": 0', builder)
        # Regression gate: no L3 artifact may ever name the withdrawn status hooks
        # again (the builder scans .rodata for these literals).
        self.assertIn('b"selinux_status_update_setenforce"', builder)
        self.assertIn('b"maplesu_status_read_pre"', builder)
        # The one-shot proof looks up the page accessor only; the removed hook
        # targets are not part of the status derivation any more. (The separate
        # embedded policy backend still names its own kprobe targets elsewhere.)
        view = builder[builder.index("def derive_l3_status_view"):]
        view = view[:view.index("\n\n\n")]
        self.assertIn('"selinux_kernel_status_page"', view)
        self.assertNotIn('selinux_status_update_setenforce', view)
        self.assertNotIn('sel_read_handle_status', view)

    def test_stock_counter_constants_match_the_detector_modes(self):
        abi = ABI.read_text(encoding="utf-8")
        self.assertRegex(abi, r"#define MSU_STATUS_STOCK_SEQUENCE 4u")
        self.assertRegex(abi, r"#define MSU_STATUS_LEGACY_SEQUENCE 0u")
        self.assertIn("return policyload ? MSU_STATUS_STOCK_SEQUENCE : MSU_STATUS_LEGACY_SEQUENCE;",
                      abi)


if __name__ == "__main__":
    unittest.main()
