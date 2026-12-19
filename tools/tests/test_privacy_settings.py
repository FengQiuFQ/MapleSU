"""Static contracts for local window privacy and sensitive clipboard copies."""
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JAVA = ROOT / "manager/src/main/java"


class PrivacySettingsTest(unittest.TestCase):
    def test_flags_exist_in_every_translation(self):
        locales = ("values", "values-ru", "values-zh-rCN")
        texts = {}
        for locale in locales:
            nodes = ET.parse(ROOT / f"manager/src/main/res/{locale}/window_privacy.xml").getroot().findall("string")
            texts[locale] = {node.get("name"): node.text for node in nodes}
            self.assertTrue(all(texts[locale].values()), locale)
        self.assertEqual(set(texts[locales[0]]), set(texts[locales[1]]))
        self.assertEqual(set(texts[locales[0]]), set(texts[locales[2]]))
        self.assertEqual(len(texts["values"]), 6)

    def test_privacy_is_applied_to_main_and_both_webui_windows(self):
        for name in ("MainActivity.kt", "webui/WebUIActivity.kt", "webui/ModuleWebUIActivity.kt"):
            source = (JAVA / "com/maplesu/core/ui" / name).read_text(encoding="utf-8")
            on_create = source[source.index("override fun onCreate"):]
            self.assertRegex(on_create[:900], r"super\.onCreate\(savedInstanceState\)\s+observeWindowPrivacy\(\)", name)
        source = (JAVA / "com/maplesu/core/ui/WindowPrivacy.kt").read_text(encoding="utf-8")
        for token in (
            "WindowManager.LayoutParams.FLAG_SECURE",
            "setHideOverlayWindows(",
            "setRecentsScreenshotEnabled(!screenGuard && !prefs.getBoolean(WindowPrivacy.RECENTS.key, false))",
            "registerOnSharedPreferenceChangeListener(listener)",
            "unregisterOnSharedPreferenceChangeListener(listener)",
        ):
            self.assertIn(token, source)
        manifest = ET.parse(ROOT / "manager/src/main/AndroidManifest.xml").getroot()
        permissions = {node.get("{http://schemas.android.com/apk/res/android}name") for node in manifest.findall("uses-permission")}
        self.assertIn("android.permission.HIDE_OVERLAY_WINDOWS", permissions)

    def test_secret_bearing_clipboard_copies_mark_sensitivity(self):
        helper = (JAVA / "com/maplesu/core/ui/util/SensitiveClipboard.kt").read_text(encoding="utf-8")
        self.assertIn("ClipDescription.EXTRA_IS_SENSITIVE, true", helper)
        callers = (
            "com/maplesu/core/ui/CrashReportDialog.kt",
            "com/maplesu/core/ui/util/WebAdminCli.kt",
            "com/maplesu/core/ui/screen/module/ModuleMaterial.kt",
            "com/maplesu/core/ui/screen/module/ModuleMiuix.kt",
            "dev/maplesu/manager/workmode/ui/WebUiSelfCheckViewModel.kt",
            "dev/maplesu/manager/workmode/ui/LiteHiddenViewModel.kt",
            "dev/maplesu/manager/jailbreak/JailbreakLogActions.kt",
        )
        for relative in callers:
            source = (JAVA / relative).read_text(encoding="utf-8")
            self.assertRegex(source, r"SensitiveClipboard\.clip\(", relative)
            self.assertNotRegex(source, r"ClipData\.newPlainText|(?:setPrimaryClip\([^\n]*newPlainText)", relative)


if __name__ == "__main__":
    unittest.main()
