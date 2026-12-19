"""Static checks for the display-only JellySU name and MapleSU compatibility."""
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIN = ROOT / "manager/src/main"


class DisplayBrandingTest(unittest.TestCase):
    def test_documentation_artwork(self):
        renderer = (ROOT / "tools/brand/render_brand_banners.py").read_text(encoding="utf-8")
        self.assertIn('place_word("JellySU",', renderer)
        self.assertIn("@KernelMapleSU", renderer)
        wall = ET.parse(ROOT / "docs/assets/advisors/wall.svg")
        self.assertTrue(wall.findtext("{http://www.w3.org/2000/svg}title").startswith("JellySU "))

    def test_app_label_keeps_resource_key(self):
        tree = ET.parse(MAIN / "res/values/maplesu_strings.xml")
        label = tree.find("string[@name='app_name']")
        self.assertIsNotNone(label)
        self.assertEqual(label.text, "JellySU")

    def test_resource_text_has_no_old_display_brand(self):
        # URLs, handles and technical tokens intentionally keep their old identity.
        external = re.compile(r"https?://[^\s<>]+|@(?:KernelMapleSU|MapleSU_Debug_Bot)")
        for path in (MAIN / "res").rglob("*.xml"):
            tree = ET.parse(path)
            for node in tree.iter("string"):
                text = external.sub("", "".join(node.itertext()))
                with self.subTest(file=str(path.relative_to(ROOT)), key=node.get("name")):
                    self.assertNotRegex(text, r"(?<![\w/])MapleSU(?![\w/])")

    def test_authorization_wire_markers_are_unchanged(self):
        base = MAIN / "java/dev/maplesu/manager/runtime/authorization"
        for filename, marker in (
            ("RootAuthorityLocator.java", "MapleSU authorization locator v1"),
            ("RootAuthorizationMigration.java", "MapleSU authorization owner v1"),
        ):
            self.assertIn(marker, (base / filename).read_text(encoding="utf-8"))

    def test_liteweb_preserves_compatibility_function(self):
        web = MAIN / "assets/liteweb"
        self.assertIn("JellySU", (web / "index.html").read_text(encoding="utf-8"))
        self.assertIn("function MapleSUInput(", (web / "a/compat-input.js").read_text(encoding="utf-8"))
        self.assertIn("then(MapleSUInput)", (web / "a/app.js").read_text(encoding="utf-8"))

    def test_gradle_display_name_and_module_ids(self):
        settings = (ROOT / "settings.gradle.kts").read_text(encoding="utf-8")
        self.assertIn('rootProject.name = "JellySU"', settings)
        self.assertIn('include(":maplesu-client", ":maplesu-consumer")', settings)


if __name__ == "__main__":
    unittest.main()
