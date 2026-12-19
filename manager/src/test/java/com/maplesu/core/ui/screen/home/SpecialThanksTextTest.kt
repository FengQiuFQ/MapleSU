package com.maplesu.core.ui.screen.home

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.style.TextDecoration
import org.junit.Assert.*
import org.junit.Test
import java.io.File

class SpecialThanksTextTest {
    private fun resource(locale: String, file: String, name: String): String =
        Regex("<string name=\"$name\">(.*?)</string>").find(
            File("src/main/res/$locale/$file.xml").readText())!!.groupValues[1]

    private val jailbreakLinks = mapOf("佐佐鱼" to "https://github.com/Yutou04-sa")

    private fun checkNameLinks(text: String, expected: Map<String, String>) {
        val annotated = specialThanksText(text, Color.Red)
        assertEquals(text, annotated.text)
        val links = annotated.getLinkAnnotations(0, annotated.length)
        assertEquals(expected, links.associate { annotated.text.substring(it.start, it.end) to (it.item as LinkAnnotation.Url).url })
        for (link in links) {
            assertEquals(Color.Red, link.item.styles?.style?.color)
            assertEquals(TextDecoration.Underline, link.item.styles?.style?.textDecoration)
        }
        assertTrue("Surrounding text must keep its ordinary style", annotated.spanStyles.isEmpty())
    }

    @Test fun jailbreakUsesTheExactRequestedSentenceAndOnlyLinksTheName() {
        val text = resource("values-zh-rCN", "maplesu_93260", "maplesu_jailbreak_98260_credit")
        assertEquals("特别致谢佐佐鱼对橘子7提权作出的贡献", text)
        checkNameLinks(text, jailbreakLinks)
    }

    @Test fun englishResourceLinksTheSameName() {
        checkNameLinks(resource("values", "maplesu_93260", "maplesu_jailbreak_98260_credit"), jailbreakLinks)
    }

    @Test fun contributorLinkReusesTheProjectCreditStyle() {
        val project = aboutCreditLink("https://example.com", Color.Red)
        val contributor = specialThanksText("佐佐鱼", Color.Red).getLinkAnnotations(0, 3).single().item as LinkAnnotation.Url
        assertEquals(project.styles, contributor.styles)
    }

    @Test fun jailbreakThanksReusesTheThemeTypography() {
        val thanks = File("src/main/java/dev/maplesu/manager/jailbreak/JailbreakSpecialThanks.kt").readText()
        assertTrue(thanks.contains("style = MaterialTheme.typography.bodyMedium"))
        assertTrue(thanks.contains("fontSize = 14.sp"))
        assertFalse(thanks.contains("BasicText"))
        assertFalse(thanks.contains("fontFamily ="))
        assertFalse(thanks.contains("fontWeight ="))
        assertTrue(thanks.contains("MaterialTheme.colorScheme.primary"))
        assertTrue(thanks.contains("MiuixTheme.colorScheme.primary"))
    }
}
