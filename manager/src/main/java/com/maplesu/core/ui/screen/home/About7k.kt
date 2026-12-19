package com.maplesu.core.ui.screen.home

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withLink
import com.maplesu.core.R
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.ui.WorkModeStrings

// Presentation and shared announcement mechanism from 7kimisu (GPL-3.0-or-later).
// MapleSU branding and accurate development capability description.
internal const val ANNOUNCEMENT_TITLE = "JellySU"

internal val ANNOUNCEMENT_TEXT = """
### JellySU

Android Root 管理器。
保留 Material 与 Miuix 两套界面，支持主题、壁纸和个性化设置。
""".trimIndent()

internal const val STATUS_CARD_TEXT = "JellySU"

/** 隐藏模式下不显示工作模式信息。 */
@StringRes
internal fun aboutOverview(showModes: Boolean): Int =
    if (showModes) R.string.about_maple_overview else R.string.about_maple_overview_plain

/** Ultra 的三个要点：与模式介绍小窗同一口径，顺序就是重点顺序。 */
internal val ABOUT_ULTRA_POINTS = listOf(
    R.string.about_maple_ultra_point_kernel,
    R.string.about_maple_ultra_point_selinux,
    R.string.about_maple_ultra_point_side_channel,
)

/** 与模式介绍小窗同款标题，例如 `MapleSU_Ultra · 极致无痕模式`。 */
@Composable
internal fun aboutModeHeading(mode: WorkMode): String = stringResource(
    R.string.work_mode_intro_title,
    stringResource(WorkModeStrings.modeNameRes(mode)),
    stringResource(WorkModeStrings.modeTaglineRes(mode)),
)

internal const val ABOUT_TELEGRAM_URL = "https://t.me/KernelMapleSU"



internal fun aboutCreditLink(url: String, linkColor: Color): LinkAnnotation.Url =
    LinkAnnotation.Url(url, TextLinkStyles(SpanStyle(color = linkColor, textDecoration = TextDecoration.Underline)))

internal fun aboutCommunityText(label: String, linkColor: Color): AnnotatedString = buildAnnotatedString {
    append(label)
    append('\n')
    withLink(aboutCreditLink(ABOUT_TELEGRAM_URL, linkColor)) { append("Telegram · @KernelMapleSU") }
}

/** 特别致谢里有主页的成员，链接与 README、CREDITS 一致；名字不随语言翻译。 */
internal val SPECIAL_THANKS_LINKS = listOf(
    "有希" to "https://github.com/matsuzaka-yuki",
    "佐佐鱼" to "https://github.com/Yutou04-sa",
    "知秋" to "https://github.com/947409161",
)

/** Only the contributor names are interactive; translated surroundings keep their normal style. */
internal fun specialThanksText(text: String, linkColor: Color): AnnotatedString = buildAnnotatedString {
    val names = SPECIAL_THANKS_LINKS
        .mapNotNull { (name, url) -> text.indexOf(name).takeIf { it >= 0 }?.let { start -> Triple(start, name, url) } }
        .sortedBy { it.first }
    var end = 0
    for ((start, name, url) in names) {
        if (start < end) continue
        append(text.substring(end, start))
        withLink(aboutCreditLink(url, linkColor)) { append(name) }
        end = start + name.length
    }
    append(text.substring(end))
}
