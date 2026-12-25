package com.maplesu.core.ui.component

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.UiMode

/** Shared full-width actions for installation, patching and their dialogs. */
@Composable
internal fun InstallActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    primary: Boolean = false,
    busy: Boolean = false,
) {
    val width = modifier.fillMaxWidth().heightIn(min = 48.dp)
    when (LocalUiMode.current) {
        UiMode.Material -> androidx.compose.material3.Button(
            modifier = width,
            shape = RoundedCornerShape(12.dp),
            colors = if (primary) androidx.compose.material3.ButtonDefaults.buttonColors()
                else androidx.compose.material3.ButtonDefaults.filledTonalButtonColors(),
            enabled = enabled && !busy,
            onClick = onClick,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                if (busy) androidx.compose.material3.CircularWavyProgressIndicator(Modifier.size(20.dp))
                androidx.compose.material3.Text(text)
            }
        }
        UiMode.Miuix -> top.yukonga.miuix.kmp.basic.Button(
            modifier = width,
            cornerRadius = 12.dp,
            colors = top.yukonga.miuix.kmp.basic.ButtonDefaults.buttonColors(color =
                if (primary) top.yukonga.miuix.kmp.theme.MiuixTheme.colorScheme.primary
                else top.yukonga.miuix.kmp.theme.MiuixTheme.colorScheme.secondaryContainer),
            enabled = enabled && !busy,
            onClick = onClick,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                if (busy) top.yukonga.miuix.kmp.basic.InfiniteProgressIndicator(Modifier.size(20.dp))
                top.yukonga.miuix.kmp.basic.Text(text, color =
                    if (primary) top.yukonga.miuix.kmp.theme.MiuixTheme.colorScheme.onPrimary
                    else top.yukonga.miuix.kmp.theme.MiuixTheme.colorScheme.onSurface)
            }
        }
    }
}
