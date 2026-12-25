package com.maplesu.core.ui.screen.flash

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.maplesu.core.R
import com.maplesu.core.ui.component.InstallActionButton
import com.maplesu.core.ui.LocalUiMode
import com.maplesu.core.ui.UiMode
import com.maplesu.core.ui.util.OperationErrorText

@Composable
internal fun FlashLogSection(state: FlashUiState, expanded: Boolean, onToggle: () -> Unit) {
    if (!state.showLog) return
    val label = stringResource(if (expanded) R.string.flash_log_collapse else R.string.flash_log_expand)
    InstallActionButton(label, onToggle, Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
    when (LocalUiMode.current) {
        UiMode.Material -> {
            if (expanded) androidx.compose.material3.Text(
                text = OperationErrorText.localize(state.text), modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace,
            )
        }
        UiMode.Miuix -> {
            if (expanded) top.yukonga.miuix.kmp.basic.Text(
                text = OperationErrorText.localize(state.text), modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                fontSize = 12.sp, fontFamily = FontFamily.Monospace,
            )
        }
    }
}
