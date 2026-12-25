package com.maplesu.core.ui.component

import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.res.stringResource
import com.maplesu.core.R
import com.maplesu.core.ui.util.OperationErrorText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

internal data class OperationError(val id: Long, val operation: String, val detail: String)

/** Real operation failures remain queued until acknowledged, including across Activity recreation. */
object OperationErrors {
    private val sequence = AtomicLong()
    private val queue = MutableStateFlow<List<OperationError>>(emptyList())
    internal val pending = queue.asStateFlow()

    fun beginOperation(): Long = sequence.incrementAndGet()

    fun report(operation: String, detail: String, operationId: Long? = null) {
        val error = OperationError(operationId ?: sequence.incrementAndGet(), operation, detail)
        queue.update { errors ->
            if (errors.any { it.id == error.id || operationId == null && it.operation == operation && it.detail == detail }) errors
            else errors + error
        }
    }

    internal fun dismiss(error: OperationError) {
        queue.update { errors -> if (errors.firstOrNull()?.id == error.id) errors.drop(1) else errors }
    }
}

@Composable
internal fun OperationErrorHost(error: OperationError?) {
    if (error == null) return
    key(error.id) {
        T3NoticeDialog(
            title = stringResource(R.string.operation_error_title),
            content = stringResource(R.string.operation_error_content, error.operation, OperationErrorText.localize(error.detail)),
            onDismiss = { OperationErrors.dismiss(error) },
        )
    }
}
