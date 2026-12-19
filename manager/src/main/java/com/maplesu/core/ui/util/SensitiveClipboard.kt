package com.maplesu.core.ui.util

import android.content.ClipData
import android.content.ClipDescription
import android.os.PersistableBundle

/** Marks recoverable secrets, logs and deep links so recent Android releases hide and expire them. */
internal object SensitiveClipboard {
    fun clip(label: String, text: String): ClipData =
        ClipData.newPlainText(label, text).also { clip ->
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
}
