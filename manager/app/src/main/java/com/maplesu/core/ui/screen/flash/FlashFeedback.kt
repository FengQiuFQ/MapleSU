package com.maplesu.core.ui.screen.flash

/** Keep the exported log intact when stderr already contains the terminal receipt. */
internal fun flashLogText(log: String, result: String): String {
    if (result.isBlank()) return log
    val receipt = result.trimEnd('\r', '\n')
    if (log.trimEnd('\r', '\n').let { it == receipt || it.endsWith("\n$receipt") }) return log
    return log + (if (log.isEmpty() || log.endsWith("\n")) "" else "\n") +
        result + (if (result.endsWith("\n")) "" else "\n")
}

/** The two process pumps publish one ordered stream and immutable UI snapshots. */
internal class FlashLogOutput(
    initialText: String,
    private val log: StringBuilder,
    private val publish: (String) -> Unit,
) {
    private var text = initialText
    private val streamedErrors = StringBuilder()

    fun stdout(line: String) = synchronized(log) { append(line) }

    fun stderr(line: String) = synchronized(log) {
        streamedErrors.append(line).append('\n')
        append(line)
    }

    fun receipt(result: String, alreadyStreamed: Boolean = false) = synchronized(log) {
        // A terminal summary can repeat stderr even when stdout followed it.
        // Match this operation's complete stderr, not arbitrary repeated lines.
        if (!alreadyStreamed && result.trimEnd('\r', '\n') != streamedErrors.toString().trimEnd('\r', '\n')) {
            text = flashLogText(text, result)
            val exported = flashLogText(log.toString(), result)
            log.append(exported.substring(log.length))
        }
        publish(text)
    }

    private fun append(line: String) {
        val part = "$line\n"
        text = if (part.startsWith("\u001b[H\u001b[J")) part.substring(6) else text + part
        log.append(line).append('\n')
        publish(text)
    }
}
