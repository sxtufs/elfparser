package io.elftrace.app.ui.components

/**
 * The emulator's stop reason as one short sentence. The engine reports machine
 * names (`unmapped_access`, `error: READ_UNMAPPED`); the panel should read like
 * a result, not a log line.
 */
internal fun prettyStopReason(reason: String): String {
    val name = reason.removePrefix("error: ")
    return when (name) {
        "returned" -> "Returned normally"
        "unmapped_access" -> "Stopped on unmapped memory"
        "instruction_limit" -> "Stopped at the instruction limit"
        "bad_branch" -> "Stopped on an unknown branch"
        "aborted" -> "The program would have terminated here"
        "jni_unsupported" -> "Stopped on a JNI call the host cannot make"
        "timeout" -> "Stopped at the time limit"
        "READ_UNMAPPED" -> "Stopped reading unmapped memory"
        "WRITE_UNMAPPED" -> "Stopped writing unmapped memory"
        "INSN_INVALID" -> "Stopped on an instruction the CPU rejects"
        "EXCEPTION" -> "Stopped on a CPU exception"
        else -> name.lowercase().replace('_', ' ')
    }
}

/**
 * One engine note as the panel shows it: no leading glyph, and only the first
 * sentence, because the rest repeats what the rows above already said.
 */
internal fun terseNote(note: String): String {
    val flat = note.replace(Regex("\\s+"), " ").trim()
    val first = flat.substringBefore(". ").trim().trimEnd('.')
    return if (first.isEmpty()) flat else "$first."
}
