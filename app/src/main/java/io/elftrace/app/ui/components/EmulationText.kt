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
        "stuck_loop" -> "Stopped in a loop that made no progress"
        "READ_UNMAPPED" -> "Stopped reading unmapped memory"
        "WRITE_UNMAPPED" -> "Stopped writing unmapped memory"
        "INSN_INVALID" -> "Stopped on an instruction the CPU rejects"
        "EXCEPTION" -> "Stopped on a CPU exception"
        else -> name.lowercase().replace('_', ' ')
    }
}

/**
 * The stop line the result panel prints: the stop reason, plus where a faulting
 * run touched memory. The engine reports that address separately from the
 * reason, and the warning that used to repeat it is gone.
 */
internal fun stopLine(reason: String, faultAddress: Long?, faultPc: Long? = null): String {
    val text = prettyStopReason(reason)
    if (reason == "instruction_limit") {
        return if (faultPc != null && faultPc != 0L) {
            "$text at 0x${\"%08X\".format(faultPc)}"
        } else {
            text
        }
    }
    if (faultAddress == null || !isFaultStop(reason)) return text
    return if (faultPc != null && faultPc != 0L) {
        "$text at 0x${"%08X".format(faultPc)}"
    } else {
        "0x${faultAddress.toString(16).uppercase()}".let { at -> "$text at $at" }
    }
}

/**
 * True when the engine's stop reason is a fault rather than a clean finish.
 * The panel tints these so "Stopped reading unmapped memory" cannot be mistaken
 * for "Returned normally" at a glance.
 */
internal fun isFaultStop(reason: String): Boolean {
    val raw = reason.trim()
    if (raw.startsWith("error:", ignoreCase = true)) return true
    return raw.removePrefix("error: ").trim().uppercase() in FAULT_STOP_REASONS
}

private val FAULT_STOP_REASONS = setOf(
    "UNMAPPED_ACCESS",
    "READ_UNMAPPED",
    "WRITE_UNMAPPED",
    "BAD_BRANCH",
    "INSN_INVALID",
    "EXCEPTION"
)

/**
 * One engine note as the panel shows it: no leading glyph, and only the first
 * sentence, because the rest repeats what the rows above already said.
 */
internal fun terseNote(note: String): String {
    val flat = note.replace(Regex("\\s+"), " ").trim()
    val first = flat.substringBefore(". ").trim().trimEnd('.')
    return if (first.isEmpty()) flat else "$first."
}

/**
 * The notes still worth a line: the engine repeats a result row verbatim (its
 * JNI refusal, a stop note) and repeats its own sentences, so a note whose
 * first sentence is already on screen — or already in the list — is dropped.
 *
 * A "not modeled" line is also dropped when [calledSymbols] already shows that
 * call in the trace: the row above says the same thing with the return value
 * next to it.
 */
internal fun novelNotes(
    notes: List<String>,
    alreadyShown: List<String> = emptyList(),
    calledSymbols: Set<String> = emptySet()
): List<String> {
    val shown = alreadyShown.map { flatText(it) }.toMutableList()
    val kept = mutableListOf<String>()
    for (note in notes) {
        val terse = terseNote(note)
        val seen = flatText(terse)
        if (seen.isEmpty() || shown.any { it == seen }) continue
        if (calledSymbols.any { symbol -> seen == "$symbol: not modeled; returns 0" }) continue
        shown += seen
        kept += terse
    }
    return kept
}

/**
 * Splits a note into its leading symbol and the rest, so the panel can set the
 * symbol in the primary colour: `signal:` + `not modeled; returns 0.`
 * Anything that does not start with a bare symbol comes back as `"" to note`:
 * a prose opening must not emphasise its first word, so prose starters are
 * refused before the symbol-shape check.
 */
internal fun noteSubject(note: String): Pair<String, String> {
    val flat = note.replace(Regex("\\s+"), " ").trim()
    val token = flat.substringBefore(' ')
    if (token.isEmpty() || token.length > 40) return "" to flat
    if (token.lowercase() in SENTENCE_STARTERS) return "" to flat
    if (!(token[0].isLowerCase() || token[0] == '_')) return "" to flat
    if (!token.all { it.isLetterOrDigit() || it in "_.:$" }) return "" to flat
    return token to flat.removePrefix(token).trim()
}

// Words the engine's prose notes start with. None of these can be the subject
// of a note the panel cares about: a note that leads with a symbol names the
// symbol, one that leads with prose starts with one of these.
private val SENTENCE_STARTERS = setOf(
    "the", "a", "an", "this", "these", "it", "its", "there",
    "no", "not", "on", "in", "and", "but", "so",
    "stopped", "returned", "guest", "process", "running"
)

/**
 * Collapses repeated "no assumed value" field lookups into one line naming the
 * fields, so a run that probes eight static fields does not spend eight rows
 * saying the same thing. Other notes keep their order around the group.
 */
internal fun condenseNotes(notes: List<String>): List<String> {
    val out = mutableListOf<String>()
    val unassumed = mutableListOf<String>()
    fun flush() {
        if (unassumed.isEmpty()) return
        val shown = unassumed.take(4).joinToString(", ")
        val extra = if (unassumed.size > 4) " +${unassumed.size - 4} more" else ""
        val lead = if (unassumed.size == 1) "1 static field has" else "${unassumed.size} static fields have"
        out += "$lead no assumed value: $shown$extra."
        unassumed.clear()
    }
    for (note in notes) {
        val match = UNASSUMED_FIELD.matchEntire(flatText(note))
        if (match != null) {
            unassumed += shortFieldName(match.groupValues[1])
        } else {
            flush()
            out += note
        }
    }
    flush()
    return out
}

private val UNASSUMED_FIELD =
    Regex("^GetStaticObjectField (\\S+) -> null \\(no assumed value for this field\\)$")

private fun shortFieldName(member: String): String {
    val stripped = when {
        member.endsWith(";") -> {
            val at = member.lastIndexOf('L')
            if (at > 0) member.substring(0, at) else member.dropLast(1)
        }
        member.contains('[') -> member.substring(0, member.lastIndexOf('['))
        member.isNotEmpty() -> member.dropLast(1)
        else -> member
    }
    val cut = stripped.lastIndexOf('/')
    return if (cut >= 0) stripped.substring(cut + 1) else stripped
}

private fun flatText(text: String): String = text.replace(Regex("\\s+"), " ").trim().trimEnd('.')

