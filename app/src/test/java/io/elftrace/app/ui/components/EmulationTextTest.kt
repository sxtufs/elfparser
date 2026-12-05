package io.elftrace.app.ui.components

import io.elftrace.app.ui.screens.plural
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EmulationTextTest {
    @Test
    fun knownStopReasonsBecomeSentences() {
        assertEquals("Returned normally", prettyStopReason("returned"))
        assertEquals("Stopped on unmapped memory", prettyStopReason("unmapped_access"))
        assertEquals("Stopped at the instruction limit", prettyStopReason("instruction_limit"))
        assertEquals("Stopped on an unknown branch", prettyStopReason("bad_branch"))
        assertEquals("The program would have terminated here", prettyStopReason("aborted"))
        assertEquals(
            "Stopped on a JNI call the host cannot make",
            prettyStopReason("jni_unsupported")
        )
        assertEquals("Stopped at the time limit", prettyStopReason("timeout"))
    }

    @Test
    fun engineErrorPrefixesAndCapsReadCleanly() {
        assertEquals("Stopped reading unmapped memory", prettyStopReason("error: READ_UNMAPPED"))
        assertEquals("Stopped writing unmapped memory", prettyStopReason("error: WRITE_UNMAPPED"))
        assertEquals(
            "Stopped on an instruction the CPU rejects",
            prettyStopReason("error: INSN_INVALID")
        )
        assertEquals("Stopped on a CPU exception", prettyStopReason("EXCEPTION"))
    }

    @Test
    fun anUnknownReasonIsStillReadable() {
        assertEquals("some new reason", prettyStopReason("SOME_NEW_REASON"))
        assertEquals("plain text", prettyStopReason("plain text"))
    }

    @Test
    fun onlyFaultsReadAsFaults() {
        assertTrue(isFaultStop("error: READ_UNMAPPED"))
        assertTrue(isFaultStop("error: WRITE_UNMAPPED"))
        assertTrue(isFaultStop("error: INSN_INVALID"))
        assertTrue(isFaultStop("EXCEPTION"))
        assertTrue(isFaultStop("unmapped_access"))
        assertTrue(isFaultStop("bad_branch"))
        assertFalse(isFaultStop("returned"))
        assertFalse(isFaultStop("instruction_limit"))
        assertFalse(isFaultStop("timeout"))
        assertFalse(isFaultStop("aborted"))
        assertFalse(isFaultStop("jni_unsupported"))
    }

    @Test
    fun theStopLineCarriesTheFaultAddress() {
        assertEquals(
            "Stopped reading unmapped memory at 0x28",
            stopLine("error: READ_UNMAPPED", 0x28)
        )
        assertEquals("Stopped on unmapped memory at 0x0", stopLine("unmapped_access", 0))
        assertEquals(
            "a clean finish has no fault to place",
            "Returned normally",
            stopLine("returned", 0x28)
        )
        assertEquals("Stopped reading unmapped memory", stopLine("error: READ_UNMAPPED", null))
    }

    @Test
    fun aNoteKeepsOnlyItsFirstSentence() {
        assertEquals(
            "The read at 0x28 is a null pointer: no arguments were given, so this/self (x0) is 0, 0x28 past it.",
            terseNote(
                "The read at 0x28 is a null pointer: no arguments were given, so this/self (x0) is 0, " +
                    "0x28 past it. C++ methods need the object as the first argument and a free function " +
                    "that takes a struct or buffer needs one too; a pointer from a live process is the " +
                    "only way past this"
            )
        )
        assertEquals(
            "construct_this: no argument-less C++ constructor in the symbol table for 0x20960c, so this/self stays null.",
            terseNote(
                "construct_this: no argument-less C++ constructor in the symbol table for 0x20960c, " +
                    "so this/self stays null"
            )
        )
        assertEquals("Single sentence.", terseNote("  Single   sentence  "))
    }

    @Test
    fun aNoteThatRepeatsARowIsNotShownAgain() {
        val refusal = "JNI function slot 29 is not available in the emulator: it needs a real class, " +
            "method or object from a live JVM"
        assertEquals(emptyList<String>(), novelNotes(listOf(refusal), listOf(refusal)))
    }

    @Test
    fun repeatedNotesKeepOnlyTheirFirstLine() {
        assertEquals(
            listOf("First note.", "Second note."),
            novelNotes(listOf("First note.", "First note.  ", "Second note."))
        )
    }

    @Test
    fun matchCountsUseTheRightPlural() {
        assertEquals("1 MATCH", plural(1, "match", "matches").uppercase())
        assertEquals("2 MATCHES", plural(2, "match", "matches").uppercase())
        assertEquals("0 MATCHES", plural(0, "match", "matches").uppercase())
        assertEquals("1 plugin", plural(1, "plugin"))
        assertEquals("3 plugins", plural(3, "plugin"))
    }
}
