package io.elftrace.app.ui.components

import org.junit.Assert.assertEquals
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
}
