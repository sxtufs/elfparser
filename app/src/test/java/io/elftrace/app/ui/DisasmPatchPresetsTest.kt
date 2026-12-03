package io.elftrace.app.ui

import io.elftrace.app.ui.screens.isReturnInstruction
import io.elftrace.app.ui.screens.patchPresetsFor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisasmPatchPresetsTest {

    @Test
    fun `ret and its aliases are returns`() {
        assertTrue(isReturnInstruction("ret", ""))
        assertTrue(isReturnInstruction("retq", ""))
        assertTrue(isReturnInstruction("bx", "lr"))
        assertTrue(isReturnInstruction("pop", "{r4, pc}"))
        assertTrue(isReturnInstruction("mov", "pc, lr"))
    }

    @Test
    fun `calls and plain instructions are not returns`() {
        assertFalse(isReturnInstruction("bl", "#0x458410"))
        assertFalse(isReturnInstruction("blx", "r3"))
        assertFalse(isReturnInstruction("mov", "w0, #0x1"))
        assertFalse(isReturnInstruction("bx", "r3"))
    }

    @Test
    fun `return sites offer the value presets, everything else only NOP`() {
        assertEquals(listOf(2, 3, 4, 1), patchPresetsFor(true).map { it.first })
        assertEquals(listOf(1), patchPresetsFor(false).map { it.first })
    }
}
