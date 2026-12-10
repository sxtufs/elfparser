package io.elftrace.app.ui

import io.elftrace.app.ui.screens.flowchartJumpTarget
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FlowchartJumpTargetTest {

    @Test
    fun `a call with a literal target jumps to it`() {
        assertEquals(0x4010L, flowchartJumpTarget("bl", "#0x4010"))
        assertEquals(0x4010L, flowchartJumpTarget("bl", "0x4010"))
        assertEquals(0x1234L, flowchartJumpTarget("callq", "0x1234"))
    }

    @Test
    fun `a recovered sub name is an address`() {
        assertEquals(0x1a2b0L, flowchartJumpTarget("bl", "sub_1A2B0"))
        assertEquals(0x85b20L, flowchartJumpTarget("b", "sub_85b20"))
    }

    @Test
    fun `an indirect call has nowhere to go`() {
        assertNull(flowchartJumpTarget("blx", "x8"))
        assertNull(flowchartJumpTarget("blr", "x9"))
    }

    @Test
    fun `ordinary instructions are not jumps`() {
        assertNull(flowchartJumpTarget("mov", "w0, #0"))
        assertNull(flowchartJumpTarget("ret", ""))
        // A branch to a local block is a block edge, already chipped in the card.
        assertNull(flowchartJumpTarget("b", "0x4008"))
        assertNull(flowchartJumpTarget("cbz", "x0, 0x4020"))
    }
}
