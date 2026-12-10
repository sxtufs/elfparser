package io.elftrace.app.ui

import io.elftrace.app.ui.screens.CfgMetrics
import io.elftrace.app.ui.screens.flowchartJumpTarget
import io.elftrace.app.ui.screens.layoutCfgGraph
import io.elftrace.app.ui.screens.parseCfgText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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

    private val cardMetrics = CfgMetrics(
        nodeWidthPx = 250f,
        hGapPx = 44f,
        vGapPx = 64f,
        minLayerGapPx = 48f,
        headerPx = 30f,
        insnRowPx = 26f,
        insnGapPx = 2f,
        insnPadPx = 6f,
        footerPx = 28f
    )

    @Test
    fun `a tall block reserves the height its card draws`() {
        // Twelve rows is the case where the old 16dp-per-row guess came 150dp
        // short of the 26dp rows the card draws, so Block 0 overlapped Block 1.
        val graph = parseCfgText(tallBranchingFunction())
        val layout = layoutCfgGraph(graph, cardMetrics)

        val top = layout.getValue(0)
        val drawnHeader = 30f
        val drawnPadding = 6f * 2f
        val drawnRows = 12 * 26f
        val drawnSpacing = 11 * 2f
        val drawnFooter = 28f
        assertEquals(
            drawnHeader + drawnPadding + drawnRows + drawnSpacing + drawnFooter,
            top.height,
            0.01f
        )
    }

    @Test
    fun `consecutive layers keep at least 48dp between them`() {
        val graph = parseCfgText(tallBranchingFunction())
        val layout = layoutCfgGraph(graph, cardMetrics)

        val top = layout.getValue(0)
        val left = layout.getValue(1)
        val right = layout.getValue(2)

        assertTrue(
            "block 0 ends at ${top.y + top.height}, layer 1 starts at ${left.y}",
            top.y + top.height + 48f <= left.y
        )
        assertEquals(left.y, right.y, 0.01f)
        assertTrue(
            "side-by-side blocks must not overlap",
            left.x + left.width <= right.x
        )
    }

    private fun tallBranchingFunction(): String = buildString {
        appendLine("Block 0 (0x1000-0x102c)")
        repeat(11) { appendLine("  0x%04x: nop".format(0x1000 + it * 4)) }
        appendLine("  0x102c: b.eq #0x1040")
        appendLine("[TRUE] branch -> Block 1")
        appendLine("[FALSE] fallthrough to Block 2")
        appendLine()
        appendLine("Block 1 (0x1040-0x1048)")
        appendLine("  0x1040: mov w0, #1")
        appendLine("  0x1044: ret")
        appendLine("[EXIT / RETURN]")
        appendLine()
        appendLine("Block 2 (0x1048-0x1050)")
        appendLine("  0x1048: mov w0, #2")
        appendLine("  0x104c: ret")
        appendLine("[EXIT / RETURN]")
    }
}
