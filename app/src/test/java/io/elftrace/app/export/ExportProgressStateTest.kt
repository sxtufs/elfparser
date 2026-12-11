package io.elftrace.app.export

import io.elftrace.app.viewmodel.ELFTraceViewModel
import org.junit.Assert.assertEquals
import org.junit.Test

class ExportProgressStateTest {

    @Test
    fun `fraction stays at zero until the function total is known`() {
        assertEquals(0f, ELFTraceViewModel.ExportProgressState("c", 12, 0, "").fraction, 0f)
    }

    @Test
    fun `fraction tracks the completed functions`() {
        assertEquals(
            0.25f,
            ELFTraceViewModel.ExportProgressState("c", 25, 100, "sub_4010").fraction,
            0.0001f
        )
    }

    @Test
    fun `fraction never passes one`() {
        assertEquals(1f, ELFTraceViewModel.ExportProgressState("asm", 120, 100, "").fraction, 0f)
    }
}
