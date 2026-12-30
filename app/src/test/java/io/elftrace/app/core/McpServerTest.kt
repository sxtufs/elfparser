package io.elftrace.app.core

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class McpServerTest {
    @Test
    fun the_token_is_generated_once_and_persisted() {
        val context: Context = RuntimeEnvironment.getApplication()
        val token = McpServer.token(context)
        assertTrue(token.matches(Regex("[0-9a-f]{48}")))
        assertEquals(token, McpServer.token(context))
    }

    @Test
    fun server_binds_all_interfaces_by_default() {
        val context: Context = RuntimeEnvironment.getApplication()
        assertEquals("0.0.0.0", McpServer.bindHost(context))
    }
}
