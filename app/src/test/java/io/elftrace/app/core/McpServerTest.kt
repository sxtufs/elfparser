package io.elftrace.app.core

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

@RunWith(RobolectricTestRunner::class)
class McpServerTest {
    @Test
    fun the_token_is_off_by_default_until_the_user_enables_it() {
        val context: Context = RuntimeEnvironment.getApplication()
        assertFalse(McpServer.tokenRequired(context))
        assertEquals("", McpServer.activeToken(context))

        McpServer.setTokenRequired(context, true)
        assertTrue(McpServer.tokenRequired(context))
        assertNotEquals("", McpServer.activeToken(context))
    }

    @Test
    fun server_binds_all_interfaces_by_default() {
        val context: Context = RuntimeEnvironment.getApplication()
        assertEquals("0.0.0.0", McpServer.bindHost(context))
    }
}
