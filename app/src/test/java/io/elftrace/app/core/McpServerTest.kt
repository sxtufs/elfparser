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
    fun the_token_is_required_until_the_user_turns_it_off() {
        val context: Context = RuntimeEnvironment.getApplication()
        assertTrue(McpServer.tokenRequired(context))
        assertNotEquals("", McpServer.activeToken(context))

        McpServer.setTokenRequired(context, false)
        assertFalse(McpServer.tokenRequired(context))
        assertEquals("", McpServer.activeToken(context))
    }

    @Test
    fun lan_binding_is_off_until_the_user_enables_it() {
        val context: Context = RuntimeEnvironment.getApplication()
        assertFalse(McpServer.allowLan(context))
        assertEquals("127.0.0.1", McpServer.bindHost(context))

        McpServer.setAllowLan(context, true)
        assertTrue(McpServer.allowLan(context))
        assertEquals("0.0.0.0", McpServer.bindHost(context))
    }
}
