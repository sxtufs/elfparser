package io.elftrace.app.ui

import com.google.gson.Gson
import io.elftrace.app.core.models.HermesStringXref
import io.elftrace.app.ui.screens.stringCountLabel
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The string-xref wire is snake_case on the native side and typed on this side,
 * so a renamed field would silently blank the sheet instead of failing loudly.
 */
class HermesStringXrefTest {

    @Test
    fun xref_json_decodes_every_field() {
        val json = """
            [
              {"function_id":42,"name":"renderList",
               "offset":312,"function_offset":1024,"opcode":"LoadConstString"},
              {"function_id":7,"name":"func_7",
               "offset":8,"function_offset":256,"opcode":"GetByIdShort"}
            ]
        """.trimIndent()

        val xrefs = Gson().fromJson(json, Array<HermesStringXref>::class.java).toList()

        assertEquals(2, xrefs.size)
        assertEquals(42, xrefs[0].functionId)
        assertEquals("renderList", xrefs[0].name)
        assertEquals(312L, xrefs[0].offset)
        assertEquals(1024L, xrefs[0].functionOffset)
        assertEquals("LoadConstString", xrefs[0].opcode)
        // The jump needs the function's own offset, which is not the xref site.
        assertEquals(256L, xrefs[1].functionOffset)
        assertEquals(8L, xrefs[1].offset)
    }

    @Test
    fun an_empty_list_and_a_missing_field_still_decode() {
        assertEquals(0, Gson().fromJson("[]", Array<HermesStringXref>::class.java).size)

        val partial = Gson().fromJson(
            """[{"function_id":3,"opcode":"LoadConstString"}]""",
            Array<HermesStringXref>::class.java
        ).single()
        assertEquals(3, partial.functionId)
        assertEquals("", partial.name)
        assertEquals(0L, partial.offset)
        assertEquals(0L, partial.functionOffset)
    }

    @Test
    fun the_string_count_line_only_names_the_cut_when_there_is_one() {
        assertEquals("0 strings", stringCountLabel(0, 0))
        assertEquals("1 string", stringCountLabel(1, 1))
        assertEquals("500 of 4812 strings", stringCountLabel(500, 4812))
    }
}
