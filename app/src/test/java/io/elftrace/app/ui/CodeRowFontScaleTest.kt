package io.elftrace.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.ui.components.CODE_FONT_SCALE_CAP
import io.elftrace.app.ui.components.ClampedCodeFontScale
import io.elftrace.app.ui.screens.HermesCodeActionRow
import io.elftrace.app.ui.screens.HermesHexRowView
import io.elftrace.app.ui.screens.HexColumnHeader
import io.elftrace.app.ui.screens.HEX_ADDRESS_WEIGHT
import io.elftrace.app.ui.screens.HEX_ASCII_WEIGHT
import io.elftrace.app.ui.screens.HEX_BYTES_PER_ROW
import io.elftrace.app.ui.screens.HEX_BYTES_WEIGHT
import io.elftrace.app.ui.screens.hexRows
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The Code tab at an enlarged system font: the three document actions must stay
 * on one row without losing their labels, and the monospace lists must not scale
 * past the width their fixed columns were measured for.
 *
 * `NATIVE` graphics are required, not cosmetic: under Robolectric's legacy
 * canvas every glyph measures 1 px, so no label would ever overflow and the row
 * assertions would pass on the old wrapping layout too.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h800dp-xhdpi")
class CodeRowFontScaleTest {

    @get:Rule
    val compose = createComposeRule()

    private val labels = listOf("Edit HASM", "Patch string", "Export")

    @Test
    fun code_actions_stay_on_one_row_when_the_system_font_grows() {
        var fontScale by mutableFloatStateOf(1f)
        var pxPerDp by mutableFloatStateOf(2f)
        compose.setContent {
            val density = LocalDensity.current
            pxPerDp = density.density
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ELFTraceTheme {
                    Surface(color = DarkThemeColors.bg) {
                        Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
                            HermesCodeActionRow(
                                canEdit = true,
                                busy = false,
                                onEdit = {},
                                onPatchString = {},
                                onExport = {}
                            )
                        }
                    }
                }
            }
        }

        for (scale in listOf(1f, 1.3f, 1.5f)) {
            compose.runOnUiThread { fontScale = scale }
            compose.waitForIdle()

            val tops = labels.map { compose.onNodeWithText(it).fetchSemanticsNode().boundsInRoot.top }
            assertEquals(
                "fontScale $scale wrapped the action row: tops $tops",
                1,
                tops.distinct().size
            )

            // The chip drops its icon above the cap and narrows its padding, so
            // the widest label still has room. A label laid out at exactly its
            // available width is one that ellipsised.
            val chipPadding = if (scale > CODE_FONT_SCALE_CAP) 4f else 8f
            labels.forEach { label ->
                compose.onNodeWithText(label).assertIsDisplayed()
                val chip = compose.onNodeWithText(label).fetchSemanticsNode().boundsInRoot
                val text = compose.onNodeWithText(label, useUnmergedTree = true)
                    .fetchSemanticsNode().boundsInRoot
                val room = chip.width - 2 * chipPadding * pxPerDp
                assertTrue(
                    "$label needs ${text.width}px of ${room}px at fontScale $scale",
                    text.width < room
                )
            }
        }
    }

    @Test
    fun code_lists_cap_the_system_font_scale() {
        var fontScale by mutableFloatStateOf(1.3f)
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, fontScale)) {
                ClampedCodeFontScale {
                    Text("code=${LocalDensity.current.fontScale}")
                }
            }
        }
        compose.onNodeWithText("code=1.15").assertExists()

        // A font under the cap is left alone: the clamp only bites once the
        // columns start to overflow.
        compose.runOnUiThread { fontScale = 1.1f }
        compose.waitForIdle()
        compose.onNodeWithText("code=1.1").assertExists()
    }

    /**
     * At the capped 1.15x font scale each hex cell fits its own column of a
     * 360 dp phone: 336 dp of row after the card and row padding, split by
     * `HexRowLayout`'s shares. A sixteen-byte row did not fit.
     */
    @Test
    fun hermes_hex_row_fits_a_phone_at_the_capped_font_scale() {
        val rowWidth = 336f
        val offsetShare = rowWidth * HEX_ADDRESS_WEIGHT
        val hexShare = rowWidth * HEX_BYTES_WEIGHT
        val asciiShare = rowWidth * HEX_ASCII_WEIGHT
        var offsetWidth by mutableFloatStateOf(0f)
        var hexWidth by mutableFloatStateOf(0f)
        var asciiWidth by mutableFloatStateOf(0f)
        var sixteenWidth by mutableFloatStateOf(0f)
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, CODE_FONT_SCALE_CAP)) {
                val measurer = rememberTextMeasurer()
                val style = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                val row = hexRows(HermesHexPage(offset = 0, hex = "a5".repeat(32))).first()
                fun measure(text: String) = with(density) {
                    measurer.measure(text, style, softWrap = false).size.width.toDp().value
                }
                offsetWidth = measure("%08X".format(row.address))
                hexWidth = measure(row.hex)
                asciiWidth = measure(row.ascii.padEnd(HEX_BYTES_PER_ROW))
                // The row shape this test replaced: 16 bytes in the same column.
                sixteenWidth = measure("a5 ".repeat(16).trimEnd())
            }
        }
        compose.waitForIdle()

        assertTrue("offset cell is ${offsetWidth}dp, column ${offsetShare}dp", offsetWidth <= offsetShare)
        assertTrue("hex cell is ${hexWidth}dp, column ${hexShare}dp", hexWidth <= hexShare)
        assertTrue("ASCII cell is ${asciiWidth}dp, column ${asciiShare}dp", asciiWidth <= asciiShare)
        assertTrue("the old sixteen-byte cell was ${sixteenWidth}dp", sixteenWidth > hexShare)
    }

    /**
     * The ruler sits exactly over the cells it labels: `0  1  2  3 ...` over the
     * byte column and `01234567` over the gutter, so a digit is over its byte at
     * any width. Thin rules separate the three columns and the offset still
     * starts at the left edge.
     */
    @Test
    fun hex_table_ruler_sits_over_the_row_columns() {
        var pxPerDp by mutableFloatStateOf(2f)
        compose.setContent {
            val density = LocalDensity.current
            pxPerDp = density.density
            CompositionLocalProvider(LocalDensity provides Density(density.density, CODE_FONT_SCALE_CAP)) {
                ELFTraceTheme {
                    Surface(color = DarkThemeColors.bg, modifier = Modifier.fillMaxWidth()) {
                        Box(Modifier.fillMaxWidth().padding(horizontal = 6.dp)) {
                            Column {
                                HexColumnHeader(fontSize = 11.sp)
                                HermesHexRowView(
                                    hexRows(HermesHexPage(offset = 0, hex = "41".repeat(32))).first()
                                )
                            }
                        }
                    }
                }
            }
        }
        compose.waitForIdle()

        // 6 dp page padding plus the row's own 2 dp.
        val pad = 8f * pxPerDp
        val offset = compose.onNodeWithText("00000000").fetchSemanticsNode().boundsInRoot
        val bytes = compose.onNodeWithText("41 41 41 41 41 41 41 41").fetchSemanticsNode().boundsInRoot
        val ascii = compose.onNodeWithText("AAAAAAAA").fetchSemanticsNode().boundsInRoot
        val ruler = compose.onNodeWithText("0  1  2  3  4  5  6  7").fetchSemanticsNode().boundsInRoot
        val asciiRuler = compose.onNodeWithText("01234567").fetchSemanticsNode().boundsInRoot

        assertEquals("the offset sits at the left edge", pad.toDouble(), offset.left.toDouble(), 1.0)
        assertEquals("byte ruler starts over the first byte", bytes.left.toDouble(), ruler.left.toDouble(), 1.0)
        assertEquals("ASCII ruler starts over the first character", ascii.left.toDouble(), asciiRuler.left.toDouble(), 1.0)
        assertTrue("bytes start after the offset: ${offset.right} -> ${bytes.left}", bytes.left > offset.right)
        assertTrue("ASCII starts after the bytes: ${bytes.right} -> ${ascii.left}", ascii.left > bytes.right)
    }
}
