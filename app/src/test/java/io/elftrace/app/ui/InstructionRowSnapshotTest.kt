package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.Instruction
import io.elftrace.app.ui.screens.InstructionRow
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LightThemeColors
import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the decoded-instruction row on the JVM at phone and wide widths.
 *
 * The row is where the annotation colour rule is visible: the note under an
 * instruction must wrap inside the screen instead of pushing the payload wide,
 * and it must come from the theme so light mode gets the bronze variant. This
 * box has no KVM, so these renders plus their saved PNGs are the only layout
 * evidence. PNGs land in `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class InstructionRowSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private val longNote = "-> \"Java_com_example_lib_NativeBridge_dispatchWithRetries\""

    private val rows = listOf(
        Instruction(0x1A2C4, listOf(0xFD, 0x7B, 0xBF, 0xA9), "stp", "x29, x30, [sp, #-16]!"),
        Instruction(0x1A2C8, listOf(0x91, 0x00, 0x04, 0x91), "add", "x1, x4, #0x100", "-> \"login\""),
        Instruction(0x1A2CC, listOf(0x0C, 0x00, 0x00, 0x94), "bl", "#0x1A6FC", longNote)
    )

    private fun content(dark: Boolean) {
        compose.setContent {
            val colors = if (dark) DarkThemeColors else LightThemeColors
            var selected by remember { mutableStateOf(0x1A2C4L) }
            ELFTraceTheme(darkTheme = dark) {
                Surface(color = colors.bg) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 8.dp)) {
                        rows.forEach { ins ->
                            InstructionRow(
                                ins = ins,
                                isCurrent = selected == ins.address,
                                onClick = { selected = ins.address }
                            )
                        }
                    }
                }
            }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun row_phone_annotation_wraps_inside_screen() {
        content(dark = true)
        compose.onNodeWithText("stp").assertIsDisplayed()
        compose.onNodeWithText("-> \"login\"").assertIsDisplayed()
        compose.onNodeWithText(longNote).assertIsDisplayed()

        val right = compose.onNodeWithText(longNote).getUnclippedBoundsInRoot().right
        assertTrue("annotation must not run past the 360 dp screen, right=$right", right <= 360.dp)
        snapshot("instruction-row-phone")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun row_phone_tap_selects() {
        content(dark = true)
        compose.onNodeWithText("-> \"login\"").assertIsDisplayed()
        compose.onNodeWithText("add").performClick()
        compose.onNodeWithText("bl").assertIsDisplayed()
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun row_phone_light_theme() {
        content(dark = false)
        compose.onNodeWithText(longNote).assertIsDisplayed()
        val right = compose.onNodeWithText(longNote).getUnclippedBoundsInRoot().right
        assertTrue("annotation must not run past the 360 dp screen, right=$right", right <= 360.dp)
        snapshot("instruction-row-phone-light")
    }

    @Test
    @Config(qualifiers = "w800dp-h600dp-xhdpi")
    fun row_wide() {
        content(dark = true)
        compose.onNodeWithText("0x0001A2C4").assertIsDisplayed()
        compose.onNodeWithText(longNote).assertIsDisplayed()
        snapshot("instruction-row-wide")
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
