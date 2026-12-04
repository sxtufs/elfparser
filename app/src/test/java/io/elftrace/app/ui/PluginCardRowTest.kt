package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.models.LoadedPlugin
import io.elftrace.app.core.models.PluginFinding
import io.elftrace.app.core.models.PluginPatch
import io.elftrace.app.core.models.PluginManifest
import io.elftrace.app.core.models.PluginReport
import io.elftrace.app.core.models.PluginRule
import io.elftrace.app.ui.screens.PluginCard
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.LightThemeColors
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The plugin card's chips and its Patch All button share one row: the button
 * sits right-aligned, 30 dp tall, instead of dropping onto its own line.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PluginCardRowTest {

    @get:Rule
    val compose = createComposeRule()

    private fun plugin() = LoadedPlugin(
        manifest = PluginManifest(
            id = "test.plugin",
            name = "Key length check",
            description = "Flags RSA key lengths below 2048 bits.",
            rules = listOf(PluginRule(), PluginRule(), PluginRule())
        ),
        rawJson = "{}",
        lastReport = PluginReport(
            plugin_id = "test.plugin",
            plugin_name = "Key length check",
            total_findings = 1,
            findings = listOf(
                PluginFinding(
                    rule_name = "short-rsa",
                    rule_type = "const",
                    address = 0x1a2c4,
                    patch = PluginPatch(mode = "bytes", value = "00", offset = 0x1a2c4)
                )
            )
        )
    )

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun patchAllSharesTheChipRow() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                        PluginCard(
                            plugin = plugin(),
                            isExpanded = true,
                            onToggleExpand = {},
                            onRemove = {},
                            onJumpToAddress = { _, _, _ -> },
                            onApplyPatch = {},
                            onPatchAll = {}
                        )
                    }
                }
            }
        }
        compose.waitForIdle()

        val rules = compose.onNodeWithText("3 RULES", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        val patchAll = compose.onNodeWithText("Patch All", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        assertEquals("Patch All sits on the chips row", rules.top, patchAll.top, 4f)
        assertTrue("Patch All is right of the chips", patchAll.left > rules.right)

        val dir = File("build/reports/screenshots").apply { mkdirs() }
        compose.onRoot().captureToImage().asAndroidBitmap().let {
            File(dir, "plugin-card-360.png").outputStream()
                .use { out -> it.compress(Bitmap.CompressFormat.PNG, 100, out) }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun patchAllKeepsItsRowInLightMode() {
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                Surface(color = LightThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                        PluginCard(
                            plugin = plugin(),
                            isExpanded = false,
                            onToggleExpand = {},
                            onRemove = {},
                            onJumpToAddress = { _, _, _ -> },
                            onApplyPatch = {},
                            onPatchAll = {}
                        )
                    }
                }
            }
        }
        compose.waitForIdle()
        val rules = compose.onNodeWithText("3 RULES", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        val patchAll = compose.onNodeWithText("Patch All", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        println("rules=$rules patchAll=$patchAll")
        assertEquals("Patch All sits on the chips row", rules.top, patchAll.top, 4f)
        assertTrue("Patch All is right of the chips", patchAll.left > rules.right)
    }
}
