package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.BottomNavBar
import io.elftrace.app.ELFTraceTopTabBar
import io.elftrace.app.viewmodel.Screen
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.FlatRow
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
 * Renders the flat list row on the JVM at phone and wide widths.
 *
 * The tab bar, Files symbol list, Strings list and Emulate functions all draw
 * through [FlatRow], and this box has no KVM for an emulator, so this is the
 * only check that the row lays out with real pixels. PNGs land in
 * `app/build/reports/screenshots/`.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FlatRowSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private fun content() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp)) {
                        FlatRow(onClick = {}, onClickLabel = "Open JNI_OnLoad") {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    text = "JNI_OnLoad",
                                    color = DarkThemeColors.primary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "0x0001A2C4  ·  168 B",
                                    color = DarkThemeColors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        FlatRow(selected = true, onClick = {}) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    text = "sub_1A2C4",
                                    color = DarkThemeColors.primary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "0x0001A2C4  ·  44 bytes",
                                    color = DarkThemeColors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        FlatRow(onClick = {}) {
                            Text(
                                text = "Java_com_example_lib_NativeBridge_dispatchWithRetries",
                                color = DarkThemeColors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun rows_phone() {
        content()
        compose.onNodeWithText("JNI_OnLoad").assertIsDisplayed()
        compose.onNodeWithText("sub_1A2C4").assertIsDisplayed()
        snapshot("flat-rows-phone")
    }

    @Test
    @Config(qualifiers = "w800dp-h600dp-xhdpi")
    fun rows_wide() {
        content()
        compose.onNodeWithText("JNI_OnLoad").assertIsDisplayed()
        snapshot("flat-rows-wide")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun bottom_nav_is_flat_and_edge_to_edge() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth()) {
                        Spacer(Modifier.height(40.dp))
                        BottomNavBar(currentScreen = Screen.Files, onNavigate = {}, colors = DarkThemeColors)
                    }
                }
            }
        }
        listOf("Files", "Code", "Analysis", "Plugins")
            .forEach { compose.onNodeWithText(it).assertIsDisplayed() }
        snapshot("bottom-nav-phone")
    }

    /**
     * The old 64 dp bar squeezed Material's navigation item below the height its
     * icon capsule and label need, so the labels were shaved off at the bottom
     * edge of the screen. The bar now sizes its own row, pads for the system
     * navigation inset, and paints the elevated surface under that inset: every
     * label has to sit inside its item, and the tint has to reach the last row.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun bottom_nav_labels_fit_inside_the_bar() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.Bottom) {
                        BottomNavBar(currentScreen = Screen.Code, onNavigate = {}, colors = DarkThemeColors)
                    }
                }
            }
        }
        val window = compose.onRoot().getUnclippedBoundsInRoot()
        var previousLeft = window.left - 1.dp
        listOf("Files", "Code", "Analysis", "Plugins").forEach { label ->
            val item = compose.onNodeWithText(label).getUnclippedBoundsInRoot()
            val text = compose.onNodeWithText(label, useUnmergedTree = true).getUnclippedBoundsInRoot()
            assertTrue("$label starts above its item ($text vs $item)", text.top >= item.top)
            assertTrue("$label is clipped by the bar ($text vs $item)", text.bottom <= item.bottom)
            assertTrue("$label runs off the window ($item vs $window)", item.bottom <= window.bottom)
            assertTrue("$label is out of order", item.left > previousLeft)
            previousLeft = item.left
        }

        val density = compose.density.density
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        val x = (((window.left + window.right).value / 2f) * density).toInt()
        val bottomPx = (window.bottom.value * density).toInt()
        assertEquals(DarkThemeColors.surface, Color(bitmap.getPixel(x, bottomPx - 2)))
        assertEquals(DarkThemeColors.surface, Color(bitmap.getPixel(x, bottomPx - 40)))
        snapshot("bottom-nav-labels")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun top_tabs_phone() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    ELFTraceTopTabBar(
                        selectedTabIndex = 0,
                        tabs = listOf("Disasm", "Decompile", "Flowchart", "Hex"),
                        onTabSelected = {}
                    )
                }
            }
        }
        val bar = compose.onNodeWithText("Disasm").getUnclippedBoundsInRoot()
        assertEquals("tab strip height", 44f, (bar.bottom - bar.top).value, 0.5f)
        snapshot("top-tabs-phone")
    }

    @Test
    @Config(qualifiers = "w800dp-h600dp-xhdpi")
    fun bottom_nav_wide() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.Bottom) {
                        BottomNavBar(currentScreen = Screen.Analysis, onNavigate = {}, colors = DarkThemeColors)
                    }
                }
            }
        }
        listOf("Files", "Code", "Analysis", "Plugins")
            .forEach { compose.onNodeWithText(it).assertIsDisplayed() }
        snapshot("bottom-nav-wide")
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
