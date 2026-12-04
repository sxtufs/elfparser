package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.BottomNavBar
import io.elftrace.app.viewmodel.Screen
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import io.elftrace.app.ui.theme.FlatRow
import java.io.File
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

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
