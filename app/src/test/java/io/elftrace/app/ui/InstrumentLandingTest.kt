package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.screens.InstrumentLanding
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceColors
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

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class InstrumentLandingTest {

    @get:Rule
    val compose = createComposeRule()

    private fun show(
        apkReady: Boolean = false,
        loading: Boolean = false,
        errorMessage: String? = null,
        onOpenBinary: () -> Unit = {},
        onOpenApps: () -> Unit = {},
        onOpenNativeLinks: () -> Unit = {}
    ) {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    InstrumentLanding(
                        apkReady = apkReady,
                        loading = loading,
                        errorMessage = errorMessage,
                        onOpenBinary = onOpenBinary,
                        onOpenApps = onOpenApps,
                        onOpenNativeLinks = onOpenNativeLinks,
                        modifier = Modifier.fillMaxWidth().padding(12.dp)
                    )
                }
            }
        }
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun phone_shows_hero_and_opens_binary() {
        var opened = 0
        var nativeLinks = 0
        show(
            onOpenBinary = { opened++ },
            onOpenNativeLinks = { nativeLinks++ }
        )
        listOf(
            "ELFTRACE 2.0",
            "Class to native in one jump",
            "Open a binary",
            "Apps",
            "Native Links",
            "NEEDS AN APK",
            "Emulator trace",
            "Patch & export"
        ).forEach { compose.onNodeWithText(it).assertIsDisplayed() }

        compose.onNodeWithText("Open a binary").performClick()
        assertEquals("primary CTA opens the picker", 1, opened)
        compose.onNodeWithText("Native Links").assertHasNoClickAction()
        assertEquals("unready tile does not fire", 0, nativeLinks)
        snapshot("landing-phone")
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun ready_tile_opens_native_links_and_error_is_inline() {
        var nativeLinks = 0
        show(
            apkReady = true,
            errorMessage = "Could not read that file",
            onOpenNativeLinks = { nativeLinks++ }
        )
        compose.onNodeWithText("READY · TAP TO OPEN").assertIsDisplayed()
        compose.onNodeWithText("Could not read that file").assertIsDisplayed()
        compose.onNodeWithText("Native Links").performClick()
        assertEquals("ready tile opens Native Links", 1, nativeLinks)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun loading_disables_primary_action() {
        show(loading = true)
        compose.onNodeWithText("Opening…").assertIsDisplayed().assertIsNotEnabled()
        compose.onNodeWithText("Open a binary").assertDoesNotExist()
    }

    @Test
    @Config(qualifiers = "w1280dp-h800dp-xhdpi")
    fun wide_stays_inside_bounds() {
        show()
        val root = compose.onRoot().getUnclippedBoundsInRoot()
        listOf("Class to native in one jump", "Open a binary", "Patch & export", "NEEDS AN APK")
            .forEach { label ->
                val bounds = compose.onNodeWithText(label).getUnclippedBoundsInRoot()
                assertTrue("$label runs off the left edge", bounds.left >= root.left)
                assertTrue("$label runs off the right edge", bounds.right <= root.right)
            }
        snapshot("landing-wide")
    }

    private fun contrast(a: Color, b: Color): Float {
        val la = a.luminance()
        val lb = b.luminance()
        val hi = maxOf(la, lb)
        val lo = minOf(la, lb)
        return (hi + 0.05f) / (lo + 0.05f)
    }

    private fun assertPalette(label: String, c: ELFTraceColors) {
        val ctaInk = if (c.primary.luminance() > 0.25f) c.bg else Color.White
        listOf(
            "heading on surface" to contrast(c.heading, c.surface),
            "textSecondary on surface" to contrast(c.textSecondary, c.surface),
            "textSecondary on card" to contrast(c.textSecondary, c.card),
            "primary on card" to contrast(c.primary, c.card),
            "primary on surface" to contrast(c.primary, c.surface),
            "cta ink on primary" to contrast(ctaInk, c.primary),
            "error on surface" to contrast(c.fault, c.surface),
            "textPrimary on surface" to contrast(c.textPrimary, c.surface)
        ).forEach { (what, ratio) ->
            assertTrue("$label: $what is %.2f:1".format(ratio), ratio >= 4.5f)
        }
    }

    @Test
    fun instrument_palette_meets_contrast() {
        assertPalette("dark", DarkThemeColors)
        assertPalette("light", LightThemeColors)
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
