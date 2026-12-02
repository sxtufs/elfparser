package io.elftrace.app.ui

import androidx.compose.ui.graphics.Color
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.LightThemeColors
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WindowLayoutTest {

    @Test
    fun portraitPhoneKeepsBottomBarAndSingleColumn() {
        val layout = windowLayout(widthDp = 393, heightDp = 851)
        assertFalse(layout.isLandscape)
        assertFalse(layout.useRail)
        assertFalse(layout.twoPane)
        assertFalse(layout.immersive)
    }

    @Test
    fun wideLandscapePhoneGetsRailPanesAndImmersive() {
        val layout = windowLayout(widthDp = 851, heightDp = 393)
        assertTrue(layout.isLandscape)
        assertTrue(layout.useRail)
        assertTrue(layout.twoPane)
        assertTrue(layout.immersive)
    }

    @Test
    fun narrowLandscapePhoneKeepsSingleColumn() {
        val layout = windowLayout(widthDp = 568, heightDp = 320)
        assertTrue(layout.isLandscape)
        assertFalse(layout.useRail)
        assertFalse(layout.twoPane)
        // Immersive follows orientation, not width: height is what is scarce.
        assertTrue(layout.immersive)
    }

    @Test
    fun mediumLandscapeGetsTheRailButKeepsOneColumn() {
        val layout = windowLayout(widthDp = 650, heightDp = 360)
        assertTrue(layout.useRail)
        assertFalse(layout.twoPane)
    }

    @Test
    fun portraitTabletKeepsItsExistingChrome() {
        val layout = windowLayout(widthDp = 800, heightDp = 1280)
        assertFalse(layout.isLandscape)
        assertFalse(layout.useRail)
        assertFalse(layout.twoPane)
    }

    @Test
    fun squareWindowIsNotTreatedAsLandscape() {
        val layout = windowLayout(widthDp = 600, heightDp = 600)
        assertFalse(layout.isLandscape)
        assertFalse(layout.useRail)
    }

    /**
     * The annotation chip (FINDINGS / MATCHES counts) is 9.5sp text, so WCAG AA
     * asks for 4.5:1 — against its own tinted background, not just the card.
     * Day mode used to paint #92702A on a near-white tint: 3.9:1 and muddy.
     */
    @Test
    fun annotationChipMeetsAaContrastInBothThemes() {
        for (colors in listOf(DarkThemeColors, LightThemeColors)) {
            val chip = over(colors.annotationBg, colors.card)
            val onChip = contrast(colors.annotation, chip)
            assertTrue("annotation on chip, isDark=${colors.isDark}: $onChip", onChip >= 4.5)
            val onCard = contrast(colors.annotation, colors.card)
            assertTrue("annotation on card, isDark=${colors.isDark}: $onCard", onCard >= 4.5)
        }
    }

    private fun over(foreground: Color, background: Color): Color {
        val a = foreground.alpha.toDouble()
        return Color(
            red = (foreground.red * a + background.red * (1 - a)).toFloat(),
            green = (foreground.green * a + background.green * (1 - a)).toFloat(),
            blue = (foreground.blue * a + background.blue * (1 - a)).toFloat(),
            alpha = 1f
        )
    }

    private fun contrast(a: Color, b: Color): Double {
        val la = luminance(a)
        val lb = luminance(b)
        return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
    }

    private fun luminance(color: Color): Double {
        fun channel(v: Float): Double {
            val c = v.toDouble()
            return if (c <= 0.03928) c / 12.92 else Math.pow((c + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(color.red) +
            0.7152 * channel(color.green) +
            0.0722 * channel(color.blue)
    }
}
