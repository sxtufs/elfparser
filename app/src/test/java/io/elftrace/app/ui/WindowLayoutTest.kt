package io.elftrace.app.ui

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
}
