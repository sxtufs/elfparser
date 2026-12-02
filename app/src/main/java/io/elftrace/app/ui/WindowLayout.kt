package io.elftrace.app.ui

import android.content.res.Configuration
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration

/**
 * How the shell should compose itself for the current window.
 *
 * Landscape on a wide screen is short and wide: a bottom bar costs a fifth of
 * the height for four items that fit in a rail, and a single stretched column
 * wastes the width. Both rules live here so the shell and the screens agree,
 * and so they can be tested without a device.
 */
data class WindowLayout(
    val widthDp: Int,
    val heightDp: Int,
    val isLandscape: Boolean
) {
    /**
     * Landscape runs immersive: the system bars hide, because 48dp of chrome is
     * a large share of a ~320dp tall window and carries nothing the
     * disassembler needs.
     */
    val immersive: Boolean get() = isLandscape

    /** Navigation rail instead of the bottom bar. */
    val useRail: Boolean get() = isLandscape && widthDp >= RAIL_MIN_WIDTH_DP

    /** Side-by-side panes instead of one stacked column. */
    val twoPane: Boolean get() = isLandscape && widthDp >= TWO_PANE_MIN_WIDTH_DP

    companion object {
        const val RAIL_MIN_WIDTH_DP = 600
        const val TWO_PANE_MIN_WIDTH_DP = 720
    }
}

/** Pure rule, kept apart from the composable so it can be unit-tested. */
fun windowLayout(widthDp: Int, heightDp: Int): WindowLayout =
    WindowLayout(widthDp = widthDp, heightDp = heightDp, isLandscape = widthDp > heightDp)

/** Reads the current window from the configuration; safe in previews and tests. */
@Composable
fun rememberWindowLayout(): WindowLayout {
    val configuration = LocalConfiguration.current
    return remember(
        configuration.screenWidthDp,
        configuration.screenHeightDp,
        configuration.orientation
    ) {
        WindowLayout(
            widthDp = configuration.screenWidthDp,
            heightDp = configuration.screenHeightDp,
            isLandscape = configuration.orientation == Configuration.ORIENTATION_LANDSCAPE
        )
    }
}
