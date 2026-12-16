package io.elftrace.app.ui.theme

import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.graphics.Color

data class ELFTraceColors(
    val bg: Color,
    val surface: Color,
    val card: Color,
    val elevated: Color,
    val elevatedBorder: Color,
    val border: Color,
    val primary: Color,
    val textPrimary: Color,
    val heading: Color,
    val textSecondary: Color,
    val address: Color,
    val hexBytes: Color,
    val mnemonic: Color,
    val operands: Color,
    val register: Color,
    val changedReg: Color,
    val changedRegBg: Color,
    val annotation: Color,
    val annotationBg: Color,
    val fault: Color,
    val isDark: Boolean
)

// Dark palette: deep instrument-panel slate, not pure black, with a mint signal accent.
val DarkThemeColors = ELFTraceColors(
    bg = Color(0xFF0E1116),
    surface = Color(0xFF141920),
    card = Color(0xFF1D242D),
    elevated = Color(0xFF232B35),
    elevatedBorder = Color(0xFF35404D),
    border = Color(0xFF2A3340),
    primary = Color(0xFF5AC8B0),     // Mint signal (7.7:1 on card, 9.3:1 on page).
    textPrimary = Color(0xFFE8EDF3),
    heading = Color(0xFFF5F8FB),
    textSecondary = Color(0xFF93A1B1),// 5.9:1 on card.
    address = Color(0xFF7FC8A9),     // Muted jade (8.0:1 on card).
    hexBytes = Color(0xFF8797A8),
    mnemonic = Color(0xFF74B9E8),    // Sky blue (7.3:1 on card).
    operands = Color(0xFFCBD5DF),
    register = Color(0xFFE6C06A),    // Dimmed amber.
    changedReg = Color(0xFFFF6B6B),
    changedRegBg = Color(0x33FF6B6B),
    annotation = Color(0xFFD9AE45),  // Desaturated gold: reads as a comment, not a headline.
    annotationBg = Color(0x1FD9AE45),// 12% of the same gold, a faint badge.
    fault = Color(0xFFEA9670),       // Warm rust: a stop that is a fault, not a finish.
    isDark = true
)

// Light palette: soft, blended surfaces.
val LightThemeColors = ELFTraceColors(
    bg = Color(0xFFF4F6F8),          // Off-white paper.
    surface = Color(0xFFFFFFFF),
    card = Color(0xFFF1F5F9),        // Slate step below surface, as dark's #282C34 is below #21252B.
    elevated = Color(0xFFFFFFFF),    // White over off-white paper; shadow and border carry the lift.
    elevatedBorder = Color(0xFFCBD5E1),
    border = Color(0xFFE2E8F0),
    primary = Color(0xFF0369A1),     // Sky blue, deep enough for 11.5sp text (5.6:1 on the page).
    textPrimary = Color(0xFF1E293B), // Charcoal text.
    heading = Color(0xFF0F172A),
    textSecondary = Color(0xFF5E6E85), // 4.7:1 on the slate card; #64748B was 4.3:1 there.
    address = Color(0xFF15803D),     // Forest green, 4.6:1 on the slate card.
    hexBytes = Color(0xFF5E6E85),    // Muted slate grey
    mnemonic = Color(0xFF0284C7),    // Keyword blue.
    operands = Color(0xFF1E293B),    // Charcoal operands.
    register = Color(0xFFD97706),    // Deep amber.
    changedReg = Color(0xFFDC2626),  // Crimson.
    changedRegBg = Color(0xFFFFEBE9),// Soft pink-red highlight.
    annotation = Color(0xFF9C5C05),  // Warm amber, the day-mode sibling of dark's #D4A72C (5.4:1 on card)
    annotationBg = Color(0xFFFCF3E2),// Amber-tinted badge fill.
    fault = Color(0xFFB04A22),       // Day-mode rust, 6.3:1 on card.
    isDark = false
)

val LocalELFTraceColors = compositionLocalOf { DarkThemeColors }

// Fallback accents for code outside a composition.
val CyanAccent get() = Color(0xFF00ACC1)
val GreenAccent get() = Color(0xFF4CAF50)
val RedAccent get() = Color(0xFFE53935)
