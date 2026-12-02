package io.elftrace.app.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Small label that names a group of controls or a block of metadata.
 * Quiet on purpose: uppercase, tracked, secondary colour.
 */
@Composable
fun Eyebrow(
    text: String,
    modifier: Modifier = Modifier,
    color: Color? = null
) {
    val colors = LocalELFTraceColors.current
    Text(
        text = text,
        color = color ?: colors.textSecondary,
        fontSize = 9.5.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 1.1.sp,
        maxLines = 1,
        modifier = modifier
    )
}

/** Mutually exclusive filters (All / Functions / JNI). */
@Composable
fun ChoiceChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = if (selected) colors.primary.copy(alpha = 0.16f) else colors.card,
        border = BorderStroke(
            1.dp,
            if (selected) colors.primary.copy(alpha = 0.55f) else colors.border
        ),
        modifier = modifier.clickable(onClick = onClick)
    ) {
        Text(
            text = label,
            color = if (selected) colors.primary else colors.textSecondary,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 0.2.sp,
            maxLines = 1,
            modifier = Modifier.padding(PaddingValues(horizontal = 14.dp, vertical = 7.dp))
        )
    }
}

/**
 * Tiny status tag (rules count, RHAI, THUMB). Warm sand for annotations so it
 * reads as metadata, never as an action.
 */
@Composable
fun MetaChip(
    text: String,
    modifier: Modifier = Modifier,
    tone: MetaTone = MetaTone.Annotation
) {
    val colors = LocalELFTraceColors.current
    val fg = when (tone) {
        MetaTone.Annotation -> colors.annotation
        MetaTone.Muted -> colors.textSecondary
        MetaTone.Action -> colors.primary
    }
    Surface(
        shape = RoundedCornerShape(4.dp),
        color = if (tone == MetaTone.Annotation) colors.annotationBg else fg.copy(alpha = 0.12f),
        modifier = modifier
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text = text,
                color = fg,
                fontSize = 9.5.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.6.sp,
                maxLines = 1,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
            )
        }
    }
}

enum class MetaTone { Annotation, Muted, Action }

/**
 * Height one dialog card may occupy: a compact share of the window (68 %,
 * never more than 520 dp). Every dialog that can grow with its content caps
 * its surface with this and lets the list scroll inside it
 * (`Modifier.weight(1f, fill = false)`), so a sheet never pushes its title or
 * action row off-screen and short content still shrink-wraps.
 */
@Composable
fun dialogMaxHeight(fraction: Float = 0.68f, max: Dp = 520.dp): Dp {
    val screenHeight = LocalConfiguration.current.screenHeightDp.dp
    return dialogMaxHeight(screenHeight, fraction, max)
}

/** Same cap measured against the space a dialog actually has (insets, keyboard). */
fun dialogMaxHeight(windowHeight: Dp, fraction: Float = 0.68f, max: Dp = 520.dp): Dp =
    minOf(windowHeight * fraction, max)
