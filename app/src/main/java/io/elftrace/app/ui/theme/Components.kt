package io.elftrace.app.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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

/**
 * A footer action inside a dialog. Flat text, 34 dp tall and 12 sp, so a
 * footer costs one row of list rather than the 40 dp band a stock
 * `TextButton` reserves, and it matches the Close button beside it.
 * Primary actions keep their filled `Button`; this is for Cancel / No /
 * Save-style text actions.
 */
@Composable
fun DialogTextButton(
    label: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color? = null,
    enabled: Boolean = true,
    bold: Boolean = false
) {
    val colors = LocalELFTraceColors.current
    TextButton(
        onClick = onClick,
        modifier = modifier.height(34.dp),
        enabled = enabled,
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp)
    ) {
        Text(
            label,
            color = tint ?: colors.textSecondary,
            fontSize = 12.sp,
            fontWeight = if (bold) FontWeight.SemiBold else FontWeight.Medium
        )
    }
}

/**
 * The dismiss action every dialog ends with. Deliberately quiet and small
 * (34 dp, 12 sp) so the footer costs one row of list instead of a band of
 * empty space; the primary action beside it keeps its own filled/outlined
 * style. Use it instead of a bare `TextButton("Close")` so every sheet's
 * footer matches.
 */
@Composable
fun DialogCloseButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    tint: Color? = null
) {
    DialogTextButton(label = "Close", onClick = onClick, modifier = modifier, tint = tint)
}

/**
 * The last row of a dialog: right-aligned actions with one consistent 8 dp
 * gap above and nothing below it (the card's own bottom padding is the
 * inset). Using this instead of a Spacer + Row keeps every footer the same
 * distance from the content and from the card edge.
 */
@Composable
fun DialogFooter(
    modifier: Modifier = Modifier,
    horizontalArrangement: Arrangement.Horizontal = Arrangement.End,
    content: @Composable RowScope.() -> Unit
) {
    Row(
        modifier = modifier.fillMaxWidth().padding(top = 8.dp),
        horizontalArrangement = horizontalArrangement,
        verticalAlignment = Alignment.CenterVertically,
        content = content
    )
}
