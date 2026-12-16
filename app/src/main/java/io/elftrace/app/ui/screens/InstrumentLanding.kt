package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.elftrace.app.ui.theme.InstrumentBody
import io.elftrace.app.ui.theme.InstrumentDetail
import io.elftrace.app.ui.theme.InstrumentHeadline
import io.elftrace.app.ui.theme.InstrumentMeta
import io.elftrace.app.ui.theme.InstrumentRadius
import io.elftrace.app.ui.theme.InstrumentTileTitle
import io.elftrace.app.ui.theme.LocalELFTraceColors

/**
 * Landing panel shown on Files while no file is open: the Instrument Panel
 * header, the one primary action, and three status tiles that name what each
 * workflow needs before it is usable.
 */
@Composable
internal fun InstrumentLanding(
    apkReady: Boolean,
    loading: Boolean,
    errorMessage: String?,
    onOpenBinary: () -> Unit,
    onOpenApps: () -> Unit,
    onOpenNativeLinks: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    val ctaInk = if (colors.primary.luminance() > 0.25f) colors.bg else Color.White
    Surface(
        shape = RoundedCornerShape(InstrumentRadius),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp)
        ) {
            Text("ELFTRACE 2.0", style = InstrumentMeta, color = colors.primary)
            Spacer(Modifier.height(8.dp))
            Text("Class to native in one jump", style = InstrumentHeadline, color = colors.heading)
            Spacer(Modifier.height(6.dp))
            Text(
                "Open an APK, tap a native method, land on the .so function, patch it, and export the result without leaving the device.",
                style = InstrumentBody,
                color = colors.textSecondary
            )
            Spacer(Modifier.height(14.dp))
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = onOpenBinary,
                    enabled = !loading,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.primary,
                        contentColor = ctaInk,
                        disabledContainerColor = colors.elevated,
                        disabledContentColor = colors.textSecondary
                    ),
                    shape = RoundedCornerShape(InstrumentRadius),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    modifier = Modifier.heightIn(min = 44.dp)
                ) {
                    if (loading) {
                        CircularProgressIndicator(
                            color = colors.textSecondary,
                            strokeWidth = 2.dp,
                            modifier = Modifier.size(14.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "Opening…",
                            style = InstrumentTileTitle,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                    } else {
                        Icon(
                            Icons.Default.FileOpen,
                            contentDescription = null,
                            tint = ctaInk,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "Open a binary",
                            style = InstrumentTileTitle,
                            color = ctaInk,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1
                        )
                    }
                }
                OutlinedButton(
                    onClick = onOpenApps,
                    enabled = !loading,
                    shape = RoundedCornerShape(InstrumentRadius),
                    border = BorderStroke(1.dp, colors.elevatedBorder),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    modifier = Modifier.heightIn(min = 44.dp)
                ) {
                    Text(
                        "Apps",
                        style = InstrumentTileTitle,
                        color = colors.textPrimary,
                        maxLines = 1
                    )
                }
            }
            if (errorMessage != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = errorMessage,
                    style = InstrumentDetail,
                    color = colors.fault,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            Spacer(Modifier.height(14.dp))
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(colors.border)
            )
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                LandingTile(
                    title = "Native Links",
                    detail = "DEX native methods linked to their .so functions",
                    stateText = if (apkReady) "READY · TAP TO OPEN" else "NEEDS AN APK",
                    ready = apkReady,
                    onClick = if (apkReady && !loading) onOpenNativeLinks else null
                )
                LandingTile(
                    title = "Emulator trace",
                    detail = "Runs a function and names every call it skipped",
                    stateText = "NEEDS AN OPEN BINARY",
                    ready = false,
                    onClick = null
                )
                LandingTile(
                    title = "Patch & export",
                    detail = "Save a patched .so to Download; check APK signatures",
                    stateText = "NEEDS AN OPEN BINARY",
                    ready = false,
                    onClick = null
                )
            }
        }
    }
}

@Composable
private fun LandingTile(
    title: String,
    detail: String,
    stateText: String,
    ready: Boolean,
    onClick: (() -> Unit)?
) {
    val colors = LocalELFTraceColors.current
    val shape = RoundedCornerShape(InstrumentRadius)
    val base = Modifier
        .fillMaxWidth()
        .clip(shape)
        .background(colors.card)
        .border(
            1.dp,
            if (ready) colors.primary.copy(alpha = 0.45f) else colors.border,
            shape
        )
    val clickable = if (onClick != null) {
        base.clickable(role = Role.Button, onClick = onClick)
    } else {
        base
    }
    Row(
        modifier = clickable.padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.Top
    ) {
        Box(
            Modifier
                .padding(top = 5.dp)
                .size(7.dp)
                .clip(CircleShape)
                .background(if (ready) colors.primary else colors.textSecondary.copy(alpha = 0.45f))
        )
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = title,
                style = InstrumentTileTitle,
                color = if (onClick != null || ready) colors.textPrimary else colors.textSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = detail,
                style = InstrumentDetail,
                color = colors.textSecondary
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = stateText,
                style = InstrumentMeta,
                color = if (ready) colors.primary else colors.textSecondary
            )
        }
    }
}
