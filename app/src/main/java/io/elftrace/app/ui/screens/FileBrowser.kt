package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.BrowseFileKind
import io.elftrace.app.core.BrowserState
import io.elftrace.app.core.FsEntry
import io.elftrace.app.core.classifyBrowseFile
import io.elftrace.app.core.formatFsSize
import io.elftrace.app.core.parentDirectory
import io.elftrace.app.ui.theme.LocalELFTraceColors

@Composable
fun ApkSessionBanner(
    archiveName: String,
    entryCount: Int,
    viewingTree: Boolean,
    onToggleTree: () -> Unit,
    onChangeApk: () -> Unit,
    onClose: () -> Unit,
) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.elevatedBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clickable(
                        role = Role.Button,
                        onClickLabel = if (viewingTree) "Show file workspace" else "Open APK file tree"
                    ) { onToggleTree() }
                    .padding(start = 10.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.primary.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Default.FolderOpen,
                        contentDescription = null,
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = "APK SESSION",
                            color = colors.primary,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 0.7.sp
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = archiveName,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = if (viewingTree) {
                            "$entryCount entries · tap for file workspace"
                        } else {
                            "$entryCount entries · tap to open APK tree"
                        },
                        color = colors.textSecondary,
                        fontSize = 10.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            Box(
                modifier = Modifier
                    .height(36.dp)
                    .width(1.dp)
                    .background(colors.border)
            )
            Box(
                modifier = Modifier
                    .heightIn(min = 44.dp)
                    .clickable(role = Role.Button, onClickLabel = "Change APK") { onChangeApk() }
                    .padding(horizontal = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Change APK",
                    color = colors.primary,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1
                )
            }
            IconButton(onClick = onClose) {
                Icon(
                    Icons.Default.Close,
                    contentDescription = "Close APK session",
                    tint = colors.textSecondary,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
fun NativeFileBrowser(
    state: BrowserState,
    hasAccess: Boolean,
    onRequestAccess: () -> Unit,
    onUp: () -> Unit,
    onRefresh: () -> Unit,
    onOpenDefault: () -> Unit,
    onPick: (FsEntry) -> Unit,
    listHeight: Dp,
    modifier: Modifier = Modifier,
) {
    val colors = LocalELFTraceColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "LOCAL FILES",
                    color = colors.primary,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.8.sp
                )
                Text(
                    text = state.path.ifBlank { "Phone storage" },
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            IconButton(onClick = onUp, enabled = parentDirectory(state.path) != null) {
                Icon(
                    Icons.Default.ArrowUpward,
                    contentDescription = "Parent folder",
                    tint = if (parentDirectory(state.path) != null) colors.textSecondary else colors.border,
                    modifier = Modifier.size(19.dp)
                )
            }
            IconButton(onClick = onRefresh) {
                Icon(
                    Icons.Default.Refresh,
                    contentDescription = "Refresh folder",
                    tint = colors.textSecondary,
                    modifier = Modifier.size(19.dp)
                )
            }
            IconButton(onClick = onOpenDefault) {
                Icon(
                    Icons.Default.FolderOpen,
                    contentDescription = "Open Download folder",
                    tint = colors.textSecondary,
                    modifier = Modifier.size(19.dp)
                )
            }
        }

        Spacer(Modifier.height(6.dp))

        Surface(
            shape = RoundedCornerShape(10.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .height(listHeight)
        ) {
            if (!hasAccess) {
                BrowserPermissionGate(onRequestAccess)
            } else if (state.loading) {
                BrowserSkeleton()
            } else if (state.error != null) {
                BrowserError(
                    message = state.error,
                    onRetry = onRefresh,
                    onOpenDefault = onOpenDefault
                )
            } else if (state.entries.isEmpty()) {
                BrowserEmpty(
                    canGoUp = parentDirectory(state.path) != null,
                    onUp = onUp,
                    onOpenDefault = onOpenDefault
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(4.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(state.entries, key = { it.path }) { entry ->
                        FileEntryRow(entry = entry, onPick = onPick)
                    }
                }
            }
        }
    }
}

@Composable
private fun FileEntryRow(entry: FsEntry, onPick: (FsEntry) -> Unit) {
    val colors = LocalELFTraceColors.current
    val kind = if (entry.isDirectory) null else classifyBrowseFile(entry.name)
    val selectable = entry.isDirectory || kind != BrowseFileKind.Unsupported
    val icon: ImageVector = if (entry.isDirectory) Icons.Default.Folder else Icons.Default.InsertDriveFile
    val iconTint = when {
        entry.isDirectory -> colors.primary
        kind == BrowseFileKind.Elf -> colors.address
        kind == BrowseFileKind.Hermes -> colors.mnemonic
        kind == BrowseFileKind.Archive -> colors.register
        else -> colors.textSecondary
    }
    val nameColor = if (selectable) colors.textPrimary else colors.textSecondary
    val rowModifier = if (selectable) {
        Modifier.clickable(
            role = Role.Button,
            onClickLabel = if (entry.isDirectory) "Open folder ${entry.name}" else "Open ${entry.name}"
        ) { onPick(entry) }
    } else {
        Modifier
    }
    Row(
        modifier = rowModifier
            .fillMaxWidth()
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(7.dp))
            .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = iconTint,
            modifier = Modifier.size(18.dp)
        )
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                text = entry.name,
                color = nameColor,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                fontWeight = if (entry.isDirectory) FontWeight.SemiBold else FontWeight.Normal,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (!entry.isDirectory && kind != null && kind != BrowseFileKind.Unsupported) {
                Text(
                    text = when (kind) {
                        BrowseFileKind.Elf -> "ELF shared library"
                        BrowseFileKind.Hermes -> "Hermes bundle"
                        BrowseFileKind.Archive -> "Archive"
                        else -> ""
                    },
                    color = colors.textSecondary,
                    fontSize = 9.sp,
                    maxLines = 1
                )
            }
        }
        if (!entry.isDirectory) {
            Text(
                text = formatFsSize(entry.size),
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun BrowserPermissionGate(onRequestAccess: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Icon(
            Icons.Default.Lock,
            contentDescription = null,
            tint = colors.primary,
            modifier = Modifier.size(24.dp)
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "Allow file access to browse storage",
            color = colors.textPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Android hides Download and other folders from the system picker. Grant All files access once to browse them directly.",
            color = colors.textSecondary,
            fontSize = 11.sp,
            lineHeight = 15.sp
        )
        Spacer(Modifier.height(10.dp))
        Button(
            onClick = onRequestAccess,
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.primary,
                contentColor = Color.White
            ),
            shape = RoundedCornerShape(8.dp),
            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
            modifier = Modifier.heightIn(min = 44.dp)
        ) {
            Text("Grant All files access", fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
        }
    }
}

@Composable
private fun BrowserSkeleton() {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        repeat(4) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    Modifier
                        .size(18.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(colors.card)
                )
                Spacer(Modifier.width(10.dp))
                Box(
                    Modifier
                        .height(12.dp)
                        .weight(1f - (it * 0.15f))
                        .clip(RoundedCornerShape(4.dp))
                        .background(colors.card)
                )
                Spacer(Modifier.width(8.dp))
                Box(
                    Modifier
                        .height(10.dp)
                        .width(42.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(colors.card)
                )
            }
        }
    }
}

@Composable
private fun BrowserError(message: String, onRetry: () -> Unit, onOpenDefault: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text(
            text = "Cannot open this folder",
            color = colors.textPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = message,
            color = colors.textSecondary,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            maxLines = 3,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = onRetry,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary,
                    contentColor = Color.White
                ),
                shape = RoundedCornerShape(8.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                modifier = Modifier.heightIn(min = 44.dp)
            ) {
                Text("Retry", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
            OutlinedButton(
                onClick = onOpenDefault,
                shape = RoundedCornerShape(8.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                modifier = Modifier.heightIn(min = 44.dp)
            ) {
                Text("Download", color = colors.primary, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun BrowserEmpty(canGoUp: Boolean, onUp: () -> Unit, onOpenDefault: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        verticalArrangement = Arrangement.Center
    ) {
        Text(
            text = "This folder is empty",
            color = colors.textPrimary,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "Pick another folder or return to Download to choose a .so, .apk, .zip, or .bundle.",
            color = colors.textSecondary,
            fontSize = 11.sp,
            lineHeight = 15.sp
        )
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (canGoUp) {
                OutlinedButton(
                    onClick = onUp,
                    shape = RoundedCornerShape(8.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    modifier = Modifier.heightIn(min = 44.dp)
                ) {
                    Text("Go up", color = colors.primary, fontSize = 12.sp)
                }
            }
            Button(
                onClick = onOpenDefault,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary,
                    contentColor = Color.White
                ),
                shape = RoundedCornerShape(8.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                modifier = Modifier.heightIn(min = 44.dp)
            ) {
                Text("Open Download", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
