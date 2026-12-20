package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.InsertDriveFile
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.core.models.ApkEntry
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Screen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

private data class DirListing(
    val folders: List<String>,
    val files: List<ApkEntry>
)

private fun listingAt(entries: List<ApkEntry>, dir: String): DirListing {
    val prefix = if (dir.isEmpty()) "" else "$dir/"
    val folders = linkedSetOf<String>()
    val files = mutableListOf<ApkEntry>()
    for (entry in entries) {
        if (!entry.path.startsWith(prefix)) continue
        val rest = entry.path.removePrefix(prefix)
        if (rest.isEmpty()) continue
        if (rest.contains('/')) {
            folders.add(rest.substringBefore('/'))
        } else if (!entry.isDirectory) {
            files.add(entry)
        }
    }
    return DirListing(folders.sorted(), files.sortedBy { it.name.lowercase() })
}

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}

private fun hexDump(bytes: ByteArray, limit: Int = 8192): String {
    val shown = minOf(bytes.size, limit)
    val out = StringBuilder(shown * 4)
    var offset = 0
    while (offset < shown) {
        out.append(String.format(Locale.US, "%08x  ", offset))
        val lineEnd = minOf(offset + 16, shown)
        for (i in offset until offset + 16) {
            if (i < lineEnd) {
                out.append(String.format(Locale.US, "%02x ", bytes[i].toInt() and 0xFF))
            } else {
                out.append("   ")
            }
            if (i == offset + 7) out.append(' ')
        }
        out.append(" |")
        for (i in offset until lineEnd) {
            val value = bytes[i].toInt() and 0xFF
            out.append(if (value in 32..126) value.toChar() else '.')
        }
        out.append("|\n")
        offset += 16
    }
    if (bytes.size > shown) out.append("\n… ${bytes.size - shown} more bytes")
    return out.toString()
}

@Composable
fun ApkExplorer(
    viewModel: ELFTraceViewModel,
    archivePath: String?,
    entries: List<ApkEntry>,
    onClose: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val coroutineScope = rememberCoroutineScope()
    val archiveName = archivePath?.substringAfterLast('/') ?: "archive"

    var currentDir by remember(archivePath) { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var xmlView by remember { mutableStateOf<Pair<String, String>?>(null) }
    var fileView by remember { mutableStateOf<Triple<String, ByteArray, Boolean>?>(null) }

    BackHandler(enabled = currentDir.isNotEmpty()) {
        currentDir = currentDir.substringBeforeLast('/', "")
    }

    val listing = remember(entries, currentDir) { listingAt(entries, currentDir) }

    fun openEntry(entry: ApkEntry) {
        val lower = entry.name.lowercase()
        when {
            lower.endsWith(".so") -> {
                busy = true
                viewModel.extractApkEntry(entry.path) { file, error ->
                    busy = false
                    if (file == null) {
                        Toast.makeText(context, error ?: "Failed to extract ${entry.name}", Toast.LENGTH_SHORT).show()
                    } else {
                        viewModel.setApkSource(null)
                        viewModel.loadElf(file.absolutePath, entry.name)
                        viewModel.closeApk()
                        viewModel.navigateTo(Screen.Code)
                    }
                }
            }
            lower.endsWith(".bundle") || lower.endsWith(".hbc") -> {
                busy = true
                viewModel.extractApkEntry(entry.path) { file, error ->
                    busy = false
                    if (file == null) {
                        Toast.makeText(context, error ?: "Failed to extract ${entry.name}", Toast.LENGTH_SHORT).show()
                    } else {
                        viewModel.setApkSource(null)
                        viewModel.loadHermes(file.absolutePath, entry.name)
                        viewModel.closeApk()
                        viewModel.navigateTo(Screen.Code)
                    }
                }
            }
            entry.path.equals("AndroidManifest.xml", ignoreCase = true) ||
                entry.name.equals("AndroidManifest.xml", ignoreCase = true) -> {
                busy = true
                coroutineScope.launch {
                    val xml = withContext(Dispatchers.IO) { viewModel.decodeAxml(entry.path) }
                    busy = false
                    xmlView = entry.path to xml
                }
            }
            else -> {
                busy = true
                viewModel.extractApkEntry(entry.path) { file, error ->
                    busy = false
                    if (file == null) {
                        Toast.makeText(context, error ?: "Failed to extract ${entry.name}", Toast.LENGTH_SHORT).show()
                    } else {
                        coroutineScope.launch {
                            val bytes = withContext(Dispatchers.IO) {
                                try {
                                    file.readBytes()
                                } catch (_: Exception) {
                                    ByteArray(0)
                                }
                            }
                            fileView = Triple(entry.path, bytes, false)
                        }
                    }
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = archiveName,
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${entries.size} files",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
            }
            IconButton(onClick = onClose) {
                Icon(Icons.Default.Close, contentDescription = "Close archive", tint = colors.textSecondary)
            }
        }

        Spacer(Modifier.height(6.dp))

        // Breadcrumb: Root > folder > subfolder
        val segments = currentDir.split('/').filter { it.isNotEmpty() }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .background(colors.surface)
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 8.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Root",
                color = if (segments.isEmpty()) colors.primary else colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                fontWeight = if (segments.isEmpty()) FontWeight.Bold else FontWeight.Normal,
                modifier = Modifier
                    .clip(RoundedCornerShape(4.dp))
                    .clickable { currentDir = "" }
                    .padding(horizontal = 4.dp, vertical = 2.dp)
            )
            segments.forEachIndexed { index, segment ->
                Text(
                    text = " > ",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
                val targetDir = segments.take(index + 1).joinToString("/")
                Text(
                    text = segment,
                    color = if (index == segments.lastIndex) colors.primary else colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    fontWeight = if (index == segments.lastIndex) FontWeight.Bold else FontWeight.Normal,
                    modifier = Modifier
                        .clip(RoundedCornerShape(4.dp))
                        .clickable { currentDir = targetDir }
                        .padding(horizontal = 4.dp, vertical = 2.dp)
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        if (busy) {
            Text(
                text = "Extracting…",
                color = colors.primary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                modifier = Modifier.padding(vertical = 6.dp)
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (currentDir.isNotEmpty()) {
                item(key = "..") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(colors.surface)
                            .clickable { currentDir = currentDir.substringBeforeLast('/', "") }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Default.ArrowUpward,
                            contentDescription = null,
                            tint = colors.textSecondary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(10.dp))
                        Text("..", color = colors.textSecondary, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                    }
                }
            }
            items(listing.folders, key = { "dir:$it" }) { folder ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.surface)
                        .clickable {
                            currentDir = if (currentDir.isEmpty()) folder else "$currentDir/$folder"
                        }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        Icons.Default.Folder,
                        contentDescription = null,
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = folder,
                        color = colors.textPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            items(listing.files, key = { "file:${it.path}" }) { entry ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.surface)
                        .clickable { openEntry(entry) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        Icons.Default.InsertDriveFile,
                        contentDescription = null,
                        tint = colors.textSecondary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = entry.name,
                        color = colors.textPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = formatBytes(entry.uncompressedSize),
                        color = colors.textSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp
                    )
                }
            }
        }
    }

    xmlView?.let { (path, xml) ->
        val crumbs = path
        Dialog(onDismissRequest = { xmlView = null }) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth().heightIn(max = 620.dp)
            ) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = crumbs,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                        IconButton(onClick = { xmlView = null }) {
                            Icon(Icons.Default.Close, contentDescription = "Close", tint = colors.textSecondary)
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    SelectionContainer(Modifier.weight(1f)) {
                        Text(
                            text = xml,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier.verticalScroll(rememberScrollState())
                        )
                    }
                }
            }
        }
    }

    fileView?.let { (path, bytes, showHex) ->
        val crumbs = path
        Dialog(onDismissRequest = { fileView = null }) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.surface,
                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth().heightIn(max = 620.dp)
            ) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = crumbs,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                        IconButton(onClick = { fileView = null }) {
                            Icon(Icons.Default.Close, contentDescription = "Close", tint = colors.textSecondary)
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ModeChip("Text", !showHex) { fileView = Triple(path, bytes, false) }
                        ModeChip("Hex", showHex) { fileView = Triple(path, bytes, true) }
                    }
                    Spacer(Modifier.height(6.dp))
                    val preview = remember(bytes, showHex) {
                        if (showHex) {
                            hexDump(bytes)
                        } else {
                            val shown = minOf(bytes.size, 65536)
                            val text = String(bytes, 0, shown, Charsets.UTF_8)
                            if (bytes.size > shown) "$text\n… ${bytes.size - shown} more bytes" else text
                        }
                    }
                    SelectionContainer(Modifier.weight(1f)) {
                        Text(
                            text = preview,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier.verticalScroll(rememberScrollState())
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ModeChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Text(
        text = label,
        color = if (selected) colors.primary else colors.textSecondary,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.sp,
        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(if (selected) colors.card else colors.surface)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 4.dp)
    )
}
