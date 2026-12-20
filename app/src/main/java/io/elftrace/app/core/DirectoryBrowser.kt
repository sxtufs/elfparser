package io.elftrace.app.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import androidx.core.content.ContextCompat
import java.io.File
import java.io.IOException
import java.util.Locale

fun hasAllFilesAccess(context: Context): Boolean =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Environment.isExternalStorageManager()
    } else {
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_EXTERNAL_STORAGE) ==
            PackageManager.PERMISSION_GRANTED
    }

data class FsEntry(
    val name: String,
    val path: String,
    val isDirectory: Boolean,
    val size: Long,
    val lastModified: Long,
)

data class BrowserState(
    val path: String = "",
    val entries: List<FsEntry> = emptyList(),
    val loading: Boolean = false,
    val error: String? = null,
)

enum class BrowseFileKind { Elf, Hermes, Archive, Unsupported }

fun classifyBrowseFile(name: String): BrowseFileKind {
    val lower = name.lowercase()
    return when {
        lower.endsWith(".so") -> BrowseFileKind.Elf
        lower.endsWith(".apk") || lower.endsWith(".zip") -> BrowseFileKind.Archive
        lower.endsWith(".bundle") || lower.endsWith(".hbc") -> BrowseFileKind.Hermes
        else -> BrowseFileKind.Unsupported
    }
}

fun listDirectory(dir: File): Result<List<FsEntry>> = try {
    val children = dir.listFiles()
        ?: return Result.failure(
            IOException(
                if (dir.exists()) "Cannot read ${dir.absolutePath}"
                else "Folder no longer exists: ${dir.absolutePath}"
            )
        )
    val entries = children
        .mapNotNull { child ->
            val name = child.name
            if (name.isEmpty() || name.startsWith(".")) return@mapNotNull null
            val isDir = child.isDirectory
            FsEntry(
                name = name,
                path = child.absolutePath,
                isDirectory = isDir,
                size = if (isDir) 0L else child.length(),
                lastModified = child.lastModified(),
            )
        }
        .sortedWith(compareBy<FsEntry>({ !it.isDirectory }, { it.name.lowercase() }, { it.name }))
    Result.success(entries)
} catch (e: SecurityException) {
    Result.failure(IOException("Permission denied: ${dir.absolutePath}", e))
} catch (e: IOException) {
    Result.failure(e)
}

fun defaultBrowseDirectory(rootPath: String): String {
    val root = File(rootPath)
    val download = File(root, "Download")
    return if (download.isDirectory) download.absolutePath else root.absolutePath
}

fun deviceBrowseRoot(): String = try {
    Environment.getExternalStorageDirectory()?.absolutePath ?: "/storage/emulated/0"
} catch (_: Throwable) {
    "/storage/emulated/0"
}

fun parentDirectory(path: String): String? {
    if (path.isEmpty() || path == "/") return null
    val parent = File(path).parent
    if (parent == null || parent == path) return null
    return parent
}

fun formatFsSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0))
    else -> String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0))
}
