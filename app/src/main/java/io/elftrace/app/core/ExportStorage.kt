package io.elftrace.app.core

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.provider.Settings
import java.io.File

/**
 * Where full-library exports land.
 *
 * The app ships through GitHub Releases, so it holds MANAGE_EXTERNAL_STORAGE
 * and can write the shared `Download/ELFTrace/` folder with plain `File` I/O on
 * the native side. `Environment.isExternalStorageManager()` is the source of
 * truth for that: until the user grants it in Settings, exports fall back to the
 * app's own external files directory (or cache), which needs no permission and
 * is removed with the app.
 */
object ExportStorage {

    const val FOLDER = "ELFTrace"

    fun hasAllFilesAccess(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.R || Environment.isExternalStorageManager()

    /** Public `Download/ELFTrace/`, or null while all-files access is missing. */
    fun publicDir(): File? {
        if (!hasAllFilesAccess()) return null
        @Suppress("DEPRECATION")
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        return File(downloads, FOLDER)
    }

    /** Public folder when permitted, otherwise the app's own storage. */
    fun targetDir(context: Context): File =
        publicDir() ?: File(context.getExternalFilesDir(null) ?: context.cacheDir, FOLDER)

    fun isUsingFallback(context: Context): Boolean = publicDir() == null

    /** Settings page where all-files access is granted (API 30+). */
    fun accessSettingsIntent(): Intent =
        Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
            .addCategory(Intent.CATEGORY_DEFAULT)
}
