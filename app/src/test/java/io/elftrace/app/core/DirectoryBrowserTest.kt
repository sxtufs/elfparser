package io.elftrace.app.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class DirectoryBrowserTest {
    @Test
    fun classifiesSupportedFilesCaseInsensitively() {
        assertEquals(BrowseFileKind.Elf, classifyBrowseFile("libnative.so"))
        assertEquals(BrowseFileKind.Elf, classifyBrowseFile("LIBX.SO"))
        assertEquals(BrowseFileKind.Archive, classifyBrowseFile("app.apk"))
        assertEquals(BrowseFileKind.Archive, classifyBrowseFile("bundle.zip"))
        assertEquals(BrowseFileKind.Hermes, classifyBrowseFile("index.android.bundle"))
        assertEquals(BrowseFileKind.Hermes, classifyBrowseFile("main.hbc"))
        assertEquals(BrowseFileKind.Unsupported, classifyBrowseFile("notes.txt"))
        assertEquals(BrowseFileKind.Unsupported, classifyBrowseFile("archive.apks"))
    }

    @Test
    fun listsFoldersFirstAndHidesDotEntries() {
        val root = Files.createTempDirectory("browser-test").toFile()
        try {
            File(root, "zeta").mkdirs()
            File(root, "Alpha").mkdirs()
            File(root, "lib.so").writeBytes(ByteArray(2048))
            File(root, "readme.txt").writeText("hi")
            File(root, ".hidden").writeText("secret")

            val entries = listDirectory(root).getOrThrow()

            assertEquals(listOf("Alpha", "zeta", "lib.so", "readme.txt"), entries.map { it.name })
            assertTrue(entries[0].isDirectory)
            assertTrue(entries[1].isDirectory)
            assertEquals(".hidden", File(root, ".hidden").name)
            assertEquals(2048L, entries.first { it.name == "lib.so" }.size)
            assertTrue(entries.none { it.name == ".hidden" })
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun missingDirectoryReturnsFailure() {
        val missing = File("/tmp/elftrace-missing-${System.nanoTime()}")
        val result = listDirectory(missing)
        assertTrue(result.isFailure)
        assertNotNull(result.exceptionOrNull())
    }

    @Test
    fun defaultDirectoryPrefersDownloadWhenPresent() {
        val root = Files.createTempDirectory("browser-default").toFile()
        try {
            assertEquals(root.absolutePath, defaultBrowseDirectory(root.absolutePath))
            val download = File(root, "Download")
            download.mkdirs()
            assertEquals(download.absolutePath, defaultBrowseDirectory(root.absolutePath))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun parentDirectoryStopsAtRoot() {
        assertNull(parentDirectory("/"))
        assertNull(parentDirectory(""))
        assertEquals("/storage/emulated/0", parentDirectory("/storage/emulated/0/Download"))
        assertEquals("/", parentDirectory("/storage"))
    }

    @Test
    fun formatsFileSizes() {
        assertEquals("512 B", formatFsSize(512))
        assertEquals("1.0 KB", formatFsSize(1024))
        assertEquals("1.5 MB", formatFsSize(1024L * 1024L + 512L * 1024L))
        assertEquals("2.00 GB", formatFsSize(2L * 1024L * 1024L * 1024L))
    }
}
