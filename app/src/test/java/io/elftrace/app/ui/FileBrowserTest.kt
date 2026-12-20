package io.elftrace.app.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.BrowserState
import io.elftrace.app.core.FsEntry
import io.elftrace.app.ui.screens.ApkSessionBanner
import io.elftrace.app.ui.screens.NativeFileBrowser
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FileBrowserTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun bannerShowsArchiveAndActions() {
        var toggled = 0
        var changed = 0
        var closed = 0
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    ApkSessionBanner(
                        archiveName = "libapp.apk",
                        entryCount = 42,
                        viewingTree = false,
                        onToggleTree = { toggled++ },
                        onChangeApk = { changed++ },
                        onClose = { closed++ }
                    )
                }
            }
        }
        compose.waitForIdle()

        compose.onNodeWithText("libapp.apk").assertIsDisplayed()
        compose.onNodeWithText("42 entries · tap to open APK tree").assertIsDisplayed()
        compose.onNodeWithText("Change APK").performClick()
        compose.onNodeWithContentDescription("Close APK session").performClick()
        compose.onNodeWithText("libapp.apk").performClick()

        assertEquals(1, changed)
        assertEquals(1, closed)
        assertEquals(1, toggled)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun browserGateRequestsAllFilesAccess() {
        var requested = 0
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    NativeFileBrowser(
                        state = BrowserState(),
                        hasAccess = false,
                        onRequestAccess = { requested++ },
                        onUp = {},
                        onRefresh = {},
                        onOpenDefault = {},
                        onPick = {},
                        listHeight = 205.dp,
                        modifier = Modifier.fillMaxWidth().padding(12.dp)
                    )
                }
            }
        }
        compose.waitForIdle()

        compose.onNodeWithText("Allow file access to browse storage").assertIsDisplayed()
        compose.onNodeWithText("Grant All files access").performClick()
        assertEquals(1, requested)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun browserErrorOffersRetry() {
        var refreshed = 0
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    NativeFileBrowser(
                        state = BrowserState(path = "/storage/emulated/0/Download", error = "Permission denied"),
                        hasAccess = true,
                        onRequestAccess = {},
                        onUp = {},
                        onRefresh = { refreshed++ },
                        onOpenDefault = {},
                        onPick = {},
                        listHeight = 205.dp,
                        modifier = Modifier.fillMaxWidth().padding(12.dp)
                    )
                }
            }
        }
        compose.waitForIdle()

        compose.onNodeWithText("Cannot open this folder").assertIsDisplayed()
        compose.onNodeWithText("Permission denied").assertIsDisplayed()
        compose.onNodeWithText("Retry").performClick()
        assertEquals(1, refreshed)
    }

    @Test
    @Config(qualifiers = "w360dp-h800dp-xhdpi")
    fun browserListsFoldersAndSelectsSupportedFiles() {
        var picked: String? = null
        val state = BrowserState(
            path = "/storage/emulated/0/Download",
            entries = listOf(
                FsEntry("lib", "/storage/emulated/0/Download/lib", true, 0L, 0L),
                FsEntry("libapp.so", "/storage/emulated/0/Download/libapp.so", false, 2048L, 0L),
                FsEntry("notes.txt", "/storage/emulated/0/Download/notes.txt", false, 12L, 0L)
            )
        )
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    NativeFileBrowser(
                        state = state,
                        hasAccess = true,
                        onRequestAccess = {},
                        onUp = {},
                        onRefresh = {},
                        onOpenDefault = {},
                        onPick = { picked = it.name },
                        listHeight = 205.dp,
                        modifier = Modifier.fillMaxWidth().padding(12.dp)
                    )
                }
            }
        }
        compose.waitForIdle()

        compose.onNodeWithText("libapp.so").assertIsDisplayed()
        compose.onNodeWithText("2.0 KB").assertIsDisplayed()
        compose.onNodeWithText("notes.txt").assertIsDisplayed()
        compose.onNodeWithText("libapp.so").performClick()
        assertEquals("libapp.so", picked)
    }
}
