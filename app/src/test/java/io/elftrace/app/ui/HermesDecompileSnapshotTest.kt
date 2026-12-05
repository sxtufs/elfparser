package io.elftrace.app.ui

import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.core.models.PackageHermes
import io.elftrace.app.core.models.PackageHermesFunction
import io.elftrace.app.core.models.PackageHermesPage
import io.elftrace.app.core.models.PackageHermesSummary
import io.elftrace.app.ui.screens.HermesRow
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the Hermes decompile row on the JVM and taps it open, so the JS
 * actually being shown is checked, not only that the composable compiles.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w390dp-h844dp-xhdpi")
class HermesDecompileSnapshotTest {

    @get:Rule
    val compose = createComposeRule()

    private val bundle = PackageHermes(
        name = "assets/index.android.bundle",
        size = 3_418_112,
        summary = PackageHermesSummary(
            version = 96,
            functions = 15_204,
            strings = 41_887,
            roundtrip_identical = true
        )
    )

    private val functions = listOf(
        PackageHermesFunction(
            index = 3,
            name = "add",
            source = "function add(a, b) {\n  return a + b;\n}"
        ),
        PackageHermesFunction(index = 9, name = "greet"),
        PackageHermesFunction(index = 12, name = "loadConfig", error = "function has no trustworthy body")
    )

    private val page = PackageHermesPage(
        functions = functions,
        matched = 2030,
        offset = 0,
        nextOffset = 3,
        trustworthy = 2030,
        totalFunctions = 18_894
    )

    @Test
    fun row_opens_onto_decompiled_source() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesRow(
                            bundle = bundle,
                            selected = true,
                            page = page,
                            loading = false,
                            error = null,
                            onLookup = {}
                        )
                    }
                }
            }
        }
        compose.onNodeWithText("Decompile").performClick()
        compose.onNodeWithText("add", substring = true).assertIsDisplayed()
        compose.onNodeWithText("function has no trustworthy body").assertIsDisplayed()
        // The coverage line has to say how much of the bundle is reachable, so a
        // short list is never read as the whole file.
        compose.onNodeWithText("headers resolved", substring = true).assertIsDisplayed()
        // Every collapsed function carries a "Show" label; opening the first
        // one has to put its JavaScript on screen.
        compose.onAllNodesWithText("Show")[0].performClick()
        compose.onNodeWithText("return a + b", substring = true).assertIsDisplayed()
        snapshot("hermes-row-grown")
    }

    @Test
    fun row_shows_why_a_bundle_failed() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesRow(
                            bundle = bundle,
                            selected = true,
                            page = null,
                            loading = false,
                            error = "unsupported bytecode version 121",
                            onLookup = {}
                        )
                    }
                }
            }
        }
        compose.onNodeWithText("Decompile").performClick()
        compose.onNodeWithText("unsupported bytecode version 121").assertIsDisplayed()
        snapshot("hermes-row-error")
    }

    /**
     * JNI looks the bundle entry points up as
     * `Java_io_elftrace_app_core_JNIBridge_hbcOpen0`, so the declarations have to
     * keep their plain names. An `internal` modifier makes Kotlin mangle them to
     * `hbcOpen0$app`, and opening a bundle then dies with UnsatisfiedLinkError
     * on the device.
     */
    @Test
    fun hbc_native_methods_keep_unmangled_jni_names() {
        val nativeNames = JNIBridge::class.java.declaredMethods
            .filter { java.lang.reflect.Modifier.isNative(it.modifiers) }
            .map { it.name }
            .filter { it.startsWith("hbc") }
            .toSet()
        assertEquals(
            setOf(
                "hbcOpen0", "hbcLastError0", "hbcSummary0", "hbcFunctions0",
                "hbcStrings0", "hbcDisasm0", "hbcDecompile0", "hbcPatchFunction0",
                "hbcPatchString0", "hbcHex0", "hbcBytes0", "hbcClose0",
            ),
            nativeNames,
        )
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
