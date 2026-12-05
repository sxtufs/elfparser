package io.elftrace.app.ui

import android.graphics.Bitmap
import android.graphics.Typeface
import android.text.InputType
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.FrameLayout
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.AbstractComposeView
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import io.elftrace.app.core.JNIBridge
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunction
import io.elftrace.app.core.models.PackageHermes
import io.elftrace.app.core.models.PackageHermesFunction
import io.elftrace.app.core.models.PackageHermesPage
import io.elftrace.app.core.models.PackageHermesSummary
import io.elftrace.app.ui.screens.CODE_CHUNK_LINES
import io.elftrace.app.ui.screens.HermesCompactFilter
import io.elftrace.app.ui.screens.HermesCompactValueField
import io.elftrace.app.ui.screens.HermesPatchEditor
import io.elftrace.app.ui.screens.HermesRow
import io.elftrace.app.ui.screens.chunkCode
import io.elftrace.app.ui.screens.findMatches
import io.elftrace.app.ui.screens.lineOf
import io.elftrace.app.ui.screens.dialogWindow
import io.elftrace.app.ui.theme.DarkThemeColors
import io.elftrace.app.ui.theme.ELFTraceTheme
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowDialog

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
                "hbcStrings0", "hbcStringXrefs0", "hbcDisasm0", "hbcDecompile0",
                "hbcPatchFunction0", "hbcPatchString0", "hbcHex0", "hbcBytes0", "hbcClose0",
            ),
            nativeNames,
        )
    }

    /**
     * A 50 KB Hermes function decompiles to hundreds of KB, and laying that out
     * as one Text froze the Code tab until Android raised an ANR. The tab now
     * draws blocks of [CODE_CHUNK_LINES] lines, so the split has to keep every
     * line in order and a search hit has to resolve to the block holding it.
     */
    @Test
    fun decompiled_code_is_split_into_lazily_measured_blocks() {
        val lineCount = 501
        val lines = (0 until lineCount - 1).map { "loc_$it:" } + "  call needle()"
        val text = lines.joinToString("\n")

        val chunks = chunkCode(text)
        assertEquals((lineCount + CODE_CHUNK_LINES - 1) / CODE_CHUNK_LINES, chunks.size)
        assertEquals(text, chunks.joinToString("\n"))
        assertEquals(lineCount, chunks.sumOf { it.lines().size })

        val offset = text.indexOf("needle")
        val line = lineOf(text, offset)
        assertEquals(lineCount - 1, line)
        assertEquals(chunks.lastIndex, line / CODE_CHUNK_LINES)
        assertEquals(listOf(offset), findMatches(text, "NEEDLE"))
    }

    /**
     * The string table's filter sits above a fixed-height list, so it has to be
     * one 40 dp line. The OutlinedTextField it replaced carried a floating
     * label and was ~64 dp tall, which pushed string rows off screen behind the
     * keyboard.
     */
    @Test
    fun string_filter_is_one_compact_line() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesCompactFilter(query = "str_", onQueryChange = {})
                    }
                }
            }
        }
        val field = compose.onNodeWithContentDescription("Filter strings").assertIsDisplayed()
        val expectedPx = with(compose.density) { 40.dp.toPx() }
        assertEquals(expectedPx.toDouble(), field.fetchSemanticsNode().size.height.toDouble(), 1.0)
        compose.onNodeWithContentDescription("Clear filter").assertIsDisplayed()
        snapshot("hermes-string-filter")
    }

    /**
     * The HASM editor was a bottom sheet, where the keyboard sat over Cancel and
     * Apply patch. It is a full-screen dialog now: both actions stay in the top
     * bar and the editor takes the rest of the screen.
     */
    @Test
    fun hasm_editor_is_full_screen_with_its_actions_in_the_top_bar() {
        compose.setContent {
            ELFTraceTheme {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("global").assertIsDisplayed()
        compose.onNodeWithText("Cancel").assertIsDisplayed()
        compose.onNodeWithText("Apply patch").assertIsDisplayed()
        compose.onNodeWithContentDescription("HASM source").assertIsDisplayed()

        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onNode(isDialog()).captureToImage().asAndroidBitmap()
        File(dir, "hermes-hasm-editor.png").outputStream().use {
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
    }

    /**
     * The patch value field now shares the filter's one-line shape. It used to
     * be an OutlinedTextField with a floating label (~64 dp), which pushed the
     * string rows off screen once the keyboard opened.
     */
    @Test
    fun string_value_field_is_one_compact_line() {
        compose.setContent {
            ELFTraceTheme {
                Surface(color = DarkThemeColors.bg) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        HermesCompactValueField(
                            label = "New value · #12",
                            value = "hello",
                            isError = false,
                            onValueChange = {}
                        )
                    }
                }
            }
        }
        val field = compose.onNodeWithContentDescription("New value · #12").assertIsDisplayed()
        val expectedPx = with(compose.density) { 44.dp.toPx() }
        assertEquals(expectedPx.toDouble(), field.fetchSemanticsNode().size.height.toDouble(), 1.0)
        compose.onNodeWithText("New value · #12", useUnmergedTree = true).assertIsDisplayed()
        snapshot("hermes-string-value-field")
    }

    /**
     * The header keeps a single primary action: Cancel is muted, and the old
     * always-on helper sentence is gone so the editor starts right under the bar.
     */
    @Test
    fun hasm_editor_top_bar_keeps_only_apply_patch_as_primary() {
        compose.setContent {
            ELFTraceTheme {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Cancel").assertIsDisplayed()
        compose.onNodeWithText("Apply patch").assertIsDisplayed()
        compose.onNodeWithText("HASM is assembled and re-parsed before it is kept.")
            .assertDoesNotExist()
    }

    /**
     * A failed assemble is the only thing that puts a banner under the top bar.
     */
    @Test
    fun hasm_editor_shows_an_error_banner_only_after_a_failed_apply() {
        compose.setContent {
            ELFTraceTheme {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, onError -> onError("unexpected token at line 2") },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("unexpected token at line 2").assertDoesNotExist()
        compose.onNodeWithText("Apply patch").performClick()
        compose.onNodeWithText("unexpected token at line 2").assertIsDisplayed()
    }

    /**
     * `global` is a 50 KB function, ~10k HASM lines. The Compose text field laid
     * every line out through the Compose text stack and the editor ANRed on
     * open; the editor is a platform EditText now, one android.text.Layout that
     * scrolls inside itself.
     */
    @Test
    fun hasm_editor_opens_a_50k_function_in_one_edit_text() {
        val hasm = (0 until 12_000).joinToString("\n") { "LoadConstUInt8 r${it % 8}, $it" }
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(id = 4, name = "global", hasm = hasm),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Apply patch").assertIsDisplayed()

        val editor = requireNotNull(findView(dialogDecorView(), EditText::class.java)) { "HASM editor" }
        assertEquals(hasm.length, editor.text.length)
        assertEquals(Typeface.MONOSPACE, editor.typeface)
        assertFalse(editor.isSingleLine)
        assertTrue(editor.inputType and InputType.TYPE_TEXT_FLAG_MULTI_LINE != 0)
        assertTrue(editor.inputType and InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS != 0)
    }

    /**
     * The dialog has its own window, so the bar-icon appearance is applied to
     * that window, and the view it is read from has to live inside the dialog.
     * Read above the Dialog call, LocalView is the activity's own view and no
     * dialog window is above it, so day mode kept white icons on a light bar.
     */
    @Test
    fun hasm_editor_resolves_the_window_of_its_own_dialog() {
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Apply patch").assertIsDisplayed()

        val window = requireNotNull(requireNotNull(ShadowDialog.getLatestDialog()).window)
        val content = requireNotNull(findView(window.decorView, AbstractComposeView::class.java))
        assertSame(window, content.dialogWindow())

        val activitySide = FrameLayout(RuntimeEnvironment.getApplication())
        activitySide.addView(View(activitySide.context))
        assertNull(activitySide.dialogWindow())
        assertNull(activitySide.getChildAt(0).dialogWindow())
    }

    /** Day mode means dark bar icons, which the dialog window has to be told. */
    @Test
    fun hasm_editor_lightens_the_status_bar_icons_in_day_mode() {
        compose.setContent {
            ELFTraceTheme(darkTheme = false) {
                HermesPatchEditor(
                    function = HermesFunction(id = 4, name = "global", size = 50166),
                    disassembly = HermesDisassembly(
                        id = 4,
                        name = "global",
                        hasm = "LoadConstUInt8 r0, 1\nRet r0"
                    ),
                    busy = false,
                    onApply = { _, _ -> },
                    onDismiss = {}
                )
            }
        }
        compose.onNodeWithText("Apply patch").assertIsDisplayed()

        val window = requireNotNull(requireNotNull(ShadowDialog.getLatestDialog()).window)
        assertTrue(WindowCompat.getInsetsController(window, window.decorView).isAppearanceLightStatusBars)
    }

    private fun dialogDecorView(): View =
        requireNotNull(requireNotNull(ShadowDialog.getLatestDialog()).window).decorView

    private fun <T : View> findView(root: View, type: Class<T>): T? {
        if (type.isInstance(root)) return type.cast(root)
        if (root is ViewGroup) {
            for (index in 0 until root.childCount) {
                findView(root.getChildAt(index), type)?.let { return it }
            }
        }
        return null
    }

    private fun snapshot(name: String) {
        val dir = File("build/reports/screenshots").apply { mkdirs() }
        val bitmap = compose.onRoot().captureToImage().asAndroidBitmap()
        File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
