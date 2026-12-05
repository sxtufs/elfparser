package io.elftrace.app.ui.screens

import android.graphics.Typeface
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.Window
import android.widget.EditText
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.TextFields
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import androidx.core.widget.addTextChangedListener
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunction
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.core.models.HermesRow
import io.elftrace.app.core.models.HermesString
import io.elftrace.app.core.models.HermesStringXref
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.ELFTraceViewModel.SaveOutcome
import kotlinx.coroutines.delay

/**
 * Hermes bytecode in the Code tab: the selected function's HASM, with a patch
 * sheet that assembles edits back into the bundle.
 *
 * HASM is a list of instructions decoded out of the function body, so it uses
 * the disassembly row shape: offset, mnemonic, operands. Nothing here refers to
 * an ELF address or an emulator, which is why it is its own screen.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HermesDisasmScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val summary by viewModel.hermesSummary.collectAsState()
    val selected by viewModel.hermesSelected.collectAsState()
    val disasm by viewModel.hermesDisasm.collectAsState()
    val busy by viewModel.hermesBusy.collectAsState()
    val context = LocalContext.current
    var editing by remember { mutableStateOf(false) }
    var patchingString by remember { mutableStateOf(false) }

    val fn = selected
    val dis = disasm

    Column(modifier = Modifier.fillMaxSize()) {
        if (summary == null) {
            Column(modifier = Modifier.padding(12.dp)) {
                Eyebrow("NO BUNDLE")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Open a .bundle or .hbc file in Files to read its functions.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
            return@Column
        }

        // Header: the function identity, then the two document-level actions.
        Column(modifier = Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, top = 8.dp)) {
            Text(
                text = fn?.name?.ifBlank { "fn_${fn.id}" } ?: "No function selected",
                fontFamily = FontFamily.Monospace,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = fn?.let {
                    "fn #${it.id} · ${it.paramCount} params · ${it.registers} regs · ${it.size} B"
                } ?: summary?.file.orEmpty(),
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = colors.textSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                HermesAction(
                    label = "Edit HASM",
                    icon = Icons.Default.Edit,
                    enabled = fn != null && dis != null && !busy,
                    accent = true,
                    onClick = { editing = true }
                )
                HermesAction(
                    label = "Patch string",
                    icon = Icons.Default.TextFields,
                    enabled = !busy,
                    onClick = { patchingString = true }
                )
                HermesAction(
                    label = "Export .bundle",
                    icon = Icons.Default.FileDownload,
                    enabled = !busy,
                    onClick = {
                        viewModel.exportHermesBundle(context) { outcome ->
                            when (outcome) {
                                is SaveOutcome.Public ->
                                    Toast.makeText(context, "Saved to ${outcome.path}", Toast.LENGTH_LONG).show()
                                SaveOutcome.Failed ->
                                    Toast.makeText(context, "Failed to export bundle", Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                )
            }
        }
        Spacer(Modifier.height(6.dp))

        when {
            dis != null -> SelectionContainer(modifier = Modifier.fillMaxSize()) {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    flingBehavior = rememberMomentumFlingBehavior(),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(items = dis.rows, key = { it.offset }, contentType = { "hasm" }) { row ->
                        HermesInstructionRow(base = dis.baseOffset, row = row) { editing = true }
                    }
                }
            }

            busy -> Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = colors.primary, modifier = Modifier.size(24.dp))
            }

            else -> Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 24.dp)) {
                Eyebrow("NO FUNCTION")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Pick a function in Files to read its bytecode.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
        }
    }

    if (editing && fn != null && dis != null) {
        HermesPatchEditor(
            function = fn,
            disassembly = dis,
            busy = busy,
            onApply = { hasm, onResult -> viewModel.patchHermesFunction(fn.id, hasm, onResult) },
            onDismiss = { editing = false }
        )
    }

    if (patchingString) {
        HermesStringPatchSheet(viewModel = viewModel, onDismiss = { patchingString = false })
    }
}

/** One HASM instruction: offset, mnemonic, operands; tap opens the patch sheet. */
@Composable
private fun HermesInstructionRow(base: Long, row: HermesRow, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(4.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "0x${"%08X".format(base + row.offset)}",
            color = colors.address,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            modifier = Modifier.width(92.dp)
        )
        Text(
            text = row.mnemonic,
            color = colors.mnemonic,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.width(152.dp)
        )
        Spacer(Modifier.width(8.dp))
        Text(
            text = row.operands,
            color = colors.operands,
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
    }
}

/**
 * The window of the dialog the current content is drawn in, or null outside a
 * dialog. Must be called from inside the dialog's content: an activity view has
 * no dialog above it, and resolving from there silently returns null.
 */
@Composable
private fun rememberDialogWindow(): Window? {
    val view = LocalView.current
    return remember(view) { view.dialogWindow() }
}

/** Walk up from [this] view to the dialog that owns it, if any. */
internal fun View.dialogWindow(): Window? {
    var current: View? = this
    while (current != null) {
        if (current is DialogWindowProvider) return current.window
        current = current.parent as? View
    }
    return null
}

/**
 * Edit the whole function's HASM full screen. The top bar keeps Cancel and
 * Apply patch above the keyboard, so both actions stay in reach while typing;
 * the editor fills the rest of the screen and shrinks with the IME. The native
 * side re-parses the patched bundle before keeping it, so a refused edit leaves
 * the bundle exactly as it was.
 */
@Composable
internal fun HermesPatchEditor(
    function: HermesFunction,
    disassembly: HermesDisassembly,
    busy: Boolean,
    onApply: (hasm: String, onResult: (String?) -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    var hasm by remember(function.id) { mutableStateOf(disassembly.hasm) }
    var error by remember(function.id) { mutableStateOf<String?>(null) }

    Dialog(
        onDismissRequest = { if (!busy) onDismiss() },
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = !busy,
            decorFitsSystemWindows = false
        )
    ) {
        // The dialog is its own window, so the activity's bar-icon setting does
        // not reach it: without this the status bar keeps white icons over the
        // day-mode background and the clock disappears. The view has to be read
        // inside the content — read above the Dialog call, LocalView is the
        // activity's own view and there is no dialog window above it at all.
        val dialogWindow = rememberDialogWindow()
        SideEffect {
            dialogWindow?.let { window ->
                WindowCompat.getInsetsController(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !colors.isDark
                    isAppearanceLightNavigationBars = !colors.isDark
                }
            }
        }
        Surface(modifier = Modifier.fillMaxSize(), color = colors.bg) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .imePadding()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 4.dp, end = 8.dp, top = 6.dp, bottom = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(
                        onClick = { if (!busy) onDismiss() },
                        enabled = !busy,
                        modifier = Modifier.height(36.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = colors.textSecondary,
                            disabledContentColor = colors.textSecondary.copy(alpha = 0.5f)
                        )
                    ) {
                        Text("Cancel", fontSize = 12.5.sp, fontWeight = FontWeight.Normal)
                    }
                    Text(
                        text = function.name.ifBlank { "fn_${function.id}" },
                        modifier = Modifier
                            .weight(1f)
                            .padding(horizontal = 8.dp),
                        textAlign = TextAlign.Center,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Button(
                        onClick = {
                            onApply(hasm) { reason ->
                                if (reason == null) {
                                    Toast.makeText(context, "Patched ${function.name.ifBlank { "function" }}", Toast.LENGTH_SHORT).show()
                                    onDismiss()
                                } else {
                                    error = reason
                                }
                            }
                        },
                        enabled = !busy,
                        shape = RoundedCornerShape(9.dp),
                        contentPadding = PaddingValues(horizontal = 14.dp),
                        modifier = Modifier.height(36.dp)
                    ) {
                        if (busy) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(14.dp),
                                strokeWidth = 2.dp,
                                color = colors.bg
                            )
                        } else {
                            Text("Apply patch", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                val errorText = error
                if (errorText != null) {
                    Text(
                        text = errorText,
                        color = colors.fault,
                        fontSize = 10.5.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .padding(start = 14.dp, end = 14.dp, bottom = 6.dp)
                            .semantics { liveRegion = LiveRegionMode.Polite }
                    )
                }

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .padding(start = 10.dp, end = 10.dp, bottom = 10.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .background(colors.card)
                        .border(
                            1.dp,
                            if (error != null) colors.fault else colors.border,
                            RoundedCornerShape(9.dp)
                        )
                ) {
                    // A platform EditText, not a Compose text field: BasicTextField
                    // lays every line out through the Compose text stack, so the
                    // 50 KB `global` function (~10k HASM lines) froze the main
                    // thread long enough to ANR when the editor opened. EditText
                    // builds one android.text.Layout and scrolls inside itself.
                    val editorPad = with(LocalDensity.current) { 10.dp.roundToPx() }
                    val textColor = colors.textPrimary.toArgb()
                    AndroidView(
                        factory = { ctx ->
                            EditText(ctx).apply {
                                background = null
                                typeface = Typeface.MONOSPACE
                                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                                setTextColor(textColor)
                                gravity = Gravity.TOP or Gravity.START
                                inputType = InputType.TYPE_CLASS_TEXT or
                                    InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                                isSingleLine = false
                                // One instruction stays one line: long HASM rows
                                // scroll sideways instead of wrapping.
                                setHorizontallyScrolling(true)
                                isHorizontalScrollBarEnabled = true
                                scrollBarStyle = View.SCROLLBARS_INSIDE_INSET
                                setPadding(editorPad, editorPad, editorPad, editorPad)
                                setText(hasm)
                                setSelection(0)
                                post { scrollTo(0, 0) }
                                addTextChangedListener(afterTextChanged = { edited ->
                                    val next = edited?.toString().orEmpty()
                                    if (next != hasm) {
                                        hasm = next
                                        error = null
                                    }
                                })
                            }
                        },
                        modifier = Modifier
                            .fillMaxSize()
                            .semantics { contentDescription = "HASM source" }
                    )
                }
            }
        }
    }
}

/**
 * Patch the in-place string table. Strings carry module names, property keys
 * and literals, so editing one changes a label without touching any function
 * body. The native side re-parses the patched buffer before keeping it, the
 * same guard the HASM sheet relies on.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HermesStringPatchSheet(viewModel: ELFTraceViewModel, onDismiss: () -> Unit) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val busy by viewModel.hermesBusy.collectAsState()
    val rows by viewModel.hermesStrings.collectAsState()
    val total by viewModel.hermesStringTotal.collectAsState()
    var query by remember { mutableStateOf("") }
    var picked by remember { mutableStateOf<HermesString?>(null) }
    var text by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    // The native side owns the filter, so each change is a decode over the
    // table; a short debounce keeps typing smooth on large bundles.
    LaunchedEffect(query) {
        delay(180)
        viewModel.loadHermesStrings(query)
    }

    ModalBottomSheet(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = colors.surface,
        tonalElevation = 0.dp,
        shape = RoundedCornerShape(20.dp),
        sheetMaxWidth = BottomSheetDefaults.SheetMaxWidth,
        dragHandle = null
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .padding(top = 12.dp, bottom = 12.dp)
        ) {
            Text(
                text = "String table",
                fontFamily = FontFamily.Monospace,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary
            )
            Spacer(Modifier.height(10.dp))

            HermesCompactFilter(
                query = query,
                onQueryChange = {
                    query = it
                    error = null
                }
            )
            Spacer(Modifier.height(8.dp))

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(196.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(colors.card)
                    .border(1.dp, colors.border, RoundedCornerShape(8.dp))
            ) {
                if (rows.isEmpty()) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text(
                            text = when {
                                busy -> "Reading the string table…"
                                query.isNotBlank() -> "No strings match \"$query\""
                                else -> "This bundle has no strings"
                            },
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize().padding(vertical = 2.dp),
                        flingBehavior = rememberMomentumFlingBehavior()
                    ) {
                        items(items = rows, key = { it.id }, contentType = { "hbc-string" }) { s ->
                            HermesStringRow(
                                string = s,
                                selected = picked?.id == s.id,
                                onClick = {
                                    picked = s
                                    text = s.value
                                    error = null
                                }
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = if (total > rows.size) "${rows.size} of $total strings" else "$total strings",
                color = colors.textSecondary,
                fontSize = 10.5.sp,
                modifier = Modifier.padding(horizontal = 2.dp)
            )

            if (picked != null) {
                Spacer(Modifier.height(8.dp))
                HermesCompactValueField(
                    label = "New value · #${picked!!.id}",
                    value = text,
                    isError = error != null,
                    onValueChange = {
                        text = it
                        error = null
                    }
                )
                XrefLink(
                    label = "XREFs · #${picked!!.id}",
                    onClick = { viewModel.loadHermesStringXrefs(picked!!) }
                )
            }
            if (error != null) {
                Spacer(Modifier.height(6.dp))
                Text(text = error!!, color = colors.fault, fontSize = 12.sp)
            }
            Spacer(Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.End
            ) {
                Spacer(Modifier.weight(1f))
                OutlinedButton(
                    onClick = onDismiss,
                    enabled = !busy,
                    shape = RoundedCornerShape(9.dp),
                    contentPadding = PaddingValues(horizontal = 18.dp, vertical = 8.dp)
                ) {
                    Text("Close", fontSize = 12.sp)
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = {
                        val target = picked ?: return@Button
                        viewModel.patchHermesString(target.id, text) { reason ->
                            if (reason == null) {
                                picked = target.copy(value = text)
                                Toast.makeText(context, "Patched string #${target.id}", Toast.LENGTH_SHORT).show()
                                viewModel.loadHermesStrings(query)
                            } else {
                                error = reason
                            }
                        }
                    },
                    enabled = !busy && picked != null && text != picked?.value && text.isNotBlank(),
                    shape = RoundedCornerShape(9.dp),
                    contentPadding = PaddingValues(horizontal = 18.dp, vertical = 8.dp)
                ) {
                    if (busy) {
                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.bg)
                    } else {
                        Text("Patch string", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }

    val xrefTarget by viewModel.hermesXrefString.collectAsState()
    if (xrefTarget != null) {
        HermesStringXrefDialog(
            viewModel = viewModel,
            onDismiss = { viewModel.clearHermesStringXrefs() },
            onJump = { ref ->
                // The xref clears its own state on the way out, so this only
                // has to close the sheet it was opened from.
                viewModel.openHermesXref(ref)
                onDismiss()
            }
        )
    }
}

/**
 * The affordance that opens a string's xrefs: a small teal label under the row
 * it belongs to, so it never competes with the patch button.
 */
@Composable
internal fun XrefLink(label: String, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Text(
        text = label,
        color = colors.primary,
        fontFamily = FontFamily.Monospace,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .padding(start = 2.dp, top = 6.dp)
            .clip(RoundedCornerShape(6.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 4.dp)
            .semantics { contentDescription = "Show cross-references" }
    )
}

/**
 * Which functions load one string, and the instruction that loads it. Tapping a
 * row jumps to that function in Code > Disasm. The native side scans every
 * function the first time and caches the index per bundle, so only the first
 * string opened on a bundle waits on the spinner.
 */
@Composable
internal fun HermesStringXrefDialog(
    viewModel: ELFTraceViewModel,
    onDismiss: () -> Unit,
    onJump: (HermesStringXref) -> Unit
) {
    val colors = LocalELFTraceColors.current
    val string by viewModel.hermesXrefString.collectAsState()
    val xrefs by viewModel.hermesXrefs.collectAsState()
    val busy by viewModel.hermesXrefsBusy.collectAsState()
    val target = string ?: return

    val title = when {
        busy -> "Cross-References"
        xrefs.isEmpty() -> "No Cross-References"
        xrefs.size == 1 -> "1 Cross-Reference"
        else -> "${xrefs.size} Cross-References"
    }

    AlertDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp)
                .heightIn(max = dialogMaxHeight())
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 8.dp)
            ) {
                Text(title, color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(4.dp))
                Text(
                    "\"${target.value}\"",
                    color = colors.textPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    "string #${target.id}",
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))

                when {
                    busy -> Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = colors.primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            "Scanning function bytecode…",
                            color = colors.textSecondary,
                            fontSize = 12.sp
                        )
                    }

                    xrefs.isEmpty() -> Text(
                        "No instruction in this bundle loads this string.",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )

                    else -> LazyColumn(
                        modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                        flingBehavior = rememberMomentumFlingBehavior(),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        items(
                            items = xrefs,
                            key = { "${it.functionId}:${it.offset}" },
                            contentType = { "hbc-xref" }
                        ) { ref ->
                            Surface(
                                color = colors.card,
                                shape = RoundedCornerShape(8.dp),
                                border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable(
                                        onClickLabel = "Open ${ref.name}",
                                        onClick = { onJump(ref) }
                                    )
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                                    Text(
                                        ref.name,
                                        color = colors.primary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        "${ref.opcode}  ·  0x${"%08X".format(ref.offset)}",
                                        color = colors.textPrimary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 10.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }

                DialogFooter {
                    DialogCloseButton(onClick = onDismiss)
                }
            }
        }
    }
}

/**
 * One-line search field with the Files search bar's shape: 40 dp tall, no
 * floating label, so the string list keeps more rows visible above the
 * keyboard. The native side filters, so this only carries the query.
 */
@Composable
internal fun HermesCompactFilter(query: String, onQueryChange: (String) -> Unit) {
    val colors = LocalELFTraceColors.current
    var focused by remember { mutableStateOf(false) }

    BasicTextField(
        value = query,
        onValueChange = onQueryChange,
        singleLine = true,
        textStyle = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 12.5.sp,
            color = colors.textPrimary
        ),
        cursorBrush = SolidColor(colors.primary),
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        modifier = Modifier
            .fillMaxWidth()
            .height(40.dp)
            .onFocusChanged { focused = it.isFocused }
            .semantics { contentDescription = "Filter strings" },
        decorationBox = { inner ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(10.dp))
                    .background(colors.card)
                    .border(
                        1.dp,
                        if (focused) colors.primary else colors.border,
                        RoundedCornerShape(10.dp)
                    )
                    .padding(start = 10.dp, end = 2.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    Icons.Default.Search,
                    contentDescription = null,
                    tint = if (focused) colors.primary else colors.textSecondary,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(8.dp))
                Box(
                    modifier = Modifier.weight(1f),
                    contentAlignment = Alignment.CenterStart
                ) {
                    if (query.isEmpty()) {
                        Text(
                            text = "Filter strings",
                            color = colors.textSecondary,
                            fontSize = 12.5.sp,
                            maxLines = 1
                        )
                    }
                    inner()
                }
                if (query.isNotEmpty()) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { onQueryChange("") },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            Icons.Default.Close,
                            contentDescription = "Clear filter",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }
    )
}

/**
 * The patch value editor, shaped like the filter above it: one 44 dp line with
 * the string's label inline, so the string list keeps its rows above the
 * keyboard instead of losing them to a tall outlined field.
 */
@Composable
internal fun HermesCompactValueField(
    label: String,
    value: String,
    isError: Boolean,
    onValueChange: (String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    var focused by remember { mutableStateOf(false) }
    val borderColor = when {
        isError -> colors.fault
        focused -> colors.primary
        else -> colors.border
    }

    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        textStyle = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 12.5.sp,
            color = colors.textPrimary
        ),
        cursorBrush = SolidColor(colors.primary),
        modifier = Modifier
            .fillMaxWidth()
            .height(44.dp)
            .onFocusChanged { focused = it.isFocused }
            .semantics { contentDescription = label },
        decorationBox = { inner ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .clip(RoundedCornerShape(10.dp))
                    .background(colors.card)
                    .border(1.dp, borderColor, RoundedCornerShape(10.dp))
                    .padding(start = 10.dp, end = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = label,
                    color = colors.textSecondary,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.widthIn(max = 118.dp)
                )
                Spacer(Modifier.width(8.dp))
                Box(
                    modifier = Modifier.weight(1f),
                    contentAlignment = Alignment.CenterStart
                ) {
                    inner()
                }
            }
        }
    )
}

/** One string-table entry: id, then the value, monospace and single line. */
@Composable
private fun HermesStringRow(string: HermesString, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(5.dp))
            .background(if (selected) colors.primary.copy(alpha = 0.14f) else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "#${string.id}",
            color = colors.address,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            modifier = Modifier.width(56.dp)
        )
        Text(
            text = string.value,
            color = if (selected) colors.textPrimary else colors.operands,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.5.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
    }
}

/** Hex view of the selected function body, read a window at a time. */
@Composable
fun HermesHexScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val selected by viewModel.hermesSelected.collectAsState()
    val hex by viewModel.hermesHex.collectAsState()
    val fn = selected

    LaunchedEffect(fn?.id) {
        if (fn != null) viewModel.loadHermesHex(fn.offset, minOf(fn.size, 4096L))
    }

    val page = hex
    val lines = remember(page?.offset, page?.hex) { page?.let { hexLines(it) } ?: emptyList() }

    Column(modifier = Modifier.fillMaxSize()) {
        if (fn == null) {
            Column(modifier = Modifier.padding(12.dp)) {
                Eyebrow("NO FUNCTION")
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Pick a function in Files to inspect its bytes.",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
            return@Column
        }
        Text(
            text = "0x${"%08X".format(fn.offset)} · ${page?.length ?: 0} of ${page?.total ?: 0} bytes",
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            color = colors.textSecondary,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
        )
        SelectionContainer(modifier = Modifier.fillMaxSize()) {
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(horizontal = 6.dp),
                flingBehavior = rememberMomentumFlingBehavior()
            ) {
                items(lines) { line ->
                    Text(
                        text = line,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = colors.textPrimary,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

/** Render a hex window as 16-byte rows with an ASCII gutter. */
private fun hexLines(page: HermesHexPage): List<String> {
    val bytes = page.hex.chunked(2).mapNotNull { it.toIntOrNull(16)?.toByte() }
    return bytes.chunked(16).mapIndexed { index, chunk ->
        val address = page.offset + index * 16L
        val hex = chunk.joinToString(" ") { "%02x".format(it) }
        val padded = hex.padEnd(47)
        val ascii = chunk.joinToString("") { b ->
            val c = b.toInt() and 0xff
            if (c in 32..126) c.toChar().toString() else "."
        }
        "%08X  %s  %s".format(address, padded, ascii)
    }
}

/** Small bordered action chip that matches the app's semi-box shape. */
@Composable
private fun HermesAction(
    label: String,
    icon: ImageVector,
    enabled: Boolean,
    accent: Boolean = false,
    onClick: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val content = if (accent) colors.primary else colors.textSecondary
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(9.dp))
            .border(1.dp, if (accent) colors.primary.copy(alpha = 0.45f) else colors.border, RoundedCornerShape(9.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            icon,
            contentDescription = null,
            tint = if (enabled) content else colors.textSecondary.copy(alpha = 0.4f),
            modifier = Modifier.size(14.dp)
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text = label,
            color = if (enabled) content else colors.textSecondary.copy(alpha = 0.4f),
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium
        )
    }
}
