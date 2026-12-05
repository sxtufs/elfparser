package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.TextFields
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunction
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.core.models.HermesRow
import io.elftrace.app.core.models.HermesString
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
        HermesPatchSheet(
            function = fn,
            disassembly = dis,
            onDismiss = { editing = false },
            viewModel = viewModel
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
            modifier = Modifier.width(138.dp)
        )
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
 * Edit the whole function's HASM, assemble it and write it back. The native
 * side re-parses the patched bundle before keeping it, so a refused edit
 * leaves the bundle exactly as it was.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HermesPatchSheet(
    function: HermesFunction,
    disassembly: HermesDisassembly,
    onDismiss: () -> Unit,
    viewModel: ELFTraceViewModel
) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    val busy by viewModel.hermesBusy.collectAsState()
    var hasm by remember(function.id) { mutableStateOf(disassembly.hasm) }
    var error by remember(function.id) { mutableStateOf<String?>(null) }

    ModalBottomSheet(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = colors.surface,
        tonalElevation = 0.dp,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        sheetMaxWidth = BottomSheetDefaults.SheetMaxWidth,
        dragHandle = null
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 480.dp)
                .verticalScroll(rememberScrollState(), flingBehavior = rememberMomentumFlingBehavior())
                .padding(horizontal = 18.dp)
                .padding(top = 12.dp, bottom = 12.dp)
        ) {
            Text(
                text = function.name.ifBlank { "fn_${function.id}" },
                fontFamily = FontFamily.Monospace,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(2.dp))
            AnnotationText("Edit the whole function in HASM; it is assembled and re-parsed before it is kept.")
            Spacer(Modifier.height(10.dp))

            OutlinedTextField(
                value = hasm,
                onValueChange = {
                    hasm = it
                    error = null
                },
                modifier = Modifier.fillMaxWidth().heightIn(min = 220.dp, max = 300.dp),
                textStyle = androidx.compose.ui.text.TextStyle(
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = colors.textPrimary
                ),
                label = { Text("HASM", fontSize = 11.sp) },
                isError = error != null,
                shape = RoundedCornerShape(8.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.border,
                    focusedContainerColor = colors.card,
                    unfocusedContainerColor = colors.card,
                    cursorColor = colors.primary
                )
            )
            if (error != null) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = error!!,
                    color = colors.fault,
                    fontSize = 12.sp
                )
            }
            Spacer(Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(
                    onClick = {
                        viewModel.exportHermesBundle(context) { outcome ->
                            when (outcome) {
                                is SaveOutcome.Public ->
                                    Toast.makeText(context, "Saved to ${outcome.path}", Toast.LENGTH_LONG).show()
                                SaveOutcome.Failed ->
                                    Toast.makeText(context, "Failed to export bundle", Toast.LENGTH_SHORT).show()
                            }
                        }
                    },
                    enabled = !busy
                ) {
                    Text("Export .bundle", color = colors.textSecondary, fontSize = 12.sp)
                }
                Spacer(Modifier.weight(1f))
                OutlinedButton(
                    onClick = onDismiss,
                    enabled = !busy,
                    shape = RoundedCornerShape(9.dp),
                    contentPadding = PaddingValues(horizontal = 18.dp, vertical = 8.dp)
                ) {
                    Text("Cancel", fontSize = 12.sp)
                }
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = {
                        viewModel.patchHermesFunction(function.id, hasm) { reason ->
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
                    contentPadding = PaddingValues(horizontal = 18.dp, vertical = 8.dp)
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = colors.bg
                        )
                    } else {
                        Text("Assemble & patch", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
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
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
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
            Spacer(Modifier.height(2.dp))
            AnnotationText("Pick a string, edit it, and the bundle is re-parsed before the patch is kept.")
            Spacer(Modifier.height(10.dp))

            OutlinedTextField(
                value = query,
                onValueChange = {
                    query = it
                    error = null
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = colors.textPrimary
                ),
                label = { Text("Filter", fontSize = 11.sp) },
                leadingIcon = {
                    Icon(
                        Icons.Default.Search,
                        contentDescription = null,
                        tint = colors.textSecondary,
                        modifier = Modifier.size(15.dp)
                    )
                },
                shape = RoundedCornerShape(8.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.border,
                    focusedContainerColor = colors.card,
                    unfocusedContainerColor = colors.card,
                    cursorColor = colors.primary
                )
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
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = text,
                    onValueChange = {
                        text = it
                        error = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = colors.textPrimary
                    ),
                    label = { Text("New value · #${picked!!.id}", fontSize = 11.sp) },
                    isError = error != null,
                    shape = RoundedCornerShape(8.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedContainerColor = colors.card,
                        unfocusedContainerColor = colors.card,
                        cursorColor = colors.primary
                    )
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
