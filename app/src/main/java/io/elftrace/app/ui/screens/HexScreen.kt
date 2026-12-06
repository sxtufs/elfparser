package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import kotlinx.coroutines.launch
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.NearMe
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.elftrace.app.ui.components.ClampedCodeFontScale
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HexScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val clipboardManager = LocalClipboardManager.current

    val hexBytes by viewModel.hexBytes.collectAsState()
    val startAddress by viewModel.hexStartAddress.collectAsState()
    val elfInfo by viewModel.elfInfo.collectAsState()

    var showGotoDialog by remember { mutableStateOf(false) }
    var gotoAddressInput by remember { mutableStateOf("") }
    var selectedRow by remember(hexBytes, startAddress) { mutableStateOf<HexRow?>(null) }
    var editingRow by remember { mutableStateOf<HexRow?>(null) }
    var editHexInput by remember { mutableStateOf("") }

    val momentumFling = rememberMomentumFlingBehavior()
    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()
    var dialogMode by remember { mutableStateOf("goto") } // "goto" or "search"

    // Break raw bytes into rows of 8, which is what fits a phone column.
    val bytesPerRow = 8
    val rows = remember(hexBytes, startAddress, bytesPerRow) {
        val list = mutableListOf<HexRow>()
        for (i in hexBytes.indices step bytesPerRow) {
            val chunkLen = minOf(bytesPerRow, hexBytes.size - i)
            val chunk = hexBytes.sliceArray(i until i + chunkLen)
            val rowAddr = startAddress + i
            list.add(HexRow(address = rowAddr, bytes = chunk))
        }
        list
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.surface, RoundedCornerShape(8.dp))
                .padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "0x${"%08X".format(startAddress)}",
                    color = colors.primary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    enabled = startAddress >= 2048L,
                    onClick = { viewModel.loadHexDump((startAddress - 2048L).coerceAtLeast(0L), 2048) },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(Icons.Default.ChevronLeft, contentDescription = "Prev 2KB", tint = if (startAddress >= 2048L) colors.textPrimary else colors.textSecondary.copy(alpha = 0.4f), modifier = Modifier.size(20.dp))
                }

                IconButton(
                    onClick = { viewModel.loadHexDump(startAddress + 2048L, 2048) },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(Icons.Default.ChevronRight, contentDescription = "Next 2KB", tint = colors.textPrimary, modifier = Modifier.size(20.dp))
                }

                IconButton(
                    onClick = {
                        gotoAddressInput = if (dialogMode == "goto") "0x${"%08X".format(startAddress)}" else ""
                        showGotoDialog = true
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(Icons.Default.NearMe, contentDescription = "Go to Address", tint = colors.primary, modifier = Modifier.size(18.dp))
                }

                IconButton(
                    onClick = {
                        val fullDump = rows.joinToString("\n") { row ->
                            val hexStr = row.bytes.joinToString(" ") { "%02X".format(it) }
                            val asciiStr = row.bytes.map { b ->
                                val c = (b.toInt() and 0xFF).toChar()
                                if (c in ' '..'~') c else '.'
                            }.joinToString("")
                            "%08X  %-${HEX_COLUMN_WIDTH}s  %s".format(
                                row.address,
                                hexStr,
                                asciiStr.padEnd(HEX_BYTES_PER_ROW)
                            )
                        }
                        clipboardManager.setText(AnnotatedString(fullDump))
                        Toast.makeText(context, "Copied Hex Dump to clipboard", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = "Copy Hex", tint = colors.textPrimary, modifier = Modifier.size(18.dp))
                }

            }
        }

        Spacer(Modifier.height(4.dp))

        // 8-byte rows, the width a phone column fits.
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(colors.card, RoundedCornerShape(8.dp))
                .padding(horizontal = 10.dp, vertical = 8.dp)
        ) {
            ClampedCodeFontScale {
                SelectionContainer {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        flingBehavior = momentumFling,
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        // Column header, aligned with the row layout below.
                        item(key = "hex_header") {
                            HexColumnHeader(modifier = Modifier.padding(bottom = 4.dp))
                        }

                        itemsIndexed(
                            items = rows,
                            key = { _, row -> row.address },
                            contentType = { _, _ -> "hex_row" }
                        ) { index, row ->
                            val hexFormatted = row.bytes.joinToString(" ") { "%02X".format(it) }

                            val ascii = row.bytes.map { b ->
                                val c = (b.toInt() and 0xFF).toChar()
                                if (c in ' '..'~') c else '.'
                            }.joinToString("").padEnd(HEX_BYTES_PER_ROW, ' ')

                            val isSelected = selectedRow?.address == row.address
                            HexRowLayout(
                                background = if (isSelected) {
                                    colors.primary.copy(alpha = 0.14f)
                                } else if (index % 2 == 1) {
                                    colors.textPrimary.copy(alpha = HEX_ZEBRA_ALPHA)
                                } else {
                                    Color.Transparent
                                },
                                modifier = Modifier
                                    .clickable {
                                        selectedRow = if (isSelected) null else row
                                    }
                                    .padding(vertical = 2.dp, horizontal = 2.dp),
                                addressContent = {
                                    Text(
                                        text = "%08X".format(row.address),
                                        color = colors.primary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                },
                                hexContent = {
                                    Text(
                                        text = hexFormatted,
                                        color = colors.hexBytes,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                },
                                asciiContent = {
                                    Text(
                                        text = ascii,
                                        color = colors.operands,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        maxLines = 1,
                                        softWrap = false
                                    )
                                }
                            )
                        }
                    }
                }
            }
        }

        // Inspector for the tapped row.
        selectedRow?.let { sel ->
            Spacer(Modifier.height(4.dp))
            val u32 = if (sel.bytes.size >= 4) {
                ((sel.bytes[0].toLong() and 0xFF)) or
                    ((sel.bytes[1].toLong() and 0xFF) shl 8) or
                    ((sel.bytes[2].toLong() and 0xFF) shl 16) or
                    ((sel.bytes[3].toLong() and 0xFF) shl 24)
            } else null
            val u64 = if (sel.bytes.size >= 8) {
                (0 until 8).fold(0L) { acc, idx ->
                    acc or ((sel.bytes[idx].toLong() and 0xFF) shl (idx * 8))
                }
            } else null

            Surface(
                shape = RoundedCornerShape(8.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "0x${"%08X".format(sel.address)}",
                            color = colors.primary,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                        val infoText = buildString {
                            if (u32 != null) append("u32: 0x${"%08X".format(u32)}")
                            if (u64 != null) append("  u64: 0x${"%016X".format(u64)}")
                        }
                        if (infoText.isNotEmpty()) {
                            Text(
                                text = infoText,
                                color = colors.textSecondary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.sp,
                                maxLines = 1
                            )
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = {
                                editHexInput = sel.bytes.joinToString(" ") { "%02X".format(it) }
                                editingRow = sel
                            },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                            modifier = Modifier.height(30.dp)
                        ) {
                            Icon(Icons.Default.Edit, contentDescription = null, modifier = Modifier.size(13.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Edit", fontSize = 11.sp)
                        }
                        Button(
                            onClick = {
                                viewModel.selectFunction(sel.address, "0x${"%08X".format(sel.address)}")
                                viewModel.codeSubTab.value = 0
                            },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                            modifier = Modifier.height(30.dp)
                        ) {
                            Text("Disasm", fontSize = 11.sp)
                        }
                    }
                }
            }
        }

        // Edit Hex Bytes Dialog
        editingRow?.let { row ->
            Dialog(onDismissRequest = { editingRow = null }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Edit Bytes @ 0x${"%08X".format(row.address)}",
                            color = colors.primary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        OutlinedTextField(
                            value = editHexInput,
                            onValueChange = { editHexInput = it },
                            label = { Text("Hex (${row.bytes.size} ${if (row.bytes.size == 1) "byte" else "bytes"})", fontSize = 12.sp) },
                            singleLine = true,
                            textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 12.sp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            DialogTextButton(label = "Cancel", onClick = { editingRow = null })
                            DialogTextButton(
                                label = "Apply",
                                tint = colors.primary,
                                bold = true,
                                onClick = {
                                val clean = editHexInput.replace(" ", "").replace(",", "").trim()
                                if (clean.isEmpty() || clean.length % 2 != 0 || !clean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
                                    Toast.makeText(context, "Invalid hex bytes", Toast.LENGTH_SHORT).show()
                                } else {
                                    val newBytes = ByteArray(clean.length / 2) { idx ->
                                        clean.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
                                    }
                                    viewModel.patchHexBytes(row.address, newBytes) { ok ->
                                        if (ok) {
                                            Toast.makeText(context, "Patched ${newBytes.size} bytes", Toast.LENGTH_SHORT).show()
                                            editingRow = null
                                        } else {
                                            Toast.makeText(context, "Patch failed", Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                }
                            })
                        }
                    }
                }
            }
        }

        // Go to Address / Search Dialog
        if (showGotoDialog) {
            Dialog(onDismissRequest = { showGotoDialog = false }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilterChip(
                                selected = dialogMode == "goto",
                                onClick = {
                                    dialogMode = "goto"
                                    if (gotoAddressInput.isBlank()) {
                                        gotoAddressInput = "0x${"%08X".format(startAddress)}"
                                    }
                                },
                                label = { Text("Go to", fontSize = 11.sp) }
                            )
                            FilterChip(
                                selected = dialogMode == "search",
                                onClick = {
                                    dialogMode = "search"
                                    if (gotoAddressInput.startsWith("0x", ignoreCase = true)) {
                                        gotoAddressInput = ""
                                    }
                                },
                                label = { Text("Find", fontSize = 11.sp) }
                            )
                            FilterChip(
                                selected = dialogMode == "calc",
                                onClick = {
                                    dialogMode = "calc"
                                    if (gotoAddressInput.isBlank()) {
                                        gotoAddressInput = "0x${"%08X".format(startAddress)}"
                                    }
                                },
                                label = { Text("Calc", fontSize = 11.sp) }
                            )
                        }

                        OutlinedTextField(
                            value = gotoAddressInput,
                            onValueChange = { gotoAddressInput = it },
                            label = {
                                Text(
                                    when (dialogMode) {
                                        "goto" -> "Address / Offset"
                                        "calc" -> "Hex / Dec / Expr (+ -)"
                                        else -> "Hex or ASCII"
                                    },
                                    fontSize = 12.sp
                                )
                            },
                            placeholder = {
                                Text(
                                    when (dialogMode) {
                                        "goto" -> "e.g. 0x2A35C"
                                        "calc" -> "e.g. 0xaa8e8 - 0x10000 or 12345"
                                        else -> "e.g. 7F 45 4C 46 or JNI_OnLoad"
                                    },
                                    fontSize = 12.sp
                                )
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = colors.primary,
                                unfocusedBorderColor = colors.border,
                                focusedTextColor = colors.textPrimary,
                                unfocusedTextColor = colors.textPrimary,
                                focusedLabelColor = colors.primary,
                                unfocusedLabelColor = colors.textSecondary,
                                cursorColor = colors.primary
                            )
                        )

                        val calcValue = remember(gotoAddressInput, dialogMode) {
                            if (dialogMode == "calc") evalHexExpr(gotoAddressInput) else null
                        }
                        if (dialogMode == "calc" && calcValue != null) {
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = colors.card,
                                border = BorderStroke(1.dp, colors.border),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    val loads = elfInfo?.segments?.filter { it.p_type == "PT_LOAD" }.orEmpty()
                                    val fileOff = loads.firstOrNull {
                                        calcValue >= it.vaddr && calcValue < it.vaddr + it.filesz
                                    }?.let { it.offset + (calcValue - it.vaddr) }
                                    val vmaFromOff = loads.firstOrNull {
                                        calcValue >= it.offset && calcValue < it.offset + it.filesz
                                    }?.let { it.vaddr + (calcValue - it.offset) }

                                    Text(
                                        "Hex:  0x${calcValue.toString(16).uppercase()}",
                                        color = colors.primary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        "Dec:  $calcValue",
                                        color = colors.textPrimary,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp
                                    )
                                    Text(
                                        "VMA -> File Off:  ${fileOff?.let { "0x${it.toString(16).uppercase()}" } ?: "N/A"}",
                                        color = colors.address,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp
                                    )
                                    Text(
                                        "File Off -> VMA:  ${vmaFromOff?.let { "0x${it.toString(16).uppercase()}" } ?: "N/A"}",
                                        color = colors.hexBytes,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            DialogTextButton(label = "Cancel", onClick = { showGotoDialog = false })
                            Spacer(Modifier.width(8.dp))
                            Button(
                                onClick = {
                                    if (dialogMode == "goto") {
                                        val clean = gotoAddressInput.trim().removePrefix("0x").removePrefix("0X")
                                        val addr = clean.toLongOrNull(16)
                                        if (addr != null) {
                                            viewModel.loadHexDump(addr, 2048)
                                            showGotoDialog = false
                                        } else {
                                            Toast.makeText(context, "Invalid hex address", Toast.LENGTH_SHORT).show()
                                        }
                                    } else if (dialogMode == "calc") {
                                        if (calcValue != null && calcValue >= 0L) {
                                            viewModel.loadHexDump(calcValue, 2048)
                                            showGotoDialog = false
                                        } else {
                                            Toast.makeText(context, "Invalid expression", Toast.LENGTH_SHORT).show()
                                        }
                                    } else {
                                        val query = gotoAddressInput.trim()
                                        if (query.isEmpty()) {
                                            Toast.makeText(context, "Enter hex bytes or text", Toast.LENGTH_SHORT).show()
                                            return@Button
                                        }
                                        val hexClean = query.replace(" ", "")
                                        val isHex = hexClean.length >= 2 && hexClean.length % 2 == 0 &&
                                            hexClean.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
                                        val needle = if (isHex) {
                                            ByteArray(hexClean.length / 2) { idx ->
                                                hexClean.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
                                            }
                                        } else {
                                            query.toByteArray(Charsets.UTF_8)
                                        }
                                        var matchIdx = -1
                                        for (i in 0..(hexBytes.size - needle.size)) {
                                            var ok = true
                                            for (j in needle.indices) {
                                                if (hexBytes[i + j] != needle[j]) {
                                                    ok = false
                                                    break
                                                }
                                            }
                                            if (ok) {
                                                matchIdx = i
                                                break
                                            }
                                        }
                                        if (matchIdx >= 0) {
                                            val rowIdx = matchIdx / bytesPerRow
                                            if (rowIdx in rows.indices) {
                                                selectedRow = rows[rowIdx]
                                                coroutineScope.launch {
                                                    listState.animateScrollToItem(rowIdx + 1)
                                                }
                                            }
                                            showGotoDialog = false
                                        } else {
                                            Toast.makeText(context, "Not found in current 2 KB window", Toast.LENGTH_SHORT).show()
                                        }
                                    }
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = colors.primary, contentColor = Color.White),
                                shape = RoundedCornerShape(50)
                            ) {
                                Text(if (dialogMode == "search") "Find" else "Jump", color = Color.White, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun evalHexExpr(input: String): Long? {
    val s = input.replace(" ", "")
    if (s.isEmpty() || s.endsWith("+") || s.endsWith("-")) return null
    var total = 0L
    var sign = 1L
    var i = 0
    while (i < s.length) {
        if (s[i] == '+') {
            sign = 1L
            i++
            continue
        } else if (s[i] == '-') {
            sign = -1L
            i++
            continue
        }
        val start = i
        while (i < s.length && s[i] != '+' && s[i] != '-') {
            i++
        }
        val tok = s.substring(start, i)
        if (tok.isEmpty()) return null
        val num = when {
            tok.startsWith("0x", ignoreCase = true) -> tok.substring(2).toLongOrNull(16)
            tok.any { it.lowercaseChar() in 'a'..'f' } -> tok.toLongOrNull(16)
            else -> tok.toLongOrNull(10)
        } ?: return null
        total += sign * num
    }
    return total
}

/**
 * Column shares of a hex row: the address, the bytes and the ASCII gutter.
 * The byte column carries 23 monospace characters (`XX XX XX XX XX XX XX XX`),
 * so at the capped 1.15x font scale it needs the widest share, which the old
 * 0.52 did not give it.
 */
internal const val HEX_ADDRESS_WEIGHT = 0.19f
internal const val HEX_BYTES_WEIGHT = 0.57f
internal const val HEX_ASCII_WEIGHT = 0.24f

/** Row tint of the odd lines, just enough to follow a long row across. */
internal const val HEX_ZEBRA_ALPHA = 0.04f

/**
 * `0  1  2  3  4  5  6  7` over the byte column is one digit per byte, and
 * `01234567` over the gutter is one character per byte.
 */
internal const val HEX_RULER = "0  1  2  3  4  5  6  7"
internal const val HEX_ASCII_RULER = "01234567"

/**
 * The three-column hex table shared by the ELF and Hermes panes: offset, eight
 * bytes, ASCII gutter. Thin vertical rules separate the columns and the cells all
 * start at the left edge of their column, so the ruler above sits exactly over
 * the characters it labels.
 */
@Composable
internal fun HexRowLayout(
    modifier: Modifier = Modifier,
    background: Color = Color.Transparent,
    addressContent: @Composable () -> Unit,
    hexContent: @Composable () -> Unit,
    asciiContent: @Composable () -> Unit
) {
    val colors = LocalELFTraceColors.current
    val rule = colors.border.copy(alpha = 0.6f)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min)
            .background(background, RoundedCornerShape(4.dp)),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier.weight(HEX_ADDRESS_WEIGHT),
            contentAlignment = Alignment.CenterStart
        ) {
            addressContent()
        }

        HexColumnRule(rule)

        Box(
            modifier = Modifier.weight(HEX_BYTES_WEIGHT),
            contentAlignment = Alignment.CenterStart
        ) {
            hexContent()
        }

        HexColumnRule(rule)

        Box(
            modifier = Modifier.weight(HEX_ASCII_WEIGHT),
            contentAlignment = Alignment.CenterStart
        ) {
            asciiContent()
        }
    }
}

@Composable
private fun HexColumnRule(color: Color) {
    Box(
        modifier = Modifier
            .fillMaxHeight()
            .width(1.dp)
            .background(color)
    )
}

/**
 * The hex table's ruler, shared by the ELF and Hermes panes: the byte column's
 * digit sits over each byte and the gutter's `01234567` over each character,
 * under a hairline that closes the header off from the rows.
 */
@Composable
internal fun HexColumnHeader(
    modifier: Modifier = Modifier,
    fontSize: TextUnit = 11.5.sp
) {
    val colors = LocalELFTraceColors.current
    val style = TextStyle(
        color = colors.textSecondary,
        fontFamily = FontFamily.Monospace,
        fontSize = fontSize,
        fontWeight = FontWeight.Bold
    )
    Column(modifier = modifier) {
        HexRowLayout(
            modifier = Modifier.padding(horizontal = 2.dp),
            addressContent = { Text("OFFSET", style = style, maxLines = 1, softWrap = false) },
            hexContent = { Text(HEX_RULER, style = style, maxLines = 1, softWrap = false) },
            asciiContent = { Text(HEX_ASCII_RULER, style = style, maxLines = 1, softWrap = false) }
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 3.dp)
                .height(1.dp)
                .background(colors.border.copy(alpha = 0.6f))
        )
    }
}

private data class HexRow(
    val address: Long,
    val bytes: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HexRow) return false
        return address == other.address && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int {
        var result = address.hashCode()
        result = 31 * result + bytes.contentHashCode()
        return result
    }
}
