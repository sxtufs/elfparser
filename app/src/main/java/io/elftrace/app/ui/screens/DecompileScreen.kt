package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Search
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel

private fun cleanPseudoC(raw: String): String {
    if (raw.isBlank()) return raw
    val voidLineRegex = Regex("""^\s*\(void\)\w+;\s*$""")
    return raw.lines()
        .filterNot { voidLineRegex.matches(it) }
        .joinToString("\n")
        .replace("(uint64_t)(uint32_t)", "(uint32_t)")
        .replace("(int64_t)(uintptr_t)", "")
        .replace("(uint64_t)(uintptr_t)", "")
        .replace(Regex("""\n{3,}"""), "\n\n")
}

/**
 * Lines per lazily composed code block. Large enough that a 10 000-line dump is
 * a few hundred items, small enough that one block measures instantly, which is
 * what keeps a 50 KB Hermes function's decompilation off the main thread's
 * critical path.
 */
internal const val CODE_CHUNK_LINES = 120

private val codeTokenRegex = Regex(
    """(//[^\n]*)|("(?:\\.|[^"\\])*")|\b(if|else|goto|return|while|for|do|switch|case|break|continue|__asm__)\b|\b(loc_[0-9a-fA-F]+)\b"""
)

/** The decompiled document, already split into blocks of [CODE_CHUNK_LINES]. */
private class DecompiledCode(val text: String, val chunks: List<String>)

/** Split [text] into blocks of at most [size] lines, keeping the line breaks. */
internal fun chunkCode(text: String, size: Int = CODE_CHUNK_LINES): List<String> {
    if (text.isEmpty()) return emptyList()
    val out = ArrayList<String>(text.length / 4096 + 1)
    var start = 0
    var line = 0
    var i = 0
    while (i < text.length) {
        if (text[i] == '\n') {
            line++
            if (line % size == 0) {
                out.add(text.substring(start, i + 1))
                start = i + 1
            }
        }
        i++
    }
    if (start < text.length) out.add(text.substring(start))
    // Each block is drawn as its own Text, so a trailing newline would show up
    // as an empty extra line between blocks.
    return out.map { if (it.length > 1 && it.endsWith('\n')) it.dropLast(1) else it }
}

/** Case-insensitive match offsets for [query], or nothing when it is blank. */
internal fun findMatches(text: String, query: String): List<Int> {
    val q = query.trim()
    if (q.isEmpty() || text.isEmpty()) return emptyList()
    val out = ArrayList<Int>()
    var idx = text.indexOf(q, ignoreCase = true)
    while (idx >= 0) {
        out.add(idx)
        idx = text.indexOf(q, idx + q.length, ignoreCase = true)
    }
    return out
}

/** Zero-based line number of [offset] in [text]. */
internal fun lineOf(text: String, offset: Int): Int {
    var line = 0
    var i = 0
    while (i < offset && i < text.length) {
        if (text[i] == '\n') line++
        i++
    }
    return line
}

private fun highlightPseudoC(
    code: String,
    searchQuery: String,
    colors: ELFTraceColors
): AnnotatedString {
    val commentColor = colors.textSecondary
    val stringColor = GreenAccent.copy(alpha = 0.85f)
    val keywordColor = colors.mnemonic
    val labelColor = colors.primary

    return buildAnnotatedString {
        append(code)
        for (m in codeTokenRegex.findAll(code)) {
            val style = when {
                m.groups[1] != null -> SpanStyle(color = commentColor)
                m.groups[2] != null -> SpanStyle(color = stringColor)
                m.groups[3] != null -> SpanStyle(color = keywordColor, fontWeight = FontWeight.SemiBold)
                m.groups[4] != null -> SpanStyle(color = labelColor, fontWeight = FontWeight.Bold)
                else -> null
            }
            if (style != null) {
                addStyle(style, m.range.first, m.range.last + 1)
            }
        }

        if (searchQuery.isNotBlank()) {
            val q = searchQuery.trim()
            var idx = code.indexOf(q, ignoreCase = true)
            while (idx >= 0) {
                addStyle(
                    SpanStyle(
                        background = colors.annotation.copy(alpha = 0.26f),
                        color = colors.textPrimary,
                        fontWeight = FontWeight.Medium
                    ),
                    idx,
                    idx + q.length
                )
                idx = code.indexOf(q, idx + q.length, ignoreCase = true)
            }
        }
    }
}

@Composable
fun DecompileScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val clipboardManager = LocalClipboardManager.current
    val decompileCode by viewModel.decompileText.collectAsState()
    val hermesJs by viewModel.hermesJs.collectAsState()
    val symbolName by viewModel.selectedSymbolName.collectAsState()
    val currentAddr by viewModel.currentAddress.collectAsState()
    var showSearch by remember { mutableStateOf(false) }
    var searchQuery by remember { mutableStateOf("") }
    var currentMatchIdx by remember { mutableStateOf(0) }
    val listState = rememberLazyListState()
    val coroutineScope = rememberCoroutineScope()
    val hermesBusy by viewModel.hermesBusy.collectAsState()

    val displayTitle = remember(symbolName, currentAddr) {
        symbolName.ifEmpty { "sub_%08X".format(currentAddr) }
    }

    // Cleaning pseudo-C, splitting lines and indexing matches all walk the whole
    // document, so they run off the main thread: a 50 KB Hermes function
    // decompiles to hundreds of KB and doing this during composition is what
    // froze the Code tab until the system raised an ANR.
    val code by produceState(DecompiledCode("", emptyList()), decompileCode, hermesJs) {
        value = withContext(Dispatchers.Default) {
            // JavaScript passes through as decompiled; cleanPseudoC only fixes
            // the casts in the native pseudo-C output.
            val js = hermesJs?.js
            val text = if (!js.isNullOrBlank()) js else cleanPseudoC(decompileCode)
            DecompiledCode(text, chunkCode(text))
        }
    }
    val displayedText = code.text

    val matchOffsets by produceState(emptyList<Int>(), displayedText, searchQuery) {
        value = withContext(Dispatchers.Default) { findMatches(displayedText, searchQuery) }
    }
    val matchCount = matchOffsets.size

    fun scrollToMatch(index: Int) {
        if (matchOffsets.isEmpty()) return
        val safeIdx = index.coerceIn(0, matchOffsets.lastIndex)
        currentMatchIdx = safeIdx
        val offset = matchOffsets[safeIdx].coerceIn(0, displayedText.length)
        val item = lineOf(displayedText, offset) / CODE_CHUNK_LINES
        coroutineScope.launch {
            listState.animateScrollToItem(item.coerceAtLeast(0))
        }
    }

    LaunchedEffect(searchQuery, matchOffsets) {
        if (matchOffsets.isNotEmpty()) {
            scrollToMatch(0)
        } else {
            currentMatchIdx = 0
        }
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
            Text(
                text = displayTitle,
                color = colors.primary,
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                lineHeight = 17.sp,
                maxLines = 2,
                softWrap = true,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier
                    .weight(1f)
                    .padding(end = 8.dp)
            )

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                IconButton(
                    onClick = {
                        showSearch = !showSearch
                        if (!showSearch) searchQuery = ""
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        if (showSearch) Icons.Default.Close else Icons.Default.Search,
                        contentDescription = if (showSearch) "Close search" else "Search",
                        tint = if (showSearch) colors.primary else colors.textPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                }

                IconButton(
                    onClick = {
                        clipboardManager.setText(AnnotatedString(displayedText))
                        Toast.makeText(context, "Copied C code to clipboard", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Default.ContentCopy,
                        contentDescription = "Copy",
                        tint = colors.textPrimary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }

        if (showSearch) {
            Spacer(Modifier.height(4.dp))
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = colors.surface,
                border = BorderStroke(1.dp, colors.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(38.dp)
                        .padding(horizontal = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        Icons.Default.Search,
                        contentDescription = null,
                        tint = colors.textSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    Box(
                        modifier = Modifier.weight(1f),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        if (searchQuery.isEmpty()) {
                            Text(
                                text = "Find in C code",
                                color = colors.textSecondary,
                                fontSize = 12.sp
                            )
                        }
                        BasicTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            singleLine = true,
                            textStyle = LocalTextStyle.current.copy(
                                color = colors.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp
                            ),
                            cursorBrush = SolidColor(colors.primary),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    if (searchQuery.isNotBlank()) {
                        Text(
                            text = if (matchCount > 0) "${currentMatchIdx + 1}/$matchCount" else "0",
                            color = colors.primary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 4.dp)
                        )
                        if (matchCount > 1) {
                            IconButton(
                                onClick = {
                                    val prev = if (currentMatchIdx > 0) currentMatchIdx - 1 else matchCount - 1
                                    scrollToMatch(prev)
                                },
                                modifier = Modifier.size(26.dp)
                            ) {
                                Icon(Icons.Default.ChevronLeft, contentDescription = "Prev Match", tint = colors.textPrimary, modifier = Modifier.size(16.dp))
                            }
                            IconButton(
                                onClick = {
                                    val next = (currentMatchIdx + 1) % matchCount
                                    scrollToMatch(next)
                                },
                                modifier = Modifier.size(26.dp)
                            ) {
                                Icon(Icons.Default.ChevronRight, contentDescription = "Next Match", tint = colors.textPrimary, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(4.dp))

        // Lazily composed code: only the blocks on screen are measured, so a
        // 50 KB function's decompilation no longer lays out hundreds of KB at
        // once. Each block is highlighted on its own, which is cheap.
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.card, RoundedCornerShape(8.dp))
        ) {
            when {
                code.text.isNotBlank() -> SelectionContainer {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(8.dp)
                    ) {
                        itemsIndexed(code.chunks, key = { index, _ -> index }) { _, chunk ->
                            Text(
                                text = remember(chunk, searchQuery, colors) {
                                    highlightPseudoC(chunk, searchQuery, colors)
                                },
                                color = colors.operands,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                lineHeight = 18.sp,
                                modifier = Modifier.fillMaxWidth(),
                                softWrap = true
                            )
                        }
                    }
                }

                hermesBusy -> Row(
                    modifier = Modifier.align(Alignment.Center),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = colors.primary
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Decompiling the function…",
                        color = colors.textSecondary,
                        fontSize = 12.sp
                    )
                }
            }
        }
    }
}
