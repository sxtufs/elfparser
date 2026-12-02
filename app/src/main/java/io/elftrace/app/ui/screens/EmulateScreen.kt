package io.elftrace.app.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.core.models.SymsDTO
import io.elftrace.app.ui.components.EmulationPanel
import io.elftrace.app.ui.rememberWindowLayout
import io.elftrace.app.ui.theme.Eyebrow
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.ui.theme.rememberMomentumFlingBehavior
import io.elftrace.app.viewmodel.ELFTraceViewModel

/**
 * Analysis tab's Emulate pane: pick a function (or recover them in a stripped
 * binary), then run it through the emulator on the shared [EmulationPanel].
 * The form stays in the disassembly sheet too (`Run Function`) for the
 * function you are already looking at.
 */
@Composable
fun EmulateScreen(viewModel: ELFTraceViewModel) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val info by viewModel.elfInfo.collectAsState()
    var filter by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<SymsDTO?>(null) }
    var recovering by remember { mutableStateOf(false) }

    val functions = remember(info, filter) {
        val all = info?.syms.orEmpty()
            .filter { it.value != 0L && info!!.isExecutable(it.value) }
            .distinctBy { it.value }
            .sortedBy { it.value }
        if (filter.isBlank()) all
        else {
            val q = filter.trim().removePrefix("0x").removePrefix("0X")
            all.filter {
                it.displayName.contains(filter.trim(), ignoreCase = true) ||
                    (q.isNotEmpty() && "%08X".format(it.value).contains(q, ignoreCase = true))
            }
        }
    }

    val wide = rememberWindowLayout().twoPane

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.bg)
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        // One list of functions: shown above the panel in portrait and beside
        // it in landscape, where it would otherwise cost the panel its height.
        val picker: @Composable () -> Unit = {
            Column(modifier = Modifier.fillMaxHeight()) {
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = colors.card,
                border = BorderStroke(1.dp, if (filter.isNotEmpty()) colors.primary.copy(alpha = 0.5f) else colors.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp).height(40.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        Icons.Default.Search,
                        contentDescription = null,
                        tint = colors.textSecondary,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(8.dp))
                    BasicTextField(
                        value = filter,
                        onValueChange = { filter = it },
                        singleLine = true,
                        textStyle = TextStyle(
                            color = colors.textPrimary,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace
                        ),
                        cursorBrush = SolidColor(colors.primary),
                        modifier = Modifier.weight(1f),
                        decorationBox = { inner ->
                            if (filter.isEmpty()) {
                                Text(
                                    "Filter function or address",
                                    color = colors.textSecondary,
                                    fontSize = 12.sp
                                )
                            }
                            inner()
                        }
                    )
                    if (filter.isNotEmpty()) {
                        IconButton(onClick = { filter = "" }, modifier = Modifier.size(24.dp)) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = "Clear filter",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Eyebrow("${functions.size} FUNCTIONS")
                Spacer(Modifier.weight(1f))
                OutlinedButton(
                    onClick = {
                        recovering = true
                        viewModel.recoverFunctions { res ->
                            recovering = false
                            val msg = when {
                                res.error != null -> res.error
                                res.added == 0 -> "No new functions"
                                else -> "Recovered ${res.added} new " +
                                    (if (res.added == 1) "function" else "functions")
                            }
                            Toast.makeText(context, msg, Toast.LENGTH_SHORT).show()
                        }
                    },
                    enabled = info != null && !recovering,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(30.dp)
                ) {
                    Text("Recover Functions", fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            Spacer(Modifier.height(6.dp))

            when {
                info == null -> Text(
                    "Open a binary to emulate its functions.",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(top = 12.dp)
                )
                functions.isEmpty() -> Text(
                    "No functions matched. Recover Functions finds starts in a stripped binary.",
                    color = colors.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(top = 12.dp)
                )
                else -> LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    flingBehavior = rememberMomentumFlingBehavior(),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    items(
                        items = functions,
                        key = { it.value },
                        contentType = { "function" }
                    ) { fn ->
                        val isSelected = selected?.value == fn.value
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (isSelected) colors.primary.copy(alpha = 0.12f) else colors.card
                            ),
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(
                                1.dp,
                                if (isSelected) colors.primary.copy(alpha = 0.55f) else colors.border
                            ),
                            modifier = Modifier.fillMaxWidth().clickable { selected = fn }
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 12.dp, vertical = 7.dp)
                            ) {
                                Text(
                                    text = fn.displayName,
                                    color = if (isSelected) colors.primary else colors.textPrimary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(Modifier.height(1.dp))
                                Text(
                                    text = "0x${"%08X".format(fn.value)}" +
                                        if (fn.size > 0) "  ·  ${fn.size} bytes" else "",
                                    color = colors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }
                }
            }
            }
        }

        val detail: @Composable () -> Unit = {
            val target = selected
            if (target != null) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                IconButton(onClick = { selected = null }, modifier = Modifier.size(32.dp)) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back to functions",
                        tint = colors.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
                Spacer(Modifier.width(6.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = target.displayName,
                        color = colors.textPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = "0x${"%08X".format(target.value)}",
                        color = colors.textSecondary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.sp,
                        maxLines = 1
                    )
                }
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
            ) {
                EmulationPanel(
                    address = target.value,
                    name = target.displayName,
                    arch = info?.emuArch ?: EmuArch.UNKNOWN,
                    constructorName = info?.constructorFor(target.value)?.displayName,
                    emulate = viewModel::emulateFunction
                )
            }
            }
        }

        if (wide) {
            Row(modifier = Modifier.fillMaxSize()) {
                Column(modifier = Modifier.weight(0.38f).fillMaxHeight()) {
                    picker()
                }
                Box(
                    modifier = Modifier
                        .padding(horizontal = 10.dp)
                        .width(1.dp)
                        .fillMaxHeight()
                        .background(colors.border)
                )
                Column(modifier = Modifier.weight(0.62f).fillMaxHeight()) {
                    if (selected == null) {
                        // Landscape keeps the picker and the panel side by side,
                        // so the empty panel gets a deliberate placeholder
                        // instead of one sentence floating in a blank pane.
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Icon(
                                    Icons.Default.PlayArrow,
                                    contentDescription = null,
                                    tint = colors.primary.copy(alpha = 0.55f),
                                    modifier = Modifier.size(30.dp)
                                )
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    "No function selected",
                                    color = colors.textPrimary,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    "Pick a function on the left to run it.",
                                    color = colors.textSecondary,
                                    fontSize = 11.sp
                                )
                            }
                        }
                    } else {
                        detail()
                    }
                }
            }
        } else {
            if (selected == null) picker() else detail()
        }
    }
}
