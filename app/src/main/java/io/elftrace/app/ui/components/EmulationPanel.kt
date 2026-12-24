package io.elftrace.app.ui.components

import android.widget.Toast
import org.json.JSONObject
import io.elftrace.app.core.BinaryExport
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.EmulationReport
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.core.models.EmuRegisteredNative
import io.elftrace.app.core.models.EmuTraceStep
import io.elftrace.app.core.models.PathDecisionPoint
import io.elftrace.app.core.models.PathToOffsetReport
import io.elftrace.app.ui.screens.plural
import io.elftrace.app.ui.theme.ELFTraceColors
import io.elftrace.app.ui.theme.LocalELFTraceColors

/** Trace rows shown before `Show all`; the full trace is capped at 200 anyway. */
private const val TRACE_PREVIEW_ROWS = 8

/** Registered natives shown before `Show all`. */
private const val NATIVE_PREVIEW_ROWS = 5

/**
 * Emulation form plus result card, shared by the disassembly sheet's
 * `Run Function` dialog and the Analysis tab's Emulate pane, so both doors
 * run one implementation. State resets whenever [address] changes.
 */
@Composable
fun EmulationPanel(
    address: Long,
    name: String? = null,
    arch: EmuArch = EmuArch.UNKNOWN,
    /** Class constructor that builds the receiver for [address], when the
     *  symbol table has one. Its presence is what adds `Run with object`. */
    constructorName: String? = null,
    emulate: (Long, String, (EmulationReport) -> Unit) -> Unit,
    onRunningChange: (Boolean) -> Unit = {},
    onClose: (() -> Unit)? = null,
    /** Jump to a trace row's address in Code > Disasm. Absent = rows not tappable. */
    onOpenTrace: ((Long, String?) -> Unit)? = null,
    /** Static decision-point path to an offset. Absent = no Target field. */
    pathToOffset: ((Long, (PathToOffsetReport) -> Unit) -> Unit)? = null,
    /** Draw the `symbol · address` line under the result title. Off when the
     *  screen above already shows both in its back-bar. */
    showContext: Boolean = true,
    /** Keep the title and the `Close / Run again` row fixed and scroll only the
     *  middle body. Needs a height-bounded parent (the Disasm dialog); off in
     *  the Emulate pane, which already scrolls as a page. */
    pinnedChrome: Boolean = false,
    /** Pairip VM bytecode assets detected in the package/workspace. */
    availableAssets: List<String> = emptyList(),
    /** Extracts one Pairip asset to a cache file and returns its path. */
    onExtractAsset: ((String) -> String?)? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    val context = LocalContext.current
    var argsInput by remember(address) { mutableStateOf("") }
    var stringInput by remember(address) { mutableStateOf("") }
    var bufferInput by remember(address, availableAssets) {
        val initial = if (name?.contains("executeVM") == true && availableAssets.isNotEmpty() && onExtractAsset != null) {
            onExtractAsset(availableAssets.first()) ?: ""
        } else {
            ""
        }
        mutableStateOf(initial)
    }
    var targetInput by remember(address) { mutableStateOf("") }
    var pathLoading by remember(address) { mutableStateOf(false) }
    var pathReport by remember(address) { mutableStateOf<PathToOffsetReport?>(null) }
    var running by remember(address) { mutableStateOf(false) }
    var report by remember(address) { mutableStateOf<EmulationReport?>(null) }
    var traceExpanded by remember(address) { mutableStateOf(false) }

    LaunchedEffect(running) { onRunningChange(running) }

    Column(modifier = modifier.fillMaxWidth()) {
        val current = report
        if (current == null) {
            Text("Emulate Function", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text(
                text = "Runs ${name ?: "the function"} at 0x${"%08X".format(address)} on a sandboxed emulator. Nothing is written to the file.",
                color = colors.textSecondary,
                fontSize = 10.sp
            )
            if (constructorName != null) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Constructor ${constructorName} available",
                    color = colors.textSecondary,
                    fontSize = 10.sp,
                    maxLines = 1
                )
            }
            Spacer(Modifier.height(10.dp))
            val start: (Boolean) -> Unit = { withObject ->
                running = true
                val args = argsInput.split(',')
                    .map { it.trim() }
                    .filter { it.isNotEmpty() }
                val obj = org.json.JSONObject()
                if (args.isNotEmpty()) {
                    obj.put("args", org.json.JSONArray(args))
                }
                if (stringInput.isNotBlank()) {
                    obj.put("stack_string", stringInput)
                }
                if (bufferInput.isNotBlank()) {
                    val trimmed = bufferInput.trim()
                    if (trimmed.startsWith("/") || trimmed.contains(".vmcode") || trimmed.contains("assets/")) {
                        obj.put("input_buffer_path", trimmed)
                    } else if (trimmed.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' }) {
                        obj.put("input_buffer_hex", trimmed)
                    } else {
                        obj.put("input_buffer_path", trimmed)
                    }
                }
                val isJni = name?.startsWith("Java_") == true
                if (isJni) {
                    val arr = org.json.JSONArray()
                    for (i in 0 until 4) {
                        val item = org.json.JSONObject()
                        item.put("index", 2 + i)
                        item.put("value", "param_${i + 1}")
                        arr.put(item)
                    }
                    obj.put("string_args", arr)
                }
                val jniMode = when {
                    name?.equals("JNI_OnLoad", ignoreCase = true) == true -> "vm"
                    name?.equals("JNI_OnUnload", ignoreCase = true) == true -> "vm"
                    name?.startsWith("Java_") == true -> "env"
                    name?.startsWith("[JNI] ") == true -> "env"
                    name?.contains("executeVM") == true -> "env"
                    else -> null
                }
                if (jniMode != null) {
                    obj.put("jni", jniMode)
                }
                if (name?.contains("executeVM") == true || bufferInput.isNotBlank()) {
                    obj.put("max_instructions", 10_000_000L)
                    obj.put("timeout_ms", 15_000L)
                }
                parseOffset(targetInput)?.let { obj.put("stop_at", it) }
                if (withObject) {
                    obj.put("construct_this", true)
                }
                emulate(address, obj.toString()) { rep ->
                    running = false
                    report = rep
                }
            }
            // The form scrolls between the fixed title and the fixed action row, so
            // a long PATH list never pushes Cancel | Run off the dialog.
            val formBody: @Composable ColumnScope.() -> Unit = {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    PanelLabel("INPUTS", colors)
                    Spacer(Modifier.weight(1f))
                    Text(
                        text = "Optional",
                        color = colors.textSecondary,
                        fontSize = 10.sp,
                        modifier = Modifier
                            .background(colors.border.copy(alpha = 0.4f), RoundedCornerShape(4.dp))
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
                Spacer(Modifier.height(6.dp))
                OutlinedTextField(
                    value = argsInput,
                    onValueChange = { argsInput = it },
                    label = { Text("Arguments") },
                    placeholder = { Text("0x1, 100") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = arch.argumentHint,
                    color = colors.textSecondary,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = stringInput,
                    onValueChange = { stringInput = it },
                    label = { Text("Stack string") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Placed on the stack before the call",
                    color = colors.textSecondary,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = bufferInput,
                    onValueChange = { bufferInput = it },
                    label = { Text("Input buffer / Asset") },
                    placeholder = {
                        Text(
                            if (name?.contains("executeVM") == true) "e.g. /sdcard/Download/StKn20FQW2Av2njZ"
                            else "Hex bytes or file path"
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = if (name?.contains("executeVM") == true) "Passes byteCode asset into executeVM for decryption"
                    else "Passed as input byte array or memory buffer",
                    color = colors.textSecondary,
                    fontSize = 10.sp
                )
                if (availableAssets.isNotEmpty() && onExtractAsset != null) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Detected Pairip Assets (${availableAssets.size}):",
                        color = colors.primary,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        availableAssets.forEach { assetName ->
                            val isSelected = bufferInput.endsWith(assetName)
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = if (isSelected) colors.primary.copy(alpha = 0.2f) else colors.card,
                                border = BorderStroke(1.dp, if (isSelected) colors.primary else colors.border),
                                onClick = {
                                    val path = onExtractAsset(assetName)
                                    if (path != null) bufferInput = path
                                }
                            ) {
                                Text(
                                    text = assetName,
                                    color = if (isSelected) colors.primary else colors.textPrimary,
                                    fontSize = 10.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                )
                            }
                        }
                    }
                }
                if (pathToOffset != null) {
                    Spacer(Modifier.height(12.dp))
                    PanelLabel("TARGET", colors)
                    Spacer(Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = targetInput,
                            onValueChange = {
                                targetInput = it
                                pathReport = null
                            },
                            label = { Text("Offset") },
                            placeholder = { Text("0x6bc98") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = colors.primary,
                                unfocusedBorderColor = colors.border,
                                focusedTextColor = colors.textPrimary,
                                unfocusedTextColor = colors.textPrimary
                            )
                        )
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(
                            onClick = {
                                val target = parseOffset(targetInput) ?: return@OutlinedButton
                                pathLoading = true
                                pathToOffset(target) { found ->
                                    pathLoading = false
                                    pathReport = found
                                }
                            },
                            enabled = !pathLoading && parseOffset(targetInput) != null,
                            modifier = Modifier.height(44.dp),
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.card),
                            border = BorderStroke(1.dp, colors.border)
                        ) {
                            Text(
                                text = if (pathLoading) "…" else "Path",
                                color = colors.primary,
                                fontSize = 12.sp
                            )
                        }
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Paste a crash or backtrace offset: Path lists the branch decisions, Run stops there.",
                        color = colors.textSecondary,
                        fontSize = 10.sp
                    )
                    val found = pathReport
                    if (found != null) {
                        Spacer(Modifier.height(8.dp))
                        if (found.error != null) {
                            Text(found.error, color = colors.fault, fontSize = 10.sp)
                        } else {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "PATH  " +
                                        (found.function_name.ifBlank { "function" }) +
                                        " + 0x" + found.function_offset.toString(16),
                                    color = colors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                Spacer(Modifier.width(6.dp))
                                Icon(
                                    Icons.AutoMirrored.Rounded.ArrowForward,
                                    contentDescription = null,
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(12.dp)
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    text = "0x" + "%08X".format(found.target_address),
                                    color = colors.textSecondary,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    maxLines = 1
                                )
                            }
                            if (found.decision_points.isEmpty()) {
                                Text(
                                    text = "No branch decisions before this offset.",
                                    color = colors.textSecondary,
                                    fontSize = 10.sp,
                                    modifier = Modifier.padding(top = 4.dp)
                                )
                            } else {
                                found.decision_points.forEach { point ->
                                    EmuPathRow(point, colors, onOpenTrace)
                                }
                            }
                        }
                    }
                }
            }
            if (pinnedChrome) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    content = formBody
                )
                Spacer(Modifier.height(12.dp))
            } else {
                formBody()
                Spacer(Modifier.height(18.dp))
            }
            // The variant goes above the shared row, then Cancel | Run side by
            // side: the primary keeps the right edge where the thumb lands, and
            // nothing is stacked below it, so the panel ends on its action.
            if (constructorName != null) {
                OutlinedButton(
                    onClick = { start(true) },
                    enabled = !running,
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.card),
                    border = BorderStroke(1.dp, colors.border)
                ) {
                    Text("Run with object", color = colors.primary, fontSize = 12.sp)
                }
                Spacer(Modifier.height(8.dp))
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (onClose != null) {
                    OutlinedButton(
                        onClick = onClose,
                        enabled = !running,
                        modifier = Modifier.height(36.dp),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        Text("Cancel", color = colors.textSecondary, fontSize = 13.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                }
                EmuActionButton(
                    label = if (running) "Running" else "Run",
                    colors = colors,
                    running = running,
                    enabled = !running,
                    onClick = { start(false) }
                )
            }
        } else {
            EmuResultHeader(current, name, showContext, arch, colors)
            val body: @Composable ColumnScope.() -> Unit = {
                EmuResultBody(
                    current = current,
                    arch = arch,
                    colors = colors,
                    traceExpanded = traceExpanded,
                    onToggleTrace = { traceExpanded = !traceExpanded },
                    onOpenTrace = onOpenTrace
                )
            }
            if (pinnedChrome) {
                // The dialog bounds the panel's height, so the middle takes what
                // is left and scrolls; the title and the Close / Run again row
                // stay on screen even with a 200-entry TRACE expanded.
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f, fill = false)
                        .verticalScroll(rememberScrollState()),
                    content = body
                )
                Spacer(Modifier.height(12.dp))
            } else {
                body()
                Spacer(Modifier.height(14.dp))
            }
            EmuResultFooter(colors, running, onClose) { report = null }
        }
    }
}

/** Title plus the `symbol · address` line the dialog keeps above the scroll. */
@Composable
private fun EmuResultHeader(
    current: EmulationReport,
    name: String?,
    showContext: Boolean,
    arch: EmuArch,
    colors: ELFTraceColors
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text("Emulation Result", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
            if (showContext && name != null) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = name + "  ·  0x" + "%08X".format(current.function),
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        IconButton(
            onClick = {
                val text = buildEmulationReportText(current, arch)
                clipboard.setText(AnnotatedString(text))
                Toast.makeText(context, "Report copied to clipboard", Toast.LENGTH_SHORT).show()
            },
            modifier = Modifier.size(32.dp)
        ) {
            Icon(
                Icons.Default.ContentCopy,
                contentDescription = "Copy Report",
                tint = colors.textSecondary,
                modifier = Modifier.size(16.dp)
            )
        }
    }
    Spacer(Modifier.height(10.dp))
}

/** Everything between the title and the actions: the scrolling half of the dialog. */
@Composable
private fun EmuResultBody(
    current: EmulationReport,
    arch: EmuArch,
    colors: ELFTraceColors,
    traceExpanded: Boolean,
    onToggleTrace: () -> Unit,
    onOpenTrace: ((Long, String?) -> Unit)?,
    onDumpMemory: (() -> Unit)? = null
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    if (current.error != null) {
        Text(
            text = current.error,
            color = colors.fault,
            fontSize = 11.sp
        )
    } else {
        EmuStopLine(current.stop_reason, current.fault?.address, current.fault?.pc, colors)
        Spacer(Modifier.height(4.dp))
        EmuResultRow("Return", "${arch.returnRegister} = 0x${"%08X".format(current.return_value)} (${current.return_value})", colors)
        current.constructed?.let {
            EmuResultRow("Object", "0x${"%08X".format(it)} (built by its constructor)", colors)
        }
        current.jni?.let { jni ->
            var first = true
            if (jni.served.isEmpty()) {
                EmuResultRow("JNI ${jni.table}", "nothing served", colors)
                first = false
            } else {
                // One call per line: a wrapped run of ` · ` joins cannot be
                // scanned. The label prints once, and the rest of the group
                // leaves the same gutter empty.
                jni.served.forEach { call ->
                    EmuResultRow(
                        "JNI ${jni.table}",
                        "${call.name} ×${call.calls}",
                        colors,
                        showLabel = first
                    )
                    first = false
                }
            }
            val vmNote = if (jni.live_vm) "live JVM" else "stub table"
            EmuResultRow("JNI ${jni.table}", vmNote, colors, showLabel = first)
            jni.refused?.let { EmuResultRow("JNI stop", it, colors) }
        }
        current.return_string?.let {
            EmuResultRow("Return string", "\"$it\"", colors)
        }
        if (current.strings.isNotEmpty()) {
            EmuResultRow(
                label = "Strings",
                value = current.strings.joinToString(" · ") { "\"$it\"" },
                colors = colors,
                onClick = {
                    val root = JSONObject().apply {
                        val arr = org.json.JSONArray()
                        current.strings.forEach { arr.put(it) }
                        put("decrypted_strings", arr)
                        if (current.pairip_strings.isNotEmpty()) {
                            put("pairip_strings", JSONObject(current.pairip_strings))
                        }
                    }
                    val jsonText = root.toString(2)
                    try {
                        val savedPath = BinaryExport.toDownloads(context, "pairip.json", jsonText.toByteArray(Charsets.UTF_8))
                        Toast.makeText(context, "Saved $savedPath", Toast.LENGTH_LONG).show()
                    } catch (e: Exception) {
                        clipboard.setText(AnnotatedString(current.strings.joinToString("\n")))
                        Toast.makeText(context, "Decrypted strings copied", Toast.LENGTH_SHORT).show()
                    }
                }
            )
        }
        if (current.pairip_strings.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = colors.border)
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PanelLabel("PAIRIP STRINGS", colors)
                Spacer(Modifier.weight(1f))
                Text(
                    text = "${current.pairip_strings.size} fields",
                    color = colors.textSecondary,
                    fontSize = 10.sp
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "Export pairip.json",
                    color = colors.primary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier
                        .clickable {
                            val root = JSONObject().apply {
                                put("strings", JSONObject(current.pairip_strings))
                                put("methods", JSONObject(current.pairip_methods))
                            }
                            val jsonText = root.toString(2)
                            try {
                                val savedPath = BinaryExport.toDownloads(context, "pairip.json", jsonText.toByteArray(Charsets.UTF_8))
                                Toast.makeText(context, "Saved $savedPath", Toast.LENGTH_LONG).show()
                            } catch (e: Exception) {
                                Toast.makeText(context, "Export failed: ${e.message}", Toast.LENGTH_SHORT).show()
                            }
                        }
                        .padding(horizontal = 4.dp, vertical = 2.dp)
                )
            }
            Spacer(Modifier.height(4.dp))
            val shown = current.pairip_strings.entries.take(5)
            shown.forEach { (field, value) ->
                EmuResultRow(
                    label = field.substringAfterLast("->"),
                    value = "\"$value\"",
                    colors = colors
                )
            }
        }
        if (current.imports_called.isNotEmpty()) {
            current.imports_called.forEachIndexed { index, call ->
                EmuResultRow(
                    "Imports",
                    "${call.name} ×${call.calls}",
                    colors,
                    showLabel = index == 0
                )
            }
        }
        if (current.writes.isNotEmpty()) {
            current.writes.forEachIndexed { index, write ->
                EmuResultRow(
                    "Writes",
                    "0x${"%08X".format(write.address)} +${write.size}",
                    colors,
                    showLabel = index == 0
                )
            }
            EmuResultRow(
                "Writes",
                "total ${plural(current.write_bytes, "byte")}",
                colors,
                showLabel = false
            )
        }
        if (current.trace.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = colors.border)
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PanelLabel("TRACE", colors)
                Spacer(Modifier.weight(1f))
                Text(
                    text = plural(current.trace.size, "target"),
                    color = colors.textSecondary,
                    fontSize = 10.sp
                )
            }
            Spacer(Modifier.height(4.dp))
            val shown = if (traceExpanded) current.trace else current.trace.take(TRACE_PREVIEW_ROWS)
            shown.forEach { step ->
                EmuTraceRow(step, colors, onOpen = onOpenTrace)
            }
            if (current.trace.size > TRACE_PREVIEW_ROWS) {
                EmuShowToggle(
                    text = if (traceExpanded) "Show Less" else "Show All ${current.trace.size}",
                    colors = colors,
                    onClick = onToggleTrace
                )
            }
            if (current.trace_dropped > 0) {
                Text(
                    text = "Showing ${current.trace.size} of ${current.trace.size + current.trace_dropped} targets",
                    color = colors.textSecondary,
                    fontSize = 10.sp,
                    modifier = Modifier.padding(top = 6.dp)
                )
            }
        }
        val registered = current.registered_natives
        if (registered.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            HorizontalDivider(color = colors.border)
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                PanelLabel("REGISTERED NATIVES", colors)
                Spacer(Modifier.weight(1f))
                Text(
                    text = plural(registered.size, "method"),
                    color = colors.textSecondary,
                    fontSize = 10.sp
                )
            }
            Spacer(Modifier.height(4.dp))
            var nativesExpanded by remember(current.function) { mutableStateOf(false) }
            val shownNatives = if (nativesExpanded) registered else registered.take(NATIVE_PREVIEW_ROWS)
            val grouped = shownNatives.groupBy { it.class_name }
            grouped.forEach { (className, methods) ->
                if (!className.isNullOrEmpty()) {
                    Text(
                        text = className.replace('/', '.'),
                        color = colors.primary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 6.dp, bottom = 2.dp)
                    )
                }
                methods.forEach { native ->
                    EmuNativeRow(native, colors, onOpenNative = { addr, nName ->
                        onOpenTrace?.invoke(addr, nName)
                    })
                }
            }
            if (registered.size > NATIVE_PREVIEW_ROWS) {
                EmuShowToggle(
                    text = if (nativesExpanded) "Show Less" else "Show All ${registered.size}",
                    colors = colors,
                    onClick = { nativesExpanded = !nativesExpanded }
                )
            }
        }
    }
}

/** One registered native: 2-row mobile layout (name + address on row 1, full signature on row 2). */
@Composable
private fun EmuNativeRow(
    native: EmuRegisteredNative,
    colors: ELFTraceColors,
    onOpenNative: ((Long, String?) -> Unit)? = null
) {
    val rowModifier = if (onOpenNative != null) {
        Modifier
            .fillMaxWidth()
            .clickable { onOpenNative(native.address, native.name) }
            .padding(vertical = 4.dp)
    } else {
        Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
    }
    Column(modifier = rowModifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = native.name,
                color = colors.textPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = "0x" + "%08X".format(native.address),
                color = colors.address,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                maxLines = 1,
                modifier = Modifier.padding(start = 8.dp)
            )
        }
        if (native.signature.isNotEmpty()) {
            Text(
                text = native.signature,
                color = colors.textSecondary.copy(alpha = 0.75f),
                fontFamily = FontFamily.Monospace,
                fontSize = 9.5.sp,
                lineHeight = 13.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 1.dp)
            )
        }
    }
}

/** A `Show All` / `Show Less` row with a full-width 44 dp touch target. */
@Composable
private fun EmuShowToggle(text: String, colors: ELFTraceColors, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 44.dp)
            .clickable { onClick() },
        contentAlignment = Alignment.CenterStart
    ) {
        Text(
            text = text,
            color = colors.primary,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium
        )
    }
}

/** `Close | Run again`: pinned to the dialog's bottom edge, outside the scroll. */
@Composable
private fun EmuResultFooter(
    colors: ELFTraceColors,
    running: Boolean,
    onClose: (() -> Unit)?,
    onRunAgain: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End,
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onClose != null) {
            OutlinedButton(
                onClick = onClose,
                modifier = Modifier.height(36.dp),
                shape = RoundedCornerShape(9.dp),
                colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                border = BorderStroke(1.dp, colors.border)
            ) {
                Text("Close", color = colors.textSecondary, fontSize = 12.5.sp)
            }
            Spacer(Modifier.width(8.dp))
        }
        EmuActionButton(
            label = if (running) "Running" else "Run Again",
            colors = colors,
            running = running,
            enabled = !running,
            showIcon = false,
            onClick = onRunAgain
        )
    }
}

internal fun buildEmulationReportText(report: EmulationReport, arch: EmuArch): String {
    val sb = StringBuilder()
    sb.appendLine("=== ELFTrace Emulation Result ===")
    sb.appendLine("Status: ${prettyStopReason(report.stop_reason)}")
    sb.appendLine("Return: ${arch.returnRegister} = 0x${"%08X".format(report.return_value)} (${report.return_value})")

    if (report.strings.isNotEmpty()) {
        sb.appendLine("\nDecrypted Strings:")
        report.strings.forEach { sb.appendLine("  \"$it\"") }
    }

    if (report.registered_natives.isNotEmpty()) {
        sb.appendLine("\nRegistered Natives (${report.registered_natives.size}):")
        report.registered_natives.forEach { native ->
            sb.appendLine("  ${native.displayName} ${native.signature} -> 0x${"%08X".format(native.address)}")
        }
    }

    if (report.pairip_strings.isNotEmpty()) {
        sb.appendLine("\nPairip Strings (${report.pairip_strings.size}):")
        report.pairip_strings.forEach { (field, str) ->
            sb.appendLine("  $field = \"$str\"")
        }
    }

    report.jni?.let { jni ->
        if (jni.served.isNotEmpty()) {
            sb.appendLine("\nJNI Calls Served:")
            jni.served.forEach { sb.appendLine("  ${it.name} ×${it.calls}") }
        }
    }

    if (report.imports_called.isNotEmpty()) {
        sb.appendLine("\nImports Called:")
        report.imports_called.forEach { sb.appendLine("  ${it.name} ×${it.calls}") }
    }

    if (report.write_bytes > 0) {
        sb.appendLine("\nMemory Writes: ${report.write_bytes} bytes")
    }
    return sb.toString().trimEnd()
}

/**
 * The panel's one action shape: a compact 9 dp semi-box that sizes to its label,
 * so `Run` and `Run Again` read as the same control and never become a banner.
 * Dialog footers pass [showIcon] = false; only the form's `Run` keeps the play
 * glyph, since a running state already swaps it for a spinner.
 */
@Composable
private fun EmuActionButton(
    label: String,
    colors: ELFTraceColors,
    modifier: Modifier = Modifier,
    running: Boolean = false,
    enabled: Boolean = true,
    showIcon: Boolean = true,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(36.dp),
        shape = RoundedCornerShape(9.dp),
        contentPadding = PaddingValues(horizontal = 18.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.primary,
            contentColor = colors.bg,
            disabledContainerColor = colors.border,
            disabledContentColor = colors.textSecondary
        )
    ) {
        if (running) {
            CircularProgressIndicator(
                modifier = Modifier.size(15.dp),
                strokeWidth = 2.dp,
                color = colors.bg
            )
            Spacer(Modifier.width(6.dp))
        } else if (showIcon) {
            Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(17.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(label, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
    }
}

/** The stop reason as a short human sentence. */
@Composable
private fun EmuStopLine(reason: String, faultAddress: Long?, faultPc: Long?, colors: ELFTraceColors) {
    Text(
        text = stopLine(reason, faultAddress, faultPc),
        color = if (isFaultStop(reason)) colors.fault else colors.textPrimary,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium
    )
}

@Composable
private fun PanelLabel(text: String, colors: ELFTraceColors) {
    Text(
        text = text,
        color = colors.textSecondary,
        fontSize = 10.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = 1.sp
    )
}

/**
 * One trace row: address, its symbol, the repeat count when a loop hit it again.
 * A `call` row is named after the import it called and sits on the block that
 * made the call, so tapping it lands on real code in both cases.
 */
@Composable
private fun EmuTraceRow(
    step: EmuTraceStep,
    colors: ELFTraceColors,
    onOpen: ((Long, String?) -> Unit)?
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onOpen != null) Modifier.clickable { onOpen(step.address, step.symbol) } else Modifier)
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = "0x" + "%08X".format(step.address),
            color = colors.address,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp
        )
        Spacer(Modifier.width(10.dp))
        Text(
            text = step.symbol ?: (if (step.kind == "call") "call" else ""),
            color = if (step.kind == "call") colors.primary else colors.textPrimary,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (step.kind == "call") {
            Text(
                text = "call",
                color = colors.textSecondary,
                fontSize = 10.sp,
                modifier = Modifier.padding(start = 6.dp)
            )
        }
        if (step.count > 1) {
            Text(
                text = "×${step.count}",
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                modifier = Modifier.padding(start = 8.dp)
            )
        }
    }
}

@Composable
private fun EmuResultRow(
    label: String,
    value: String,
    colors: ELFTraceColors,
    showLabel: Boolean = true,
    onClick: (() -> Unit)? = null
) {
    val rowModifier = if (onClick != null) {
        Modifier
            .fillMaxWidth()
            .clickable { onClick() }
            .padding(top = 4.dp)
    } else {
        Modifier
            .fillMaxWidth()
            .padding(top = 4.dp)
    }
    Row(modifier = rowModifier) {
        Text(
            // A multi-line group (JNI VM, Imports, Writes) prints its label once
            // and leaves the gutter empty on the rest, so the block reads as one
            // list rather than a repeated column of shouting.
            if (showLabel) label.uppercase() else "",
            color = colors.textSecondary.copy(alpha = 0.6f),
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.sp,
            modifier = Modifier.width(92.dp)
        )
        Text(
            value,
            color = colors.textPrimary,
            fontFamily = FontFamily.Monospace,
            fontSize = 11.sp
        )
    }
}

/** Accept `0x6bc98`, decimal `441496`, or bare hex `6bc98`. */
private fun parseOffset(input: String): Long? {
    val text = input.trim()
    if (text.isEmpty()) return null
    return try {
        val value = when {
            text.startsWith("0x", ignoreCase = true) -> text.substring(2).toLong(16)
            text.all { it.isDigit() } -> text.toLong()
            else -> text.toLong(16)
        }
        value.takeIf { it >= 0 }
    } catch (_: NumberFormatException) {
        null
    }
}

/** One flat decision row: edge, branch address, then `cmp ...; b...`. */
@Composable
private fun EmuPathRow(
    point: PathDecisionPoint,
    colors: ELFTraceColors,
    onOpen: ((Long, String?) -> Unit)?
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onOpen != null) Modifier.clickable { onOpen(point.address, point.instruction) } else Modifier)
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = point.edge,
            color = colors.primary,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.sp,
            modifier = Modifier.width(52.dp)
        )
        Text(
            text = "0x" + "%08X".format(point.address),
            color = colors.address,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.5.sp,
            modifier = Modifier.width(88.dp)
        )
        Text(
            text = point.instruction,
            color = colors.textPrimary,
            fontFamily = FontFamily.Monospace,
            fontSize = 10.5.sp,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
    }
}
