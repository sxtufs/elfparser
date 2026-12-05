package io.elftrace.app.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.EmulationReport
import io.elftrace.app.core.models.EmuArch
import io.elftrace.app.ui.theme.ELFTraceColors
import io.elftrace.app.ui.theme.LocalELFTraceColors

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
    /** Draw the `symbol · address` line under the result title. Off when the
     *  screen above already shows both in its back-bar. */
    showContext: Boolean = true,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    var argsInput by remember(address) { mutableStateOf("") }
    var stringInput by remember(address) { mutableStateOf("") }
    var running by remember(address) { mutableStateOf(false) }
    var report by remember(address) { mutableStateOf<EmulationReport?>(null) }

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
            Spacer(Modifier.height(18.dp))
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
                if (withObject) {
                    obj.put("construct_this", true)
                }
                emulate(address, obj.toString()) { rep ->
                    running = false
                    report = rep
                }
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
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (onClose != null) {
                    OutlinedButton(
                        onClick = onClose,
                        enabled = !running,
                        modifier = Modifier.weight(1f).height(40.dp),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        Text("Cancel", color = colors.textSecondary, fontSize = 13.sp)
                    }
                } else {
                    Spacer(Modifier.weight(1f))
                }
                EmuActionButton(
                    label = if (running) "Running…" else "Run",
                    colors = colors,
                    running = running,
                    enabled = !running,
                    onClick = { start(false) }
                )
            }
        } else {
            Text("Emulation Result", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
            if (showContext) {
                Spacer(Modifier.height(2.dp))
                Text(
                    text = (name ?: "function") + "  ·  0x" + "%08X".format(current.function),
                    color = colors.textSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    maxLines = 1
                )
            }
            Spacer(Modifier.height(10.dp))
            if (current.error != null) {
                Text(
                    text = current.error,
                    color = colors.fault,
                    fontSize = 11.sp
                )
            } else {
                EmuStopLine(current.stop_reason, colors)
                Spacer(Modifier.height(4.dp))
                EmuResultRow("Return", "${arch.returnRegister} = 0x${"%08X".format(current.return_value)} (${current.return_value})", colors)
                current.constructed?.let {
                    EmuResultRow("Object", "0x${"%08X".format(it)} (built by its constructor)", colors)
                }
                current.jni?.let { jni ->
                    val served = jni.served.joinToString(" · ") { "${it.name} ×${it.calls}" }
                    EmuResultRow(
                        "JNI ${jni.table}",
                        (if (served.isEmpty()) "nothing served" else "served $served") +
                            (if (jni.live_vm) " (live JVM)" else " (stub table)"),
                        colors
                    )
                    jni.refused?.let { EmuResultRow("JNI stop", it, colors) }
                }
                current.return_string?.let {
                    EmuResultRow("Return string", "\"$it\"", colors)
                }
                if (current.strings.isNotEmpty()) {
                    EmuResultRow("Strings", current.strings.joinToString(" · ") { "\"$it\"" }, colors)
                }
                if (current.imports_called.isNotEmpty()) {
                    EmuResultRow(
                        "Imports",
                        current.imports_called.joinToString(" · ") { "${it.name} ×${it.calls}" },
                        colors
                    )
                }
                if (current.writes.isNotEmpty()) {
                    EmuResultRow(
                        "Writes",
                        current.writes.joinToString(" · ") { "0x${"%08X".format(it.address)} +${it.size}" } +
                            " (${current.write_bytes} bytes)",
                        colors
                    )
                }
                val notes = novelNotes(current.warnings, listOfNotNull(current.jni?.refused))
                if (notes.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = colors.border)
                    Spacer(Modifier.height(8.dp))
                    PanelLabel("NOTES", colors)
                    notes.forEach { note ->
                        Text(
                            text = note,
                            color = colors.textSecondary,
                            fontSize = 11.sp,
                            lineHeight = 15.sp,
                            modifier = Modifier.padding(top = 5.dp)
                        )
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (onClose != null) {
                    OutlinedButton(
                        onClick = onClose,
                        modifier = Modifier.height(40.dp),
                        shape = RoundedCornerShape(9.dp),
                        colors = ButtonDefaults.outlinedButtonColors(containerColor = Color.Transparent),
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        Text("Close", color = colors.textSecondary, fontSize = 12.5.sp)
                    }
                    Spacer(Modifier.width(8.dp))
                }
                EmuActionButton(
                    label = if (running) "Running…" else "Run again",
                    colors = colors,
                    running = running,
                    enabled = !running,
                    onClick = { report = null }
                )
            }
        }
    }
}

/**
 * The panel's one action shape: a compact 9 dp semi-box with a 140 dp floor, so
 * `Run` and `Run again` read as the same control and never become a banner.
 */
@Composable
private fun EmuActionButton(
    label: String,
    colors: ELFTraceColors,
    modifier: Modifier = Modifier,
    running: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(40.dp).widthIn(min = 140.dp),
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
        } else {
            Icon(Icons.Default.PlayArrow, contentDescription = null, modifier = Modifier.size(17.dp))
        }
        Spacer(Modifier.width(6.dp))
        Text(label, fontWeight = FontWeight.SemiBold, fontSize = 12.5.sp)
    }
}

/** The stop reason as a short human sentence, rust-tinted when it is a fault. */
@Composable
private fun EmuStopLine(reason: String, colors: ELFTraceColors) {
    Text(
        text = prettyStopReason(reason),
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

@Composable
private fun EmuResultRow(label: String, value: String, colors: ELFTraceColors) {
    Row(modifier = Modifier.fillMaxWidth().padding(top = 4.dp)) {
        Text(
            label.uppercase(),
            color = colors.textSecondary,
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
