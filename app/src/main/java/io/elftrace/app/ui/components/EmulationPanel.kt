package io.elftrace.app.ui.components

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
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
    emulate: (Long, String, (EmulationReport) -> Unit) -> Unit,
    onRunningChange: (Boolean) -> Unit = {},
    onClose: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalELFTraceColors.current
    var argsInput by remember(address) { mutableStateOf("") }
    var stringInput by remember(address) { mutableStateOf("") }
    var running by remember(address) { mutableStateOf(false) }
    var constructFirst by remember(address) { mutableStateOf(false) }
    var syntheticThis by remember(address) { mutableStateOf(false) }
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
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = argsInput,
                onValueChange = { argsInput = it },
                label = { Text("Arguments (optional)") },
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
                label = { Text("Stack string (optional)") },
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
                text = "Placed on the stack so string-taking functions have input",
                color = colors.textSecondary,
                fontSize = 10.sp
            )
            Spacer(Modifier.height(4.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = constructFirst,
                    onCheckedChange = { constructFirst = it },
                    enabled = !running
                )
                Text(
                    text = "Build the object first (run its constructor)",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
            Text(
                text = "Only when no arguments are given: runs the class's own constructor, then passes the object it returns as this/self",
                color = colors.textSecondary,
                fontSize = 10.sp
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = syntheticThis,
                    onCheckedChange = {
                        syntheticThis = it
                        if (it) constructFirst = false
                    },
                    enabled = !running
                )
                Text(
                    text = "Use a synthetic zeroed object as this",
                    color = colors.textSecondary,
                    fontSize = 12.sp
                )
            }
            Text(
                text = "Last resort when there is no constructor: passes a zeroed 4 KiB block; the result says so and every field read returns 0",
                color = colors.textSecondary,
                fontSize = 10.sp
            )
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (running) {
                    Text("Running…", color = colors.textSecondary, fontSize = 12.sp)
                    Spacer(Modifier.width(12.dp))
                }
                if (onClose != null) {
                    TextButton(onClick = onClose, enabled = !running) {
                        Text("Cancel", color = colors.textSecondary)
                    }
                    Spacer(Modifier.width(8.dp))
                }
                Button(
                    onClick = {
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
                        if (constructFirst && args.isEmpty() && stringInput.isBlank()) {
                            obj.put("construct_this", true)
                        }
                        if (syntheticThis && args.isEmpty() && stringInput.isBlank()) {
                            obj.put("synthetic_this", true)
                        }
                        emulate(address, obj.toString()) { rep ->
                            running = false
                            report = rep
                        }
                    },
                    enabled = !running,
                    colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                ) {
                    Text("Run", color = colors.bg, fontWeight = FontWeight.Bold)
                }
            }
        } else {
            Text("Emulation Result", color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(4.dp))
            Text(
                text = "0x${"%08X".format(current.function)} · ${current.summary}",
                color = colors.textSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp
            )
            Spacer(Modifier.height(8.dp))
            if (current.error != null) {
                Text(
                    text = "Error: ${current.error}",
                    color = colors.mnemonic,
                    fontSize = 12.sp
                )
            } else {
                EmuResultRow("Return", "${arch.returnRegister} = 0x${"%08X".format(current.return_value)} (${current.return_value})", colors)
                current.constructed?.let {
                    EmuResultRow("Object", "0x${"%08X".format(it)} (built by its constructor)", colors)
                }
                EmuResultRow("Stopped", current.stop_reason, colors)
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
                current.warnings.forEach { w ->
                    Text(
                        text = "⚠ $w",
                        color = colors.annotation,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                TextButton(onClick = { report = null }) {
                    Text("Back", color = colors.textSecondary)
                }
                if (onClose != null) {
                    Spacer(Modifier.width(8.dp))
                    Button(
                        onClick = onClose,
                        colors = ButtonDefaults.buttonColors(containerColor = colors.primary)
                    ) {
                        Text("Close", color = colors.bg, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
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
