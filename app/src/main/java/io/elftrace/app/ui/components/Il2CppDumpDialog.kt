package io.elftrace.app.ui.components

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.Il2CppClassDump
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel

@Composable
fun Il2CppDumpDialog(
    viewModel: ELFTraceViewModel,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalELFTraceColors.current
    val clipboardManager = LocalClipboardManager.current
    val report by viewModel.il2cppDumpReport.collectAsState()
    val isLoading by viewModel.isDumpingIl2Cpp.collectAsState()

    var activeTab by remember { mutableIntStateOf(0) }
    var searchQuery by remember { mutableStateOf("") }
    var expandedClassName by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(report) {
        if (report == null && !isLoading) {
            viewModel.loadIl2CppDump()
        }
    }

    AlertDialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface,
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp)
                .heightIn(max = dialogMaxHeight(0.85f))
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Unity Il2Cpp C# Dump",
                            color = colors.primary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold
                        )
                        if (report != null) {
                            Text(
                                text = report!!.summary,
                                color = colors.textSecondary,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    IconButton(onClick = onDismiss, modifier = Modifier.size(28.dp)) {
                        Icon(Icons.Default.Close, contentDescription = "Close", tint = colors.textSecondary, modifier = Modifier.size(16.dp))
                    }
                }

                Spacer(Modifier.height(8.dp))

                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    val classCount = report?.sampleClasses?.size ?: 0
                    FilterChip(
                        selected = activeTab == 0,
                        onClick = { activeTab = 0 },
                        label = { Text("Classes ($classCount)", fontSize = 11.5.sp) }
                    )
                    FilterChip(
                        selected = activeTab == 1,
                        onClick = { activeTab = 1 },
                        label = { Text("dump.cs (Source)", fontSize = 11.5.sp) }
                    )
                }

                Spacer(Modifier.height(8.dp))

                if (isLoading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            CircularProgressIndicator(modifier = Modifier.size(32.dp), strokeWidth = 2.dp, color = colors.primary)
                            Spacer(Modifier.height(8.dp))
                            Text("Reconstructing C# classes and methods...", color = colors.textSecondary, fontSize = 12.sp)
                        }
                    }
                } else if (report == null || report!!.total_classes == 0) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "No C# classes found. Load script.json or global-metadata.dat to resolve Il2Cpp metadata.",
                            color = colors.textSecondary,
                            fontSize = 12.sp,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                            modifier = Modifier.padding(16.dp)
                        )
                    }
                } else {
                    val rep = report!!

                    if (activeTab == 0) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = colors.card,
                            border = BorderStroke(1.dp, colors.border),
                            modifier = Modifier.fillMaxWidth().height(36.dp)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Default.Search, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(6.dp))
                                BasicTextField(
                                    value = searchQuery,
                                    onValueChange = { searchQuery = it },
                                    singleLine = true,
                                    textStyle = TextStyle(color = colors.textPrimary, fontSize = 12.sp, fontFamily = FontFamily.Monospace),
                                    cursorBrush = SolidColor(colors.primary),
                                    modifier = Modifier.weight(1f),
                                    decorationBox = { inner ->
                                        if (searchQuery.isEmpty()) {
                                            Text("Filter class or method name", color = colors.textSecondary, fontSize = 11.sp)
                                        }
                                        inner()
                                    }
                                )
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }, modifier = Modifier.size(20.dp)) {
                                        Icon(Icons.Default.Close, contentDescription = "Clear", tint = colors.textSecondary, modifier = Modifier.size(12.dp))
                                    }
                                }
                            }
                        }

                        Spacer(Modifier.height(8.dp))

                        val filteredClasses = remember(rep.sampleClasses, searchQuery) {
                            if (searchQuery.isBlank()) rep.sampleClasses
                            else {
                                rep.sampleClasses.filter { cls ->
                                    cls.name.contains(searchQuery, ignoreCase = true) ||
                                    cls.namespace.contains(searchQuery, ignoreCase = true) ||
                                    cls.methods.any { it.contains(searchQuery, ignoreCase = true) }
                                }
                            }
                        }

                        LazyColumn(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            items(filteredClasses, key = { "${it.namespace}.${it.name}" }) { cls ->
                                val isExpanded = expandedClassName == "${cls.namespace}.${cls.name}"
                                Card(
                                    colors = CardDefaults.cardColors(containerColor = colors.card),
                                    shape = RoundedCornerShape(8.dp),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(8.dp))
                                        .clickable {
                                            expandedClassName = if (isExpanded) null else "${cls.namespace}.${cls.name}"
                                        }
                                ) {
                                    Column(modifier = Modifier.padding(10.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                if (cls.namespace.isNotEmpty()) {
                                                    Text(cls.namespace, color = colors.textSecondary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                                }
                                                Text(cls.name, color = colors.primary, fontSize = 13.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                            }
                                            Row(verticalAlignment = Alignment.CenterVertically) {
                                                Text(
                                                    text = "${cls.methods.size} methods",
                                                    color = colors.textSecondary,
                                                    fontSize = 10.sp,
                                                    fontFamily = FontFamily.Monospace
                                                )
                                                Icon(
                                                    imageVector = if (isExpanded) Icons.Default.KeyboardArrowUp else Icons.Default.KeyboardArrowDown,
                                                    contentDescription = null,
                                                    tint = colors.textSecondary,
                                                    modifier = Modifier.size(16.dp)
                                                )
                                            }
                                        }

                                        if (isExpanded) {
                                            Spacer(Modifier.height(8.dp))
                                            HorizontalDivider(color = colors.border, thickness = 0.5.dp)
                                            Spacer(Modifier.height(6.dp))

                                            cls.methods.forEach { meth ->
                                                Text(
                                                    text = meth,
                                                    color = colors.textPrimary,
                                                    fontSize = 10.5.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                    lineHeight = 15.sp,
                                                    modifier = Modifier.padding(vertical = 1.dp)
                                                )
                                            }

                                            Spacer(Modifier.height(6.dp))
                                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                                OutlinedButton(
                                                    onClick = {
                                                        val classText = buildString {
                                                            if (cls.namespace.isNotEmpty()) appendLine("// Namespace: ${cls.namespace}")
                                                            appendLine("public class ${cls.name} {")
                                                            cls.methods.forEach { appendLine("    // $it"); appendLine("    public void ${it.substringBefore(" ") }();") }
                                                            appendLine("}")
                                                        }
                                                        clipboardManager.setText(AnnotatedString(classText))
                                                        Toast.makeText(context, "Copied class ${cls.name} to clipboard", Toast.LENGTH_SHORT).show()
                                                    },
                                                    shape = RoundedCornerShape(6.dp),
                                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                                    modifier = Modifier.height(28.dp)
                                                ) {
                                                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(12.dp))
                                                    Spacer(Modifier.width(4.dp))
                                                    Text("Copy Class", fontSize = 10.sp)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // Source view (dump.cs)
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f)
                                .background(colors.card, RoundedCornerShape(8.dp))
                                .padding(10.dp)
                                .verticalScroll(rememberScrollState())
                                .horizontalScroll(rememberScrollState())
                        ) {
                            SelectionContainer {
                                Text(
                                    text = rep.csSource,
                                    color = colors.operands,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.5.sp,
                                    lineHeight = 15.sp
                                )
                            }
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))

                DialogFooter {
                    DialogSecondaryButton(label = "Close", onClick = onDismiss)
                    Spacer(Modifier.width(8.dp))
                    if (report != null && report!!.csSource.isNotEmpty()) {
                        DialogPrimaryButton(
                            label = "Copy dump.cs",
                            onClick = {
                                clipboardManager.setText(AnnotatedString(report!!.csSource))
                                Toast.makeText(context, "Copied full dump.cs to clipboard", Toast.LENGTH_SHORT).show()
                                onDismiss()
                            }
                        )
                    }
                }
            }
        }
    }
}
