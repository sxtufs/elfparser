package io.elftrace.app.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.elftrace.app.core.models.StringItem
import io.elftrace.app.core.models.XRefItem
import io.elftrace.app.ui.rememberWindowLayout
import io.elftrace.app.ui.theme.*
import io.elftrace.app.viewmodel.ELFTraceViewModel
import io.elftrace.app.viewmodel.Screen

@OptIn(ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
fun StringsScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val stringsList by viewModel.stringsList.collectAsState()
    var search by remember { mutableStateOf("") }
    var selectedString by remember { mutableStateOf<StringItem?>(null) }
    var xrefsList by remember { mutableStateOf<List<XRefItem>>(emptyList()) }
    var refFilter by remember { mutableStateOf("all") }
    val stringXrefs by viewModel.stringXrefs.collectAsState()
    val xrefFor = remember(stringXrefs) {
        stringXrefs.associate { it.strAddr to it.codeAddr }
    }

    val cleanHex = search.trim().removePrefix("0x").removePrefix("0X")
    val filtered = remember(search, stringsList, refFilter, xrefFor) {
        val base = if (search.isBlank()) stringsList
        else {
            stringsList.filter { item ->
                item.string.contains(search, ignoreCase = true) ||
                (cleanHex.isNotEmpty() && "%08X".format(item.vaddr).contains(cleanHex, ignoreCase = true))
            }
        }
        when (refFilter) {
            "refd" -> base.filter { xrefFor.containsKey(it.vaddr) }
            "unrefd" -> base.filter { !xrefFor.containsKey(it.vaddr) }
            else -> base
        }
    }

    val wide = rememberWindowLayout().twoPane

    // The search field and the filters are one block: full width above the
    // list in portrait, a 260dp rail in landscape so the list keeps the height.
    val filters: @Composable (Modifier) -> Unit = { modifier ->
        Column(modifier = modifier) {
        // Same control as the Emulate picker: one 40dp surface with the glyph
        // inside the field, so both Analysis panes open the same way.
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = colors.card,
            border = BorderStroke(
                1.dp,
                if (search.isNotEmpty()) colors.primary.copy(alpha = 0.5f) else colors.border
            ),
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
                    value = search,
                    onValueChange = { search = it },
                    singleLine = true,
                    textStyle = TextStyle(
                        color = colors.textPrimary,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    ),
                    cursorBrush = SolidColor(colors.primary),
                    modifier = Modifier.weight(1f),
                    decorationBox = { inner ->
                        if (search.isEmpty()) {
                            Text(
                                "Filter string or address",
                                color = colors.textSecondary,
                                fontSize = 12.sp
                            )
                        }
                        inner()
                    }
                )
                if (search.isNotEmpty()) {
                    IconButton(onClick = { search = "" }, modifier = Modifier.size(24.dp)) {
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

        Spacer(Modifier.height(6.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(
                selected = refFilter == "all",
                onClick = { refFilter = "all" },
                label = { Text("All", fontSize = 11.sp) }
            )
            FilterChip(
                selected = refFilter == "refd",
                onClick = { refFilter = "refd" },
                label = { Text("Referenced", fontSize = 11.sp) }
            )
            FilterChip(
                selected = refFilter == "unrefd",
                onClick = { refFilter = "unrefd" },
                label = { Text("Unreferenced", fontSize = 11.sp) }
            )
        }

        if (wide) {
            // The rail is mostly empty under the chips, so it carries the
            // counts and the reference split instead of blank space.
            Spacer(Modifier.height(14.dp))
            Text(
                text = "${filtered.size} of ${stringsList.size}",
                color = colors.textPrimary,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "strings shown",
                color = colors.textSecondary,
                fontSize = 10.sp
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = "${xrefFor.size} referenced",
                color = colors.textSecondary,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace
            )
        }
        }
    }

    val list: @Composable (Modifier) -> Unit = { modifier ->
        LazyColumn(
            modifier = modifier.fillMaxSize(),
            flingBehavior = rememberMomentumFlingBehavior(),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            itemsIndexed(
                items = filtered,
                key = { idx, it -> "${idx}_${it.vaddr}_${it.paddr}" },
                contentType = { _, _ -> "string" }
            ) { _, item ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = colors.card),
                    shape = RoundedCornerShape(6.dp),
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            val codeAddr = xrefFor[item.vaddr]
                            if (codeAddr != null) {
                                viewModel.jumpToStringReference(item.vaddr)
                                viewModel.codeSubTab.value = 0
                                viewModel.navigateTo(Screen.Code)
                            } else {
                                selectedString = item
                                viewModel.loadXrefsFor(item.vaddr) { list ->
                                    xrefsList = list
                                }
                            }
                        }
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "0x${"%08X".format(item.vaddr)}",
                            color = colors.address,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            modifier = Modifier.width(90.dp)
                        )
                        Text(
                            text = item.string,
                            color = colors.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }
    }

    if (wide) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.bg)
                .padding(8.dp)
        ) {
            filters(Modifier.width(248.dp).fillMaxHeight())
            Spacer(Modifier.width(10.dp))
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .fillMaxHeight()
                    .background(colors.border)
            )
            Spacer(Modifier.width(10.dp))
            list(Modifier.weight(1f))
        }
    } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(colors.bg)
                .padding(horizontal = 12.dp, vertical = 6.dp)
        ) {
            filters(Modifier.fillMaxWidth())
            Spacer(Modifier.height(4.dp))
            list(Modifier.fillMaxWidth())
        }
    }

    // XREF Dialog when tapping a string
        if (selectedString != null) {
            val str = selectedString!!
            val count = xrefsList.size
            val titleText = when (count) {
                0 -> "No Cross-References"
                1 -> "1 Cross-Reference"
                else -> "$count Cross-References"
            }
            AlertDialog(onDismissRequest = { selectedString = null }) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface,
                    border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp)
                ) {
                    Column(modifier = Modifier.fillMaxWidth().padding(16.dp)) {
                        Text(titleText, color = colors.primary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(4.dp))
                        Text("\"${str.string}\"", color = colors.textPrimary, fontFamily = FontFamily.Monospace, fontSize = 11.sp, maxLines = 2)
                        Spacer(Modifier.height(8.dp))
                        if (xrefsList.isEmpty()) {
                            Text("No direct instruction references found.", color = colors.textSecondary, fontSize = 12.sp)
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxWidth().heightIn(max = 260.dp),
                                flingBehavior = rememberMomentumFlingBehavior(),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                items(xrefsList) { ref ->
                                    Card(
                                        colors = CardDefaults.cardColors(containerColor = colors.card),
                                        shape = RoundedCornerShape(8.dp),
                                        border = androidx.compose.foundation.BorderStroke(1.dp, colors.border),
                                        modifier = Modifier.fillMaxWidth().clickable {
                                            viewModel.selectFunction(ref.from_address, ref.caller_func ?: "caller")
                                            viewModel.codeSubTab.value = 0
                                            viewModel.navigateTo(Screen.Code)
                                            selectedString = null
                                        }
                                    ) {
                                        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)) {
                                            Text("In: ${ref.caller_func ?: "unknown"}", color = colors.primary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                            Text("0x${"%08X".format(ref.from_address)}: ${ref.instruction}", color = colors.textPrimary, fontFamily = FontFamily.Monospace, fontSize = 10.sp)
                                        }
                                    }
                                }
                            }
                        }
                        Spacer(Modifier.height(10.dp))
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            TextButton(onClick = { selectedString = null }) {
                                Text("Close", color = colors.primary)
                            }
                        }
                    }
                }
            }
}
}
