package io.elftrace.app.ui.screens

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Base64
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.elftrace.app.core.McpServer
import io.elftrace.app.core.models.DexClassInfo
import io.elftrace.app.core.models.DexMethodInfo
import io.elftrace.app.core.models.NativeLinks
import io.elftrace.app.core.models.PackageBatch
import io.elftrace.app.core.models.PackageBatchRow
import io.elftrace.app.core.models.PackageComponent
import io.elftrace.app.core.models.PackageComponentQuery
import io.elftrace.app.core.models.PackageHermesFunction
import io.elftrace.app.core.models.PackageHermesPage
import io.elftrace.app.core.models.PackageIcon
import io.elftrace.app.core.models.PackageLibrary
import io.elftrace.app.core.models.PackageResourceQuery
import io.elftrace.app.core.models.PackageResourceRow
import io.elftrace.app.core.models.PackageResources
import io.elftrace.app.core.models.PackageSummary
import io.elftrace.app.core.models.PackageXref
import io.elftrace.app.core.models.PackageXrefHit
import io.elftrace.app.core.models.SharedString
import io.elftrace.app.core.models.StringCrossReference
import io.elftrace.app.ui.theme.AmberAccent
import io.elftrace.app.ui.theme.GreenAccent
import io.elftrace.app.ui.theme.LocalELFTraceColors
import io.elftrace.app.viewmodel.ELFTraceViewModel
import java.io.File
import java.io.FileOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * An APK read as a package: identity and signing, its `classes*.dex` files,
 * Hermes bundles and native libraries. A DEX opens into a class browser, and a
 * library extracts into the ELF analyzer.
 */
@Composable
fun PackageScreen(viewModel: ELFTraceViewModel) {
    val colors = LocalELFTraceColors.current
    val summary by viewModel.packageSummary.collectAsStateWithLifecycle()
    val loading by viewModel.packageLoading.collectAsStateWithLifecycle()
    val error by viewModel.packageError.collectAsStateWithLifecycle()
    val links by viewModel.packageLinks.collectAsStateWithLifecycle()
    val resources by viewModel.packageResources.collectAsStateWithLifecycle()
    val resourcesError by viewModel.packageResourcesError.collectAsStateWithLifecycle()
    val components by viewModel.packageComponents.collectAsStateWithLifecycle()
    val componentsError by viewModel.packageComponentsError.collectAsStateWithLifecycle()
    val sharedStrings by viewModel.packageStrings.collectAsStateWithLifecycle()
    val stringsLoading by viewModel.packageStringsLoading.collectAsStateWithLifecycle()
    val stringsError by viewModel.packageStringsError.collectAsStateWithLifecycle()
    val icon by viewModel.packageIcon.collectAsStateWithLifecycle()
    val batch by viewModel.packageBatch.collectAsStateWithLifecycle()
    val batchLoading by viewModel.packageBatchLoading.collectAsStateWithLifecycle()
    val batchError by viewModel.packageBatchError.collectAsStateWithLifecycle()
    val xref by viewModel.packageXref.collectAsStateWithLifecycle()
    val xrefLoading by viewModel.packageXrefLoading.collectAsStateWithLifecycle()
    val xrefError by viewModel.packageXrefError.collectAsStateWithLifecycle()
    val hermesBundle by viewModel.hermesBundle.collectAsStateWithLifecycle()
    val hermesPage by viewModel.hermesPage.collectAsStateWithLifecycle()
    val hermesLoading by viewModel.hermesLoading.collectAsStateWithLifecycle()
    val hermesError by viewModel.hermesError.collectAsStateWithLifecycle()

    val dexName by viewModel.packageDexName.collectAsStateWithLifecycle()
    val dexSummary by viewModel.packageDexSummary.collectAsStateWithLifecycle()
    val classes by viewModel.packageClasses.collectAsStateWithLifecycle()
    val classesLoading by viewModel.packageClassesLoading.collectAsStateWithLifecycle()
    val classesError by viewModel.packageClassesError.collectAsStateWithLifecycle()

    val className by viewModel.packageClassName.collectAsStateWithLifecycle()
    val methods by viewModel.packageMethods.collectAsStateWithLifecycle()
    val source by viewModel.packageSource.collectAsStateWithLifecycle()
    val classLoading by viewModel.packageClassLoading.collectAsStateWithLifecycle()
    val classError by viewModel.packageClassError.collectAsStateWithLifecycle()

    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var apkPath by rememberSaveable { mutableStateOf("") }
    var apkName by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf("") }
    var resourceFilter by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(apkPath, summary?.resources?.named) {
        if (apkPath.isNotEmpty() && summary?.resources != null) {
            viewModel.loadPackageResources(apkPath, resourceFilter)
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val copy = withContext(Dispatchers.IO) { copyPackageToCache(context, uri) }
            if (copy == null) {
                Toast.makeText(context, "Could not read the selected APK", Toast.LENGTH_SHORT).show()
            } else {
                apkPath = copy.absolutePath
                apkName = copy.name
                filter = ""
                viewModel.loadPackage(copy.absolutePath)
                viewModel.clearPackageXref()
            }
        }
    }

    fun openDex(name: String) {
        filter = ""
        viewModel.loadPackageDex(apkPath, name)
    }

    BackHandler(enabled = dexName.isNotEmpty()) {
        if (className.isNotEmpty()) viewModel.closePackageClass() else viewModel.closePackageDex()
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, top = 16.dp, end = 16.dp, bottom = 96.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "header") {
            PackageHeader(
                title = apkName.ifEmpty { "Package analysis" },
                onPick = { picker.launch(arrayOf("application/vnd.android.package-archive", "application/zip", "application/octet-stream")) }
            )
        }

        when {
            loading -> item(key = "loading") { StatusCard("Reading package…", withSpinner = true) }

            summary == null && error != null -> item(key = "error") {
                StatusCard("Could not read the package", detail = error, isError = true)
            }

            summary == null -> item(key = "empty") { EmptyPackageCard(colors) }

            dexName.isNotEmpty() -> dexBranch(
                apkPath = apkPath,
                dexName = dexName,
                dexSummary = dexSummary,
                classes = classes,
                classesLoading = classesLoading,
                classesError = classesError,
                className = className,
                methods = methods,
                source = source,
                classLoading = classLoading,
                classError = classError,
                filter = filter,
                onFilter = { filter = it },
                onFilterCommit = { viewModel.filterPackageClasses(apkPath, dexName, it) },
                onOpenClass = { descriptor -> viewModel.loadPackageClass(apkPath, dexName, descriptor) },
                onBack = {
                    if (className.isNotEmpty()) viewModel.closePackageClass()
                    else viewModel.closePackageDex()
                }
            )

            else -> packageBranch(
                summary = summary!!,
                error = error,
                onOpenDex = ::openDex,
                onOpenLibrary = { entry -> viewModel.openPackageLibrary(apkPath, entry) },
                links = links,
                resources = resources,
                resourcesError = resourcesError,
                components = components,
                componentsError = componentsError,
                resourceFilter = resourceFilter,
                onResourceFilter = { query ->
                    resourceFilter = query
                    viewModel.loadPackageResources(apkPath, query)
                },
                sharedStrings = sharedStrings,
                stringsLoading = stringsLoading,
                stringsError = stringsError,
                icon = icon,
                onScanStrings = { viewModel.loadPackageStrings(apkPath) },
                xref = xref,
                xrefLoading = xrefLoading,
                xrefError = xrefError,
                onXref = { kind, target, className, mode ->
                    viewModel.loadPackageXref(apkPath, kind, target, className, mode)
                },
                hermesBundle = hermesBundle,
                hermesPage = hermesPage,
                hermesLoading = hermesLoading,
                hermesError = hermesError,
                onDecompileHermes = { entry, filter, offset ->
                    viewModel.loadHermesFunctions(apkPath, entry, filter, offset)
                }
            )
        }
        if (summary == null && !loading) {
            item(key = "batch") {
                BatchCard(
                    batch = batch,
                    loading = batchLoading,
                    error = batchError,
                    onScan = { viewModel.loadPackageBatch(McpServer.homeFolder(context)) },
                    onOpen = { row ->
                        val root = batch?.directory?.trimEnd('/')
                        if (!root.isNullOrEmpty()) {
                            apkName = row.file
                            viewModel.loadPackage("$root/${row.file}")
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun PackageHeader(title: String, onPick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column {
        Text(
            "ELF TRACE — PACKAGE",
            fontSize = 10.sp,
            letterSpacing = 1.6.sp,
            color = colors.textSecondary,
            fontWeight = FontWeight.Medium
        )
        Spacer(Modifier.height(2.dp))
        Text(
            title,
            fontSize = 22.sp,
            fontWeight = FontWeight.SemiBold,
            color = colors.textPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(Modifier.height(12.dp))
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .clickable(onClick = onPick),
            shape = RoundedCornerShape(12.dp),
            color = colors.card,
            border = BorderStroke(1.dp, colors.border)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Default.FileOpen, contentDescription = null, tint = colors.primary, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text("Open APK", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = colors.textPrimary)
                    Text("Manifest, signing, DEX and native libraries", fontSize = 12.sp, color = colors.textSecondary)
                }
                Icon(Icons.Default.ChevronRight, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(20.dp))
            }
        }
    }
}

@Composable
private fun BatchCard(
    batch: PackageBatch?,
    loading: Boolean,
    error: String?,
    onScan: () -> Unit,
    onOpen: (PackageBatchRow) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Batch triage", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = colors.textPrimary)
                    Text(
                        batch?.let { "${it.scanned} APKs found · ${it.returned} shown" }
                            ?: "Read every APK in the MCP home folder",
                        fontSize = 11.sp,
                        color = colors.textSecondary
                    )
                }
                Text(
                    if (loading) "Scanning…" else "Scan",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = if (loading) colors.textSecondary else colors.primary,
                    modifier = Modifier.clickable(enabled = !loading, onClick = onScan)
                )
            }
            error?.let { Text(it, fontSize = 11.sp, color = colors.annotation) }
            batch?.truncated?.let {
                if (it) Text("list capped — narrow the folder or raise the limit", fontSize = 10.sp, color = colors.textSecondary)
            }
            batch?.rows?.forEach { row ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onOpen(row) }
                        .padding(vertical = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        row.label?.takeIf { label -> !label.startsWith("@") } ?: row.package_name ?: row.file,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        listOfNotNull(
                            row.package_name ?: row.file,
                            row.version_name?.let { "v$it" },
                            "minSdk ${row.min_sdk ?: "?"}",
                            row.signing.ifEmpty { null },
                            "${row.classes} classes",
                            "${row.native_libraries} libs"
                        ).joinToString(" · "),
                        fontSize = 10.sp,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    row.error?.let { Text(it, fontSize = 10.sp, color = colors.annotation) }
                    if (row.concerns > 0) {
                        Text("${row.concerns} components with concerns", fontSize = 10.sp, color = AmberAccent)
                    }
                }
            }
        }
    }
}

@Composable
private fun EmptyPackageCard(colors: io.elftrace.app.ui.theme.ELFTraceColors) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(20.dp)) {
            Text(
                "Read an APK the way it ships",
                fontSize = 17.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                modifier = Modifier.semantics { heading() }
            )
            Spacer(Modifier.height(8.dp))
            Text(
                "Identity and SDK range from the binary manifest, every DEX file with its class counts, " +
                    "the signing certificate digest and the .so files per ABI. Open a library to carry on in the ELF analyzer.",
                fontSize = 13.sp,
                lineHeight = 20.sp,
                color = colors.textSecondary
            )
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.packageBranch(
    summary: PackageSummary,
    error: String?,
    onOpenDex: (String) -> Unit,
    onOpenLibrary: (String) -> Unit,
    links: NativeLinks? = null,
    components: PackageComponentQuery? = null,
    componentsError: String? = null,
    resources: PackageResourceQuery? = null,
    resourcesError: String? = null,
    resourceFilter: String = "",
    onResourceFilter: (String) -> Unit = {},
    sharedStrings: StringCrossReference? = null,
    stringsLoading: Boolean = false,
    stringsError: String? = null,
    icon: PackageIcon? = null,
    onScanStrings: () -> Unit = {},
    xref: PackageXref? = null,
    xrefLoading: Boolean = false,
    xrefError: String? = null,
    onXref: (kind: String, target: String, className: String, mode: String) -> Unit = { _, _, _, _ -> },
    hermesBundle: String = "",
    hermesPage: PackageHermesPage? = null,
    hermesLoading: Boolean = false,
    hermesError: String? = null,
    onDecompileHermes: (entry: String, filter: String, offset: Int) -> Unit = { _, _, _ -> }
) {
    item(key = "identity") { IdentityCard(summary, icon, error) }
    item(key = "signing") { SigningCard(summary) }
    item(key = "components") { ComponentsCard(query = components, error = componentsError) }
    links?.let { item(key = "links") { NativeLinksCard(it) } }
    summary.resources?.let { counts ->
        item(key = "resources") {
            ResourcesCard(
                counts = counts,
                query = resources,
                error = resourcesError ?: summary.resources_error,
                filter = resourceFilter,
                onFilter = onResourceFilter
            )
        }
    }
    item(key = "strings") {
        StringXrefCard(
            reference = sharedStrings,
            loading = stringsLoading,
            error = stringsError,
            onScan = onScanStrings
        )
    }
    item(key = "xref-card") {
        CodeXrefCard(
            report = xref,
            loading = xrefLoading,
            error = xrefError,
            onQuery = onXref
        )
    }
    item(key = "dex-title") { SectionHeading("DEX files", "${summary.dex.size} in this package") }
    if (summary.dex.isEmpty()) {
        item(key = "dex-empty") { StatusCard("No classes.dex found in this archive") }
    }
    items(summary.dex, key = { "dex-${it.name}" }) { dex ->
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp)
                .clickable { onOpenDex(dex.name) },
            shape = RoundedCornerShape(12.dp),
            color = LocalELFTraceColors.current.card,
            border = BorderStroke(1.dp, LocalELFTraceColors.current.border)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text(dex.name, fontSize = 14.sp, fontFamily = FontFamily.Monospace, color = LocalELFTraceColors.current.textPrimary)
                    Text(
                        buildString {
                            append(formatCount(dex.classes))
                            append(" classes · ")
                            append(formatCount(dex.methods))
                            append(" methods · ")
                            append(formatSize(dex.size))
                        },
                        fontSize = 11.sp,
                        color = LocalELFTraceColors.current.textSecondary
                    )
                }
                dex.version?.let { MetaChip("v$it") }
                Spacer(Modifier.width(8.dp))
                Icon(Icons.Default.ChevronRight, contentDescription = "Open ${dex.name}", tint = LocalELFTraceColors.current.textSecondary, modifier = Modifier.size(20.dp))
            }
        }
    }

    if (summary.hermes.isNotEmpty()) {
        item(key = "hermes-title") { SectionHeading("Hermes bundles", "${summary.hermes.size} in this package") }
        items(summary.hermes, key = { "hermes-${it.name}" }) { bundle ->
            val mine = hermesBundle == bundle.name
            HermesRow(
                bundle = bundle,
                selected = mine,
                page = if (mine) hermesPage else null,
                loading = mine && hermesLoading,
                error = if (mine) hermesError else null,
                filter = "",
                onLookup = { filter -> onDecompileHermes(bundle.name, filter, 0) },
                onMore = { filter ->
                    val next = hermesPage?.nextOffset ?: 0
                    onDecompileHermes(bundle.name, filter, next)
                }
            )
        }
    }

    item(key = "libs-title") { SectionHeading("Native libraries", "${summary.libraries.size} across ${summary.abis.size} ABIs") }
    if (summary.libraries.isEmpty()) {
        item(key = "libs-empty") { StatusCard("This package ships no native libraries") }
    }
    items(summary.libraries, key = { "lib-${it.abi}-${it.name}" }) { library ->
        LibraryRow(library, onOpenLibrary)
    }
}

@Composable
private fun ComponentsCard(query: PackageComponentQuery?, error: String?) {
    val colors = LocalELFTraceColors.current
    var kind by rememberSaveable { mutableStateOf("") }
    var reachableOnly by rememberSaveable { mutableStateOf(false) }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(
                "Reachability",
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                modifier = Modifier.semantics { heading() }
            )
            Text(
                when {
                    error != null -> "Could not read components"
                    query == null -> "Reading declared components…"
                    else -> "${query.total} declared components"
                },
                fontSize = 11.sp,
                color = colors.textSecondary
            )
            if (error != null) {
                Spacer(Modifier.height(8.dp))
                Text(error, fontSize = 12.sp, color = colors.textSecondary)
                return@Column
            }
            val data = query ?: return@Column

            if (data.surface.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                data.surface.forEach { line ->
                    Text("• $line", fontSize = 12.sp, lineHeight = 18.sp, color = colors.annotation)
                }
            }

            val kinds = listOf("" to "All", "activity" to "Activity", "service" to "Service", "receiver" to "Receiver", "provider" to "Provider")
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                kinds.forEach { (value, label) ->
                    ComponentsPill(
                        label = label,
                        selected = kind == value,
                        onClick = { kind = value }
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            ComponentsPill(
                label = "Reachable only",
                selected = reachableOnly,
                onClick = { reachableOnly = !reachableOnly }
            )

            val rows = data.components
                .filter { kind.isEmpty() || it.kind == kind }
                .filter { !reachableOnly || it.effective_exported }
            if (rows.isEmpty()) {
                Spacer(Modifier.height(10.dp))
                Text(
                    "No declared component matches this filter",
                    fontSize = 12.sp,
                    color = colors.textSecondary
                )
            }
            rows.take(60).forEach { component ->
                Spacer(Modifier.height(10.dp))
                ComponentRow(component)
            }
            if (rows.size > 60) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "Showing 60 of ${rows.size}",
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )
            }
        }
    }
}

@Composable
private fun ComponentsPill(label: String, selected: Boolean, onClick: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = if (selected) colors.surface else colors.card,
        border = BorderStroke(1.dp, if (selected) colors.primary else colors.border),
        modifier = Modifier
            .heightIn(min = 32.dp)
            .clickable(onClick = onClick)
    ) {
        Text(
            label,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            fontSize = 11.sp,
            color = if (selected) colors.textPrimary else colors.textSecondary
        )
    }
}

@Composable
private fun ComponentRow(component: PackageComponent) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            MetaChip(component.kind)
            Spacer(Modifier.width(6.dp))
            Text(
                component.name,
                modifier = Modifier.weight(1f),
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (component.launcher) MetaChip("launcher")
            if (component.effective_exported) {
                Spacer(Modifier.width(6.dp))
                MetaChip("exported")
            }
        }
        if (component.permission != null) {
            Text("permission: ${component.permission}", fontSize = 11.sp, color = colors.textSecondary)
        }
        if (component.authorities.isNotEmpty()) {
            Text(
                "authority: ${component.authorities.joinToString(", ")}",
                fontSize = 11.sp,
                color = colors.textSecondary
            )
        }
        component.deep_links.take(3).forEach { link ->
            Text(link, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = colors.textSecondary)
        }
        component.concerns.forEach { concern ->
            Text("• $concern", fontSize = 11.sp, lineHeight = 16.sp, color = colors.annotation)
        }
    }
}

@Composable
private fun NativeLinksCard(links: NativeLinks) {
    val colors = LocalELFTraceColors.current
    val missing = links.methods.filter { it.missing_in.isNotEmpty() }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                "JAVA ↔ NATIVE",
                fontSize = 10.sp,
                letterSpacing = 1.4.sp,
                color = colors.textSecondary,
                fontWeight = FontWeight.Medium
            )
            Text(
                "${links.resolved} of ${links.declared} native methods implemented",
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (links.unresolved == 0) GreenAccent else colors.textPrimary
            )
            if (links.abis.isNotEmpty()) {
                Text(links.abis.joinToString(" · "), fontSize = 11.sp, color = colors.textSecondary)
            }
            missing.take(4).forEach { method ->
                Text(
                    "no implementation: ${method.`class`.removePrefix("L").removeSuffix(";")}#${method.name}",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = colors.textSecondary
                )
            }
            if (missing.size > 4) {
                Text("+${missing.size - 4} more", fontSize = 11.sp, color = colors.textSecondary)
            }
            if (links.undeclared_exports.isNotEmpty()) {
                Text(
                    "${links.undeclared_exports.size} native exports no DEX declares",
                    fontSize = 11.sp,
                    color = AmberAccent
                )
                links.undeclared_exports.take(3).forEach { export ->
                    Text(
                        export.symbol,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = colors.textSecondary
                    )
                }
            }
        }
    }
}

@Composable
private fun IdentityCard(summary: PackageSummary, icon: PackageIcon?, error: String?) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                LauncherIcon(icon)
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        summary.manifest?.label?.takeIf { !it.startsWith("@") }
                            ?: summary.packageName ?: "Unknown package",
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary
                    )
                    Text(
                        summary.packageName ?: "—",
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = colors.textSecondary
                    )
                }
            }
            KeyValue("Version", summary.version_name?.let { "$it (${summary.version_code ?: "?"})" } ?: "—")
            KeyValue("SDK", "min ${summary.min_sdk ?: "?"} · target ${summary.target_sdk ?: "?"}")
            KeyValue("ABIs", summary.abis.joinToString(", ").ifEmpty { "none" })
            KeyValue("DEX", "${summary.dex_files.size} files")
            icon?.let {
                val size = if (it.width != null && it.height != null) " · ${it.width}×${it.height}" else ""
                val density = it.density?.let { bucket -> " · $bucket" } ?: ""
                val adaptive = if (it.adaptive) " · adaptive" else ""
                KeyValue("Icon", "${it.path}$density$size$adaptive")
            }
            summary.manifest?.let { manifest ->
                KeyValue("Debug build", if (manifest.debuggable == true) "yes" else "no")
                KeyValue("Cleartext traffic", if (manifest.uses_cleartext_traffic == true) "allowed" else "blocked")
                if (manifest.permissions.isNotEmpty()) {
                    KeyValue("Permissions", "${manifest.permissions.size}")
                }
            }
            (error ?: summary.manifest_error)?.let {
                Text(it, fontSize = 11.sp, color = colors.annotation)
            }
        }
    }
}

@Composable
private fun LauncherIcon(icon: PackageIcon?) {
    val colors = LocalELFTraceColors.current
    val bitmap = remember(icon?.path, icon?.data_base64) {
        icon?.data_base64?.let { encoded ->
            runCatching {
                val bytes = Base64.decode(encoded, Base64.DEFAULT)
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            }.getOrNull()
        }
    }
    Box(
        modifier = Modifier
            .size(56.dp)
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surface),
        contentAlignment = Alignment.Center
    ) {
        if (bitmap != null) {
            Image(
                bitmap = bitmap.asImageBitmap(),
                contentDescription = "Launcher icon",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(4.dp)
            )
        } else {
            Text(
                icon?.declared?.takeIf { it.isNotEmpty() }?.take(2) ?: "?",
                fontSize = 14.sp,
                fontFamily = FontFamily.Monospace,
                color = colors.textSecondary
            )
        }
    }
}

@Composable
private fun SigningCard(summary: PackageSummary) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Signing", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = colors.textPrimary)
            val schemes = summary.signing.schemes
            Text(
                if (schemes.isEmpty()) "Unsigned or unrecognised signature block" else schemes.joinToString(" · ") { it.uppercase() },
                fontSize = 13.sp,
                color = if (schemes.isEmpty()) colors.annotation else colors.textSecondary
            )
            summary.signing.signer_sha256?.let { digest ->
                SelectionContainer {
                    Text(
                        "SHA-256  $digest",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = colors.textSecondary
                    )
                }
            }
            if (schemes.isNotEmpty()) {
                Text(
                    when (summary.signing.verdict) {
                        "verified" -> "Signature matches the file contents"
                        "modified" -> "Signed, but the file changed after signing"
                        "bad-signature" -> "Signature does not verify with the embedded key"
                        "unsupported" -> "Signature algorithm this build cannot verify"
                        else -> "Signature not checked"
                    },
                    fontSize = 12.sp,
                    color = if (summary.signing.verified) colors.textSecondary else colors.annotation
                )
            }
            if (!summary.signing.verified) {
                summary.signing.verification_error?.let { Text(it, fontSize = 11.sp, color = colors.annotation) }
            }
            summary.signing.error?.let { Text(it, fontSize = 11.sp, color = colors.annotation) }
        }
    }
}

@Composable
internal fun HermesRow(
    bundle: io.elftrace.app.core.models.PackageHermes,
    selected: Boolean = false,
    page: PackageHermesPage? = null,
    loading: Boolean = false,
    error: String? = null,
    filter: String = "",
    onLookup: (filter: String) -> Unit = {},
    onMore: (filter: String) -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    var expanded by rememberSaveable(bundle.name) { mutableStateOf(false) }
    var name by rememberSaveable(bundle.name) { mutableStateOf(filter) }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text(
                bundle.name,
                fontSize = 14.sp,
                fontFamily = FontFamily.Monospace,
                color = colors.textPrimary
            )
            val summary = bundle.summary
            Text(
                when {
                    summary != null -> buildString {
                        append(formatCount(summary.functions))
                        append(" functions · ")
                        append(formatCount(summary.strings))
                        append(" strings · ")
                        append(formatSize(bundle.size))
                    }
                    else -> formatSize(bundle.size)
                },
                fontSize = 11.sp,
                color = colors.textSecondary
            )
            (bundle.error ?: bundle.summary?.emit_error)?.let {
                Text(it, fontSize = 11.sp, color = colors.annotation)
            }
            summary?.let { summary ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    MetaChip("v${summary.version}")
                    Spacer(Modifier.width(6.dp))
                    MetaChip(
                        if (summary.roundtrip_identical) "lossless emit verified"
                        else "read-only, emit not lossless"
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    singleLine = true,
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = 48.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    ),
                    placeholder = {
                        Text("Name filter, e.g. render", fontSize = 12.sp, color = colors.textSecondary)
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary,
                        cursorColor = colors.primary
                    )
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    if (expanded) "Reload" else "Decompile",
                    fontSize = 12.sp,
                    color = colors.primary,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable {
                            expanded = true
                            onLookup(name)
                        }
                        .padding(horizontal = 8.dp, vertical = 12.dp)
                )
            }
            if (expanded) {
                HermesFunctions(
                    page = page,
                    loading = loading,
                    error = error,
                    selected = selected,
                    onMore = { onMore(name) }
                )
            }
        }
    }
}

/** The decompiled functions of one bundle, one collapsible block of JS each. */
@Composable
internal fun HermesFunctions(
    page: PackageHermesPage?,
    loading: Boolean,
    error: String?,
    selected: Boolean,
    onMore: () -> Unit = {}
) {
    val colors = LocalELFTraceColors.current
    when {
        selected && loading && (page?.functions.isNullOrEmpty()) -> Row(
            modifier = Modifier.padding(top = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.primary)
            Spacer(Modifier.width(8.dp))
            Text("Decompiling…", fontSize = 11.sp, color = colors.textSecondary)
        }

        error != null -> Text(error, fontSize = 11.sp, color = colors.annotation, modifier = Modifier.padding(top = 8.dp))

        !selected || page == null || page.functions.isEmpty() -> Text(
            "No function came out of this bundle",
            fontSize = 11.sp,
            color = colors.textSecondary,
            modifier = Modifier.padding(top = 8.dp)
        )

        else -> {
            val shown = page.functions.size
            Text(
                buildString {
                    append("Showing ")
                    append(formatCount(shown.toLong()))
                    append(" of ")
                    append(formatCount(page.matched.toLong()))
                    append(" reachable")
                    if (page.trustworthy < page.totalFunctions) {
                        append(" · ")
                        append(formatCount(page.trustworthy))
                        append(" of ")
                        append(formatCount(page.totalFunctions))
                        append(" headers resolved")
                    }
                },
                fontSize = 11.sp,
                color = colors.textSecondary,
                modifier = Modifier.padding(top = 8.dp)
            )
            page.functions.forEach { function ->
                HermesFunctionCard(function)
            }
            when {
                loading -> Row(
                    modifier = Modifier.padding(top = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.primary)
                    Spacer(Modifier.width(8.dp))
                    Text("Decompiling more…", fontSize = 11.sp, color = colors.textSecondary)
                }

                page.nextOffset != null -> TextButton(
                    onClick = onMore,
                    modifier = Modifier.padding(top = 4.dp)
                ) {
                    Text("Show more", fontSize = 12.sp, color = colors.primary)
                }
            }
        }
    }
}

@Composable
private fun HermesFunctionCard(function: PackageHermesFunction) {
    val colors = LocalELFTraceColors.current
    var open by rememberSaveable(function.index) { mutableStateOf(false) }
    val source = function.source
    val failure = function.error
    Column(Modifier.padding(top = 8.dp)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .then(
                    if (source == null) Modifier else Modifier.clickable { open = !open }
                )
                .padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                function.name.ifEmpty { "function #${function.index}" },
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (source != null) {
                Spacer(Modifier.width(8.dp))
                Text(if (open) "Hide" else "Show", fontSize = 11.sp, color = colors.primary)
            }
        }
        when {
            failure != null -> Text(failure, fontSize = 11.sp, color = colors.annotation)
            open && source != null -> {
                if (source.isBlank()) {
                    Text("Empty body", fontSize = 11.sp, color = colors.textSecondary)
                } else {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = colors.bg,
                        border = BorderStroke(1.dp, colors.border)
                    ) {
                        SelectionContainer {
                            Text(
                                source,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = colors.textPrimary,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 360.dp)
                                    .horizontalScroll(rememberScrollState())
                                    .padding(8.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LibraryRow(library: PackageLibrary, onOpen: (String) -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clickable { onOpen(library.name) },
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(library.name, fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = colors.textPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${library.abi} · ${formatSize(library.size)}", fontSize = 11.sp, color = colors.textSecondary)
            }
            Text("Analyze", fontSize = 12.sp, color = colors.textPrimary)
            Icon(Icons.Default.ChevronRight, contentDescription = "Analyze ${library.name}", tint = colors.primary, modifier = Modifier.size(20.dp))
        }
    }
}

@Composable
private fun KeyValue(label: String, value: String) {
    val colors = LocalELFTraceColors.current
    Row(Modifier.fillMaxWidth()) {
        Text(label, fontSize = 12.sp, color = colors.textSecondary, modifier = Modifier.width(120.dp))
        Text(value, fontSize = 12.sp, color = colors.textPrimary, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun ResourcesCard(
    counts: PackageResources,
    query: PackageResourceQuery?,
    error: String?,
    filter: String,
    onFilter: (String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Resources", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = colors.textPrimary)
            Text(
                buildString {
                    append(formatCount(counts.named.toLong()))
                    append(" named of ")
                    append(formatCount(counts.total.toLong()))
                    if (counts.types.isNotEmpty()) {
                        append(" · ")
                        append(
                            counts.types.entries.sortedByDescending { it.value }.take(5)
                                .joinToString(", ") { "${it.key} ${it.value}" }
                        )
                    }
                },
                fontSize = 12.sp,
                color = colors.textSecondary
            )
            OutlinedTextField(
                value = filter,
                onValueChange = onFilter,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text("Filter by type/name, e.g. app_name", fontSize = 12.sp) },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedTextColor = colors.textPrimary,
                    unfocusedTextColor = colors.textPrimary,
                    focusedBorderColor = colors.border,
                    unfocusedBorderColor = colors.border
                )
            )
            val rows = query?.resources.orEmpty()
            if (rows.isEmpty()) {
                Text(
                    when {
                        error != null -> error
                        query == null -> "Reading resource table…"
                        filter.isNotEmpty() -> "No resource matches \"$filter\""
                        else -> "This table names no resources"
                    },
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )
            } else {
                rows.take(40).forEach { row -> ResourceRow(row) }
                if (rows.size > 40) {
                    Text("Showing 40 of ${rows.size}", fontSize = 11.sp, color = colors.textSecondary)
                }
            }
        }
    }
}

@Composable
private fun ResourceRow(row: PackageResourceRow) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.fillMaxWidth()) {
        Text(
            "${row.type}/${row.name}",
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace,
            color = colors.textPrimary
        )
        Text(
            buildString {
                append(row.id)
                row.value?.let { value ->
                    append("  ")
                    append(value.take(120))
                }
            },
            fontSize = 11.sp,
            color = colors.textSecondary
        )
    }
}

@Composable
private fun StringXrefCard(
    reference: StringCrossReference?,
    loading: Boolean,
    error: String?,
    onScan: () -> Unit
) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Strings shared with native",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = colors.textPrimary,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = onScan, enabled = !loading) {
                    Text(if (reference == null) "Scan" else "Rescan", fontSize = 12.sp)
                }
            }
            when {
                loading -> Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.textSecondary)
                    Spacer(Modifier.width(8.dp))
                    Text("Scanning DEX strings against native libraries…", fontSize = 11.sp, color = colors.textSecondary)
                }
                error != null -> Text(error, fontSize = 11.sp, color = colors.annotation)
                reference == null -> Text(
                    "Lists DEX string literals by shape (url, ipv4, class, path, key) and names the libraries that carry the same literal.",
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )
                else -> {
                    Text(
                        buildString {
                            append("${formatCount(reference.dex_strings.toLong())} DEX literals · ${formatCount(reference.native_strings.toLong())} native strings · ${reference.shared} shared")
                            if (reference.prefix > 0) append(" · ${reference.prefix} only by prefix")
                            if (reference.truncated) append(" · list capped at ${reference.returned}")
                        },
                        fontSize = 12.sp,
                        color = colors.textSecondary
                    )
                    reference.strings.filter { it.native.isNotEmpty() }.take(25).forEach { shared ->
                        Column(Modifier.fillMaxWidth()) {
                            SelectionContainer {
                                Text(
                                    shared.text.take(120),
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = colors.textPrimary
                                )
                            }
                            Text(
                                "${shared.kind} · ${shared.native.size} libraries" +
                                    if (shared.via == "prefix") " · prefix" else "",
                                fontSize = 10.sp,
                                color = colors.textSecondary
                            )
                            shared.fragment?.takeIf { it != shared.text }?.let { fragment ->
                                Text(
                                    "extends: ${fragment.take(120)}",
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = colors.textSecondary
                                )
                            }
                        }
                    }
                    if (reference.shared == 0) {
                        Text(
                            "No DEX literal appears verbatim in a native library of this package.",
                            fontSize = 11.sp,
                            color = colors.textSecondary
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun CodeXrefCard(
    report: PackageXref?,
    loading: Boolean,
    error: String?,
    onQuery: (kind: String, target: String, className: String, mode: String) -> Unit
) {
    val colors = LocalELFTraceColors.current
    var kind by rememberSaveable { mutableStateOf("method") }
    var mode by rememberSaveable { mutableStateOf("callers") }
    var target by rememberSaveable { mutableStateOf("") }
    var className by rememberSaveable { mutableStateOf("") }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(
                "Cross-references",
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                color = colors.textPrimary,
                modifier = Modifier.semantics { heading() }
            )
            Text(
                "Ask the bytecode: who calls a method, what it calls, which methods load a literal, touch a type, read or write a field.",
                fontSize = 11.sp,
                lineHeight = 15.sp,
                color = colors.textSecondary
            )

            val kinds = listOf("method" to "Method", "string" to "String", "type" to "Type", "field" to "Field")
            Spacer(Modifier.height(10.dp))
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                kinds.forEach { (value, label) ->
                    ComponentsPill(
                        label = label,
                        selected = kind == value,
                        onClick = {
                            kind = value
                            mode = when (value) {
                                "method" -> "callers"
                                "string" -> "loads"
                                "type" -> "refs"
                                else -> "readers"
                            }
                        }
                    )
                }
            }

            if (kind == "method" || kind == "field") {
                val modes = if (kind == "method") {
                    listOf("callers" to "Callers", "callees" to "Callees")
                } else {
                    listOf("readers" to "Readers", "writers" to "Writers")
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    modes.forEach { (value, label) ->
                        ComponentsPill(label = label, selected = mode == value, onClick = { mode = value })
                    }
                }
            }

            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = target,
                onValueChange = { target = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                label = {
                    Text(
                        when (kind) {
                            "string" -> "Literal"
                            "type" -> "Class"
                            "field" -> "Field name"
                            else -> "Method name"
                        },
                        fontSize = 11.sp
                    )
                },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedTextColor = colors.textPrimary,
                    unfocusedTextColor = colors.textPrimary,
                    focusedBorderColor = colors.primary,
                    unfocusedBorderColor = colors.border
                )
            )
            if (kind == "method" || kind == "field") {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = className,
                    onValueChange = { className = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                    label = { Text("Class (optional, com.foo.Bar)", fontSize = 11.sp) },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary,
                        focusedBorderColor = colors.primary,
                        unfocusedBorderColor = colors.border
                    )
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                TextButton(
                    onClick = { onQuery(kind, target, className, mode) },
                    enabled = target.isNotBlank() && !loading
                ) { Text("Look up", fontSize = 13.sp) }
                if (loading) {
                    Spacer(Modifier.width(10.dp))
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                }
            }

            when {
                error != null -> Text(error, fontSize = 11.sp, color = colors.annotation)
                report == null -> Text(
                    "No query yet. A miss reports the name was not found, which is not the same as having no callers.",
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )
                else -> {
                    Text(
                        "${report.mode} · ${report.total} rows from ${report.methods_indexed} methods across ${report.dex_files} DEX",
                        fontSize = 11.sp,
                        color = colors.textSecondary
                    )
                    if (report.matched_keys.isNotEmpty()) {
                        Text(
                            report.matched_keys.take(4).joinToString("\n"),
                            fontSize = 10.sp,
                            fontFamily = FontFamily.Monospace,
                            color = colors.annotation
                        )
                    }
                    report.note?.let { note ->
                        Spacer(Modifier.height(4.dp))
                        Text(note, fontSize = 11.sp, color = colors.textSecondary)
                    }
                    if (report.skipped.isNotEmpty()) {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Not indexed: ${report.skipped.take(3).joinToString("; ")}",
                            fontSize = 10.sp,
                            color = colors.annotation
                        )
                    }
                    SelectionContainer {
                        Column(Modifier.padding(top = 6.dp)) {
                            report.hits.forEach { hit ->
                                Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
                                    Column(Modifier.weight(1f)) {
                                        Text(
                                            "${hit.`class`}->${hit.method}",
                                            fontSize = 11.sp,
                                            fontFamily = FontFamily.Monospace,
                                            color = colors.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        if (hit.proto.isNotEmpty()) {
                                            Text(
                                                hit.proto,
                                                fontSize = 10.sp,
                                                fontFamily = FontFamily.Monospace,
                                                color = colors.textSecondary,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                        }
                                    }
                                    hit.calls?.let { calls ->
                                        Spacer(Modifier.width(8.dp))
                                        MetaChip(if (calls == 1) "1 call" else "$calls calls")
                                    }
                                }
                            }
                        }
                    }
                    if (report.truncated) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "Showing ${report.returned} of ${report.total}",
                            fontSize = 11.sp,
                            color = colors.textSecondary
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SectionHeading(title: String, subtitle: String) {
    val colors = LocalELFTraceColors.current
    Column(Modifier.padding(top = 4.dp)) {
        Text(
            title,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = colors.textPrimary,
            modifier = Modifier.semantics { heading() }
        )
        Text(subtitle, fontSize = 11.sp, color = colors.textSecondary)
    }
}

@Composable
private fun StatusCard(text: String, detail: String? = null, isError: Boolean = false, withSpinner: Boolean = false) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Row(
            modifier = Modifier
                .padding(16.dp)
                .semantics { liveRegion = LiveRegionMode.Polite },
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (withSpinner) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = colors.primary)
                Spacer(Modifier.width(12.dp))
            }
            Column {
                Text(
                    text,
                    fontSize = 13.sp,
                    color = if (isError) colors.annotation else colors.textPrimary
                )
                detail?.let {
                    Spacer(Modifier.height(4.dp))
                    Text(it, fontSize = 11.sp, color = colors.textSecondary)
                }
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.dexBranch(
    apkPath: String,
    dexName: String,
    dexSummary: io.elftrace.app.core.models.DexSummary?,
    classes: List<DexClassInfo>,
    classesLoading: Boolean,
    classesError: String?,
    className: String,
    methods: List<DexMethodInfo>,
    source: String,
    classLoading: Boolean,
    classError: String?,
    filter: String,
    onFilter: (String) -> Unit,
    onFilterCommit: (String) -> Unit,
    onOpenClass: (String) -> Unit,
    onBack: () -> Unit
) {
    item(key = "dex-header") {
        DexHeader(dexName, dexSummary, onBack)
    }
    when {
        className.isNotEmpty() -> classDetail(
            className = className,
            methods = methods,
            source = source,
            loading = classLoading,
            error = classError,
            onBack = onBack
        )

        else -> {
            item(key = "dex-filter") {
                ClassFilter(filter, onFilter, onFilterCommit, classesLoading)
            }
            classesError?.let { message -> item(key = "dex-error") { StatusCard("Could not list classes", message, isError = true) } }
            if (classesLoading && classes.isEmpty()) {
                item(key = "dex-loading") { StatusCard("Indexing classes…", withSpinner = true) }
            }
            if (!classesLoading && classes.isEmpty() && classesError == null) {
                item(key = "dex-none") { StatusCard("No class matches '$filter'") }
            }
            items(classes, key = { "class-${it.descriptor}" }) { info ->
                ClassRow(info, onOpenClass)
            }
        }
    }
}

@Composable
private fun DexHeader(name: String, dexSummary: io.elftrace.app.core.models.DexSummary?, onBack: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column {
        TextButton(
            onClick = onBack,
            contentPadding = PaddingValues(horizontal = 0.dp, vertical = 0.dp),
            modifier = Modifier.heightIn(min = 44.dp)
        ) {
            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null, tint = colors.primary, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text("All DEX files", fontSize = 13.sp, color = colors.textPrimary)
        }
        Text(name, fontSize = 18.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = colors.textPrimary)
        dexSummary?.let { info ->
            Spacer(Modifier.height(4.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    "${formatCount(info.classes)} classes · ${formatCount(info.methods)} methods",
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )
                MetaChip(if (info.roundtrip_identical) "lossless emit verified" else "read-only, emit not lossless")
            }
        }
    }
}

@Composable
private fun ClassFilter(
    value: String,
    onValueChange: (String) -> Unit,
    onQuery: (String) -> Unit,
    loading: Boolean
) {
    val colors = LocalELFTraceColors.current
    var lastQuery by remember { mutableStateOf(value) }
    LaunchedEffect(value) {
        if (value == lastQuery) return@LaunchedEffect
        delay(300)
        lastQuery = value
        onQuery(value)
    }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp),
        singleLine = true,
        label = { Text("Filter classes", fontSize = 12.sp) },
        placeholder = { Text("Landroidx/… or source file", fontSize = 12.sp, color = colors.textSecondary) },
        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(18.dp)) },
        trailingIcon = {
            if (loading) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = colors.primary)
        },
        textStyle = androidx.compose.ui.text.TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = colors.textPrimary),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = colors.primary,
            unfocusedBorderColor = colors.border,
            focusedLabelColor = colors.primary,
            unfocusedLabelColor = colors.textSecondary,
            cursorColor = colors.primary,
            focusedContainerColor = colors.card,
            unfocusedContainerColor = colors.card
        )
    )
}

@Composable
private fun ClassRow(info: DexClassInfo, onOpen: (String) -> Unit) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clickable { onOpen(info.descriptor) },
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    info.descriptor,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = colors.textPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    buildString {
                        append("${info.methods} methods")
                        info.source_file?.let { append(" · $it") }
                    },
                    fontSize = 11.sp,
                    color = colors.textSecondary
                )
            }
            Icon(Icons.Default.ChevronRight, contentDescription = "Open ${info.descriptor}", tint = colors.textSecondary, modifier = Modifier.size(20.dp))
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.classDetail(
    className: String,
    methods: List<DexMethodInfo>,
    source: String,
    loading: Boolean,
    error: String?,
    onBack: () -> Unit
) {
    item(key = "class-title") { ClassTitle(className, methods.size, onBack) }
    if (loading) item(key = "class-loading") { StatusCard("Decompiling…", withSpinner = true) }
    error?.let { item(key = "class-error") { StatusCard("Could not decompile this class", it, isError = true) } }
    if (methods.isNotEmpty()) {
        item(key = "methods-title") { SectionHeading("Methods", "${methods.size} declared") }
        items(methods, key = { "m-${it.name}-${it.return_type}-${it.parameters.joinToString()}" }) { method ->
            MethodRow(method)
        }
    }
    if (source.isNotBlank()) {
        item(key = "source-title") { SectionHeading("Source", "droidsaw rendering") }
        item(key = "source") { SourceCard(source) }
    }
}

@Composable
private fun ClassTitle(descriptor: String, methodCount: Int, onBack: () -> Unit) {
    val colors = LocalELFTraceColors.current
    Column {
        TextButton(
            onClick = onBack,
            contentPadding = PaddingValues(horizontal = 0.dp, vertical = 0.dp),
            modifier = Modifier.heightIn(min = 44.dp)
        ) {
            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null, tint = colors.primary, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text("All classes", fontSize = 13.sp, color = colors.textPrimary)
        }
        Text(descriptor, fontSize = 15.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold, color = colors.textPrimary)
        if (methodCount > 0) {
            Text("$methodCount methods", fontSize = 11.sp, color = colors.textSecondary)
        }
    }
}

@Composable
private fun MethodRow(method: DexMethodInfo) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(10.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Text(
                "${method.name}(${method.parameters.joinToString(", ")})",
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = colors.textPrimary
            )
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(method.return_type, fontSize = 10.sp, color = colors.textSecondary)
                if (method.has_code) MetaChip("code") else MetaChip("abstract")
                accessLabels(method.access_flags).forEach { MetaChip(it) }
            }
        }
    }
}

@Composable
private fun SourceCard(source: String) {
    val colors = LocalELFTraceColors.current
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = colors.card,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Box(
            Modifier
                .horizontalScroll(rememberScrollState())
                .padding(12.dp)
        ) {
            SelectionContainer {
                Text(source, fontSize = 11.sp, lineHeight = 17.sp, fontFamily = FontFamily.Monospace, color = colors.textPrimary)
            }
        }
    }
}

@Composable
private fun MetaChip(text: String) {
    val colors = LocalELFTraceColors.current
    Surface(
        shape = RoundedCornerShape(6.dp),
        color = colors.surface,
        border = BorderStroke(1.dp, colors.border)
    ) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
            fontSize = 10.sp,
            color = colors.textSecondary
        )
    }
}

private fun accessLabels(flags: Long): List<String> {
    val labels = mutableListOf<String>()
    if (flags and 0x1L != 0L) labels += "public"
    if (flags and 0x2L != 0L) labels += "private"
    if (flags and 0x4L != 0L) labels += "protected"
    if (flags and 0x8L != 0L) labels += "static"
    if (flags and 0x100L != 0L) labels += "native"
    if (flags and 0x400L != 0L) labels += "abstract"
    return labels
}

private fun formatCount(value: Long): String = when {
    value >= 1_000_000 -> String.format("%.1fM", value / 1_000_000.0)
    value >= 10_000 -> String.format("%.1fk", value / 1_000.0)
    else -> value.toString()
}

private fun formatSize(bytes: Long): String = when {
    bytes >= 1_048_576 -> String.format("%.1f MB", bytes / 1_048_576.0)
    bytes >= 1024 -> String.format("%.0f KB", bytes / 1024.0)
    else -> "$bytes B"
}

/** Copies the picked APK into the app cache so a revoked content URI cannot break the screen. */
private fun copyPackageToCache(context: Context, uri: Uri): File? {
    return try {
        val dir = File(context.cacheDir, "package").apply { mkdirs() }
        val raw = context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (index != -1 && cursor.moveToFirst()) cursor.getString(index) else null
        }
        val base = (raw ?: "opened.apk").substringAfterLast('/').substringAfterLast('\\').trim()
        val target = File(dir, base.ifEmpty { "opened.apk" })
        val input = context.contentResolver.openInputStream(uri) ?: return null
        input.use { source ->
            FileOutputStream(target).use { output -> source.copyTo(output) }
        }
        target
    } catch (_: Exception) {
        null
    }
}
