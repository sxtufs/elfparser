package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

/** Header facts about one `classes*.dex` inside a package. */
data class PackageDexInfo(
    val name: String = "",
    val size: Long = 0,
    val version: String? = null,
    val classes: Long = 0,
    val methods: Long = 0,
    val strings: Long = 0
)

data class PackageLibrary(
    val name: String = "",
    val abi: String = "",
    val size: Long = 0
)

data class PackageSigning(
    val schemes: List<String> = emptyList(),
    val signer_sha256: String? = null,
    val verified: Boolean = false,
    val verdict: String? = null,
    val verification_error: String? = null,
    val error: String? = null
)

/** One Hermes bundle inside the package, with its HBC header counts. */
data class PackageHermes(
    val name: String = "",
    val size: Long = 0,
    val summary: PackageHermesSummary? = null,
    val error: String? = null
)

data class PackageHermesSummary(
    val version: Long = 0,
    val functions: Long = 0,
    val strings: Long = 0,
    val unrecognized_functions: Long = 0,
    val roundtrip_identical: Boolean = false,
    val differing_bytes: Long? = null,
    val emit_error: String? = null
)

/** One function decompiled out of a Hermes bundle; `error` replaces `source`. */
data class PackageHermesFunction(
    val index: Long = 0,
    val name: String = "",
    val source: String? = null,
    val error: String? = null
)

/**
 * One page of [PackageHermesFunction] plus how much of the bundle is reachable:
 * only [trustworthy] of [totalFunctions] have a header the parser can read, and
 * [matched] functions match the current name filter.
 */
data class PackageHermesPage(
    val functions: List<PackageHermesFunction> = emptyList(),
    val matched: Int = 0,
    val offset: Int = 0,
    @com.google.gson.annotations.SerializedName("next_offset") val nextOffset: Int? = null,
    val trustworthy: Long = 0,
    @com.google.gson.annotations.SerializedName("total_functions") val totalFunctions: Long = 0
)

data class PackageManifest(
    @com.google.gson.annotations.SerializedName("package") val packageName: String? = null,
    val version_name: String? = null,
    val version_code: Long? = null,
    val min_sdk: Long? = null,
    val target_sdk: Long? = null,
    val compile_sdk: Long? = null,
    val label: String? = null,
    val debuggable: Boolean? = null,
    val allow_backup: Boolean? = null,
    val extract_native_libs: Boolean? = null,
    val uses_cleartext_traffic: Boolean? = null,
    val permissions: List<String> = emptyList(),
    val features: List<String> = emptyList(),
    val activities: List<String> = emptyList(),
    val services: List<String> = emptyList(),
    val receivers: List<String> = emptyList(),
    val providers: List<String> = emptyList(),
    val launcher: String? = null,
    val shared_libraries: List<String> = emptyList()
)

/** The APK read as a package: identity, signing, DEX files and native libraries. */
data class PackageSummary(
    val path: String = "",
    @com.google.gson.annotations.SerializedName("package") val packageName: String? = null,
    val version_name: String? = null,
    val version_code: Long? = null,
    val min_sdk: Long? = null,
    val target_sdk: Long? = null,
    val abis: List<String> = emptyList(),
    val dex_files: List<String> = emptyList(),
    val dex: List<PackageDexInfo> = emptyList(),
    val hermes: List<PackageHermes> = emptyList(),
    val libraries: List<PackageLibrary> = emptyList(),
    val signing: PackageSigning = PackageSigning(),
    val manifest: PackageManifest? = null,
    val manifest_error: String? = null,
    val resources: PackageResources? = null,
    val resources_error: String? = null
)

/** One package in a folder scan. */
data class PackageBatchRow(
    val file: String = "",
    val size: Long = 0,
    val package_name: String? = null,
    val label: String? = null,
    val version_name: String? = null,
    val version_code: Long? = null,
    val min_sdk: Long? = null,
    val target_sdk: Long? = null,
    val abis: List<String> = emptyList(),
    val dex_files: Int = 0,
    val classes: Long = 0,
    val native_libraries: Int = 0,
    val signing: String = "",
    val schemes: List<String> = emptyList(),
    val surface: List<String> = emptyList(),
    val concerns: Int = 0,
    val error: String? = null
)

/** A folder's worth of triage rows. */
data class PackageBatch(
    val directory: String = "",
    val scanned: Int = 0,
    val returned: Int = 0,
    val truncated: Boolean = false,
    val skipped: List<String> = emptyList(),
    val rows: List<PackageBatchRow> = emptyList()
)

/** One method that answers a cross-reference query. */
data class PackageXrefHit(
    val `class`: String = "",
    val method: String = "",
    val proto: String = "",
    val calls: Int? = null
)

/** One DEX cross-reference query over a package's whole bytecode. */
data class PackageXref(
    val target: String = "",
    val kind: String = "",
    val mode: String = "",
    val dex_files: Int = 0,
    val methods_indexed: Int = 0,
    val skipped: List<String> = emptyList(),
    val matched: Int = 0,
    val matched_keys: List<String> = emptyList(),
    val total: Int = 0,
    val returned: Int = 0,
    val truncated: Boolean = false,
    val note: String? = null,
    val hits: List<PackageXrefHit> = emptyList()
)

/** The launcher icon bytes plus where they came from. */
data class PackageIcon(
    val path: String = "",
    val mime: String = "",
    val size: Long = 0,
    val density: String? = null,
    val width: Int? = null,
    val height: Int? = null,
    val adaptive: Boolean = false,
    val declared: String? = null,
    val candidates: List<String> = emptyList(),
    val data_base64: String? = null
)

/** Named resources in `resources.arsc`, counted per type. */
data class PackageResources(
    val total: Int = 0,
    val named: Int = 0,
    val types: Map<String, Int> = emptyMap()
)

/** One named resource row for the Package screen. */
data class PackageResourceRow(
    val id: String = "",
    @com.google.gson.annotations.SerializedName("package") val packageName: String = "",
    val type: String = "",
    val name: String = "",
    val value: String? = null
)

/** The answer to one resource query: counts plus matching rows. */
data class PackageResourceQuery(
    val total: Int = 0,
    val named: Int = 0,
    val types: Map<String, Int> = emptyMap(),
    val resources: List<PackageResourceRow> = emptyList()
)

/** One `<intent-filter>` as the Package screen shows it. */
data class PackageIntentFilter(
    val actions: List<String> = emptyList(),
    val categories: List<String> = emptyList(),
    val data: List<String> = emptyList(),
    val priority: Long? = null
)

/**
 * One declared component with who can reach it. [exported] is what the
 * manifest declares; [effective_exported] is what Android will treat it as.
 */
data class PackageComponent(
    val kind: String = "",
    val name: String = "",
    val exported: Boolean? = null,
    val effective_exported: Boolean = false,
    val permission: String? = null,
    val process: String? = null,
    val authorities: List<String> = emptyList(),
    val intent_filters: List<PackageIntentFilter> = emptyList(),
    val deep_links: List<String> = emptyList(),
    val launcher: Boolean = false,
    val concerns: List<String> = emptyList()
)

/** The answer to one component query: app-level surface plus matching rows. */
data class PackageComponentQuery(
    val total: Int = 0,
    val returned: Int = 0,
    val truncated: Boolean = false,
    val surface: List<String> = emptyList(),
    val components: List<PackageComponent> = emptyList()
)

/** One DEX literal and the native libraries that also carry it. */
data class SharedString(
    val text: String = "",
    val kind: String = "",
    val native: List<String> = emptyList(),
    val via: String = "",
    val fragment: String? = null
)

/** Cross-layer string reference: DEX literals against native string data. */
data class StringCrossReference(
    val dex_strings: Int = 0,
    val native_strings: Int = 0,
    val shared: Int = 0,
    val prefix: Int = 0,
    val returned: Int = 0,
    val truncated: Boolean = false,
    val strings: List<SharedString> = emptyList()
)

/** One DEX parsed by droidsaw: counts plus the lossless-emit gate. */
data class DexSummary(
    val version: String? = null,
    val classes: Long = 0,
    val methods: Long = 0,
    val strings: Long = 0,
    val roundtrip_identical: Boolean = false,
    val emit_error: String? = null
)

data class DexClassInfo(
    val descriptor: String = "",
    val source_file: String? = null,
    val methods: Int = 0
)

data class DexMethodInfo(
    val name: String = "",
    val return_type: String = "",
    val parameters: List<String> = emptyList(),
    val access_flags: Long = 0,
    val is_direct: Boolean = false,
    val has_code: Boolean = false
)

data class DexSource(val source: String = "")

/** One place a `native` method was found implemented. */
data class NativeFound(
    val abi: String = "",
    val library: String = "",
    val via: String = "",
    val symbol: String = "",
    val address: Long = 0
)

/** A `native` method declared in the DEXes and where it resolves. */
data class NativeMethodLink(
    val `class`: String = "",
    val name: String = "",
    val signature: String = "",
    val found: List<NativeFound> = emptyList(),
    val missing_in: List<String> = emptyList(),
    val candidates: List<String> = emptyList()
)

/** A `Java_*` export or `RegisterNatives` entry no DEX in the APK declares. */
data class UndeclaredExport(
    val abi: String = "",
    val library: String = "",
    val symbol: String = "",
    val address: Long = 0
)

/** Cross-layer link: Java `native` declarations against native implementations. */
data class NativeLinks(
    val declared: Int = 0,
    val resolved: Int = 0,
    val unresolved: Int = 0,
    val abis: List<String> = emptyList(),
    val methods: List<NativeMethodLink> = emptyList(),
    val undeclared_exports: List<UndeclaredExport> = emptyList(),
    val errors: List<String> = emptyList(),
    val truncated: Boolean = false
)

/**
 * One row of the Native Links sheet: a Java `native` method on the left, the
 * library and address that implement it on the right. `kind` is `export`,
 * `register_natives` or `unresolved`; an unresolved row has no library and
 * address 0, so it is listed but cannot be jumped to.
 */
data class NativeLinkRow(
    @SerializedName("class_name") val className: String = "",
    @SerializedName("method_name") val methodName: String = "",
    val signature: String = "",
    val abi: String = "",
    val library: String = "",
    val address: Long = 0,
    val kind: String = "",
    val symbol: String = ""
) {
    val implemented: Boolean get() = address != 0L && library.isNotEmpty()
    val key: String get() = "$className#$methodName$signature@$library:${address}"
}

/** What `apkNativeLinks0` returns: the counts, the ABIs and the flat rows. */
data class NativeLinksReport(
    @SerializedName("dex_files") val dexFiles: Int = 0,
    val declared: Int = 0,
    val resolved: Int = 0,
    val unresolved: Int = 0,
    val abis: List<String> = emptyList(),
    val links: List<NativeLinkRow> = emptyList(),
    val errors: List<String> = emptyList(),
    val error: String? = null
)
