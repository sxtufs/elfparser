package io.elftrace.app.core.models

import com.google.gson.annotations.SerializedName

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
    @SerializedName("registered_matches") val registeredMatches: Int = 0,
    val abis: List<String> = emptyList(),
    val links: List<NativeLinkRow> = emptyList(),
    val errors: List<String> = emptyList(),
    val error: String? = null
)
