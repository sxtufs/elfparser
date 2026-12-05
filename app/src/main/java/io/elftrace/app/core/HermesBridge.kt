package io.elftrace.app.core

import com.google.gson.Gson
import io.elftrace.app.core.models.HermesDisassembly
import io.elftrace.app.core.models.HermesFunctionPage
import io.elftrace.app.core.models.HermesHexPage
import io.elftrace.app.core.models.HermesJs
import io.elftrace.app.core.models.HermesPatchReport
import io.elftrace.app.core.models.HermesStringPage
import io.elftrace.app.core.models.HermesSummary
import java.io.Closeable

/**
 * One Hermes bytecode session (`.hbc`, `index.android.bundle`).
 *
 * The native side keeps the bundle in memory and hands out a handle, the same
 * way [JNIBridge] does for an ELF. Decoding runs on the app's single native
 * dispatcher, so calls do not race; [close] is queued there too.
 */
class HermesBridge private constructor(
    private val nativeHandle: Long,
    val name: String
) : Closeable {

    private val gson = Gson()

    @Volatile
    private var isClosed = false

    private val handle: Long
        get() {
            check(!isClosed) { "HermesBridge($name) is closed" }
            return nativeHandle
        }

    companion object {
        private val gson = Gson()

        /**
         * Parse [bytes] as a Hermes bundle. A failure carries the native reason
         * ("HBC v101 is not supported", "truncated function table") so the UI can
         * say what is wrong with the file.
         */
        fun open(bytes: ByteArray, name: String): Result<HermesBridge> {
            val h = JNIBridge.hbcOpen0(bytes, name)
            if (h != 0L) return Result.success(HermesBridge(h, name))
            val reason = try {
                JNIBridge.hbcLastError0()
            } catch (_: Throwable) {
                ""
            }
            return Result.failure(
                IllegalStateException(
                    reason.ifBlank { "Not a Hermes bytecode bundle" }
                )
            )
        }
    }

    fun summary(): HermesSummary = parse(
        JNIBridge.hbcSummary0(handle),
        HermesSummary(file = name, error = "Cannot read the bundle header")
    )

    fun functions(offset: Int = 0, limit: Int = 5000, filter: String = ""): HermesFunctionPage = parse(
        JNIBridge.hbcFunctions0(handle, offset, limit, filter),
        HermesFunctionPage(error = "Cannot read the function table")
    )

    fun strings(offset: Int = 0, limit: Int = 5000, filter: String = ""): HermesStringPage = parse(
        JNIBridge.hbcStrings0(handle, offset, limit, filter),
        HermesStringPage(error = "Cannot read the string table")
    )

    fun disassembly(functionId: Int): HermesDisassembly = parse(
        JNIBridge.hbcDisasm0(handle, functionId),
        HermesDisassembly(id = functionId, error = "Cannot disassemble this function")
    )

    fun decompile(functionId: Int): HermesJs = parse(
        JNIBridge.hbcDecompile0(handle, functionId),
        HermesJs(id = functionId, error = "Cannot decompile this function")
    )

    /** Assemble [hasm] and write it into this function's body. */
    fun patchFunction(functionId: Int, hasm: String): HermesPatchReport = parse(
        JNIBridge.hbcPatchFunction0(handle, functionId, hasm),
        HermesPatchReport(error = "Patch failed")
    )

    /** Replace one string-table entry, in place. */
    fun patchString(stringId: Int, text: String): HermesPatchReport = parse(
        JNIBridge.hbcPatchString0(handle, stringId, text),
        HermesPatchReport(error = "String patch failed")
    )

    /** A hex window into the bundle buffer, at most 4096 bytes. */
    fun hex(offset: Long, length: Long = 4096): HermesHexPage = parse(
        JNIBridge.hbcHex0(handle, offset, length),
        HermesHexPage(error = "Cannot read the bundle buffer")
    )

    /** The current bundle buffer, patches included. */
    fun export(): ByteArray = JNIBridge.hbcBytes0(handle)

    override fun close() {
        if (isClosed) return
        isClosed = true
        JNIBridge.hbcClose0(nativeHandle)
    }

    private inline fun <reified T> parse(json: String, fallback: T): T =
        try {
            gson.fromJson(json, T::class.java) ?: fallback
        } catch (_: Exception) {
            fallback
        }
}
