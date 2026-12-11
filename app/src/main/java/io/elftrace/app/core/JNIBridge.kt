package io.elftrace.app.core

import io.elftrace.app.core.models.*
import com.google.gson.Gson
import com.google.gson.JsonObject

class JNIBridge private constructor(private val nativeHandle: Long, val path: String) : java.io.Closeable {

    private val gson = Gson()
    @Volatile
    private var isClosed = false

    /**
     * The native context, for one call.
     *
     * Every call runs on the ViewModel's single native dispatcher, which is also
     * where [close] is queued, so a close cannot land in the middle of a call.
     * This check is the belt to that brace: a call that reaches a closed bridge
     * (a stray thread, a late callback after `onCleared`) throws instead of
     * dereferencing freed native memory and taking the process down with it.
     */
    private val handle: Long
        get() {
            check(!isClosed) { "JNIBridge($path) is closed" }
            return nativeHandle
        }

    companion object {
        init {
            System.loadLibrary("elftrace")
        }

        fun open(path: String): JNIBridge? {
            val handle = init0(path)
            return if (handle != 0L) JNIBridge(handle, path) else null
        }

        // In-app MCP server: the same HTTP transport the desktop binary serves,
        // started and stopped from the UI. Returns JSON.
        @JvmStatic private external fun startMcp0(addr: String, token: String): String
        @JvmStatic private external fun stopMcp0(): Boolean
        @JvmStatic private external fun mcpStatus0(): String
        @JvmStatic private external fun setCurrentFile0(path: String?, name: String?)
        @JvmStatic private external fun setMcpImportDir0(path: String?)
        @JvmStatic private external fun setBackendDirs0(sleighHome: String?, cacheDir: String?)

        fun startMcp(addr: String, token: String): String = startMcp0(addr, token)
        fun stopMcp(): Boolean {
            val stopped = stopMcp0()
            // The switch follows the listener, not the service: publish whatever
            // the native side reports now, so a direct stop (service already
            // gone) cannot leave the dialog showing "Server running".
            McpServer.publishRunning(McpServer.isRunning())
            return stopped
        }
        fun mcpStatus(): String = mcpStatus0()

        /**
         * Tells the MCP server which file is open, so tools can omit `path`.
         * `name` is the name the user sees: the app stores every pick under the
         * same cache path, so without it an agent would only ever see
         * `input_target.so`. The server reads the HBC magic itself and reports
         * `kind` as `elf` or `hermes` from `current_file`.
         */
        fun setCurrentFile(path: String?, name: String? = null) = setCurrentFile0(path, name)

        /**
         * The inbox `list_imports` lists: a folder on shared app storage the
         * user can copy binaries into without root.
         */
        fun setMcpImportDir(path: String?) = setMcpImportDir0(path)

        /**
         * Points the native decompiler backend at the app's own directories: the
         * processor spec and the scratch dir for the image it decompiles.
         */
        fun setBackendDirs(sleighHome: String?, cacheDir: String?) =
            setBackendDirs0(sleighHome, cacheDir)

        // Native Links: the APK's DEX `native` declarations against its `.so`
        // exports and `RegisterNatives` tables, as flat rows.
        @JvmStatic private external fun apkNativeLinks0(path: String): String

        fun apkNativeLinks(path: String): NativeLinksReport? {
            val json = try {
                apkNativeLinks0(path)
            } catch (_: Throwable) {
                return null
            }
            return try {
                Gson().fromJson(json, NativeLinksReport::class.java)
            } catch (_: Exception) {
                null
            }
        }

        @JvmStatic private external fun init0(path: String): Long
        @JvmStatic private external fun finalize0(handle: Long)
        @JvmStatic private external fun info0(handle: Long, flag: Boolean): String
        @JvmStatic private external fun disasm0(handle: Long, address: Long, size: Long, thumb: Boolean): String
        @JvmStatic private external fun dec0(mode: Int, handle: Long, address: Long): String
        @JvmStatic private external fun strings0(handle: Long): String
        @JvmStatic private external fun registerNatives0(handle: Long): String
        @JvmStatic private external fun write0(handle: Long, address: Long, bytes: ByteArray): Boolean
        @JvmStatic private external fun save0(handle: Long): ByteArray
        @JvmStatic private external fun readBytes0(handle: Long, address: Long, length: Int): ByteArray

        // Native Cross-References (XREF) & Call Hierarchy
        @JvmStatic private external fun getXrefs(handle: Long, address: Long): String
        @JvmStatic private external fun getHierarchy(handle: Long, address: Long): String

        // Whole-library export (full C / full disassembly)
        @JvmStatic private external fun exportLibrary0(
            handle: Long,
            format: String,
            dir: String,
            callback: Any
        ): String
        @JvmStatic private external fun cancelExport0()

        /** Stops the export running on the native thread; it deletes the partial file. */
        fun cancelExport() = cancelExport0()
        @JvmStatic private external fun pathToOffset0(handle: Long, address: Long): String

        // Quick Patcher
        @JvmStatic private external fun quickPatch(handle: Long, address: Long, patchType: Int, thumb: Boolean): String

        // Unity Il2Cpp Metadata Resolvers
        @JvmStatic private external fun loadScriptJson(handle: Long, path: String): Int
        @JvmStatic private external fun loadGlobalMetadata(handle: Long, path: String): Int

        // Function Renaming
        @JvmStatic private external fun renameFunction(handle: Long, address: Long, newName: String): Boolean

        // In-Place Instruction Assembler
        @JvmStatic private external fun assemblePatch(handle: Long, address: Long, text: String): String

        // JSON Signature & Patch Plugins
        @JvmStatic private external fun runPlugin(handle: Long, pluginJson: String): String
        @JvmStatic private external fun applyPluginPatch(handle: Long, address: Long, mode: String, value: String): String

        // Patch Propagation (ExactClone / Callers)
        @JvmStatic private external fun propagatePatch(
            handle: Long,
            seedAddr: Long,
            mode: Int,
            patchMode: String,
            patchValue: String,
            dryRun: Boolean
        ): String

        // Undo: revert the most recent in-place patch.
        @JvmStatic private external fun undoLast(handle: Long): Long
        @JvmStatic private external fun undoLen(handle: Long): Int

        // Function discovery for stripped binaries (recovers sub_XXXXXXXX).
        @JvmStatic private external fun discoverFunctions(handle: Long, maxScanned: Long): String

        // Unicorn emulation of one function. argsJson: {"args":[..], "stack_string":".."}.
        @JvmStatic private external fun emulateFunction(handle: Long, address: Long, argsJson: String): String

        // Hermes bytecode sessions. One handle per bundle, separate from the ELF
        // context above; the declarations live here because the JNI exports are
        // named after this class.
        //
        // These must stay `private`, like the ELF natives above, and be reached
        // through the wrappers below. `internal` makes Kotlin mangle the JVM
        // name (`hbcOpen0$app`), and JNI then looks for
        // `Java_..._JNIBridge_hbcOpen0_00024app`, which libelftrace.so does not
        // export: an UnsatisfiedLinkError on the first bundle opened.
        @JvmStatic private external fun hbcOpen0(bytes: ByteArray, name: String): Long
        @JvmStatic private external fun hbcLastError0(): String
        @JvmStatic private external fun hbcSummary0(handle: Long): String
        @JvmStatic private external fun hbcFunctions0(handle: Long, offset: Int, limit: Int, filter: String): String
        @JvmStatic private external fun hbcStrings0(handle: Long, offset: Int, limit: Int, filter: String): String
        @JvmStatic private external fun hbcStringXrefs0(handle: Long, stringId: Int): String
        @JvmStatic private external fun hbcFunctionCalls0(handle: Long, functionId: Int): String
        @JvmStatic private external fun hbcDisasm0(handle: Long, functionId: Int): String
        @JvmStatic private external fun hbcDecompile0(handle: Long, functionId: Int): String
        @JvmStatic private external fun hbcPatchFunction0(handle: Long, functionId: Int, hasm: String): String
        @JvmStatic private external fun hbcPatchString0(handle: Long, stringId: Int, text: String): String
        @JvmStatic private external fun hbcHex0(handle: Long, offset: Long, length: Long): String
        @JvmStatic private external fun hbcBytes0(handle: Long): ByteArray
        @JvmStatic private external fun hbcClose0(handle: Long)

        internal fun hbcOpen(bytes: ByteArray, name: String): Long = hbcOpen0(bytes, name)
        internal fun hbcLastError(): String = hbcLastError0()
        internal fun hbcSummary(handle: Long): String = hbcSummary0(handle)
        internal fun hbcFunctions(handle: Long, offset: Int, limit: Int, filter: String): String =
            hbcFunctions0(handle, offset, limit, filter)
        internal fun hbcStrings(handle: Long, offset: Int, limit: Int, filter: String): String =
            hbcStrings0(handle, offset, limit, filter)
        internal fun hbcStringXrefs(handle: Long, stringId: Int): String =
            hbcStringXrefs0(handle, stringId)
        internal fun hbcFunctionCalls(handle: Long, functionId: Int): String =
            hbcFunctionCalls0(handle, functionId)
        internal fun hbcDisasm(handle: Long, functionId: Int): String = hbcDisasm0(handle, functionId)
        internal fun hbcDecompile(handle: Long, functionId: Int): String = hbcDecompile0(handle, functionId)
        internal fun hbcPatchFunction(handle: Long, functionId: Int, hasm: String): String =
            hbcPatchFunction0(handle, functionId, hasm)
        internal fun hbcPatchString(handle: Long, stringId: Int, text: String): String =
            hbcPatchString0(handle, stringId, text)
        internal fun hbcHex(handle: Long, offset: Long, length: Long): String = hbcHex0(handle, offset, length)
        internal fun hbcBytes(handle: Long): ByteArray = hbcBytes0(handle)
        internal fun hbcClose(handle: Long) = hbcClose0(handle)
    }

    fun assemblePatch(address: Long, text: String): PatchResult {
        val json = assemblePatch(handle, address, text)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    fun getInfo(): ElfInfo {
        val json = info0(handle, false)
        return try {
            gson.fromJson(json, ElfInfo::class.java) ?: ElfInfo()
        } catch (e: Exception) {
            ElfInfo()
        }
    }

    fun disassemble(address: Long, size: Long = 128, thumb: Boolean = false): List<Instruction> {
        val json = disasm0(handle, address, size, thumb)
        return try {
            gson.fromJson(json, CodeIns::class.java)?.data ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** C pseudocode for one function: structured, `switch` recovered (mode 4). */
    fun decompile(address: Long): String {
        return dec0(4, handle, address)
    }

    fun getFlowchartText(address: Long): String {
        return dec0(3, handle, address) // Mode 3: Control flow graph
    }

    /**
     * Progress sink for [exportLibrary]. The native side calls
     * `onExportProgress(JJLjava/lang/String;)V` on the export thread, so an
     * implementation must not touch the UI directly.
     */
    fun interface ExportProgress {
        fun onExportProgress(done: Long, total: Long, name: String)
    }

    data class LibraryExportReport(
        val path: String,
        val format: String,
        val functions: Int,
        val written: Int,
        val bytes: Long,
        val cancelled: Boolean,
        val elapsedMs: Long
    )

    sealed class LibraryExportResult {
        data class Done(val report: LibraryExportReport) : LibraryExportResult()
        data class Failed(val message: String) : LibraryExportResult()
    }

    /**
     * Render every function of the open image to one file under [dir]:
     * `<name>_decompiled.c` for `format = "c"`, `<name>.asm` for `"asm"`.
     * Blocks the calling thread until done or cancelled, so callers use the
     * native dispatcher.
     */
    fun exportLibrary(
        format: String,
        dir: String,
        onProgress: ExportProgress
    ): LibraryExportResult {
        val json = exportLibrary0(handle, format, dir, onProgress) ?: return LibraryExportResult.Failed(
            "the native exporter returned nothing"
        )
        return try {
            val obj = gson.fromJson(json, JsonObject::class.java)
                ?: return LibraryExportResult.Failed("unreadable export report")
            obj.get("error")?.takeIf { !it.isJsonNull }?.asString?.let {
                return LibraryExportResult.Failed(it)
            }
            LibraryExportResult.Done(
                LibraryExportReport(
                    path = obj.get("path")?.asString ?: "",
                    format = obj.get("format")?.asString ?: format,
                    functions = obj.get("functions")?.asInt ?: 0,
                    written = obj.get("written")?.asInt ?: 0,
                    bytes = obj.get("bytes")?.asLong ?: 0L,
                    cancelled = obj.get("cancelled")?.asBoolean ?: false,
                    elapsedMs = obj.get("elapsed_ms")?.asLong ?: 0L
                )
            )
        } catch (e: Exception) {
            LibraryExportResult.Failed(e.message ?: "unreadable export report")
        }
    }

    fun getStrings(): List<StringItem> {
        val json = strings0(handle)
        return try {
            gson.fromJson(json, SData::class.java)?.data ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** The `RegisterNatives` table found in `JNI_OnLoad`, if the library has one. */
    fun registerNatives(): List<RegisterNative> {
        val json = try {
            registerNatives0(handle)
        } catch (_: Throwable) {
            return emptyList()
        }
        return try {
            gson.fromJson(json, RegisterNativeList::class.java)?.data ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /** Returns true only if the native patch actually landed (mapped + in-bounds). */
    fun patchBytes(address: Long, bytes: ByteArray): Boolean {
        return write0(handle, address, bytes)
    }

    fun saveBinary(): ByteArray {
        return save0(handle)
    }

    fun readBytes(address: Long, length: Int = 1024): ByteArray {
        return readBytes0(handle, address, length)
    }

    fun getXrefs(address: Long): List<XRefItem> {
        val json = getXrefs(handle, address)
        return try {
            gson.fromJson(json, XRefResponse::class.java)?.refs ?: emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun getHierarchy(address: Long): CallHierarchy {
        val json = getHierarchy(handle, address)
        return try {
            gson.fromJson(json, CallHierarchy::class.java) ?: CallHierarchy()
        } catch (e: Exception) {
            CallHierarchy()
        }
    }

    /** Static branch decisions on the path from the function entry to [address]. */
    fun pathToOffset(address: Long): PathToOffsetReport {
        val json = try {
            pathToOffset0(handle, address)
        } catch (e: Exception) {
            return PathToOffsetReport(error = e.message ?: "Path lookup failed")
        }
        return try {
            val report = gson.fromJson(json, PathToOffsetReport::class.java)
                ?: return PathToOffsetReport(error = "Empty path response")
            report.copy(
                function_name = report.function_name.orEmpty(),
                decision_points = report.decision_points.orEmpty()
            )
        } catch (e: Exception) {
            PathToOffsetReport(error = e.message ?: "Bad path response")
        }
    }

    fun quickPatch(address: Long, patchType: Int, isThumb: Boolean = false): PatchResult {
        val json = quickPatch(handle, address, patchType, isThumb)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    fun loadGlobalMetadata(path: String): Int {
        return loadGlobalMetadata(handle, path)
    }

    fun loadScriptJson(path: String): Int {
        return loadScriptJson(handle, path)
    }

    fun renameFunction(address: Long, newName: String): Boolean {
        return renameFunction(handle, address, newName)
    }

    /**
     * Recover function starts from direct call instructions and install them as
     * `sub_XXXXXXXX` symbols. `maxScanned` bounds how much executable code is
     * decoded (default 32 MiB). Call [getInfo] afterwards to see them.
     */
    fun discoverFunctions(maxScanned: Long = 32L * 1024 * 1024): DiscoveryResult {
        val json = discoverFunctions(handle, maxScanned)
        return try {
            gson.fromJson(json, DiscoveryResult::class.java)
                ?: DiscoveryResult(error = "Empty discovery response")
        } catch (e: Exception) {
            DiscoveryResult(error = e.message)
        }
    }

    fun runPlugin(pluginJson: String): PluginReport {
        val json = runPlugin(handle, pluginJson)
        return try {
            gson.fromJson(json, PluginReport::class.java) ?: PluginReport(error = "Empty plugin response")
        } catch (e: Exception) {
            PluginReport(error = e.message)
        }
    }

    fun applyPluginPatch(address: Long, mode: String, value: String): PatchResult {
        val json = applyPluginPatch(handle, address, mode, value)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    /**
     * Patch Propagation. `mode` 1 = ExactClone, 2 = Callers. `dryRun` returns
     * candidates without writing. Never blind-applies: the UI reviews first.
     */
    fun propagatePatch(
        seedAddr: Long,
        mode: Int,
        patchMode: String,
        patchValue: String,
        dryRun: Boolean = false
    ): PatchPropagationReport {
        val json = propagatePatch(handle, seedAddr, mode, patchMode, patchValue, dryRun)
        return try {
            gson.fromJson(json, PatchPropagationReport::class.java)
                ?: PatchPropagationReport(error = "Empty propagation response")
        } catch (e: Exception) {
            PatchPropagationReport(error = e.message)
        }
    }

    /**
     * Run one function (AArch64, ARM32 or x86) on Unicorn. `address` is the
     * image-relative virtual address to start at (prefer a function start). `argsJson` is
     * optional: `{"args":["0x1","42"], "stack_string":"hello"}`. The report
     * carries the return value, imports called, memory writes and any strings
     * the function built. Nothing is patched: emulation never writes the file.
     */
    fun emulateFunction(address: Long, argsJson: String = "{}"): EmulationReport {
        val json = emulateFunction(handle, address, argsJson)
        return try {
            gson.fromJson(json, EmulationReport::class.java)
                ?: EmulationReport(error = "Empty emulation response")
        } catch (e: Exception) {
            EmulationReport(error = e.message)
        }
    }

    /** Returns the reverted address, or -1 if nothing to undo. */
    fun undoLast(): Long = undoLast(handle)

    /** Number of reversible patches recorded (0 = nothing to undo). */
    fun undoLen(): Int = undoLen(handle)

    override fun close() {
        // Synchronised so a close queued from teardown cannot interleave with a
        // second close. The flag is set before the native free: a caller that
        // races in afterwards sees "closed" instead of a dangling handle.
        synchronized(this) {
            if (isClosed) return
            isClosed = true
        }
        if (nativeHandle != 0L) finalize0(nativeHandle)
    }

    // NOTE: no Kotlin finalize() override. It ran on the GC finalizer thread,
    // racing the native dispatcher and causing use-after-free on ElfContext.
    // Callers must call close() explicitly (the ViewModel does this in
    // loadElf() and onCleared()).
}
