package io.elftrace.app.core

import io.elftrace.app.core.models.*
import com.google.gson.Gson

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
        @JvmStatic private external fun setMcpSharedAccess0(enabled: Boolean)
        @JvmStatic private external fun setBackendDirs0(sleighHome: String?, cacheDir: String?)

        fun startMcp(addr: String, token: String): String = startMcp0(addr, token)
        fun stopMcp(): Boolean = stopMcp0()
        fun mcpStatus(): String = mcpStatus0()

        /**
         * Tells the MCP server which file is open, so tools can omit `path`.
         * `name` is the name the user sees: the app stores every pick under the
         * same cache path, so without it an agent would only ever see
         * `input_target.so`.
         */
        fun setCurrentFile(path: String?, name: String? = null) = setCurrentFile0(path, name)

        /**
         * The inbox `list_imports` lists: a folder on shared app storage the
         * user can copy binaries into without root.
         */
        fun setMcpImportDir(path: String?) = setMcpImportDir0(path)

        /**
         * Registers the user's all-files grant so paths inside the MCP home folder
         * become reachable; the engine still refuses everything outside it.
         */
        fun setMcpSharedAccess(enabled: Boolean) = setMcpSharedAccess0(enabled)

        /**
         * Points the native decompiler backend at the app's own directories: the
         * processor spec and the scratch dir for the image it decompiles.
         */
        fun setBackendDirs(sleighHome: String?, cacheDir: String?) =
            setBackendDirs0(sleighHome, cacheDir)

        // Package (APK/DEX) inspection. These read a file by path and have no
        // handle; every call returns JSON, with `{"error":"..."}` on failure.
        @JvmStatic private external fun apkInfo0(path: String): String
        @JvmStatic private external fun apkNativeLinks0(path: String): String
        @JvmStatic private external fun apkResources0(path: String, filter: String, type: String, limit: Int): String
        @JvmStatic private external fun apkStrings0(path: String, limit: Int): String
        @JvmStatic private external fun apkComponents0(
            path: String,
            kind: String,
            filter: String,
            exportedOnly: Boolean,
            limit: Int
        ): String
        @JvmStatic private external fun apkIcon0(path: String): String
        @JvmStatic private external fun apkBatch0(
            directory: String,
            recursive: Boolean,
            filter: String,
            limit: Int
        ): String
        @JvmStatic private external fun apkXref0(
            path: String,
            kind: String,
            target: String,
            className: String,
            mode: String,
            limit: Int
        ): String
        @JvmStatic private external fun apkHermesDecompile0(
            path: String,
            entry: String,
            filter: String,
            limit: Int,
            offset: Int
        ): String
        @JvmStatic private external fun dexInfo0(path: String): String
        @JvmStatic private external fun dexClasses0(path: String, filter: String, limit: Int): String
        @JvmStatic private external fun dexMethods0(path: String, descriptor: String): String
        @JvmStatic private external fun dexDecompile0(path: String, descriptor: String): String

        fun apkInfo(path: String): String = apkInfo0(path)
        fun apkNativeLinks(path: String): String = apkNativeLinks0(path)
        fun apkResources(path: String, filter: String = "", type: String = "", limit: Int = 200): String =
            apkResources0(path, filter, type, limit)
        fun apkStrings(path: String, limit: Int = 200): String = apkStrings0(path, limit)
        fun apkComponents(
            path: String,
            kind: String = "",
            filter: String = "",
            exportedOnly: Boolean = false,
            limit: Int = 300
        ): String = apkComponents0(path, kind, filter, exportedOnly, limit)
        fun apkIcon(path: String): String = apkIcon0(path)
        fun apkBatch(directory: String, recursive: Boolean, filter: String, limit: Int): String =
            apkBatch0(directory, recursive, filter, limit)
        fun apkXref(
            path: String,
            kind: String,
            target: String,
            className: String = "",
            mode: String = "",
            limit: Int = 200
        ): String = apkXref0(path, kind, target, className, mode, limit)
        fun apkHermesDecompile(
            path: String,
            entry: String,
            filter: String,
            limit: Int,
            offset: Int = 0
        ): String = apkHermesDecompile0(path, entry, filter, limit, offset)
        fun dexInfo(path: String): String = dexInfo0(path)
        fun dexClasses(path: String, filter: String, limit: Int): String =
            dexClasses0(path, filter, limit)
        fun dexMethods(path: String, descriptor: String): String = dexMethods0(path, descriptor)
        fun dexDecompile(path: String, descriptor: String): String =
            dexDecompile0(path, descriptor)

        @JvmStatic private external fun init0(path: String): Long
        @JvmStatic private external fun finalize0(handle: Long)
        @JvmStatic private external fun info0(handle: Long, flag: Boolean): String
        @JvmStatic private external fun disasm0(handle: Long, address: Long, size: Long, thumb: Boolean): String
        @JvmStatic private external fun dec0(mode: Int, handle: Long, address: Long): String
        @JvmStatic private external fun strings0(handle: Long): String
        @JvmStatic private external fun write0(handle: Long, address: Long, bytes: ByteArray): Boolean
        @JvmStatic private external fun save0(handle: Long): ByteArray
        @JvmStatic private external fun readBytes0(handle: Long, address: Long, length: Int): ByteArray

        // Native Cross-References (XREF) & Call Hierarchy
        @JvmStatic private external fun getXrefs(handle: Long, address: Long): String
        @JvmStatic private external fun getHierarchy(handle: Long, address: Long): String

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
    }

    fun assemblePatch(address: Long, text: String): PatchResult {
        val json = assemblePatch(handle, address, text)
        return try {
            gson.fromJson(json, PatchResult::class.java) ?: PatchResult(error = "Unknown error")
        } catch (e: Exception) {
            PatchResult(error = e.message)
        }
    }

    fun getInfo(evaluateYara: Boolean = false): ElfInfo {
        val json = info0(handle, evaluateYara)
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

    fun getStrings(): List<StringItem> {
        val json = strings0(handle)
        return try {
            gson.fromJson(json, SData::class.java)?.data ?: emptyList()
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
