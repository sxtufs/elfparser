package io.elftrace.app.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.SecureRandom
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Settings and helpers for the in-app MCP server.
 *
 * The token is generated once and kept in SharedPreferences: while it is on it
 * is the only thing standing between the user's network and their binaries, so
 * it must be long, random and stable across app restarts. The token switch is
 * on by default; turning it off in the dialog's settings is what lets clients
 * connect without a header.
 */
object McpServer {
    const val DEFAULT_PORT = 8765

    /** Lowest port the user may pick: privileged ports need root. */
    const val MIN_PORT = 1024
    const val MAX_PORT = 65535

    /** Where the AI reads and writes until the user picks another folder. */
    const val DEFAULT_HOME_FOLDER = "/storage/emulated/0/ELFTrace"

    private const val PREFS = "mcp_server"
    private const val KEY_TOKEN = "token"
    private const val KEY_PORT = "port"
    private const val KEY_TOKEN_REQUIRED = "token_required"
    private const val KEY_HOME_FOLDER = "home_folder"
    private const val KEY_ALLOW_LAN = "allow_lan"

    fun token(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.getString(KEY_TOKEN, null)?.let { if (it.isNotEmpty()) return it }
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        val token = bytes.joinToString("") { "%02x".format(it) }
        prefs.edit().putString(KEY_TOKEN, token).apply()
        return token
    }

    fun regenerateToken(context: Context): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        val token = bytes.joinToString("") { "%02x".format(it) }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_TOKEN, token).apply()
        return token
    }

    fun port(context: Context): Int =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getInt(KEY_PORT, DEFAULT_PORT)

    /** False only when the user turned the barrier off in the dialog's settings. */
    fun tokenRequired(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_TOKEN_REQUIRED, true)

    fun setTokenRequired(context: Context, required: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_TOKEN_REQUIRED, required).apply()
    }

    fun setPort(context: Context, port: Int) {
        require(isValidPort(port)) { "port must be $MIN_PORT..$MAX_PORT" }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putInt(KEY_PORT, port).apply()
    }

    /** True only when the user explicitly enabled LAN access in settings. */
    fun allowLan(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_ALLOW_LAN, false)

    fun setAllowLan(context: Context, allow: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ALLOW_LAN, allow).apply()
    }

    /** Address the native listener publishes in its URL. */
    fun bindHost(context: Context): String = if (allowLan(context)) "0.0.0.0" else "127.0.0.1"

    fun isValidPort(port: Int): Boolean = port in MIN_PORT..MAX_PORT

    /**
     * The folder the AI may read and write. Everything outside it is denied by
     * the engine, so this is the one place the user has to grant.
     */
    fun homeFolder(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_HOME_FOLDER, null)
            ?.let(::normalizeHomeFolder)
            ?.takeIf { it.isNotEmpty() }
            ?: DEFAULT_HOME_FOLDER

    fun setHomeFolder(context: Context, folder: String) {
        val path = normalizeHomeFolder(folder)
        require(isValidHomeFolder(path)) { "home folder must be an absolute path without '..'" }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY_HOME_FOLDER, path).apply()
    }

    /** `~` is the phone's shared storage root; trailing slashes are dropped. */
    fun normalizeHomeFolder(folder: String): String {
        val expanded = when {
            folder == "~" -> "/storage/emulated/0"
            folder.startsWith("~/") -> "/storage/emulated/0/" + folder.substring(2)
            else -> folder
        }
        return expanded.trim().trimEnd('/')
    }

    fun isValidHomeFolder(folder: String): Boolean =
        folder.startsWith("/") &&
            folder.length > 1 &&
            !folder.split('/').contains("..")

    /**
     * Android 11+ gates shared storage behind the all-files grant, which has no
     * runtime dialog: the settings row opens the system screen for it.
     */
    fun hasAllFilesAccess(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Robolectric's Environment stub throws here instead of answering,
            // and a dialog must never crash over a permission probe.
            runCatching { Environment.isExternalStorageManager() }.getOrDefault(false)
        } else {
            context.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) ==
                PackageManager.PERMISSION_GRANTED
        }

    /** The token to hand the native server: empty means "no auth". */
    fun activeToken(context: Context): String =
        if (tokenRequired(context)) token(context) else ""

    /**
     * Wi-Fi and USB tethering first: those are the interfaces another device can
     * actually reach. Mobile data is skipped outright, because carrier-grade NAT
     * hands out 10.x addresses that look site-local but route nowhere else.
     */
    fun lanAddress(): String? = try {
        NetworkInterface.getNetworkInterfaces()
            .asSequence()
            .filter { it.isUp && !it.isLoopback }
            .filterNot { isCellularInterface(it.name) }
            .sortedBy { interfaceRank(it.name) }
            .flatMap { it.inetAddresses.asSequence() }
            .filterIsInstance<Inet4Address>()
            .firstOrNull { it.isSiteLocalAddress }
            ?.hostAddress
    } catch (_: Exception) {
        null
    }

    /** URL for an MCP client running on this same phone. */
    fun localUrl(context: Context): String = "http://127.0.0.1:${port(context)}/mcp"

    fun clientUrl(context: Context): String {
        val host = lanAddress() ?: "127.0.0.1"
        return "http://$host:${port(context)}/mcp"
    }

    /** Whether the native server is running in this process. */
    fun isRunning(): Boolean = try {
        JNIBridge.mcpStatus().contains("\"running\":true")
    } catch (_: Throwable) {
        false
    }

    /**
     * The listener state as a flow, so every open switch follows the service
     * instead of polling. The service publishes on start and when it is
     * destroyed; its stop call publishes before the teardown runs, because a
     * switch that waits for `onDestroy` can stay on a server already gone.
     */
    private val _runningState = MutableStateFlow(false)
    val runningState: StateFlow<Boolean> = _runningState.asStateFlow()

    /** Publishes [running] to every collector of [runningState]. */
    internal fun publishRunning(running: Boolean) {
        _runningState.value = running
    }

    /** Reads the native listener and publishes what it reports. */
    fun syncRunning(): Boolean {
        val up = isRunning()
        _runningState.value = up
        return up
    }
}

/** Lower is better: a Wi-Fi or tethering address is one another device can reach. */
internal fun interfaceRank(name: String): Int = when {
    name.startsWith("wlan") || name.startsWith("swlan") || name.startsWith("ap") -> 0
    name.startsWith("eth") || name.startsWith("rndis") || name.startsWith("usb") -> 1
    else -> 2
}

/**
 * Mobile-data interfaces are excluded rather than ranked: their carrier-grade
 * NAT addresses are site-local but only exist inside the carrier's network.
 */
internal fun isCellularInterface(name: String): Boolean =
    listOf("rmnet", "rev_rmnet", "ccmni", "pdp", "clat", "dummy", "v4-rmnet")
        .any { name.startsWith(it) }
