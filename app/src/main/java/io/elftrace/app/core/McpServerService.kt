package io.elftrace.app.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import io.elftrace.app.MainActivity
import io.elftrace.app.R
import org.json.JSONObject
import java.io.File

/**
 * Keeps the MCP HTTP listener alive while the screen is off, and shows the
 * address and token state in its notification. The native listener lives in
 * this process, so the service is also what makes it survive backgrounding.
 */
class McpServerService : Service() {

    companion object {
        const val ACTION_START = "io.elftrace.app.mcp.START"
        const val ACTION_STOP = "io.elftrace.app.mcp.STOP"
        const val EXTRA_PORT = "port"
        private const val CHANNEL_ID = "mcp_server"
        private const val NOTIFICATION_ID = 4211

        fun start(context: Context, port: Int) {
            val intent = Intent(context, McpServerService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PORT, port)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        /**
         * Stops the service, and with it the listener (see [onDestroy]).
         *
         * [Context.stopService] rather than an `ACTION_STOP` intent: an
         * `ACTION_STOP` intent has to arrive through `startService`, which
         * throws on Android 12+ when the process is in the background. This is
         * called from the dialog and from the notification's Stop action, and
         * neither is guaranteed to be a foreground start. No stop intent is
         * needed — the notification only exists while the service runs.
         */
        fun stop(context: Context) {
            val intent = Intent(context, McpServerService::class.java)
            if (!context.stopService(intent)) {
                // Nothing to destroy (already stopped): make sure the native
                // listener is down too, so a toggle back on starts cleanly.
                JNIBridge.stopMcp()
            }
            // Publish before the teardown lands: the switch must flip the
            // moment the user turns it off, not a frame after onDestroy.
            McpServer.publishRunning(false)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            JNIBridge.stopMcp()
            McpServer.publishRunning(false)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        // A sticky restart has a null intent: fall back to the saved port, not
        // the default, or the restarted server binds a port the client URL in
        // the notification no longer points at.
        val port = intent?.getIntExtra(EXTRA_PORT, McpServer.port(this))
            ?: McpServer.port(this)
        // startForeground must come quickly on Android 8+; post a placeholder
        // first, then update it with the real result. Android 12+ refuses the
        // call outright when the process was restarted in the background
        // (`START_STICKY`) or when the dataSync budget is spent, and letting that
        // exception escape kills the app, so the service stops instead.
        try {
            startForegroundCompat(buildNotification("Starting MCP server…", null))
        } catch (_: RuntimeException) {
            McpServer.publishRunning(false)
            stopSelf()
            return START_NOT_STICKY
        }
        val token = McpServer.activeToken(this)
        // The inbox under /storage/emulated/0/Android/data/<pkg>/files/mcp is the
        // one place the app can read without a storage grant, so it is where the
        // server takes binaries from; list_imports reports the path.
        val inbox = File(getExternalFilesDir(null) ?: filesDir, "mcp")
        inbox.mkdirs()
        JNIBridge.setMcpImportDir(inbox.absolutePath)
        McpExport.init(this)
        val result = JNIBridge.startMcp("0.0.0.0:$port", token)
        val url = try {
            JSONObject(result).optString("url", "")
        } catch (_: Exception) {
            ""
        }
        val text = if (url.isNotEmpty()) {
            // The bind address is 0.0.0.0, which no client can use: show the
            // address another device on the same network actually reaches.
            McpServer.clientUrl(this).removeSuffix("/mcp")
        } else {
            val error = try {
                JSONObject(result).optString("error", "unknown error")
            } catch (_: Exception) {
                "unknown error"
            }
            "Failed to start: $error"
        }
        McpServer.publishRunning(url.isNotEmpty())
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(text, url.ifEmpty { null }))
        return START_STICKY
    }

    override fun onDestroy() {
        JNIBridge.stopMcp()
        McpServer.publishRunning(false)
        super.onDestroy()
    }

    /**
     * Android 15+ caps a `dataSync` foreground service at six hours in any
     * 24-hour window and calls this when the budget is spent; returning without
     * stopping raises `RemoteServiceException` and takes the process with it. A
     * server left running overnight lands here, so it is closed cleanly and the
     * notification says why instead of the switch silently turning itself off.
     */
    override fun onTimeout(startId: Int, fgsType: Int) = serverTimedOut()

    override fun onTimeout(startId: Int) = serverTimedOut()

    private fun serverTimedOut() {
        val manager = getSystemService(NotificationManager::class.java)
        JNIBridge.stopMcp()
        McpServer.publishRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        manager.notify(
            NOTIFICATION_ID,
            buildNotification(
                "Stopped by Android's foreground-service time limit. Turn the server back on to continue.",
                null,
                ongoing = false
            )
        )
        stopSelf()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(text: String, url: String?, ongoing: Boolean = true): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "MCP server", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, McpServerService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_elftrace)
            .setContentTitle("MCP Server")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setShowWhen(false)
            .setOngoing(ongoing)
            .setContentIntent(open)
            .addAction(0, "Stop", stop)
        return builder.build()
    }
}
