package io.github.indrawan007.lindrop.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import io.github.indrawan007.lindrop.core.LinDropNative
import io.github.indrawan007.lindrop.discovery.ForegroundLanAdvertiser
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Inbound `Linux -> Android` Receiver Service.
 *
 * Active ONLY when the user explicitly toggles Receive Mode ON:
 * - Publishes `_lindrop._tcp.` on port `53317` via [ForegroundLanAdvertiser].
 * - Runs `lindrop-core` mTLS 1.3 Range Receiver (`BLAKE3` verified).
 * - Commits verified files into `Downloads/LinDrop` via `MediaStore.Downloads` (`IS_PENDING`)
 *   with **zero storage permissions**, and delivers incoming clipboard text to [ClipboardManager].
 */
class ReceiveForegroundService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var advertiser: ForegroundLanAdvertiser

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        advertiser = ForegroundLanAdvertiser(this)
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdownReceiver(startId)
            return START_NOT_STICKY
        }

        val deviceName = Build.MODEL ?: "Android-LinDrop"
        promoteToForeground(deviceName)
        advertiser.register(deviceName, DEFAULT_PORT)

        val stagingDir = File(filesDir, "inbound_staging").apply { mkdirs() }

        // 1. Run native Rust mTLS 1.3 receiver loop on IO thread
        scope.launch {
            try {
                LinDropNative.nativeRunReceiverServer(
                    bindPort = DEFAULT_PORT,
                    stagingDir = stagingDir.absolutePath,
                    deviceName = deviceName,
                )
            } finally {
                shutdownReceiver(startId)
            }
        }

        // 2. Commit verified staged files to MediaStore.Downloads & clipboard
        scope.launch {
            while (isActive) {
                exportCompletedItems(stagingDir)
                delay(400L)
            }
        }

        return START_NOT_STICKY
    }

    override fun onDestroy() {
        LinDropNative.nativeStopReceiverServer()
        advertiser.unregister()
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun exportCompletedItems(stagingDir: File) {
        val clipFile = File(stagingDir, ".lindrop_clipboard.txt")
        if (clipFile.exists()) {
            val text = runCatching { clipFile.readText() }.getOrNull()
            clipFile.delete()
            if (!text.isNullOrEmpty()) {
                withContext(Dispatchers.Main) {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("LinDrop", text))
                }
            }
        }

        stagingDir.walkTopDown()
            .filter { it.isFile && !it.name.endsWith(".lindrop.part") && !it.name.startsWith(".") && it.name != "android_identity.json" }
            .forEach { verifiedFile ->
                runCatching {
                    val pendingUri = LinDropNative.createPendingDownload(
                        resolver = contentResolver,
                        displayName = verifiedFile.name,
                    )
                    contentResolver.openOutputStream(pendingUri)?.use { out ->
                        verifiedFile.inputStream().use { input ->
                            input.copyTo(out, bufferSize = 256 * 1024)
                        }
                    }
                    LinDropNative.finalizePendingDownload(contentResolver, pendingUri)
                    verifiedFile.delete()
                }
            }
    }

    private fun promoteToForeground(deviceName: String) {
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setContentTitle("LinDrop — Visible as \"$deviceName\"")
            .setContentText("Ready to receive files & clipboard from Linux (mTLS 1.3)")
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun shutdownReceiver(startId: Int) {
        LinDropNative.nativeStopReceiverServer()
        advertiser.unregister()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelfResult(startId)
    }

    private fun ensureChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                "Receive Mode",
                NotificationManager.IMPORTANCE_LOW
            )
        )
    }

    companion object {
        private const val CHANNEL_ID = "lindrop_receiver"
        private const val NOTIFICATION_ID = 53318
        private const val DEFAULT_PORT = 53317
        const val ACTION_START = "io.github.indrawan007.lindrop.START_RECEIVER"
        const val ACTION_STOP = "io.github.indrawan007.lindrop.STOP_RECEIVER"

        fun setReceiveEnabled(context: Context, enabled: Boolean) {
            val intent = Intent(context, ReceiveForegroundService::class.java).apply {
                action = if (enabled) ACTION_START else ACTION_STOP
            }
            if (enabled) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }
}
