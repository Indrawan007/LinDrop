package io.github.indrawan007.lindrop.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import io.github.indrawan007.lindrop.core.LinDropNative
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Headless Transfer ForegroundService (Android 10–15+).
 *
 * Resource guarantees:
 * - Runs completely independent of Compose UI Activity (`~12-18 MB` RAM if UI is closed).
 * - Acquires `WIFI_MODE_FULL_LOW_LATENCY` + `PARTIAL_WAKE_LOCK` strictly while streaming bytes.
 * - Immediately releases all locks and calls `stopSelf()` the instant transfer completes/cancels.
 */
class TransferForegroundService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var wifiLock: WifiManager.WifiLock? = null
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_CANCEL) {
            releaseLocksAndStop(startId)
            return START_NOT_STICKY
        }

        val peerHost = intent?.getStringExtra(EXTRA_PEER_HOST).orEmpty()
        val sharedText = intent?.getStringExtra(EXTRA_TEXT)
        val uris = extractUris(intent)

        if (peerHost.isBlank() || (uris.isEmpty() && sharedText.isNullOrBlank())) {
            stopSelfResult(startId)
            return START_NOT_STICKY
        }

        promoteToForeground(if (uris.isNotEmpty()) uris.size else 1)
        acquireTransferLocks()

        serviceScope.launch {
            try {
                if (!sharedText.isNullOrBlank() && uris.isEmpty()) {
                    LinDropNative.sendClipboardLan(peerHost, sharedText)
                } else {
                    for (uri in uris) {
                        LinDropNative.streamContentUriZeroCopy(contentResolver, peerHost, uri)
                    }
                }
            } catch (_: Exception) {
                // Service cleans up deterministically in finally block
            } finally {
                releaseLocksAndStop(startId)
            }
        }

        return START_NOT_STICKY
    }

    override fun onDestroy() {
        releaseLocks()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun promoteToForeground(itemCount: Int) {
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("LinDrop — Streaming $itemCount item(s)")
            .setContentText("Zero-copy P2P transfer in progress")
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

    private fun acquireTransferLocks() {
        val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        wifiLock = wm.createWifiLock(
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY,
            "lindrop:active-transfer-wifi"
        ).apply {
            setReferenceCounted(false)
            acquire()
        }

        val pm = applicationContext.getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "lindrop:active-transfer-cpu"
        ).apply {
            setReferenceCounted(false)
            // Safety cap (2 hours max) so a hung socket can never drain battery overnight
            acquire(2 * 60 * 60 * 1000L)
        }
    }

    private fun releaseLocks() {
        wifiLock?.let { if (it.isHeld) it.release() }
        wifiLock = null
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
    }

    private fun releaseLocksAndStop(startId: Int) {
        releaseLocks()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelfResult(startId)
    }

    private fun extractUris(intent: Intent?): List<Uri> {
        if (intent == null) return emptyList()
        @Suppress("DEPRECATION")
        return intent.getParcelableArrayListExtra(EXTRA_URIS) ?: emptyList()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Active File Transfers",
            NotificationManager.IMPORTANCE_LOW
        )
        nm.createNotificationChannel(channel)
    }

    companion object {
        private const val CHANNEL_ID = "lindrop_transfers"
        private const val NOTIFICATION_ID = 53317
        const val ACTION_START = "io.github.indrawan007.lindrop.START_TRANSFER"
        const val ACTION_CANCEL = "io.github.indrawan007.lindrop.CANCEL_TRANSFER"
        const val EXTRA_PEER_HOST = "extra_peer_host"
        const val EXTRA_URIS = "extra_uris"
        const val EXTRA_TEXT = "extra_text"

        fun startTransfer(
            context: Context,
            peerHost: String,
            uris: ArrayList<Uri>,
            sharedText: String? = null,
        ) {
            val intent = Intent(context, TransferForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PEER_HOST, peerHost)
                putParcelableArrayListExtra(EXTRA_URIS, uris)
                if (!sharedText.isNullOrBlank()) {
                    putExtra(EXTRA_TEXT, sharedText)
                }
            }
            // Persist temporary read URI grant to TransferForegroundService
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            context.startForegroundService(intent)
        }
    }
}
