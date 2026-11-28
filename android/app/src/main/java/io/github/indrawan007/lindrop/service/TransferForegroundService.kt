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
 * Headless SmartSend ForegroundService (Android 10–15+).
 *
 * Streams directly over LAN mTLS 1.3 when the paired Linux PC is online, OR encrypts & stores
 * into the E2EE Cloudflare R2 Mailbox / persistent Outbox when the Linux PC is powered OFF,
 * then immediately calls `stopSelf()` (`0%` lingering battery drain).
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

        val targetPeerId = intent?.getStringExtra(EXTRA_PEER_HOST).orEmpty()
        val liveLanEndpoint = intent?.getStringExtra(EXTRA_LIVE_LAN_ENDPOINT).orEmpty()
        val sharedText = intent?.getStringExtra(EXTRA_TEXT)
        val uris = extractUris(intent)

        if (targetPeerId.isBlank() || (uris.isEmpty() && sharedText.isNullOrBlank())) {
            stopSelfResult(startId)
            return START_NOT_STICKY
        }

        promoteToForeground(if (uris.isNotEmpty()) uris.size else 1)
        acquireTransferLocks()

        serviceScope.launch {
            var lastMode = 0
            try {
                if (!sharedText.isNullOrBlank() && uris.isEmpty()) {
                    lastMode = LinDropNative.smartSendClipboard(
                        context = this@TransferForegroundService,
                        targetPeerIdOrHost = targetPeerId,
                        liveLanEndpoint = liveLanEndpoint,
                        text = sharedText,
                    )
                } else {
                    for (uri in uris) {
                        lastMode = LinDropNative.smartSendContentUri(
                            context = this@TransferForegroundService,
                            targetPeerIdOrHost = targetPeerId,
                            liveLanEndpoint = liveLanEndpoint,
                            contentUri = uri,
                        )
                    }
                }
                postCompletionNotification(lastMode, if (uris.isNotEmpty()) uris.size else 1)
            } catch (_: Exception) {
                postCompletionNotification(-1, if (uris.isNotEmpty()) uris.size else 1)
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
            .setContentTitle("LinDrop — Mengirim $itemCount item")
            .setContentText("Mendeteksi jalur tercepat (LAN P2P / E2EE Offline Mailbox)...")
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

    private fun postCompletionNotification(mode: Int, count: Int) {
        val (title, body) = when (mode) {
            1 -> "Terkirim Langsung (Wi-Fi/LAN P2P)" to "$count item berhasil masuk ke perangkat tujuan."
            2 -> "Tersimpan di Kotak Surat E2EE" to "Perangkat tujuan sedang mati — $count item otomatis masuk saat ia dibuka!"
            3 -> "Masuk Antrean Kirim Otomatis" to "Perangkat tujuan sedang mati — $count item akan terkirim saat terhubung."
            else -> "Gagal Mengirim" to "Pastikan perangkat sudah dipasangkan via QR."
        }
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val doneNotif = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(
                if (mode > 0) android.R.drawable.stat_sys_upload_done
                else android.R.drawable.stat_notify_error
            )
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
            .build()
        nm.notify(NOTIFICATION_ID + 10, doneNotif)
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
        const val EXTRA_LIVE_LAN_ENDPOINT = "extra_live_lan_endpoint"
        const val EXTRA_URIS = "extra_uris"
        const val EXTRA_TEXT = "extra_text"

        fun startTransfer(
            context: Context,
            peerHost: String,
            uris: ArrayList<Uri>,
            sharedText: String? = null,
            liveLanEndpoint: String = "",
        ) {
            val intent = Intent(context, TransferForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PEER_HOST, peerHost)
                putExtra(EXTRA_LIVE_LAN_ENDPOINT, liveLanEndpoint)
                putParcelableArrayListExtra(EXTRA_URIS, uris)
                if (!sharedText.isNullOrBlank()) {
                    putExtra(EXTRA_TEXT, sharedText)
                }
            }
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            context.startForegroundService(intent)
        }
    }
}
