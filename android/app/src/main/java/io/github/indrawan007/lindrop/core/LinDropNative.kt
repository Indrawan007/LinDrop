package io.github.indrawan007.lindrop.core

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentResolver
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

data class PairedPeer(
    val peerFp: String,
    val displayName: String,
    val lastKnownAddr: String,
    val hasCloudMailbox: Boolean,
)

data class OfflineSyncSummary(
    val downloadedCount: Int,
    val clipboardCount: Int,
    val newlyPairedNames: List<String>,
    val flushedOutbox: Int,
    val pendingOutbox: Int,
)

/**
 * Zero-Copy & Zero-Permission Bridge into `liblindrop_ffi.so` (Rust).
 */
object LinDropNative {

    init {
        runCatching { System.loadLibrary("lindrop_ffi") }
    }

    fun stateDir(context: Context): File =
        File(context.filesDir, "lindrop_state").apply { mkdirs() }

    private fun offlineInboxStagingDir(context: Context): File =
        File(context.filesDir, "offline_inbox_staging").apply { mkdirs() }

    @JvmStatic
    external fun nativeSendDetachedFdLan(
        detachedFd: Int,
        peerEndpoint: String,
        fileName: String,
        senderName: String,
        totalBytes: Long,
    ): Long

    @JvmStatic
    external fun nativeSmartSendDetachedFd(
        detachedFd: Int,
        stateDir: String,
        targetPeerId: String,
        liveLanEndpoint: String,
        fileName: String,
        senderName: String,
        totalBytes: Long,
    ): Int

    @JvmStatic
    external fun nativeSendClipboardLan(
        peerEndpoint: String,
        senderName: String,
        text: String,
    ): Int

    @JvmStatic
    external fun nativeSmartSendClipboard(
        stateDir: String,
        targetPeerId: String,
        liveLanEndpoint: String,
        senderName: String,
        text: String,
    ): Int

    @JvmStatic
    external fun nativeGeneratePermanentQr(
        stateDir: String,
        deviceName: String,
        localIpPort: String,
        mailboxUrl: String,
    ): String

    @JvmStatic
    external fun nativeAcceptPermanentQr(
        stateDir: String,
        deviceName: String,
        qrUri: String,
    ): String

    @JvmStatic
    external fun nativeListPairedPeersJson(stateDir: String): String

    @JvmStatic
    external fun nativeGetDefaultMailboxUrl(stateDir: String): String

    @JvmStatic
    external fun nativeSetDefaultMailboxUrl(stateDir: String, mailboxUrl: String): Int

    @JvmStatic
    external fun nativeSyncOffline(
        stateDir: String,
        inboxStagingDir: String,
        deviceName: String,
    ): String

    @JvmStatic
    external fun nativeRunReceiverServer(
        bindPort: Int,
        stagingDir: String,
        deviceName: String,
    ): Int

    @JvmStatic
    external fun nativeStopReceiverServer()

    fun listPairedPeers(context: Context): List<PairedPeer> {
        val raw = runCatching {
            nativeListPairedPeersJson(stateDir(context).absolutePath)
        }.getOrDefault("[]")
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    add(
                        PairedPeer(
                            peerFp = obj.optString("peer_fp"),
                            displayName = obj.optString("display_name", "Linux PC"),
                            lastKnownAddr = obj.optString("last_known_addr"),
                            hasCloudMailbox = obj.optBoolean("has_cloud_mailbox", false),
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun getDefaultMailboxUrl(context: Context): String =
        runCatching { nativeGetDefaultMailboxUrl(stateDir(context).absolutePath) }.getOrDefault("")

    fun setDefaultMailboxUrl(context: Context, url: String) {
        runCatching { nativeSetDefaultMailboxUrl(stateDir(context).absolutePath, url.trim()) }
    }

    fun generatePermanentQrUri(
        context: Context,
        localIpPort: String = "",
        mailboxUrl: String = "",
    ): String = runCatching {
        nativeGeneratePermanentQr(
            stateDir = stateDir(context).absolutePath,
            deviceName = Build.MODEL ?: "Android",
            localIpPort = localIpPort,
            mailboxUrl = mailboxUrl,
        )
    }.getOrDefault("")

    fun acceptPermanentQr(context: Context, qrUri: String): Result<String> {
        val raw = runCatching {
            nativeAcceptPermanentQr(
                stateDir = stateDir(context).absolutePath,
                deviceName = Build.MODEL ?: "Android",
                qrUri = qrUri.trim(),
            )
        }.getOrElse { return Result.failure(it) }

        return runCatching {
            val obj = JSONObject(raw)
            if (obj.optBoolean("ok", false)) {
                obj.optString("peer_name", "Perangkat")
            } else {
                throw IOException(obj.optString("error", "Kode QR tidak valid"))
            }
        }
    }

    /**
     * Triggered automatically on manual app open (`0%` background battery drain):
     * Pulls E2EE offline files from Cloudflare R2, verifies `BLAKE3`, exports them to
     * `Downloads/LinDrop` via `MediaStore`, deletes them from R2, and flushes local Outbox!
     */
    fun syncOfflineAndExportToDownloads(context: Context): OfflineSyncSummary {
        val staging = offlineInboxStagingDir(context)
        val raw = runCatching {
            nativeSyncOffline(
                stateDir = stateDir(context).absolutePath,
                inboxStagingDir = staging.absolutePath,
                deviceName = Build.MODEL ?: "Android",
            )
        }.getOrDefault("{}")

        return runCatching {
            val obj = JSONObject(raw)
            val filesArr = obj.optJSONArray("downloaded_files") ?: JSONArray()
            var exportedCount = 0
            for (i in 0 until filesArr.length()) {
                val stagedFile = File(filesArr.getString(i))
                if (stagedFile.exists() && stagedFile.isFile) {
                    runCatching {
                        val pendingUri = createPendingDownload(
                            resolver = context.contentResolver,
                            displayName = stagedFile.name,
                        )
                        context.contentResolver.openOutputStream(pendingUri)?.use { out ->
                            stagedFile.inputStream().use { inp ->
                                inp.copyTo(out, bufferSize = 256 * 1024)
                            }
                        }
                        finalizePendingDownload(context.contentResolver, pendingUri)
                        stagedFile.delete()
                        exportedCount += 1
                    }
                }
            }

            val clipArr = obj.optJSONArray("clipboards") ?: JSONArray()
            if (clipArr.length() > 0) {
                val latestClip = clipArr.getString(clipArr.length() - 1)
                runCatching {
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("LinDrop", latestClip))
                }
            }

            val pairedArr = obj.optJSONArray("newly_paired") ?: JSONArray()
            val pairedNames = buildList {
                for (i in 0 until pairedArr.length()) {
                    add(pairedArr.getString(i))
                }
            }

            OfflineSyncSummary(
                downloadedCount = exportedCount,
                clipboardCount = clipArr.length(),
                newlyPairedNames = pairedNames,
                flushedOutbox = obj.optInt("flushed_outbox", 0),
                pendingOutbox = obj.optInt("pending_outbox", 0),
            )
        }.getOrDefault(OfflineSyncSummary(0, 0, emptyList(), 0, 0))
    }

    /**
     * SmartSend from Android kernel `ParcelFileDescriptor`:
     * Returns `1` (LAN P2P), `2` (E2EE Cloud Mailbox when PC is OFF), or `3` (Local Outbox).
     */
    @Throws(IOException::class)
    fun smartSendContentUri(
        context: Context,
        targetPeerIdOrHost: String,
        liveLanEndpoint: String,
        contentUri: Uri,
    ): Int {
        val resolver = context.contentResolver
        val (displayName, queriedSize) = queryUriMetadata(resolver, contentUri)
        val pfd = resolver.openFileDescriptor(contentUri, "r")
            ?: throw IOException("Unable to open ParcelFileDescriptor for $contentUri")

        val totalBytes = when {
            pfd.statSize >= 0L -> pfd.statSize
            queriedSize >= 0L -> queriedSize
            else -> {
                pfd.close()
                throw IOException("Unknown stream length for $contentUri")
            }
        }

        val rawFd = pfd.detachFd()
        val mode = nativeSmartSendDetachedFd(
            detachedFd = rawFd,
            stateDir = stateDir(context).absolutePath,
            targetPeerId = targetPeerIdOrHost,
            liveLanEndpoint = liveLanEndpoint,
            fileName = displayName,
            senderName = Build.MODEL ?: "Android",
            totalBytes = totalBytes,
        )
        if (mode < 0) {
            throw IOException("SmartSend failed with native code $mode")
        }
        return mode
    }

    @Throws(IOException::class)
    fun smartSendClipboard(
        context: Context,
        targetPeerIdOrHost: String,
        liveLanEndpoint: String,
        text: String,
    ): Int {
        val rc = nativeSmartSendClipboard(
            stateDir = stateDir(context).absolutePath,
            targetPeerId = targetPeerIdOrHost,
            liveLanEndpoint = liveLanEndpoint,
            senderName = Build.MODEL ?: "Android",
            text = text,
        )
        if (rc < 0) {
            throw IOException("SmartSend clipboard failed with code $rc")
        }
        return rc
    }

    private fun queryUriMetadata(resolver: ContentResolver, uri: Uri): Pair<String, Long> {
        var name = uri.lastPathSegment?.substringAfterLast('/') ?: "shared_file.bin"
        var size = -1L
        resolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                    name = cursor.getString(nameIdx)
                }
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                    size = cursor.getLong(sizeIdx)
                }
            }
        }
        return name to size
    }

    @Throws(IOException::class)
    fun createPendingDownload(
        resolver: ContentResolver,
        displayName: String,
        mimeType: String = "application/octet-stream",
        subPath: String = "LinDrop",
    ): Uri {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, displayName)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
            put(
                MediaStore.MediaColumns.RELATIVE_PATH,
                "${Environment.DIRECTORY_DOWNLOADS}/$subPath"
            )
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }
        return resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("Failed to create MediaStore.Downloads entry for $displayName")
    }

    fun finalizePendingDownload(resolver: ContentResolver, pendingUri: Uri) {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.IS_PENDING, 0)
        }
        resolver.update(pendingUri, values, null, null)
    }
}
