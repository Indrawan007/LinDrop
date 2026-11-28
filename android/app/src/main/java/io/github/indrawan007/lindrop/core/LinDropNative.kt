package io.github.indrawan007.lindrop.core

import android.content.ContentResolver
import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import java.io.IOException

/**
 * Zero-Copy & Zero-Permission Storage Bridge into `liblindrop_ffi.so` (Rust).
 *
 * 1. Outgoing Share URIs (`content://...`):
 *    Uses `ParcelFileDescriptor.detachFd()` so Rust streams bytes straight from the Android/Linux
 *    kernel over mTLS 1.3 to `lindropd` without copying multi-GB 4K videos to `/cache`.
 *
 * 2. Incoming Downloads (`Downloads/LinDrop`):
 *    Uses Android 10+ `MediaStore.Downloads` with `IS_PENDING = 1` during streaming and flips
 *    `IS_PENDING = 0` only after BLAKE3 integrity passes — requires **0 storage permissions**.
 */
object LinDropNative {

    init {
        runCatching { System.loadLibrary("lindrop_ffi") }
    }

    @JvmStatic
    external fun nativeSendDetachedFdLan(
        detachedFd: Int,
        peerEndpoint: String,
        fileName: String,
        senderName: String,
        totalBytes: Long,
    ): Long

    @JvmStatic
    external fun nativeSendClipboardLan(
        peerEndpoint: String,
        senderName: String,
        text: String,
    ): Int

    @JvmStatic
    external fun nativeRunReceiverServer(
        bindPort: Int,
        stagingDir: String,
        deviceName: String,
    ): Int

    @JvmStatic
    external fun nativeStopReceiverServer()

    /**
     * Queries `OpenableColumns.DISPLAY_NAME` & `SIZE` metadata without reading file content,
     * then detaches the raw kernel FD straight into Rust's mTLS 1.3 Range Streamer.
     */
    @Throws(IOException::class)
    fun streamContentUriZeroCopy(
        resolver: ContentResolver,
        peerEndpoint: String,
        contentUri: Uri,
    ): Long {
        val (displayName, queriedSize) = queryUriMetadata(resolver, contentUri)
        val pfd = resolver.openFileDescriptor(contentUri, "r")
            ?: throw IOException("Unable to open ParcelFileDescriptor for $contentUri")

        val totalBytes = when {
            pfd.statSize >= 0L -> pfd.statSize
            queriedSize >= 0L -> queriedSize
            else -> throw IOException("Unknown stream length for $contentUri")
        }

        // Detach transfers sole FD ownership to Rust (`StdFile::from_raw_fd`).
        val rawFd = pfd.detachFd()
        val result = nativeSendDetachedFdLan(
            detachedFd = rawFd,
            peerEndpoint = peerEndpoint,
            fileName = displayName,
            senderName = Build.MODEL ?: "Android",
            totalBytes = totalBytes,
        )
        if (result < 0L) {
            throw IOException("Zero-copy mTLS stream failed with native code $result")
        }
        return result
    }

    @Throws(IOException::class)
    fun sendClipboardLan(peerEndpoint: String, text: String) {
        val rc = nativeSendClipboardLan(
            peerEndpoint = peerEndpoint,
            senderName = Build.MODEL ?: "Android",
            text = text,
        )
        if (rc != 0) {
            throw IOException("Clipboard mTLS send failed with native code $rc")
        }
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

    /**
     * Creates a pending entry in `Downloads/LinDrop/<displayName>` with zero storage permissions.
     */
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

    /**
     * Atomically publishes the completed download once BLAKE3 verification succeeds.
     */
    fun finalizePendingDownload(resolver: ContentResolver, pendingUri: Uri) {
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.IS_PENDING, 0)
        }
        resolver.update(pendingUri, values, null, null)
    }
}
