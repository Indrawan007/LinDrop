package io.github.indrawan007.lindrop.ui

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.indrawan007.lindrop.core.LinDropNative
import io.github.indrawan007.lindrop.core.PairedPeer
import io.github.indrawan007.lindrop.discovery.ForegroundLanDiscovery
import io.github.indrawan007.lindrop.service.TransferForegroundService
import io.github.indrawan007.lindrop.ui.theme.LinDropTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Instant Translucent Share Sheet Target (`ACTION_SEND` / `ACTION_SEND_MULTIPLE`).
 *
 * Shows permanently paired Linux PCs IMMEDIATELY (`< 150 ms`) even when the PC is powered OFF!
 * Tapping a paired PC sends directly over Wi-Fi if awake, or encrypts E2EE into the offline
 * mailbox so it arrives automatically next time the PC opens LinDrop.
 */
class ShareSheetActivity : ComponentActivity() {

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val sharedUris = extractSharedUris(intent)
        val sharedText = intent?.getStringExtra(Intent.EXTRA_TEXT)

        if (sharedUris.isEmpty() && sharedText.isNullOrBlank()) {
            finish()
            return
        }

        val lanDiscovery = ForegroundLanDiscovery(this)

        setContent {
            LinDropTheme {
                var pairedPeers by remember { mutableStateOf<List<PairedPeer>>(emptyList()) }
                val lanPeers by lanDiscovery.observePeers().collectAsStateWithLifecycle(
                    initialValue = emptyList()
                )

                LaunchedEffect(Unit) {
                    pairedPeers = withContext(Dispatchers.IO) {
                        LinDropNative.listPairedPeers(this@ShareSheetActivity)
                    }
                }

                ModalBottomSheet(onDismissRequest = { finish() }) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 8.dp)
                    ) {
                        Text(
                            text = if (sharedUris.isNotEmpty())
                                "Kirim ${sharedUris.size} berkas via LinDrop"
                            else
                                "Kirim Teks / Tautan via LinDrop",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Spacer(Modifier.height(12.dp))

                        // 1. Permanently paired devices (available 24/7 even when powered OFF!)
                        pairedPeers.forEach { paired ->
                            val liveMatch = lanPeers.firstOrNull {
                                it.serviceName.equals(paired.displayName, ignoreCase = true)
                            }
                            val liveEp = liveMatch?.let { "${it.hostAddress}:${it.port}" }.orEmpty()
                            val subtitle = when {
                                liveMatch != null -> "Online di Wi-Fi • Langsung P2P Cepat"
                                paired.hasCloudMailbox -> "Sedang Mati • Titip E2EE (Masuk saat dibuka)"
                                else -> "Sedang Mati • Antrean Otomatis"
                            }

                            ListItem(
                                headlineContent = { Text(paired.displayName) },
                                supportingContent = { Text(subtitle) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        TransferForegroundService.startTransfer(
                                            context = this@ShareSheetActivity,
                                            peerHost = paired.peerFp,
                                            uris = sharedUris,
                                            sharedText = sharedText,
                                            liveLanEndpoint = liveEp,
                                        )
                                        finish()
                                    }
                            )
                        }

                        // 2. Any unpaired nearby LAN devices
                        val unpairedLan = lanPeers.filter { lp ->
                            pairedPeers.none { pp ->
                                pp.displayName.equals(lp.serviceName, ignoreCase = true)
                            }
                        }
                        unpairedLan.forEach { peer ->
                            ListItem(
                                headlineContent = { Text(peer.serviceName) },
                                supportingContent = { Text("${peer.hostAddress}:${peer.port} (Wi-Fi)") },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        TransferForegroundService.startTransfer(
                                            context = this@ShareSheetActivity,
                                            peerHost = "${peer.hostAddress}:${peer.port}",
                                            uris = sharedUris,
                                            sharedText = sharedText,
                                            liveLanEndpoint = "${peer.hostAddress}:${peer.port}",
                                        )
                                        finish()
                                    }
                            )
                        }

                        if (pairedPeers.isEmpty() && unpairedLan.isEmpty()) {
                            Text(
                                text = "Mencari perangkat di Wi-Fi... (Buka aplikasi LinDrop & Scan QR sekali agar perangkat selalu muncul di sini walau sedang mati!)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(Modifier.height(24.dp))
                    }
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun extractSharedUris(intent: Intent?): ArrayList<Uri> {
        val result = ArrayList<Uri>()
        when (intent?.action) {
            Intent.ACTION_SEND -> {
                intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)?.let(result::add)
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.let(result::addAll)
            }
        }
        return result
    }
}
