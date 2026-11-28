package io.github.indrawan007.lindrop.ui

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.indrawan007.lindrop.discovery.ForegroundLanDiscovery
import io.github.indrawan007.lindrop.discovery.LanPeer
import io.github.indrawan007.lindrop.service.ReceiveForegroundService
import io.github.indrawan007.lindrop.service.TransferForegroundService
import io.github.indrawan007.lindrop.ui.theme.LinDropTheme

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val lanDiscovery = ForegroundLanDiscovery(this)

        setContent {
            LinDropTheme {
                // collectAsStateWithLifecycle automatically stops mDNS & releases MulticastLock
                // the moment MainActivity moves to background (STOPPED)!
                val peers by lanDiscovery.observePeers().collectAsStateWithLifecycle(
                    initialValue = emptyList()
                )
                LinDropMainScreen(peers = peers)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LinDropMainScreen(peers: List<LanPeer>) {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val tabs = listOf("Send", "Devices", "History")

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("LinDrop") }
            )
        },
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { index, label ->
                    NavigationBarItem(
                        selected = selectedTab == index,
                        onClick = { selectedTab = index },
                        icon = {},
                        label = { Text(label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp)
        ) {
            when (selectedTab) {
                0 -> SendTab(peers = peers)
                1 -> DevicesTab(peers = peers)
                else -> HistoryTab()
            }
        }
    }
}

@Composable
private fun SendTab(peers: List<LanPeer>) {
    val context = LocalContext.current
    var selectedUris by remember { mutableStateOf<List<Uri>>(emptyList()) }
    var pinCode by rememberSaveable { mutableStateOf("") }
    var receiveModeEnabled by rememberSaveable { mutableStateOf(false) }

    val picker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        selectedUris = uris
    }

    Spacer(Modifier.height(8.dp))
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Receive from Linux",
                    style = MaterialTheme.typography.titleSmall
                )
                Text(
                    text = "Advertises mDNS & saves to Downloads/LinDrop (0 idle drain when off)",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Switch(
                checked = receiveModeEnabled,
                onCheckedChange = { enabled ->
                    receiveModeEnabled = enabled
                    ReceiveForegroundService.setReceiveEnabled(context, enabled)
                }
            )
        }
    }

    Spacer(Modifier.height(14.dp))
    Text(
        text = "Zero-Copy Linux ↔ Android Drop",
        style = MaterialTheme.typography.titleMedium
    )
    Text(
        text = "Streams directly from kernel FileDescriptor (0 MB cache copy).",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(Modifier.height(16.dp))

    Button(
        onClick = { picker.launch(arrayOf("*/*")) },
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            if (selectedUris.isEmpty()) "Select Files to Send"
            else "${selectedUris.size} File(s) Ready"
        )
    }

    Spacer(Modifier.height(16.dp))
    OutlinedTextField(
        value = pinCode,
        onValueChange = { if (it.length <= 6) pinCode = it.filter(Char::isDigit) },
        label = { Text("Remote 6-Digit Pairing PIN (P2P Internet)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )

    Spacer(Modifier.height(16.dp))
    Text("Nearby Linux Workstations (LAN)", style = MaterialTheme.typography.labelLarge)
    Spacer(Modifier.height(8.dp))

    if (peers.isEmpty()) {
        Text(
            text = "Scanning _lindrop._tcp.local. (foreground-only mDNS active)...",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    } else {
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(peers, key = { it.serviceName }) { peer ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp)) {
                        Text(peer.serviceName, style = MaterialTheme.typography.titleSmall)
                        Text(
                            "${peer.hostAddress}:${peer.port} • mTLS 1.3",
                            style = MaterialTheme.typography.bodySmall
                        )
                        if (selectedUris.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            OutlinedButton(
                                onClick = {
                                    TransferForegroundService.startTransfer(
                                        context = context,
                                        peerHost = "${peer.hostAddress}:${peer.port}",
                                        uris = ArrayList(selectedUris)
                                    )
                                }
                            ) {
                                Text("Send Now")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DevicesTab(peers: List<LanPeer>) {
    Spacer(Modifier.height(8.dp))
    Text("Trusted & Discovered Linux Hosts (${peers.size})", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    Text(
        "Peers verified by Ed25519 SPKI SHA-256 fingerprint survive Wi-Fi DHCP & randomized MAC changes.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun HistoryTab() {
    Spacer(Modifier.height(8.dp))
    Text("Recent Transfers", style = MaterialTheme.typography.titleMedium)
    Spacer(Modifier.height(8.dp))
    Text(
        "Incoming files are saved directly to Downloads/LinDrop via MediaStore (zero storage permissions).",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}
