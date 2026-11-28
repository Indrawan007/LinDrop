package io.github.indrawan007.lindrop.ui

import android.Manifest
import android.content.pm.PackageManager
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.indrawan007.lindrop.core.LinDropNative
import io.github.indrawan007.lindrop.core.PairedPeer
import io.github.indrawan007.lindrop.discovery.ForegroundLanDiscovery
import io.github.indrawan007.lindrop.discovery.LanPeer
import io.github.indrawan007.lindrop.service.ReceiveForegroundService
import io.github.indrawan007.lindrop.service.TransferForegroundService
import io.github.indrawan007.lindrop.ui.theme.LinDropTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val lanDiscovery = ForegroundLanDiscovery(this)

        setContent {
            LinDropTheme {
                val peers by lanDiscovery.observePeers().collectAsStateWithLifecycle(
                    initialValue = emptyList()
                )
                LinDropMainScreen(lanPeers = peers)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LinDropMainScreen(lanPeers: List<LanPeer>) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val tabs = listOf("Kirim", "Pasangkan QR", "Pengaturan")

    var pairedPeers by remember { mutableStateOf<List<PairedPeer>>(emptyList()) }
    var syncBanner by rememberSaveable {
        mutableStateOf("Memeriksa berkas masuk saat perangkat mati...")
    }

    fun triggerManualOpenSync() {
        scope.launch {
            val (peersNow, summary) = withContext(Dispatchers.IO) {
                val synced = LinDropNative.syncOfflineAndExportToDownloads(context)
                val updatedPeers = LinDropNative.listPairedPeers(context)
                updatedPeers to synced
            }
            pairedPeers = peersNow
            syncBanner = when {
                summary.downloadedCount > 0 || summary.clipboardCount > 0 || summary.flushedOutbox > 0 ->
                    "Sinkron selesai: ${summary.downloadedCount} berkas masuk ke Downloads/LinDrop, " +
                        "${summary.flushedOutbox} antrean terkirim!"
                summary.newlyPairedNames.isNotEmpty() ->
                    "Terhubung permanen dengan ${summary.newlyPairedNames.joinToString()}!"
                peersNow.isEmpty() ->
                    "Scan Kode QR Laptop sekali saja di tab 'Pasangkan QR' agar terhubung selamanya."
                else ->
                    "Siap kirim kapan saja — meskipun Laptop sedang mati!"
            }
        }
    }

    // Zero-Background-Drain (`manual_open_only`): syncs automatically on manual app open!
    LaunchedEffect(Unit) {
        pairedPeers = withContext(Dispatchers.IO) { LinDropNative.listPairedPeers(context) }
        triggerManualOpenSync()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("LinDrop") },
                actions = {
                    TextButton(onClick = { triggerManualOpenSync() }) {
                        Text("Sinkronkan")
                    }
                }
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
                .verticalScroll(rememberScrollState())
        ) {
            when (selectedTab) {
                0 -> SendTab(
                    pairedPeers = pairedPeers,
                    lanPeers = lanPeers,
                    syncBanner = syncBanner,
                    onGoToQrTab = { selectedTab = 1 },
                )
                1 -> PairQrTab(
                    onPairedSuccess = { peerName ->
                        syncBanner = "Berhasil terhubung selamanya dengan $peerName!"
                        scope.launch {
                            pairedPeers = withContext(Dispatchers.IO) {
                                LinDropNative.listPairedPeers(context)
                            }
                        }
                        selectedTab = 0
                    }
                )
                else -> SettingsTab(pairedPeers = pairedPeers)
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun SendTab(
    pairedPeers: List<PairedPeer>,
    lanPeers: List<LanPeer>,
    syncBanner: String,
    onGoToQrTab: () -> Unit,
) {
    val context = LocalContext.current
    var selectedUris by remember { mutableStateOf<List<Uri>>(emptyList()) }
    var receiveModeEnabled by rememberSaveable { mutableStateOf(false) }

    val picker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        selectedUris = uris
    }

    Spacer(Modifier.height(8.dp))
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp)) {
            Text(syncBanner, style = MaterialTheme.typography.bodySmall)
        }
    }

    Spacer(Modifier.height(12.dp))
    Button(
        onClick = { picker.launch(arrayOf("*/*")) },
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            if (selectedUris.isEmpty()) "Pilih Berkas yang Ingin Dikirim"
            else "${selectedUris.size} Berkas Siap Dikirim"
        )
    }

    Spacer(Modifier.height(16.dp))
    Text(
        text = "Perangkat Terhubung Selamanya (Bisa Kirim Saat Mati)",
        style = MaterialTheme.typography.titleSmall
    )
    Spacer(Modifier.height(8.dp))

    if (pairedPeers.isEmpty()) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp)) {
                Text(
                    "Belum ada perangkat terhubung permanen.",
                    style = MaterialTheme.typography.bodyMedium
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = onGoToQrTab) {
                    Text("Scan Kode QR Sekarang (1 Detik)")
                }
            }
        }
    } else {
        pairedPeers.forEach { paired ->
            val liveMatch = lanPeers.firstOrNull {
                it.serviceName.equals(paired.displayName, ignoreCase = true)
            }
            val liveEndpoint = liveMatch?.let { "${it.hostAddress}:${it.port}" }.orEmpty()
            val statusDesc = when {
                liveMatch != null -> "Online di Wi-Fi (${liveEndpoint}) • Langsung P2P Cepat"
                paired.hasCloudMailbox -> "Sedang Mati / Offline • Tetap Terkirim via Kotak Surat E2EE"
                else -> "Sedang Mati / Offline • Masuk Antrean Otomatis"
            }

            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
            ) {
                Column(Modifier.padding(14.dp)) {
                    Text(paired.displayName, style = MaterialTheme.typography.titleSmall)
                    Text(
                        statusDesc,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (selectedUris.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Button(
                            onClick = {
                                TransferForegroundService.startTransfer(
                                    context = context,
                                    peerHost = paired.peerFp,
                                    uris = ArrayList(selectedUris),
                                    liveLanEndpoint = liveEndpoint,
                                )
                            }
                        ) {
                            Text(
                                if (liveMatch != null) "Kirim Sekarang (Langsung)"
                                else "Kirim Sekarang (Masuk Saat Ia Nyala)"
                            )
                        }
                    }
                }
            }
        }
    }

    val unpairedLan = lanPeers.filter { lp ->
        pairedPeers.none { pp -> pp.displayName.equals(lp.serviceName, ignoreCase = true) }
    }
    if (unpairedLan.isNotEmpty()) {
        Spacer(Modifier.height(14.dp))
        Text("Perangkat Sekitar di Wi-Fi", style = MaterialTheme.typography.labelLarge)
        Spacer(Modifier.height(8.dp))
        unpairedLan.forEach { peer ->
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
            ) {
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
                                    uris = ArrayList(selectedUris),
                                    liveLanEndpoint = "${peer.hostAddress}:${peer.port}",
                                )
                            }
                        ) {
                            Text("Kirim via Wi-Fi")
                        }
                    }
                }
            }
        }
    }

    Spacer(Modifier.height(14.dp))
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Terima Langsung via Wi-Fi", style = MaterialTheme.typography.titleSmall)
                Text(
                    "Aktifkan bila ingin menerima P2P langsung di Wi-Fi lokal (0% baterai saat mati)",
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
}

@Composable
private fun PairQrTab(onPairedSuccess: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var cameraGranted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var scannerOpen by rememberSaveable { mutableStateOf(false) }
    var myQrUri by rememberSaveable { mutableStateOf("") }
    var manualUri by rememberSaveable { mutableStateOf("") }
    var statusText by rememberSaveable {
        mutableStateOf("Arahkan kamera ke Kode QR di aplikasi LinDrop Linux — cukup sekali selamanya!")
    }

    val camPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        cameraGranted = granted
        if (granted) scannerOpen = true
    }

    fun consumeQrUri(uri: String) {
        statusText = "Memverifikasi kunci kriptografi Ed25519 & E2EE..."
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                LinDropNative.acceptPermanentQr(context, uri)
            }
            res.fold(
                onSuccess = { name -> onPairedSuccess(name) },
                onFailure = { err -> statusText = "Gagal: ${err.message}" }
            )
        }
    }

    Spacer(Modifier.height(8.dp))
    Text(statusText, style = MaterialTheme.typography.bodySmall)
    Spacer(Modifier.height(12.dp))

    Button(
        onClick = {
            if (cameraGranted) {
                scannerOpen = !scannerOpen
            } else {
                camPermissionLauncher.launch(Manifest.permission.CAMERA)
            }
        },
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(if (scannerOpen) "Tutup Kamera Scanner" else "Buka Kamera & Scan Kode QR")
    }

    if (scannerOpen && cameraGranted) {
        Spacer(Modifier.height(10.dp))
        QrCameraScannerBox(
            onQrDetected = { detectedUri ->
                scannerOpen = false
                consumeQrUri(detectedUri)
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(260.dp)
        )
    }

    Spacer(Modifier.height(14.dp))
    OutlinedButton(
        onClick = {
            scope.launch {
                myQrUri = withContext(Dispatchers.IO) {
                    LinDropNative.generatePermanentQrUri(context)
                }
            }
        },
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("Tampilkan Kode QR HP Ini")
    }

    if (myQrUri.isNotBlank()) {
        Spacer(Modifier.height(10.dp))
        Column(
            modifier = Modifier.fillMaxWidth(),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            QrCodeCanvas(content = myQrUri)
        }
    }

    Spacer(Modifier.height(16.dp))
    OutlinedTextField(
        value = manualUri,
        onValueChange = { manualUri = it },
        label = { Text("Atau Tempel URI QR (lindrop://pair?v=2...)") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )
    if (manualUri.isNotBlank()) {
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = { consumeQrUri(manualUri) },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Hubungkan dari URI")
        }
    }
}

@Composable
private fun SettingsTab(pairedPeers: List<PairedPeer>) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var mailboxUrl by rememberSaveable {
        mutableStateOf(LinDropNative.getDefaultMailboxUrl(context))
    }
    var savedMsg by rememberSaveable { mutableStateOf("") }

    Spacer(Modifier.height(8.dp))
    Text(
        "Kotak Surat Cloud E2EE Gratis (Cloudflare R2)",
        style = MaterialTheme.typography.titleMedium
    )
    Spacer(Modifier.height(4.dp))
    Text(
        "Jika diatur di Laptop sebelum Scan QR, URL ini otomatis ikut tersalin ke HP tanpa perlu diketik manual!",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(Modifier.height(10.dp))
    OutlinedTextField(
        value = mailboxUrl,
        onValueChange = { mailboxUrl = it },
        label = { Text("https://lindrop-signaling.<akun>.workers.dev") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )
    Spacer(Modifier.height(8.dp))
    Button(
        onClick = {
            scope.launch {
                withContext(Dispatchers.IO) {
                    LinDropNative.setDefaultMailboxUrl(context, mailboxUrl)
                }
                savedMsg = "Tersimpan!"
            }
        }
    ) {
        Text("Simpan URL Cloud")
    }
    if (savedMsg.isNotEmpty()) {
        Spacer(Modifier.height(6.dp))
        Text(savedMsg, style = MaterialTheme.typography.bodySmall)
    }

    Spacer(Modifier.height(18.dp))
    Text(
        "Perangkat Terdaftar (${pairedPeers.size})",
        style = MaterialTheme.typography.titleSmall
    )
    Spacer(Modifier.height(6.dp))
    pairedPeers.forEach { p ->
        Text(
            "• ${p.displayName} (ID: ${p.peerFp.take(12)}… • E2EE Cloud=${p.hasCloudMailbox})",
            style = MaterialTheme.typography.bodySmall
        )
    }
}
