package io.github.indrawan007.lindrop.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow

data class LanPeer(
    val serviceName: String,
    val hostAddress: String,
    val port: Int,
)

/**
 * Battery-disciplined mDNS browser (`_lindrop._tcp.`).
 *
 * Acquires `WifiManager.MulticastLock` ONLY while the returned Cold [Flow] is actively collected
 * by a visible foreground screen (`Lifecycle.State.STARTED`). As soon as the user leaves the
 * screen or locks the phone, `awaitClose` releases the multicast lock (`0%` background battery drain).
 */
class ForegroundLanDiscovery(context: Context) {

    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager

    fun observePeers(): Flow<List<LanPeer>> = callbackFlow {
        val peers = LinkedHashMap<String, LanPeer>()
        val multicastLock = wifiManager.createMulticastLock("lindrop:foreground-mdns").apply {
            setReferenceCounted(false)
            acquire()
        }

        val discoveryListener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit
            override fun onDiscoveryStopped(serviceType: String) = Unit
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                nsdManager.stopServiceDiscovery(this)
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                nsdManager.stopServiceDiscovery(this)
            }

            override fun onServiceFound(service: NsdServiceInfo) {
                @Suppress("DEPRECATION")
                nsdManager.resolveService(service, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        val host = resolved.host?.hostAddress ?: return
                        val peer = LanPeer(
                            serviceName = resolved.serviceName,
                            hostAddress = host,
                            port = resolved.port
                        )
                        synchronized(peers) {
                            peers[peer.serviceName] = peer
                            trySend(peers.values.toList())
                        }
                    }
                })
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                synchronized(peers) {
                    peers.remove(service.serviceName)
                    trySend(peers.values.toList())
                }
            }
        }

        trySend(emptyList())
        nsdManager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discoveryListener)

        awaitClose {
            runCatching { nsdManager.stopServiceDiscovery(discoveryListener) }
            if (multicastLock.isHeld) {
                multicastLock.release()
            }
        }
    }

    companion object {
        const val SERVICE_TYPE = "_lindrop._tcp."
    }
}
