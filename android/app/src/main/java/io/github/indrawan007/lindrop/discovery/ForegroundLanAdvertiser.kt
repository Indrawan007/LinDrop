package io.github.indrawan007.lindrop.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo

/**
 * Publishes `_lindrop._tcp.` on Android Wi-Fi ONLY while Receive Mode is actively enabled.
 * Automatically unregisters on stop so 0% battery is spent advertising when idle.
 */
class ForegroundLanAdvertiser(context: Context) {

    private val nsdManager =
        context.applicationContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private var activeListener: NsdManager.RegistrationListener? = null

    fun register(deviceName: String, port: Int = 53317) {
        if (activeListener != null) return

        val info = NsdServiceInfo().apply {
            serviceName = deviceName
            serviceType = ForegroundLanDiscovery.SERVICE_TYPE
            setPort(port)
            setAttribute("v", "1")
            setAttribute("plat", "android")
            setAttribute("name", deviceName)
        }

        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) = Unit
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) = Unit
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
        }
        activeListener = listener
        runCatching {
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        }
    }

    fun unregister() {
        activeListener?.let { listener ->
            runCatching { nsdManager.unregisterService(listener) }
        }
        activeListener = null
    }
}
