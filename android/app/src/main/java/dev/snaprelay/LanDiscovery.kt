package dev.snaprelay

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Application-scoped so the foreground service can rediscover a Mac without an Activity. */
internal class LanDiscovery(
    private val context: Context,
    private val verify: suspend (MacDevice) -> Unit
) {
    private val handler = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val nsd = context.getSystemService(NsdManager::class.java)
    private val wifi = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
    private val results = MutableStateFlow<List<MacDevice>>(emptyList())
    private val searching = MutableStateFlow(false)
    val nearby = results.asStateFlow()
    val scanning = searching.asStateFlow()
    private var lastStart: Long? = null
    private var current: Session? = null
    private val startScan = Runnable { scan() }

    fun start() {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        runCatching {
            cm.registerNetworkCallback(wifi, object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    NetworkEnv.detect(context)
                    RelayTransport.resetLan()
                    handler.removeCallbacks(startScan)
                    handler.postDelayed(startScan, 600)
                }

                override fun onLost(network: Network) {
                    NetworkEnv.detect(context)
                    handler.removeCallbacks(startScan)
                    current?.finish()
                    results.value = emptyList()
                }
            }, handler)
        }
    }

    // A failed upload can also mean only the Mac has changed addresses. Never wait for mDNS.
    fun refresh() {
        handler.post {
            if (lastStart?.let { SystemClock.elapsedRealtime() - it >= 60_000 } != false) scan()
        }
    }

    fun scan() {
        if (current != null) return
        lastStart = SystemClock.elapsedRealtime()
        results.value = emptyList()
        searching.value = true
        val session = Session()
        current = session
        session.begin()
    }

    // A new listener per scan makes late callbacks from a stopped scan harmless.
    @Suppress("DEPRECATION")
    private inner class Session : NsdManager.DiscoveryListener {
        private var lock: WifiManager.MulticastLock? = null
        private val timeout = Runnable { finish() }
        private val queued = ArrayDeque<NsdServiceInfo>()
        private var resolving = false
        private val seen = mutableSetOf<String>()

        fun begin() {
            handler.postDelayed(timeout, 12_000)
            runCatching {
                lock = context.getSystemService(WifiManager::class.java)
                    .createMulticastLock("SnapRelay:discovery").apply { acquire() }
            }
            runCatching {
                // Scope only service discovery to Wi-Fi. HTTPS and TS use the normal VPN routes.
                val type = "_snaprelay._tcp"
                if (Build.VERSION.SDK_INT >= 33)
                    nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, wifi, context.mainExecutor, this)
                else nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, this)
            }.onFailure { finish() }
        }

        fun finish() {
            if (current !== this) return
            current = null
            handler.removeCallbacks(timeout)
            runCatching { nsd.stopServiceDiscovery(this) }
            runCatching { lock?.release() }
            searching.value = false
        }

        override fun onStartDiscoveryFailed(type: String, error: Int) { handler.post { finish() } }
        override fun onStopDiscoveryFailed(type: String, error: Int) { handler.post { finish() } }
        override fun onDiscoveryStarted(type: String) = Unit
        override fun onDiscoveryStopped(type: String) { handler.post { finish() } }
        override fun onServiceLost(info: NsdServiceInfo) = Unit
        override fun onServiceFound(info: NsdServiceInfo) {
            handler.post {
                if (current === this && seen.size < 24 && seen.add(info.serviceName)) {
                    queued.addLast(info)
                    next()
                }
            }
        }

        // API 30–32 only allow one outstanding resolve call.
        private fun next() {
            if (current !== this || resolving || queued.isEmpty()) return
            resolving = true
            val service = queued.removeFirst()
            runCatching {
                nsd.resolveService(service, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, error: Int) = resolved(null)
                    override fun onServiceResolved(info: NsdServiceInfo) = resolved(info)
                })
            }.onFailure { resolved(null) }
        }

        private fun resolved(info: NsdServiceInfo?) {
            handler.post {
                if (current !== this) return@post
                resolving = false
                if (info != null) accept(info)
                next()
            }
        }

        private fun accept(info: NsdServiceInfo) {
            fun txt(key: String) = info.attributes[key]?.toString(Charsets.UTF_8).orEmpty()
            val id = txt("id").lowercase()
            val name = txt("name").trim()
            if (!validId(id) || txt("v") != "2" || info.port !in 1..65535 ||
                name.length !in 1..128 || name.any { it.isISOControl() }) return
            val addresses = if (Build.VERSION.SDK_INT >= 34) info.hostAddresses else listOfNotNull(info.host)
            val address = addresses.mapNotNull { it.hostAddress }.firstOrNull(::localIp) ?: return
            val candidate = MacDevice(id, name, lan = address, lanPort = info.port.toString())
            results.value = results.value.filterNot { it.id == id } + candidate
            scope.launch { verify(candidate) }
        }
    }
}
