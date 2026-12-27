package dev.snaprelay

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.InetAddress

data class NetworkSnapshot(
    val envKey: String,
    val label: String,
    val isWifi: Boolean,
    val isMetered: Boolean,
    val hasVpn: Boolean
) {
    val canBackgroundBandwidth: Boolean get() = isWifi && !isMetered
}

/**
 * Computes a privacy-preserving network environment key without location permissions or SSIDs.
 * Explicitly skips VPN/TUN interfaces (e.g., FlClash fake-ip 198.18.0.0/15) so proxy virtual IPs
 * never collide with or spoof the real underlying Wi-Fi / hotspot / cellular network.
 */
object NetworkEnv {
    private val mutableState = MutableStateFlow(NetworkSnapshot("unknown", "检测中", false, true, false))
    val state: StateFlow<NetworkSnapshot> = mutableState.asStateFlow()
    @Volatile var current: NetworkSnapshot = mutableState.value
        private set

    private fun publish(snapshot: NetworkSnapshot): NetworkSnapshot {
        current = snapshot
        mutableState.value = snapshot
        return snapshot
    }

    fun detect(context: Context): NetworkSnapshot {
        val cm = context.getSystemService(ConnectivityManager::class.java)
            ?: return publish(NetworkSnapshot("unknown", "未知网络", false, true, false))
        @Suppress("DEPRECATION")
        val networks = runCatching { cm.allNetworks }.getOrNull().orEmpty()
        var hasVpn = false
        var bestCaps: NetworkCapabilities? = null
        var bestLink: LinkProperties? = null
        var bestRank = -1

        for (net in networks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                hasVpn = true
                continue
            }
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val transportRank = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                else -> 0
            }
            val validatedBonus = if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) 10 else 0
            val rank = validatedBonus + transportRank
            if (rank > bestRank) {
                bestRank = rank
                bestCaps = caps
                bestLink = cm.getLinkProperties(net)
            }
        }

        val snapshot = if (bestCaps == null) {
            NetworkSnapshot("offline", "无IP网络", false, true, hasVpn)
        } else {
            val metered = !bestCaps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            val mTag = if (metered) "m" else "u"
            val vTag = if (hasVpn) "vpn" else "direct"
            when {
                bestCaps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> {
                    val net = subnetOrGateway(bestLink) ?: "eth"
                    NetworkSnapshot("eth:$net:$mTag:$vTag", "以太网 $net${vpnSuffix(hasVpn)}", false, metered, hasVpn)
                }
                bestCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    val net = subnetOrGateway(bestLink) ?: "unknown"
                    val kind = if (metered) "热点/计费 Wi-Fi" else "Wi-Fi"
                    NetworkSnapshot("wifi:$net:$mTag:$vTag", "$kind $net${vpnSuffix(hasVpn)}", true, metered, hasVpn)
                }
                bestCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    val kind = if (metered) "蜂窝流量" else "蜂窝(不计费)"
                    NetworkSnapshot("cell:$mTag:$vTag", "$kind${vpnSuffix(hasVpn)}", false, metered, hasVpn)
                }
                else -> NetworkSnapshot("other:$mTag:$vTag", "其他网络${vpnSuffix(hasVpn)}", false, metered, hasVpn)
            }
        }
        return publish(snapshot)
    }

    private fun vpnSuffix(hasVpn: Boolean) = if (hasVpn) " · VPN" else ""

    internal fun isRealPhysicalIpv4(addr: InetAddress): Boolean {
        if (addr !is Inet4Address || addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isAnyLocalAddress) {
            return false
        }
        val b = addr.address
        val b0 = b[0].toInt() and 0xff
        val b1 = b[1].toInt() and 0xff
        // Filter Clash/Mihomo fake-ip (198.18.0.0/15) and Tailscale/CGNAT overlay (100.64.0.0/10).
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return false
        if (b0 == 100 && b1 in 64..127) return false
        return true
    }

    private fun subnetOrGateway(lp: LinkProperties?): String? {
        if (lp == null) return null
        val gateway = lp.routes.firstOrNull { r ->
            r.isDefaultRoute && r.gateway != null && isRealPhysicalIpv4(r.gateway!!)
        }?.gateway as? Inet4Address
        val linkAddr = lp.linkAddresses.firstOrNull { la ->
            la.address != null && isRealPhysicalIpv4(la.address)
        }
        if (linkAddr != null) {
            val ip = linkAddr.address.address
            val prefix = linkAddr.prefixLength.coerceIn(8, 24)
            return maskIpv4(ip, prefix) + "/$prefix"
        }
        if (gateway != null) {
            return maskIpv4(gateway.address, 24) + "/24"
        }
        return null
    }

    internal fun maskIpv4(raw: ByteArray, prefix: Int): String {
        val bits = if (prefix <= 0) 0 else (-1 shl (32 - prefix))
        val value = ((raw[0].toInt() and 0xff) shl 24) or
            ((raw[1].toInt() and 0xff) shl 16) or
            ((raw[2].toInt() and 0xff) shl 8) or
            (raw[3].toInt() and 0xff)
        val masked = value and bits
        return "${(masked ushr 24) and 0xff}.${(masked ushr 16) and 0xff}.${(masked ushr 8) and 0xff}.${masked and 0xff}"
    }
}
