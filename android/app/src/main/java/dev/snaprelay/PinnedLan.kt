package dev.snaprelay

import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.*

/** The paired certificate, rather than a DHCP address, is the Mac's identity.
 * Both checks are local to this connection. Never change global TLS defaults.
 */
internal class PinnedLan(rawHost: String, rawPin: String) : X509TrustManager {
    companion object {
        // HttpsURLConnection only pools TLS connections with the same factory and verifier.
        // Share these between periodic probes and actual transfers (direct and pinned relays), never bearer tokens.
        private val sessions = object : LinkedHashMap<Triple<String, Int, String>, PinnedLan>(16, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Triple<String, Int, String>, PinnedLan>) =
                size > 16
        }

        @Synchronized
        fun configureShared(conn: HttpsURLConnection, pin: String) {
            val host = conn.url.host.trim().removePrefix("[").removeSuffix("]").lowercase()
            val port = conn.url.port.takeIf { it != -1 } ?: conn.url.defaultPort
            val cleanPin = pin.filterNot { it.isWhitespace() || it == ':' }.lowercase()
            if (!cleanPin.matches(Regex("[0-9a-f]{64}"))) throw java.io.IOException("缺少有效的证书指纹")
            val key = Triple(host, port, cleanPin)
            val session = sessions[key]?.takeIf { it.matches(host, cleanPin) }
                ?: PinnedLan(host, cleanPin).also { sessions[key] = it }
            session.configure(conn)
        }
    }

    private val host = rawHost.trim().removePrefix("[").removeSuffix("]").lowercase()
    private val pin = rawPin.filterNot { it.isWhitespace() || it == ':' }.lowercase()
    private val expected: ByteArray
    @Volatile private var verified: X509Certificate? = null
    private val sockets: SSLSocketFactory
    private val verifier: HostnameVerifier

    init {
        require(host.isNotEmpty()) { "缺少证书验证主机名" }
        require(pin.matches(Regex("[a-f0-9]{64}"))) { "缺少有效的 64 位 SHA-256 证书指纹" }
        expected = pin.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        sockets = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(this@PinnedLan), null)
        }.socketFactory
        verifier = HostnameVerifier { name, session ->
            val normalizedName = name.trim().removePrefix("[").removeSuffix("]").lowercase()
            normalizedName == host && runCatching {
                checkLeaf(session.peerCertificates.first() as X509Certificate)
            }.isSuccess
        }
    }

    fun matches(address: String, fingerprint: String): Boolean {
        val normAddr = address.trim().removePrefix("[").removeSuffix("]").lowercase()
        val normPin = fingerprint.filterNot { it.isWhitespace() || it == ':' }.lowercase()
        return host == normAddr && pin == normPin && runCatching { verified?.checkValidity() }.isSuccess
    }

    fun configure(conn: HttpsURLConnection) {
        conn.sslSocketFactory = sockets
        conn.hostnameVerifier = verifier
    }

    private fun checkLeaf(cert: X509Certificate) {
        cert.checkValidity()
        if (!MessageDigest.isEqual(expected, MessageDigest.getInstance("SHA-256").digest(cert.encoded)))
            throw CertificateException("Mac 证书指纹不匹配")
        verified = cert
    }

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        checkLeaf(chain.firstOrNull() ?: throw CertificateException("Mac 未提供证书"))
    }

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
        throw CertificateException("不接受客户端证书")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}
