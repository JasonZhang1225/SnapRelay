package dev.snaprelay

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

enum class ProbeSize(val label: String, val bytes: Int) {
    KB300("300 KB", 300 * 1024),
    KB500("500 KB", 500 * 1024),
    KB1000("1000 KB", 1000 * 1024),
    KB3000("3000 KB", 3000 * 1024)
}

data class RelayEndpoint(
    val id: String = UUID.randomUUID().toString().lowercase(),
    val name: String = "",
    val url: String = "https://",
    val auth: String = "",
    val pin: String = "",
    val enabled: Boolean = true,
    val priority: Int = 0
) {
    override fun toString() = "RelayEndpoint(id=$id, name=$name)"

    private fun isLoopbackHost(raw: String): Boolean {
        val h = raw.trim().removePrefix("[").removeSuffix("]")
        return h == "127.0.0.1" || h == "::1"
    }

    internal fun checked(): RelayEndpoint {
        val cleanName = name.trim()
        val cleanUrl = url.trim().trimEnd('/')
        val cleanAuth = auth.trim()
        val cleanPin = pin.filterNot { it.isWhitespace() || it == ':' }.lowercase()
        require(cleanName.isNotEmpty() && cleanName.length <= 64 && cleanName.none { it.isISOControl() }) {
            "请填写有效的中继名称"
        }
        val parsed = runCatching { URL(cleanUrl) }.getOrNull()
        val scheme = parsed?.protocol?.lowercase().orEmpty()
        val host = parsed?.host.orEmpty()
        require(
            parsed != null && (scheme == "https" || scheme == "http") &&
                host.isNotBlank() && parsed.userInfo == null &&
                parsed.query == null && parsed.ref == null &&
                !parsed.path.contains("..") && !parsed.path.contains('\\') &&
                cleanUrl.none { it.isWhitespace() || it.isISOControl() }
        ) { "请输入有效的 HTTPS 中继地址" }
        if (scheme == "http") {
            require(isLoopbackHost(host)) {
                "公网中继仅允许 HTTPS；HTTP 仅限 127.0.0.1 / ::1 回环测试"
            }
        }
        if (cleanPin.isNotEmpty()) {
            require(scheme == "https" && cleanPin.matches(Regex("[a-f0-9]{64}"))) {
                "证书指纹需要 64 位 SHA-256 且使用 HTTPS"
            }
        }
        return copy(
            id = id.ifBlank { UUID.randomUUID().toString().lowercase() }.lowercase(),
            name = cleanName,
            url = cleanUrl,
            auth = cleanAuth,
            pin = cleanPin
        )
    }

    internal fun toJson(): JSONObject = JSONObject()
        .put("id", id).put("name", name).put("url", url)
        .put("auth", auth).put("pin", pin)
        .put("enabled", enabled).put("priority", priority)

    companion object {
        internal fun fromJson(o: JSONObject): RelayEndpoint? = runCatching {
            RelayEndpoint(
                id = o.optString("id").ifBlank { UUID.randomUUID().toString().lowercase() },
                name = o.optString("name"),
                url = o.optString("url"),
                auth = o.optString("auth"),
                pin = o.optString("pin"),
                enabled = o.optBoolean("enabled", true),
                priority = o.optInt("priority", 0)
            ).checked()
        }.getOrNull()
    }
}

data class MacDevice(
    val id: String = "", val name: String = "Mac",
    val ip: String = "", val port: String = "18766",
    val lan: String = "", val lanPort: String = "18766",
    val pin: String = "", val token: String = "", val code: String = "",
    val relays: List<RelayEndpoint> = emptyList(),
    val btAddress: String = "", val btEnabled: Boolean = false
) {
    override fun toString() = "MacDevice(id=$id)" // Do not expose credentials in diagnostics.

    internal fun checked(): MacDevice {
        val normalized = copy(
            name = name.trim().ifBlank { "Mac" }, ip = ip.trim(), lan = lan.trim(),
            pin = pin.filterNot { it.isWhitespace() || it == ':' }.lowercase(),
            token = token.trim(),
            btAddress = btAddress.trim().uppercase()
        )
        with(normalized) {
            require(name.length <= 128 && name.none { it.isISOControl() }) { "设备名称无效" }
            require(ip.isNotEmpty() || lan.isNotEmpty() || relays.any { it.enabled } || (btEnabled && btAddress.isNotEmpty())) {
                "至少填写一种连接方式"
            }
            if (ip.isNotEmpty()) {
                require(ipv4(ip) && ip.startsWith("100.") && ip.split('.')[1].toInt() in 64..127) {
                    "请填写 Tailscale IPv4（100.64.0.0/10）"
                }
                require(validPort(port)) { "Tailscale 端口无效" }
            }
            if (lan.isNotEmpty()) require(localIp(lan)) { "请填写局域网 IPv4 地址" }
            require(validPort(lanPort)) { "HTTPS 端口无效" }
            if (ip.isNotEmpty() || lan.isNotEmpty() || code.isNotEmpty() || pin.isNotEmpty()) {
                require(pin.matches(Regex("[a-f0-9]{64}"))) { "缺少 64 位 SHA-256 证书指纹，请重新配对以启用 HTTPS" }
            }
            if (btAddress.isNotEmpty()) {
                require(btAddress.matches(Regex("([0-9A-F]{2}:){5}[0-9A-F]{2}"))) { "蓝牙地址格式无效" }
            }
            require(token.isEmpty() != code.isEmpty() && (token + code).length <= 512 &&
                (token + code).all { it in '!'..'~' }) { "请检查配对凭证" }
        }
        return normalized
    }
}

private fun validPort(s: String) = s.length in 1..5 && s.all { it in '0'..'9' } && s.toInt() in 1..65535
private fun ipv4(s: String) = s.split('.').let { parts ->
    parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 && it.toInt().toString() == it }
}

internal fun localIp(s: String) = ipv4(s) && (s.startsWith("10.") || s.startsWith("192.168.") ||
    (s.startsWith("172.") && s.split('.')[1].toInt() in 16..31))

internal fun validId(s: String) = runCatching { UUID.fromString(s).toString() == s }.getOrDefault(false)

object Devices {
    private lateinit var prefs: SharedPreferences
    private lateinit var vault: CredentialVault
    private lateinit var discovery: LanDiscovery
    private val saved = MutableStateFlow<List<MacDevice>>(emptyList())
    private val selected = MutableStateFlow<MacDevice?>(null)
    private val mode = MutableStateFlow(PathMode.AUTO)
    private val hedge = MutableStateFlow(true)
    private val credError = MutableStateFlow<String?>(null)
    val paired = saved.asStateFlow()
    val active = selected.asStateFlow()
    val pathMode = mode.asStateFlow()
    val hedging = hedge.asStateFlow()
    val credentialError = credError.asStateFlow()
    val nearby get() = discovery.nearby
    val scanning get() = discovery.scanning

    fun init(context: Context) {
        val appContext = context.applicationContext
        PathRouter.init(appContext)
        NetworkEnv.detect(appContext)
        prefs = appContext.getSharedPreferences("relay", Context.MODE_PRIVATE)
        vault = CredentialVault.forContext(appContext)
        mode.value = PathMode.fromId(prefs.getString("pathMode", "auto"))
        hedge.value = prefs.getBoolean("hedging", true)

        val legacyPayload = prefs.getString("devices", null)?.let { stored ->
            JSONObject().put("activeId", prefs.getString("activeId", "")).put("devices", JSONArray(stored)).toString()
        } ?: migratedDevice(prefs)?.let { d ->
            val arr = JSONArray().put(encodeDevice(d))
            JSONObject().put("activeId", d.id).put("devices", arr).toString()
        }

        when (val loaded = vault.loadOrMigrate(legacyPayload)) {
            is VaultLoadResult.Ok -> {
                credError.value = if (loaded.cleanupFailed) {
                    "凭证已加密保存，但旧明文配置清理失败，将在下次启动时重试"
                } else {
                    null
                }
                applyPayload(loaded.payload)
                prefs.edit().putBoolean("hasPairedDevice", selected.value != null).commit()
            }
            is VaultLoadResult.Empty -> {
                credError.value = null
                prefs.edit().putBoolean("hasPairedDevice", false).commit()
            }
            is VaultLoadResult.KeyInvalidated -> {
                credError.value = loaded.reason
                saved.value = emptyList()
                selected.value = null
                prefs.edit().putBoolean("hasPairedDevice", false).commit()
            }
            is VaultLoadResult.MigrationFailed -> {
                credError.value = loaded.reason
                loaded.fallbackPlaintext?.let(::applyPayload)
                prefs.edit().putBoolean("hasPairedDevice", selected.value != null).commit()
            }
        }
        discovery = LanDiscovery(appContext, ::found)
        discovery.start()
    }

    private fun applyPayload(payload: String) {
        runCatching {
            val root = JSONObject(payload)
            val array = root.optJSONArray("devices") ?: JSONArray()
            val devices = List(array.length()) { decode(array.getJSONObject(it)) }
            saved.value = devices
            val activeId = root.optString("activeId", "")
            selected.value = devices.find { it.id == activeId } ?: devices.firstOrNull()
        }
    }

    private fun encodeDevice(d: MacDevice): JSONObject {
        val relays = JSONArray().apply { d.relays.forEach { put(it.toJson()) } }
        return JSONObject().put("id", d.id).put("name", d.name).put("ip", d.ip)
            .put("port", d.port).put("lan", d.lan).put("lanPort", d.lanPort)
            .put("pin", d.pin).put("token", d.token)
            .put("relays", relays).put("btAddress", d.btAddress).put("btEnabled", d.btEnabled)
    }

    fun setPathMode(next: PathMode) {
        prefs.edit().putString("pathMode", next.id).apply()
        mode.value = next
    }

    fun setHedging(enabled: Boolean) {
        prefs.edit().putBoolean("hedging", enabled).apply()
        hedge.value = enabled
    }

    internal fun migratedDevice(prefs: SharedPreferences): MacDevice? {
        if (prefs.getString("token", "").isNullOrBlank()) return null
        return decode(JSONObject(prefs.all)).copy(id = localId())
    }

    private fun localId() = "local-" + UUID.randomUUID()

    private fun decodeRelays(array: JSONArray?): List<RelayEndpoint> {
        if (array == null) return emptyList()
        return buildList {
            for (i in 0 until array.length()) {
                val obj = array.optJSONObject(i) ?: continue
                RelayEndpoint.fromJson(obj)?.let(::add)
            }
        }
    }

    private fun decode(o: JSONObject) = MacDevice(
        o.optString("id").lowercase(), o.optString("name", "Mac"), o.optString("ip"),
        o.optString("port", "18766"), o.optString("lan"), o.optString("lanPort", "18766"),
        o.optString("pin"), o.optString("token"), o.optString("code"),
        decodeRelays(o.optJSONArray("relays")),
        o.optString("btAddress"), o.optBoolean("btEnabled", false)
    )

    fun parse(text: String): MacDevice {
        // JSON parser errors can include the complete input, including the secret.
        val invalid = "无法识别 SnapRelay 配对码"
        require(text.length in 2..4096) { invalid }
        val o = runCatching { JSONObject(text) }.getOrNull() ?: error(invalid)
        val d = decode(o)
        when (o.optString("v", "1")) {
            "1" -> require((d.id.isEmpty() || validId(d.id)) && d.code.isEmpty()) { invalid }
            "2" -> require(validId(d.id) && d.code.isNotBlank()) { invalid }
            else -> error("请升级 SnapRelay 后重试")
        }
        return d.checked()
    }

    // Persist device credentials solely inside the Keystore-backed vault; keep only a non-secret flag in relay prefs.
    private fun save(devices: List<MacDevice>, current: MacDevice?) {
        val json = JSONArray()
        devices.forEach { d -> json.put(encodeDevice(d)) }
        val payload = JSONObject().put("activeId", current?.id.orEmpty()).put("devices", json).toString()
        if (vault.savePayload(payload, hasPaired = current != null)) {
            val cleaned = vault.clearLegacyPlaintext()
            credError.value = if (cleaned) null else "凭证已加密保存，但旧明文配置清理失败，请检查存储空间"
        } else {
            credError.value = "加密存储写入失败，请检查设备存储空间并重试"
            throw IOException("无法安全保存设备凭证")
        }
        saved.value = devices
        selected.value = current
    }

    fun select(id: String) {
        saved.value.find { it.id == id }?.let {
            save(saved.value, it)
            PathRouter.resetAll()
        }
    }

    fun updateDevice(next: MacDevice) {
        val checked = next.checked()
        val list = saved.value.map { if (it.id == checked.id) checked else it }
        save(list, if (selected.value?.id == checked.id) checked else selected.value)
    }

    fun remove(id: String) {
        val rest = saved.value.filterNot { it.id == id }
        save(rest, selected.value?.takeUnless { it.id == id } ?: rest.firstOrNull())
    }

    // Called only after the user explicitly confirms pairing or editing.
    suspend fun pair(device: MacDevice): MacDevice = withContext(Dispatchers.Main.immediate) {
        val checked = device.checked()
        val d = if (checked.code.isEmpty()) checked else withContext(Dispatchers.IO) { exchange(checked) }
        val matches = saved.value.filter {
            it.id == d.id || d.pin.isNotBlank() && it.pin == d.pin ||
                d.ip.isNotBlank() && d.ip == it.ip && d.port == it.port
        }
        require(matches.size <= 1) { "与多个已配对设备冲突，请先检查设备详情" }
        val old = matches.firstOrNull()
        val merged = d.copy(
            id = d.id.ifBlank { old?.id ?: localId() },
            relays = if (d.relays.isNotEmpty()) d.relays else old?.relays.orEmpty(),
            btAddress = d.btAddress.ifBlank { old?.btAddress.orEmpty() },
            btEnabled = if (d.btAddress.isNotBlank()) d.btEnabled else old?.btEnabled ?: false
        )
        save(saved.value - matches.toSet() + merged, merged)
        PathRouter.resetAll()
        merged
    }

    fun scan() = discovery.scan()
    fun refresh() = discovery.refresh()

    // Untrusted TXT records are suggestions only. Authenticate the HTTPS endpoint before
    // replacing a saved address or linking a migrated device to its permanent UUID.
    private suspend fun found(candidate: MacDevice) {
        val known = saved.value.filter {
            it.pin.isNotBlank() && (it.id == candidate.id || it.id.startsWith("local-"))
        }
        for (old in known) {
            val proposed = old.copy(lan = candidate.lan, lanPort = candidate.lanPort)
            val verified = withContext(Dispatchers.IO) {
                runCatching { health(proposed, true, sharedPool = false) == candidate.id }.getOrDefault(false)
            }
            if (!verified || old !in saved.value) continue
            if (saved.value.any { it != old && it.id == candidate.id }) return
            val next = proposed.copy(id = candidate.id, name = if (old.name == "Mac") candidate.name else old.name)
            PathRouter.resetKey("lan")
            if (next != old) save(saved.value.map { if (it == old) next else it },
                if (selected.value == old) next else selected.value)
            return
        }
    }

    suspend fun syncRelaysFromMac(device: MacDevice): Int = withContext(Dispatchers.IO) {
        val d = device.checked()
        val endpoints = buildList {
            if (d.lan.isNotBlank()) add(true to Triple(d.lan, "https://${d.lan}:${d.lanPort}", d.pin))
            if (d.ip.isNotBlank()) add(false to Triple(d.ip, "https://${d.ip}:${d.port}", d.pin))
        }
        require(endpoints.isNotEmpty()) { "需要先有已固定证书的局域网或 Tailscale 地址才能从 Mac 同步" }
        var lastError: Exception? = null
        for ((lan, target) in endpoints) {
            val (host, base, pin) = target
            val c = URL("$base/relays").openConnection() as HttpsURLConnection
            try {
                PinnedLan(host, pin).configure(c)
                c.instanceFollowRedirects = false
                c.useCaches = false
                c.connectTimeout = if (lan) 1500 else 6000
                c.readTimeout = if (lan) 2500 else 8000
                c.setRequestProperty("Authorization", "Bearer " + d.token)
                val code = c.responseCode
                check(code !in 300..399) { "拒绝重定向 (HTTP $code)" }
                check(code == 200) { "HTTP $code" }
                val body = c.inputStream.use {
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(2048)
                    while (true) {
                        val n = it.read(buf)
                        if (n < 0) break
                        check(out.size() + n <= 65536) { "响应过长" }
                        out.write(buf, 0, n)
                    }
                    out.toString("UTF-8")
                }
                val parsed = decodeRelays(JSONObject(body).optJSONArray("relays"))
                withContext(Dispatchers.Main.immediate) {
                    val current = saved.value.find { it.id == d.id } ?: return@withContext
                    updateDevice(current.copy(relays = parsed))
                    PathRouter.clearPrefix("relay:")
                }
                return@withContext parsed.size
            } catch (e: Exception) {
                lastError = e
            } finally {
                c.disconnect()
            }
        }
        throw lastError ?: IOException("同步失败")
    }

    private val benchCache = mutableMapOf<Int, ByteArray>()
    @Synchronized private fun benchPayload(size: Int): ByteArray =
        benchCache.getOrPut(size) { ByteArray(size).also { java.util.Random(42L).nextBytes(it) } }

    suspend fun test(device: MacDevice, lan: Boolean): String {
        val candidate = if (lan) PathCandidate.Lan("https://${device.lan}:${device.lanPort}", device.pin)
        else PathCandidate.Tailscale("https://${device.ip}:${device.port}", device.pin)
        return probe(null, device, candidate, 0)
    }

    suspend fun probe(
        context: Context?,
        device: MacDevice,
        candidate: PathCandidate,
        sizeBytes: Int = 0,
        source: ProbeSource = if (sizeBytes > 0) ProbeSource.MANUAL_BW else ProbeSource.MANUAL_RTT
    ): String =
        withContext(Dispatchers.IO) {
            val envKey = context?.let { NetworkEnv.detect(it).envKey } ?: NetworkEnv.current.envKey
            val hasAlternatives = PathRouter.candidates(device).size > 1
            val start = SystemClock.elapsedRealtime()
            val d = device.checked()
            try {
                val id = when (candidate) {
                    is PathCandidate.Lan -> {
                        require(d.lan.isNotBlank()) { "未配置" }
                        if (sizeBytes > 0) benchDirect(d, true, sizeBytes) else health(d, true)
                    }
                    is PathCandidate.Tailscale -> {
                        require(d.ip.isNotBlank()) { "未配置" }
                        if (sizeBytes > 0) benchDirect(d, false, sizeBytes) else health(d, false)
                    }
                    is PathCandidate.Relay -> healthRelay(d, candidate.endpoint, sizeBytes)
                    is PathCandidate.Bluetooth -> {
                        require(context != null) { "无法访问蓝牙" }
                        healthBluetooth(context, d, candidate.address, sizeBytes)
                    }
                }
                require(id.isBlank() || !validId(d.id) || id == d.id) { "设备 ID 不一致" }
                val elapsed = maxOf(1L, SystemClock.elapsedRealtime() - start)
                PathRouter.record(
                    PathObservation(envKey, candidate.key, System.currentTimeMillis(), sizeBytes, elapsed, true, source = source),
                    hasAlternatives = hasAlternatives
                )
                if (sizeBytes > 0) {
                    val mbps = sizeBytes * 8.0 / elapsed / 1000.0
                    String.format(java.util.Locale.US, "%d ms · %.1f Mbps", elapsed, mbps)
                } else "$elapsed ms"
            } catch (_: javax.net.ssl.SSLException) {
                PathRouter.record(
                    PathObservation(envKey, candidate.key, System.currentTimeMillis(), sizeBytes, maxOf(1L, SystemClock.elapsedRealtime() - start), false, "证书或 TLS 失败", source),
                    hasAlternatives = hasAlternatives
                )
                error("证书验证或 TLS 连接失败")
            } catch (_: java.net.SocketTimeoutException) {
                PathRouter.record(
                    PathObservation(envKey, candidate.key, System.currentTimeMillis(), sizeBytes, maxOf(1L, SystemClock.elapsedRealtime() - start), false, "连接超时", source),
                    hasAlternatives = hasAlternatives
                )
                error("连接超时")
            } catch (e: IllegalStateException) {
                PathRouter.record(
                    PathObservation(envKey, candidate.key, System.currentTimeMillis(), sizeBytes, maxOf(1L, SystemClock.elapsedRealtime() - start), false, e.message.orEmpty(), source),
                    hasAlternatives = hasAlternatives
                )
                throw e
            } catch (e: IOException) {
                PathRouter.record(
                    PathObservation(envKey, candidate.key, System.currentTimeMillis(), sizeBytes, maxOf(1L, SystemClock.elapsedRealtime() - start), false, e.message ?: "连接失败", source),
                    hasAlternatives = hasAlternatives
                )
                if (candidate is PathCandidate.Lan) refresh()
                error(e.message?.takeIf { it.length <= 32 } ?: "连接失败")
            }
        }

    private fun benchDirect(d: MacDevice, lan: Boolean, sizeBytes: Int): String {
        val payload = benchPayload(sizeBytes)
        val address = if (lan) "https://${d.lan}:${d.lanPort}" else "https://${d.ip}:${d.port}"
        val c = URL("$address/bench").openConnection() as HttpsURLConnection
        var drained = false
        try {
            PinnedLan.configureShared(c, d.pin)
            c.setRequestProperty("Connection", "keep-alive")
            c.requestMethod = "POST"
            c.doOutput = true
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.connectTimeout = if (lan) 2000 else 8000
            c.readTimeout = if (lan) 15_000 else 55_000
            c.setRequestProperty("Authorization", "Bearer " + d.token)
            c.setRequestProperty("Content-Type", "application/octet-stream")
            c.setFixedLengthStreamingMode(payload.size)
            c.outputStream.use {
                var offset = 0
                while (offset < payload.size) {
                    val count = minOf(65536, payload.size - offset)
                    it.write(payload, offset, count)
                    offset += count
                }
            }
            return when (val code = c.responseCode) {
                200 -> {
                    val expected = "Bench OK\n".toByteArray()
                    check(c.contentLength == expected.size) { "接收端响应异常" }
                    val bytes = ByteArray(expected.size)
                    c.inputStream.use { DataInputStream(it).readFully(bytes) }
                    check(bytes.contentEquals(expected)) { "接收端响应异常" }
                    drained = true
                    c.getHeaderField("X-Snap-Device").orEmpty()
                }
                in 300..399 -> error("拒绝重定向 (HTTP $code)")
                401, 403 -> error("认证失败，请重新配对")
                404 -> error("请先升级 Mac 端至最新 0.6.0")
                else -> error("接收端返回 HTTP $code")
            }
        } finally {
            if (!drained) c.disconnect()
        }
    }

    private fun health(d: MacDevice, lan: Boolean, sharedPool: Boolean = true): String {
        val address = if (lan) "https://${d.lan}:${d.lanPort}" else "https://${d.ip}:${d.port}"
        val c = URL("$address/health").openConnection() as HttpsURLConnection
        var drained = false
        try {
            if (sharedPool) {
                PinnedLan.configureShared(c, d.pin)
                c.setRequestProperty("Connection", "keep-alive")
            } else {
                // Untrusted discovery candidates never enter or evict the shared TLS pool (SR-26).
                PinnedLan(if (lan) d.lan else d.ip, d.pin).configure(c)
                c.setRequestProperty("Connection", "close")
            }
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.connectTimeout = if (lan) 1200 else 7000
            c.readTimeout = if (lan) 1800 else 10000
            c.setRequestProperty("Authorization", "Bearer " + d.token)
            return when (val code = c.responseCode) {
                200 -> {
                    // A captive portal may also answer HTTP 200. Match SnapRelay's bounded body.
                    val expected = "SnapRelay OK\n".toByteArray()
                    check(c.contentLength == expected.size) { "接收端响应异常" }
                    val bytes = ByteArray(expected.size)
                    c.inputStream.use { DataInputStream(it).readFully(bytes) }
                    check(bytes.contentEquals(expected)) { "接收端响应异常" }
                    drained = true
                    c.getHeaderField("X-Snap-Device").orEmpty()
                }
                in 300..399 -> error("拒绝重定向 (HTTP $code)")
                401, 403 -> error("认证失败，请重新配对")
                else -> error("接收端返回 HTTP $code")
            }
        } finally {
            if (!drained || !sharedPool) c.disconnect()
        }
    }

    private fun healthRelay(d: MacDevice, relayInput: RelayEndpoint, sizeBytes: Int): String {
        val relay = relayInput.checked()
        val isBench = sizeBytes > 0
        val room = SecureEnvelope.room(d.token)
        val reqId = UUID.randomUUID().toString().lowercase()
        val envelope = if (isBench) {
            SecureEnvelope.seal(JSONObject().put("kind", "bench"), benchPayload(sizeBytes), token = d.token)
        } else {
            SecureEnvelope.seal(JSONObject().put("kind", "health"), token = d.token)
        }
        val waitSec = when {
            !isBench -> 10
            sizeBytes >= 4_000_000 -> 50
            sizeBytes >= 900_000 -> 35
            else -> 20
        }
        val c = URL("${relay.url}/v1/push?room=$room&req=$reqId&wait=$waitSec").openConnection() as HttpURLConnection
        var drained = false
        try {
            if (relay.pin.isNotEmpty() && c is HttpsURLConnection) {
                PinnedLan.configureShared(c, relay.pin)
            }
            c.requestMethod = "POST"
            c.doOutput = true
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.connectTimeout = 6000
            c.readTimeout = (waitSec + 8) * 1000
            c.setRequestProperty("Content-Type", "application/octet-stream")
            c.setRequestProperty("Connection", "keep-alive")
            // Existing deployed relays accept up to 32 MiB on the image lane with no redeployment.
            c.setRequestProperty("X-Relay-Kind", if (isBench) "image" else "probe")
            if (relay.auth.isNotEmpty()) c.setRequestProperty("X-Relay-Auth", relay.auth)
            c.setFixedLengthStreamingMode(envelope.size)
            c.outputStream.use {
                var offset = 0
                while (offset < envelope.size) {
                    val count = minOf(65536, envelope.size - offset)
                    it.write(envelope, offset, count)
                    offset += count
                }
            }
            return when (val code = c.responseCode) {
                200 -> {
                    val ack = c.inputStream.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(2048)
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            check(out.size() + n <= 65536) { "中继响应过长" }
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    }
                    val (header, _) = runCatching { SecureEnvelope.open(ack, d.token) }.getOrElse {
                        error("端到端回执校验失败")
                    }
                    val expected = if (isBench) "Bench OK" else "SnapRelay OK"
                    check(header.optInt("status") == 200 && header.optString("message") == expected) {
                        "Mac 返回 ${header.optInt("status")}"
                    }
                    drained = true
                    header.optString("device")
                }
                in 300..399 -> error("拒绝中继重定向 (HTTP $code)")
                401, 403 -> error("中继认证失败")
                503 -> error("Mac 未连接此中继")
                504 -> error("Mac 响应超时")
                else -> error("中继返回 HTTP $code")
            }
        } finally {
            if (!drained) c.disconnect()
        }
    }

    private fun healthBluetooth(context: Context, d: MacDevice, address: String, sizeBytes: Int): String {
        val isBench = sizeBytes > 0
        val envelope = if (isBench) {
            SecureEnvelope.seal(JSONObject().put("kind", "bench"), benchPayload(sizeBytes), token = d.token)
        } else {
            SecureEnvelope.seal(JSONObject().put("kind", "health"), token = d.token)
        }
        val timeoutMs = when {
            !isBench -> 12_000
            sizeBytes >= 4_000_000 -> 90_000
            sizeBytes >= 900_000 -> 45_000
            else -> 25_000
        }
        val ack = BluetoothTransport.exchange(context, address, envelope, timeoutMs)
        val (header, _) = runCatching { SecureEnvelope.open(ack, d.token) }.getOrElse {
            error("蓝牙回执校验失败")
        }
        val expected = if (isBench) "Bench OK" else "SnapRelay OK"
        check(header.optInt("status") == 200 && header.optString("message") == expected) {
            "Mac 返回 ${header.optInt("status")}"
        }
        return header.optString("device")
    }

    private fun exchange(d: MacDevice): MacDevice {
        val targets = buildList {
            if (d.lan.isNotEmpty()) add(d.lan to d.lanPort)
            if (d.ip.isNotEmpty()) add(d.ip to d.port)
        }
        for ((host, port) in targets) {
            val c = URL("https://$host:$port/pair").openConnection() as HttpsURLConnection
            try {
                PinnedLan(host, d.pin).configure(c)
                c.connectTimeout = if (host == d.lan) 2000 else 8000
                c.readTimeout = if (host == d.lan) 3000 else 12000
                c.requestMethod = "POST"
                c.doOutput = true
                c.instanceFollowRedirects = false
                c.useCaches = false
                c.setRequestProperty("Authorization", "Bearer " + d.code)
                c.setFixedLengthStreamingMode(0)
                c.outputStream.close()
                val code = c.responseCode
                check(code !in 300..399) { "拒绝重定向 (HTTP $code)" }
                check(code == 200) { "配对码无效或已使用，请重新扫码" }
                check(c.contentLength in 1..65536) { "配对响应无效" }
                val body = ByteArray(c.contentLength)
                c.inputStream.use { DataInputStream(it).readFully(body) }
                val result = runCatching { JSONObject(String(body, Charsets.UTF_8)) }.getOrNull()
                check(result != null && result.optString("id") == d.id) { "设备身份不匹配" }
                val syncedRelays = decodeRelays(result.optJSONArray("relays"))
                return d.copy(code = "", token = result.optString("token"), relays = syncedRelays).checked()
            } catch (_: IOException) {
                // Fail over only to the signed-in user's explicitly confirmed, pinned TS endpoint.
            } finally {
                c.disconnect()
            }
        }
        error("无法安全连接 Mac，请检查网络和证书后重新扫码")
    }
}
