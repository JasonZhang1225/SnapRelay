package dev.snaprelay

import android.bluetooth.BluetoothSocket
import android.content.Context
import android.os.SystemClock.elapsedRealtime as now
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection

object RelayTransport {
    private val deadlines = ScheduledThreadPoolExecutor(2).apply { removeOnCancelPolicy = true }
    private val hedgePool = Executors.newFixedThreadPool(4)
    private val pinnedCache = mutableMapOf<String, PinnedLan>()

    // Android's connection pool keys HTTPS entries by socket factory and verifier.
    @Synchronized private fun configurePinned(conn: HttpsURLConnection, pin: String) {
        val host = conn.url.host
        if (!pin.matches(Regex("[0-9a-fA-F]{64}"))) throw IOException("缺少有效的证书指纹")
        val cacheKey = "$host|$pin"
        val credentials = pinnedCache[cacheKey]?.takeIf { it.matches(host, pin) }
            ?: PinnedLan(host, pin).also { pinnedCache[cacheKey] = it }
        credentials.configure(conn)
    }

    data class Identity(val client: String, val seq: Long)

    // Called once per image, on the sender thread, before the first network attempt.
    @Synchronized fun nextIdentity(context: Context): Identity {
        val store = context.getSharedPreferences("identity", Context.MODE_PRIVATE)
        val client = store.getString("client", null) ?: UUID.randomUUID().toString()
        val seq = maxOf(System.currentTimeMillis(), store.getLong("seq", 0) + 1)
        check(store.edit().putString("client", client).putLong("seq", seq).commit()) { "无法保存截图序号" }
        return Identity(client, seq)
    }

    class Transfer(val trace: SnapTrace, val expires: Long) {
        @Volatile private var cancelled = false
        @Volatile var connection: HttpURLConnection? = null
        @Volatile var socket: BluetoothSocket? = null
        private val children = CopyOnWriteArrayList<Transfer>()

        fun child(): Transfer = Transfer(trace, expires).also { c ->
            children.add(c)
            if (cancelled) c.cancel()
        }

        fun detach(child: Transfer) { children.remove(child) }

        fun cancel() {
            cancelled = true
            connection?.let { conn -> deadlines.execute { runCatching { conn.disconnect() } } }
            socket?.let { sock -> deadlines.execute { runCatching { sock.close() } } }
            children.forEach { it.cancel() }
        }

        fun isCancelled() = cancelled

        fun budget(ms: Long): Int {
            val left = expires - now()
            if (cancelled || left <= 0) throw InterruptedIOException("已取消或过期")
            return minOf(ms, left).toInt()
        }
    }

    data class Reply(val code: Int, val link: String, val kbps: Long)
    private data class HedgeResult(
        val index: Int,
        val candidate: PathCandidate,
        val child: Transfer,
        val reply: Reply?,
        val error: Exception?
    )

    fun resetLan() { PathRouter.resetKey("lan") }

    private fun hedgeDelayMs(primary: PathCandidate, payloadBytes: Int, wallNow: Long, envKey: String): Long {
        val predicted = PathRouter.predictedMs(primary, payloadBytes, wallNow, envKey)
        return when (primary) {
            is PathCandidate.Lan -> (predicted * 1.35).toLong().coerceIn(220L, 1_500L)
            is PathCandidate.Bluetooth -> 1_500L
            is PathCandidate.Tailscale, is PathCandidate.Relay -> (predicted * 1.25).toLong().coerceIn(700L, 4_500L)
        }
    }

    fun upload(
        context: Context,
        destination: MacDevice?,
        transfer: Transfer,
        identity: Identity,
        bytes: ByteArray,
        attempt: Int
    ): Reply {
        val d = Devices.active.value
        require(d != null && destination != null && d.token == destination.token &&
            d.pin == destination.pin && d.ip == destination.ip && d.port == destination.port &&
            (d.id == destination.id || destination.id.startsWith("local-") && d.pin.isNotEmpty())) {
            "接收设备已更改，已取消旧截图"
        }
        val all = PathRouter.candidates(d)
        require(all.isNotEmpty()) { "未配置任何传输路径" }
        val envKey = NetworkEnv.detect(context).envKey
        val wallNow = System.currentTimeMillis()
        val ordered = PathRouter.order(all, Devices.pathMode.value, bytes.size, wallNow, envKey)
        if (Devices.hedging.value && ordered.size >= 2) {
            return uploadHedged(context, d, transfer, identity, bytes, attempt, ordered, all.size > 1, envKey)
        }
        return uploadSequential(context, d, transfer, identity, bytes, attempt, ordered, all.size > 1, envKey)
    }

    private fun executeCandidate(
        context: Context,
        d: MacDevice,
        tx: Transfer,
        identity: Identity,
        bytes: ByteArray,
        attempt: Int,
        candidate: PathCandidate,
        envKey: String
    ): Reply = when (candidate) {
        is PathCandidate.Lan ->
            requestDirect(d.token, candidate.base, candidate.pin, candidate.label, candidate.key, tx, identity, bytes, attempt, envKey)
        is PathCandidate.Tailscale ->
            requestDirect(d.token, candidate.base, candidate.pin, candidate.label, candidate.key, tx, identity, bytes, attempt, envKey)
        is PathCandidate.Relay ->
            requestRelay(d.token, candidate, tx, buildEnvelope(tx.trace.id, identity, bytes, d.token), bytes.size, attempt, envKey)
        is PathCandidate.Bluetooth ->
            requestBluetooth(context, d.token, candidate, tx, buildEnvelope(tx.trace.id, identity, bytes, d.token), bytes.size, attempt, envKey)
    }

    private fun isRetryable(code: Int) =
        code == 401 || code == 403 || code == 503 || code == 504 || code >= 500

    private fun uploadSequential(
        context: Context,
        d: MacDevice,
        transfer: Transfer,
        identity: Identity,
        bytes: ByteArray,
        attempt: Int,
        ordered: List<PathCandidate>,
        hasAlternatives: Boolean,
        envKey: String
    ): Reply {
        var lastError: Exception? = null
        for ((index, candidate) in ordered.withIndex()) {
            transfer.budget(1)
            val attemptStart = now()
            try {
                val reply = executeCandidate(context, d, transfer, identity, bytes, attempt, candidate, envKey)
                if (reply.code in 200..299 || reply.code == 409) return reply
                if (isRetryable(reply.code)) {
                    lastError = IOException("${candidate.label} HTTP ${reply.code}")
                    PathRouter.record(
                        PathObservation(envKey, candidate.key, System.currentTimeMillis(), bytes.size, maxOf(1L, now() - attemptStart), false, "HTTP ${reply.code}", ProbeSource.UPLOAD),
                        hasAlternatives
                    )
                    if (candidate is PathCandidate.Lan) Devices.refresh()
                    if (index < ordered.lastIndex) {
                        transfer.trace.mark("path_fallback", "from=${candidate.key} to=${ordered[index + 1].key} code=${reply.code} attempt=$attempt")
                        continue
                    }
                }
                return reply
            } catch (e: InterruptedIOException) {
                throw e
            } catch (e: Exception) {
                lastError = e
                PathRouter.record(
                    PathObservation(envKey, candidate.key, System.currentTimeMillis(), bytes.size, maxOf(1L, now() - attemptStart), false, e.javaClass.simpleName, ProbeSource.UPLOAD),
                    hasAlternatives
                )
                if (candidate is PathCandidate.Lan) Devices.refresh()
                if (index < ordered.lastIndex) {
                    transfer.trace.mark("path_fallback", "from=${candidate.key} to=${ordered[index + 1].key} err=${e.javaClass.simpleName} attempt=$attempt")
                    continue
                }
            }
        }
        throw lastError ?: IOException("无可用连接")
    }

    // Staggered hedging: start primary immediately; only launch at most 1 backup leg
    // if primary hasn't finished before hedgeDelayMs (or immediately on failure).
    private fun uploadHedged(
        context: Context,
        d: MacDevice,
        parent: Transfer,
        identity: Identity,
        bytes: ByteArray,
        attempt: Int,
        ordered: List<PathCandidate>,
        hasAlternatives: Boolean,
        envKey: String
    ): Reply {
        val queue = LinkedBlockingQueue<HedgeResult>()
        val winnerFound = AtomicBoolean(false)
        val active = mutableMapOf<Int, Transfer>()
        var nextIndex = 0
        var lastError: Exception? = null

        fun launchNext() {
            if (nextIndex >= ordered.size) return
            val idx = nextIndex++
            val candidate = ordered[idx]
            val child = parent.child()
            active[idx] = child
            hedgePool.execute {
                try {
                    val reply = executeCandidate(context, d, child, identity, bytes, attempt, candidate, envKey)
                    if (!winnerFound.get()) queue.offer(HedgeResult(idx, candidate, child, reply, null))
                } catch (e: Exception) {
                    if (!winnerFound.get()) queue.offer(HedgeResult(idx, candidate, child, null, e))
                }
            }
        }

        launchNext()
        val delayMs = hedgeDelayMs(ordered[0], bytes.size, System.currentTimeMillis(), envKey)
        val hedgeDeadline = now() + delayMs

        try {
            while (active.isNotEmpty() || nextIndex < ordered.size) {
                parent.budget(1)
                val waitMs = if (active.size < 2 && nextIndex < ordered.size && now() < hedgeDeadline) {
                    minOf(maxOf(1L, hedgeDeadline - now()), parent.budget(5_000L).toLong())
                } else {
                    parent.budget(5_000L).toLong()
                }
                val outcome = queue.poll(maxOf(1L, waitMs), TimeUnit.MILLISECONDS)
                if (outcome == null) {
                    if (active.size < 2 && nextIndex < ordered.size && now() >= hedgeDeadline) {
                        parent.trace.mark("hedge_start", "primary=${ordered[0].key} hedge=${ordered[nextIndex].key} delay_ms=$delayMs attempt=$attempt")
                        launchNext()
                    }
                    continue
                }
                active.remove(outcome.index)
                parent.detach(outcome.child)

                val reply = outcome.reply
                if (reply != null && (reply.code in 200..299 || reply.code == 409)) {
                    winnerFound.set(true)
                    val cancelledCount = active.size
                    active.values.forEach { it.cancel() }
                    active.values.forEach { parent.detach(it) }
                    active.clear()
                    parent.trace.mark("hedge_won", "winner=${outcome.candidate.key} code=${reply.code} cancelled=$cancelledCount attempt=$attempt")
                    return reply
                }

                // Non-winning completion (error or retryable HTTP status).
                val err = outcome.error ?: IOException("${outcome.candidate.label} HTTP ${reply?.code}")
                if (reply != null && !isRetryable(reply.code)) {
                    winnerFound.set(true)
                    active.values.forEach { it.cancel(); parent.detach(it) }
                    active.clear()
                    return reply
                }
                if (!winnerFound.get() && !parent.isCancelled()) {
                    val reason = if (reply != null) "HTTP ${reply.code}" else err.javaClass.simpleName
                    PathRouter.record(
                        PathObservation(envKey, outcome.candidate.key, System.currentTimeMillis(), bytes.size, 1L, false, reason, ProbeSource.UPLOAD),
                        hasAlternatives
                    )
                    if (outcome.candidate is PathCandidate.Lan) Devices.refresh()
                }
                lastError = err
                if (active.size < 2 && nextIndex < ordered.size) {
                    parent.trace.mark("path_fallback", "from=${outcome.candidate.key} to=${ordered[nextIndex].key} attempt=$attempt")
                    launchNext()
                }
            }
            throw lastError ?: IOException("无可用连接")
        } finally {
            active.values.forEach { it.cancel(); parent.detach(it) }
            active.clear()
        }
    }

    private fun buildEnvelope(id: String, identity: Identity, bytes: ByteArray, token: String): ByteArray {
        val header = JSONObject()
            .put("kind", "upload")
            .put("id", id)
            .put("client", identity.client)
            .put("seq", identity.seq)
            .put("ts", System.currentTimeMillis())
        return SecureEnvelope.seal(header, bytes, token)
    }

    // HttpURLConnection has no writeTimeout. A deadline disconnects the active
    // exchange, including a blocked write. A completed stage disarms its own timer.
    private fun <T> stage(conn: HttpURLConnection, timeout: Int, name: String, block: () -> T): T {
        val armed = AtomicBoolean(true)
        val timer = deadlines.schedule({
            if (armed.compareAndSet(true, false)) runCatching { conn.disconnect() }
        }, timeout.toLong(), TimeUnit.MILLISECONDS)
        try {
            return block()
        } finally {
            timer.cancel(false)
            if (!armed.getAndSet(false)) throw SocketTimeoutException("$name 超时")
        }
    }

    private fun requestDirect(
        token: String,
        base: String,
        pin: String,
        link: String,
        metricKey: String,
        tx: Transfer,
        identity: Identity,
        bytes: ByteArray,
        attempt: Int,
        envKey: String
    ): Reply {
        require(base.startsWith("https://")) { "直连通道仅允许 HTTPS，请重新配对" }
        val lan = metricKey == "lan"
        val start = now()
        val trace = tx.trace
        val size = bytes.size
        val info = "link=$link attempt=$attempt bytes=$size"
        trace.mark("upload_start", info)
        val conn = URL("$base/upload").openConnection() as HttpsURLConnection
        tx.connection = conn
        var drained = false
        var phase = "connect"
        try {
            configurePinned(conn, pin)
            val estSpeed = maxOf(4_000L, PathRouter.bytesPerSec(metricKey, System.currentTimeMillis(), envKey))
            val connectMs = if (lan) 1200L else minOf(12_000L, 7000L + 1500L * (attempt - 1))
            val budget = if (lan) (1800L + size / 1000L).coerceAtMost(7000L)
            else (8000L + 1600L * size / estSpeed).coerceIn(18_000L, 50_000L)
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.connectTimeout = tx.budget(connectMs)
            conn.readTimeout = tx.budget(budget)
            conn.setRequestProperty("Authorization", "Bearer $token")
            conn.setRequestProperty("Connection", "keep-alive")
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setFixedLengthStreamingMode(size)
            conn.setRequestProperty("X-Snap-Id", trace.id)
            conn.setRequestProperty("X-Snap-Client", identity.client)
            conn.setRequestProperty("X-Snap-Seq", identity.seq.toString())
            conn.setRequestProperty("X-Snap-Ts", System.currentTimeMillis().toString())
            conn.setRequestProperty("Content-Type", when (bytes[0]) {
                0x89.toByte() -> "image/png"
                0xff.toByte() -> "image/jpeg"
                else -> "image/webp"
            })
            stage(conn, tx.budget(connectMs), phase) { conn.connect() }
            val connected = now()
            trace.mark("connected", "$info connect_ms=${connected - start}")
            phase = "write"
            stage(conn, tx.budget(budget), phase) {
                conn.outputStream.use {
                    var offset = 0
                    while (offset < size) {
                        tx.budget(1)
                        val count = minOf(65536, size - offset)
                        it.write(bytes, offset, count)
                        offset += count
                    }
                }
            }
            val sent = now()
            trace.mark("body_sent", "$info send_ms=${sent - connected}")
            phase = "response"
            val code = stage(conn, tx.budget(budget), phase) {
                val status = conn.responseCode
                if (status < 100) throw IOException("无效 HTTP 响应")
                val input = if (status >= 400) conn.errorStream else conn.inputStream
                val body = readLimited(input, 65536)
                if (status == 200 && body.toString("UTF-8").trim() == "Skipped") 409 else status
            }
            drained = true
            val end = now()
            val elapsed = maxOf(1, end - start)
            val kbps = size * 8L / elapsed
            if (code in 200..299) {
                PathRouter.record(PathObservation(envKey, metricKey, System.currentTimeMillis(), size, elapsed, true, source = ProbeSource.UPLOAD))
            }
            trace.mark("upload_complete", "$info http=$code connect_ms=${connected - start} " +
                "send_ms=${sent - connected} response_ms=${end - sent} total_ms=$elapsed kbps=$kbps")
            return Reply(code, link, kbps)
        } catch (e: Exception) {
            trace.mark("upload_failed", "$info phase=$phase total_ms=${now() - start} error=${e.javaClass.simpleName}")
            throw e
        } finally {
            tx.connection = null
            if (!drained) conn.disconnect()
        }
    }

    private fun requestRelay(
        token: String,
        candidate: PathCandidate.Relay,
        tx: Transfer,
        envelope: ByteArray,
        rawSize: Int,
        attempt: Int,
        envKey: String
    ): Reply {
        val relay = candidate.endpoint.checked()
        val start = now()
        val trace = tx.trace
        val link = candidate.label
        val info = "link=$link attempt=$attempt bytes=$rawSize"
        trace.mark("upload_start", info)
        val room = SecureEnvelope.room(token)
        val reqId = UUID.randomUUID().toString().lowercase()
        val estSpeed = maxOf(8_000L, PathRouter.bytesPerSec(candidate.key, System.currentTimeMillis(), envKey))
        val budget = (8000L + 1600L * envelope.size / estSpeed).coerceIn(15_000L, 45_000L)
        val waitSec = ((budget / 1000L).coerceIn(10L, 45L)).toInt()
        val conn = URL("${relay.url}/v1/push?room=$room&req=$reqId&wait=$waitSec").openConnection() as HttpURLConnection
        tx.connection = conn
        var drained = false
        var phase = "connect"
        try {
            if (relay.pin.isNotEmpty() && conn is HttpsURLConnection) {
                configurePinned(conn, relay.pin)
            }
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.connectTimeout = tx.budget(5000L)
            conn.readTimeout = tx.budget(budget)
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.setFixedLengthStreamingMode(envelope.size)
            conn.setRequestProperty("Content-Type", "application/octet-stream")
            conn.setRequestProperty("X-Relay-Kind", "image")
            conn.setRequestProperty("Connection", "keep-alive")
            if (relay.auth.isNotEmpty()) conn.setRequestProperty("X-Relay-Auth", relay.auth)
            stage(conn, tx.budget(5000L), phase) { conn.connect() }
            val connected = now()
            phase = "write"
            stage(conn, tx.budget(budget), phase) {
                conn.outputStream.use {
                    var offset = 0
                    while (offset < envelope.size) {
                        tx.budget(1)
                        val count = minOf(65536, envelope.size - offset)
                        it.write(envelope, offset, count)
                        offset += count
                    }
                }
            }
            val sent = now()
            phase = "response"
            val (code, body) = stage(conn, tx.budget(budget), phase) {
                val status = conn.responseCode
                if (status < 100) throw IOException("无效中继响应")
                val input = if (status >= 400) conn.errorStream else conn.inputStream
                status to readLimited(input, 65536)
            }
            drained = true
            val resolvedCode = when (code) {
                200 -> {
                    val (header, _) = runCatching { SecureEnvelope.open(body.toByteArray(), token) }.getOrElse {
                        throw IOException("中继回执校验失败")
                    }
                    val macStatus = header.optInt("status", 500)
                    if (macStatus == 200 && header.optString("message") == "Skipped") 409 else macStatus
                }
                409 -> 409
                else -> code
            }
            val end = now()
            val elapsed = maxOf(1, end - start)
            val kbps = rawSize * 8L / elapsed
            if (resolvedCode in 200..299) {
                PathRouter.record(PathObservation(envKey, candidate.key, System.currentTimeMillis(), rawSize, elapsed, true, source = ProbeSource.UPLOAD))
            }
            trace.mark("upload_complete", "$info http=$resolvedCode connect_ms=${connected - start} " +
                "send_ms=${sent - connected} response_ms=${end - sent} total_ms=$elapsed kbps=$kbps")
            return Reply(resolvedCode, link, kbps)
        } catch (e: Exception) {
            trace.mark("upload_failed", "$info phase=$phase total_ms=${now() - start} error=${e.javaClass.simpleName}")
            throw e
        } finally {
            tx.connection = null
            if (!drained) conn.disconnect()
        }
    }

    private fun requestBluetooth(
        context: Context,
        token: String,
        candidate: PathCandidate.Bluetooth,
        tx: Transfer,
        envelope: ByteArray,
        rawSize: Int,
        attempt: Int,
        envKey: String
    ): Reply {
        val start = now()
        val trace = tx.trace
        val link = candidate.label
        val info = "link=$link attempt=$attempt bytes=$rawSize"
        trace.mark("upload_start", info)
        try {
            val timeout = tx.budget(30_000L)
            val ack = BluetoothTransport.exchange(context, candidate.address, envelope, timeout) {
                tx.socket = it
            }
            val (header, _) = runCatching { SecureEnvelope.open(ack, token) }.getOrElse {
                throw IOException("蓝牙回执校验失败")
            }
            val macStatus = header.optInt("status", 500)
            val resolvedCode = if (macStatus == 200 && header.optString("message") == "Skipped") 409 else macStatus
            val end = now()
            val elapsed = maxOf(1, end - start)
            val kbps = rawSize * 8L / elapsed
            if (resolvedCode in 200..299) {
                PathRouter.record(PathObservation(envKey, candidate.key, System.currentTimeMillis(), rawSize, elapsed, true, source = ProbeSource.UPLOAD))
            }
            trace.mark("upload_complete", "$info http=$resolvedCode total_ms=$elapsed kbps=$kbps")
            return Reply(resolvedCode, link, kbps)
        } catch (e: Exception) {
            trace.mark("upload_failed", "$info total_ms=${now() - start} error=${e.javaClass.simpleName}")
            throw e
        } finally {
            tx.socket = null
        }
    }

    private fun readLimited(input: java.io.InputStream?, limit: Int): ByteArrayOutputStream {
        val body = ByteArrayOutputStream()
        input?.use {
            val buf = ByteArray(2048)
            while (true) {
                val count = it.read(buf)
                if (count < 0) break
                if (body.size() + count > limit) throw IOException("响应过长")
                body.write(buf, 0, count)
            }
        }
        return body
    }
}
