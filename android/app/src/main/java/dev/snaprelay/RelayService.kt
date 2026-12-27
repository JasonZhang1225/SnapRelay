package dev.snaprelay

import android.app.*
import android.content.*
import android.net.Uri
import android.os.*
import android.service.quicksettings.TileService
import android.text.format.DateFormat
import java.io.*
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import java.net.SocketTimeoutException
import java.util.concurrent.Executors

class RelayService : Service() {
    private val prefs by lazy { getSharedPreferences("relay", MODE_PRIVATE) }
    private val main = Handler(Looper.getMainLooper())
    private val sender = Executors.newSingleThreadExecutor()
    private val prober = Executors.newFixedThreadPool(3)
    private val probeIntervalMs = 30_000L
    private val bgBwIntervalMs = 120_000L
    private var lastBgBwAtMs = 0L
    private var bgBwCursor = 0
    private val periodicProbe = object : Runnable {
        override fun run() {
            if (!listening) return
            if (current == null) {
                val active = Devices.active.value
                if (active != null) {
                    val env = NetworkEnv.detect(applicationContext)
                    val wallNow = System.currentTimeMillis()
                    val candidates = PathRouter.candidates(active).filterNot { it is PathCandidate.Bluetooth }
                    var bwTarget: PathCandidate? = null
                    if (candidates.isNotEmpty() && env.canBackgroundBandwidth && wallNow - lastBgBwAtMs >= bgBwIntervalMs) {
                        for (offset in candidates.indices) {
                            val idx = (bgBwCursor + offset) % candidates.size
                            val c = candidates[idx]
                            if (PathRouter.needsBackgroundBandwidth(c, wallNow, env.envKey)) {
                                bwTarget = c
                                bgBwCursor = (idx + 1) % candidates.size
                                lastBgBwAtMs = wallNow
                                break
                            }
                        }
                    }
                    candidates.forEach { candidate ->
                        val size = if (candidate == bwTarget) 300 * 1024 else 0
                        val src = if (candidate == bwTarget) ProbeSource.BACKGROUND_BW else ProbeSource.BACKGROUND_RTT
                        prober.execute {
                            runCatching {
                                kotlinx.coroutines.runBlocking {
                                    Devices.probe(applicationContext, active, candidate, size, src)
                                }
                            }
                        }
                    }
                }
            }
            main.postDelayed(this, probeIntervalMs)
        }
    }
    private val source: ScreenshotSource by lazy {
        if (prefs.getBoolean("rootSource",false)) RootScreenshotSource(this)
        else MediaStoreScreenshotSource(this)
    }
    private var listening = false

    private class Shot(val image: Screenshot) {
        val destination = Devices.active.value
        val expires = SystemClock.elapsedRealtime() + image.lifetimeMs
        val transfer = RelayTransport.Transfer(image.trace, expires)
        var identity: RelayTransport.Identity? = null
        var payload: ByteArray? = null
    }
    @Volatile private var current: Shot? = null

    override fun onBind(intent: Intent?) = null

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("relay", "截图同步", NotificationManager.IMPORTANCE_LOW))
    }

    private fun foreground(message: String) {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, RelayService::class.java).setAction("STOP"), flags)
        startForeground(1, Notification.Builder(this, "relay")
            .setContentTitle("SnapRelay").setContentText(message).setSmallIcon(R.drawable.ic_relay)
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "停止", stop).build()).build())
    }

    private fun running(value: Boolean) {
        listening = value
        prefs.edit().putBoolean("running", value).apply()
        TileService.requestListeningState(this, ComponentName(this, RelayTile::class.java))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            when (intent?.action) {
                "STOP" -> {
                    prefs.edit().putBoolean("listenWanted",false).apply()
                    stopSelf()
                }
                "SEND" -> {
                    if (!listening) foreground("正在发送所选图片")
                    enqueue(Screenshot(requireNotNull(intent.data), SnapTrace().apply { mark("manual_selected") }))
                }
                else -> if (!listening) {
                    foreground("正在监听新截图")
                    prefs.edit().putString("sourceStatus","MediaStore").apply()
                    source.start(::enqueue, ::result)
                    prefs.edit().putBoolean("listenWanted",true).apply()
                    running(true)
                    main.removeCallbacks(periodicProbe)
                    main.postDelayed(periodicProbe, 2_000L)
                }
            }
        } catch (e: Exception) {
            result("启动失败 · ${e.message}")
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun cancel() {
        val old = current ?: return
        current = null
        main.removeCallbacksAndMessages(old)
        old.transfer.cancel()
    }

    private fun enqueue(image: Screenshot) {
        cancel()
        val shot = Shot(image)
        current = shot
        main.postDelayed({ finish(shot, "发送超时，已丢弃") }, shot, image.lifetimeMs)
        attempt(shot, 0)
    }

    private fun attempt(shot: Shot, n: Int) {
        if (shot !== current) return
        sender.execute {
            if (shot !== current) return@execute
            try {
                val start = SystemClock.elapsedRealtime()
                val trace = shot.image.trace
                val bytes = shot.payload ?: run {
                    val raw = shot.image.bytes ?: readImage(shot.image.uri)
                    if (shot !== current) return@execute
                    trace.mark("image_readable", "bytes=${raw.size} attempt=${n + 1}")
                    val data = if (prefs.getBoolean("compress", false)) compact(raw, trace) else raw
                    shot.payload = data
                    data
                }
                if (shot !== current) return@execute
                val identity = shot.identity ?: RelayTransport.nextIdentity(this).also { shot.identity = it }
                val reply = RelayTransport.upload(this, shot.destination, shot.transfer, identity, bytes, n + 1)
                val elapsed = SystemClock.elapsedRealtime() - start
                val code = reply.code
                if (code == 408 || code == 429 || code >= 500) throw IOException("HTTP $code")
                val message = when (code) {
                    in 200..299 -> "发送成功 · ${reply.link} · ${bytes.size / 1024} KB · $elapsed ms · ${reply.kbps} kbps"
                    in 300..399 -> "发送失败 · 已拒绝重定向 (HTTP $code)"
                    401, 403 -> "发送失败 · 请检查 Token"
                    409 -> "旧截图已跳过"
                    else -> "发送失败 · HTTP $code"
                }
                main.post { finish(shot, message) }
            } catch (e: IOException) {
                main.post {
                    if (shot !== current) return@post
                    val base = when {
                        shot.payload == null -> 200L // A provider can publish ahead of its final write.
                        e is SocketTimeoutException -> 350L
                        e.message == "HTTP 429" -> 2000L
                        else -> 650L
                    }
                    val delay = minOf(8000L, base shl minOf(n, 5))
                    result("等待重试 · ${e.message}")
                    if (SystemClock.elapsedRealtime() + delay < shot.expires) {
                        shot.image.trace.mark("retry", "delay_ms=$delay next_attempt=${n + 2}")
                        main.postDelayed({ attempt(shot, n + 1) }, shot, delay)
                    }
                }
            } catch (e: Exception) {
                main.post { finish(shot, "发送失败 · ${e.message}") }
            }
        }
    }

    private fun readImage(uri: Uri): ByteArray {
        val limit = 32 * 1024 * 1024
        val stream = contentResolver.openInputStream(uri) ?: throw IOException("图片尚未就绪")
        val bytes = stream.use {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = it.read(buffer)
                if (count < 0) break
                require(out.size() + count <= limit) { "图片超过 32 MB" }
                out.write(buffer, 0, count)
            }
            out.toByteArray()
        }
        val n = bytes.size
        if (n < 12) throw IOException("图片写入中")
        val complete = when {
            bytes[0] == 0x89.toByte() -> String(bytes, n - 8, 4, Charsets.US_ASCII) == "IEND"
            bytes[0] == 0xff.toByte() -> bytes[n - 2] == 0xff.toByte() && bytes[n - 1] == 0xd9.toByte()
            String(bytes, 8, 4, Charsets.US_ASCII) == "WEBP" ->
                Integer.reverseBytes(java.nio.ByteBuffer.wrap(bytes).getInt(4)) == n - 8
            else -> throw IllegalArgumentException("仅支持 PNG、JPEG、WebP")
        }
        if (!complete) throw IOException("图片尚未写完")
        return bytes
    }

    // Explicit opt-in. Preserve pixel dimensions and avoid recompressing on retries.
    private fun compact(raw: ByteArray, trace: SnapTrace): ByteArray {
        if (raw.size < 96 * 1024) return raw
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(raw, 0, raw.size, bounds)
        val pixels = bounds.outWidth.toLong() * bounds.outHeight
        if (pixels !in 1L..12_000_000L) return raw
        val start = SystemClock.elapsedRealtime()
        val bitmap = BitmapFactory.decodeByteArray(raw, 0, raw.size) ?: return raw
        try {
            val out = ByteArrayOutputStream()
            val data = if (!bitmap.hasAlpha() && bitmap.compress(Bitmap.CompressFormat.WEBP_LOSSY, 92, out)
                && out.size() * 10L <= raw.size * 9L) out.toByteArray() else raw
            trace.mark("compression", "original=${raw.size} bytes=${data.size} took_ms=${SystemClock.elapsedRealtime() - start}")
            return data
        } finally {
            bitmap.recycle()
        }
    }

    private fun finish(shot: Shot, message: String) {
        if (current !== shot) return
        cancel()
        val records = prefs.getString("records", "").orEmpty().lines().filter(String::isNotBlank)
        val time = DateFormat.format("MM-dd HH:mm:ss", System.currentTimeMillis())
        prefs.edit().putString("records", (listOf("$time  $message") + records).take(10).joinToString("\n")).apply()
        result(message)
        if (!listening) stopSelf()
    }

    private fun result(message: String) {
        val time = DateFormat.format("HH:mm:ss", System.currentTimeMillis())
        prefs.edit().putString("result", "$time  $message").apply()
    }

    override fun onDestroy() {
        source.close()
        running(false)
        cancel()
        main.removeCallbacksAndMessages(null)
        sender.shutdownNow()
        prober.shutdownNow()
        super.onDestroy()
    }
}
