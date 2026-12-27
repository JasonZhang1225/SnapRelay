package dev.snaprelay

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.pow

enum class PathMode(val id: String, val label: String) {
    AUTO("auto", "自动选路"),
    DIRECT_FIRST("direct", "直连优先"),
    RELAY_FIRST("relay", "中继优先"),
    BLUETOOTH_FIRST("bt", "蓝牙优先");

    companion object {
        fun fromId(id: String?) = entries.firstOrNull { it.id == id } ?: AUTO
    }
}

enum class ProbeSource(val weight: Double) {
    BACKGROUND_RTT(0.45),
    MANUAL_RTT(0.75),
    BACKGROUND_BW(0.70),
    MANUAL_BW(1.0),
    UPLOAD(1.30)
}

data class PathObservation(
    val envKey: String,
    val pathKey: String,
    val timestampMs: Long,
    val payloadBytes: Int,
    val elapsedMs: Long,
    val success: Boolean,
    val errorKind: String = "",
    val source: ProbeSource
)

sealed class PathCandidate {
    abstract val key: String
    abstract val label: String
    abstract val displayName: String

    data class Lan(val base: String, val pin: String) : PathCandidate() {
        override val key = "lan"
        override val label = "LAN"
        override val displayName = "局域网"
    }

    data class Tailscale(val base: String, val pin: String) : PathCandidate() {
        override val key = "ts"
        override val label = "TS"
        override val displayName = "Tailscale"
    }

    data class Relay(val endpoint: RelayEndpoint) : PathCandidate() {
        override val key = "relay:${endpoint.id}"
        override val label = "中继 ${endpoint.name}"
        override val displayName = "中继 · ${endpoint.name}"
    }

    data class Bluetooth(val address: String) : PathCandidate() {
        override val key = "bt"
        override val label = "蓝牙"
        override val displayName = "蓝牙"
    }
}

data class PathRecord(
    val rttMs: Double? = null,
    val rttAtMs: Long = 0L,
    val bps: Double? = null,
    val bpsAtMs: Long = 0L,
    val alpha: Double = PRIOR_ALPHA,
    val beta: Double = PRIOR_BETA,
    val stabAtMs: Long = 0L,
    val failures: Int = 0,
    val cooldownUntilMs: Long = 0L,
    val lastOkAtMs: Long = 0L,
    val lastError: String = ""
) {
    fun toJson(): JSONObject = JSONObject().apply {
        rttMs?.let { put("rtt", it); put("rttAt", rttAtMs) }
        bps?.let { put("bps", it); put("bpsAt", bpsAtMs) }
        put("a", alpha).put("b", beta).put("sAt", stabAtMs)
        put("fail", failures).put("cd", cooldownUntilMs)
        put("okAt", lastOkAtMs).put("err", lastError)
    }

    companion object {
        const val PRIOR_ALPHA = 3.0
        const val PRIOR_BETA = 1.0

        fun fromJson(o: JSONObject): PathRecord = PathRecord(
            rttMs = if (o.has("rtt")) o.optDouble("rtt") else null,
            rttAtMs = o.optLong("rttAt", 0L),
            bps = if (o.has("bps")) o.optDouble("bps") else null,
            bpsAtMs = o.optLong("bpsAt", 0L),
            alpha = o.optDouble("a", PRIOR_ALPHA).coerceAtLeast(0.5),
            beta = o.optDouble("b", PRIOR_BETA).coerceAtLeast(0.1),
            stabAtMs = o.optLong("sAt", 0L),
            failures = o.optInt("fail", 0),
            cooldownUntilMs = o.optLong("cd", 0L),
            lastOkAtMs = o.optLong("okAt", 0L),
            lastError = o.optString("err", "")
        )
    }
}

data class EffectiveMetric(
    val rttMs: Double,
    val bps: Double,
    val reliability: Double,
    val predictedMs: Double,
    val cost: Double,
    val hasFreshBps: Boolean,
    val lastAgeMs: Long?,
    val isExpired: Boolean
)

/**
 * Environment-isolated, time-decayed cost router.
 * All observations (background RTT, background 300KB, manual 300-3000KB, real uploads) feed one
 * observation pipeline using wall-clock epoch milliseconds so stats persist cleanly across restarts.
 */
object PathRouter {
    const val RTT_HALF_LIFE_MS = 3 * 60_000L       // 3 min
    const val BPS_HALF_LIFE_MS = 20 * 60_000L      // 20 min
    const val STAB_HALF_LIFE_MS = 8 * 60_000L      // 8 min
    const val BG_BW_STALE_MS = 15 * 60_000L        // refresh background 300KB after 15 min
    const val EXPIRED_MS = 30 * 60_000L            // mark expired after 30 min
    private const val MAX_ENVS = 12
    private const val MIN_BW_BYTES = 64 * 1024

    // Map<bucketKey, Map<pathKey, PathRecord>>
    private val buckets = ConcurrentHashMap<String, ConcurrentHashMap<String, PathRecord>>()
    private val envLastUsed = ConcurrentHashMap<String, Long>()
    @Volatile private var prefs: SharedPreferences? = null

    fun init(context: Context) {
        val store = context.getSharedPreferences("path_stats", Context.MODE_PRIVATE)
        prefs = store
        load(store)
    }

    internal fun bucketFor(envKey: String, pathKey: String): String =
        if (pathKey == "bt") "bt" else envKey.ifBlank { "unknown" }

    private fun defaultBps(key: String) = when {
        key == "lan" -> 2_500_000.0
        key == "ts" -> 120_000.0
        key.startsWith("relay:") -> 150_000.0
        key == "bt" -> 95_000.0
        else -> 100_000.0
    }

    private fun defaultRtt(key: String) = when {
        key == "lan" -> 30.0
        key == "ts" -> 260.0
        key.startsWith("relay:") -> 200.0
        key == "bt" -> 1_800.0
        else -> 300.0
    }

    private fun decay(ageMs: Long, halfLifeMs: Long): Double =
        0.5.pow(maxOf(0L, ageMs).toDouble() / halfLifeMs.toDouble())

    fun candidates(d: MacDevice): List<PathCandidate> = buildList {
        val validPin = d.pin.matches(Regex("[a-f0-9]{64}"))
        if (d.lan.isNotBlank() && validPin) {
            add(PathCandidate.Lan("https://${d.lan}:${d.lanPort}", d.pin))
        }
        // Tailscale requires pinned HTTPS (TS-TLS). Never silently downgrade to plaintext HTTP.
        if (d.ip.isNotBlank() && validPin) {
            add(PathCandidate.Tailscale("https://${d.ip}:${d.port}", d.pin))
        }
        d.relays.filter { it.enabled }.sortedBy { it.priority }.forEach {
            add(PathCandidate.Relay(it))
        }
        if (d.btEnabled && d.btAddress.isNotBlank()) {
            add(PathCandidate.Bluetooth(d.btAddress))
        }
    }

    private fun recordOf(envKey: String, pathKey: String): PathRecord? =
        buckets[bucketFor(envKey, pathKey)]?.get(pathKey)

    fun effective(candidate: PathCandidate, payloadBytes: Int, nowEpochMs: Long, envKey: String): EffectiveMetric {
        val rec = recordOf(envKey, candidate.key)
        val defRtt = defaultRtt(candidate.key)
        val defBps = defaultBps(candidate.key)
        val effRtt = if (rec?.rttMs != null && rec.rttAtMs > 0L) {
            defRtt + (rec.rttMs - defRtt) * decay(nowEpochMs - rec.rttAtMs, RTT_HALF_LIFE_MS)
        } else defRtt
        val effBps = if (rec?.bps != null && rec.bpsAtMs > 0L && rec.bps > 0.0) {
            val d = decay(nowEpochMs - rec.bpsAtMs, BPS_HALF_LIFE_MS)
            exp(ln(defBps) + (ln(rec.bps) - ln(defBps)) * d)
        } else defBps
        val (effA, effB) = if (rec != null && rec.stabAtMs > 0L) {
            val d = decay(nowEpochMs - rec.stabAtMs, STAB_HALF_LIFE_MS)
            (PathRecord.PRIOR_ALPHA + (rec.alpha - PathRecord.PRIOR_ALPHA) * d) to
                (PathRecord.PRIOR_BETA + (rec.beta - PathRecord.PRIOR_BETA) * d)
        } else PathRecord.PRIOR_ALPHA to PathRecord.PRIOR_BETA
        val reliability = (effA / (effA + effB)).coerceIn(0.05, 0.995)

        val transferMs = if (payloadBytes > 0) payloadBytes * 1000.0 / maxOf(4_000.0, effBps) else 0.0
        val predictedMs = effRtt + transferMs
        val tieBias = when (candidate) {
            is PathCandidate.Tailscale -> -40.0
            is PathCandidate.Relay -> candidate.endpoint.priority * 5.0
            else -> 0.0
        }
        val cost = predictedMs / maxOf(0.20, reliability).pow(2.0) + tieBias
        val freshestTs = listOfNotNull(rec?.rttAtMs?.takeIf { it > 0 }, rec?.bpsAtMs?.takeIf { it > 0 }).maxOrNull()
        val lastAgeMs = freshestTs?.let { maxOf(0L, nowEpochMs - it) }
        val hasFreshBps = rec?.bpsAtMs != null && rec.bpsAtMs > 0L && (nowEpochMs - rec.bpsAtMs) < BG_BW_STALE_MS
        val isExpired = lastAgeMs == null || lastAgeMs > EXPIRED_MS
        return EffectiveMetric(effRtt, effBps, reliability, predictedMs, cost, hasFreshBps, lastAgeMs, isExpired)
    }

    fun predictedMs(candidate: PathCandidate, payloadBytes: Int, nowEpochMs: Long, envKey: String = NetworkEnv.current.envKey): Long =
        effective(candidate, payloadBytes, nowEpochMs, envKey).predictedMs.toLong().coerceAtLeast(1L)

    fun bytesPerSec(pathKey: String, nowEpochMs: Long = System.currentTimeMillis(), envKey: String = NetworkEnv.current.envKey): Long {
        val rec = recordOf(envKey, pathKey)
        val defBps = defaultBps(pathKey)
        val eff = if (rec?.bps != null && rec.bpsAtMs > 0L && rec.bps > 0.0) {
            val d = decay(nowEpochMs - rec.bpsAtMs, BPS_HALF_LIFE_MS)
            exp(ln(defBps) + (ln(rec.bps) - ln(defBps)) * d)
        } else defBps
        return eff.toLong().coerceIn(4_000L, 50_000_000L)
    }

    fun needsBackgroundBandwidth(candidate: PathCandidate, nowEpochMs: Long, envKey: String): Boolean {
        if (candidate is PathCandidate.Bluetooth) return false
        val rec = recordOf(envKey, candidate.key) ?: return true
        return rec.bpsAtMs <= 0L || (nowEpochMs - rec.bpsAtMs) >= BG_BW_STALE_MS
    }

    fun order(
        candidates: List<PathCandidate>,
        mode: PathMode,
        payloadBytes: Int,
        nowEpochMs: Long = System.currentTimeMillis(),
        envKey: String = NetworkEnv.current.envKey
    ): List<PathCandidate> {
        if (candidates.size <= 1) return candidates

        fun tier(c: PathCandidate) = when (mode) {
            PathMode.AUTO -> when (c) {
                is PathCandidate.Lan -> 0
                is PathCandidate.Tailscale, is PathCandidate.Relay -> 1
                is PathCandidate.Bluetooth -> 2
            }
            PathMode.DIRECT_FIRST -> when (c) {
                is PathCandidate.Lan -> 0
                is PathCandidate.Tailscale -> 1
                is PathCandidate.Relay -> 2
                is PathCandidate.Bluetooth -> 3
            }
            PathMode.RELAY_FIRST -> when (c) {
                is PathCandidate.Relay -> 0
                is PathCandidate.Lan -> 1
                is PathCandidate.Tailscale -> 2
                is PathCandidate.Bluetooth -> 3
            }
            PathMode.BLUETOOTH_FIRST -> when (c) {
                is PathCandidate.Bluetooth -> 0
                is PathCandidate.Lan -> 1
                is PathCandidate.Tailscale -> 2
                is PathCandidate.Relay -> 3
            }
        }

        val scores = candidates.associateWith { effective(it, payloadBytes, nowEpochMs, envKey).cost }
        val comparator = compareBy<PathCandidate>({ tier(it) }, { scores[it] ?: Double.MAX_VALUE })
        val (ready, cooling) = candidates.partition { (recordOf(envKey, it.key)?.cooldownUntilMs ?: 0L) <= nowEpochMs }
        return if (ready.isNotEmpty()) ready.sortedWith(comparator)
        else cooling.sortedWith(compareBy<PathCandidate>({ recordOf(envKey, it.key)?.cooldownUntilMs ?: 0L }).then(comparator))
    }

    fun record(obs: PathObservation, hasAlternatives: Boolean = true) {
        val bucketKey = bucketFor(obs.envKey, obs.pathKey)
        val envMap = buckets.getOrPut(bucketKey) { ConcurrentHashMap() }
        val prev = envMap[obs.pathKey] ?: PathRecord()
        val now = obs.timestampMs
        val w = obs.source.weight

        val baseStabD = if (prev.stabAtMs > 0L) decay(now - prev.stabAtMs, STAB_HALF_LIFE_MS) else 0.0
        val curA = PathRecord.PRIOR_ALPHA + (prev.alpha - PathRecord.PRIOR_ALPHA) * baseStabD
        val curB = PathRecord.PRIOR_BETA + (prev.beta - PathRecord.PRIOR_BETA) * baseStabD

        val next = if (obs.success) {
            val measuredMs = maxOf(1.0, obs.elapsedMs.toDouble())
            // Update RTT strictly from small probes (< 4 KB) so large transfers never skew latency.
            val (nextRtt, nextRttAt) = if (obs.payloadBytes < 4_096) {
                val rttD = if (prev.rttAtMs > 0L) decay(now - prev.rttAtMs, RTT_HALF_LIFE_MS) else 0.0
                val blended = if (prev.rttMs == null || prev.rttAtMs <= 0L) measuredMs
                else {
                    val prevW = rttD * 0.65
                    (prev.rttMs * prevW + measuredMs * w) / (prevW + w)
                }
                blended to now
            } else {
                prev.rttMs to prev.rttAtMs
            }

            // Update bandwidth ONLY from meaningful payloads (>= 64 KB).
            val (nextBps, nextBpsAt) = if (obs.payloadBytes >= MIN_BW_BYTES) {
                val sampleBps = (obs.payloadBytes * 1000.0 / measuredMs).coerceIn(4_000.0, 50_000_000.0)
                val blended = if (prev.bps == null || prev.bpsAtMs <= 0L) sampleBps
                else {
                    val bpsD = decay(now - prev.bpsAtMs, BPS_HALF_LIFE_MS)
                    val prevW = bpsD * 0.8
                    exp((ln(prev.bps) * prevW + ln(sampleBps) * w) / (prevW + w))
                }
                blended to now
            } else {
                prev.bps to prev.bpsAtMs
            }

            prev.copy(
                rttMs = nextRtt,
                rttAtMs = nextRttAt,
                bps = nextBps,
                bpsAtMs = nextBpsAt,
                alpha = (curA + w).coerceAtMost(20.0),
                beta = curB.coerceAtMost(20.0),
                stabAtMs = now,
                failures = 0,
                cooldownUntilMs = 0L,
                lastOkAtMs = now,
                lastError = ""
            )
        } else {
            val failures = prev.failures + 1
            val cooldown = if (!hasAlternatives) 0L
            else minOf(120_000L, 10_000L shl minOf(failures - 1, 4))
            prev.copy(
                alpha = curA.coerceAtMost(20.0),
                beta = (curB + w).coerceAtMost(20.0),
                stabAtMs = now,
                failures = failures,
                cooldownUntilMs = now + cooldown,
                lastError = obs.errorKind
            )
        }

        envMap[obs.pathKey] = next
        envLastUsed[bucketKey] = now
        trimBuckets()
        persist()
    }

    fun describe(candidate: PathCandidate, payloadBytes: Int, nowEpochMs: Long, envKey: String): String {
        val m = effective(candidate, payloadBytes, nowEpochMs, envKey)
        val est = if (m.predictedMs >= 1000) String.format(java.util.Locale.US, "%.1fs", m.predictedMs / 1000.0)
        else "${m.predictedMs.toInt()}ms"
        val rel = "${(m.reliability * 100).toInt()}%"
        val age = when {
            m.lastAgeMs == null -> "未测"
            m.lastAgeMs < 60_000L -> "刚刚"
            m.lastAgeMs < 3_600_000L -> "${m.lastAgeMs / 60_000L}分钟前"
            else -> "已过期"
        }
        val bwNote = if (m.hasFreshBps) "" else "（估）"
        return "预计${payloadBytes / 1024}KB $est$bwNote · 稳定$rel · $age"
    }

    fun resetKey(pathKey: String, envKey: String = NetworkEnv.current.envKey) {
        val bucketKey = bucketFor(envKey, pathKey)
        buckets[bucketKey]?.get(pathKey)?.let {
            buckets[bucketKey]?.set(pathKey, it.copy(failures = 0, cooldownUntilMs = 0L))
        }
        persist()
    }

    fun resetAll() {
        buckets.clear()
        envLastUsed.clear()
        persist()
    }

    fun clearPrefix(prefix: String) {
        buckets.values.forEach { map ->
            map.keys.filter { it.startsWith(prefix) }.forEach { map.remove(it) }
        }
        persist()
    }

    private fun trimBuckets() {
        if (buckets.size <= MAX_ENVS) return
        val victims = envLastUsed.entries.sortedBy { it.value }.take(buckets.size - MAX_ENVS)
        victims.forEach { (k, _) ->
            if (k != "bt") {
                buckets.remove(k)
                envLastUsed.remove(k)
            }
        }
    }

    private fun persist() {
        val store = prefs ?: return
        val root = JSONObject()
        buckets.forEach { (env, paths) ->
            val obj = JSONObject()
            paths.forEach { (p, r) -> obj.put(p, r.toJson()) }
            root.put(env, obj)
        }
        store.edit().putString("v2", root.toString()).apply()
    }

    private fun load(store: SharedPreferences) {
        val raw = store.getString("v2", null) ?: return
        runCatching {
            val root = JSONObject(raw)
            val envs = root.keys()
            while (envs.hasNext()) {
                val env = envs.next()
                val pathsObj = root.optJSONObject(env) ?: continue
                val map = ConcurrentHashMap<String, PathRecord>()
                var latest = 0L
                val pKeys = pathsObj.keys()
                while (pKeys.hasNext()) {
                    val pKey = pKeys.next()
                    val rec = pathsObj.optJSONObject(pKey)?.let(PathRecord::fromJson) ?: continue
                    map[pKey] = rec
                    latest = maxOf(latest, rec.rttAtMs, rec.bpsAtMs, rec.stabAtMs)
                }
                if (map.isNotEmpty()) {
                    buckets[env] = map
                    envLastUsed[env] = latest
                }
            }
        }
    }
}
