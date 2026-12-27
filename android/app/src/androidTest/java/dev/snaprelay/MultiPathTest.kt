package dev.snaprelay

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

@RunWith(AndroidJUnit4::class)
class MultiPathTest {
    private val testToken = "ab".repeat(32)
    private val otherToken = "cd".repeat(32)
    private val baseNow = 1_700_000_000_000L
    private val dormEnv = "wifi:192.168.1.0/24:u:vpn"
    private val hotspotEnv = "wifi:10.0.0.0/24:m:vpn"
    private val cellEnv = "cell:m:vpn"

    @Before fun resetRouter() {
        PathRouter.resetAll()
    }

    private fun testDevice(): MacDevice {
        val hk = RelayEndpoint(id = "hk", name = "HK", url = "https://hk.example.invalid/", priority = 1).checked()
        val kr = RelayEndpoint(id = "kr", name = "KR", url = "https://kr.example.invalid", priority = 0).checked()
        return MacDevice(
            id = "00000000-0000-4000-8000-000000000001",
            name = "Mac",
            ip = "100.64.0.10",
            port = "18766",
            lan = "192.168.1.10",
            pin = "ab".repeat(32),
            token = testToken,
            relays = listOf(hk, kr),
            btAddress = "02:00:00:00:00:01",
            btEnabled = true
        )
    }

    @Test fun envelopeRoundTripMatchesSpecAndRejectsTampering() {
        val rawBytes = ByteArray(32) { 0xab.toByte() }
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(rawBytes, "HmacSHA256")) }
        val expectedRoom = mac.doFinal("snaprelay-room-v1".toByteArray())
            .take(16).joinToString("") { String.format("%02x", it) }
        assertEquals(expectedRoom, SecureEnvelope.room(testToken))

        val payload = "snaprelay-pixel-bytes".toByteArray(Charsets.UTF_8)
        val header = JSONObject().put("kind", "upload").put("id", "11111111-1111-1111-1111-111111111111")
        val sealed = SecureEnvelope.seal(header, payload, testToken)
        assertTrue(sealed.copyOfRange(0, 4).contentEquals(byteArrayOf(0x53, 0x52, 0x31, 0x01)))

        val (decodedHeader, decodedBody) = SecureEnvelope.open(sealed, testToken)
        assertEquals("upload", decodedHeader.getString("kind"))
        assertArrayEquals(payload, decodedBody)

        assertTrue(runCatching { SecureEnvelope.open(sealed, otherToken) }.isFailure)
        val tampered = sealed.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xff).toByte() }
        assertTrue(runCatching { SecureEnvelope.open(tampered, testToken) }.isFailure)
    }

    @Test fun relayValidationAndRouterModes() {
        val hk = RelayEndpoint(id = "hk", name = "HK", url = "https://hk.example.invalid/", priority = 1).checked()
        assertEquals("https://hk.example.invalid", hk.url)
        assertTrue(runCatching { RelayEndpoint(name = "Bad", url = "ftp://example.invalid").checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "BadHttp", url = "http://relay.example.invalid").checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "LoopbackOk", url = "http://127.0.0.1:18770").checked() }.isSuccess)
        assertTrue(runCatching { RelayEndpoint(name = "BadPin", url = "http://127.0.0.1:18770", pin = "ab".repeat(32)).checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "BadUrl", url = "https://user:pass@example.invalid").checked() }.isFailure)

        val dev = testDevice()
        val all = PathRouter.candidates(dev)
        assertEquals(5, all.size)

        PathRouter.record(PathObservation(dormEnv, "lan", baseNow, 300_000, 60, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(dormEnv, "lan", baseNow, 0, 15, true, source = ProbeSource.MANUAL_RTT))
        PathRouter.record(PathObservation(dormEnv, "ts", baseNow, 300_000, 16_000, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(dormEnv, "ts", baseNow, 0, 420, true, source = ProbeSource.MANUAL_RTT))
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 300_000, 750, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 0, 70, true, source = ProbeSource.MANUAL_RTT))
        PathRouter.record(PathObservation(dormEnv, "relay:kr", baseNow, 300_000, 1_000, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(dormEnv, "relay:kr", baseNow, 0, 110, true, source = ProbeSource.MANUAL_RTT))
        PathRouter.record(PathObservation(dormEnv, "bt", baseNow, 300_000, 2_500, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(dormEnv, "bt", baseNow, 0, 280, true, source = ProbeSource.MANUAL_RTT))

        val autoOrder = PathRouter.order(all, PathMode.AUTO, 400_000, baseNow + 1000L, dormEnv).map { it.key }
        assertEquals(listOf("lan", "relay:hk", "relay:kr", "ts", "bt"), autoOrder)

        val relayFirst = PathRouter.order(all, PathMode.RELAY_FIRST, 400_000, baseNow + 1000L, dormEnv).map { it.key }
        assertEquals(listOf("relay:hk", "relay:kr", "lan", "ts", "bt"), relayFirst)

        val directFirst = PathRouter.order(all, PathMode.DIRECT_FIRST, 400_000, baseNow + 1000L, dormEnv).map { it.key }
        assertEquals(listOf("lan", "ts", "relay:hk", "relay:kr", "bt"), directFirst)

        val btFirst = PathRouter.order(all, PathMode.BLUETOOTH_FIRST, 400_000, baseNow + 1000L, dormEnv).map { it.key }
        assertEquals(listOf("bt", "lan", "ts", "relay:hk", "relay:kr"), btFirst)

        // When LAN is cooling down, AUTO skips LAN and picks fastest healthy relay ahead of slow DERP TS.
        PathRouter.record(PathObservation(dormEnv, "lan", baseNow + 2000L, 0, 1200, false, "timeout", ProbeSource.UPLOAD), hasAlternatives = true)
        val afterLanFail = PathRouter.order(all, PathMode.AUTO, 400_000, baseNow + 5_000L, dormEnv).map { it.key }
        assertEquals(listOf("relay:hk", "relay:kr", "ts", "bt"), afterLanFail)

        // When ALL paths are cooling down, still return candidates ordered by soonest cooldown.
        PathRouter.resetAll()
        all.forEach { c ->
            val ts = if (c.key == "ts") baseNow else baseNow + 5_000L
            PathRouter.record(PathObservation(dormEnv, c.key, ts, 0, 1000, false, "offline", ProbeSource.UPLOAD), hasAlternatives = true)
        }
        assertEquals("ts", PathRouter.order(all, PathMode.AUTO, 0, baseNow + 6_000L, dormEnv).first().key)
    }

    @Test fun environmentIsolationAndBluetoothGlobalBucket() {
        val dev = testDevice()
        val relays = PathRouter.candidates(dev).filterIsInstance<PathCandidate.Relay>()
        val bt = PathRouter.candidates(dev).filterIsInstance<PathCandidate.Bluetooth>().single()

        // Dorm Wi-Fi: HK fast, KR slow.
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 300_000, 300, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(dormEnv, "relay:kr", baseNow, 300_000, 3_000, true, source = ProbeSource.MANUAL_BW))
        // Hotspot: KR fast, HK slow.
        PathRouter.record(PathObservation(hotspotEnv, "relay:hk", baseNow, 300_000, 3_000, true, source = ProbeSource.MANUAL_BW))
        PathRouter.record(PathObservation(hotspotEnv, "relay:kr", baseNow, 300_000, 300, true, source = ProbeSource.MANUAL_BW))
        // Bluetooth recorded under dormEnv should still appear in cellEnv via global "bt" bucket.
        PathRouter.record(PathObservation(dormEnv, "bt", baseNow, 300_000, 2_000, true, source = ProbeSource.MANUAL_BW))

        assertEquals("relay:hk", PathRouter.order(relays, PathMode.AUTO, 500_000, baseNow, dormEnv).first().key)
        assertEquals("relay:kr", PathRouter.order(relays, PathMode.AUTO, 500_000, baseNow, hotspotEnv).first().key)
        assertTrue(PathRouter.effective(relays.first(), 500_000, baseNow, cellEnv).isExpired)
        assertFalse(PathRouter.effective(bt, 500_000, baseNow, cellEnv).isExpired)
        assertTrue(PathRouter.bytesPerSec("bt", baseNow, cellEnv) in 120_000L..180_000L)
    }

    @Test fun fakeIpAndOverlayFiltering() {
        assertFalse(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("198.18.0.1")))
        assertFalse(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("198.19.255.254")))
        assertFalse(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("100.64.0.5")))
        assertFalse(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("100.64.0.1")))
        assertFalse(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("127.0.0.1")))
        assertFalse(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("169.254.1.2")))
        assertTrue(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("192.168.1.20")))
        assertTrue(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("172.16.0.4")))
        assertTrue(NetworkEnv.isRealPhysicalIpv4(InetAddress.getByName("10.12.34.56")))
        assertEquals("192.168.1.0", NetworkEnv.maskIpv4(InetAddress.getByName("192.168.1.20").address, 24))
    }

    @Test fun timeDecayAndRecordJsonRoundTrip() {
        val dev = testDevice()
        val hk = PathRouter.candidates(dev).first { it.key == "relay:hk" }
        val kr = PathRouter.candidates(dev).first { it.key == "relay:kr" }

        // Old fast HK sample (40 min ago) should decay strongly toward default prior.
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 300_000, 100, true, source = ProbeSource.MANUAL_BW))
        val later = baseNow + 40 * 60_000L
        PathRouter.record(PathObservation(dormEnv, "relay:kr", later, 300_000, 300, true, source = ProbeSource.MANUAL_BW))

        assertTrue(PathRouter.effective(hk, 500_000, later, dormEnv).isExpired)
        assertTrue(PathRouter.needsBackgroundBandwidth(hk, later, dormEnv))
        assertEquals("relay:kr", PathRouter.order(listOf(hk, kr), PathMode.AUTO, 500_000, later, dormEnv).first().key)

        val original = PathRecord(rttMs = 42.5, rttAtMs = baseNow, bps = 900_000.0, bpsAtMs = baseNow,
            alpha = 6.2, beta = 1.5, stabAtMs = baseNow, failures = 1, cooldownUntilMs = baseNow + 10_000L, lastOkAtMs = baseNow, lastError = "timeout")
        val restored = PathRecord.fromJson(original.toJson())
        assertEquals(original.rttMs!!, restored.rttMs!!, 0.001)
        assertEquals(original.bps!!, restored.bps!!, 0.001)
        assertEquals(original.alpha, restored.alpha, 0.001)
        assertEquals(original.beta, restored.beta, 0.001)
        assertEquals(original.failures, restored.failures)
        assertEquals(original.cooldownUntilMs, restored.cooldownUntilMs)
        assertEquals(original.lastError, restored.lastError)
    }

    @Test fun sizeSensitiveRanking() {
        val dev = testDevice()
        val hk = PathRouter.candidates(dev).first { it.key == "relay:hk" }
        val kr = PathRouter.candidates(dev).first { it.key == "relay:kr" }

        // KR: low RTT (40 ms), narrower bandwidth (250 KB/s).
        PathRouter.record(PathObservation(dormEnv, "relay:kr", baseNow, 0, 40, true, source = ProbeSource.MANUAL_RTT))
        PathRouter.record(PathObservation(dormEnv, "relay:kr", baseNow, 500_000, 2_000, true, source = ProbeSource.MANUAL_BW))
        // HK: higher RTT (450 ms), wider bandwidth (1,500 KB/s).
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 0, 450, true, source = ProbeSource.MANUAL_RTT))
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 500_000, 333, true, source = ProbeSource.MANUAL_BW))

        assertEquals("relay:kr", PathRouter.order(listOf(hk, kr), PathMode.AUTO, 100 * 1024, baseNow, dormEnv).first().key)
        assertEquals("relay:hk", PathRouter.order(listOf(hk, kr), PathMode.AUTO, 3_000 * 1024, baseNow, dormEnv).first().key)
    }

    @Test fun reliabilityPenaltyAndZeroByteProbeKeepsBandwidth() {
        val dev = testDevice()
        val hk = PathRouter.candidates(dev).first { it.key == "relay:hk" }
        val kr = PathRouter.candidates(dev).first { it.key == "relay:kr" }

        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow, 300 * 1024, 200, true, source = ProbeSource.MANUAL_BW))
        val bpsBefore = PathRouter.bytesPerSec("relay:hk", baseNow + 1000L, dormEnv)
        // A 0-byte RTT probe must NOT overwrite measured bandwidth or its timestamp.
        PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow + 1000L, 0, 50, true, source = ProbeSource.BACKGROUND_RTT))
        assertEquals(bpsBefore, PathRouter.bytesPerSec("relay:hk", baseNow + 1000L, dormEnv))
        assertFalse(PathRouter.needsBackgroundBandwidth(hk, baseNow + 1000L, dormEnv))

        // Repeated failures push fast HK behind stable KR even after cooldown ends.
        PathRouter.record(PathObservation(dormEnv, "relay:kr", baseNow, 300 * 1024, 400, true, source = ProbeSource.MANUAL_BW))
        repeat(4) { i ->
            PathRouter.record(PathObservation(dormEnv, "relay:hk", baseNow + (i + 1) * 1000L, 300 * 1024, 1000, false, "timeout", ProbeSource.UPLOAD), hasAlternatives = true)
        }
        val afterCooldown = baseNow + 180_000L
        assertEquals("relay:kr", PathRouter.order(listOf(hk, kr), PathMode.AUTO, 300 * 1024, afterCooldown, dormEnv).first().key)
    }
}
