package dev.snaprelay

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

private class InMemoryVaultStore(
    initial: MutableMap<String, String> = mutableMapOf(),
    var failWrites: Boolean = false,
    var failRemoves: Boolean = false
) : VaultStore {
    val map = initial
    val bools = mutableMapOf<String, Boolean>()
    override fun readString(key: String): String? = map[key]
    override fun writeStringCommit(key: String, value: String): Boolean {
        if (failWrites) return false
        map[key] = value
        return true
    }
    override fun removeCommit(keys: Collection<String>): Boolean {
        if (failRemoves) return false
        keys.forEach { map.remove(it) }
        return true
    }
    override fun writeBoolCommit(key: String, value: Boolean): Boolean {
        if (failWrites) return false
        bools[key] = value
        return true
    }
}

private class TestAesGcmCipher(
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey(),
    private val corruptReadBack: Boolean = false
) : VaultCipher {
    private val rng = SecureRandom()
    private var readCount = 0

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val iv = ByteArray(12).also(rng::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        val ct = c.doFinal(plaintext)
        return byteArrayOf(0x01) + iv + ct
    }

    override fun decrypt(blob: ByteArray): ByteArray {
        readCount++
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 1, 12))
        val plain = c.doFinal(blob, 13, blob.size - 13)
        return if (corruptReadBack && readCount == 1) "corrupted".toByteArray() else plain
    }
}

class CredentialVaultAndSecurityTest {
    @Test
    fun migratesLegacyPlaintextOnlyAfterVerifiedReadBack() {
        val legacy = InMemoryVaultStore(mutableMapOf("token" to "fixture-token", "devices" to "[{\"id\":\"1\"}]", "pin" to "ab".repeat(32)))
        val vaultStore = InMemoryVaultStore()
        val vault = CredentialVault(vaultStore, legacy, TestAesGcmCipher())

        val payload = "{\"activeId\":\"1\",\"devices\":[{\"id\":\"1\",\"token\":\"fixture-token\"}]}"
        val result = vault.loadOrMigrate(payload)
        assertTrue(result is VaultLoadResult.Ok)
        assertEquals(payload, (result as VaultLoadResult.Ok).payload)
        assertNull(legacy.map["token"])
        assertNull(legacy.map["devices"])
        assertNull(legacy.map["pin"])
        assertEquals(true, legacy.bools["hasPairedDevice"])
        assertTrue(!vaultStore.map["devices_enc_v1"].isNullOrBlank())

        // Subsequent load reads straight from encrypted vault without needing legacy keys.
        val second = vault.loadOrMigrate(null)
        assertEquals(VaultLoadResult.Ok(payload), second)
    }

    @Test
    fun preservesLegacyPlaintextWhenWriteOrVerificationFails() {
        val legacy = InMemoryVaultStore(mutableMapOf("token" to "fixture-token", "devices" to "raw"))
        val failingStore = InMemoryVaultStore(failWrites = true)
        val vault1 = CredentialVault(failingStore, legacy, TestAesGcmCipher())
        val r1 = vault1.loadOrMigrate("payload-1")
        assertTrue(r1 is VaultLoadResult.MigrationFailed)
        assertEquals("fixture-token", legacy.map["token"])

        val verifyFailVault = CredentialVault(InMemoryVaultStore(), legacy, TestAesGcmCipher(corruptReadBack = true))
        val r2 = verifyFailVault.loadOrMigrate("payload-2")
        assertTrue(r2 is VaultLoadResult.MigrationFailed)
        assertEquals("fixture-token", legacy.map["token"])
    }

    @Test
    fun reportsCleanupFailureWhenLegacyRemovalFails() {
        val legacy = InMemoryVaultStore(
            mutableMapOf("token" to "fixture-token", "devices" to "raw"),
            failRemoves = true
        )
        val vaultStore = InMemoryVaultStore()
        val vault = CredentialVault(vaultStore, legacy, TestAesGcmCipher())
        val migrated = vault.loadOrMigrate("payload-cleanup-fail")
        assertEquals(VaultLoadResult.Ok("payload-cleanup-fail", cleanupFailed = true), migrated)
        assertEquals("fixture-token", legacy.map["token"])

        val reload = vault.loadOrMigrate("payload-cleanup-fail")
        assertEquals(VaultLoadResult.Ok("payload-cleanup-fail", cleanupFailed = true), reload)
        assertFalse(vault.clearLegacyPlaintext())
    }

    @Test
    fun reportsKeyInvalidationWithoutCrashing() {
        val legacy = InMemoryVaultStore()
        val vaultStore = InMemoryVaultStore()
        val cipherA = TestAesGcmCipher()
        val vaultA = CredentialVault(vaultStore, legacy, cipherA)
        assertTrue(vaultA.savePayload("secret-payload"))

        // Different key simulates invalidated Android Keystore key.
        val vaultB = CredentialVault(vaultStore, legacy, TestAesGcmCipher())
        val loaded = vaultB.loadOrMigrate(null)
        assertTrue(loaded is VaultLoadResult.KeyInvalidated)
    }

    @Test
    fun pinnedLanRejectsMissingOrInvalidPinAndHost() {
        assertTrue(runCatching { PinnedLan("192.168.1.10", "") }.isFailure)
        assertTrue(runCatching { PinnedLan("192.168.1.10", "not-hex") }.isFailure)
        assertTrue(runCatching { PinnedLan("", "ab".repeat(32)) }.isFailure)
        val valid = PinnedLan("[::1]", "AB:".repeat(31) + "AB")
        assertTrue(valid.matches("::1", "ab".repeat(32)))
        assertFalse(valid.matches("127.0.0.1", "ab".repeat(32)))
    }

    @Test
    fun pinnedLanConfigureSharedReusesFactoryAndVerifierByHostPortPin() {
        val pinA = "ab".repeat(32)
        val pinAFormatted = "AB:".repeat(31) + "AB"
        val pinB = "cd".repeat(32)

        val c1 = java.net.URL("https://100.64.0.10:18766/health").openConnection() as javax.net.ssl.HttpsURLConnection
        val c2 = java.net.URL("https://100.64.0.10:18766/upload").openConnection() as javax.net.ssl.HttpsURLConnection
        val cOtherPort = java.net.URL("https://100.64.0.10:18770/v1/push").openConnection() as javax.net.ssl.HttpsURLConnection
        val cOtherPin = java.net.URL("https://100.64.0.10:18766/upload").openConnection() as javax.net.ssl.HttpsURLConnection
        val cIpv6 = java.net.URL("https://[::1]:18770/v1/push").openConnection() as javax.net.ssl.HttpsURLConnection

        PinnedLan.configureShared(c1, pinA)
        PinnedLan.configureShared(c2, pinAFormatted)
        PinnedLan.configureShared(cOtherPort, pinA)
        PinnedLan.configureShared(cOtherPin, pinB)
        PinnedLan.configureShared(cIpv6, pinA)

        assertTrue(c1.sslSocketFactory === c2.sslSocketFactory)
        assertTrue(c1.hostnameVerifier === c2.hostnameVerifier)
        assertFalse(c1.sslSocketFactory === cOtherPort.sslSocketFactory)
        assertFalse(c1.sslSocketFactory === cOtherPin.sslSocketFactory)
        assertFalse(c1.sslSocketFactory === cIpv6.sslSocketFactory)
        assertTrue(runCatching { PinnedLan.configureShared(c1, "invalid") }.isFailure)
    }

    @Test
    fun relayEndpointEnforcesHttpsForPublicAndAllowsLoopbackHttp() {
        val okHttps = RelayEndpoint(name = "Pub", url = "https://relay.example.invalid/").checked()
        assertEquals("https://relay.example.invalid", okHttps.url)

        val okLoopV4 = RelayEndpoint(name = "Loop4", url = "http://127.0.0.1:18770").checked()
        assertEquals("http://127.0.0.1:18770", okLoopV4.url)

        val okLoopV6 = RelayEndpoint(name = "Loop6", url = "http://[::1]:18770").checked()
        assertEquals("http://[::1]:18770", okLoopV6.url)

        assertTrue(runCatching { RelayEndpoint(name = "BadHttp", url = "http://relay.example.invalid").checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "BadUser", url = "https://user:pass@relay.example.invalid").checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "BadQuery", url = "https://relay.example.invalid?x=1").checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "BadTrav", url = "https://relay.example.invalid/../etc").checked() }.isFailure)
        assertTrue(runCatching { RelayEndpoint(name = "BadPinHttp", url = "http://127.0.0.1:18770", pin = "ab".repeat(32)).checked() }.isFailure)
    }

    @Test
    fun secureEnvelopeRoomMatchesCrossLanguageVectorAndMultiRelayCandidatesPreserveOrder() {
        // Must stay byte-for-byte identical with mac/RelayClient.swift and relay/ws.go room derivation.
        val token = "ab".repeat(32)
        assertEquals("a06f8060d962812fd4a874577d365d95", SecureEnvelope.room(token))
        assertEquals(32, SecureEnvelope.room("custom-passphrase-secret").length)

        val dev = MacDevice(
            id = "11111111-1111-4111-8111-111111111111",
            name = "Mac",
            ip = "100.64.0.10",
            port = "18766",
            lan = "192.168.1.10",
            lanPort = "18766",
            pin = "ab".repeat(32),
            token = token,
            relays = listOf(
                RelayEndpoint(id = "r2", name = "NodeB", url = "https://b.example.invalid", priority = 2, enabled = true),
                RelayEndpoint(id = "r0", name = "Disabled", url = "https://off.example.invalid", priority = 0, enabled = false),
                RelayEndpoint(id = "r1", name = "NodeA", url = "https://a.example.invalid", priority = 1, enabled = true),
            )
        ).checked()

        val candidates = PathRouter.candidates(dev)
        val keys = candidates.map { it.key }
        assertEquals(listOf("lan", "ts", "relay:r1", "relay:r2"), keys)
    }
}
