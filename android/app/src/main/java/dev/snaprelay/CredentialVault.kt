package dev.snaprelay

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Local credential vault protected by Android Keystore (AES-256-GCM).
 * Zero external crypto dependencies. All I/O uses synchronous commit() so migration
 * verifies round-trip decryption before removing any legacy plaintext entries.
 */
internal interface VaultCipher {
    fun encrypt(plaintext: ByteArray): ByteArray
    fun decrypt(blob: ByteArray): ByteArray
}

internal interface VaultStore {
    fun readString(key: String): String?
    fun writeStringCommit(key: String, value: String): Boolean
    fun removeCommit(keys: Collection<String>): Boolean
    fun writeBoolCommit(key: String, value: Boolean): Boolean
}

internal class PrefsVaultStore(private val prefs: SharedPreferences) : VaultStore {
    override fun readString(key: String): String? = prefs.getString(key, null)
    override fun writeStringCommit(key: String, value: String): Boolean =
        prefs.edit().putString(key, value).commit()
    override fun removeCommit(keys: Collection<String>): Boolean {
        val ed = prefs.edit()
        keys.forEach { ed.remove(it) }
        return ed.commit()
    }
    override fun writeBoolCommit(key: String, value: Boolean): Boolean =
        prefs.edit().putBoolean(key, value).commit()
}

internal class AndroidKeystoreCipher(
    private val alias: String = "snaprelay_vault_v1"
) : VaultCipher {
    private val provider = "AndroidKeyStore"
    private val versionByte: Byte = 0x01
    private val ivLen = 12

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(provider).apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, provider)
        gen.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return gen.generateKey()
    }

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        require(iv.size == ivLen) { "Unexpected GCM IV length" }
        val ct = cipher.doFinal(plaintext)
        return ByteArray(1 + ivLen + ct.size).also { out ->
            out[0] = versionByte
            System.arraycopy(iv, 0, out, 1, ivLen)
            System.arraycopy(ct, 0, out, 1 + ivLen, ct.size)
        }
    }

    override fun decrypt(blob: ByteArray): ByteArray {
        require(blob.size > 1 + ivLen + 16 && blob[0] == versionByte) { "Corrupt vault blob" }
        val ks = KeyStore.getInstance(provider).apply { load(null) }
        val key = (ks.getKey(alias, null) as? SecretKey)
            ?: throw KeyPermanentlyInvalidatedException("Vault key missing")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 1, ivLen))
        return cipher.doFinal(blob, 1 + ivLen, blob.size - 1 - ivLen)
    }
}

sealed class VaultLoadResult {
    data class Ok(val payload: String, val cleanupFailed: Boolean = false) : VaultLoadResult()
    data object Empty : VaultLoadResult()
    data class KeyInvalidated(val reason: String) : VaultLoadResult()
    data class MigrationFailed(val fallbackPlaintext: String?, val reason: String) : VaultLoadResult()
}

internal class CredentialVault(
    private val vaultStore: VaultStore,
    private val legacyStore: VaultStore,
    private val cipher: VaultCipher,
    private val legacyKeysToScrub: List<String> = listOf("devices", "activeId", "ip", "port", "lan", "lanPort", "pin", "token")
) {
    private val blobKey = "devices_enc_v1"
    private val flagKey = "hasPairedDevice"

    fun loadOrMigrate(legacyPayload: String?): VaultLoadResult {
        val existing = vaultStore.readString(blobKey)
        if (!existing.isNullOrBlank()) {
            return try {
                val decoded = Base64.getDecoder().decode(existing)
                val plain = String(cipher.decrypt(decoded), Charsets.UTF_8)
                // Clean up any leftover plaintext duplicate entries if present.
                val cleanupFailed = if (legacyPayload != null) {
                    !legacyStore.removeCommit(legacyKeysToScrub)
                } else {
                    false
                }
                VaultLoadResult.Ok(plain, cleanupFailed = cleanupFailed)
            } catch (e: KeyPermanentlyInvalidatedException) {
                VaultLoadResult.KeyInvalidated("本机安全密钥已失效，请重新扫码配对")
            } catch (e: AEADBadTagException) {
                VaultLoadResult.KeyInvalidated("已保存凭证校验失败或密钥已变更，请重新扫码配对")
            } catch (e: Exception) {
                VaultLoadResult.KeyInvalidated("无法解密已保存凭证，请重新扫码配对")
            }
        }
        if (legacyPayload.isNullOrBlank()) return VaultLoadResult.Empty
        // Migrate: encrypt -> write -> read back & verify -> scrub legacy plaintext ONLY on verified match.
        return try {
            val saved = savePayload(legacyPayload)
            if (!saved) {
                return VaultLoadResult.MigrationFailed(legacyPayload, "加密凭证写入失败，暂保留旧配置以便恢复")
            }
            val verifyBlob = vaultStore.readString(blobKey)
                ?: return VaultLoadResult.MigrationFailed(legacyPayload, "加密凭证回读缺失，暂保留旧配置")
            val verified = String(cipher.decrypt(Base64.getDecoder().decode(verifyBlob)), Charsets.UTF_8)
            if (verified != legacyPayload) {
                return VaultLoadResult.MigrationFailed(legacyPayload, "加密凭证回读不一致，暂保留旧配置")
            }
            val cleaned = legacyStore.removeCommit(legacyKeysToScrub)
            VaultLoadResult.Ok(legacyPayload, cleanupFailed = !cleaned)
        } catch (e: Exception) {
            VaultLoadResult.MigrationFailed(legacyPayload, "凭证加密迁移失败，暂保留旧配置以便恢复")
        }
    }

    fun savePayload(payload: String, hasPaired: Boolean = true): Boolean {
        return try {
            val encoded = Base64.getEncoder().encodeToString(cipher.encrypt(payload.toByteArray(Charsets.UTF_8)))
            val ok = vaultStore.writeStringCommit(blobKey, encoded)
            if (ok) {
                legacyStore.writeBoolCommit(flagKey, hasPaired)
            }
            ok
        } catch (_: Exception) {
            false
        }
    }

    fun clearLegacyPlaintext(): Boolean = legacyStore.removeCommit(legacyKeysToScrub)

    companion object {
        fun forContext(context: Context): CredentialVault {
            val app = context.applicationContext
            val vaultPrefs = app.getSharedPreferences("vault", Context.MODE_PRIVATE)
            val legacyPrefs = app.getSharedPreferences("relay", Context.MODE_PRIVATE)
            return CredentialVault(
                vaultStore = PrefsVaultStore(vaultPrefs),
                legacyStore = PrefsVaultStore(legacyPrefs),
                cipher = AndroidKeystoreCipher()
            )
        }
    }
}
