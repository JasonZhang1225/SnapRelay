package dev.snaprelay

import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * End-to-end authenticated encryption envelope ("SR1\x01") derived from the paired token.
 * Relays only see the 128-bit room identifier and opaque AES-256-GCM ciphertext.
 */
internal object SecureEnvelope {
    private val magic = byteArrayOf(0x53, 0x52, 0x31, 0x01)
    private val rng = SecureRandom()

    private fun tokenBytes(token: String): ByteArray {
        val clean = token.trim()
        if (clean.length == 64 && clean.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            return ByteArray(32) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }
        return clean.toByteArray(Charsets.UTF_8)
    }

    private fun hmac(token: String, label: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(tokenBytes(token), "HmacSHA256"))
        return mac.doFinal(label.toByteArray(Charsets.UTF_8))
    }

    fun room(token: String): String {
        val digest = hmac(token, "snaprelay-room-v1")
        val sb = StringBuilder(32)
        for (i in 0 until 16) sb.append(String.format("%02x", digest[i]))
        return sb.toString()
    }

    private fun key(token: String) = SecretKeySpec(hmac(token, "snaprelay-e2e-key-v1"), "AES")

    fun seal(header: JSONObject, payload: ByteArray = ByteArray(0), token: String): ByteArray {
        val headerBytes = header.toString().toByteArray(Charsets.UTF_8)
        val plain = ByteArray(4 + headerBytes.size + payload.size)
        ByteBuffer.wrap(plain).putInt(headerBytes.size)
        System.arraycopy(headerBytes, 0, plain, 4, headerBytes.size)
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, plain, 4 + headerBytes.size, payload.size)

        val nonce = ByteArray(12).also(rng::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(token), GCMParameterSpec(128, nonce))
        cipher.updateAAD(room(token).toByteArray(Charsets.UTF_8))
        val sealed = cipher.doFinal(plain)

        val out = ByteArray(magic.size + nonce.size + sealed.size)
        System.arraycopy(magic, 0, out, 0, magic.size)
        System.arraycopy(nonce, 0, out, magic.size, nonce.size)
        System.arraycopy(sealed, 0, out, magic.size + nonce.size, sealed.size)
        return out
    }

    fun open(envelope: ByteArray, token: String): Pair<JSONObject, ByteArray> {
        require(envelope.size >= 32 && envelope.copyOfRange(0, 4).contentEquals(magic)) { "无效加密帧" }
        val nonce = envelope.copyOfRange(4, 16)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(token), GCMParameterSpec(128, nonce))
        cipher.updateAAD(room(token).toByteArray(Charsets.UTF_8))
        val plain = cipher.doFinal(envelope, 16, envelope.size - 16)
        require(plain.size >= 4) { "加密帧过短" }
        val headerLen = ByteBuffer.wrap(plain, 0, 4).int
        require(headerLen in 1..16384 && plain.size >= 4 + headerLen) { "加密帧头无效" }
        val header = JSONObject(String(plain, 4, headerLen, Charsets.UTF_8))
        val body = plain.copyOfRange(4 + headerLen, plain.size)
        return header to body
    }
}
