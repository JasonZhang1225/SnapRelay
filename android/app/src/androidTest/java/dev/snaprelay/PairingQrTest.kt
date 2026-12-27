package dev.snaprelay

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class PairingQrTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val id = "00000000-0000-4000-8000-000000000001"
    private val pin = "ab".repeat(32)
    private val fakeToken = "fixture-only-not-a-credential"

    private fun legacy() = JSONObject().put("ip", "100.64.0.20").put("port", "18765")
        .put("lan", "192.168.1.2").put("pin", pin).put("token", fakeToken)

    private fun current() = legacy().apply {
        remove("token")
        put("id", id).put("name", "测试 Mac").put("v", "2")
        put("code", "offline-code").put("lanPort", "18766")
    }

    // Pass actual PNG bytes through Android's gallery decoder. Never call Devices.pair or
    // submit a credential to a running receiver.
    private fun scan(payload: String, inverted: Boolean = false): String {
        val matrix = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 600, 600,
            mapOf(EncodeHintType.CHARACTER_SET to "UTF-8", EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M))
        val pixels = IntArray(matrix.width * matrix.height) { i ->
            if (matrix[i % matrix.width, i / matrix.width] != inverted) Color.BLACK else Color.WHITE
        }
        val image = Bitmap.createBitmap(pixels, matrix.width, matrix.height, Bitmap.Config.ARGB_8888)
        val file = File.createTempFile("qr-test-", ".png", context.cacheDir)
        try {
            file.outputStream().use { check(image.compress(Bitmap.CompressFormat.PNG, 100, it)) }
            return requireNotNull(decodeImage(context.contentResolver, Uri.fromFile(file)))
        } finally {
            image.recycle()
            file.delete()
        }
    }

    @Test fun migratedPreferencesMatchLegacyQr() {
        val sandbox = "qr-test-" + UUID.randomUUID()
        val prefs = context.getSharedPreferences(sandbox, Context.MODE_PRIVATE)
        try {
            assertNull(Devices.migratedDevice(prefs))
            val old = legacy()
            val scanned = Devices.parse(scan(old.toString()))
            val editor = prefs.edit()
            old.keys().forEach { editor.putString(it, old.getString(it)) }
            editor.apply()
            val migrated = requireNotNull(Devices.migratedDevice(prefs))
            assertTrue(migrated.id.startsWith("local-"))
            assertEquals(scanned, migrated.copy(id = ""))
            assertEquals("18766", migrated.lanPort)
            assertEquals(fakeToken, migrated.token)
            assertEquals(pin, migrated.pin)
        } finally {
            context.deleteSharedPreferences(sandbox)
        }
    }

    @Test fun newQrAndInvertedQrRequireConfirmation() {
        val real = context.getSharedPreferences("relay", Context.MODE_PRIVATE)
        fun trust() = real.all.filterKeys { it == "pin" || it == "token" }
        val before = trust()
        val paired = Devices.paired.value.map { it.pin to it.token }
        val payload = current().toString()
        val parsed = Devices.parse(scan(payload))
        assertEquals(parsed, Devices.parse(scan(payload, inverted = true)))
        assertEquals(id, parsed.id)
        assertEquals("测试 Mac", parsed.name)
        assertEquals("offline-code", parsed.code)
        assertTrue(parsed.token.isEmpty())
        assertEquals(pin, parsed.pin)
        // Boolean checks avoid printing stored credentials even when assertions fail.
        assertTrue(trust() == before)
        assertTrue(Devices.paired.value.map { it.pin to it.token } == paired)
    }

    @Test fun invalidCodesFailWithoutEchoingSecrets() {
        val invalid = listOf(
            scan("https://example.invalid/"), "{\"token\":\"$fakeToken\"",
            current().put("v", "99").toString(), current().put("id", "not-a-uuid").toString(),
            current().put("pin", "").toString(), current().put("token", fakeToken).toString(),
            legacy().put("ip", "127.0.0.1").toString()
        )
        for (code in invalid) {
            val error = runCatching { Devices.parse(code) }.exceptionOrNull()
            assertNotNull(error)
            assertFalse(error?.message.orEmpty().contains(fakeToken))
        }
    }
}
