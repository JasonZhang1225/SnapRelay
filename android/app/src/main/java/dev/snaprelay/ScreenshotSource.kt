package dev.snaprelay

import android.net.Uri
import android.os.SystemClock
import android.util.Log
import java.util.UUID

/** One instance per listening session. All callbacks run on the main thread.
 * A future capture bridge can supply a readable content URI without handling HTTP.
 */
interface ScreenshotSource : AutoCloseable {
    fun start(onShot: (Screenshot) -> Unit, onError: (String) -> Unit)
}

data class Screenshot(val uri: Uri, val trace: SnapTrace, val lifetimeMs: Long = 60_000,
                      val name: String? = null, val bytes: ByteArray? = null)

class SnapTrace(private val start: Long = SystemClock.elapsedRealtime()) {
    val id = UUID.randomUUID().toString()

    fun mark(event: String, details: String = "") {
        val epoch = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime() - start
        Log.i("SnapRelay", "event=$event id=$id epoch_ms=$epoch elapsed_ms=$elapsed $details")
    }
}
