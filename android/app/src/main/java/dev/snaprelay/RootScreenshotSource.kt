package dev.snaprelay

import android.content.Context
import android.net.Uri
import android.graphics.ImageDecoder
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import java.io.DataInputStream
import kotlin.concurrent.thread

/** Both sources are active. An early file and its published row share the same final name. */
class RootScreenshotSource(private val context: Context) : ScreenshotSource {
    private val fallback = MediaStoreScreenshotSource(context)
    private val main = Handler(Looper.getMainLooper())
    private val seen = LinkedHashSet<String>()
    @Volatile private var closed = false
    @Volatile private var process: Process? = null
    private val prefs = context.getSharedPreferences("relay", Context.MODE_PRIVATE)
    private fun state(value: String) {
        if (!closed) prefs.edit().putString("sourceStatus",value).apply()
    }
    override fun start(onShot: (Screenshot)->Unit, onError: (String)->Unit) {
        fun deliver(shot: Screenshot) {
            if (closed) return
            val name = shot.name
            if (name != null && !seen.add(name)) {
                shot.trace.mark("duplicate_source_skipped")
                return
            }
            if (seen.size > 128) seen.remove(seen.first())
            onShot(shot)
        }
        fallback.start(::deliver,onError)
        state("正在请求 Root · MediaStore 已启用")
        thread(name="SnapRelayRoot") {
            try {
                val apk = context.applicationInfo.sourceDir
                require(!apk.contains("'"))
                val p = ProcessBuilder("su","-c","export CLASSPATH='$apk'; exec /system/bin/app_process /system/bin --nice-name=snaprelay-reader dev.snaprelay.RootReader")
                    .redirectError(ProcessBuilder.Redirect.to(java.io.File("/dev/null"))).start()
                process = p
                if (closed) { p.outputStream.close(); p.destroy(); return@thread }
                DataInputStream(p.inputStream.buffered()).use { input ->
                    check(input.readInt() == RootReader.MAGIC)
                    main.post { state("Root 增强已就绪 · MediaStore 兜底") }
                    Log.i("SnapRelay","event=root_ready")
                    while (!closed) {
                        val name = input.readUTF()
                        val created = input.readLong()
                        val finished = input.readLong()
                        val n = input.readInt()
                        require(n in 32..33554432)
                        val bytes = ByteArray(n)
                        input.readFully(bytes)
                        // Decode in the unprivileged app, never as root.
                        try {
                            ImageDecoder.decodeBitmap(ImageDecoder.createSource(java.nio.ByteBuffer.wrap(bytes))) { d,info,_ ->
                                d.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                                require(info.size.width.toLong() * info.size.height <= 12000000)
                                // Validate through the final scanline without allocating a full-size
                                // bitmap. Only the original, unchanged file bytes enter the pipe.
                                d.setTargetSampleSize(4)
                            }.recycle()
                        } catch (_: Exception) { continue }
                        val age = SystemClock.elapsedRealtime() - created
                        if (age !in 0..59999) continue
                        val trace = SnapTrace(created)
                        trace.mark("root_decoded","write_ms=${finished-created} bytes=$n")
                        main.post { deliver(Screenshot(Uri.EMPTY,trace,60000-age,name,bytes)) }
                    }
                }
            } catch (e: Exception) {
                if (!closed) Log.w("SnapRelay","event=root_unavailable reason=${e.javaClass.simpleName}")
            } finally {
                runCatching { process?.outputStream?.close() }
                process?.destroy()
                main.post { state("Root 不可用 · 已回退 MediaStore，请检查授权并重新开启") }
            }
        }
    }
    override fun close() {
        closed = true
        fallback.close()
        main.removeCallbacksAndMessages(null)
        runCatching { process?.outputStream?.close() }
        process?.destroy()
    }
}
