package dev.snaprelay

import android.content.ContentUris
import android.content.Context
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.provider.MediaStore.Images.Media as Images
import java.util.concurrent.Executors

class MediaStoreScreenshotSource(private val context: Context) : ScreenshotSource {
    private val main = Handler(Looper.getMainLooper())
    private val scanner = Executors.newSingleThreadExecutor()
    private val resolver = context.contentResolver
    private val images = Images.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
    private var started = 0L
    private var generation = 0L
    private var lastId = -1L
    private var listening = false
    private lateinit var onShot: (Screenshot) -> Unit
    private lateinit var onError: (String) -> Unit
    private val scan = Runnable { findLatest() }
    private var batch: SnapTrace? = null
    private val observer = object : ContentObserver(main) {
        override fun onChange(selfChange: Boolean) {
            if (!listening) return
            // Both volume aliases may notify for one insert. Time from the first
            // callback in this burst and retain that ID through HTTP retries.
            if (batch == null) batch = SnapTrace().apply { mark("media_changed") }
            if (!main.hasCallbacks(scan)) main.postDelayed(scan, 150)
        }
    }

    override fun start(onShot: (Screenshot) -> Unit, onError: (String) -> Unit) {
        this.onShot = onShot
        this.onError = onError
        val permission = if (Build.VERSION.SDK_INT >= 33) "android.permission.READ_MEDIA_IMAGES"
                         else "android.permission.READ_EXTERNAL_STORAGE"
        if (context.checkSelfPermission(permission) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            throw SecurityException("请允许访问所有照片")
        started = System.currentTimeMillis() / 1000
        generation = MediaStore.getGeneration(context, MediaStore.VOLUME_EXTERNAL_PRIMARY)
        resolver.registerContentObserver(images, true, observer)
        listening = true
        resolver.registerContentObserver(Images.EXTERNAL_CONTENT_URI, true, observer)
        main.postDelayed(scan, 150) // Close the registration gap without polling.
    }

    private fun findLatest() {
        val trace = batch
        batch = null
        val floor = generation
        scanner.execute {
            try {
                // Keep the lower bound until publication. IS_PENDING rows can become
                // visible later, even when unrelated files have already changed.
                val projection = arrayOf(Images._ID, Images.GENERATION_ADDED, Images.DATE_ADDED, Images.RELATIVE_PATH, Images.DISPLAY_NAME)
                val paths = listOf("DCIM", "Pictures").flatMap { root ->
                    listOf("Screenshots", "Screenshot", "截屏", "屏幕截图").map { "$root/$it/" }
                }
                val where = """generation_added >= ? AND date_added >= ? AND is_pending = 0
                    AND is_trashed = 0 AND _size > 0 AND _display_name NOT LIKE '.%'
                    AND mime_type IN ('image/png','image/jpeg','image/webp')"""
                val recent = maxOf(started, System.currentTimeMillis() / 1000 - 60)
                val args = arrayOf(floor.toString(), recent.toString())
                resolver.query(images, projection, where, args, "generation_added DESC, _id DESC")?.use {
                    while (it.moveToNext()) {
                        val path = it.getString(3)
                        if (paths.any { dir -> dir.equals(path, ignoreCase = true) }) break
                    }
                    if (it.isAfterLast || it.count == 0) return@use
                    val id = it.getLong(0)
                    val gen = it.getLong(1)
                    val added = it.getLong(2)
                    val name = it.getString(4)
                    main.post {
                        if (!listening || gen < generation || (gen == generation && id <= lastId)) return@post
                        if (lastId < 0 && gen == generation) return@post
                        generation = gen
                        lastId = id
                        val age = (System.currentTimeMillis() - added * 1000).coerceAtLeast(0)
                        if (age < 60_000) {
                            val timing = trace ?: SnapTrace().apply { mark("media_initial_scan") }
                            onShot(Screenshot(ContentUris.withAppendedId(images, id), timing, 60_000 - age, name))
                        }
                    }
                }
            } catch (e: Exception) {
                main.post { if (listening) onError("读取截图失败 · ${e.message}") }
            }
        }
    }

    override fun close() {
        if (listening) resolver.unregisterContentObserver(observer)
        listening = false
        main.removeCallbacksAndMessages(null)
        scanner.shutdownNow()
    }
}
