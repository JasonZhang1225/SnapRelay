package dev.snaprelay

import android.os.FileObserver
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import java.io.*
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Runs under su in the installed APK. No commands, paths or credentials are accepted from stdin.
 * Closing the parent's pipe ends this process. Output is a length-framed, private pipe.
 */
object RootReader {
    const val MAGIC = 0x534E5032
    private val pattern = Regex("""^\.pending-\d+-(Screenshot_[^/]{1,220}\.(?:jpe?g|png|webp))$""", RegexOption.IGNORE_CASE)
    private val worker = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }
    private val out = DataOutputStream(BufferedOutputStream(FileOutputStream(FileDescriptor.out)))
    private val observers = mutableListOf<FileObserver>()

    private class Watch(val dir: File) : FileObserver(dir, CREATE or CLOSE_WRITE or MOVED_FROM or DELETE) {
        private val created = mutableMapOf<String,Long>()
        private val revisions = mutableMapOf<String,Long>()
        private var revision = 0L
        @Synchronized override fun onEvent(event: Int, path: String?) {
            val file = path ?: return
            val name = pattern.matchEntire(file)?.groupValues?.get(1) ?: return
            if (event == CREATE) {
                created[file] = SystemClock.elapsedRealtime()
                return
            }
            val since = created[file] ?: return
            if (event != CLOSE_WRITE) {
                created.remove(file)
                revisions.remove(file)
                return
            }
            val version = ++revision
            revisions[file] = version
            val closed = SystemClock.elapsedRealtime()
            worker.schedule({
                if (synchronized(this) { revisions[file] != version }) return@schedule
                try {
                    val src = File(dir, file)
                    val fd = Os.open(src.path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK, 0)
                    val bytes = FileInputStream(fd).use { input ->
                        try {
                            val st = Os.fstat(fd)
                            if (!OsConstants.S_ISREG(st.st_mode) || st.st_size !in 32L..33554432L) return@schedule
                            val data = ByteArray(st.st_size.toInt())
                            DataInputStream(input).readFully(data)
                            if (input.read() != -1) return@schedule
                            data
                        } finally { Os.close(fd) }
                    }
                    // Reject incomplete/partial images. HyperOS closes the empty file,
                    // then the JPEG, then a second write with EXIF metadata.
                    if (bytes[0] == 0xff.toByte() &&
                        (bytes[bytes.lastIndex-1] != 0xff.toByte() || bytes.last() != 0xd9.toByte())) return@schedule
                    synchronized(this) {
                        if (revisions[file] != version || src.length() != bytes.size.toLong()) return@schedule
                        created.remove(file)
                        revisions.remove(file)
                    }
                    out.writeUTF(name)
                    out.writeLong(since)
                    out.writeLong(closed)
                    out.writeInt(bytes.size)
                    out.write(bytes)
                    out.flush()
                } catch (_: Exception) { /* The normal MediaStore path remains active. */ }
            }, 35, TimeUnit.MILLISECONDS)
        }
    }

    @JvmStatic fun main(args: Array<String>) {
        check(Os.getuid() == 0)
        for (folder in listOf("DCIM/Screenshots", "Pictures/Screenshots")) {
            val dir = File("/data/media/0", folder)
            if (dir.isDirectory && dir.canonicalPath == dir.path && dir.canRead())
                observers.add(Watch(dir).apply { startWatching() })
        }
        check(observers.isNotEmpty())
        out.writeInt(MAGIC)
        out.flush()
        try { System.`in`.read() } finally {
            observers.forEach { it.stopWatching() }
            worker.shutdownNow()
            // app_process owns additional ART threads. Exit even if the service
            // was killed during an update and could not call destroy().
            kotlin.system.exitProcess(0)
        }
    }
}
