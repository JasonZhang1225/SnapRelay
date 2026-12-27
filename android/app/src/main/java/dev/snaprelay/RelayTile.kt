package dev.snaprelay

import android.Manifest.permission.*
import android.app.PendingIntent
import android.content.*
import android.content.pm.PackageManager.PERMISSION_GRANTED
import android.os.Build.VERSION.SDK_INT
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

internal val imagePermission get() = if (SDK_INT >= 33) READ_MEDIA_IMAGES else READ_EXTERNAL_STORAGE
internal val Context.prefs get() = getSharedPreferences("relay", Context.MODE_PRIVATE)
internal val Context.running get() = prefs.getBoolean("running", false)
internal val Context.canRead get() = checkSelfPermission(imagePermission) == PERMISSION_GRANTED
internal val Context.service get() = Intent(this, RelayService::class.java)

internal fun Context.stopListening() {
    prefs.edit().putBoolean("listenWanted", false).apply()
    stopService(service)
}

class RelayTile : TileService() {
    internal val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> update() }
    private fun update() {
        qsTile?.apply {
            state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            updateTile()
        }
    }
    override fun onStartListening() {
        super.onStartListening()
        prefs.registerOnSharedPreferenceChangeListener(listener)
        update()
    }
    override fun onStopListening() {
        prefs.unregisterOnSharedPreferenceChangeListener(listener)
        super.onStopListening()
    }
    override fun onClick() {
        super.onClick()
        if (running) stopListening()
        else if (canRead && (prefs.getBoolean("hasPairedDevice", false) || !prefs.getString("token", "").isNullOrBlank())) {
            try { startForegroundService(service) } catch (_: IllegalStateException) { openSettingsPage() }
        } else openSettingsPage()
    }
    @Suppress("DEPRECATION")
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated") // Intent overload only on API 30–33.
    private fun openSettingsPage() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        else startActivityAndCollapse(intent)
    }
}

// A force-stop may skip Service.onDestroy. The service runs in this same process.
class RelayApp : android.app.Application() {
    override fun onCreate() {
        super.onCreate()
        if (System.getProperty("http.maxConnections") == null) {
            System.setProperty("http.maxConnections", "8")
        }
        Devices.init(this)
        if (running) prefs.edit().putBoolean("running", false).apply()
    }
}
