package dev.snaprelay

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import java.util.concurrent.TimeUnit

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val prefs = context.getSharedPreferences("relay", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("autoStart", false) || !prefs.getBoolean("listenWanted", false) ||
            prefs.getBoolean("running", false) ||
            (!prefs.getBoolean("hasPairedDevice", false) && prefs.getString("token", "").isNullOrBlank())) return
        try {
            context.startForegroundService(Intent(context, RelayService::class.java))
        } catch (e: RuntimeException) {
            prefs.edit().putString("result", "系统未允许开机恢复，请手动开启监听 · ${e.javaClass.simpleName}").apply()
        }
    }
}

object KeepAlive {
    fun exempt(context: Context): Boolean =
        context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)

    // Called only after the user confirms an explicit change for this package.
    fun changeExemption(context: Context, add: Boolean): String {
        val op = if (add) "+dev.snaprelay" else "-dev.snaprelay"
        return try {
            val process = ProcessBuilder("su", "-c", "/system/bin/cmd deviceidle whitelist $op")
                .redirectErrorStream(true).start()
            process.outputStream.close()
            try {
                if (!process.waitFor(25, TimeUnit.SECONDS)) {
                    process.destroyForcibly()
                    "Root 请求超时，请检查授权"
                } else if (process.exitValue() != 0) {
                    "操作失败，请检查 Root 授权"
                } else if (exempt(context) == add) {
                    if (add) "已加入 Doze 白名单" else "已移出 Doze 白名单"
                } else {
                    "系统未确认更改，请检查省电设置"
                }
            } finally {
                process.inputStream.close()
            }
        } catch (_: Exception) {
            "无法调用 Root，请使用系统省电设置"
        }
    }

    fun openSettings(activity: Activity, autoStart: Boolean) {
        val pkg = activity.packageName
        val candidates = if (autoStart) listOf(
            Intent("miui.intent.action.OP_AUTO_START").setPackage("com.miui.securitycenter"),
            Intent().setClassName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity")
        ) else listOf(
            Intent("miui.intent.action.HIDDEN_APPS_CONFIG_ACTIVITY").setPackage("com.miui.powerkeeper")
                .putExtra("package_name", pkg).putExtra("package_label", "SnapRelay"),
            Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        )
        val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))
        for (target in candidates + details) {
            try {
                activity.startActivity(target)
                return
            } catch (_: RuntimeException) {
                // OEM activities may be absent or restricted to system callers.
            }
        }
        Toast.makeText(activity, "请在系统设置中打开 SnapRelay 应用详情", Toast.LENGTH_LONG).show()
    }
}
