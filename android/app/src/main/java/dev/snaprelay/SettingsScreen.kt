package dev.snaprelay

import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.activity.compose.LocalActivity
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.snaprelay.R.drawable as I

private val categories = listOf("截图监听", "网络与传输", "后台运行", "外观", "运行日志", "关于")
private val symbols = listOf(I.ic_root, I.ic_network, I.ic_battery, I.ic_palette, I.ic_history, I.ic_info)

@Composable internal fun SettingsList(ui: RelayState, selected: Int, show: (Int) -> Unit) {
    val pathMode by Devices.pathMode.collectAsStateWithLifecycle()
    val labels = listOf(
        if (ui.root) "Root 增强" else "MediaStore",
        "${pathMode.label} · ${if (ui.compress) "弱网压缩" else "原图"}",
        "自启动与电池优化",
        "动态取色与深浅模式",
        "最近 10 次同步",
        "SnapRelay 0.7.0"
    )
    Rows {
        categories.forEachIndexed { i, name ->
            Item(symbols[i], name, labels[i], selected == i, { show(i) }) { Symbol(I.ic_arrow) }
        }
    }
}

@Composable internal fun SettingsDetails(index: Int, ui: RelayState, vm: RelayModel) {
    val context = LocalActivity.current ?: return
    val pathMode by Devices.pathMode.collectAsStateWithLifecycle()
    val hedging by Devices.hedging.collectAsStateWithLifecycle()
    var prompt by rememberSaveable { mutableStateOf(false) }
    key(index) {
        Page {
            Text(categories[index], Modifier.padding(12.dp), style = MaterialTheme.typography.headlineSmall)
            when (index) {
                0 -> Rows {
                    Item(I.ic_root, "Root 增强", if (ui.listening) "暂停监听后可更改" else "读取已写完的隐藏截图，减少等待") {
                        Switch(ui.root, { vm.toggle("rootSource", it) }, enabled = !ui.listening)
                    }
                    Item(I.ic_info, if (ui.listening) ui.source else "MediaStore 兼容模式始终可用",
                        "增强模式可能在悬浮缩略图消失前发送原图。之后编辑或删除不会撤回。")
                }
                1 -> {
                    Section("选路策略")
                    Rows {
                        PathMode.entries.forEachIndexed { idx, mode ->
                            if (idx > 0) HorizontalDivider(Modifier.padding(start = 56.dp))
                            val desc = when (mode) {
                                PathMode.AUTO -> "局域网优先，按当前网络环境的历史延迟、速度与稳定性自动选路，蓝牙兜底"
                                PathMode.DIRECT_FIRST -> "局域网 → Tailscale → VPS 中继 → 蓝牙"
                                PathMode.RELAY_FIRST -> "VPS 中继优先 → 局域网 → Tailscale → 蓝牙"
                                PathMode.BLUETOOTH_FIRST -> "蓝牙优先 → 局域网 → Tailscale → VPS 中继"
                            }
                            Item(I.ic_network, mode.label, desc, selected = pathMode == mode, onClick = { vm.setPathMode(mode) }) {
                                RadioButton(selected = pathMode == mode, onClick = { vm.setPathMode(mode) })
                            }
                        }
                    }
                    Section("传输")
                    Rows {
                        Item(I.ic_network, "错峰竞速", "首选路径慢于预期时并行拉起备用路径（最多 2 路），先到先写入并立即取消另一路。") {
                            Switch(hedging, { vm.setHedging(it) })
                        }
                        HorizontalDivider(Modifier.padding(start = 56.dp))
                        Item(I.ic_send, "弱网压缩", "默认传原图。开启后尝试同分辨率 WebP，至少节省 10% 时使用。") {
                            Switch(ui.compress, { vm.toggle("compress", it) })
                        }
                    }
                }
                2 -> Rows {
                    Item(I.ic_play, "重启后恢复监听", "仅在关机前已开启时恢复") {
                        Switch(ui.boot, { vm.toggle("autoStart", it) })
                    }
                    Item(I.ic_battery, "Doze 白名单", if (ui.exempt) "已加入" else "未加入") {
                        TextButton(onClick = { prompt = true }) { Text(if (ui.exempt) "移出" else "加入") }
                    }
                    Item(I.ic_settings, "自启动设置", "允许系统在开机时启动 SnapRelay", onClick = { KeepAlive.openSettings(context, true) })
                    Item(I.ic_battery, "省电策略", "建议设为无限制", onClick = { KeepAlive.openSettings(context, false) })
                    Item(I.ic_info, "照片访问权限", if (context.canRead) "已允许读取所有照片" else "未授予完整访问权限",
                        onClick = { context.startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            android.net.Uri.parse("package:${context.packageName}"))) })
                }
                3 -> Rows {
                    Item(I.ic_palette, "动态取色", "跟随系统壁纸配色，关闭后使用蓝色与薄荷绿") {
                        Switch(ui.dynamic, { vm.toggle("dynamic", it) }, enabled = Build.VERSION.SDK_INT >= 31)
                    }
                    Item(I.ic_settings, "深浅模式", "跟随系统")
                }
                4 -> History(ui)
                5 -> Rows {
                    Item(I.ic_info, "SnapRelay 0.7.0", "LAN / Tailscale 统一使用固定证书 HTTPS，支持多 VPS 端到端加密中继与蓝牙离线兜底。")
                    Item(I.ic_check, "隐私与存储", "仅记录元数据，不保留截图副本。长期凭据由 Android Keystore 本地加密保护。")
                }
            }
        }
    }
    if (prompt) AlertDialog(onDismissRequest = { prompt = false }, title = { Text("使用 Root 更改 Doze 白名单？") },
        text = { Text(if (ui.exempt) "移出后，系统休眠时可能限制网络。" else "加入后休眠期间可继续联网，可能增加耗电。") },
        confirmButton = { TextButton(onClick = { prompt = false; vm.doze(!ui.exempt) }) { Text("确认") } },
        dismissButton = { TextButton(onClick = { prompt = false }) { Text("取消") } })
}
