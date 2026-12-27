package dev.snaprelay

import android.app.Application
import android.content.SharedPreferences
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

data class RelayState(
    val listening: Boolean, val root: Boolean, val source: String, val compress: Boolean,
    val boot: Boolean, val dynamic: Boolean, val exempt: Boolean, val result: String,
    val records: List<String>
)

class RelayModel(private val app: Application) : AndroidViewModel(app) {
    private val store = app.prefs
    private fun read() = with(store) {
        RelayState(app.running, getBoolean("rootSource", false), getString("sourceStatus", "").orEmpty(),
            getBoolean("compress", false), getBoolean("autoStart", false), getBoolean("dynamic", true),
            KeepAlive.exempt(app), getString("result", "").orEmpty(),
            getString("records", "").orEmpty().lines().filter(String::isNotBlank))
    }
    val state = MutableStateFlow(read())
    // Keyed by (device.id to candidate.key), e.g., "lan", "ts", "relay:<id>", "bt".
    val checks = MutableStateFlow<Map<Pair<String, String>, String>>(emptyMap())
    val probeSize = MutableStateFlow(ProbeSize.KB300)
    val draft = MutableStateFlow<MacDevice?>(null)
    val relayDraft = MutableStateFlow<Pair<String, RelayEndpoint>?>(null)
    val confirming = MutableStateFlow<MacDevice?>(null)
    val busy = MutableStateFlow(false)
    val notice = MutableStateFlow("")
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> refresh() }
    init { store.registerOnSharedPreferenceChangeListener(listener) }
    override fun onCleared() { store.unregisterOnSharedPreferenceChangeListener(listener) }
    fun refresh() { state.value = read() }
    fun toggle(key: String, value: Boolean) { store.edit().putBoolean(key, value).apply() }
    fun setPathMode(mode: PathMode) {
        Devices.setPathMode(mode)
        notice.value = "选路策略已切换为「${mode.label}」"
    }
    fun setHedging(enabled: Boolean) {
        Devices.setHedging(enabled)
        notice.value = if (enabled) "已开启错峰竞速" else "已关闭错峰竞速"
    }
    fun doze(add: Boolean) = viewModelScope.launch {
        notice.value = withContext(Dispatchers.IO) { KeepAlive.changeExemption(app, add) }
        refresh()
    }
    fun parse(raw: String) {
        try { confirming.value = Devices.parse(raw) }
        catch (_: Exception) { notice.value = "无法识别配对信息，请扫描 SnapRelay 二维码" }
    }
    fun pair(device: MacDevice) {
        if (busy.value) return
        busy.value = true
        viewModelScope.launch {
            try {
                val saved = Devices.pair(device)
                draft.value = null
                confirming.value = null
                notice.value = "已保存 ${saved.name}，正在测试连接"
                testAll(saved)
            } catch (e: Exception) {
                notice.value = e.message ?: "配对失败，请重新扫码"
                confirming.value = null
            } finally { busy.value = false }
        }
    }

    fun syncRelays(device: MacDevice) = viewModelScope.launch {
        if (busy.value) return@launch
        busy.value = true
        try {
            val count = Devices.syncRelaysFromMac(device)
            notice.value = if (count == 0) "Mac 当前未配置已启用的中继服务器" else "已从 Mac 同步 $count 个中继服务器"
            Devices.paired.value.find { it.id == device.id }?.let { testAll(it) }
        } catch (e: Exception) {
            notice.value = "同步失败 · ${e.message ?: "请检查网络"}"
        } finally { busy.value = false }
    }

    fun saveRelay(device: MacDevice, relay: RelayEndpoint) {
        val checked = try { relay.checked() } catch (e: IllegalArgumentException) {
            notice.value = e.message ?: "中继配置无效"
            return
        }
        val list = if (device.relays.any { it.id == checked.id }) {
            device.relays.map { if (it.id == checked.id) checked else it }
        } else device.relays + checked
        Devices.updateDevice(device.copy(relays = list))
        PathRouter.resetKey("relay:${checked.id}")
        relayDraft.value = null
        notice.value = "已保存中继「${checked.name}」"
    }

    fun toggleRelay(device: MacDevice, relayId: String, enabled: Boolean) {
        val list = device.relays.map { if (it.id == relayId) it.copy(enabled = enabled) else it }
        Devices.updateDevice(device.copy(relays = list))
        if (enabled) PathRouter.resetKey("relay:$relayId")
    }

    fun deleteRelay(device: MacDevice, relayId: String) {
        Devices.updateDevice(device.copy(relays = device.relays.filterNot { it.id == relayId }))
        checks.update { it - (device.id to "relay:$relayId") }
    }

    fun setBluetooth(device: MacDevice, address: String, enabled: Boolean) {
        runCatching { Devices.updateDevice(device.copy(btAddress = address, btEnabled = enabled)) }
            .onSuccess {
                PathRouter.resetKey("bt")
                if (!enabled) checks.update { it - (device.id to "bt") }
            }
            .onFailure { notice.value = it.message ?: "蓝牙设置无效" }
    }

    private val probes = mutableMapOf<Pair<String, String>, Job>()
    fun setProbeSize(size: ProbeSize) { probeSize.value = size }
    fun testAllRtt(device: MacDevice) {
        val all = PathRouter.candidates(device)
        all.forEach { testPathBytes(device, it, 0, "延迟", ProbeSource.MANUAL_RTT) }
    }

    fun testAll(device: MacDevice, size: ProbeSize = probeSize.value) {
        val all = PathRouter.candidates(device)
        all.forEach { testPath(device, it, size) }
    }

    fun testPath(device: MacDevice, candidate: PathCandidate, size: ProbeSize = probeSize.value) {
        testPathBytes(device, candidate, size.bytes, size.label, ProbeSource.MANUAL_BW)
    }

    private fun testPathBytes(
        device: MacDevice,
        candidate: PathCandidate,
        sizeBytes: Int,
        label: String,
        source: ProbeSource
    ) {
        val key = device.id to candidate.key
        probes[key]?.cancel()
        checks.update { it + (key to if (sizeBytes == 0) "正在测试…" else "测速中 ($label)…") }
        probes[key] = viewModelScope.launch {
            val result = try { Devices.probe(app, device, candidate, sizeBytes, source) }
                catch (e: Exception) { e.message ?: "连接失败" }
            ensureActive()
            checks.update { it + (key to result) }
        }
    }
}
