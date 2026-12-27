@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package dev.snaprelay

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.*
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.snaprelay.R.drawable as I

@Composable internal fun DeviceList(paired: List<MacDevice>, active: MacDevice?, chosen: MacDevice?,
                                    vm: RelayModel, scan: () -> Unit, manual: () -> Unit, select: (String) -> Unit) {
    val nearby by Devices.nearby.collectAsStateWithLifecycle()
    val searching by Devices.scanning.collectAsStateWithLifecycle()
    val unknown = nearby.filter { d -> paired.none { it.id == d.id } }
    LaunchedEffect(Unit) { Devices.scan() }
    Section("已配对")
    if (paired.isEmpty()) Item(I.ic_mac, "还没有配对的 Mac", "从菜单栏展开配对二维码")
    else Rows {
        paired.forEach { d ->
            val count = d.relays.count { it.enabled }
            val sub = buildList {
                add(if (active == d) "当前接收设备" else "已配对")
                if (count > 0) add("$count 个中继")
                if (d.btEnabled && d.btAddress.isNotBlank()) add("蓝牙")
            }.joinToString(" · ")
            Item(I.ic_mac, d.name, sub, chosen == d, { select(d.id) }) { Symbol(I.ic_arrow) }
        }
    }
    Button(onClick = scan, modifier = Modifier.fillMaxWidth()) { Symbol(I.ic_qr); Text("  扫码添加设备") }
    OutlinedButton(onClick = manual, modifier = Modifier.fillMaxWidth()) { Symbol(I.ic_add); Text("  手动添加") }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Section("局域网发现")
        TextButton(onClick = { Devices.scan() }, enabled = !searching) { Text(if (searching) "搜索中…" else "刷新") }
    }
    if (searching) LinearProgressIndicator(Modifier.fillMaxWidth())
    if (unknown.isEmpty() && !searching)
        Item(I.ic_network, "未发现其他 Mac", "网络可能限制了组播。仍可扫码或通过 Tailscale / 中继连接。")
    if (unknown.isNotEmpty()) Rows {
        unknown.forEach { d ->
            Item(I.ic_mac, d.name, "尚未验证 · 扫码确认身份", onClick = scan) { Symbol(I.ic_qr) }
        }
    }
}

@Composable internal fun DeviceDetails(d: MacDevice?, active: MacDevice?, checks: Map<Pair<String, String>, String>,
                                       vm: RelayModel, scan: () -> Unit, back: () -> Unit) {
    val context = LocalContext.current
    if (d == null) {
        Page { Item(I.ic_devices, "添加接收设备", "配对后可分别测试局域网、Tailscale、VPS 中继和蓝牙延迟。") }
        return
    }
    var remove by rememberSaveable(d.id) { mutableStateOf(false) }
    var advanced by rememberSaveable(d.id) { mutableStateOf(false) }
    var showBtPicker by rememberSaveable(d.id) { mutableStateOf(false) }
    var bonded by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    val busy by vm.busy.collectAsStateWithLifecycle()
    val probeSize by vm.probeSize.collectAsStateWithLifecycle()
    val envState by NetworkEnv.state.collectAsStateWithLifecycle()
    val nowMs = remember(checks, envState, d.id, active) { System.currentTimeMillis() }
    LaunchedEffect(d.id) { NetworkEnv.detect(context) }

    val bgHint = if (envState.canBackgroundBandwidth) "空闲自动测 300KB" else "省流仅自动测延迟"
    val pathSub: (PathCandidate, Boolean, String?) -> String = { candidate, configured, status ->
        if (!configured) "未配置"
        else "${status ?: "尚未测试"}\n${PathRouter.describe(candidate, 500 * 1024, nowMs, envState.envKey)}"
    }

    val btPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            bonded = BluetoothTransport.bondedDevices(context)
            showBtPicker = true
        } else {
            vm.notice.value = "需要蓝牙连接权限才能选择已配对的 Mac"
        }
    }

    val openBtPicker = {
        if (Build.VERSION.SDK_INT >= 31 && !BluetoothTransport.hasConnectPermission(context)) {
            btPermLauncher.launch(Manifest.permission.BLUETOOTH_CONNECT)
        } else {
            bonded = BluetoothTransport.bondedDevices(context)
            showBtPicker = true
        }
    }

    key(d.id) {
        Page {
            Text(d.name, Modifier.padding(12.dp), style = MaterialTheme.typography.headlineSmall)
            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (active != d) Button(onClick = { Devices.select(d.id) }) { Text("设为接收设备") }
                FilledTonalButton(onClick = { vm.testAll(d, probeSize) }) { Symbol(I.ic_network); Text("  测试全部路径") }
            }
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 8.dp)) {
                ProbeSize.entries.forEachIndexed { idx, size ->
                    SegmentedButton(
                        selected = probeSize == size,
                        onClick = { vm.setProbeSize(size) },
                        shape = SegmentedButtonDefaults.itemShape(index = idx, count = ProbeSize.entries.size)
                    ) { Text(size.label, maxLines = 1, softWrap = false, style = MaterialTheme.typography.labelMedium) }
                }
            }
            Text("当前网络：${envState.label}（$bgHint）",
                Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Section("直连路径")
            Rows {
                val lanConfigured = d.lan.isNotEmpty() && d.pin.isNotEmpty()
                val lanCandidate = PathCandidate.Lan("https://${d.lan}:${d.lanPort}", d.pin)
                val lanStatus = checks[d.id to "lan"]
                Item(I.ic_network, "局域网 · HTTPS", pathSub(lanCandidate, lanConfigured, lanStatus)) {
                    TextButton(
                        onClick = { vm.testPath(d, lanCandidate) },
                        enabled = lanConfigured && lanStatus?.startsWith("正在测试") != true && lanStatus?.startsWith("测速中") != true
                    ) { Text("测试") }
                }
                HorizontalDivider(Modifier.padding(start = 56.dp))
                val tsConfigured = d.ip.isNotEmpty() && d.pin.matches(Regex("[a-f0-9]{64}"))
                val tsCandidate = PathCandidate.Tailscale("https://${d.ip}:${d.port}", d.pin)
                val tsStatus = checks[d.id to "ts"]
                val tsSubtitle = when {
                    d.ip.isNotEmpty() && !tsConfigured -> "缺少证书指纹，请重新配对以启用 HTTPS"
                    d.ip.isNotEmpty() && d.port == "18765" -> "检测到旧明文端口 18765，请重新配对或改为 18766"
                    else -> pathSub(tsCandidate, tsConfigured, tsStatus)
                }
                Item(I.ic_network, "Tailscale · HTTPS", tsSubtitle) {
                    TextButton(
                        onClick = { vm.testPath(d, tsCandidate) },
                        enabled = tsConfigured && tsStatus?.startsWith("正在测试") != true && tsStatus?.startsWith("测速中") != true
                    ) { Text("测试") }
                }
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Section("VPS 中继（端到端加密）")
                TextButton(onClick = { vm.syncRelays(d) }, enabled = !busy) { Text("从 Mac 同步") }
            }
            if (d.relays.isEmpty()) {
                Item(I.ic_network, "未配置自建中继", "可在不依赖 Tailscale 的情况下通过自有 VPS 加密转发。")
            } else Rows {
                d.relays.forEachIndexed { idx, relay ->
                    if (idx > 0) HorizontalDivider(Modifier.padding(start = 56.dp))
                    val candidate = PathCandidate.Relay(relay)
                    val rawStatus = checks[d.id to candidate.key]
                    val status = if (!relay.enabled) "已停用"
                    else pathSub(candidate, true, rawStatus)
                    Item(
                        I.ic_send, relay.name, status,
                        onClick = { vm.relayDraft.value = d.id to relay }
                    ) {
                        Row {
                            TextButton(
                                onClick = { vm.testPath(d, candidate) },
                                enabled = relay.enabled && rawStatus?.startsWith("正在测试") != true && rawStatus?.startsWith("测速中") != true
                            ) { Text("测试") }
                            Switch(relay.enabled, { vm.toggleRelay(d, relay.id, it) })
                        }
                    }
                }
            }
            OutlinedButton(
                onClick = { vm.relayDraft.value = d.id to RelayEndpoint() },
                modifier = Modifier.fillMaxWidth()
            ) { Symbol(I.ic_add); Text("  添加中继服务器") }

            Section("蓝牙离线兜底")
            Rows {
                val btReady = d.btEnabled && d.btAddress.isNotBlank()
                val btCandidate = PathCandidate.Bluetooth(d.btAddress)
                val btStatus = when {
                    d.btAddress.isBlank() -> "点击选择已配对的 Mac"
                    !d.btEnabled -> "已关闭 · ${d.btAddress}"
                    else -> pathSub(btCandidate, true, checks[d.id to "bt"] ?: d.btAddress)
                }
                Item(I.ic_devices, "蓝牙 RFCOMM", btStatus, onClick = openBtPicker) {
                    Row {
                        if (btReady) {
                            TextButton(
                                onClick = { vm.testPath(d, btCandidate) },
                                enabled = checks[d.id to "bt"]?.startsWith("正在测试") != true &&
                                    checks[d.id to "bt"]?.startsWith("测速中") != true
                            ) { Text("测试") }
                        }
                        Switch(
                            d.btEnabled,
                            { enabled ->
                                if (enabled && d.btAddress.isBlank()) openBtPicker()
                                else vm.setBluetooth(d, d.btAddress, enabled)
                            }
                        )
                    }
                }
            }

            Section("管理")
            Rows {
                Item(I.ic_qr, "重新配对", "扫描 Mac 上的新二维码", onClick = scan)
                Item(I.ic_settings, "高级详情", if (advanced) "收起" else "地址、端口与证书",
                    onClick = { advanced = !advanced }) { Symbol(I.ic_arrow) }
                if (advanced) {
                    Item(I.ic_info, "设备 ID", if (validId(d.id)) d.id else "等待验证 Mac 身份")
                    if (d.ip.isNotEmpty()) Item(I.ic_network, "Tailscale", "${d.ip}:${d.port}")
                    if (d.lan.isNotEmpty()) Item(I.ic_network, "局域网", "${d.lan}:${d.lanPort}")
                    if (d.pin.isNotEmpty()) Item(I.ic_check, "SHA-256", d.pin)
                    Item(I.ic_settings, "编辑连接信息", "Token · ••••••••", onClick = { vm.draft.value = d })
                }
            }
            TextButton(onClick = { remove = true }) { Text("取消配对", color = MaterialTheme.colorScheme.error) }
        }
    }

    if (showBtPicker) AlertDialog(
        onDismissRequest = { showBtPicker = false },
        title = { Text("选择已配对的蓝牙设备") },
        text = {
            if (bonded.isEmpty()) {
                Text("未找到已配对设备。请先在系统蓝牙设置中开启蓝牙并配对 Mac，同时在 Mac 端 SnapRelay 设置中开启蓝牙接收。")
            } else Column(Modifier.verticalScroll(rememberScrollState())) {
                bonded.forEach { (name, addr) ->
                    Item(I.ic_devices, name, addr, selected = d.btAddress == addr, onClick = {
                        vm.setBluetooth(d, addr, true)
                        showBtPicker = false
                    })
                }
            }
        },
        confirmButton = { TextButton(onClick = { showBtPicker = false }) { Text("关闭") } }
    )

    if (remove) AlertDialog(onDismissRequest = { remove = false }, title = { Text("取消与 ${d.name} 的配对？") },
        text = { Text("将从平板移除此设备的凭证。移除当前设备也会停止监听。") },
        confirmButton = { TextButton(onClick = {
            if (active == d) context.stopListening()
            Devices.remove(d.id)
            remove = false
            back()
        }) { Text("移除") } }, dismissButton = { TextButton(onClick = { remove = false }) { Text("取消") } })
}

@Composable internal fun PairDialogs(vm: RelayModel, paired: List<MacDevice>) {
    val draft by vm.draft.collectAsStateWithLifecycle()
    val relayDraft by vm.relayDraft.collectAsStateWithLifecycle()
    val confirm by vm.confirming.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    val notice by vm.notice.collectAsStateWithLifecycle()

    draft?.let { d ->
        var error by remember { mutableStateOf("") }
        ModalBottomSheet(onDismissRequest = { vm.draft.value = null },
            sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded))) {
            Column(Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(if (d.id.isBlank()) "手动添加 Mac" else "编辑连接信息", style = MaterialTheme.typography.headlineSmall)
                Text("至少填写一种连接方式。局域网需提供配对面板中的证书指纹。")
                Field("设备名称", d.name) { vm.draft.value = d.copy(name = it) }
                Field("Tailscale IPv4", d.ip) { vm.draft.value = d.copy(ip = it) }
                Field("Tailscale 端口", d.port) { vm.draft.value = d.copy(port = it) }
                Field("局域网 IPv4", d.lan) { vm.draft.value = d.copy(lan = it) }
                Field("HTTPS 端口", d.lanPort) { vm.draft.value = d.copy(lanPort = it) }
                Field("证书 SHA-256", d.pin) { vm.draft.value = d.copy(pin = it) }
                Field("Bearer Token", d.token, true) { vm.draft.value = d.copy(token = it) }
                if (error.isNotBlank() || notice.isNotBlank()) Text(error.ifBlank { notice }, color = MaterialTheme.colorScheme.error)
                Button(onClick = {
                    try { vm.confirming.value = d.checked() }
                    catch (e: IllegalArgumentException) { error = e.message.orEmpty() }
                }, modifier = Modifier.fillMaxWidth()) { Text("核对并继续") }
            }
        }
    }

    relayDraft?.let { (deviceId, r) ->
        val device = paired.find { it.id == deviceId }
        if (device != null) {
            val isExisting = device.relays.any { it.id == r.id }
            var error by remember(r.id) { mutableStateOf("") }
            ModalBottomSheet(onDismissRequest = { vm.relayDraft.value = null },
                sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded))) {
                Column(Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState()).padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(if (isExisting) "编辑中继服务器" else "添加中继服务器", style = MaterialTheme.typography.headlineSmall)
                    Text("截图通过 SR1（AES-256-GCM）端到端加密，中继无法解密或伪造内容。", style = MaterialTheme.typography.bodySmall)
                    Field("名称（如：香港 VPS）", r.name) { vm.relayDraft.value = deviceId to r.copy(name = it) }
                    Field("地址（如：https://relay.example.com）", r.url) { vm.relayDraft.value = deviceId to r.copy(url = it) }
                    Field("访问密钥（可选 X-Relay-Auth）", r.auth, true) { vm.relayDraft.value = deviceId to r.copy(auth = it) }
                    Field("证书 SHA-256（自签名 HTTPS 可选）", r.pin) { vm.relayDraft.value = deviceId to r.copy(pin = it) }
                    Field("优先级（数字越小越优先）", r.priority.toString()) {
                        vm.relayDraft.value = deviceId to r.copy(priority = it.toIntOrNull() ?: 0)
                    }
                    if (r.url.trim().startsWith("http://", ignoreCase = true)) {
                        Text("公网中继仅允许 HTTPS；http:// 仅限 127.0.0.1 / ::1 回环测试。", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                    if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
                    Button(onClick = {
                        try {
                            r.checked()
                            vm.saveRelay(device, r)
                        } catch (e: IllegalArgumentException) {
                            error = e.message.orEmpty()
                        }
                    }, modifier = Modifier.fillMaxWidth()) { Text("保存中继") }
                    if (isExisting) {
                        TextButton(onClick = {
                            vm.deleteRelay(device, r.id)
                            vm.relayDraft.value = null
                        }, modifier = Modifier.fillMaxWidth()) {
                            Text("删除此中继", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }

    confirm?.let { d ->
        val old = paired.find { it.id == d.id || d.pin.isNotEmpty() && it.pin == d.pin ||
            d.ip.isNotEmpty() && d.ip == it.ip && d.port == it.port }
        val dismiss = { if (!busy) vm.confirming.value = null }
        AlertDialog(onDismissRequest = dismiss, title = { Text(if (old == null) "信任这台 Mac？" else "更新已有配对？") },
            text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(d.name, style = MaterialTheme.typography.titleLarge)
                if (d.lan.isNotBlank()) Text("局域网  ${d.lan}:${d.lanPort}")
                if (d.ip.isNotBlank()) Text("Tailscale  ${d.ip}:${d.port}")
                if (d.pin.isNotBlank()) Text("SHA-256  ${d.pin}", style = MaterialTheme.typography.bodySmall)
                if (old != null) Text("确认后会覆盖 ${old.name} 的连接信息和凭证。", color = MaterialTheme.colorScheme.error)
                Text("请核对 Mac 上的配对信息。确认后，新截图将发送到这台设备。")
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
            } }, confirmButton = { TextButton(onClick = { vm.pair(d) }, enabled = !busy) { Text("确认并连接") } },
            dismissButton = { TextButton(onClick = dismiss, enabled = !busy) { Text("取消") } })
    }
}

@Composable private fun Field(label: String, value: String, secret: Boolean = false, change: (String) -> Unit) {
    OutlinedTextField(value, change, Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
        keyboardOptions = if (secret) KeyboardOptions(keyboardType = KeyboardType.Password) else KeyboardOptions.Default,
        visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None)
}
