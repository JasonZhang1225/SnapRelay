@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
    androidx.compose.material3.adaptive.ExperimentalMaterial3AdaptiveApi::class,
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package dev.snaprelay

import android.Manifest.permission.*
import android.content.Intent
import android.content.pm.PackageManager.PERMISSION_GRANTED
import android.os.Build.VERSION.SDK_INT
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.*
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.activity.viewModels
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfoV2
import androidx.compose.material3.adaptive.layout.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.*
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.*
import dev.snaprelay.R.drawable as IconId

class MainActivity : ComponentActivity() {
    private val model by viewModels<RelayModel>()
    private val permissions = registerForActivityResult(RequestMultiplePermissions()) {
        if (canRead && Devices.active.value != null) startForegroundService(service)
        else model.notice.value = "请在应用权限中允许访问所有照片，以便读取新截图"
    }
    private val image = registerForActivityResult(OpenDocument()) { uri ->
        if (uri != null && Devices.active.value != null)
            startForegroundService(service.setAction("SEND").setData(uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
    }
    private fun toggle() {
        if (running) return stopListening()
        val needed = buildList {
            if (!canRead) {
                add(imagePermission)
                if (SDK_INT >= 34) add(READ_MEDIA_VISUAL_USER_SELECTED)
            }
            if (SDK_INT >= 33 && checkSelfPermission(POST_NOTIFICATIONS) != PERMISSION_GRANTED)
                add(POST_NOTIFICATIONS)
        }
        if (needed.isEmpty()) startForegroundService(service) else permissions.launch(needed.toTypedArray())
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val ui by model.state.collectAsStateWithLifecycle()
            val dark = isSystemInDarkTheme()
            val scheme = when {
                SDK_INT >= 31 && ui.dynamic -> if (dark) dynamicDarkColorScheme(this) else dynamicLightColorScheme(this)
                dark -> darkColorScheme(primary = Color(0xffb5c4ff), secondary = Color(0xff84dbc1),
                    primaryContainer = Color(0xff223e83), secondaryContainer = Color(0xff005141))
                else -> expressiveLightColorScheme().copy(primary = Color(0xff304cb5), secondary = Color(0xff006b57),
                    primaryContainer = Color(0xffdce3ff), secondaryContainer = Color(0xffa4f4d9))
            }
            MaterialExpressiveTheme(colorScheme = scheme, motionScheme = MotionScheme.expressive()) {
                RelayUI(model, ui, ::toggle) { image.launch(arrayOf("image/jpeg","image/png","image/webp")) }
            }
        }
    }
}

@Composable internal fun Symbol(id: Int, label: String? = null, modifier: Modifier = Modifier) =
    Icon(painterResource(id), label, modifier)

@Composable internal fun Section(title: String) {
    Text(title, Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
        style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
}

@Composable internal fun Rows(content: @Composable ColumnScope.() -> Unit) {
    Surface(shape = MaterialTheme.shapes.extraLarge, color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth(), content = content)
    }
}

@Composable internal fun Item(icon: Int, title: String, subtitle: String = "", selected: Boolean = false,
                              onClick: (() -> Unit)? = null, trailing: (@Composable () -> Unit)? = null) {
    val colors = MaterialTheme.colorScheme
    val palette = ListItemDefaults.colors(containerColor = if (selected) colors.secondaryContainer else Color.Transparent,
        leadingIconColor = colors.primary)
    val supporting: (@Composable () -> Unit)? = if (subtitle.isBlank()) null else { { Text(subtitle) } }
    if (onClick == null) ListItem(leadingContent = { Symbol(icon) }, trailingContent = trailing,
        supportingContent = supporting, colors = palette) { Text(title) }
    else ListItem(onClick, leadingContent = { Symbol(icon) }, trailingContent = trailing,
        supportingContent = supporting, colors = palette) { Text(title) }
}

@Composable internal fun Page(content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        content()
        Spacer(Modifier.height(20.dp))
    }
}

@Composable private fun RelayUI(vm: RelayModel, ui: RelayState, toggle: () -> Unit, send: () -> Unit) {
    val info = currentWindowAdaptiveInfoV2()
    val rail = info.windowSizeClass.isWidthAtLeastBreakpoint(600)
    val directive = calculatePaneScaffoldDirective(info)
    val wide = directive.maxHorizontalPartitions > 1
    val active by Devices.active.collectAsStateWithLifecycle()
    val credError by Devices.credentialError.collectAsStateWithLifecycle()
    val checks by vm.checks.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var device by rememberSaveable { mutableStateOf<String?>(null) }
    var setting by rememberSaveable { mutableIntStateOf(-1) }
    var scanning by rememberSaveable { mutableStateOf(false) }
    val notice by vm.notice.collectAsStateWithLifecycle()
    val snack = remember { SnackbarHostState() }
    val holder = rememberSaveableStateHolder()
    val haptic = LocalHapticFeedback.current
    val paired by Devices.paired.collectAsStateWithLifecycle()
    val chosen = paired.find { it.id == device } ?: active
    val detail = when (tab) { 1 -> device != null; 2 -> setting >= 0; else -> false }
    val scan = { scanning = true }
    val manual = { vm.draft.value = MacDevice() }
    val back = { device = null; setting = -1 }
    LifecycleResumeEffect(active) {
        vm.refresh()
        active?.let { vm.testAllRtt(it) }
        onPauseOrDispose {}
    }
    LaunchedEffect(notice) {
        if (notice.isNotBlank()) {
            snack.showSnackbar(notice)
            vm.notice.value = ""
        }
    }
    if (scanning) {
        ScanScreen({ scanning = false; vm.parse(it) }, { scanning = false })
        return
    }
    BackHandler(!wide && detail) { back() }
    val names = listOf("首页","设备","设置")
    val icons = listOf(IconId.ic_home, IconId.ic_devices, IconId.ic_settings)
    val go: (Int) -> Unit = {
        if (it == tab) back()
        tab = it
    }
    Scaffold(snackbarHost = { SnackbarHost(snack) },
        contentWindowInsets = WindowInsets.safeDrawing,
        bottomBar = {
            if (!rail) NavigationBar {
                names.forEachIndexed { i, name ->
                    NavigationBarItem(tab == i, { go(i) }, { Symbol(icons[i]) }, label = { Text(name) })
                }
            }
        }) { insets ->
        Row(Modifier.padding(insets).consumeWindowInsets(insets).fillMaxSize()) {
            if (rail) NavigationRail(windowInsets = WindowInsets(0)) {
                Spacer(Modifier.height(12.dp))
                Image(painterResource(IconId.snaprelay_art), "SnapRelay",
                    Modifier.size(44.dp).clip(MaterialTheme.shapes.large))
                Spacer(Modifier.height(32.dp))
                names.forEachIndexed { i, name ->
                    NavigationRailItem(tab == i, { go(i) }, { Symbol(icons[i]) }, label = { Text(name) })
                }
            }
            Column(Modifier.weight(1f).padding(horizontal = if (rail) 12.dp else 4.dp)) {
                Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (detail && !wide) IconButton(onClick = back) { Symbol(IconId.ic_back, "返回") }
                    else if (!rail && tab == 0) Image(painterResource(IconId.snaprelay_art), null,
                        Modifier.size(40.dp).clip(MaterialTheme.shapes.medium))
                    Text(if (tab == 0) "SnapRelay" else names[tab], style = MaterialTheme.typography.headlineMedium,
                        modifier = Modifier.weight(1f))
                    if (tab == 1) IconButton(onClick = scan) { Symbol(IconId.ic_qr, "扫码配对") }
                }
                holder.SaveableStateProvider(tab) {
                    val destination = if (detail) ListDetailPaneScaffoldRole.Detail else ListDetailPaneScaffoldRole.List
                    val value = calculateThreePaneScaffoldValue(directive.maxHorizontalPartitions,
                        ListDetailPaneScaffoldDefaults.adaptStrategies(), ThreePaneScaffoldDestinationItem<Unit>(destination))
                    ListDetailPaneScaffold(directive, value,
                        listPane = { AnimatedPane {
                            Page {
                                when (tab) {
                                    0 -> {
                                        credError?.let { msg ->
                                            Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.errorContainer,
                                                modifier = Modifier.fillMaxWidth()) {
                                                Text(msg, Modifier.padding(14.dp), color = MaterialTheme.colorScheme.onErrorContainer,
                                                    style = MaterialTheme.typography.bodyMedium)
                                            }
                                        }
                                        Controls(active, ui, checks, {
                                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                            toggle()
                                        }, { active?.let { vm.testAll(it) } }, send, scan, manual) {
                                            device = active?.id; tab = 1
                                        }
                                        if (!wide) History(ui)
                                    }
                                    1 -> DeviceList(paired, active, chosen, vm, scan, manual) { device = it }
                                    2 -> SettingsList(ui, if (wide) maxOf(0, setting) else setting) { setting = it }
                                }
                            }
                        } },
                        detailPane = { AnimatedPane {
                            when (tab) {
                                0 -> Page { History(ui) }
                                1 -> DeviceDetails(chosen, active, checks, vm, scan, back)
                                2 -> SettingsDetails(maxOf(0, setting), ui, vm)
                            }
                        } })
                }
            }
        }
    }
    PairDialogs(vm, paired)
}

@Composable private fun Controls(d: MacDevice?, ui: RelayState, checks: Map<Pair<String, String>, String>,
                                toggle: () -> Unit, test: () -> Unit, send: () -> Unit, scan: () -> Unit,
                                manual: () -> Unit, details: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val type = MaterialTheme.typography
    val pathMode by Devices.pathMode.collectAsStateWithLifecycle()
    val envState by NetworkEnv.state.collectAsStateWithLifecycle()
    val link = if (d == null) "" else run {
        val candidates = PathRouter.candidates(d)
        val ordered = PathRouter.order(candidates, pathMode, 500 * 1024, System.currentTimeMillis(), envState.envKey)
        val online = ordered.firstOrNull { checks[d.id to it.key]?.contains(" ms") == true }
        val testing = candidates.any {
            val s = checks[d.id to it.key].orEmpty()
            s.startsWith("正在测试") || s.startsWith("测速中")
        }
        when {
            online != null -> "${online.displayName} · ${checks[d.id to online.key]}（${pathMode.label}）"
            testing -> "正在连接…"
            else -> "离线"
        }
    }
    Surface(shape = MaterialTheme.shapes.extraLarge, color = colors.primaryContainer,
        modifier = Modifier.fillMaxWidth().animateContentSize()) {
        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Symbol(IconId.ic_mac, modifier = Modifier.size(32.dp))
                Column(Modifier.weight(1f)) {
                    Text(d?.name ?: "连接你的 Mac", style = type.titleLarge)
                    if (d != null) Text(link, style = type.bodyMedium)
                }
                if (d != null) IconButton(onClick = details) { Symbol(IconId.ic_arrow, "连接详情") }
            }
            Text(when { d == null -> "扫码配对"; ui.listening -> "正在监听"; else -> "监听已暂停" },
                style = type.headlineLarge)
            Text(when {
                d == null -> "打开 Mac 菜单栏中的 SnapRelay，展开配对信息。"
                ui.listening -> "新截图将自动复制到 Mac 剪贴板"
                else -> "开启后只同步新的截图"
            })
            Button(onClick = if (d == null) scan else toggle, shapes = ButtonDefaults.shapes(),
                modifier = Modifier.fillMaxWidth().heightIn(min = ButtonDefaults.MediumContainerHeight)) {
                Symbol(when { d == null -> IconId.ic_qr; ui.listening -> IconId.ic_pause; else -> IconId.ic_play })
                Spacer(Modifier.width(ButtonDefaults.IconSpacing))
                Text(if (d == null) "扫描二维码" else if (ui.listening) "暂停监听" else "开始监听", style = type.titleMedium)
            }
        }
    }
    if (d == null) TextButton(onClick = manual) { Text("手动添加设备") }
    else {
        FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(onClick = test) { Symbol(IconId.ic_network); Text("  测试连接") }
            FilledTonalButton(onClick = send) { Symbol(IconId.ic_send); Text("  发送图片") }
        }
        Item(IconId.ic_root, if (ui.root) "Root 增强" else "标准监听",
            if (ui.listening) ui.source else "下次启动监听时生效")
    }
}

@Composable internal fun History(ui: RelayState) {
    Section("最近同步")
    if (ui.result.isNotBlank() && ui.records.firstOrNull()?.endsWith(ui.result) != true)
        Item(IconId.ic_history, ui.result)
    if (ui.records.isEmpty() && ui.result.isEmpty())
        Item(IconId.ic_history, "还没有同步记录", "截图或手动发送图片后，记录会显示在这里。")
    if (ui.records.isNotEmpty()) Rows {
        ui.records.forEachIndexed { i, record ->
            if (i > 0) HorizontalDivider(Modifier.padding(start = 56.dp))
            val message = record.substringAfter("  ")
            Item(if (message.startsWith("发送成功")) IconId.ic_check else IconId.ic_info,
                message.split(" · ").take(3).joinToString(" · "),
                (listOf(record.substringBefore("  ")) + message.split(" · ").drop(3)).joinToString(" · "))
        }
    }
}
