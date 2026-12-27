package dev.snaprelay

import android.Manifest.permission.CAMERA
import android.content.ContentResolver
import android.content.pm.PackageManager.PERMISSION_GRANTED
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.SystemClock
import android.util.Size
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts.PickVisualMedia
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.camera.core.ImageProxy
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.view.CameraController
import androidx.camera.view.LifecycleCameraController
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanScreen(onResult: (String) -> Unit, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var allowed by remember { mutableStateOf(context.checkSelfPermission(CAMERA) == PERMISSION_GRANTED) }
    var requested by rememberSaveable { mutableStateOf(false) }
    var picking by rememberSaveable { mutableStateOf(false) }
    var decoding by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val permission = rememberLauncherForActivityResult(RequestPermission()) { allowed = it }
    val gallery = rememberLauncherForActivityResult(PickVisualMedia()) { uri ->
        picking = false
        if (uri != null) scope.launch {
            decoding = true
            val result = withContext(Dispatchers.IO) {
                runCatching { decodeImage(context.contentResolver, uri) }.getOrNull()
            }
            decoding = false
            if (result != null) onResult(result) else error = "未识别到二维码，请选择清晰完整的配对码。"
        }
    }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        allowed = context.checkSelfPermission(CAMERA) == PERMISSION_GRANTED
    }
    LaunchedEffect(Unit) {
        if (!allowed && !requested) {
            requested = true
            permission.launch(CAMERA)
        }
    }
    BackHandler(onBack = onBack)
    Scaffold(topBar = {
        TopAppBar(title = { Text("扫码配对") }, navigationIcon = {
            IconButton(onClick = onBack) { Icon(painterResource(R.drawable.ic_back), "返回") }
        })
    }) { insets ->
        Column(
            Modifier.padding(insets).fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically)
        ) {
            Text(
                "打开 Mac 菜单栏中的 SnapRelay，展开配对信息并对准二维码。",
                style = MaterialTheme.typography.bodyLarge, textAlign = TextAlign.Center
            )
            if (allowed && !picking && !decoding) {
                CameraScanner(onResult, onFailure = { error = "无法打开相机，可从相册选择配对码。" })
            } else if (!allowed) {
                FilledTonalButton(onClick = { permission.launch(CAMERA) }) { Text("允许使用相机") }
            }
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (decoding) CircularProgressIndicator()
            OutlinedButton(enabled = !decoding && !picking, onClick = {
                error = null
                picking = true
                gallery.launch(PickVisualMediaRequest(PickVisualMedia.ImageOnly))
            }) {
                Icon(painterResource(R.drawable.ic_gallery), null, Modifier.size(ButtonDefaults.IconSize))
                Spacer(Modifier.width(ButtonDefaults.IconSpacing))
                Text("从相册识别")
            }
        }
    }
}

@Composable
private fun CameraScanner(onResult: (String) -> Unit, onFailure: () -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val callback by rememberUpdatedState(onResult)
    val preview = remember(context) {
        PreviewView(context).apply { implementationMode = PreviewView.ImplementationMode.COMPATIBLE }
    }
    AndroidView({ preview }, Modifier.widthIn(max = 360.dp).fillMaxWidth().aspectRatio(1f)
        .clip(MaterialTheme.shapes.extraLarge))
    DisposableEffect(preview, owner) {
        val executor = Executors.newSingleThreadExecutor()
        val controller = LifecycleCameraController(context)
        var active = true
        var nextFrame = 0L
        controller.setEnabledUseCases(CameraController.IMAGE_ANALYSIS)
        // A v2 payload includes the full certificate pin and can exceed 70 QR modules per edge.
        controller.imageAnalysisResolutionSelector = ResolutionSelector.Builder()
            .setResolutionStrategy(ResolutionStrategy(Size(1280, 960),
                ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER))
            .build()
        controller.setImageAnalysisAnalyzer(executor) { frame ->
            try {
                val now = SystemClock.elapsedRealtime()
                if (now >= nextFrame) {
                    nextFrame = now + 120
                    val text = runCatching { decodeFrame(frame) }.getOrNull()
                    if (text != null) context.mainExecutor.execute {
                        if (active && owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
                            active = false
                            callback(text)
                        }
                    }
                }
            } finally {
                frame.close()
            }
        }
        try {
            preview.controller = controller
            controller.bindToLifecycle(owner)
            val ready = controller.initializationFuture
            ready.addListener({
                if (active && runCatching { ready.get() }.isFailure) onFailure()
            }, context.mainExecutor)
        } catch (_: RuntimeException) {
            onFailure()
        }
        onDispose {
            active = false
            controller.clearImageAnalysisAnalyzer()
            controller.unbind()
            preview.controller = null
            executor.shutdown()
        }
    }
}

// CameraX YUV_420_888 plane 0 is luminance with pixel stride 1. Skip any row padding.
private fun decodeFrame(frame: ImageProxy): String? {
    val plane = frame.planes[0]
    val buffer = plane.buffer.duplicate()
    val start = buffer.position()
    val w = frame.width
    val h = frame.height
    val bytes = ByteArray(w * h)
    for (y in 0 until h) {
        buffer.position(start + y * plane.rowStride)
        buffer.get(bytes, y * w, w)
    }
    return decodeQr(PlanarYUVLuminanceSource(bytes, w, h, 0, 0, w, h, false))
}

internal fun decodeImage(resolver: ContentResolver, uri: Uri): String? {
    val image = ImageDecoder.decodeBitmap(ImageDecoder.createSource(resolver, uri)) { decoder, info, _ ->
        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
        val size = info.size
        val scale = maxOf(size.width, size.height) / 2048.0
        if (scale > 1) decoder.setTargetSize(
            (size.width / scale).toInt().coerceAtLeast(1), (size.height / scale).toInt().coerceAtLeast(1)
        )
    }
    val w = image.width
    val h = image.height
    val pixels = IntArray(w * h)
    image.getPixels(pixels, 0, w, 0, 0, w, h)
    image.recycle()
    return decodeQr(RGBLuminanceSource(w, h, pixels))
}

private fun decodeQr(source: LuminanceSource): String? {
    for (input in listOf(source, source.invert())) {
        try {
            return QRCodeReader().decode(
                BinaryBitmap(HybridBinarizer(input)), mapOf(DecodeHintType.TRY_HARDER to true)
            ).text
        } catch (_: ReaderException) {
            // The QR code may be inverted in a dark screenshot.
        }
    }
    return null
}
