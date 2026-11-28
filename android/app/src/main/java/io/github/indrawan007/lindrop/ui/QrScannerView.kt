package io.github.indrawan007.lindrop.ui

import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import java.util.EnumMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Zero-Bitmap, `< 2 ms/frame` Y-plane QR Scanner backed by CameraX `STRATEGY_KEEP_ONLY_LATEST`.
 * Unbinds camera hardware deterministically the instant the composable leaves composition.
 */
@Composable
fun QrCameraScannerBox(
    onQrDetected: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember { PreviewView(context) }
    val delivered = remember { AtomicBoolean(false) }

    DisposableEffect(lifecycleOwner) {
        val analysisExecutor = Executors.newSingleThreadExecutor()
        val cameraProviderFuture = ProcessCameraProvider.getInstance(context)
        val mainExecutor = ContextCompat.getMainExecutor(context)

        cameraProviderFuture.addListener(
            {
                val provider = runCatching { cameraProviderFuture.get() }.getOrNull() ?: return@addListener
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }

                val qrReader = QRCodeReader()
                val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
                    put(DecodeHintType.TRY_HARDER, true)
                    put(DecodeHintType.CHARACTER_SET, "UTF-8")
                }

                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()

                analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                    try {
                        if (!delivered.get()) {
                            val decoded = decodeLindropQrFromYPlane(imageProxy, qrReader, hints)
                            if (decoded != null && delivered.compareAndSet(false, true)) {
                                mainExecutor.execute { onQrDetected(decoded) }
                            }
                        }
                    } finally {
                        imageProxy.close()
                    }
                }

                runCatching {
                    provider.unbindAll()
                    provider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                    )
                }
            },
            mainExecutor
        )

        onDispose {
            runCatching { cameraProviderFuture.get().unbindAll() }
            analysisExecutor.shutdown()
        }
    }

    Box(modifier = modifier) {
        AndroidView(
            factory = { previewView },
            modifier = Modifier.fillMaxSize()
        )
    }
}

private fun decodeLindropQrFromYPlane(
    image: ImageProxy,
    reader: QRCodeReader,
    hints: Map<DecodeHintType, Any>,
): String? {
    val plane = image.planes.firstOrNull() ?: return null
    val width = image.width
    val height = image.height
    if (width <= 0 || height <= 0) return null

    val rowStride = plane.rowStride
    val pixelStride = plane.pixelStride
    val buffer = plane.buffer
    val packedY = ByteArray(width * height)

    buffer.rewind()
    if (pixelStride == 1 && rowStride == width && buffer.remaining() >= packedY.size) {
        buffer.get(packedY, 0, packedY.size)
    } else {
        val rowBuf = ByteArray(rowStride)
        for (y in 0 until height) {
            val bytesThisRow = if (y == height - 1) {
                minOf(rowStride, buffer.remaining())
            } else {
                rowStride
            }
            if (bytesThisRow <= 0) break
            buffer.get(rowBuf, 0, bytesThisRow)
            if (pixelStride == 1) {
                val copyLen = minOf(width, bytesThisRow)
                System.arraycopy(rowBuf, 0, packedY, y * width, copyLen)
            } else {
                for (x in 0 until width) {
                    val idx = x * pixelStride
                    if (idx < bytesThisRow) {
                        packedY[y * width + x] = rowBuf[idx]
                    }
                }
            }
        }
    }

    return runCatching {
        val source = PlanarYUVLuminanceSource(
            packedY,
            width,
            height,
            0,
            0,
            width,
            height,
            false
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.reset()
        val result = reader.decode(bitmap, hints)
        result.text?.takeIf { it.startsWith("lindrop://pair?") }
    }.getOrNull()
}

/**
 * Zero-Bitmap vector QR renderer on Jetpack Compose `Canvas`.
 */
@Composable
fun QrCodeCanvas(
    content: String,
    size: Dp = 210.dp,
    modifier: Modifier = Modifier,
) {
    val matrix = remember(content) {
        if (content.isBlank()) null
        else runCatching {
            val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
            QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 0, 0)
        }.getOrNull()
    }

    if (matrix == null) return

    Box(
        modifier = modifier
            .size(size)
            .background(Color.White)
            .padding(10.dp)
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val cols = matrix.width.coerceAtLeast(1)
            val rows = matrix.height.coerceAtLeast(1)
            val cellW = this.size.width / cols
            val cellH = this.size.height / rows
            for (y in 0 until rows) {
                for (x in 0 until cols) {
                    if (matrix.get(x, y)) {
                        drawRect(
                            color = Color.Black,
                            topLeft = Offset(x * cellW, y * cellH),
                            size = Size(cellW + 0.5f, cellH + 0.5f)
                        )
                    }
                }
            }
        }
    }
}
