package dev.hvpn

import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// Decoding never initiates a download. The surrounding form owns the choice
// between HTTPS subscription and HTTPS proxy, and the confirmation step.
@Composable internal fun SourceQR(subscription:Boolean, use:(String)->Unit) {
    val context=LocalContext.current
    val scope=rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf("") }
    fun accept(payload:String?) {
        val content=payload?.trim().orEmpty()
        problem=when {
            content.isBlank() || content.length>8192 -> "Не удалось прочитать QR-код."
            content.startsWith("hvpn:lan:",true) -> "Это QR-код переноса. Открой «Настройки» → «Отправить»."
            subscription && !content.startsWith("https://",true) -> "Здесь нужна HTTPS-подписка. Для ключа выбери «Серверы»."
            else -> { use(content); "" }
        }
    }
    val photo=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()){uri: Uri? ->
        if(uri!=null) scope.launch {
            busy=true
            try {
                accept(withContext(Dispatchers.IO) {
                    runCatching {
                        val resolver=context.contentResolver
                        val data=resolver.openInputStream(uri)?.use { input ->
                            val output=java.io.ByteArrayOutputStream()
                            val buffer=ByteArray(8192)
                            while(true) {
                                val count=input.read(buffer)
                                if(count<0) break
                                require(output.size()+count<=8*1024*1024)
                                output.write(buffer,0,count)
                            }
                            output.toByteArray()
                        } ?: error("image")
                        val header=BitmapFactory.Options().apply { inJustDecodeBounds=true }
                        BitmapFactory.decodeByteArray(data,0,data.size,header)
                        require(header.outWidth in 1..8192 && header.outHeight in 1..8192)
                        val opts=BitmapFactory.Options().apply {
                            inSampleSize=1
                            while(maxOf(header.outWidth,header.outHeight)/inSampleSize>1600) inSampleSize*=2
                        }
                        val bitmap=BitmapFactory.decodeByteArray(data,0,data.size,opts) ?: error("image")
                        try {
                            val w=bitmap.width
                            val h=bitmap.height
                            require(w<=1600 && h<=1600)
                            val pixels=IntArray(w*h)
                            bitmap.getPixels(pixels,0,w,0,0,w,h)
                            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(w,h,pixels)))).text
                        } finally { bitmap.recycle() }
                    }.getOrNull()
                })
            } finally { busy=false }
        }
    }
    if(!TV.current && context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
        val camera=rememberLauncherForActivityResult(ScanContract()){ it.contents?.let(::accept) }
        Btn("Сканировать QR-код",mod=Modifier.fillMaxWidth(),quiet=true,enabled=!busy) {
            camera.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setBeepEnabled(false)
                .setBarcodeImageEnabled(false).setOrientationLocked(false).setPrompt("Наведи камеру на QR-код источника"))
        }
    }
    Btn(if(busy)"Читаем изображение…" else "QR-код из изображения",mod=Modifier.fillMaxWidth(),quiet=true,enabled=!busy) {
        photo.launch(arrayOf("image/*"))
    }
    if(problem.isNotEmpty()) T(problem,13,Secondary)
}
