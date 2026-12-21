package dev.hvpn

import android.app.Application
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.DataInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

// Only metadata reaches Compose. The import continuation owns any uncommitted
// material and is dropped together with the preview on cancellation.
internal class ImportPreview(
    val data:Snapshot, val warnings:List<String>, val matches:Matches, val recovery:Boolean, val discard:()->Unit,
    val commit:suspend (Set<String>,Decisions)->Reply
)

internal fun JSONObject.warnings(data:Snapshot)=buildList {
    if(optInt("storedSources")>0) add("Не все серверы поддерживаются. Для возврата на Mac сохранены исходные копии · "+optInt("storedSources"))
    if(optInt("skipped")>0) add("Серверы и архивные записи, доступные только для хранения · "+optInt("skipped"))
    if(optInt("omitted")>0) add("Пропущено несовместимых наборов правил · "+optInt("omitted"))
    if(data.network!=null) add("Выбранные настройки сети заменят текущие на устройстве.")
    if(data.vpn.any {it.autoConnect}) add("В архиве есть профили с автоподключением при запуске.")
    if(optInt("otherGeo")>0) add("Пропущено наборов со сторонними источниками · "+optInt("otherGeo"))
    if(data.databases) add("Импорт баз заменит GeoIP и GeoSite на устройстве. Для замены останови VPN.")
    else if(data.sets.any { r ->
        r.entries.values.any { lines -> lines.any { it.startsWith("geo") } }
    }) add("Базы GeoIP и GeoSite загружаются отдельно при использовании правил.")
}

internal class PasswordRequired : Exception()

internal object Transfer {
    suspend fun save(app:Application,uri:Uri,archive:PendingExport)=withContext(Dispatchers.IO) {
        if(uri.scheme!="content") throw IOException()
        val output=app.contentResolver.openOutputStream(uri,"wt") ?: throw IOException()
        output.use { out -> archive.input.copyTo(out) }
    }
    fun open(app:Application,uri:Uri,password:String?,stage:File):JSONObject {
        if(uri.scheme!="content") throw Problem("Выбери файл через системный диалог.")
        val input=app.contentResolver.openInputStream(uri) ?: throw IOException()
        return open(app,input,password,stage)
    }
    fun open(app:Application,input:java.io.InputStream,password:String?,stage:File):JSONObject {
        val bytes=DataInputStream(input.buffered()).use { stream ->
            val magic=ByteArray(5)
            try { stream.readFully(magic) } catch(_:java.io.EOFException) { throw Problem("Файл .hvpn повреждён.") }
            val op=when(magic.decodeToString()) {
                "HVPN\u0001" -> if(password==null) throw PasswordRequired() else "open"
                "HVPN\u0002" -> if(password==null) "unpack" else throw Problem("Файл изменился. Выбери его заново.")
                else -> throw Problem("Неизвестный формат файла .hvpn.")
            }
            run(app,op,password.orEmpty(),stage) { pipe ->
                pipe.write(magic)
                val buf=ByteArray(64*1024)
                var size=magic.size
                while(true) {
                    val n=stream.read(buf)
                    if(n<0)break
                    size+=n
                    if(size>192*1024*1024+49) throw Problem("Файл превышает 192 МБ.")
                    pipe.write(buf,0,n)
                }
            }
        }
        return try { JSONObject(bytes.decodeToString()) } finally { bytes.fill(0) }
    }
    fun activate(app:Application,stored:String):JSONObject {
        val raw=stored.encodeToByteArray()
        val decoded=try { run(app,"activate",""){it.write(raw)} } finally {raw.fill(0)}
        return try { JSONObject(decoded.decodeToString()) } finally {decoded.fill(0)}
    }
    fun prepare(app:Application,bytes:ByteArray,password:String?,dir:File):PendingExport {
        // Keep only open descriptors while the document picker is visible.
        // Unlink before writing any data, even if the process is killed mid-export.
        val file=File.createTempFile("hvpn-export-",".tmp",app.cacheDir)
        try {
            file.outputStream().use { out ->
                val input=file.inputStream()
                try {
                    if(!file.delete()) throw IOException()
                    run(app,if(password==null) "pack" else "seal",password.orEmpty(),dir,out) { it.write(bytes) }
                    return PendingExport(input,password==null)
                } catch(e:Exception) { input.close();throw e }
            }
        } finally { file.delete() }
    }

    // The helper only writes after it has consumed the request. Never pass a
    // password in process arguments, an Intent, a temp file or a saved Bundle.
    private fun run(app:Application,op:String,password:String,dir:File=app.filesDir,target:FileOutputStream?=null,write:(OutputStream)->Unit):ByteArray {
        val child=ProcessBuilder(File(app.applicationInfo.nativeLibraryDir,"libhvpn.so").path,"transfer")
            .directory(dir).redirectError(ProcessBuilder.Redirect.to(File("/dev/null"))).start()
        val timer=Executors.newSingleThreadScheduledExecutor()
        timer.schedule({child.destroyForcibly()},120,TimeUnit.SECONDS)
        try {
            child.outputStream.buffered().use { pipe ->
                val header=JSONObject().put("op",op).put("password",password).put("stageDatabases",op=="open" || op=="unpack").toString().toByteArray()
                try { pipe.write(header);pipe.write(10) } finally { header.fill(0) }
                write(pipe)
            }
            val result=child.inputStream.use { input ->
                if(target==null) Vault.readBounded(input,10 shl 20)
                else {
                    input.copyTo(target)
                    byteArrayOf()
                }
            }
            when(child.waitFor()) {
                0 -> if(result.isNotEmpty() || (target!=null && target.channel.size()>0)) return result
                1 -> throw Problem(when(op) {
                    "open" -> "Неверный пароль или повреждённый файл .hvpn."
                    "unpack" -> "Файл .hvpn повреждён."
                    else -> "Не удалось создать файл .hvpn."
                })
                2 -> throw Problem("Не удалось перенести этот набор данных. Проверь версию файла и выбранные профили.")
                3 -> throw Problem("Каталог превышает 10 МБ. Раздели экспорт на несколько файлов.")
                4 -> throw Problem("Архив превышает 192 МБ. Экспортируй базы отдельно.")
            }
            throw Problem("Не удалось обработать архив.")
        } finally { timer.shutdownNow();child.destroy() }
    }
}
