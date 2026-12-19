package dev.hvpn

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlinx.coroutines.*
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.InputStream
import java.net.URL
import java.text.DateFormat
import java.util.Date
import javax.net.ssl.HttpsURLConnection

private const val HALF_DAY=12*60*60*1000L

internal class AppUpdates(private val app:Application,private val scope:CoroutineScope) {
    private val prefs=app.getSharedPreferences("app-updates",Context.MODE_PRIVATE)
    private val folder=File(app.cacheDir,"updates")
    private val apk=File(folder,"Hubble-VPN.apk")
    private var nextCheck=0L
    var checked by mutableLongStateOf(prefs.getLong("checked",0L))
        private set
    var release by mutableStateOf<UpdateRelease?>(null)
        private set
    var note by mutableStateOf("")
        private set
    var failed by mutableStateOf(false)
        private set
    var busy by mutableStateOf(false)
        private set
    var ready by mutableStateOf(false)
        private set
    var progress by mutableIntStateOf(-1)
        private set

    private fun <T> fetch(address:String,consume:(InputStream)->T):T {
        var url=URL(address)
        repeat(5) {
            if(url.protocol!="https" || url.host !in setOf("github.com","release-assets.githubusercontent.com",
                    "objects.githubusercontent.com") || url.userInfo!=null || url.port !in setOf(-1,443))throw InvalidUpdate()
            val connection=url.openConnection() as HttpsURLConnection
            try {
                connection.instanceFollowRedirects=false
                connection.useCaches=false
                connection.connectTimeout=15000
                connection.readTimeout=25000
                connection.setRequestProperty("Accept-Encoding","identity")
                when(connection.responseCode) {
                    200 -> return connection.inputStream.use(consume)
                    301,302,303,307,308 -> url=URL(url,connection.getHeaderField("Location")?:throw InvalidUpdate())
                    404 -> throw FileNotFoundException()
                    else -> throw java.io.IOException()
                }
            } finally { connection.disconnect() }
        }
        throw InvalidUpdate()
    }

    private fun runTask(message:String,task:suspend ()->Unit) {
        if(busy || BuildConfig.FLAVOR!="live")return
        busy=true;failed=false;note=message
        scope.launch {
            try { task() }
            catch(e:CancellationException) { throw e }
            catch(e:Exception) {
                failed=true
                note=when(e) {
                    is InvalidUpdate -> "Файл или подпись не прошли проверку. Установка отменена."
                    is FileNotFoundException -> "Релиз не найден. Повтори проверку позже."
                    is android.content.ActivityNotFoundException,is SecurityException ->
                        "На устройстве недоступен установщик. Проверь разрешения в настройках Android."
                    else -> "Не удалось получить обновление. Проверь подключение и свободное место."
                }
            } finally { busy=false;progress=-1 }
        }
    }

    fun check(automatic:Boolean=false) {
        val now=System.currentTimeMillis()
        if(automatic && (now<nextCheck || now-prefs.getLong("current."+BuildConfig.VERSION_CODE,0L) in 0 until HALF_DAY))return
        runTask("Проверяем GitHub…") {
            nextCheck=now+1800000L
            val latest=withContext(Dispatchers.IO) {
                fetch(UpdateRelease.LATEST) { input ->
                    val bytes=ByteArrayOutputStream()
                    val buffer=ByteArray(4096)
                    while(true) {
                        val n=input.read(buffer)
                        if(n<0)break
                        if(bytes.size()+n>4096)throw InvalidUpdate()
                        bytes.write(buffer,0,n)
                    }
                    UpdateRelease.parse(bytes.toByteArray(),BuildConfig.UPDATE_PUBLIC_KEY)
                }
            }
            if(release!=latest)ready=false
            release=latest.takeIf { it.build>BuildConfig.VERSION_CODE }
            checked=System.currentTimeMillis()
            prefs.edit().apply {
                putLong("checked",checked)
                if(release==null)putLong("current."+BuildConfig.VERSION_CODE,checked)
            }.apply()
            nextCheck=checked+HALF_DAY
            note=if(release==null)"Установлена последняя версия." else ""
        }
    }

    @Suppress("DEPRECATION")
    private fun checkPackage(file:File,target:UpdateRelease) {
        val pm=app.packageManager
        val archive=pm.getPackageArchiveInfo(file.path,PackageManager.GET_SIGNING_CERTIFICATES)
            ?:throw InvalidUpdate()
        val local=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
        val current=local.signingInfo?.apkContentsSigners?.toSet().orEmpty()
        if(archive.packageName!=app.packageName || archive.longVersionCode!=target.build.toLong() ||
            archive.versionName!=target.version || archive.longVersionCode<=local.longVersionCode ||
            current.isEmpty() || current!=archive.signingInfo?.apkContentsSigners?.toSet())throw InvalidUpdate()
    }

    fun download() {
        val target=release?:return
        runTask("Скачиваем и проверяем APK…") {
            ready=false
            val job=currentCoroutineContext().job
            withContext(Dispatchers.IO) {
                folder.mkdirs()
                val part=File.createTempFile("update-",".apk",folder)
                try {
                    fetch(target.url) { source ->
                        part.outputStream().use { out ->
                            target.verify(source,out) { percent ->
                                job.ensureActive()
                                scope.launch { if(busy)progress=percent }
                            }
                        }
                    }
                    checkPackage(part,target)
                    if(!part.renameTo(apk))throw java.io.IOException()
                } finally { part.delete() }
            }
            ready=true
            note="Подпись и файл проверены. Установка прервёт работу VPN."
        }
    }

    fun install(context:Context) {
        val target=release?:return
        if(!ready)return
        runTask("Проверяем установщик…") {
            if(!app.packageManager.canRequestPackageInstalls()) {
                note="Разреши установку для Hubble VPN в Android, вернись и нажми «Установить»."
                context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:"+app.packageName)))
                return@runTask
            }
            ready=false
            withContext(Dispatchers.IO) {
                if(!apk.isFile)throw InvalidUpdate()
                apk.inputStream().use { target.verify(it) }
                checkPackage(apk,target)
            }
            ready=true
            val uri=FileProvider.getUriForFile(app,app.packageName+".updates",apk)
            context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri,"application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION))
            note="Заверши установку в системном окне Android."
        }
    }
}

@Composable internal fun UpdateControls(updates:AppUpdates) {
    val context=LocalContext.current
    val target=updates.release
    T("Обновления",18,weight=550)
    V(6)
    T("Hubble VPN "+BuildConfig.VERSION_NAME+" · сборка "+BuildConfig.VERSION_CODE,14,Secondary)
    if(target!=null) {
        V(8);T("Доступна версия "+target.version+" · "+((target.size+1048575)/1048576)+" МБ",15,Accent)
    }
    V(8)
    T("Проверяем GitHub раз в 12 часов, пока приложение открыто. Скачивание вручную.",13,Muted)
    if(updates.checked>0) {
        V(4);T("Последняя проверка · "+DateFormat.getDateTimeInstance(DateFormat.SHORT,DateFormat.SHORT)
            .format(Date(updates.checked)),13,Muted)
    }
    if(updates.note.isNotEmpty()) {
        V(6)
        T(updates.note+(if(updates.progress>=0)" "+updates.progress+"%" else ""),14,if(updates.failed) Bad else Secondary)
    }
    V(10)
    FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
        if(target!=null)Btn(if(updates.ready)"Установить" else "Скачать",R.drawable.i_arrowdown,
            primary=true,enabled=!updates.busy) { if(updates.ready)updates.install(context) else updates.download() }
        Btn("Проверить обновления",R.drawable.i_refreshcw,enabled=!updates.busy) { updates.check() }
    }
}
