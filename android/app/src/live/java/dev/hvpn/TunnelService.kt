package dev.hvpn

import android.app.*
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LocalServerSocket
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class TunnelService : VpnService() {
    companion object {
        private const val STOP = "dev.hvpn.STOP"
        private val active = MutableStateFlow<TunnelService?>(null)
        suspend fun start(app: Application): TunnelService {
            active.value?.let { return it }
            app.startForegroundService(Intent(app,TunnelService::class.java))
            return withTimeout(7000) { active.filterNotNull().first() }
        }
    }

    @Volatile private var owner: Engine? = null
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private lateinit var changes:NetworkChanges<Network>
    private fun signal(event:NetworkEvent?) {
        if(event!=null)owner?.refreshNetwork?.invoke(event)
    }
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // Link properties can arrive later and will refresh DNS separately.
            val event=changes.properties(network)
            if(event==NetworkEvent.RESTORED)signal(event)
        }
        override fun onLost(network: Network) = signal(changes.lost(network))
        override fun onLinkPropertiesChanged(network: Network, properties: android.net.LinkProperties) {
            if(network==connectivity.activeNetwork) signal(changes.properties(network))
        }
        override fun onCapabilitiesChanged(network:Network, caps:android.net.NetworkCapabilities) {
            if(network==connectivity.activeNetwork) signal(changes.validation(network,
                caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED)))
        }
    }

    override fun onCreate() {
        super.onCreate()
        val channel = NotificationChannel("routing","Маршрутизация",NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        changes = NetworkChanges(connectivity.activeNetwork)
        connectivity.registerDefaultNetworkCallback(callback)
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP || prepare(this) != null) {
            terminate()
            return START_NOT_STICKY
        }
        if(lastText==null) notifyState("Настройка маршрутизации…")
        active.value = this
        if(intent?.action==Widgets.COMMAND) {
            (createClient(application) as Backend).widget(intent.getStringExtra("op").orEmpty(),
                intent.getStringExtra("profile"),this,startId)
        }
        return START_NOT_STICKY
    }
    internal fun isCurrent()=active.value===this
    @Synchronized internal fun finishWidget(startId:Int) {
        if(owner==null && isCurrent() && stopSelfResult(startId)) {
            active.compareAndSet(this,null)
            stopForeground(STOP_FOREGROUND_REMOVE)
            lastText=null
        }
    }
    private var lastText: String? = null
    @Synchronized fun notifyState(text: String, source: Engine? = null) {
        if (source != null && owner !== source) return
        if (lastText == text) return
        val open = PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this,1,Intent(this,TunnelService::class.java)
            .setAction(STOP),PendingIntent.FLAG_IMMUTABLE)
        val profiles = PendingIntent.getActivity(this,2,Intent(this,MainActivity::class.java)
            .setAction(MainActivity.PROFILES).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE)
        val note = Notification.Builder(this,"routing").setSmallIcon(R.drawable.i_shieldcheck)
            .setContentTitle("Hvpn").setContentText(text).setOngoing(true).setOnlyAlertOnce(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null,"Профили",profiles).build())
            .addAction(Notification.Action.Builder(null,"Остановить",stop).build()).build()
        startForeground(41,note)
        lastText = text
    }
    @Synchronized
    fun establishFor(engine: Engine): ParcelFileDescriptor {
        if (active.value !== this || prepare(this)!=null) throw IOException()
        owner = engine
        // The app and its signed Go child share a UID. Excluding only this UID
        // keeps resolver, subscriptions, WireGuard and Xray off the TUN.
        return Builder().setSession("Hvpn").setMtu(1400).setBlocking(false)
            .addAddress("198.18.0.1",32).addAddress("fd48:7670:6e00::1",128)
            .addDnsServer("198.18.0.2").addRoute("0.0.0.0",0).addRoute("::",0)
            .addDisallowedApplication(packageName).establish() ?: throw IOException()
    }
    @Synchronized fun engineExited(engine: Engine) {
        if (owner === engine) terminate()
    }
    @Synchronized fun terminate() {
        lastText = null
        active.compareAndSet(this,null)
        owner?.let { engine ->
            engine.close()
            (createClient(application) as Backend).engineStopped(engine)
        }
        owner = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }
    override fun onRevoke() = terminate()
    @Synchronized override fun onDestroy() {
        active.compareAndSet(this,null)
        owner?.let { engine ->
            engine.close()
            (createClient(application) as Backend).engineStopped(engine)
        }
        owner = null
        connectivity.unregisterNetworkCallback(callback)
        super.onDestroy()
    }
}

// Requests are serialized by Backend. The descriptor is passed once with
// SCM_RIGHTS, never by its process-local integer value or a public TCP port.
class Engine internal constructor(private val app: Application, geoDir:File, private val onProgress:(String)->Unit, internal val refreshNetwork: (NetworkEvent) -> Unit) {
    // Each previous engine has been stopped under Backend's lifecycle lock.
    // Clean up any temporary certificate snapshots left by an OS process kill.
    private val work = File(app.cacheDir,"vpn").apply {
        if(!isDirectory && !mkdirs()) throw IOException()
        listFiles()?.filter { it.name.startsWith("hvpn-") && it.isDirectory }?.forEach { it.deleteRecursively() }
    }
    private val child = ProcessBuilder(File(app.applicationInfo.nativeLibraryDir,"libhvpn.so").path)
        .directory(geoDir).apply {
            environment()["TMPDIR"]=work.path
            environment()["HVPN_CHECKS_DIR"]=app.filesDir.absolutePath
            environment()["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
        }.redirectError(ProcessBuilder.Redirect.to(File("/dev/null"))).start()
    private val reader = child.inputStream.bufferedReader()
    private val writer = child.outputStream.bufferedWriter()
    private val watchdog = Executors.newSingleThreadScheduledExecutor()
    val alive get() = child.isAlive
    @Volatile var service: TunnelService? = null
    private val closing=java.util.concurrent.atomic.AtomicBoolean()
    fun close() {
        if(!closing.compareAndSet(false,true)) return
        watchdog.shutdownNow()
        // EOF asks the helper to release sessions and private OpenVPN files.
        thread(isDaemon=true,name="Hvpn cleanup") {
            runCatching { writer.close() }
            if(!child.waitFor(4,TimeUnit.SECONDS)) child.destroy()
        }
    }
    fun call(op: String,body: JSONObject=JSONObject()): JSONObject {
        val cm = app.getSystemService(ConnectivityManager::class.java)
        val dns = cm.getLinkProperties(cm.activeNetwork)?.dnsServers.orEmpty()
        body.put("op",op).put("dns",JSONArray(dns.map { it.hostAddress }))
        val timeout = watchdog.schedule({ child.destroy() },70,TimeUnit.SECONDS)
        try {
            writer.write(body.toString())
            writer.newLine()
            writer.flush()
            while(true) {
                val response=JSONObject(reader.readLine() ?: throw IOException())
                val progress=response.optJSONObject("Progress") ?: return response
                onProgress(progressText(progress))
            }
        } finally { onProgress("");timeout.cancel(false) }
    }
    fun attach(service: TunnelService, profile: String?, auth:JSONObject?=null,saved:String?=null,
               automatic:Map<String,String> = emptyMap()): JSONObject {
        this.service = service
        val socketName = "hvpn-" + UUID.randomUUID()
        val server = LocalServerSocket(socketName)
        try {
            service.establishFor(this).use { tun ->
                thread(isDaemon=true,name="Hvpn lifecycle") {
                    child.waitFor()
                    service.engineExited(this@Engine)
                }
                val sender = thread(isDaemon=true,name="Hvpn TUN") {
                    try {
                        server.accept().use { peer ->
                            if (peer.peerCredentials.uid != android.os.Process.myUid()) return@thread
                            peer.setFileDescriptorsForSend(arrayOf(tun.fileDescriptor))
                            peer.outputStream.write(1)
                        }
                    } catch (_: IOException) { /* The native peer reports attachment failure. */ }
                }
                val reply = call("attach",JSONObject().put("socket",socketName).put("profile",profile).put("login",auth).put("saved",saved)
                    .put("automatic",JSONObject(automatic)))
                sender.join(500)
                if (!reply.optBoolean("Running")) throw IOException()
                return reply
            }
        } finally { server.close() }
    }
}
