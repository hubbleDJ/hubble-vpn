package dev.hvpn

import android.app.Application
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import kotlinx.coroutines.*
import org.json.JSONObject
import java.io.*
import java.net.Inet4Address

internal data class Destination(val address:String,val pin:String="",val name:String="")
internal data class Pairing(val name:String,val code:String,val trusted:Boolean,val pin:String,val rebind:Boolean=false)
internal data class Invitation(val address:String,val qr:String)

// Bound the archive without consuming the next control message or closing the pipe.
private class ArchiveStream(private val source:InputStream, var left:Long):InputStream() {
    init { if(left !in 1L..((192L shl 20)+49L)) throw IOException() }
    override fun read():Int {
        if(left==0L)return -1
        val b=source.read()
        if(b<0) throw EOFException()
        left--
        return b
    }
    override fun read(b:ByteArray,off:Int,len:Int):Int {
        if(len==0)return 0
        if(left==0L)return -1
        val n=source.read(b,off,minOf(len.toLong(),left).toInt())
        if(n<0)throw EOFException()
        left-=n
        return n
    }
}

private data class LocalNetwork(val ip:String,val wifi:Boolean)
private fun Application.localNetwork():LocalNetwork {
    val cm=getSystemService(ConnectivityManager::class.java)
    @Suppress("DEPRECATION")
    for(net in cm.allNetworks) {
        val caps=cm.getNetworkCapabilities(net) ?: continue
        if(!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)))continue
        val ip=cm.getLinkProperties(net)?.linkAddresses?.map { it.address }
            ?.firstOrNull { it is Inet4Address && it.isSiteLocalAddress }
        if(ip!=null)return LocalNetwork(ip.hostAddress!!,caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
    }
    throw Problem("Подключи устройство к Wi-Fi или Ethernet с локальным IPv4-адресом.")
}

private class NearbyPipe(child:Process,private val automatic:Boolean) {
    val input=child.inputStream.buffered()
    val output=child.outputStream.buffered()
    fun send(value:JSONObject) {
        output.write(value.toString().encodeToByteArray())
        output.write(10)
        output.flush()
    }
    fun next():JSONObject {
        val line=ByteArrayOutputStream()
        while(line.size()<65536) {
            when(val b=input.read()) {
                -1 -> throw EOFException()
                10 -> {
                    val obj=JSONObject(line.toString("UTF-8"))
                    if(obj.getString("event")=="error")throw Problem(when(obj.optString("reason")) {
                        "mismatch" -> if(automatic)"Проверь ключ. Для перепривязки начни ручную передачу."
                            else "Не удалось подтвердить устройство. Проверь адрес или используй новый QR-код."
                        "pairing" -> "Отправитель не подтвердил ключ. Открой приём заново и попроси отправителя ввести адрес вручную или отсканировать новый QR-код."
                        "invalid" -> "Проверь адрес или отсканируй новый QR-код Hvpn."
                        "timeout" -> "Время ожидания истекло. Открой приём заново."
                        "rejected" -> "Передача отклонена."
                        else -> if(automatic)"Нет связи. Проверь сеть и настройки отправителя. Повторим автоматически."
                            else "Нет соединения. Открой приём на другом устройстве в той же сети и проверь адрес."
                    })
                    return obj
                }
                else -> line.write(b)
            }
        }
        throw IOException()
    }
}

internal class Nearby(private val app:Application) {
    private suspend fun <T> request(op:String,target:Destination?=null,
        pins:Collection<String> = emptyList(),digest:String="",body:suspend NearbyPipe.()->T):T=withContext(Dispatchers.IO) {
        val args=JSONObject().put("op",op).put("dir",File(app.noBackupFilesDir,"nearby").path)
            .put("name",Build.MODEL).put("target",target?.address).put("pin",target?.pin)
        args.put("pins",org.json.JSONArray(pins)).put("digest",digest)
        val network=if(op in setOf("send","receive","publish","pull"))app.localNetwork() else null
        if(network!=null)args.put("local",network.ip)
        val child=ProcessBuilder(File(app.applicationInfo.nativeLibraryDir,"libhvpn.so").path,"nearby")
            .redirectError(ProcessBuilder.Redirect.to(File("/dev/null"))).start()
        // Closing the sheet must unblock even a blocking accept/read on Dispatchers.IO.
        val closer=launch(start=CoroutineStart.UNDISPATCHED) {
            try { awaitCancellation() } finally { child.destroyForcibly() }
        }
        // Only listeners need Wi-Fi multicast. Ethernet and dialing still
        // work when a device does not provide the Wi-Fi service.
        val multicast=if(network?.wifi==true && (op=="publish" || op=="receive"))runCatching {
            app.getSystemService(WifiManager::class.java)?.createMulticastLock("hvpn:discovery")?.apply { acquire() }
        }.getOrNull() else null
        try {
            val pipe=NearbyPipe(child,op=="publish" || op=="pull")
            pipe.send(args)
            pipe.body()
        } finally {
            runCatching { multicast?.release() }
            closer.cancel()
            child.destroyForcibly()
            child.inputStream.close()
            runCatching { child.outputStream.close() }
        }
    }

    suspend fun publish(backend:Backend,plans:Map<String,SyncPlan>):String? = request("publish",pins=plans.keys) {
        val msg=next()
        if(msg.getString("event")=="idle")return@request null
        check(msg.getString("event")=="request")
        val pin=msg.getString("pin")
        val (digest,archive)=backend.syncExport(plans.getValue(pin),msg.optString("digest"))
        archive.use {
            currentCoroutineContext().ensureActive()
            send(JSONObject().put("size",it?.input?.channel?.size() ?: 0L).put("digest",digest))
            it?.input?.copyTo(output)
            output.flush()
        }
        check(next().getString("event")=="done")
        pin
    }

    suspend fun pull(backend:Backend,pin:String,last:String,links:Map<String,String>,
        applied:(String,Map<String,String>)->Unit) = request("pull",Destination("",pin),digest=last) {
        var msg=next()
        if(msg.getString("event")=="data") {
            val stream=ArchiveStream(input,msg.getLong("size"))
            val updated=backend.syncInstall(stream,links)
            check(stream.left==0L)
            applied(msg.getString("digest"),updated)
            send(JSONObject().put("ok",true))
            msg=next()
        }
        check(msg.getString("event")=="done")
    }

    suspend fun devices()=request("list") {
        val items=next().getJSONArray("devices")
        List(items.length()) {
            val d=items.getJSONObject(it)
            Destination(d.getString("address"),d.getString("pin"),d.getString("name"))
        }.sortedBy { it.name }
    }

    suspend fun forget(d:Destination)=request("forget",d) { check(next().getString("event")=="done") }

    suspend fun exchange(backend:Backend,target:Destination?,data:Snapshot?,
        ready:(Invitation)->Unit,awaitPairing:()->Unit,offerRebind:suspend (String)->Boolean,
        approve:suspend (Pairing)->Boolean?,progress:(String)->Unit,
        finish:(ImportPreview?,Boolean)->Unit) {
        var preview:ImportPreview?=null
        try {
            request(if(target==null)"receive" else "send",target) {
                var approved=false
                var sent=false
                while(true) {
                    val msg=next()
                    when(msg.getString("event")) {
                        "ready" -> withContext(Dispatchers.Main) {
                            ready(Invitation(msg.getString("address"),msg.getString("qr")))
                        }
                        "awaitPairing" -> {
                            check(target==null && !approved)
                            withContext(Dispatchers.Main) { awaitPairing() }
                        }
                        "keyChanged" -> {
                            check(target!=null && target.pin.isNotEmpty() && !approved)
                            val accepted=withContext(Dispatchers.Main) { offerRebind(target.name) }
                            if(!accepted)throw Problem("Время ожидания истекло. Открой приём заново.")
                            send(JSONObject().put("rebind",true))
                            withContext(Dispatchers.Main) { progress("Подключаемся для сверки кода…") }
                        }
                        "peer" -> {
                            val save=withContext(Dispatchers.Main) {
                                approve(Pairing(msg.getString("name"),msg.getString("code"),msg.getBoolean("trusted"),msg.getString("pin"),msg.optBoolean("rebind")))
                            }
                            send(JSONObject().put("allow",save!=null).put("remember",save==true))
                            if(save==null)throw Problem("Передача отменена.")
                            approved=true
                            withContext(Dispatchers.Main){progress("Ждём подтверждения на втором устройстве…")}
                        }
                        "send" -> {
                            check(approved && !sent && data!=null && target!=null)
                            withContext(Dispatchers.Main){progress("Отправляем выбранные данные…")}
                            backend.export(data,null).use { archive ->
                                send(JSONObject().put("size",archive.input.channel.size()))
                                archive.input.copyTo(output)
                                output.flush()
                            }
                            sent=true
                        }
                        "data" -> {
                            check(approved && target==null && preview==null)
                            withContext(Dispatchers.Main){progress("Получаем и проверяем данные…")}
                            val stream=ArchiveStream(input,msg.getLong("size"))
                            preview=backend.preview(stream)
                            check(stream.left==0L)
                            if(preview!!.data.items().isEmpty())throw Problem("Нет данных для импорта на Android.")
                            send(JSONObject().put("ok",true))
                        }
                        "done" -> {
                            check(sent || preview!=null)
                            val replaced=msg.optString("replaced")
                            if(replaced.isNotEmpty()) {
                                check(sent && target?.pin==replaced)
                                backend.autoSync.save(replaced,SyncPlan(),forget=true)
                            }
                            withContext(Dispatchers.Main) {
                                finish(preview,msg.optBoolean("saveFailed"))
                                preview=null
                            }
                            break
                        }
                        else -> throw IOException()
                    }
                }
            }
        } finally { preview?.discard?.invoke() }
    }
}
