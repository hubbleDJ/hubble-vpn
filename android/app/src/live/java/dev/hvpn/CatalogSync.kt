package dev.hvpn

import android.app.Application
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.os.SystemClock
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import kotlin.random.Random

internal val syncModes=linkedMapOf("off" to "Выключено","pull" to "Получать автоматически",
    "all" to "Отправлять всё","except" to "Всё, кроме…","only" to "Только выбранное")

internal class CatalogSync(private val app:Application,private val backend:Backend,private val scope:CoroutineScope) {
    private val prefs=app.getSharedPreferences("catalog-sync-v1",0)
    private val nearby=Nearby(app)
    private val guard=Mutex()
    private var loop:Job?=null
    private var scheduled:Job?=null
    @Volatile private var checkedAt=0L
    private val plans=readPlans()
    val statuses=MutableStateFlow<Map<String,String>>(emptyMap())

    private fun readPlans()=runCatching {
        val json=JSONObject(prefs.getString("plans","{}")!!)
        json.keys().asSequence().associateWith { pin ->
            val o=json.getJSONObject(pin)
            fun list(key:String):Set<String> {
                val arr=o.getJSONArray(key)
                return List(arr.length()){ arr.getString(it) }.toSet()
            }
            SyncPlan(o.getString("mode"),list("ids"),list("protected"),o.getBoolean("databases"))
        }.toMutableMap()
    }.getOrElse { mutableMapOf() }

    @Synchronized fun plan(pin:String)=plans[pin] ?: SyncPlan()
    @Synchronized fun conflict(pin:String,mode:String)=plans.any { (other,p) ->
        other!=pin && (mode=="pull" || mode!="off" && p.mode=="pull")
    }

    @Synchronized fun save(pin:String,plan:SyncPlan,forget:Boolean=false) {
        check(!conflict(pin,plan.mode))
        loop?.cancel()
        scheduled?.cancel()
        checkedAt=0L
        if(plan.mode=="off")plans.remove(pin) else plans[pin]=plan
        val data=JSONObject()
        plans.forEach { (key,p) ->
            data.put(key,JSONObject().put("mode",p.mode).put("ids",JSONArray(p.ids))
                .put("protected",JSONArray(p.protectedIds)).put("databases",p.databases))
        }
        val edit=prefs.edit().putString("plans",data.toString()).remove("last."+pin)
        if(forget)edit.remove("links."+pin)
        edit.apply()
        statuses.update { it-pin }
        start()
    }

    @Synchronized fun start() {
        val scheduler=app.getSystemService(JobScheduler::class.java)
        val id=47854
        val source=plans.entries.singleOrNull { it.value.mode=="pull" }?.key
        val grants=plans.filterValues { it.publishing }
        if(source==null) {
            if(scheduler.getPendingJob(id)!=null)scheduler.cancel(id)
        } else if(scheduler.getPendingJob(id)==null) {
            scheduler.schedule(JobInfo.Builder(id,ComponentName(app,SyncJob::class.java))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPersisted(true)
                .setPeriodic(15*60*1000L).build())
        }
        if(source==null && grants.isEmpty())return
        val old=loop
        loop=scope.launch {
            old?.join()
            while(isActive) {
                if(source!=null) {
                    checkNow()
                    delay(45000L+Random.nextLong(6000))
                } else {
                    try {
                        val pin=nearby.publish(backend,grants)
                        ensureActive()
                        if(pin!=null)complete(pin)
                    } catch(e:CancellationException){throw e}
                    catch(e:Exception) {
                        ensureActive()
                        statuses.update { current -> current+grants.keys.associateWith {
                            (e as? Problem)?.reason ?: "Ожидание сети или получателя"
                        } }
                        delay(4000)
                    }
                }
            }
        }
    }

    private fun complete(pin:String) {
        val time=LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm"))
        statuses.update { it+(pin to "Проверено в "+time) }
    }

    // A scheduled wake and the foreground loop can start at the same time.
    @Synchronized fun wake():Job {
        scheduled?.cancel()
        return scope.launch { checkNow() }.also { scheduled=it }
    }
    private suspend fun checkNow()=guard.withLock {
        val pin=synchronized(this){plans.entries.singleOrNull { it.value.mode=="pull" }?.key} ?: return@withLock
        if(checkedAt!=0L && SystemClock.elapsedRealtime()-checkedAt<5000)return@withLock
        try {
            val obj=JSONObject(prefs.getString("links."+pin,"{}")!!)
            val links=obj.keys().asSequence().associateWith { obj.getString(it) }
            nearby.pull(backend,pin,prefs.getString("last."+pin,"")!!,links) { digest,updated ->
                synchronized(this) {
                    if(plan(pin).mode=="pull")prefs.edit().putString("last."+pin,digest)
                        .putString("links."+pin,JSONObject(updated).toString()).apply()
                }
            }
            complete(pin)
        } catch(e:CancellationException){throw e}
        catch(e:Exception) {
            currentCoroutineContext().ensureActive()
            statuses.update { it+(pin to ((e as? Problem)?.reason ?: "Нет связи. Повторим автоматически.")) }
        }
        checkedAt=SystemClock.elapsedRealtime()
    }
}

class SyncJob:JobService() {
    private var job:Job?=null
    override fun onStartJob(params:JobParameters):Boolean {
        job=(createClient(application) as Backend).autoSync.wake()
        job!!.invokeOnCompletion { if(it==null)jobFinished(params,false) }
        return true
    }
    override fun onStopJob(params:JobParameters):Boolean {
        job?.cancel()
        return false
    }
}
