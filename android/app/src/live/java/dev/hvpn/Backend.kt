package dev.hvpn

import android.app.Application
import android.net.Uri
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.io.File
import java.time.Duration
import java.time.Instant
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.UUID

private var instance: Backend?=null
@Synchronized fun createClient(application: Application):Client =
    instance ?: Backend(application).also { instance=it }

class Backend(private val app: Application) : Client {
    override val demo=false
    override val selectionProgress=kotlinx.coroutines.flow.MutableStateFlow("")
    private val scope=CoroutineScope(Dispatchers.IO+SupervisorJob())
    private val lock=Mutex()
    private var vault=Vault(app)
    private var secrets=mutableMapOf<String,Material>()
    @Volatile private var loaded=false
    override val snapshots=MutableStateFlow(Vault.emptyState())
    override val currentCommand=MutableStateFlow<Request?>(null)
    private val prompt=kotlinx.coroutines.channels.Channel<Request>(kotlinx.coroutines.channels.Channel.CONFLATED)
    override val loginPrompts=prompt.receiveAsFlow()
    internal fun requestLogin(request:Request) { prompt.trySend(request) }
    private var state:Snapshot
        get()=snapshots.value
        set(value){snapshots.value=value}
    private var process:Engine?=null
    private val networkEvents=kotlinx.coroutines.channels.Channel<Pair<Engine,NetworkEvent>>(kotlinx.coroutines.channels.Channel.UNLIMITED)
    private var schedule:Job?=null
    @Volatile internal var autoStartedTunnel=false
        private set
    private val conditions=ConnectionConditions()
    internal val autoSync=CatalogSync(app,this,scope)
    init {
        autoSync.start()
        scope.launch {
            for((engine,event) in networkEvents)updateNetwork(engine,event)
        }
        scope.launch {
            combine(snapshots,currentCommand) { data,command -> data.widgetModel(command,autoStartedTunnel) }
                .distinctUntilChanged().collect { model ->
                    if(loaded) Widgets.update(app,model)
                }
        }
    }
    override fun initial()=state

    private fun shutdown() {
        conditions.clear()
        autoStartedTunnel=false
        schedule?.cancel()
        schedule=null
        val worker=process ?: return
        process=null
        worker.service?.engineExited(worker)
        worker.close()
        state=state.copy(running=false,profiles=state.profiles.map { it.reset().copy(networkPaused=false) })
    }
    private fun Profile.reset()=copy(stats=SessionStats(),connected=false,failed=false,retrying=false,retryStage=null,activeNodeId=null,server="—",maskedIp="—",duration="—",received="—",sent="—",latency=null)

    // Called only under lock. Do not publish a partial read or manufacture
    // an empty catalog when Android Keystore is still starting after boot.
    private suspend fun loadCatalog() {
        if(loaded)return
        var failure=CatalogIssue.IO
        for(wait in listOf(0L,350L,1000L)) {
            if(wait>0)delay(wait)
            val candidate=Vault(app)
            val material=mutableMapOf<String,Material>()
            val snapshot=try { candidate.read(material) }
            catch(e:CancellationException){throw e}
            catch(e:Exception){
                failure=when(e) {
                    is CatalogUnavailable -> e.issue
                    is java.security.GeneralSecurityException,is java.security.ProviderException -> CatalogIssue.KEY
                    is IOException -> CatalogIssue.IO
                    else -> CatalogIssue.FORMAT
                }
                if(failure==CatalogIssue.FORMAT || failure==CatalogIssue.LOCKED)break
                continue
            }
            vault=candidate
            secrets=material
            loaded=true
            state=snapshot
            return
        }
        throw CatalogUnavailable(failure)
    }

    private suspend fun operation(work:suspend ()->Reply):Reply=withContext(Dispatchers.IO) {
        lock.withLock {
            try {
                loadCatalog()
                val history=state.events
                try { work() } finally {
                    if(state.events!=history) runCatching { vault.saveEvents(state.events) }
                }
            } catch(e:CatalogUnavailable) {
                val message=when {
                    loaded -> "Не удалось сохранить изменения. Проверь доступ к ключу Android."
                    e.issue==CatalogIssue.LOCKED -> e.issue.description
                    else -> e.issue.description+" Исходный каталог не изменён. Повтори попытку или восстанови профили через «Импорт и экспорт»."
                }
                Reply(state,error=message)
            } catch(e:Problem) {
                Reply(state,error=e.reason)
            } catch(e:CancellationException) {
                if(e !is TimeoutCancellationException) throw e
                shutdown()
                Reply(state,error="Сервис Hvpn не запустился.")
            } catch(_:Exception) {
                if(process?.alive==false) shutdown()
                Reply(state,error="Не удалось выполнить команду Hvpn.")
            } finally {
                if(process?.service==null){process?.close();process=null}
            }
        }
    }
    private fun engine(applyCurrent:Boolean=true):Engine {
        process?.takeIf { it.alive }?.let {return it}
        shutdown()
        if(applyCurrent)vault.geo(state)
        lateinit var worker:Engine
        worker=Engine(app,vault.geoDir,{selectionProgress.value=it}){ event ->
            networkEvents.trySend(worker to event)
        }
        if(applyCurrent) try {
            worker.call("apply",JSONObject().put("config",vault.encode(state,secrets,includeStored=false))).checkError()
        } catch(e:Exception) {worker.close();throw e}
        process=worker
        return worker
    }
    private fun JSONObject.checkError() {
        optString("Error").takeIf {it.isNotBlank()}?.let{throw Problem(it)}
    }
    override suspend fun currentNetwork():KnownNetwork? {
        var result:KnownNetwork?=null
        operation {
            result=engine().currentNetwork(app,null)
            Reply(state)
        }
        return result
    }

    private fun evaluateNetwork(worker:Engine,initial:Boolean):List<Request> {
        val rules=state.vpn.filter { it.hasCondition }.flatMap { it.networkFilters }
        val identity=if(rules.isEmpty()) KnownNetwork() else worker.currentNetwork(app,rules)
        val (updated,actions)=conditions.evaluate(state,identity,initial)
        state=updated
        return actions
    }

    private suspend fun startRouting():Reply {
        if(state.vpn.any { it.hasCondition }) evaluateNetwork(engine(),true)
        return execute(Request(Command.ROUTING),automatic=state.routingStarts())
    }

    private suspend fun updateNetwork(worker:Engine,event:NetworkEvent)=operation {
        if(process!==worker || !worker.alive || worker.service?.isCurrent()!=true)return@operation Reply(state)
        publish(worker.call(event.command))
        if(event==NetworkEvent.LOST || !state.running)return@operation Reply(state)
        val actions=evaluateNetwork(worker,false)
        for(req in actions) {
            val p=state.vpn.firstOrNull { it.id==req.profile } ?: continue
            if(process!==worker || !worker.alive || worker.service?.isCurrent()!=true)break
            execute(req,saved=if(req.command==Command.CONNECT)p.lastNode else null)
        }
        if(event==NetworkEvent.RESTORED && state.running) {
            for(p in state.vpn.filter { !it.networkPaused && it.resumeOnNetwork() && actions.none { a->a.profile==it.id } }) {
                if(process!==worker || !worker.alive || worker.service?.isCurrent()!=true)break
                execute(Request(Command.RECONNECT,p.id))
            }
        }
        Reply(state)
    }
    internal suspend fun loadForWidgets() {
        if(!loaded)operation { Reply(state) }
    }
    override suspend fun sync()=operation {
        process?.let { worker ->
            if(!worker.alive) shutdown() else {
                val status=worker.call("status")
                if(!status.optBoolean("Running")) shutdown() else publish(status)
            }
        }
        Reply(state)
    }
    private fun publish(reply:JSONObject) {
        val running=reply.optBoolean("Running")
        val statuses=reply.list("Status").associateBy{it.getString("ProfileID")}
        val ping=reply.optJSONObject("Ping")
        var remember=false
        val switches=mutableListOf<Event>()
        val starts=reply.optJSONObject("Starts")
        val observations=reply.list("Observations").groupBy { it.optString("Profile") }
        state=state.copy(running=running,databases=vault.hasDatabases(),profiles=state.profiles.map { p ->
            val checks=observations[p.id].orEmpty()
            val attempt=starts?.optJSONObject(p.id) ?: reply
            val rejected=attempt.list("Rejected")
            switches+=p.measurements(attempt,checks)
            val checkIP=running && state.network?.disableIPCheck==false
            val at=reply.optJSONObject("ExitAt")?.optLong(p.id)?:0L
            val ip=if(checkIP)reply.optJSONObject("Exits")?.optString(p.id).orEmpty().ifBlank { "—" } else "—"
            if(p.direct) {
                val refresh=checks.isNotEmpty()
                val next=when {
                    ping?.has(p.id)==true -> ping.optInt(p.id).takeIf { it>=0 }
                    refresh -> reply.optInt("DirectMS").takeIf {it>0}
                    else -> p.latency
                }
                return@map p.copy(connected=running,latency=next,
                    maskedIp=if(!checkIP || reply.optBoolean("Collected"))ip else p.maskedIp,
                    stats=p.stats.observe(null,0,checkIP,ip,at))
            }
            val status=statuses[p.id]
            val connected=running && status!=null && status.optLong("SessionID")!=0L
            val active=if(connected)status.getString("NodeID") else null
            val latency=if(connected && status.optBoolean("Measured"))
                (status.getLong("Latency")/1000000).toInt() else null
            val latest=checks.associateBy { it.optString("Node") }
            val sources=(p.sources+p.archive).map {src->src.copy(servers=src.servers.map { node ->
                val sample=latest[node.id]
                val rejection=if(attempt.optString("RejectedProfile")==p.id) rejected.firstOrNull { it.optString("ID")==node.id } else null
                when {
                    rejection!=null && active!=node.id -> node.copy(latency=null,error=rejection.failureText())
                    ping?.has(node.id)==true -> {
                        val ms=ping.getInt(node.id)
                        node.copy(latency=ms.takeIf{it>=0},error=if(ms<0)"Проверка не прошла" else null)
                    }
                    sample!=null && sample.optString("Reason").isNotEmpty() -> node.copy(latency=null,error=sample.failureText())
                    sample!=null -> node.copy(latency=sample.optInt("Millis"),error=null)
                    active==node.id && (!p.connected || p.activeNodeId!=active || node.latency==null && node.error==null) -> node.copy(latency=latency,error=null)
                    else->node
                }
            })}
            val base=p.copy(sources=sources.take(p.sources.size),archive=sources.drop(p.sources.size))
            if(!connected) {
                val retry=running && status?.optString("State")=="connecting"
                val failed=running && (retry || status?.optString("State")=="failed")
                if(p.connected && failed) switches+=Event(p.id,LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd.MM HH:mm")),
                    "Потеря соединения","Трафик профиля заблокирован",true)
                val wait=reply.optJSONObject("RetryInSeconds")?.optInt(p.id,-1) ?: -1
                val accessRejections=status?.optInt("AccessRejected") ?: 0
                val stage=when {
                    retry -> status.optJSONObject("Progress")?.takeIf { it.optString("Stage").isNotEmpty() }?.let(::progressStage)
                    failed && accessRejections>0 -> "Отказы при проверке сайтов · $accessRejections" + if(wait>0)" · повтор через $wait с" else ""
                    failed && wait>=0 -> if(wait==0) "Поиск сервера…" else "Повтор через $wait с"
                    else -> null
                }
                if(p.retrying && failed && !retry) switches+=Event(p.id,LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd.MM HH:mm")),
                    "Повторное подключение",rejectionReason(status.optString("LastError")),true)
                return@map base.reset().copy(failed=failed,retrying=retry,retryStage=stage)
            }
            if(p.failed) switches+=Event(p.id,LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd.MM HH:mm")),
                "Восстановление","Соединение восстановлено",false)
            val since=Duration.between(Instant.parse(status.getString("ConnectedAt")),Instant.now()).seconds.coerceAtLeast(0)
            val node=sources.flatMap{it.servers}.find{it.id==active}
            val stats=p.stats.observe(active,Instant.parse(status.getString("ConnectedAt")).toEpochMilli(),checkIP,ip,at)
            val saved=if(p.autoConnect)active else null
            if(saved!=p.lastNode) remember=true
            if(p.connected && p.activeNodeId!=active) switches+=Event(p.id,LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd.MM HH:mm")),
                "Смена сервера",if(status.optBoolean("Archive")) "Выбран резерв из архива" else "Выбран основной сервер",false)
            val replacing=status.optString("State")=="reconnecting" && status.optJSONObject("Progress")?.optString("Stage").orEmpty().isNotBlank()
            base.copy(connected=true,failed=false,retrying=replacing,retryStage=if(replacing)"Ищем замену…" else null,activeNodeId=active,lastNode=saved,stats=stats,latency=latency,maskedIp=ip,server=(node?.name ?: "—")+if(status.optBoolean("Archive"))" · резерв" else "",
                duration="%02d:%02d:%02d".format(since/3600,since/60%60,since%60),
                received=traffic(status.getLong("Received")),sent=traffic(status.getLong("Sent")))
        })
        if(switches.isNotEmpty()) state=state.copy(events=(switches+state.events).boundedHistory())
        if(remember) {
            // A fast-start hint is optional. A failed cache write must not
            // undo a successful live connection or rewrite a previous catalog.
            runCatching {vault.save(vault.encode(state,secrets))}
        }
        val worker=process ?: return
        worker.takeIf { it.alive }?.service?.notifyState(when {
            state.vpn.any{it.failed}->"Ошибка подключения · совпадающий трафик заблокирован"
            state.active.isEmpty()->"Маршрутизация без подключённых VPN"
            else->"Активных подключений · "+state.active.size
        },worker)
    }
    private fun traffic(n:Long)=when {
        n>=1024*1024 -> "%.1f МБ".format(n/1048576.0)
        n>=1024 -> "%.1f КБ".format(n/1024.0)
        else -> "$n Б"
    }

    private fun prepareStore(proposal:Snapshot,input:Map<String,Material>):Triple<Snapshot,MutableMap<String,Material>,JSONObject> {
        val materials=input.toMutableMap()
        val next=proposal.withLibrary(materials).withNetworks()
        if(next.knownNetworks.size>128)throw Problem("Можно сохранить до 128 знакомых сетей.")
        val ids=next.library.map {it.id}.toSet()+next.vpn.flatMap { it.sources+it.archive }.map {it.id}.toSet()+next.stored.map {it.id}
        val kept=materials.filterKeys {it in ids}.toMutableMap()
        if((next.geoNames.keys+next.sets.geoCodes()).size>200) throw Problem("В каталоге может быть до 200 геонаборов.")
        val doc=vault.encode(next,kept)
        if(doc.toString().toByteArray().size>10*1024*1024) throw Problem("Каталог превышает 10 МБ.")
        return Triple(next,kept,doc)
    }

    private fun store(proposal:Snapshot,input:Map<String,Material>,prevalidated:Boolean=false,replacingGeo:Boolean=false):Reply {
        val (next,kept,doc)=prepareStore(proposal,input)
        // Imports are validated by the helper. Copying or removing a source
        // only reuses validated data and needs no network while stopped.
        val shelfOnly=!replacingGeo && next.profiles==state.profiles && next.sets==state.sets && next.network==state.network &&
            next.databases==state.databases && (next.knownNetworks!=state.knownNetworks || next.library!=state.library || next.stored!=state.stored || next.geoNames!=state.geoNames)
        if(shelfOnly || (prevalidated && !state.running && process==null)) {
            vault.save(doc)
            secrets=kept
            state=if(shelfOnly) state.copy(stored=next.stored,geoNames=next.geoNames,library=next.library,knownNetworks=next.knownNetworks)
                else next.copy(events=state.events.filter { ev->next.profiles.any {it.id==ev.profile} })
            return Reply(state)
        }
        vault.geo(next)
        val fresh=process?.alive!=true
        val worker=engine(applyCurrent=false)
        val response=try {
            worker.call("apply",JSONObject().put("config",vault.encode(next,kept,includeStored=false))).also { it.checkError() }
        } catch(e:Exception) {
            if(fresh) shutdown()
            throw e
        }
        try {vault.save(doc)} catch(_:Exception) {
            val rollback=worker.call("apply",JSONObject().put("config",vault.encode(state,secrets,includeStored=false)))
            publish(rollback)
            throw Problem("Не удалось сохранить настройки на устройстве.")
        }
        fun Snapshot.rules()=vpn.filter { it.hasCondition }.associate { it.id to it.networkFilters }
        val conditionsChanged=state.rules()!=next.rules()
        secrets=kept
        state=next.copy(events=state.events.filter {ev->next.profiles.any { it.id==ev.profile }})
        publish(response)
        if(conditionsChanged && state.running) networkEvents.trySend(worker to NetworkEvent.DNS)
        return Reply(state)
    }
    override suspend fun save(next:Snapshot,base:Snapshot?)=operation {
        // A form can be submitted while server selection or a refresh owns the lock.
        // Never overwrite new bindings, imported rules or an updated server list.
        fun Source.layout()=Triple(id,libraryId,servers.map { it.id })
        fun Snapshot.layout()=library.map { it.layout() } to profiles.map { p ->
            p.id to (p.sources+p.archive).map { it.layout() }
        }
        if(base!=null && base!==state && (base.sets!=state.sets || base.knownNetworks!=state.knownNetworks || base.layout()!=state.layout()))
            throw Problem("Список обновился. Проверь изменения и повтори сохранение.")
        val latest=state.vpn.associateBy { it.id }
        val proposed=if(base==null || base===state)next else next.copy(profiles=next.profiles.map { p ->
            latest[p.id]?.let { p.copy(lastNode=it.lastNode) } ?: p
        })
        val linked=proposed.withAttachedRules(state) { item ->
            // The normalized bundle deliberately omits route directives.
            secrets.getValue(item.libraryId).fileRoutes
        }
        store(linked,secrets)
    }

    override suspend fun deleteItem(snapshot:Snapshot,target:CatalogRemoval)=operation {
        if(state.running) process?.let { publish(it.call("status")) }
        val change=target.applyTo(state)
        if(change.error!=null) change else store(change.state,secrets,prevalidated=true)
    }

    override suspend fun removeSource(snapshot:Snapshot,target:SourceRemoval)=operation {
        // Auto-selection can change the active server while the dialog is open.
        if(state.running) process?.let { publish(it.call("status")) }
        val change=target.applyTo(state)
        if(change.error!=null) change else store(change.state,secrets,prevalidated=true)
    }

    override suspend fun copyProfile(snapshot:Snapshot,id:String,newId:String,name:String)=operation {
        state.copyError(id,name)?.let { throw Problem(it) }
        val copy=state.duplicateProfile(id,newId,name)
        val materials=copy.sourceOrigins.mapValues { (_,oldId) ->
            secrets[oldId] ?: throw Problem("Не удалось прочитать конфигурацию профиля.")
        }
        store(copy.next,secrets+materials,prevalidated=true)
    }

    internal suspend fun activate(item:Stored)=operation {
        val original=secrets[item.id]?.takeIf { item in state.stored } ?: throw Problem("Профиль больше не доступен.")
        val materials=mutableMapOf<String,Material>()
        val doc=Transfer.activate(app,original.content)
        val restored=vault.decode(doc,materials)
        if(restored.vpn.size!=1 || restored.stored.isNotEmpty() || doc.optInt("omitted")!=0 || doc.optInt("skipped")!=0)
            throw Problem("Часть конфигурации пока не поддерживается. Исходная копия сохранена.")
        val next=state.copy(stored=state.stored-item).merged(restored.newSources(state,secrets+materials))
        store(next,secrets+materials,prevalidated=true)
    }
    internal suspend fun preview(uri:Uri,password:String?)=preview { Transfer.open(app,uri,password,it) }
    internal suspend fun preview(input:java.io.InputStream)=preview { Transfer.open(app,input,null,it) }
    private suspend fun preview(read:(File)->JSONObject)=withContext(Dispatchers.IO) {
        val materials=mutableMapOf<String,Material>()
        val stage=File(app.cacheDir,"geo-preview-"+UUID.randomUUID())
        if(!stage.mkdir()) throw IOException()
        try {
            val doc=read(stage)
            val imported=vault.decode(doc,materials)
            val (version,matches,recovery)=lock.withLock {
                val failed=try { loadCatalog();false } catch(e:CatalogUnavailable) {
                    if(e.issue==CatalogIssue.LOCKED)throw Problem(e.issue.description)
                    true
                }
                Triple(secrets,if(failed)emptyMap() else state.matchesFor(imported,secrets,materials),failed)
            }
            ImportPreview(imported,doc.warnings(imported),matches,recovery,{stage.deleteRecursively()}) { ids,actions ->
                try {
                    if(recovery) recoverImport(imported.pickImport(ids,actions),materials,stage)
                    else operation {
                        // Every catalog write swaps this map. Status polls leave it intact.
                        if(version!==secrets || materials.keys.any { it in secrets })
                            throw Problem("Каталог изменился. Открой архив заново.")
                        val chosen=imported.pickImport(ids,actions)
                        val (next,kept)=state.resolveImport(chosen,matches,secrets,materials)
                        if(!chosen.data.databases) store(next,kept,prevalidated=true)
                        else installArchive(next,kept,stage)
                    }
                } finally {stage.deleteRecursively()}
            }
        } catch(e:Exception) {stage.deleteRecursively();throw e}
    }

    // Manual import only, after a second confirmation. A new slot keeps the
    // unreadable catalog, journal, key and geodata intact even across a crash.
    private suspend fun recoverImport(selection:ImportSelection,materials:Map<String,Material>,stage:File):Reply=
        withContext(Dispatchers.IO) {
            lock.withLock {
                try {
                    val readable=try { loadCatalog();true } catch(e:CatalogUnavailable) {
                        if(e.issue==CatalogIssue.LOCKED)throw Problem(e.issue.description)
                        false
                    }
                    if(readable)return@withLock Reply(state,error="Местные профили снова доступны. Повтори импорт для объединения.")
                    val (proposal,input)=Vault.emptyState().resolveImport(selection,emptyMap(),emptyMap(),materials)
                    val (_,_,doc)=prepareStore(proposal,input)
                    val storage=CatalogStorage.fresh(app)
                    val geo=File(app.noBackupFilesDir,"geo-"+UUID.randomUUID())
                    var activated=false
                    try {
                        val candidate=Vault(app,storage)
                        candidate.geoDir=geo
                        if(selection.data.databases) {
                            if(!stage.renameTo(geo) || !candidate.hasDatabases())throw Problem("Не удалось восстановить базы GeoIP и GeoSite.")
                        } else if(!geo.mkdir())throw IOException()
                        candidate.save(doc)
                        val restored=mutableMapOf<String,Material>()
                        val snapshot=candidate.read(restored)
                        currentCoroutineContext().ensureActive()
                        storage.activate()
                        activated=true
                        vault=candidate
                        secrets=restored
                        loaded=true
                        state=snapshot
                        Reply(state)
                    } finally {
                        if(!activated) {
                            storage.discardUnpublished()
                            geo.deleteRecursively()
                        }
                    }
                } catch(e:CancellationException){throw e}
                catch(e:Problem){Reply(state,error=e.reason)}
                catch(_:Exception){Reply(state,error="Не удалось проверить новый каталог. Прежние данные сохранены. Повтори импорт.")}
            }
        }

    // The encrypted AtomicFile is the commit point for the new pair. A failed
    // validation or write leaves the old directory usable after restart.
    private fun installArchive(next:Snapshot,kept:Map<String,Material>,stage:File):Reply {
        if(state.running) throw Problem("Перед заменой геобаз останови VPN.")
        shutdown()
        val previous=vault.geoDir
        val installed=File(app.noBackupFilesDir,"geo-"+UUID.randomUUID())
        if(!stage.renameTo(installed))throw Problem("Открой архив заново.")
        vault.geoDir=installed
        val result=try {
            if(!vault.hasDatabases())throw Problem("В архиве нет обеих баз.")
            store(next,kept,replacingGeo=true)
        } catch(e:Exception) {
            shutdown()
            vault.geoDir=previous
            installed.deleteRecursively()
            throw e
        }
        if(previous!=app.filesDir) previous.deleteRecursively()
        else listOf("geoip.dat","geosite.dat").forEach { File(previous,it).delete() }
        return result
    }
    internal suspend fun syncExport(plan:SyncPlan,last:String):Pair<String,PendingExport?> {
        loadForWidgets()
        return lock.withLock {
            if(!loaded)throw Problem("Каталог недоступен.")
            val selected=state.syncSelection(plan)
            val doc=vault.encode(selected,secrets,portable=true).put("databases",selected.databases).put("sync",true)
            // Exclude the current server and hash before generating random portable IDs.
            doc.list("profiles").forEach { it.remove("lastNode") }
            val bytes=doc.toString().toByteArray()
            try {
                val hash=java.security.MessageDigest.getInstance("SHA-256")
                if(selected.databases)for(name in listOf("geoip.dat","geosite.dat")) {
                    val f=File(vault.geoDir,name)
                    hash.update((f.parentFile!!.name+":"+f.length()+":"+f.lastModified()).toByteArray())
                }
                val digest=android.util.Base64.encodeToString(hash.digest(bytes),android.util.Base64.NO_WRAP)
                digest to if(last==digest)null else Transfer.prepare(app,bytes,null,vault.geoDir)
            } finally { bytes.fill(0) }
        }
    }

    internal suspend fun syncInstall(stream:java.io.InputStream,previous:Map<String,String>):Map<String,String> {
        val stage=File(app.cacheDir,"geo-sync-"+UUID.randomUUID())
        if(!stage.mkdir())throw IOException()
        try {
            val doc=Transfer.open(app,stream,null,stage)
            val materials=mutableMapOf<String,Material>()
            val incoming=vault.decode(doc,materials)
            val links=mutableMapOf<String,String>()
            val reply=operation {
                currentCoroutineContext().ensureActive()
                if(materials.keys.any { it in secrets })throw Problem("Конфликт идентификаторов.")
                val matches=state.matchesFor(incoming,secrets,materials).toMutableMap()
                // The remote ID only indexes a mapping established by this device.
                fun bind(field:String,prefix:String,local:Set<String>) {
                    for(row in doc.list(field)) {
                        if(field=="sets" && !row.has("syncOrigin"))continue
                        val id=row.getString("id")
                        val origin=prefix+row.optString("syncOrigin",id)
                        val target=previous[origin]
                        if(target!=null && target in local)matches[id]=ImportMatch(target,"",ImportAction.REPLACE)
                        check(links.put(origin,matches[id]?.target ?: id)==null)
                    }
                }
                bind("profiles","p:",state.vpn.map { it.id }.toSet())
                bind("library","s:",state.library.map { it.id }.toSet())
                bind("sets","r:",state.sets.map { it.id }.toSet())
                bind("stored","x:",state.stored.map { it.id }.toSet())
                val chosen=incoming.pickImport(incoming.items(),matches.mapValues { ImportAction.REPLACE })
                val (next,kept)=state.resolveImport(chosen,matches,secrets,materials,sync=true)
                currentCoroutineContext().ensureActive()
                if(chosen.data.databases)installArchive(next,kept,stage)
                else store(next,kept,prevalidated=true)
            }
            reply.error?.let { throw Problem(it) }
            return links
        } finally { stage.deleteRecursively() }
    }

    internal suspend fun export(selected:Snapshot,password:String?)=withContext(Dispatchers.IO) {
        lock.withLock {
            val doc=vault.encode(selected,secrets,portable=true).put("databases",selected.databases)
            val bytes=doc.toString().toByteArray()
            try { Transfer.prepare(app,bytes,password,vault.geoDir) } finally { bytes.fill(0) }
        }
    }

    override suspend fun preview(text:String, uri:Uri?, subscription:Boolean, replaceId:String?, receive:(SourcePreview)->Unit)=operation {
        val material=when {
            subscription -> {
                val link=text.trim()
                if(!link.startsWith("https://",true) || link.length>8192 || link.any { it.isWhitespace() } || '#' in link)
                    throw Problem("Нужна корректная HTTPS-ссылка подписки.")
                download(link)
            }
            uri!=null -> {
                if(uri.scheme!="content")throw Problem("Выбери файл через системный диалог.")
                val bytes=app.contentResolver.openInputStream(uri)?.use { Vault.readBounded(it) } ?: throw Problem("Файл недоступен.")
                Material(bytes.decodeToString().trim())
            }
            else -> Material(text.trim())
        }
        val result=parseResult(material)
        val source=parse(material,result)
        if(source.family!="Подписки") throw Problem("Выбери отдельный тип подключения для этого файла.")
        val report=result.optJSONObject("Import")
        val issues=report?.list("Skipped").orEmpty()
        val summary=buildString {
            append("Доступно ").append(source.servers.size).append(" из ").append(report?.optInt("Total") ?: source.servers.size)
            append(" · дубликаты ").append(report?.optInt("Duplicates") ?: 0)
            append(" · пропущено ").append(issues.size)
            append("\n").append(source.servers.groupingBy { it.protocol }.eachCount().entries.joinToString("   ") { it.key+" · "+it.value })
            for(issue in issues)append("\n№ ").append(issue.optInt("Index")).append(" · ").append(issue.optString("Reason"))
        }
        val before=replaceId?.let { secrets[it] }
        receive(SourcePreview(summary) { name -> operation {
            if(replaceId!=null && (before==null || secrets[replaceId]!=before))throw Problem("Источник изменился. Проверь его ещё раз.")
            if(subscription)saveReviewedSubscription(replaceId,name,material.subscription,material)
            else append(null,material,name,"static",replaceId,source)
        } })
        Reply(state)
    }

    private fun parseResult(material:Material):JSONObject =
        engine().call("parse",JSONObject().put("raw",material.content).put("format",material.format)).also { it.checkError() }

    private fun parse(material:Material):Source=parse(material,parseResult(material))
    private fun parse(material: Material,result:JSONObject):Source {
        val nodes=result.list("Servers").map { n ->
            val params=n.optJSONObject("Parameters")
            val id=n.getString("ID")
            Server(n.getString("Name"),null,
                protocol=n.getString("Protocol"),familyID=n.optString("Family"),transport=n.optString("Transport"),id=id,needsAuth=n.optBoolean("NeedsAuth"),parameters=params?.keys()?.asSequence()?.associateWith{params.getString(it)}.orEmpty())
        }
        if(nodes.isEmpty()) throw Problem("В источнике нет серверов.")
        val title=if(material.subscription.isNotBlank()) Uri.parse(material.subscription).host ?: "Подписка" else nodes.first().name
        return Source(title,nodes,id=UUID.randomUUID().toString(),refreshable=material.subscription.isNotEmpty())
    }
    private fun download(url:String):Material=try {
        Material(Vault.fetch(url).decodeToString(),url)
    } catch(_:Exception) {throw Problem("Подписку загрузить не удалось. Проверь HTTPS-ссылку и сеть.")}
    private fun JSONObject.fileRoutes():List<String> {
        val routes=list("Servers").first().optJSONArray("Routes") ?: return emptyList()
        return List(routes.length()){routes.getString(it)}
    }

    override suspend fun add(id:String?,text:String,uri:Uri?,name:String,kind:String,replaceId:String?,files:List<Uri>,skipInvalid:Boolean)=operation {
        val p=id?.let { state.vpn.single { it.id==id } }
        if(kind=="vless" || kind=="hysteria2") {
            val (material,source)=parseKeySource(text,kind,skipInvalid,::parse)
            return@operation append(p,material,name,kind,replaceId,source)
        }
        val bytes=if(files.isNotEmpty())app.contentResolver.vpnDocuments(files)
            else if(uri==null)text.trim().encodeToByteArray() else {
            if(uri.scheme!="content")throw Problem("Выбери файл через системный диалог.")
            app.contentResolver.openInputStream(uri)?.use{Vault.readBounded(it)} ?: throw Problem("Файл недоступен.")
        }
        val original=if(files.isEmpty())bytes.decodeToString().trim() else ""
        val input=if(kind=="wireguard" && original.startsWith("vpn://")) {
            val result=engine().call("parse",JSONObject().put("format","amnezia").put("raw",original))
            result.checkError()
            result.getString("Bundle")
        } else original
        val openVPN=files.isNotEmpty() || kind=="openvpn" || kind.isEmpty() && (input.startsWith("PK") ||
            input.lineSequence().any { it.trim()=="client" || it.trim().startsWith("remote ") })
        if(openVPN) {
            val parsed=engine().call("parse",JSONObject().put("format","file")
                .put("file",android.util.Base64.encodeToString(bytes,android.util.Base64.NO_WRAP)))
            parsed.checkError()
            append(p,Material(parsed.getString("Bundle"),format="openvpn",fileRoutes=parsed.fileRoutes()),name,kind,replaceId)
        } else if(p==null) {
            append(null,Material(input),name=name,kind=kind,replaceId=replaceId)
        } else {
            val item=state.library.find { input.isNotEmpty() && secrets[it.id]?.subscription==input }
            if(item!=null){
                if(!p.canLink(item))throw Problem("Источник уже добавлен или нужен отдельный профиль.")
                store(state.copy(profiles=state.profiles.map { if(it.id==id)p.link(listOf(item)) else it }),secrets)
            } else append(p,if(input.startsWith("https://") && !input.contains('\n'))download(input) else Material(input))
        }
    }

    override suspend fun custom(id:String?,kind:String,fields:Map<String,String>,name:String,replaceId:String?)=operation {
        val p=id?.let { state.vpn.single { it.id==id } }
        if(p!=null && p.sources.isNotEmpty())throw Problem("Используй пустой профиль.")
        if(fields.values.any { value->value.any { it.isISOControl() } })throw Problem("Проверь поля подключения.")
        if(kind=="bypass" && p!=null && p.route==null)throw Problem("Сначала назначь набор правил для прямого подключения.")
        val previous=replaceId?.let { secrets[it] ?: throw Problem("Источник не найден.") }
        val seed=ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val key=android.util.Base64.encodeToString(seed,android.util.Base64.NO_WRAP)
        seed.fill(0)
        val host=fields["host"].orEmpty().let { if(':' in it) "[$it]" else it }
        val material=when(kind) {
            "ssh"-> Material(JSONObject(fields).put("kind",kind).put("seed",previous?.let { JSONObject(it.content).run { optString("seed").ifBlank { getString("Seed") } } } ?: key).put("port",fields.getValue("port").toIntOrNull() ?: 0).toString(),format=kind)
            "bypass"-> Material(JSONObject().put("kind",kind).toString(),format=kind)
            "wireguard"->if(previous!=null)Material(editedPeer(previous.content,fields,"$host:${fields["port"]}")) else Material("[Interface]\nPrivateKey = $key\nAddress = ${fields["ip"]}/32\nDNS = ${fields["dns"]}\n"+
                "[Peer]\nPublicKey = ${fields["key"]}\nEndpoint = $host:${fields["port"]}\nAllowedIPs = 0.0.0.0/0")
            else->throw Problem("Неизвестный тип подключения.")
        }
        append(p,material,name=name,kind=kind,replaceId=replaceId)
    }

    private fun append(p:Profile?,material:Material,name:String="",kind:String="",replaceId:String?=null,
                       source:Source=parse(material)):Reply {
        if(replaceId!=null) {
            if(p!=null)throw Problem("Выбери источник в библиотеке.")
            val materials=secrets.toMutableMap()
            val next=state.replaceSource(replaceId,source,name,kind,material,materials)
            return store(next,materials)
        }
        if(p==null) {
            val proposal=state.withLocalSource(source,name,kind,material,secrets)
            return store(proposal,secrets+(proposal.library.last().id to material),prevalidated=true)
        }
        val protocol=source.servers.first().protocol
        val type=if(p.sources.isEmpty()&&material.subscription.isEmpty())protocol else p.type
        val binding=if(name.isBlank())source else source.copy(name=name.trim())
        val updated=p.copy(sources=p.sources+binding,type=type)
        val profiles=if(material.format=="bypass")listOf(updated)+(state.profiles-p)
            else state.profiles.map { if(it.id==p.id)updated else it }
        return store(state.copy(profiles=profiles).withLocalRules(updated,material.fileRoutes),secrets+(source.id to material))
    }

    private fun refresh(p:Profile,index:Int?) {
        val selected=p.sources.filterIndexed { i,s->s.refreshable && (if(index!=null)i==index else s.enabled) }
            .map { it.libraryId }.toSet()
        refreshLibrary(selected)
    }

    override suspend fun saveSubscription(id:String?,name:String,url:String)=operation {
        saveReviewedSubscription(id,name,url,null)
    }
    private fun saveReviewedSubscription(id:String?,name:String,url:String,reviewed:Material?):Reply {
        val title=name.trim()
        if(title.isEmpty() || title.length>80 || title.any { it.isISOControl() })
            throw Problem("Укажи название подписки до 80 символов.")
        val link=url.trim()
        if(id!=null && state.library.none {it.id==id && it.refreshable})throw Problem("Подписка не найдена.")
        if(id!=null && (link.isEmpty() || link==secrets.getValue(id).subscription)) {
            return store(state.copy(library=state.library.map { if(it.id==id) it.copy(name=title) else it }),secrets)
        }
        if(!link.startsWith("https://",true) || link.length>8192 || link.any { it.isWhitespace() } || '#' in link)
            throw Problem("Нужна корректная HTTPS-ссылка подписки.")
        if(state.library.any {it.id!=id && secrets[it.id]?.subscription==link})
            throw Problem("Такая подписка уже есть в источниках.")
        val key=id ?: "src-"+UUID.randomUUID()
        return refreshLibrary(setOf(key),title,link,reviewed)
    }

    override suspend fun refreshSource(id:String)=operation {
        if(state.library.none { it.id==id && it.refreshable })throw Problem("Подписка не найдена.")
        refreshLibrary(setOf(id))
    }

    override suspend fun pingSource(id:String,server:String?)=operation {
        val item=state.library.firstOrNull { it.id==id && it.family=="Подписки" }
            ?: throw Problem("Выбери подписку или список серверов.")
        val material=secrets.getValue(id)
        val nodes=item.servers.map { it.id }.filter { server==null || it==server }.distinct()
        if(nodes.isEmpty())throw Problem("Нет серверов для проверки.")
        val worker=engine()
        // The helper has a 55 s deadline per call and a 6 s timeout per server.
        // Leave headroom for concurrent automatic checks on the shared pool.
        val batchSize=(state.network?.parallel ?: 8).coerceAtLeast(1)*5
        var current=item
        for(batch in nodes.chunked(batchSize)){
            if(nodes.size>batchSize)selectionProgress.value="Проверяем серверы · ${nodes.indexOf(batch.first())+1} из ${nodes.size}"
            val reply=worker.call("ping-source",JSONObject().put("raw",material.content)
                .put("format",material.format).put("nodes",JSONArray(batch)))
            val results=reply.optJSONObject("Ping")
            if(results!=null){
                current=current.withMeasurements(batch.filter {results.has(it)}.associateWith { results.getInt(it) })
                state=state.copy(library=state.library.map { if(it.id==id) current else it })
            }
            reply.checkError()
        }
        Reply(state)
    }

    private fun refreshLibrary(selected:Set<String>,name:String?=null,link:String?=null,reviewed:Material?=null):Reply {
        if(selected.isEmpty()) throw Problem("Обновление доступно для HTTPS-подписок.")
        val materials=secrets.toMutableMap()
        val updates=selected.associateWith { id->
            val material=reviewed ?: download(link ?: secrets.getValue(id).subscription)
            materials[id]=material
            val parsed=parseResult(material)
            parse(material,parsed).also {
                if(reviewed==null && !parsed.optJSONObject("Import")?.list("Skipped").isNullOrEmpty()) {
                    val fresh=it.servers.map { node->node.id }.toSet()
                    if(state.library.find { old->old.id==id }?.servers?.any { n->n.id !in fresh }==true)
                        throw Problem("Часть серверов исчезла, в ответе есть ошибки. Сохранена предыдущая версия. Проверь подписку вручную.")
                }
                if(it.servers.any { node->node.familyID=="cstp" } || it.family!="Подписки" && (link!=null || state.library.none {old->old.id==id && old.family==it.family}))
                    throw Problem("Ожидался список прокси-серверов.")
            }
        }
        val library=state.library.map { s->updates[s.id]?.let { s.copy(name=name ?: s.name,servers=it.servers) } ?: s } +
            updates.filterKeys { id->state.library.none { it.id==id } }.map { (id,fresh)->
                fresh.copy(id=id,libraryId=id,name=name ?: fresh.name)
            }
        val profiles=state.profiles.map { profile->
            if(profile.sources.none { it.libraryId in selected }) return@map profile
            val archive=profile.archive.filterNot { it.libraryId in selected }.toMutableList()
            val sources=profile.sources.map binding@{ s->
                val latest=updates[s.libraryId] ?: return@binding s
                val item=materials.getValue(s.libraryId)
                materials[s.id]=item
                val controls=(s.servers+profile.archive.filter { it.libraryId==s.libraryId }.flatMap { it.servers })
                    .asReversed().associateBy { it.id }
                s.copy(servers=latest.servers.map { n->
                    val prior=controls[n.id]
                    n.copy(enabled=prior?.enabled ?: true,priority=prior?.priority ?: 0,latency=prior?.latency)
                })
            }
            val seen=sources.flatMap { it.servers }.map { it.id }.toMutableSet()
            val reserve=archive.filter { old->old.servers.map { seen.add(it.id) }.any {it} }.take(8)
            profile.copy(sources=sources,archive=reserve)
        }
        return store(state.copy(profiles=profiles,library=library),materials)
    }

    override suspend fun perform(state:Snapshot,request:Request)=operation {
        // A widget or autostart may have completed while this request was waiting.
        if(request.command==Command.ROUTING && state.running!=this.state.running) Reply(this.state)
        else if(request.command==Command.ROUTING && !this.state.running)
            startRouting()
        else execute(request)
    }
    override suspend fun login(request:Request,user:String,password:String)=operation {
        if(state.profiles.any {it.id==request.profile && it.username!=user && it.sources.none{s->s.servers.any{n->n.familyID=="cstp"}}}){
            store(state.copy(profiles=state.profiles.map { if(it.id==request.profile) it.copy(username=user) else it }),secrets,prevalidated=true)
        }
        execute(request,JSONObject().put("user",user).put("password",password))
    }
    private fun installGeo(worker:Engine) {
        vault.geo(state,force=true){ kind->
            worker.call("validate-geo",JSONObject().put("format",kind)).checkError()
        }
        worker.call("reload",JSONObject().put("config",vault.encode(state,secrets,includeStored=false))).checkError()
        state=state.copy(databases=vault.hasDatabases())
    }
    override suspend fun refreshGeo()=operation {
        installGeo(engine())
        Reply(state,result="Базы GeoIP и GeoSite обновлены.")
    }
    override suspend fun services(op:String,profile:String,index:Int?):JSONObject? {
        require(op in setOf("services","refresh-services","browser-diagnostic","close-diagnostic"))
        var response:JSONObject?=null
        operation {
            val worker=if(op=="close-diagnostic") process ?: return@operation Reply(state) else engine()
            response=worker.call(op,JSONObject().put("profile",profile).put("index",index)).also {it.checkError()}
            Reply(state)
        }
        return response
    }
    override suspend fun access(profile:String,index:Int?)=operation {
        val p=state.profiles.firstOrNull { it.id==profile && it.connected } ?: throw Problem("Сначала подключи профиль.")
        if(index!=null && index !in p.checks.indices) throw Problem("Список сайтов изменился.")
        val response=engine().call("access",JSONObject().put("profile",p.id).put("index",index))
        response.checkError()
        val checks=response.list("Sites").mapIndexed { i,site ->
            Event(p.id,LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd.MM HH:mm:ss")),
                "Проверка доступа №${(index?:i)+1}",site.checkText(),site.optString("Reason").isNotEmpty(),measurement=true)
        }
        state=state.copy(events=(checks+state.events).boundedHistory())
        Reply(state,result=checks.joinToString("\n") {it.message},reports=response.list("Sites"))
    }
    internal fun engineStopped(worker:Engine) {
        scope.launch { operation { if(process===worker)shutdown();Reply(state) } }
    }

    internal fun widget(op:String,id:String?,service:TunnelService,startId:Int) {
        scope.launch {
            try {
                val reply=operation {
                    if(!service.isCurrent())return@operation Reply(state)
                    if(op=="on" || op=="off")return@operation autoGroup(op=="on")
                    val p=state.vpn.find { it.id==id } ?: return@operation Reply(state)
                    val cmd=when {
                        op=="stop" && p.inUse -> Command.DISCONNECT
                        op=="connect" && !p.inUse && !p.needsAuth -> Command.CONNECT
                        op=="restart" && p.connected && !p.needsAuth -> Command.RECONNECT
                        else -> return@operation Reply(state)
                    }
                    execute(Request(cmd,p.id))
                }
                if(reply.error!=null)withContext(Dispatchers.Main) {
                    android.widget.Toast.makeText(app,"Проверь подключение в журнале Hvpn",android.widget.Toast.LENGTH_SHORT).show()
                }
            } finally {
                service.finishWidget(startId)
                Widgets.update(app,state.widgetModel(currentCommand.value,autoStartedTunnel))
            }
        }
    }

    private suspend fun autoGroup(enable:Boolean):Reply {
        val wasRunning=state.running
        if(enable && !wasRunning && state.vpn.any { it.hasCondition }) {
            val reply=startRouting()
            autoStartedTunnel=state.running
            return reply
        }
        var error:String?=null
        for(req in state.autoRequests(enable)) {
            val p=state.vpn.first { it.id==req.profile }
            val result=execute(req,saved=if(enable)p.lastNode else null)
            if(result.error!=null)error=result.error
        }
        if(enable) {
            if(!state.running && state.automatic.any { it.direct })
                execute(Request(Command.ROUTING)).error?.let {error=it}
            if(!wasRunning && state.running)autoStartedTunnel=true
        } else if(state.canStopAutoRouting(autoStartedTunnel)) {
            execute(Request(Command.ROUTING)).error?.let {error=it}
        }
        return Reply(state,error=error)
    }

    override suspend fun start()=operation {
        if(!state.running && android.net.VpnService.prepare(app)==null) {
            autoGroup(true)
        }
        Reply(state)
    }
    private fun scheduleUpdates(worker:Engine) {
        schedule?.cancel()
        schedule=scope.launch {
            var last=android.os.SystemClock.elapsedRealtime()
            var lastGeo=last
            while(isActive && worker.alive) {
                delay(60000)
                if(Widgets.installed(app)) sync()
                // Recover a missed callback or a transient router handshake failure.
                if(state.running && state.vpn.any { it.hasCondition })
                    networkEvents.trySend(worker to NetworkEvent.DNS)
                val now=android.os.SystemClock.elapsedRealtime()
                if(now-lastGeo>=(state.network?.geoHours ?: 24)*3600000L) {
                    lastGeo=now
                    if(state.sets.any { r->r.entries.values.flatten().any { it.startsWith("geo") } })
                        operation { if(worker===process && state.running) installGeo(worker); Reply(state) }
                }
                if(now-last<(state.network?.subscriptions ?: 60)*60000L)continue
                last=now
                val due=state.vpn.flatMap { it.sources }.filter { it.enabled && it.refreshable }
                    .map { it.libraryId }.distinct()
                for(id in due) {
                    operation {
                        val p=state.vpn.find { profile->profile.sources.any { it.libraryId==id && it.enabled } }
                        if(process===worker && state.running && p!=null)
                            execute(Request(Command.REFRESH,p.id,p.sources.indexOfFirst { it.libraryId==id && it.enabled }))
                        else Reply(state)
                    }
                }
            }
        }
    }

    private suspend fun execute(r:Request,auth:JSONObject?=null,saved:String?=null,
                                automatic:Map<String,String> = emptyMap()):Reply {
        currentCommand.value=r
        return try { executeLocked(r,auth,saved,automatic) }
        finally { selectionProgress.value="";currentCommand.value=null }
    }

    private suspend fun executeLocked(r: Request,auth:JSONObject?,saved:String?,automatic:Map<String,String>):Reply {
        val p=state.profiles.first{it.id==(r.profile ?: "general")}
        val command=r.command
        if(command==Command.CONNECT && p.connected)return Reply(state)
        val title=when(command){
            Command.ROUTING->if(state.running)"Остановка" else "Запуск маршрутизации"
            Command.PING->"Проверка задержки"
            Command.CHECK->"Проверка маршрута"
            Command.REFRESH->"Обновление подписки"
            Command.CONNECT->"Подключение"
            Command.DISCONNECT->"Отключение"
            Command.RECONNECT->"Переподключение"
        }
        var result:String?=null
        val error=try {
            if(command==Command.ROUTING && state.running) shutdown()
            else if(command==Command.REFRESH) refresh(p,r.source)
            else {
                val nodes=(p.sources+p.archive).flatMapIndexed { i,s->
                    if(!s.enabled || r.source!=null && i!=r.source) emptyList()
                    else s.servers.filterIndexed {j,n-> n.enabled && p.allowed(s,n,i>=p.sources.size) && (r.server==null||r.server==j)}
                }
                if(command in listOf(Command.CONNECT,Command.RECONNECT,Command.PING) && !p.direct && nodes.isEmpty())
                    throw Problem("Добавь конфигурацию и включи хотя бы один сервер.")
                if(command==Command.PING && !p.connected && nodes.any{it.protocol in listOf("WireGuard","SSH","OpenVPN","Напрямую")})
                    throw Problem("Для проверки этого подключения сначала подключи профиль.")
                val restart=p.direct && command==Command.RECONNECT
                if(restart) {
                    if(!state.running || state.vpn.any {it.connected || it.retrying || it.failed})
                        throw Problem("Сначала отключи другие профили.")
                    shutdown()
                }
                val worker=engine()
                val reply=if(worker.service==null && command in listOf(Command.ROUTING,Command.CONNECT,Command.RECONNECT)) {
                    val service=TunnelService.start(app)
                    try {worker.attach(service,r.profile.takeUnless {restart},auth,saved,automatic).also { scheduleUpdates(worker) }} catch(e:Exception) {service.terminate();shutdown();throw e}
                }else worker.call(command.name.lowercase(),JSONObject().put("profile",p.id).put("host",r.host).put("login",auth)
                    .put("saved",saved).put("review",command==Command.PING && r.source==null && p.hasSelection)
                    .put("nodes",JSONArray(nodes.map{it.id}.distinct())))
                if(command==Command.PING)reply.put("PingProfile",p.id)
                publish(reply)
                reply.checkError()
                val starts=reply.optJSONObject("Starts")
                var updated=state
                for(current in state.vpn) {
                    val attempt=starts?.optJSONObject(current.id) ?: if(current.id==p.id) reply else continue
                    val pushed=attempt.optString("PushNode")
                    if(pushed.isNotEmpty() && current.activeNodeId==pushed) {
                        val rules=attempt.optJSONArray("Pushed")
                        updated=updated.withLocalRules(current,if(rules==null) emptyList() else List(rules.length()){rules.getString(it)},pushed)
                    }
                }
                if(updated!==state) store(updated,secrets)
                val failed=state.vpn.filter { it.id in automatic && !it.connected }
                if(failed.isNotEmpty()) throw Problem("Не удалось подключить профили «"+failed.joinToString("», «") { it.name }+"».")
                reply.optJSONObject("Route")?.let { route->
                    val name=state.profiles.find { it.id==route.getString("ProfileID") }?.name
                    result=when(route.getString("Action")) {
                        "via"->"Через профиль «$name»"
                        "block"->"Заблокировано · $name"
                        "direct"->"Напрямую · Общий"
                        else->throw IOException()
                    }
                    reply.optString("HTTPS").takeIf { it.isNotBlank() }?.let { result="$result · $it" }
                    if(!state.running) result="Маршрутизация выключена · $result (без подключённых профилей)"
                }
            }
            null
        } catch(e:Problem) {e.reason}
        val event=Event(p.id,LocalDateTime.now().format(DateTimeFormatter.ofPattern("dd.MM HH:mm")),title,
            error ?: result ?: "Выполнено",error!=null)
        state=state.copy(events=(listOf(event)+state.events).boundedHistory())
        return Reply(state,result,error)
    }
}
