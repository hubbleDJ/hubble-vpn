package dev.hvpn

data class Server(val name: String, val latency: Int?, val error: String? = null,
                  val enabled: Boolean = true, val priority: Int = 0, val protocol: String = "VLESS",
                  val parameters: Map<String, String> = emptyMap(), val id:String="", val needsAuth:Boolean=false,val familyID:String="",val transport:String="")

data class Source(val name: String, val servers: List<Server>, val enabled: Boolean = true, val id:String="", val refreshable:Boolean=false,val pushed:Boolean=false,
                  val libraryId:String="",val filters:List<ServerFilter> = emptyList(),val host:String="") {
    fun accepts(node:Server):Boolean=filters.all { it.accepts(node) }
    val included:Int get()=servers.count { it.enabled && accepts(it) }
    val fastest get() = servers.filter { it.enabled && accepts(it) && it.error == null }.mapNotNull { it.latency }.minOrNull()
    val count:String get() = "${included} из ${servers.size} включено"
}

data class Profile(val id: String, val name: String, val icon: Int, val type: String = "Подписки",
                   val connected: Boolean = false, val latency: Int? = null, val route: String? = null,
                   val sources: List<Source> = emptyList(), val customCount: Int = 0,
                   val server: String = "—", val maskedIp: String = "—", val duration: String = "—",
                   val received: String = "—", val sent: String = "—", val archive: List<Source> = emptyList(), val failed:Boolean=false, val all:Boolean=false,
                   val activeNodeId:String?=null,val checks:List<String> = emptyList(),
                   val autoConnect:Boolean=false,val username:String="",val otp:Boolean=false,val privateRoute:String?=null,val lastNode:String?=null,val retrying:Boolean=false,val retryStage:String?=null, val stats:SessionStats=SessionStats(), val description:String="",val protocolPolicy:String="",
                   val networkFilters:List<NetworkFilter> = emptyList(),val networkPaused:Boolean=false) {
    val needsAuth get()=sources.any { it.enabled && it.servers.any { n->n.enabled && it.accepts(n) && n.needsAuth } }
    val direct get() = id == "general"
    val hasSelection get()=!direct && sources.firstOrNull()?.family=="Подписки"
    val status get() = when {
        retrying -> retryStage ?: "Повторное подключение…"
        failed -> retryStage ?: "Ошибка · блокировка"
        direct && connected -> "Правила активны"
        direct -> "Напрямую"
        connected -> "Подключён"
        networkPaused && autoConnect -> "Пауза по условиям сети"
        else -> "Отключён"
    }
}

enum class Action(val title: String, val icon: Int) {
    VIA("Через профиль", R.drawable.i_shieldcheck),
    IGNORE("Игнор", R.drawable.i_cornerdownright),
    BLOCK("Блокировать", R.drawable.i_ban)
}

data class Rules(val id: String, val name: String, val icon: Int,
                 val entries: Map<Action, List<String>> = emptyMap()) {
    operator fun get(action: Action) = entries[action].orEmpty()
    val count get() = entries.values.sumOf { it.size }
    fun replace(action: Action, lines: List<String>) = copy(entries = entries + (action to lines))
    val allTraffic get() = this[Action.VIA].containsAll(defaultRoutes)
    fun withAllTraffic(enabled:Boolean):Rules {
        val via=this[Action.VIA]
        return replace(Action.VIA, if(enabled) via+(defaultRoutes-via.toSet()) else via-defaultRoutes)
    }
    private companion object {
        val defaultRoutes=listOf("ip_cidr:0.0.0.0/0","ip_cidr:::/0")
    }
}
data class Event(val profile: String, val time: String, val title: String, val message: String, val error: Boolean, val measurement:Boolean=false)
data class Stored(val id:String, val name:String, val type:String, val dependencies:Set<String>?=null)
data class NetworkSettings(val ipMode:String="auto",val threshold:Int=800,val parallel:Int=4,
    val interval:Int=120,val cooldown:Int=120,val disableIPCheck:Boolean=true,
    val subscriptions:Int=60,val geoHours:Int=24)

data class Snapshot(val profiles: List<Profile> = emptyList(), val sets: List<Rules> = emptyList(),
                    val events: List<Event> = emptyList(), val running: Boolean = false, val stored: List<Stored> = emptyList(),val network:NetworkSettings?=null,
                    val geoNames:Map<String,String> = emptyMap(),val databases:Boolean=false,val library:List<Source> = emptyList(),
                    val knownNetworks:List<KnownNetwork> = emptyList()) {
    val vpn get() = profiles.filterNot { it.direct }
    val active get() = vpn.filter { it.connected }
    val average get() = active.mapNotNull { it.latency }.takeIf { it.isNotEmpty() }?.average()?.toInt()
    fun count(p: Profile) = sets.find { it.id == p.route }?.count ?: p.customCount
}

// A client returns confirmed state. No transport, credentials or routing logic in Compose.
enum class Command { ROUTING, CONNECT, DISCONNECT, RECONNECT, PING, REFRESH, CHECK }
data class Request(val command: Command, val profile: String? = null, val source: Int? = null,
                   val server: Int? = null, val host: String? = null)
data class Reply(val state: Snapshot, val result: String? = null, val error: String? = null,
                 val reports:List<org.json.JSONObject> = emptyList())
class SourcePreview(val summary:String, val save:suspend (String)->Reply)

interface Client {
    suspend fun currentNetwork():KnownNetwork? = null
    suspend fun preview(text:String, uri:android.net.Uri?, subscription:Boolean, replaceId:String?, receive:(SourcePreview)->Unit):Reply=error("demo")
    suspend fun services(op:String,profile:String="",index:Int?=null):org.json.JSONObject? = null
    val demo: Boolean
    val selectionProgress:kotlinx.coroutines.flow.StateFlow<String>? get()=null
    val snapshots:kotlinx.coroutines.flow.StateFlow<Snapshot>? get()=null
    val currentCommand:kotlinx.coroutines.flow.StateFlow<Request?>? get()=null
    val loginPrompts:kotlinx.coroutines.flow.Flow<Request>? get()=null
    fun initial(): Snapshot
    suspend fun sync():Reply=Reply(initial())
    suspend fun save(next:Snapshot,base:Snapshot?=null):Reply=Reply(next)
    suspend fun deleteItem(snapshot:Snapshot,target:CatalogRemoval):Reply=target.applyTo(snapshot)
    suspend fun removeSource(snapshot:Snapshot,target:SourceRemoval):Reply=target.applyTo(snapshot)
    suspend fun copyProfile(snapshot:Snapshot,id:String,newId:String,name:String):Reply =
        Reply(snapshot.duplicateProfile(id,newId,name).next)
    suspend fun saveSubscription(id:String?,name:String,url:String):Reply=error("demo")
    suspend fun refreshSource(id:String):Reply=error("demo")
    suspend fun pingSource(id:String,server:String?):Reply=error("demo")
    suspend fun add(id:String?,text:String,uri:android.net.Uri?,name:String="",kind:String="",replaceId:String?=null,files:List<android.net.Uri> = emptyList(),skipInvalid:Boolean=false):Reply=error("demo")
    suspend fun custom(id:String?,kind:String,fields:Map<String,String>,name:String="",replaceId:String?=null):Reply=error("demo")
    suspend fun login(request:Request,user:String,password:String):Reply=error("demo")
    suspend fun refreshGeo():Reply=error("demo")
    suspend fun access(profile:String,index:Int?=null):Reply=error("demo")
    suspend fun start():Reply=sync()
    suspend fun perform(state: Snapshot, request: Request): Reply
}
fun Int?.ms() = if (this == null) "—" else "$this мс"
fun Int.sourcesLabel() = "$this " + when {
    this % 100 in 11..14 -> "источников"
    this % 10 == 1 -> "источник"
    this % 10 in 2..4 -> "источника"
    else -> "источников"
}
fun Int.configLabel() = "$this " + when {
    this % 100 in 11..14 -> "конфигураций"
    this % 10 == 1 -> "конфигурация"
    this % 10 in 2..4 -> "конфигурации"
    else -> "конфигураций"
}
fun Int.rulesLabel() = "$this " + when {
    this % 100 in 11..14 -> "правил"
    this % 10 == 1 -> "правило"
    this % 10 in 2..4 -> "правила"
    else -> "правил"
}
