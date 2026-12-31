package dev.hvpn

import android.app.Application
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

internal class Problem(val reason: String) : Exception()
internal fun JSONObject.list(name:String): List<JSONObject> {
    val a = optJSONArray(name) ?: return emptyList()
    return List(a.length()) { a.getJSONObject(it) }
}
internal fun JSONObject.readNetwork()=KnownNetwork(getString("name"),optString("ssid"),optString("mac"),
    optString("gateway"),optString("subnet"),optString("certificate"))
internal fun KnownNetwork.json()=JSONObject().put("name",name).apply {
    if(ssid.isNotEmpty())put("ssid",ssid)
    if(mac.isNotEmpty())put("mac",mac)
    if(gateway.isNotEmpty())put("gateway",gateway).put("subnet",subnet)
    if(certificate.isNotEmpty())put("certificate",certificate)
}
internal fun JSONObject.readFilters():List<NetworkFilter> {
    val legacy=optString("networkRule")
    if(legacy.isEmpty())return list("networkFilters").map { NetworkFilter(it.readNetwork(),it.optBoolean("exclude")) }
    val parts=legacy.split('|')
    require(parts.size==4 && parts.first() in listOf("home","away") && parts.none { it.isEmpty() })
    val (mode,gateway,subnet,pin)=parts
    return listOf(NetworkFilter(KnownNetwork("Сеть $subnet",gateway=gateway,subnet=subnet,certificate=pin),mode=="away"))
}

internal data class Material(val content:String, val subscription:String = "",val originalVless:String = "",val format:String="",
                             val fileRoutes:List<String> = emptyList())

internal class Vault(private val app: Application, replacement:CatalogStorage?=null) {
    private val storage by lazy { replacement ?: CatalogStorage.current(app) }
    // Only the encrypted local catalog can select an installed version.
    // Portable files contain the actual databases, never directory names.
    var geoDir:File=app.filesDir
    fun hasDatabases()=listOf("geoip.dat","geosite.dat").all { File(geoDir,it).isFile }
    private val journalTag = "hvpn.events.v1".toByteArray()
    private fun open(input:AtomicFile,tag:ByteArray?=null):JSONObject {
        val plain=storage.read(input,tag)
        return try { JSONObject(String(plain,Charsets.UTF_8)) } finally { plain.fill(0) }
    }
    // Local command summaries have their own authentication context. They are
    // neither configuration inputs nor part of a portable profile.
    fun saveEvents(events:List<Event>) {
        val rows=events.boundedHistory().map {
            JSONArray(listOf(it.profile,it.time,it.title,it.message.take(512),it.error,it.measurement))
        }
        seal(storage.journal,JSONObject().put("events",JSONArray(rows)),journalTag)
    }
    fun read(materials:MutableMap<String,Material>): Snapshot {
        val state=readCatalog(materials)
        val ids=state.profiles.map { it.id }.toSet()
        val events=try {
            val rows=open(storage.journal,journalTag).getJSONArray("events")
            List(minOf(300,rows.length())) { i->
                val row=rows.getJSONArray(i)
                Event(row.getString(0),row.getString(1),row.getString(2),row.getString(3),row.getBoolean(4),row.optBoolean(5,false))
            }.filter { it.profile in ids }
        } catch(_:Exception) { emptyList() }
        return state.copy(events=events)
    }
    private fun enrichLegacy(doc:JSONObject) {
        // Old Android versions stored only type/security. Re-read the local
        // subscription offline and join by immutable transport ID, never by order.
        val entries=doc.list("profiles").flatMap { it.list("sources") }
            .filter { s-> s.list("servers").any { it.optString("protocol") in setOf("VLESS","TROJAN") } }
        if(entries.isEmpty())return
        val parser=Engine(app,geoDir,{},{})
        try {
            for((raw,bindings) in entries.groupBy { it.getString("raw") }){
                val result=parser.call("parse",JSONObject().put("raw",raw))
                val metadata=result.list("Servers").associate { it.getString("ID") to it.optJSONObject("Parameters") }
                for(s in bindings) for(n in s.list("servers")) {
                    val params=metadata[n.getString("id")] ?: continue
                    val old=n.getJSONObject("parameters")
                    for(key in ServerFilter.fields) if(params.has(key)&&!old.has(key))old.put(key,params.getString(key))
                }
            }
        } finally {parser.close()}
    }

    // Older clients ignored mux/fragment when hashing a VLESS link. Match
    // the old transport, including when it now represents multiple variants.
    private fun migrateTransports(doc:JSONObject) {
        val profiles=doc.list("profiles")
        val bindings=profiles.flatMap { it.list("sources") }
        val entries=(doc.list("library")+bindings).filter { row->
            row.has("raw") && row.optString("format").isEmpty() &&
                row.list("servers").any { it.optString("protocol")=="VLESS" }
        }
        if(entries.isEmpty())return
        val parser=Engine(app,geoDir,{},{})
        try {
            for((raw,group) in entries.groupBy { it.getString("raw") }) {
                val nodes=parser.call("parse",JSONObject().put("raw",raw)).list("Servers")
                if(nodes.none { it.has("PreviousID") })continue
                for(source in group) {
                    val linked=bindings.filter { !it.has("raw") && it.optString("libraryId")==source.getString("id") }
                    for(row in linked+source) {
                        val old=row.list("servers").associateBy { it.getString("id") }
                        val converted=nodes.mapNotNull { node->
                            val id=node.getString("ID")
                            val match=old[id] ?: old[node.optString("PreviousID")] ?: return@mapNotNull null
                            JSONObject(match.toString()).put("id",id)
                        }
                        if(converted.size==nodes.size)row.put("servers",JSONArray(converted))
                    }
                }
            }
        } finally { parser.close() }
    }

    private fun readCatalog(materials:MutableMap<String,Material>): Snapshot {
        if(!storage.exists) return emptyState()
        val doc=open(storage.file)
        doc.optString("installedGeo").takeIf { it.matches(Regex("geo-[0-9a-f-]{36}")) }?.let {
            geoDir=File(app.noBackupFilesDir,it)
            if(!geoDir.isDirectory && !geoDir.mkdir())throw IOException()
        }
        if(!doc.has("library"))runCatching { enrichLegacy(doc) }
        if(!doc.optBoolean("transportOptions"))migrateTransports(doc)
        return decode(doc,materials).let {it.copy(network=it.network ?: NetworkSettings(),databases=hasDatabases())}
    }
    fun decode(doc:JSONObject,materials:MutableMap<String,Material>):Snapshot {
        val templates=mutableMapOf<String,Map<String,Server>>()
        fun readSource(s:JSONObject):Source {
            val id=s.getString("id")
            val libId=s.optString("libraryId")
            val material=if(s.has("raw")) Material(s.getString("raw"),s.optString("subscription"),
                s.optString("originalVless"),s.optString("format"),
                s.optJSONArray("fileRoutes")?.let { a -> List(a.length()){a.getString(it)} }.orEmpty())
                else materials.getValue(libId)
            materials[id]=material
            val filters=s.list("filters").map {
                val rule=ServerFilter(it.getString("field"),it.getString("value").trim(),it.getBoolean("exclude"))
                if(rule.field !in ServerFilter.fields || rule.value.isBlank() || rule.value.length>120)
                    throw Problem("Неизвестный фильтр серверов.")
                rule
            }
            if(filters.size>16)throw Problem("В источнике больше 16 фильтров.")
            val nodes=s.list("servers").map { item ->
                val template=templates[libId]?.get(item.getString("id"))
                if(template!=null && !s.has("raw"))return@map template.copy(enabled=item.getBoolean("enabled"),priority=item.getInt("priority"))
                val params=item.getJSONObject("parameters")
                Server(item.getString("name"),null,enabled=item.getBoolean("enabled"),
                    priority=item.getInt("priority"),protocol=item.getString("protocol"),familyID=item.optString("familyID"),transport=item.optString("transport"),
                    parameters=params.keys().asSequence().associateWith{params.getString(it)},id=item.getString("id"),needsAuth=item.optBoolean("needsAuth"))
            }
            return Source(s.getString("name"),nodes,s.getBoolean("enabled"),id,material.subscription.isNotEmpty(),
                s.optBoolean("pushed"),libId,filters)
        }
        val library=doc.list("library").map(::readSource)
        for(item in library)templates[item.id]=item.servers.associateBy { it.id }
        val profiles = doc.list("profiles").map { p ->
            val sources=p.list("sources").map(::readSource)
            Profile(p.getString("id"),p.getString("name"),profileIcon(p.optString("icon")),description=p.optString("description").take(500),
                type=p.getString("type"),lastNode=p.optString("lastNode").ifBlank{null},privateRoute=p.optString("privateRoute").ifBlank { null },route=p.optString("route").ifBlank { null },sources=sources.filterIndexed { i,_-> !p.getJSONArray("sources").getJSONObject(i).optBoolean("archive") },
                archive=sources.filterIndexed { i,_-> p.getJSONArray("sources").getJSONObject(i).optBoolean("archive") },
                all=p.optBoolean("all"),autoConnect=p.optBoolean("autoConnect"),username=p.optString("username"),otp=p.optBoolean("otp"),
                networkFilters=p.readFilters(),protocolPolicy=p.optString("protocolPolicy"),checks=p.optJSONArray("checks")?.let { a->List(a.length()){a.getString(it)} }.orEmpty())
        }
        val sets=doc.list("sets").map { r ->
            Rules(r.getString("id"),r.getString("name"),R.drawable.i_waypoints,Action.entries.associateWith { action ->
                val items=r.getJSONArray(action.name.lowercase())
                List(items.length()) { items.getString(it) }
            })
        }
        val stored=doc.list("stored").map { item ->
            val id=item.getString("id")
            materials[id]=Material(item.getString("raw"))
            Stored(id,item.getString("name"),item.getString("type"),
                item.optJSONObject("dependencies")?.keys()?.asSequence()?.toSet())
        }
        val direct=general.copy(icon=profileIcon(doc.optString("generalIcon"),true),autoConnect=doc.optBoolean("generalAutoConnect"),route=doc.optString("generalRoute").ifBlank { null },
            checks=doc.optJSONArray("generalChecks")?.let { a -> List(a.length()){a.getString(it)} }.orEmpty())
        val settings=doc.optJSONObject("settings")?.let { o->
            NetworkSettings(o.optString("ipMode","auto"),o.optInt("switchThresholdMs",800),o.optInt("probeConcurrency",4),
                o.optInt("pingIntervalSeconds",120),o.optInt("switchCooldownSeconds",120),o.optBoolean("disableIPCheck",true),
                o.optInt("subscriptionRefreshMinutes",60).coerceIn(5,1440),o.optInt("geoRefreshHours",24).coerceIn(1,168))
        }
        val geo=doc.optJSONObject("geoNames")?.let { names->names.keys().asSequence().associateWith { names.getString(it) } }.orEmpty()
        return Snapshot(profiles+direct,sets,stored=stored,network=settings,geoNames=geo,databases=doc.optBoolean("databases"),
            library=library,knownNetworks=doc.list("knownNetworks").map { it.readNetwork() }).withNetworks().withLibrary(materials)
    }
    fun encode(state:Snapshot,materials:Map<String,Material>,includeStored:Boolean=true,portable:Boolean=false): JSONObject {
        val privateStore=includeStored && !portable
        val portableIds=if(portable)state.library.map { it.id }.toSet() else emptySet()
        fun source(s:Source,p:Profile?=null,archive:Boolean=false):JSONObject {
            val material=materials.getValue(s.id)
            val data=JSONObject().put("id",s.id).put("name",s.name).put("enabled",s.enabled)
                .put("libraryId",s.libraryId).put("archive",archive).put("pushed",s.pushed)
            if(archive || p==null || (!privateStore && s.libraryId !in portableIds)) {
                data.put("raw",material.content).put("format",material.format)
                if(includeStored && material.fileRoutes.isNotEmpty())data.put("fileRoutes",JSONArray(material.fileRoutes))
                if(includeStored)data.put("subscription",material.subscription).put("originalVless",material.originalVless)
            }
            if(includeStored)data.put("filters",JSONArray(s.filters.map {
                JSONObject().put("field",it.field).put("value",it.value).put("exclude",it.exclude)
            }))
            return data.put("servers",JSONArray(s.servers.map { n ->
                val row=JSONObject().put("id",n.id).put("enabled",n.enabled).put("priority",n.priority)
                if(privateStore && p!=null && !archive)return@map row
                if(includeStored)row.put("name",n.name).put("needsAuth",n.needsAuth)
                    .put("protocol",n.protocol).put("familyID",n.familyID).put("transport",n.transport).put("parameters",JSONObject(n.parameters))
                else row.put("filtered",p?.allowed(s,n,archive)==false)
                row
            }))
        }
        val profiles=state.vpn.map { p ->
            JSONObject().put("id",p.id).put("name",p.name).put("type",p.type).put("route",p.route).put("privateRoute",p.privateRoute).put("lastNode",p.lastNode).put("all",p.all)
                .put("networkFilters",JSONArray(p.networkFilters.map { it.network.json().put("exclude",it.exclude) }))
                .put("protocolPolicy",p.protocolPolicy).put("description",p.description).put("icon",p.iconKey).put("checks",JSONArray(p.checks)).put("autoConnect",p.autoConnect).put("username",p.username).put("otp",p.otp)
                .put("sources",JSONArray(p.sources.map { source(it,p) }+p.archive.map { source(it,p,true) }))
        }
        val sets=(if(includeStored) state.sets else state.assignedRules()).map { r ->
            JSONObject().put("id",r.id).put("name",r.name).also { o ->
                Action.entries.forEach { a->o.put(a.name.lowercase(),JSONArray(r[a])) }
            }
        }
        val doc=JSONObject().put("profiles",JSONArray(profiles)).put("sets",JSONArray(sets))
            .apply { if(privateStore)put("knownNetworks",JSONArray(state.knownNetworks.map { it.json() })) }
            .put("generalRoute",state.profiles.find { it.direct }?.route)
            .put("generalIcon",state.profiles.find { it.direct }?.iconKey)
            .put("generalAutoConnect",state.profiles.find { it.direct }?.autoConnect)
            .put("generalChecks",JSONArray(state.profiles.find { it.direct }?.checks.orEmpty()))
        state.network?.let { s->
            doc.put("settings",JSONObject().put("ipMode",s.ipMode).put("switchThresholdMs",s.threshold)
                .put("probeConcurrency",s.parallel).put("pingIntervalSeconds",s.interval).put("switchCooldownSeconds",s.cooldown)
                .put("disableIPCheck",s.disableIPCheck).put("subscriptionRefreshMinutes",s.subscriptions).put("geoRefreshHours",s.geoHours))
        }
        if(privateStore)doc.put("transportOptions",true)
        if(includeStored)doc.put("library",JSONArray(state.library.map { source(it) }))
        if(includeStored) doc.put("geoNames",JSONObject(state.geoNames))
        if(includeStored) doc.put("stored",JSONArray(state.stored.map { item ->
            JSONObject().put("id",item.id).put("name",item.name).put("type",item.type)
                .put("raw",materials.getValue(item.id).content)
                .also { row -> if(!portable)item.dependencies?.let { deps ->row.put("dependencies",JSONObject(deps.associateWith { true })) } }
        }))
        return doc
    }
    fun save(doc:JSONObject) {
        if(geoDir!=app.filesDir)doc.put("installedGeo",geoDir.name)
        seal(storage.file,doc)
    }
    private fun seal(target:AtomicFile,doc:JSONObject,tag:ByteArray?=null) {
        val plain=doc.toString().toByteArray()
        try {
            if(target===storage.file) {
                // Compact profile bindings must still resolve against the saved library.
                decode(doc,mutableMapOf())
            }
            storage.write(target,plain,tag)
        } finally { plain.fill(0) }
    }
    private fun Snapshot.assignedRules():List<Rules> {
        val ids=profiles.mapNotNull { it.route }.toSet()
        return sets.filter { it.id in ids }
    }
    fun geo(state:Snapshot,force:Boolean=false,check:((String)->Unit)?=null) {
        val used=state.assignedRules().flatMap { it.entries.values.flatten() }.filter{it.startsWith("geo")}.toSet()
        for(kind in listOf("geosite","geoip")) {
            val path=File(geoDir,"$kind.dat")
            if(!force && (path.isFile || used.none { it.startsWith("$kind:") })) continue
            val url="https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/$kind.dat"
            try {
                val expected=fetch("$url.sha256sum",4096).decodeToString().trim().substringBefore(' ')
                if(!expected.matches(Regex("[a-fA-F0-9]{64}"))) throw IOException()
                val digest=MessageDigest.getInstance("SHA-256")
                val tmp=File(geoDir,"$kind.tmp")
                // Large GeoSite lists must never be copied into the Android heap.
                try {
                    withDownload(url) { input ->
                        tmp.outputStream().buffered().use { out ->
                            val buf=ByteArray(65536)
                            var size=0
                            while(true) {
                                val n=input.read(buf)
                                if(n<0)break
                                size+=n
                                if(size>192*1024*1024) throw IOException()
                                digest.update(buf,0,n)
                                out.write(buf,0,n)
                            }
                        }
                    }
                    val hash=digest.digest().joinToString(""){"%02x".format(it)}
                    if(!hash.equals(expected,true)) throw IOException()
                    check?.invoke(kind)
                    if(!tmp.renameTo(path)) throw IOException()
                } finally { tmp.delete() }
            } catch (_:Exception) {throw Problem("Не удалось загрузить и проверить $kind. Правила не изменены.")}
        }
    }
    companion object {
        val general=Profile("general","Общий",R.drawable.i_globe,"Напрямую")
        fun emptyState()=Snapshot(listOf(general),listOf(Rules("custom","Мои правила",R.drawable.i_waypoints)),network=NetworkSettings())
        const val MAX=2*1024*1024
        fun readBounded(input:InputStream,limit:Int=MAX):ByteArray {
            val out=java.io.ByteArrayOutputStream()
            val bytes=ByteArray(16384)
            while(true) {
                val n=input.read(bytes)
                if(n<0) break
                if(out.size()+n>limit) throw Problem("Слишком большой файл конфигурации.")
                out.write(bytes,0,n)
            }
            return out.toByteArray()
        }
        fun fetch(url:String,limit:Int=MAX):ByteArray=withDownload(url){readBounded(it,limit)}
        private fun <T> withDownload(url:String,read:(InputStream)->T):T {
            var target=URL(url)
            repeat(5) {
                if(target.protocol!="https" || target.userInfo!=null) throw IOException()
                val conn=target.openConnection() as HttpsURLConnection
                try {
                    conn.connectTimeout=10000
                    conn.readTimeout=14000
                    conn.instanceFollowRedirects=false
                    conn.useCaches=false
                    conn.setRequestProperty("User-Agent","Hvpn/Android")
                    when(conn.responseCode) {
                        200->return conn.inputStream.use(read)
                        301,302,303,307,308->target=URL(target,conn.getHeaderField("Location") ?: throw IOException())
                        else->throw IOException()
                    }
                } finally {conn.disconnect()}
            }
            throw IOException()
        }
    }
}
