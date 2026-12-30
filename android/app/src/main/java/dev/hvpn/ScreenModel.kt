package dev.hvpn

import android.app.Application
import android.app.WallpaperManager
import androidx.compose.foundation.ScrollState
import androidx.compose.runtime.*
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.launch
import java.io.Serializable

enum class Page(val section: Int) {
    HOME(0), PROFILES(1), PROFILE(1), SOURCES(1), SERVERS(1), SERVER(1), ASSIGN(1),
    SETS(2), SET(2), EDIT(2), DOMAIN(2), CATALOG(3), HISTORY(4), CHECK(0), STYLE(5), LIBRARY(6), FEED(6)
}

data class Place(val page: Page=Page.HOME, val profile: String="ai", val source: Int=0,
                 val server: Int=0, val set: String="ai", val expanded: String?=null, val libraryId:String="") : Serializable

internal class PendingExport(val input:java.io.FileInputStream,val plain:Boolean):java.io.Closeable {
    override fun close()=input.close()
}

class ScreenModel(application: Application, private val saved: SavedStateHandle) : AndroidViewModel(application) {
    val client: Client = createClient(application)
    internal val updates = AppUpdates(application,viewModelScope)
    var data by mutableStateOf(client.initial())
    private val originalSets=data.sets
    private val stack = if(client.demo) saved.get<ArrayList<Place>>("stack") ?: arrayListOf(Place()) else arrayListOf(Place(profile=data.profiles.first().id,set=data.sets.firstOrNull()?.id.orEmpty()))
    var here by mutableStateOf(stack.last())
        private set
    val profile get() = data.profiles.find { it.id == here.profile } ?: data.profiles.first()
    val rules get() = data.sets.find { it.id == here.set } ?: data.sets.firstOrNull() ?: Rules("","",R.drawable.i_waypoints)
    private val preferences = application.getSharedPreferences("ice",0)
    val wallpaperSupported=try {
        application.getSystemService(WallpaperManager::class.java)?.isWallpaperSupported==true
    } catch (_:SecurityException) { false }
    var systemWallpaper by mutableStateOf(wallpaperSupported && preferences.getBoolean("systemWallpaper",false))
        private set
    var transparency by mutableIntStateOf(preferences.getInt("glass",44))
    var blur by mutableIntStateOf(preferences.getInt("blur",48))
    fun appearance(glass: Int=transparency, radius: Int=blur, wallpaper:Boolean=systemWallpaper) {
        systemWallpaper=wallpaperSupported && wallpaper
        transparency=glass.coerceIn(0,60)
        blur=radius.coerceIn(0,64)
        preferences.edit().putInt("glass",transparency).putInt("blur",blur)
            .putBoolean("systemWallpaper",systemWallpaper).apply()
    }
    var request by mutableStateOf<Request?>(null)
        private set
    private val tasks=mutableStateListOf<Request>()
    val activity get()=tasks.firstOrNull() ?: request
    var connectionError by mutableStateOf<String?>(null)
    var starting by mutableStateOf(!client.demo)
        private set
    fun queued(cmd:Command)=tasks.any { it.command==cmd }
    private var engineCommand by mutableStateOf<Request?>(null)
    fun connectionCommand(id:String):Command? {
        if(!data.running && queued(Command.ROUTING) && data.profiles.any { it.id==id && it.canAutoConnect() })
            return Command.CONNECT
        fun Request.matches()=profile==id && command in listOf(Command.CONNECT,Command.RECONNECT,Command.DISCONNECT)
        return engineCommand?.takeIf { it.matches() }?.command ?: tasks.firstOrNull { it.matches() }?.command
    }
    fun connecting(id:String)=connectionCommand(id)!=null
    var error by mutableStateOf<String?>(null)
    var result by mutableStateOf<String?>(null)
    var address by mutableStateOf("")
    var target by mutableStateOf("home-ai")
    var hint by mutableStateOf("")
    var selectedHome by mutableStateOf("ai")
    val fromProfile get() = stack.getOrNull(stack.lastIndex-1)?.page?.section==1
    val lists=mutableMapOf<String,androidx.compose.foundation.lazy.LazyListState>()
    val positions = mutableMapOf<String,ScrollState>()
    val filters = mutableStateMapOf<String,String>()
    fun scroll(key: String) = positions.getOrPut(key) { ScrollState(0) }

    var vpnApproval by mutableStateOf<android.content.Intent?>(null)
    private var pendingCommand:Request?=null
    private var generation=0
    private fun run(req:Request,done:()->Unit={},background:Boolean=false,work:suspend ()->Reply) {
        if(request!=null || (background && req in tasks)) return
        if(client.demo && tasks.isNotEmpty())return
        val origin=here
        val connection=req.command in listOf(Command.ROUTING,Command.CONNECT,Command.RECONNECT,Command.DISCONNECT)
        if(connection || background) connectionError=null
        generation++
        if(background) tasks.add(req) else request=req
        if(req.command==Command.CHECK) result=null
        viewModelScope.launch {
            try {
                val reply=work()
                data=client.snapshots?.value ?: reply.state
                if(reply.error!=null) {
                    if(background && (here.page==Page.HOME || here!=origin)) connectionError=reply.error else error=reply.error
                }
                if(reply.result!=null && (req.command!=Command.CHECK || address==req.host)) result=reply.result
                if(reply.error==null && here==origin) done()
                if(here.page in listOf(Page.SERVERS,Page.SERVER) &&
                   profile.sources.getOrNull(here.source)?.servers?.getOrNull(here.server)==null)
                    replace(here.copy(page=Page.SOURCES,source=0,server=0))
            } catch(e:kotlinx.coroutines.CancellationException){throw e}
              catch (_: Exception) { error="Нет связи с сервисом Hvpn" }
            finally { if(background) tasks.remove(req) else request=null }
        }
    }
    // Retain the unlinked file across rotation while the system picker is open.
    internal var pendingExport:PendingExport?=null
        set(value) {
            if(value!=null && field!=value) field?.close()
            field=value
        }
    override fun onCleared() {
        pendingExport?.close()
        super.onCleared()
    }
    internal fun importCatalog(work:suspend ()->Reply,done:()->Unit) =
        run(Request(Command.REFRESH),done,work=work)
    fun persist(next: Snapshot,done:()->Unit={}) {
        if(client.demo){data=next;done();return}
        val base=data
        run(Request(Command.REFRESH),done){client.save(next,base)}
    }
    fun importSource(text:String,uri:android.net.Uri?,done:()->Unit,files:List<android.net.Uri> = emptyList(),
                     name:String="",kind:String="",skipInvalid:Boolean=false) {
        val id=profile.id
        run(Request(Command.REFRESH),{
            done()
            if(here.page!=Page.SOURCES)open(Page.SOURCES)
            replace(here.copy(source=profile.sources.lastIndex,server=0))
        }){client.add(id,text,uri,name,kind,files=files,skipInvalid=skipInvalid)}
    }
    fun command(cmd: Command, p: Profile?=null, source: Int?=null, server: Int?=null, host: String?=null) {
        if (request!=null || pendingCommand!=null) return
        val req=Request(cmd,p?.id,source,server,host)
        if(cmd in listOf(Command.CONNECT,Command.RECONNECT,Command.DISCONNECT) && p!=null && connecting(p.id)) return
        if(!client.demo && !data.running && cmd in listOf(Command.ROUTING,Command.CONNECT,Command.RECONNECT)) {
            if(p!=null && p.sources.isEmpty()){selectProfile(p.id);open(Page.SOURCES);return}
            android.net.VpnService.prepare(getApplication())?.let {
                pendingCommand=req
                vpnApproval=it
                return
            }
        }
        submit(req)
    }
    var loginRequest by mutableStateOf<Request?>(null)
    private fun submit(req:Request) {
        if(!client.demo && req.command in listOf(Command.CONNECT,Command.RECONNECT) &&
            data.profiles.any {it.id==req.profile && it.needsAuth}) loginRequest=req
        else run(req,background=true){client.perform(data,req)}
    }
    fun authenticate(req:Request,user:String,password:String) {
        loginRequest=null
        run(req,background=true){client.login(req,user,password)}
    }
    fun openFeed(id:String) {
        val next=here.copy(page=Page.FEED,libraryId=id)
        if(here.page==Page.FEED)replace(next) else push(next)
    }
    fun createLibrarySource(done:()->Unit,work:suspend ()->Reply) {
        importCatalog(work) {
            done()
            openFeed(data.library.last().id)
        }
    }
    fun saveSubscription(id:String?,name:String,url:String,done:()->Unit) {
        run(Request(Command.REFRESH),{
            done()
            openFeed(id ?: data.library.last().id)
        }){client.saveSubscription(id,name,url)}
    }
    fun refreshSource(id:String) = run(Request(Command.REFRESH,id),background=true){client.refreshSource(id)}
    fun pingSource(id:String,server:String?=null) = run(Request(Command.PING,id,host=server),background=true){client.pingSource(id,server)}

    fun refreshGeo() {
        run(Request(Command.REFRESH),background=true){client.refreshGeo()}
    }
    internal var siteResults by mutableStateOf<Map<Pair<String,String>,SiteMeasurement>>(emptyMap())
        private set
    fun checkAccess(id:String,index:Int?=null) {
        val source=data.profiles.find {it.id==id} ?: return
        val checks=source.checks
        run(Request(Command.PING,id,index),background=true){
            val response=client.access(id,index)
            siteResults=siteResults.filterKeys { (pid,value)->pid!=id || index!=null && checks.getOrNull(index)!=value } +
                response.reports.mapIndexedNotNull { i,site -> checks.getOrNull(index?:i)?.let { (id to it) to SiteMeasurement(source.activeNodeId,System.currentTimeMillis(),site) } }.toMap()
            response
        }
    }
    fun approval(granted:Boolean) {
        val req=pendingCommand ?:return
        pendingCommand=null
        if(!granted){error="Android не разрешил подключение VPN.";return}
        submit(req)
    }
    init {
        if(!client.demo) viewModelScope.launch {
            client.currentCommand?.let { commands -> launch { commands.collect { engineCommand=it } } }
            client.snapshots?.let { changes -> launch { changes.collect { data=it } } }
            client.loginPrompts?.let { prompts -> launch { prompts.collect { loginRequest=it } } }
            // Publish the catalog before autostart begins a potentially long selection.
            val initial=client.sync()
            data=initial.state
            if(here.page==Page.HOME && here.expanded==null) {
                selectedHome=data.profiles.first().id
                replace(here.copy(profile=selectedHome,set=data.sets.firstOrNull()?.id.orEmpty()))
            }
            starting=false
            if(initial.error!=null)error=initial.error
            else if(!initial.state.running)run(Request(Command.REFRESH),background=true){client.start()}
            while(true) {
                kotlinx.coroutines.delay(2000)
                if(!data.running || activity!=null)continue
                val savedGeneration=generation
                val reply=client.sync()
                if(savedGeneration==generation)data=reply.state
            }
        }
    }
    fun focus() {
        hint=""
        target=when(here.page) {
            Page.HOME -> if(here.expanded==null) "home-$selectedHome" else "configs"
            Page.LIBRARY -> "add-feed"
            Page.FEED -> "edit-feed"
            Page.PROFILES -> "profile-${here.profile}"
            Page.PROFILE -> "sources"
            Page.SOURCES -> "source-${here.source}"
            Page.SERVERS -> "server-${here.server}"
            Page.SERVER -> "retry"
            Page.ASSIGN -> "assign-${profile.route ?: data.sets.firstOrNull()?.id}"
            Page.SETS -> "set-${here.set}"
            Page.SET -> "set-open"
            Page.EDIT -> "line"
            Page.DOMAIN -> "change"
            Page.CATALOG -> "geo"
            Page.HISTORY -> "event"
            Page.CHECK -> "check"
            Page.STYLE -> if(client.demo) "glass" else "nearby-receive"
        }
    }
    private fun update() {
        here=stack.last()
        saved["stack"]=ArrayList(stack)
        focus()
    }
    fun replace(next: Place) {
        stack[stack.lastIndex]=next
        update()
    }
    fun push(next: Place) {
        if (next==here) return
        stack.add(next)
        update()
    }
    fun open(page: Page) = push(here.copy(page=page))
    fun section(page: Page) {
        stack.clear()
        stack.add(Place(page,profile=here.profile,set=here.set))
        update()
    }
    fun expand(p: Profile) {
        selectedHome=p.id
        replace(here.copy(expanded=if(here.expanded==p.id) null else p.id))
    }
    val canBack get() = here.page!=Page.HOME || here.expanded!=null || stack.size>1
    fun back() {
        if(here.page==Page.HOME && here.expanded!=null) replace(here.copy(expanded=null))
        else if(stack.size>1) { stack.removeAt(stack.lastIndex); update() }
        else section(Page.HOME)
    }
    var assignment by mutableStateOf<String?>(null)
    var draft by mutableStateOf<Rules?>(null)
    var action by mutableStateOf(Action.VIA)
    var line by mutableIntStateOf(1)
    var geo by mutableIntStateOf(1)
    var geoTarget by mutableStateOf("ai")
    var geoAction by mutableStateOf(Action.VIA)
    var event by mutableIntStateOf(0)
    var condition by mutableStateOf("domain_suffix")
    var editor by mutableStateOf(androidx.compose.ui.text.input.TextFieldValue())
    var discard by mutableStateOf<(() -> Unit)?>(null)
    val editing get() = draft != null && draft != data.sets.find { it.id==draft?.id }
    val pending get() = assignment!=null && assignment!=profile.route
    fun leave(next: () -> Unit) {
        val exit={
            draft=null
            assignment=null
            next()
        }
        if(editing || pending || here.page==Page.DOMAIN) discard=exit else exit()
    }
    fun up() {
        when(here.page) {
            Page.DOMAIN -> {
                val initial=draft?.get(action)?.getOrNull(line).orEmpty()
                if(editor.text!=initial.substringAfter(':',"") || condition!=initial.substringBefore(':').ifBlank {"domain_suffix"})
                    discard={back()}
                else back()
            }
            Page.CATALOG -> back()
            Page.ASSIGN, Page.EDIT -> leave { back() }
            else -> back()
        }
    }
    fun selectProfile(id:String, summary:Boolean=false) {
        val base=Place(Page.PROFILES,id)
        if(here.page.section==1) {
            while(stack.size>1 && stack.last().page.section==1 && stack.last().page!=Page.PROFILES) stack.removeAt(stack.lastIndex)
            if(stack.last().page.section==1) replace(base) else push(base)
        } else push(base)
        open(if(summary || profile.direct || profile.sources.isEmpty()) Page.PROFILE else Page.SOURCES)
    }
    fun selectSet(id:String) {
        val base=here.copy(set=id,page=Page.SETS)
        if(here.page==Page.SET && stack.size>1 && stack[stack.lastIndex-1].page==Page.SETS) stack.removeAt(stack.lastIndex)
        if(stack.last().page==Page.SETS) replace(base)
        push(base.copy(page=Page.SET))
    }
    fun edit(a:Action=Action.VIA) {
        draft=rules
        action=a
        line=if(rules[a].size>1) 1 else 0
        open(Page.EDIT)
    }
    fun domain(index:Int) {
        line=index
        val value=(draft ?: rules)[action].getOrNull(index).orEmpty()
        condition=value.substringBefore(':').ifBlank { "domain_suffix" }
        val raw=value.substringAfter(':',"")
        editor=androidx.compose.ui.text.input.TextFieldValue(raw,androidx.compose.ui.text.TextRange(raw.length))
        open(Page.DOMAIN)
    }
    fun commit() {
        val d=draft ?: return
        persist(data.copy(sets=data.sets.map { if(it.id==d.id) d else it })) {
            draft=null
            back()
        }
    }
    fun copyProfile(id:String,name:String,done:()->Unit) {
        val newId=java.util.UUID.randomUUID().toString()
        run(Request(Command.REFRESH),{
            done()
            filters.remove("list-true")
            selectProfile(newId)
        }) { client.copyProfile(data,id,newId,name.trim()) }
    }
    fun deleteItem(target:CatalogRemoval,done:()->Unit) {
        run(Request(Command.REFRESH),done){client.deleteItem(data,target)}
    }
    fun removeSource(target:SourceRemoval) {
        val current=here
        run(Request(Command.REFRESH),{
            val remaining=data.vpn.first { it.id==target.profileId }.sources
            for(i in target.index..remaining.size) {
                filters.remove("server-${target.profileId}-$i")
                positions.remove("servers-${target.profileId}-$i")
            }
            if(here==current) {
                val selected=if(current.source>target.index) current.source-1 else current.source
                if(remaining.isEmpty()) selectProfile(target.profileId)
                else replace(current.copy(source=selected.coerceAtMost(remaining.lastIndex),server=0))
            }
        }) { client.removeSource(data,target) }
    }
    fun updateProfile(p:Profile) {
        persist(data.copy(profiles=data.profiles.map { if(it.id==p.id) p else it }))
    }
    fun updateSource(index:Int, next:Source) = updateProfile(profile.copy(
        sources=profile.sources.toMutableList().apply { set(index,next) }))
    fun updateNode(index:Int,next:Server) {
        val s=profile.sources[here.source]
        updateSource(here.source,s.copy(servers=s.servers.toMutableList().apply { set(index,next) }))
    }
    fun move(p:Profile,delta:Int) {
        val items=data.profiles.toMutableList()
        val i=items.indexOf(p)
        if(!p.direct && i>=0 && i+delta in 0 until items.lastIndex) {
            items.removeAt(i)
            items.add(i+delta,p)
            persist(data.copy(profiles=items))
        }
    }

    // Keep only small view state and changed rules. Never persist a URL or a full server list.
    init {
        val ui=saved.get<android.os.Bundle>("ui")
        if(ui!=null && client.demo) {
            selectedHome=ui.getString("home") ?: "ai"
            assignment=ui.getString("assignment")
            condition=ui.getString("kind") ?: "domain_suffix"
            action=Action.entries[ui.getInt("action")]
            line=ui.getInt("line")
            geo=ui.getInt("geo")
            geoTarget=ui.getString("target") ?: "ai"
            geoAction=Action.entries[ui.getInt("geoAction")]
            event=ui.getInt("event")
            val text=ui.getString("field").orEmpty()
            editor=androidx.compose.ui.text.input.TextFieldValue(text,androidx.compose.ui.text.TextRange(
                ui.getInt("start").coerceIn(0,text.length),ui.getInt("end").coerceIn(0,text.length)))
            ui.getBundle("filters")?.let { b -> b.keySet().forEach {filters[it]=b.getString(it).orEmpty()} }
            ui.getBundle("scroll")?.let { b -> b.keySet().forEach {positions[it]=ScrollState(b.getInt(it))} }
            ui.getBundle("lists")?.let { b -> b.keySet().forEach {
                val pair=b.getIntArray(it)!!
                lists[it]=androidx.compose.foundation.lazy.LazyListState(pair[0],pair[1])
            } }
            val base=data.sets.find {it.id==ui.getString("draft")}
            if(base!=null) {
                var restored=base.copy(name=ui.getString("title") ?: base.name)
                for(a in Action.entries) {
                    val patch=ui.getBundle(a.name) ?: continue
                    val lines=List(patch.getInt("n")) { i -> patch.getString(i.toString()) ?: base[a][i] }
                    restored=restored.replace(a,lines)
                }
                draft=restored
            }
            if(here.profile!=profile.id || here.set!=rules.id ||
                (here.page in listOf(Page.EDIT,Page.DOMAIN) && draft==null) ||
                (here.page in listOf(Page.SERVERS,Page.SERVER) &&
                    profile.sources.getOrNull(here.source)?.servers?.getOrNull(here.server)==null)) section(Page.HOME)
        }
        if(client.demo) saved.setSavedStateProvider("ui") {
            android.os.Bundle().apply {
                putString("home",selectedHome)
                putString("assignment",assignment)
                putInt("line",line)
                putInt("action",action.ordinal)
                putInt("event",event)
                putInt("geo",geo)
                putString("target",geoTarget)
                putInt("geoAction",geoAction.ordinal)
                putBundle("filters",android.os.Bundle().apply { filters.forEach { (k,v)->putString(k,v.take(128)) } })
                putBundle("scroll",android.os.Bundle().apply { positions.forEach { (k,v)->putInt(k,v.value) } })
                putBundle("lists",android.os.Bundle().apply { lists.forEach { (k,v)->
                    putIntArray(k,intArrayOf(v.firstVisibleItemIndex,v.firstVisibleItemScrollOffset))
                } })
                if(here.page==Page.DOMAIN) {
                    putString("kind",condition)
                    if(editor.text.matches(Regex("[a-zA-Z0-9._:/-]{0,255}")) && "://" !in editor.text) {
                        putString("field",editor.text)
                        putInt("start",editor.selection.start)
                        putInt("end",editor.selection.end)
                    }
                }
                draft?.let { d ->
                    putString("draft",d.id)
                    putString("title",d.name)
                    val base=originalSets.find { it.id==d.id }
                    for(a in Action.entries) {
                        val prior=base?.get(a).orEmpty()
                        if(d[a]!=prior) putBundle(a.name,android.os.Bundle().apply {
                            putInt("n",d[a].size)
                            d[a].forEachIndexed { i,v -> if(v!=prior.getOrNull(i)) putString(i.toString(),v) }
                        })
                    }
                }
            }
        }
    }

    fun fixture(id: Int) {
        if (!client.demo || !BuildConfig.DEBUG || id==0) return
        section(Page.HOME)
        when(id) {
            3,4,5,9 -> {
                selectProfile("personal")
                if(id==9) selectSet("foreign")
                if(id==4 || id==5) push(here.copy(page=Page.SERVERS,server=3))
                if(id==5) open(Page.SERVER)
            }
            6 -> section(Page.PROFILES)
            7,8 -> {selectProfile("ai"); if(id==8) open(Page.ASSIGN)}
            10 -> section(Page.SETS)
            11,12 -> { section(Page.SETS);selectSet("ai"); edit(); if(id==12) domain(1) }
            13 -> section(Page.CATALOG)
            14 -> { address="chatgpt.com";open(Page.CHECK) }
            15 -> section(Page.HISTORY)
            16 -> open(Page.STYLE)
        }
        if (id==2) {
            data=data.copy(profiles=data.profiles.map { if(it.id=="ai") it.copy(latency=800) else it })
            expand(profile)
        }
    }
}
