package dev.hvpn

import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield
import org.json.JSONObject
import java.util.UUID

internal data class SiteMeasurement(val node:String?,val at:Long,val report:JSONObject)
private val policies=linkedMapOf("required" to "Обязательный","preferred" to "Желательный","diagnostic" to "Диагностический")
internal data class Site(val url:String,val service:String="",val mode:String="required") {
    fun encode()=if(service.isEmpty() && mode=="required") url else "$mode|$service|$url"
    companion object {
        fun read(raw:String):Site {
            val parts=raw.split('|',limit=3)
            return if(parts.size==3 && parts[0] in policies) Site(parts[2],parts[1],parts[0]) else Site(raw)
        }
    }
}

internal fun Snapshot.addCheckedRoutes(p:Profile,hosts:List<String>):Snapshot? {
    if(p.direct || p.type=="Напрямую" || hosts.isEmpty() || hosts.any { !it.matches(Regex("[a-z0-9.-]+[.][a-z]{2,24}")) })return null
    val existing=sets.find {it.id==p.route}
    if(p.route!=null && existing==null || p.route==null && p.privateRoute!=null)return null
    val original=existing ?: Rules(UUID.randomUUID().toString(),p.name+" · свои",R.drawable.i_waypoints)
    val lines=(original[Action.VIA]+hosts.map{"domain:$it"}).distinct()
    if(lines.size>500)return null
    val updated=original.replace(Action.VIA,lines)
    return copy(sets=if(existing==null) sets+updated else sets.map { if(it.id==updated.id)updated else it },
        profiles=profiles.map { if(it.id==p.id && existing==null)it.copy(route=updated.id,privateRoute=updated.id) else it })
}

private fun JSONObject.rows(field:String):List<JSONObject> {
    val list=optJSONArray(field) ?: return emptyList()
    return (0 until list.length()).mapNotNull { list.optJSONObject(it) }
}
private fun JSONObject.routeText(data:Snapshot):String=when(optString("Route")){
    "block" -> "Заблокирован"
    "direct" -> "Напрямую"
    "ignore" -> "Напрямую · исключение"
    else -> data.profiles.find {it.id==optString("Profile")}?.name.orEmpty()
}

@Composable private fun SiteReport(r:JSONObject,data:Snapshot,p:Profile) {
    val status=r.optString("State")
    val ok=status=="ok"
    val text=when(status){"ok"->"Доступен";"partial"->"Частично";"unverified"->"Не удалось проверить видео";"failed"->"Недоступен";else->"Нет данных"}
    val different=r.rows("Steps").any {it.optString("Route").isNotEmpty() && (it.optString("Route")=="block" || it.optString("Profile")!=p.id)}
    var expanded by remember(r){mutableStateOf(!ok || different)}
    if(different)T("Маршрут отличается от проверяемого профиля",13,Accent)
    Btn("$text · "+r.optLong("Millis")+" мс  "+if(expanded)"−" else "+",mod=Modifier.fillMaxWidth(),quiet=true){expanded=!expanded}
    if(expanded) {
        r.rows("Steps").forEach { step ->
            V(6)
            val color=when(step.optString("State")){"ok"->Good;"failed"->Bad;else->Accent}
            val code=step.optInt("Status").takeIf{it>0}?.let{"HTTP $it"}.orEmpty()
            val duration=if(step.optString("Host").isEmpty() && step.optLong("MS")==0L)"" else step.optLong("MS").toString()+" мс"
            T(listOf(step.optString("Label"),code,duration).filter{it.isNotEmpty()}.joinToString(" · "),14,color)
            T(listOf(step.optString("Host"),step.routeText(data)).filter {it.isNotBlank()}.joinToString(" → "),13,Secondary)
            step.optString("Note").takeIf{it.isNotBlank()}?.let {T(it,13,Secondary)}
        }
    }
}

@Composable fun AccessDialog(vm:ScreenModel,p:Profile,dismiss:()->Unit) {
    var entries by remember(p.id,p.checks){ mutableStateOf(p.checks.map(Site::read)) }
    var lines by remember(p.id){mutableStateOf("")}
    val extra=lines.lines().map {it.trim()}.filter{it.isNotEmpty()}.distinct().map {Site(it)}
    val all=entries+extra
    val checks=all.map{it.encode()}
    val valid=all.size<=50 && all.distinctBy{it.url}.size==all.size && all.all{validSite(it.url)}
    val saved=p.checks==checks
    val scope=rememberCoroutineScope()
    var catalog by remember {mutableStateOf<JSONObject?>(null)}
    var automatic by remember(p.id,p.activeNodeId,p.checks){mutableStateOf<List<SiteMeasurement>>(emptyList())}
    var now by remember {mutableLongStateOf(System.currentTimeMillis())}
    var loading by remember {mutableStateOf(false)}
    var info by remember {mutableStateOf("")}
    var showServices by remember {mutableStateOf(entries.isEmpty())}
    var editing by remember {mutableStateOf<String?>(null)}
    suspend fun load(refresh:Boolean) {
        loading=true
        try {
            val reply=vm.client.services(if(refresh)"refresh-services" else "services",p.id)
            val next=reply?.optJSONObject("Services")
            if(reply!=null)automatic=reply.rows("Sites").map {SiteMeasurement(p.activeNodeId,reply.optLong("SitesAt"),it)}
            if(next!=null)catalog=next
            info=if(next==null)"Каталог недоступен. Сохранённые проверки останутся." else if(refresh)"Каталог проверен" else ""
        } finally { loading=false }
    }
    LaunchedEffect(vm.client,p.id,p.activeNodeId,p.connected,p.checks){
        if(!vm.client.demo)load(false)
        while(true){kotlinx.coroutines.delay(5000);now=System.currentTimeMillis()}
    }
    val services=catalog?.rows("services").orEmpty()
    val data=vm.data
    val available=vm.request==null && !vm.queued(Command.PING) && !loading
    val results=entries.mapIndexed {i,item->
        listOfNotNull(vm.siteResults[p.id to item.encode()],automatic.getOrNull(i)).filter {
            it.node==p.activeNodeId && now-it.at<60000L
        }.maxByOrNull {it.at}?.report
    }
    val rules=data.sets.find {it.id==p.route}
    val hosts=results.filterNotNull().flatMap {it.rows("Steps")}.filter {it.optString("Route")=="direct"}
        .map {it.optString("Host")}.filter { it.matches(Regex("[a-z0-9.-]+[.][a-z]{2,24}")) && "domain:$it" !in rules?.get(Action.VIA).orEmpty() }.distinct()
    var preview by remember(p.id,p.route,hosts,rules){mutableStateOf(false)}
    var running by remember {mutableStateOf<String?>(null)}
    val reports=remember {mutableStateMapOf<String,String>()}
    val context=LocalContext.current
    val launch=rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()){reply->
        running?.let {reports[it]=reply.data?.getStringExtra("report") ?: "Проверка отменена"}
        running=null
        scope.launch { vm.client.services("close-diagnostic") }
    }
    val tv=TV.current
    HubbleDialog(onDismissRequest=dismiss,wide=tv,title={T("Проверка доступа",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState())){
            if(!p.connected)T("Для запуска подключи профиль.",14,Secondary)
            else if(entries.isNotEmpty() && saved){
                Btn(if(vm.queued(Command.PING))"Проверяем…" else "Проверить сейчас",R.drawable.i_activity,Modifier.fillMaxWidth(),enabled=available){vm.checkAccess(p.id)}
                T("Запросы идут через «"+p.name+"». У доменов указан обычный маршрут.",13,Secondary)
            }
            if(!saved) T("Сохрани изменения для запуска проверок.",13,Accent)
            if(!p.hasSelection)T("В этом профиле проверки служат для диагностики.",13,Secondary)
            entries.forEachIndexed { index,item ->
                val key=item.encode()
                val preset=services.find {it.optString("id")==item.service}
                V(12)
                Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically){
                    T(preset?.optString("name") ?: item.url,16,Ink,550,Modifier.weight(1f))
                    if(p.connected && saved && available) Tool(R.drawable.i_activity,"Проверить адрес ${index+1}",Accent){vm.checkAccess(p.id,index)}
                    Tool(R.drawable.i_trash,"Убрать проверку",Secondary){entries=entries-item;editing=null}
                }
                Btn("Режим · "+policies[item.mode]!!+if(editing==item.url)"  −" else "  +",size=14,quiet=true){editing=if(editing==item.url)null else item.url}
                if(editing==item.url) {
                    val choose:(String)->Unit={mode->
                        entries=entries.map {if(it==item)it.copy(mode=mode) else it}
                        editing=null
                    }
                    if(tv)Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(6.dp)){
                        policies.forEach { (mode,label)->
                            Btn(label,mod=Modifier.weight(1f),primary=mode==item.mode){choose(mode)}
                        }
                    } else policies.forEach { (mode,label)->
                        V(5)
                        Btn(label,mod=Modifier.fillMaxWidth(),primary=mode==item.mode){choose(mode)}
                    }
                    V(8)
                    T("При повторном сбое обязательной проверки исключаем сервер на 15 минут. Отсутствие ссылки на видеопоток само по себе не мешает подключению. Желательный влияет на приоритет. Диагностический только показывает результат.",13,Secondary)
                }
                if(saved && p.connected){
                    results[index]?.let {SiteReport(it,data,p)}
                    if(!p.direct && p.type!="Напрямую" && item.url.startsWith("https://") && !vm.client.demo){
                        Btn(if(running==key)"Проверяем…" else "Проверить в браузере",R.drawable.i_globe,size=13,enabled=available && running==null,quiet=true){
                            scope.launch {
                                running=key
                                reports.remove(key)
                                val ticket=vm.client.services("browser-diagnostic",p.id,index)?.optJSONObject("Ticket")
                                if(ticket==null || runCatching {
                                    launch.launch(Intent().setClassName(context.packageName,"dev.hvpn.BrowserDiagnosticActivity").putExtra("ticket",ticket.toString()))
                                }.isFailure) {
                                    reports[key]="Браузер недоступен. Проверь сеанс и HTTPS-адрес."
                                    running=null
                                    if(ticket!=null)vm.client.services("close-diagnostic")
                                }
                            }
                        }
                        reports[key]?.let{T(it,14,Secondary)}
                    }
                }
            }
            if(hosts.isNotEmpty() && saved && p.connected && !p.direct && p.type!="Напрямую"){
                V(10)
                if(!preview)Btn("Добавить маршруты · "+hosts.size,mod=Modifier.fillMaxWidth()){preview=true}
                else {
                    val affected=data.profiles.filter {it.id==p.id || p.route!=null && it.route==p.route}
                    T("Изменятся правила для "+affected.joinToString {it.name},14,Accent)
                    hosts.forEach{ T("domain:$it",13,Secondary) }
                    val next=data.addCheckedRoutes(p,hosts)
                    if(next==null)T("Проверь набор правил и лимит в 500 записей.",13,Bad)
                    Row {
                        Btn("Отмена"){preview=false}
                        Btn("Применить",primary=true,enabled=available && next!=null){
                            if(next!=null)vm.persist(next){preview=false;scope.launch { yield();vm.checkAccess(p.id) }}
                        }
                    }
                }
            }
            V(12)
            if(services.isNotEmpty()){
                Btn(if(showServices)"Скрыть сервисы" else "Добавить сервис",mod=Modifier.fillMaxWidth()){showServices=!showServices}
                if(showServices)services.chunked(if(tv)3 else 2).forEach { group->
                    V(5)
                    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(6.dp)){
                        group.forEach { s->
                            val item=Site(s.getString("url"),s.getString("id"))
                            Btn(s.getString("name"),mod=Modifier.weight(1f),enabled=entries.none {it.service==item.service || it.url==item.url} && entries.size<50){
                                entries=entries+item;showServices=false;editing=item.url
                            }
                        }
                        repeat((if(tv)3 else 2)-group.size){Spacer(Modifier.weight(1f))}
                    }
                }
            }
            V(12)
            T("Свои адреса · по одному на строку",14,Secondary)
            HubbleField(lines,{lines=it},Modifier.fillMaxWidth(),minLines=2,maxLines=6,placeholder={T("https://example.org/",14,Muted)})
            if(extra.isNotEmpty() && valid)Btn("Выбрать режим для адресов",quiet=true){
                entries=all
                editing=extra.first().url
                lines=""
            }
            if(!valid)T("До 50 разных HTTP(S)-адресов без логина, параметров и фрагмента.",13,Bad)
            if(!vm.client.demo) {
                V(8)
                Btn(if(loading)"Загрузка…" else "Обновить каталог · "+(catalog?.optInt("revision") ?: "—"),R.drawable.i_refreshcw,enabled=available,quiet=true){scope.launch{load(true)}}
                if(info.isNotEmpty())T(info,13,Secondary)
            }
        }
    },confirmButton={Btn("Сохранить",enabled=valid && vm.request==null,primary=true){
        vm.persist(vm.data.copy(profiles=vm.data.profiles.map { if(it.id==p.id)it.copy(checks=checks) else it })){dismiss()}
    }},dismissButton={Btn("Закрыть",click=dismiss)})
}
