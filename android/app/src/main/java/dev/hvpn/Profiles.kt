package dev.hvpn

import androidx.compose.foundation.*
import kotlinx.coroutines.launch
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.*
import androidx.compose.ui.focus.*
import androidx.compose.ui.graphics.*
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.*
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.*
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.*

@Composable private fun CopyProfileDialog(p:Profile,dismiss:()->Unit) {
    val vm=Model.current
    var name by androidx.compose.runtime.saveable.rememberSaveable(p.id) {
        mutableStateOf(copyName(p.name,vm.data.profiles.map { it.name }))
    }
    val error=vm.data.copyError(p.id,name)
    val busy=vm.request!=null
    HubbleDialog(onDismissRequest={if(!busy)dismiss()},title={T("Копировать профиль",20)},
        text={
            Column(Modifier.verticalScroll(rememberScrollState())) {
                T("Название копии",14,Muted)
                V(8)
                Field(name,"Название копии",icon=R.drawable.i_pencil){if(!busy && it.length<=80)name=it}
                if(error!=null){V(6);T(error,13,Bad)}
                V(14)
                T(if(p.route!=null) "Подключим те же источники и создадим отдельный набор правил. Копия появится под оригиналом."
                  else "Подключим те же источники и сохраним текущий режим маршрутизации. Копия появится под оригиналом.",14,Secondary)
            }
        },
        confirmButton={Btn("Создать копию",primary=true,enabled=error==null && !busy){
            vm.copyProfile(p.id,name,dismiss)
        }},dismissButton={Btn("Отмена",enabled=!busy,click=dismiss)})
}

@Composable private fun ProfileTop(p:Profile,summary:Boolean=false) {
    val vm=Model.current
    val tv=TV.current
    var settings by remember(p.id) { mutableStateOf(false) }
    var copying by androidx.compose.runtime.saveable.rememberSaveable(p.id) { mutableStateOf(false) }
    if(copying && !p.direct) CopyProfileDialog(p){copying=false}
    var rename by remember { mutableStateOf(false) }
    var add by remember { mutableStateOf(false) }
    var access by remember {mutableStateOf(false)}
    var conditions by remember(p.id){mutableStateOf(false)}
    if(conditions) ConditionsDialog(p){conditions=false}
    var protocols by remember(p.id){mutableStateOf(false)}
    if(protocols) ProtocolDialog(p){protocols=false}
    var archive by remember {mutableStateOf(false)}
    var details by remember(p.id) {mutableStateOf(false)}
    if(details)ProfileDetails(p){details=false}
    if(rename) NameDialog("Название профиля",p.name,{rename=false}) {vm.updateProfile(p.copy(name=it))}
    if(add && !vm.client.demo) SourceDialog {add=false}
    if(add && vm.client.demo) NameDialog("Новый демоисточник",dismiss={add=false}) {
        vm.updateProfile(p.copy(sources=p.sources+Source(it,listOf(Server(it,null)))))
        if(summary) vm.open(Page.SOURCES)
    }
    var removing by remember {mutableStateOf(false)}
    if(removing) HubbleDialog(onDismissRequest={removing=false},title={T("Удалить профиль?",19)},
        text={T("Конфигурации «${p.name}» будут удалены с устройства.",14)},
        confirmButton={Btn("Удалить"){removing=false;vm.persist(vm.data.copy(profiles=vm.data.profiles-p)){
            vm.section(Page.HOME)
        }}},dismissButton={Btn("Отмена"){removing=false}})
    if(settings) HubbleDialog(onDismissRequest={settings=false},title={T(p.name,19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(5.dp)) {
            if(!vm.client.demo) Btn(if(p.direct)"Значок" else "Значок и описание",p.icon,Modifier.fillMaxWidth()){settings=false;details=true}
            if(!p.direct) {
            Btn("Изменить название",R.drawable.i_pencil,Modifier.fillMaxWidth()){settings=false;rename=true}
            Btn("Создать копию",R.drawable.i_copy,Modifier.fillMaxWidth(),enabled=vm.request==null){
                settings=false
                vm.leave { copying=true }
            }
            Btn("Выше",R.drawable.i_arrowup,Modifier.fillMaxWidth(),enabled=vm.data.vpn.indexOf(p)>0){vm.move(p,-1)}
            Btn("Ниже",R.drawable.i_arrowdown,Modifier.fillMaxWidth(),enabled=vm.data.vpn.indexOf(p)<vm.data.vpn.lastIndex){vm.move(p,1)}
            Btn("Добавить источник",R.drawable.i_plus,Modifier.fillMaxWidth()){settings=false;add=true}
            }
            if(!vm.client.demo && (!p.needsAuth || p.hasCondition)) Row(verticalAlignment=Alignment.CenterVertically) {
                T("Подключать при запуске",14,mod=Modifier.weight(1f))
                Toggle(p.autoConnect,"автоподключение"){vm.updateProfile(p.copy(autoConnect=!p.autoConnect))}
            }
            if(!vm.client.demo && !p.direct) {
                Btn("Условия подключения",R.drawable.i_waypoints,Modifier.fillMaxWidth()) {settings=false;conditions=true}
                if(p.hasCondition) T(if(p.networkRule.startsWith("away|")) "Вне дома" else "Только дома",13,Secondary)
            }
            if(p.needsAuth) Row(verticalAlignment=Alignment.CenterVertically) {
                T("Одноразовый код",14,mod=Modifier.weight(1f))
                Toggle(p.otp,"одноразовый код"){vm.updateProfile(p.copy(otp=!p.otp))}
            }
            if(p.hasSelection && !vm.client.demo) Btn("Протоколы",R.drawable.i_layers,Modifier.fillMaxWidth()){settings=false;protocols=true}
            if(vm.client.demo || p.archive.isNotEmpty()) Btn("Архив",R.drawable.i_archive,Modifier.fillMaxWidth()){settings=false;archive=true}
            Btn("Проверка доступа",R.drawable.i_activity,Modifier.fillMaxWidth()){settings=false;vm.result=null;access=true}
            if(!vm.client.demo && !p.direct) Btn("Удалить профиль",mod=Modifier.fillMaxWidth(),enabled=!p.connected && !p.failed){settings=false;removing=true}
        }
    },confirmButton={Btn("Готово"){settings=false}})
    if(archive) ReserveDialog(p){archive=false}
    if(access && !vm.client.demo) AccessDialog(vm,p){access=false;vm.result=null}
    if(access && vm.client.demo) HubbleDialog(onDismissRequest={access=false},title={T("Проверка доступа",20)},
        text={T(if(vm.client.demo)"Проверка сайтов недоступна без сервиса Hvpn. В деморежиме можно проверить пинг на тестовых данных."
            else "Проверка устанавливает TLS-соединение с www.gstatic.com через включённые серверы профиля. Для WireGuard сначала подключи профиль.")},
        confirmButton={Btn("Пинг"){access=false;vm.command(Command.PING,p)}},dismissButton={Btn("Закрыть"){access=false}})
    Row(Modifier.fillMaxWidth().heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically) {
        if(!Split.current) Tool(R.drawable.i_arrowleft,"Назад"){vm.up()}
        if(!vm.client.demo){I(p.icon,Accent,20);H(9)}
        if(Compact.current || p.name.length>18) {
            Column(Modifier.weight(1f)) {
                T(p.name,20,weight=570,lines=2)
                Row(verticalAlignment=Alignment.CenterVertically){Status(p)}
            }
        } else {
            T(p.name,if(tv) 20 else 22,Ink,570);H(13)
            Status(p)
            Spacer(Modifier.weight(1f))
        }
        if(!p.direct) {
            if(tv && !summary && vm.here.page==Page.SOURCES) SourceTools(p){add=true}
        }
        if(!p.direct || !vm.client.demo) Tool(R.drawable.i_pencil,"Настройки профиля"){settings=true}
    }
    if(p.description.isNotBlank()){T(p.description,14,Secondary);V(10)}
    if(p.direct) {
        Hint("Прямое подключение. «Общий» остаётся последним в списке.")
        if(!vm.client.demo && vm.here.page!=Page.ASSIGN) {
            Link("Выбрать правила блокировки"){vm.open(Page.ASSIGN)}
            Link("Проверка доступа"){vm.result=null;access=true}
        }
        vm.data.sets.find { it.id==p.route }?.let { rules ->
            Link("Блокировка · ${rules.name} · ${rules[Action.BLOCK].size.rulesLabel()}") {
                vm.push(Place(Page.SET,set=rules.id))
            }
        }
        return
    }
    if(!vm.client.demo && summary && p.sources.isEmpty()) {
        LibraryButton(p)
        V(14);Btn("Добавить конфигурацию",R.drawable.i_plus,Modifier.fillMaxWidth(),primary=true){add=true}
    }
    if((!tv || summary) && (vm.client.demo || p.sources.isNotEmpty())) {
        T("${p.type} · ${p.sources.size.configLabel()}",14,Muted)
        V(if(tv) 10 else 20); ConnectButtons(p);V(if(tv) 12 else 15)
    }
    if(!vm.client.demo) PublicKey(p)
    if(!summary && !tv) {
        val compact=Compact.current
        Row(if(compact) Modifier.horizontalScroll(rememberScrollState()) else Modifier,verticalAlignment=Alignment.CenterVertically) {
            for((i,name) in listOf("Конфигурации","Маршрутизация","Доступ").withIndex()) {
                val active=if(i==0) vm.here.page!=Page.ASSIGN else i==1 && vm.here.page==Page.ASSIGN
                Hit(if(compact) Modifier.padding(end=16.dp) else Modifier.weight(if(i==2) .62f else 1.13f),label=name,onClick={
                    if(i==2) {vm.result=null;access=true}
                    else if(!active) {
                        if(i==1) vm.open(Page.ASSIGN) else vm.up()
                    }
                }) {
                    Column { T(name,13,if(active) Accent else Muted,510);V(8)
                        if(active) Box(Modifier.fillMaxWidth().height(2.dp).background(Accent))
                    }
                }
            }
            Tool(R.drawable.i_ellipsis,"Ещё"){settings=true}
        }
        Line()
    }
    if(summary) {
        val route=vm.data.sets.firstOrNull {it.id==p.route}
        V(if(tv) 3 else 18)
        val items=mutableListOf(R.drawable.i_layers to "Конфигурации",R.drawable.i_waypoints to "Маршрутизация",
            R.drawable.i_activity to "Проверка доступа")
        if(!tv && (vm.client.demo || p.archive.isNotEmpty())) items.add(R.drawable.i_archive to "Архив")
        items.add(R.drawable.i_settings to "Настройки профиля")
        for((i,pair) in items.withIndex()) {
            Line()
            Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 56.dp else 78.dp),if(i==0) "sources" else "",pair.second,
                onClick={when(i) {0->vm.open(Page.SOURCES);1->vm.open(Page.ASSIGN);2->{vm.result=null;access=true};else->if(pair.first==R.drawable.i_archive) archive=true else settings=true}}) {
                I(pair.first,Accent);H(12);T(pair.second,15,mod=Modifier.weight(1f))
                if(pair.first==R.drawable.i_archive) T(p.archive.size.toString(),14,Muted)
                if(i<2) T(if(i==0) p.sources.size.sourcesLabel() else route?.name ?: defaultRoute(p,vm.client.demo),14,Muted)
                H(6);I(R.drawable.i_chevronright,Muted,16)
            }
        }
        if(!tv) vm.data.events.firstOrNull {it.profile==p.id}?.let {
            V(60);Caption("Последняя команда");T(it.title+" · "+p.name);V(6);T(it.message,14,if(it.error) Bad else Good)
        }
    }
}

@Composable private fun SourceTools(p:Profile,add:()->Unit) {
    val vm=Model.current
    if(vm.client.demo || p.sources.any { it.refreshable }) Tool(R.drawable.i_refreshcw,"Обновить"){vm.command(Command.REFRESH,p)}
    Tool(R.drawable.i_activity,"Пинг"){vm.command(Command.PING,p)}
    Hit(Modifier.size(48.dp),label="Добавить источник",button=true,primary=true,onClick=add){I(R.drawable.i_plus)}
}
@Composable fun ProfileScreen(summary:Boolean) {
    val vm=Model.current
    val p=vm.profile
    val tv=TV.current
    val idx=vm.here.source
    var deleting by remember(p.id) { mutableStateOf<SourceRemoval?>(null) }
    deleting?.let { target ->
        val error=target.error(p)
        HubbleDialog(onDismissRequest={deleting=null},title={T("Удалить конфигурацию?",19)},
            text={
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    T("«${target.name}» из профиля «${p.name}»",15)
                    V(10)
                    T(error ?: if(p.sources.size==1) "Это последняя конфигурация. Профиль и его правила сохранятся."
                        else "Остальные конфигурации и правила профиля сохранятся.",14,Secondary)
                }
            },
            confirmButton={Btn("Удалить",R.drawable.i_trash,enabled=error==null && vm.request==null){
                deleting=null
                vm.removeSource(target)
            }},dismissButton={Btn("Отмена"){deleting=null}})
    }
    var add by remember { mutableStateOf(false) }
    var rename by remember { mutableStateOf(false) }
    if(add && !vm.client.demo) SourceDialog {add=false}
    if(add && vm.client.demo) NameDialog("Новый демоисточник",dismiss={add=false}){
        vm.updateProfile(p.copy(sources=p.sources+Source(it,listOf(Server(it,null)))))
    }
    Scroll(Modifier.fillMaxSize()) {
        ProfileTop(p,summary)
        if(vm.here.page==Page.ASSIGN) { Assignment(p);return@Scroll }
        if(summary || p.direct) return@Scroll
        if(!tv) {
            V(10)
            Row(verticalAlignment=Alignment.CenterVertically) {
                T("Конфигурации",18,Ink,560,Modifier.weight(1f))
                SourceTools(p){add=true}
            }
        }
        Row(verticalAlignment=Alignment.CenterVertically) {
            val route=vm.data.sets.find {it.id==p.route}
            I(R.drawable.i_waypoints,Muted,16);H(8)
            T(if(Compact.current) "Правила" else if(route!=null) "Набор правил" else "Маршрутизация",13,Muted)
            H(12)
            Link(route?.name ?: defaultRoute(p,vm.client.demo)){ if(route!=null) vm.selectSet(route.id) else vm.open(Page.ASSIGN) }
        }
        if(tv) Line()
        LibraryButton(p)
        Caption(if(vm.client.demo)"Источники подписок" else "Источники",if(Compact.current) p.sources.size.toString() else p.sources.size.sourcesLabel())
        for((i,s) in p.sources.withIndex()) {
            val single=s.servers.size==1
            Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 55.dp else 69.dp),"source-$i",
                if(single) "Открыть источник ${s.name}" else "Открыть ${s.servers.size} серверов",i==idx,onClick={
                    vm.replace(vm.here.copy(source=i,server=0))
                    if(!single || tv) vm.open(if(single) Page.SERVER else Page.SERVERS)
                }) {
                H(9);I(R.drawable.i_link,if(i==idx) Accent else Secondary,18);H(12)
                Column(Modifier.weight(1f).padding(vertical=8.dp)) {
                    T(s.name,16,Ink,520);V(4);T(if(!s.enabled && !vm.client.demo) "Источник выключен" else if(single && !s.accepts(s.servers.first()))"Исключён фильтром" else if(single && s.included==1) "1 сервер включён" else if(Compact.current) "${s.included} / ${s.servers.size}" else s.count,13,Muted)
                }
                T(s.fastest.ms(),14,mod=Modifier.widthIn(max=92.dp))
                H(9)
                if(tv) { Dot(s.enabled);H(12);I(R.drawable.i_chevronright,Muted,14);H() }
                else {
                    Toggle(s.enabled,s.name){vm.updateSource(i,s.copy(enabled=!s.enabled))}
                }
                Tool(R.drawable.i_trash,"Удалить конфигурацию «${s.name}»",Muted){
                    deleting=SourceRemoval(p.id,i,s.id,s.name)
                }
            }
            if(i!=idx) Line()
        }
        val s=p.sources.getOrNull(idx)
        if(s==null){Hint("Добавь источник конфигурации.");return@Scroll}
        FilterButton(p,s,idx)
        if(rename) NameDialog("Название источника",s.name,{rename=false}){vm.updateSource(idx,s.copy(name=it))}
        if(s.servers.size==1) {
            val node=s.servers.first()
            V(if(tv) 0 else 10);Caption(if(node.name==s.name) "Сервер" else "Сервер / "+s.name)
            Row(verticalAlignment=Alignment.CenterVertically) {
                I(p.icon,Accent);H(11)
                Hit(Modifier.weight(1f),label="Открыть сервер",onClick={vm.open(Page.SERVER)}) {
                    T(node.name,16,mod=Modifier.weight(1f,fill=false));if(node.name!=node.protocol){H(12);T(node.protocol,13,Muted)}
                }
                if(s.accepts(node))T(node.latency.ms(),14)
                if(!s.accepts(node)) T("Исключён",13,Muted)
                else if(tv) Tool(R.drawable.i_activity,"Пинг сервера"){vm.command(Command.PING,p,idx,0)}
                else Toggle(node.enabled,node.name){vm.updateNode(0,node.copy(enabled=!node.enabled))}
            }
            if(!tv){Priority(node,0); if(node.parameters.isNotEmpty() || vm.client.demo) Parameters(node)}
        } else if(!tv) {
            Row(verticalAlignment=Alignment.CenterVertically) {
                I(R.drawable.i_lockkeyhole,Muted,16);H(9);T("Источник сохранён",13,Muted,mod=Modifier.weight(1f))
                if(vm.client.demo || s.refreshable) Tool(R.drawable.i_refreshcw,"Обновить источник"){vm.command(Command.REFRESH,p,idx)}
                Tool(R.drawable.i_activity,"Пинг источника"){vm.command(Command.PING,p,idx)}
                Tool(R.drawable.i_pencil,"Изменить источник"){rename=true}
            }
            V(12);Btn("${s.servers.size} серверов",R.drawable.i_server,Modifier.fillMaxWidth()){vm.open(Page.SERVERS)}
        }
        if(tv || Wide.current) Link("К маршрутизации"){vm.open(Page.ASSIGN)}
    }
}
internal fun defaultRoute(p:Profile,demo:Boolean)=when {
    demo->"Кастомный"
    p.direct->"Без блокировки"
    p.sources.any { source -> source.servers.any { it.protocol=="WireGuard" } }->"AllowedIPs"
    else->"Все адреса"
}

@Composable private fun Assignment(p:Profile) {
    val vm=Model.current
    val tv=TV.current
    val current=vm.data.sets.find {it.id==p.route}
    V(if(tv) 14 else 47)
    T(if(tv) "Маршрутизация" else "Набор правил",20,Ink,570);V(10)
    T(if(p.direct) "Из набора используются только правила блокировки." else "Один набор для всех конфигураций ${p.name}.",14,Muted);V(16)
    if(!vm.client.demo && !p.direct && p.privateRoute==null) {
        Link("Создать свои правила") {
            val own=Rules(java.util.UUID.randomUUID().toString(),p.name+" · свои",R.drawable.i_waypoints)
            val next=p.copy(privateRoute=own.id)
            vm.persist(vm.data.copy(profiles=vm.data.profiles.map { if(it.id==p.id) next else it },sets=vm.data.sets+own)) {
                vm.assignment=own.id
                vm.selectSet(own.id)
            }
        }
        V(10)
    }
    if(!vm.client.demo && (p.direct || p.type!="Напрямую")) {
        val selected=(vm.assignment ?: p.route).isNullOrBlank()
        Hit(Modifier.fillMaxWidth().heightIn(min=60.dp),"assign-default","По умолчанию",selected,onClick={vm.assignment=""}) {
            RadioButton(selected,null,Modifier.padding(10.dp))
            T(defaultRoute(p,false),16,Ink,520)
        }
        Line()
    }
    val other=vm.data.profiles.filter{it.id!=p.id}.mapNotNull{it.privateRoute}.toSet()
    for(set in vm.data.sets.filter { it.id !in other || it.id==p.route }.sortedByDescending { it.id==p.privateRoute }) {
        val chosen=(vm.assignment ?: p.route)==set.id
        Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 58.dp else 80.dp),"assign-${set.id}",
            "Выбрать ${set.name}",chosen,onClick={vm.assignment=set.id}) {
            RadioButton(chosen,null,Modifier.padding(10.dp),colors=RadioButtonDefaults.colors(
                selectedColor=Accent,unselectedColor=Muted))
            Column(Modifier.weight(1f)){T(set.name,16,Ink,520);if(!tv) T(set.count.rulesLabel(),13,Muted)}
            if(tv) T(set.count.rulesLabel(),14,Muted)
            else Tool(R.drawable.i_arrowupright,"Посмотреть ${set.name}",Accent){vm.selectSet(set.id)}
        }
        if(!chosen) Line()
    }
    var all by remember(p.id,p.all) { mutableStateOf(p.all) }
    if(p.sources.firstOrNull()?.family in listOf("SSH","WireGuard") && !(vm.assignment ?: p.route).isNullOrEmpty()) {
        Row(verticalAlignment=Alignment.CenterVertically) {
            T("Направлять через профиль и остальные адреса",14,mod=Modifier.weight(1f))
            Toggle(all,"Все остальные адреса"){all=!all}
        }
        if(all)Hint("Правила блокировки и исключения сохранят приоритет.")
    }
    if(!tv || vm.pending){V(14);T("Сейчас используется «${current?.name ?: defaultRoute(p,vm.client.demo)}»",14,Muted)}
    V(if(tv) 18 else if(Split.current) 116 else 68)
    Confirm("Применить",{vm.assignment=null;vm.back()},enabled=vm.assignment!=null || p.route!=null) {
        val route=(vm.assignment ?: p.route)?.takeIf{it.isNotEmpty()}
        val next=p.copy(route=route,all=all && route!=null)
        vm.persist(vm.data.copy(profiles=vm.data.profiles.map{if(it.id==p.id)next else it})){
            vm.assignment=null
            vm.back()
        }
    }
}
@Composable fun Confirm(text:String,cancel:()->Unit,enabled:Boolean=true,save:()->Unit) {
    Row {
        Btn("Отмена",mod=Modifier.weight(1f),quiet=true,click=cancel);H(10)
        Btn(text,R.drawable.i_check,Modifier.weight(1.6f),primary=!TV.current,enabled=enabled,click=save)
    }
}


@Composable private fun ConditionsDialog(p:Profile, dismiss:()->Unit) {
    val vm=Model.current
    val scope=rememberCoroutineScope()
    var identity by remember(p.id) { mutableStateOf(p.networkRule.substringAfter('|',"")) }
    var mode by remember(p.id) { mutableStateOf(p.networkRule.substringBefore('|')) }
    var checking by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf(false) }
    HubbleDialog(onDismissRequest=dismiss,title={T("Условия подключения",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)) {
            T(p.name,16,Accent)
            T("Запомни сеть дома по Wi-Fi или Ethernet. Условия действуют при включённой маршрутизации.",14,Secondary)
            if(p.needsAuth)T("Для подключения понадобится войти вручную. Отключение по условию работает автоматически.",14,Secondary)
            if(identity.isNotEmpty()) T("Домашняя сеть · "+identity.split('|').getOrNull(1).orEmpty(),14)
            Btn(when {
                checking -> "Проверяем сеть…"
                identity.isEmpty() -> "Запомнить текущую сеть"
                else -> "Заменить текущей сетью"
            },mod=Modifier.fillMaxWidth(),enabled=!checking) {
                checking=true
                scope.launch {
                    val result=vm.client.identifyHome()
                    checking=false
                    error=result==null
                    if(result!=null) {
                        identity=result
                        if(mode.isEmpty())mode="away"
                    }
                }
            }
            if(error)T("Не удалось определить сеть. Проверь подключение к домашнему роутеру и доступность HTTPS на нём.",14,Bad)
            listOf("" to "В любой сети","away" to "Вне дома","home" to "Только дома").forEach { (value,title) ->
                Btn(title,mod=Modifier.fillMaxWidth(),primary=mode==value,enabled=!checking && (value.isEmpty() || identity.isNotEmpty())) {mode=value}
            }
            if(mode.isNotEmpty() && !p.needsAuth)T(if(mode=="away") "Автоподключение включится. Дома профиль отключится, вне дома подключится."
                else "Автоподключение включится. Профиль будет подключаться только дома.",14,Secondary)
        }
    },confirmButton={Btn("Сохранить",primary=true,enabled=!checking && vm.request==null){
        val rule=if(mode.isEmpty()) "" else mode+"|"+identity
        vm.updateProfile(p.copy(networkRule=rule,autoConnect=mode.isNotEmpty() || p.autoConnect,networkPaused=rule==p.networkRule && p.networkPaused))
        dismiss()
    }},dismissButton={Btn("Отмена"){dismiss()}})
}
