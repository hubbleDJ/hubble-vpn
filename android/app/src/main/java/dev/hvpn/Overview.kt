package dev.hvpn

import androidx.compose.foundation.*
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

@Composable fun Home() {
    val vm=Model.current
    val tv=TV.current
    val data=vm.data
    val wide=Wide.current
    val expanded=data.profiles.find { it.id==vm.here.expanded }
    BoxWithConstraints {
        val scale=LocalDensity.current.fontScale
        val large=!tv && scale>1.45f
        val columns=tv || maxWidth>=640.dp*scale.coerceAtLeast(1f)
        val stackTitle=!tv && maxWidth < 88.dp+194.dp*scale
        Scroll(Modifier.fillMaxSize(),"home") {
            if(!tv) Row(Modifier.fillMaxWidth().heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically) {
                if(!wide){ Logo(); H(12) }
                val section=if(vm.client.demo) "Обзор  ·  Демо" else "Обзор"
                if(stackTitle) {
                    Column(Modifier.weight(1f)) {
                        Wordmark()
                        T(section,14,Muted)
                    }
                } else {
                    Wordmark();H(12)
                    Box(Modifier.size(1.dp,17.dp).background(Rim)); H(12)
                    T(section,14,Muted,mod=Modifier.weight(1f))
                }
                if(!wide) Tool(R.drawable.i_settings,if(vm.client.demo) "Оформление" else "Настройки") {vm.open(Page.STYLE)}
            }
            if(!vm.client.demo)vm.updates.release?.let { release ->
                V(8)
                Btn("Доступна версия "+release.version+" · Обновления",R.drawable.i_arrowdown) { vm.open(Page.STYLE) }
            }
            if(!vm.client.demo && !vm.starting && data.vpn.isEmpty()) {
                V(12)
                T("Добавь VPN-профиль",19,weight=570)
                V(6);T("Перенеси настройки из файла .hvpn или создай профиль вручную. Пока VPN выключен, трафик идёт напрямую.",14,Muted)
                V(12)
                FlowRow(horizontalArrangement=Arrangement.spacedBy(8.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
                    Btn("Импорт .hvpn",R.drawable.i_arrowdown,primary=true){vm.open(Page.STYLE)}
                    Btn("Открыть профили",size=13){vm.section(Page.PROFILES)}
                }
                V(18);Line()
            }
            if(!tv) V(8)
            Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                Dot(data.running,9);H(9)
                T(when {
                    !data.running -> "Маршрутизация выключена"
                    data.vpn.any { it.failed && !it.retrying && it.retryStage==null } -> "Есть ошибки подключения"
                    data.vpn.any { it.failed } -> "Часть трафика заблокирована"
                    data.vpn.any { it.retrying } -> "Поиск сервера"
                    !vm.client.demo && data.active.isEmpty() -> "Прямое соединение"
                    else -> "Маршрутизация активна"
                },
                    if(columns) 18 else 16,Ink,550,Modifier.weight(1f))
                if(!large) RoutingAction(data.running)
                if(columns && !large) { H(13); Checker(Modifier.weight(1.22f)) }
            }
            if(large) {
                V(8);RoutingAction(data.running,Modifier.fillMaxWidth())
                if(columns){ V(8);Checker(Modifier.fillMaxWidth()) }
            }
            ConnectionActivity()
            V(if(columns) 14 else 10);Line();V(if(tv) 17 else 16)
            Row(Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Row(horizontalArrangement=Arrangement.spacedBy(5.dp)) {
                        Metric(if(Compact.current) "Активны" else "Подключено",data.active.size.toString(),"из ${data.vpn.size}",Modifier.weight(1f))
                        Metric("Правила","%,d".format(java.util.Locale.US,data.profiles.sumOf {data.count(it)}).replace(',',' '),"",Modifier.weight(.89f))
                        Metric("Задержка",data.average?.toString()?:"—","мс",Modifier.weight(1f))
                    }
                    if(!columns) { V(12);Checker(Modifier.fillMaxWidth());V(10) }
                    Row(Modifier.heightIn(min=if(tv) 40.dp else 56.dp),verticalAlignment=Alignment.CenterVertically) {
                        T("Профили",19,weight=600);H(10); T(data.profiles.size.toString(),14,Muted,mod=Modifier.weight(1f))
                        Link("Управление"){vm.open(Page.PROFILES)}
                    }
                    if(columns && !tv) {
                        Row(Modifier.fillMaxWidth().padding(vertical=10.dp)) {
                            T("Профиль",13,Muted,mod=Modifier.weight(1.2f))
                            T("Статус",13,Muted,mod=Modifier.weight(1f))
                            T("Задержка",13,Muted,mod=Modifier.width(155.dp))
                        }
                        Line()
                    }
                    data.profiles.forEach { p ->
                        key(p.id) {
                            val shown=expanded==p
                            val h=if(tv) 44 else if(expanded!=null) { if(columns) 54 else 50 } else if(columns) 72 else 62
                            Column(Modifier.background(if(shown && !tv) Deep else Color.Transparent,Shape)) {
                                Hit(Modifier.fillMaxWidth().heightIn(min=h.dp),"home-${p.id}","Раскрыть профиль ${p.name}",
                                    selected=shown,onClick={vm.expand(p)}) {
                                    H(if(columns || shown) 8 else 2)
                                    I(p.icon,if(p.connected && !p.direct) Accent else Secondary,19);H(if(columns) 11 else 9)
                                    if(columns) {
                                        T(p.name,15,Ink,520,Modifier.weight(1.1f))
                                        Row(Modifier.weight(1f),verticalAlignment=Alignment.CenterVertically){
                                            Status(p,if(tv) 14 else 12)
                                        }
                                    } else Column(Modifier.weight(1f).padding(vertical=5.dp)) {
                                        T(p.name,15,Ink,550);V(3)
                                        Row(verticalAlignment=Alignment.CenterVertically){ Status(p,12) }
                                    }
                                    H(3)
                                    T(p.latency.ms(),14,if(p.hasSelection && (p.latency?:0)>(data.network?.threshold?:Int.MAX_VALUE)) Bad else Secondary)
                                    if(tv){ H(19);I(R.drawable.i_chevronright,Muted,15); H(7) }
                                    else {
                                        if(p.direct) Box(Modifier.width(48.dp),contentAlignment=Alignment.Center){ I(R.drawable.i_link) }
                                        else if(vm.connecting(p.id)) Box(Modifier.size(48.dp),contentAlignment=Alignment.Center) {
                                            CircularProgressIndicator(Modifier.size(18.dp),color=Accent,strokeWidth=2.dp)
                                        }
                                        else Tool(if(p.connected || p.failed) R.drawable.i_pause else R.drawable.i_play,
                                            (if(p.connected || p.failed) "Отключить " else "Подключить ")+p.name,
                                            if(p.connected) Secondary else Accent) { vm.toggle(p) }
                                        I(if(shown) R.drawable.i_chevronup else R.drawable.i_chevrondown,Muted,15)
                                    }
                                }
                                if(shown && !tv) Connection(p)
                            }
                            if(!shown) Line()
                        }
                    }
                    if(!tv) {
                        HomeLink(R.drawable.i_waypoints,"Наборы маршрутизации","Открыть",Page.SETS)
                        if(!columns){Line();HomeLink(R.drawable.i_history,"Последние действия","Журнал",Page.HISTORY)}
                    }
                }
                if(columns) {
                    H(15)
                    Box(Modifier.width(1.dp).height(if(tv) 330.dp else 620.dp).background(Hair))
                    H(15)
                    Column(Modifier.weight(if(tv) .60f else .515f)) {
                        if(tv && expanded!=null) Connection(expanded)
                        else Recent()
                    }
                }
            }
        }
    }
}

@Composable private fun Recent() {
    val vm=Model.current
    val tv=TV.current
    Row(verticalAlignment=Alignment.CenterVertically) {
        T("Последние действия",if(tv) 18 else 17,Ink,570,Modifier.weight(1f))
        Link(if(tv) "Журнал" else ""){vm.open(Page.HISTORY)}
    }
    val commands=vm.data.events.filterNot {it.measurement}
    if(commands.isEmpty()) Hint("Здесь появятся результаты команд.")
    commands.take(3).forEach { e ->
        Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 83.dp else 121.dp),label="Событие ${e.time}",onClick={vm.event=vm.data.events.indexOf(e);vm.open(Page.HISTORY)}) {
            I(if(e.error) R.drawable.i_circlealert else R.drawable.i_circlecheck,if(e.error) Bad else Good,15);H(7)
            Column(Modifier.weight(1f)) {
                Row {
                    T(e.title+" · "+vm.data.profiles.first { it.id==e.profile }.name,14,Ink,510,Modifier.weight(1f))
                    if(tv) T(e.time,12,Muted)
                }
                V(6);T(e.message,13,if(e.error) Bad else Good)
                if(!tv){V(7);T(e.time,12,Muted)}
            }
        }
        Line()
    }
    if(commands.size>3) Link("Ещё ${commands.size-3}",R.drawable.i_chevronright){vm.open(Page.HISTORY)}
    if(!tv){V(18);Line();V(22);T("В журнале видны результаты команд. Текущий статус показан в профилях.",13,Muted);V();Link("Открыть журнал"){vm.open(Page.HISTORY)}}
}
@Composable private fun ConnectionActivity() {
    val vm=Model.current
    val current=vm.client.currentCommand?.collectAsState()?.value ?: vm.activity
    val selection=vm.client.selectionProgress?.collectAsState()?.value.orEmpty()
    val retry=vm.data.vpn.firstOrNull { it.retrying }
    if(current!=null || selection.isNotBlank() || retry!=null || vm.starting) {
        val profile=vm.data.profiles.find { it.id==current?.profile } ?: retry?.takeIf { current==null }
        val text=selection.ifBlank { when(current?.command) {
            Command.CONNECT -> "Подключение"
            Command.RECONNECT -> "Переподключение"
            Command.DISCONNECT -> "Отключение"
            Command.ROUTING -> if(vm.data.running)"Остановка маршрутизации" else "Запуск маршрутизации"
            Command.PING -> "Проверка серверов"
            Command.CHECK -> "Проверка маршрута"
            Command.REFRESH -> "Обновление данных"
            null -> retry?.status ?: "Загрузка профилей"
        } }
        V(8)
        Column(Modifier.fillMaxWidth().background(Selected.value.copy(alpha=.64f),Shape).padding(12.dp)) {
            T(listOfNotNull(profile?.name,text.substringBefore('\n')).joinToString(" · "),14,Accent,550)
            text.substringAfter('\n',"").takeIf {it.isNotBlank()}?.let { V(3);T(it,13,Secondary) }
            V(9)
            // Rejected candidates are not a percentage of the search completed.
            LinearProgressIndicator(Modifier.fillMaxWidth().height(3.dp),color=Accent,trackColor=Rim)
        }
    }
    vm.connectionError?.let { msg ->
        Row(verticalAlignment=Alignment.CenterVertically) {
            T(msg,14,Bad,mod=Modifier.weight(1f))
            Tool(R.drawable.i_circlex,"Скрыть ошибку"){vm.connectionError=null}
        }
    }
}

@Composable fun Status(p:Profile,size:Int=13) {
    val phase=when(Model.current.connectionCommand(p.id)) {
        Command.CONNECT -> "Подключение…"
        Command.RECONNECT -> "Переподключение…"
        Command.DISCONNECT -> "Отключение…"
        else -> null
    }
    Dot(p.connected,5);H(6)
    T(phase ?: p.status,size,when {phase!=null || p.retrying->Accent;p.connected->Good;p.failed->Bad;else->Muted})
}
@Composable private fun HomeLink(icon:Int,title:String,link:String,page:Page) {
    val vm=Model.current
    Hit(Modifier.fillMaxWidth().heightIn(min=64.dp),label=title,onClick={vm.open(page)}) {
        I(icon,Muted,18);H(12);T(title,14,Secondary,mod=Modifier.weight(1f)); T(link,14,Accent);H();I(R.drawable.i_arrowupright,Accent,15)
    }
}
@Composable private fun RoutingAction(running:Boolean,mod:Modifier=Modifier) {
    val vm=Model.current
    Btn(if(running) "Остановить" else "Запустить",R.drawable.i_power,mod,size=13,enabled=!vm.starting && !vm.queued(Command.ROUTING)) { vm.command(Command.ROUTING) }
}

@Composable private fun Checker(mod:Modifier) {
    val vm=Model.current
    val scale=LocalDensity.current.fontScale
    val check={
        vm.result=null
        vm.open(Page.CHECK)
        if(!vm.client.demo && vm.address.isNotBlank()) {
            val host=destination(vm.address)
            if(host==null) vm.result="Введи корректную ссылку, домен или IP."
            else {vm.address=host;vm.command(Command.CHECK,host=host)}
        }
        Unit
    }
    val hint=if(Wide.current || Compact.current) "Домен или IP" else "Домен или IP-адрес"
    if(!TV.current && scale>1.45f) {
        Column(mod) {
            Field(vm.address,hint,Modifier.fillMaxWidth()){vm.address=it}
            V(8);Btn("Проверить",mod=Modifier.fillMaxWidth(),primary=true,click=check)
        }
    } else Row(mod,verticalAlignment=Alignment.CenterVertically) {
        Field(vm.address,hint,Modifier.weight(1f)){vm.address=it}
        H(8)
        Btn("Проверить",mod=Modifier.width(if(Compact.current) 131.dp else 108.dp),primary=true,click=check)
    }
}
@Composable private fun Metric(name:String,value:String,unit:String,mod:Modifier) {
    Column(mod) {
        T(name,13,Muted); V(6)
        Row(verticalAlignment=Alignment.Bottom) {
            T(value,27,weight=450)
            if(unit.isNotEmpty()) { H(6); T(unit,13,Secondary,mod=Modifier.padding(bottom=4.dp)) }
        }
    }
}
fun ScreenModel.toggle(p:Profile)=command(if(p.connected || p.failed) Command.DISCONNECT else Command.CONNECT,p)

@Composable fun ConnectButtons(p:Profile) {
    val vm=Model.current
    if(Compact.current) {
        Column {
            Btn(if(p.connected || p.failed) "Отключиться" else "Подключиться",R.drawable.i_power,Modifier.fillMaxWidth()) {vm.toggle(p)}
            if(p.connected || p.failed) { V(7);Btn("Переподключить",R.drawable.i_refreshcw,Modifier.fillMaxWidth()){vm.command(Command.RECONNECT,p)} }
        }
        return
    }
    Row {
        Btn(if(p.connected || p.failed) "Отключиться" else "Подключиться",R.drawable.i_power,Modifier.weight(1f),size=13) {vm.toggle(p)}
        if(p.connected || p.failed) {
            H(8)
            Btn("Переподключить",R.drawable.i_refreshcw,Modifier.weight(1.2f),size=13){vm.command(Command.RECONNECT,p)}
        }
    }
}
@Composable private fun Connection(p:Profile) {
    val vm=Model.current
    val tv=TV.current
    val middle=if(vm.client.demo || vm.data.network?.disableIPCheck==false) "Внешний IP" to p.maskedIp else
        "Маршрут" to (vm.data.sets.find { it.id==p.route }?.name ?: defaultRoute(p,false))
    val facts=listOf("Сервер" to p.server,middle,"Правила" to vm.data.count(p).toString())
    val config=p.sources.size.configLabel()
    val open={vm.push(Place(if(p.direct) Page.PROFILE else Page.SOURCES,p.id))}
    Column(Modifier.padding(if(tv) 0.dp else 10.dp)) {
        if(tv) {
            Row(verticalAlignment=Alignment.CenterVertically){ T(p.name,19,weight=600); H(14); Status(p) }
            V(12)
            for((k,v) in facts) Row(Modifier.heightIn(min=31.dp)) {T(k,14,Muted,mod=Modifier.weight(1f)); T(v,14)}
        } else Row {
            for((i,pair) in facts.withIndex()) Column(Modifier.weight(if(i==1) 1.65f else 1f)) {
                T(pair.first,12,Muted);V(3);Row(verticalAlignment=Alignment.CenterVertically){T(pair.second,13,Ink,510,Modifier.weight(1f,false));if(vm.client.demo && i==1){H(4);I(R.drawable.i_eyeoff,Muted,13)}}
            }
        }
        Row(Modifier.heightIn(min=40.dp),verticalAlignment=Alignment.CenterVertically) {
            for((i,item) in listOf(R.drawable.i_clock3 to p.duration,R.drawable.i_arrowdown to p.received,R.drawable.i_arrowup to p.sent).withIndex()) {
                if(i!=0) H(if(tv) 10 else 16);I(item.first,Secondary,15);H(4);T(item.second,13,Secondary,mod=Modifier.weight(1f,false))
            }
        }
        if(p.connected && !vm.client.demo) {
            if(p.stats.lastIP!=null && vm.data.network?.disableIPCheck==false)
                T("Смен IP · ${p.stats.ipChanges} за ${p.stats.observationSeconds.elapsedLabel()}",13,Secondary)
            if(p.hasSelection)
                T("Смен сервера · ${p.stats.switches}"+(p.stats.averageSeconds?.let{" · в среднем ${it.elapsedLabel()}"}?:""),13,Secondary)
            V(7)
        }
        if(p.direct && !vm.client.demo && vm.data.vpn.none {it.connected || it.failed || it.retrying}) {
            if(p.connected)Btn("Перезапустить маршрутизацию",R.drawable.i_refreshcw,Modifier.fillMaxWidth()){vm.command(Command.RECONNECT,p)}
            else Btn("Запустить маршрутизацию",R.drawable.i_power,Modifier.fillMaxWidth()){vm.command(Command.ROUTING)}
        }
        if(tv) {
            Btn(if(p.direct) "Открыть профиль" else config,R.drawable.i_layers,Modifier.fillMaxWidth(),id="configs",click=open)
            if(!p.direct) {
                Btn("Переподключить",R.drawable.i_refreshcw,Modifier.fillMaxWidth()){vm.command(Command.RECONNECT,p)}
                Btn(if(p.connected || p.failed) "Отключиться" else "Подключиться",R.drawable.i_power,Modifier.fillMaxWidth()){vm.toggle(p)}
            }
        } else {
            if(!p.direct) ConnectButtons(p)
            V(7);Line()
            Row(verticalAlignment=Alignment.CenterVertically) {
                Link("Подробности",R.drawable.i_chevronright){vm.push(Place(Page.PROFILE,p.id))}
                Spacer(Modifier.weight(1f))
                if(!p.direct) Link(if(Compact.current) "Источники" else config,click=open)
                Tool(R.drawable.i_activity,"Пинг профиля",Accent){vm.command(Command.PING,p)}
            }
        }
    }
}
