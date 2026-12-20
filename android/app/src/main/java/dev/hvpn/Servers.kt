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

@Composable fun Toggle(value:Boolean,label:String,click:()->Unit) {
    Hit(Modifier.size(48.dp).semantics { stateDescription=if(value) "Включён" else "Выключен" },
        label="Переключить $label",onClick=click) {
        Box(Modifier.fillMaxWidth(),contentAlignment=Alignment.Center) { SwitchTrack(value) }
    }
}
@Composable internal fun SwitchTrack(on:Boolean) {
    val track=if(on) Accent else Muted.copy(.4f)
    Box(Modifier.size(36.dp,21.dp).background(track,RoundedCornerShape(16.dp))
        .padding(3.dp),contentAlignment=if(on) Alignment.CenterEnd else Alignment.CenterStart) {
        Box(Modifier.size(15.dp).background(if(on) Navy else Ink,androidx.compose.foundation.shape.CircleShape))
    }
}
@Composable fun Priority(node:Server,index:Int,compact:Boolean=false,onUpdate:((Server)->Unit)?=null) {
    val vm=Model.current
    val update=onUpdate ?: { next:Server->vm.updateNode(index,next) }
    Row(Modifier.heightIn(min=if(compact) 48.dp else 68.dp),verticalAlignment=Alignment.CenterVertically) {
        if(!compact) T("Приоритет",mod=Modifier.weight(1f))
        Row(Modifier.background(Soft,Shape),verticalAlignment=Alignment.CenterVertically) {
            Tool(R.drawable.i_minus,"Уменьшить приоритет ${node.name}",Accent){
                update(node.copy(priority=(node.priority-1).coerceAtLeast(-999)))
            }
            T(node.priority.toString(),14)
            Tool(R.drawable.i_plus,"Повысить приоритет ${node.name}",Accent){
                update(node.copy(priority=(node.priority+1).coerceAtMost(999)))
            }
        }
    }
}
@Composable fun Parameters(node:Server) {
    var open by remember(node.name) { mutableStateOf(false) }
    Line()
    Hit(Modifier.fillMaxWidth().heightIn(min=62.dp),label="Параметры импорта",onClick={open=!open}) {
        I(R.drawable.i_slidershorizontal,Muted,17);H(13)
        T("Параметры импорта",14,Secondary,mod=Modifier.weight(1f))
        I(if(open) R.drawable.i_chevronup else R.drawable.i_chevrondown,Muted,15)
    }
    if(open) {
        if(node.parameters.isEmpty()) T("Нет дополнительных параметров",14,Muted)
        node.parameters.forEach { (k,v) -> Row(Modifier.padding(vertical=6.dp)) {
            T(k,13,Muted,mod=Modifier.weight(1f)); T(v,13,Accent,mod=Modifier.weight(1.2f),mono=true)
        } }
    }
}

@Composable fun ServerList() {
    val vm=Model.current
    val tv=TV.current
    val p=vm.profile
    val source=vm.here.source
    val s=p.sources[source]
    val wide=Split.current && !tv
    BoxWithConstraints {
        val step=!tv && maxWidth>=338.dp && LocalDensity.current.fontScale<1.2f
        Scroll(Modifier.fillMaxSize(),"servers-${p.id}-$source") {
            if(wide) {
                Heading(p.name){Status(p)}
                T("${p.type} · ${p.sources.size.configLabel()}",14,Muted); V(14)
                ConnectButtons(p);V(12)
                Row(verticalAlignment=Alignment.CenterVertically) {
                    T("Конфигурации",14,Accent,550,Modifier.weight(1f)); Link("Маршрутизация",null){vm.open(Page.ASSIGN)}
                }
                Line()
            }
            if(!wide) Heading(if(tv) p.name+" / "+s.name else p.name,true) { if(tv) T(s.count,14,Muted) else Status(p) }
            V(if(tv) 8 else 15)
            if(!tv) Row(verticalAlignment=Alignment.CenterVertically) {
                if(wide) Tool(R.drawable.i_arrowleft,"Источники"){vm.back()}
                T(s.name,18,weight=550,mod=Modifier.weight(1f,fill=false),lines=2);H(13)
                if(Compact.current) Spacer(Modifier.weight(1f)) else T("${s.servers.size} серверов",13,Muted,mod=Modifier.weight(1f))
                if(vm.client.demo || s.refreshable)Tool(R.drawable.i_refreshcw,"Обновить"){vm.command(Command.REFRESH,p,source)}
                Btn("Пинг",R.drawable.i_activity){vm.command(Command.PING,p,source)}
                Toggle(s.enabled,s.name){vm.updateSource(source,s.copy(enabled=!s.enabled))}
            }
            V(10)
            FilterButton(p,s,source);V(8)
            val filter="server-${p.id}-$source"
            Row(verticalAlignment=Alignment.CenterVertically) {
                Filter(filter,if(!wide && !tv) "Найти сервер по названию или типу" else "Найти сервер",Modifier.weight(1f))
                if(tv) {
                    H();Btn("Пинг",R.drawable.i_activity){vm.command(Command.PING,p,source)}
                    H();Toggle(s.enabled,s.name){vm.updateSource(source,s.copy(enabled=!s.enabled))}
                } else if(wide){H();T(s.count,13,Muted)}
            }
            if(!wide && !tv){V(17);T(s.count,14,Muted)}
            V(14)
            Row(Modifier.fillMaxWidth().background(Deep,Shape).padding(6.dp,10.dp),verticalAlignment=Alignment.CenterVertically) {
                T("Сервер",12,Muted,mod=Modifier.weight(1f))
                if(tv) T("Протокол",13,Muted,mod=Modifier.weight(1f))
                if(step) T("Приоритет",12,Muted,mod=Modifier.width(112.dp))
                T("Задержка",12,Muted,mod=Modifier.width(if(tv) 123.dp else if(Compact.current) 97.dp else 74.dp))
                if(wide && step) T("Пинг",12,Muted,mod=Modifier.width(48.dp))
                T("Вкл.",12,Muted,mod=Modifier.width(37.dp))
            }
            val rows=s.servers.withIndex().filter { (_,n)-> (n.name+" "+n.protocol).contains(vm.filters[filter].orEmpty().trim(),true) }
            if(rows.isEmpty()) Hint("Ничего не найдено")
            val table: @Composable () -> Unit = {
            rows.forEach { (i,n) -> key(i) {
                Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 48.dp else if(wide) 56.dp else 64.dp),
                    "server-$i","Подробности ${n.name}",onClick={
                        vm.replace(vm.here.copy(server=i)); vm.open(Page.SERVER)
                    }) {
                    if(!tv) I(R.drawable.i_chevronright,if(n.error!=null) Bad else Muted,13)
                    H(5)
                    Column(Modifier.weight(1f)) {
                        T(n.name,14,Ink,500); if(!tv) T(listOf(n.protocol,n.transport).filter{it.isNotEmpty()}.joinToString(" · "),11,Muted)
                    }
                    if(tv) T(n.protocol,14,Muted,mod=Modifier.weight(1f))
                    if(step) Priority(n,i,true)
                    Box(Modifier.width(if(tv) 120.dp else 77.dp),contentAlignment=Alignment.CenterEnd) {
                        T(if(!p.permits(n)) "Запрещён" else if(!s.accepts(n)) "Исключён" else if(n.error!=null) "Ошибка" else n.latency.ms(),13,if(n.error!=null) Bad else Secondary)
                    }
                    if(wide && step && s.accepts(n)) Tool(R.drawable.i_activity,"Пинг ${n.name}",Accent){vm.command(Command.PING,p,source,i)}
                    if(!s.accepts(n))H(48) else if(tv){H(19);SwitchTrack(n.enabled);H(7)} else Toggle(n.enabled,n.name){vm.updateNode(i,n.copy(enabled=!n.enabled))}
                }
                Line()
            } }
            }
            if(tv) Scroll(Modifier.heightIn(max=244.dp),"table-${p.id}-$source"){table()} else table()
            if(!tv) Hint("Чем больше число, тем выше приоритет.")
        }
    }
}
@Composable fun ServerScreen() {
    val vm=Model.current
    val tv=TV.current
    val p=vm.profile
    val s=p.sources[vm.here.source]
    val i=vm.here.server
    val n=s.servers[i]
    Scroll(Modifier.fillMaxSize()) {
        Heading(n.name,true){if(tv) T(p.name+" / "+s.name,14,Muted)}
        if(!tv) Row(verticalAlignment=Alignment.CenterVertically) {
            T(p.name+" / "+s.name,14,Muted,mod=Modifier.weight(1f)); Link("Все серверы"){vm.back()}
        }
        Line()
        Row(Modifier.heightIn(min=63.dp),verticalAlignment=Alignment.CenterVertically) {
            T("Протокол",mod=Modifier.weight(1f));T(n.protocol,14,mono=true)
        }
        Line()
        if(tv) Priority(n,i)
        Row(Modifier.heightIn(min=64.dp),verticalAlignment=Alignment.CenterVertically) {
            T(if(!s.accepts(n))"Исключён фильтром" else if(n.enabled) "Включён" else "Выключен",mod=Modifier.weight(1f))
            if(s.accepts(n))Toggle(n.enabled,n.name){vm.updateNode(i,n.copy(enabled=!n.enabled))}
        }
        if(!tv){ Line(); Priority(n,i) }
        Line();V(if(tv) 16 else 34)
        if(n.error!=null) {
            Row(verticalAlignment=Alignment.CenterVertically) {
                I(R.drawable.i_circlealert,Bad);H(16);T("Проверка не прошла",18,Bad,570)
            }
            V(12);T(n.error,14,Secondary)
        } else T("Задержка  "+n.latency.ms(),18,if(n.latency!=null) Good else Muted)
        V(22)
        if(s.accepts(n))Btn("Повторить пинг",R.drawable.i_activity,Modifier.fillMaxWidth(),true,"retry",16) {
            vm.command(Command.PING,p,vm.here.source,i)
        }
        V(38);Parameters(n)
        Hint("Чем больше число, тем выше приоритет. Настройки сохраняются автоматически.")
    }
}

