package dev.hvpn

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable internal fun ProfileDetails(p:Profile,close:()->Unit) {
    val vm=Model.current
    var description by remember(p.id){mutableStateOf(p.description)}
    var icon by remember(p.id){mutableStateOf(p.icon)}
    val busy=vm.request!=null
    HubbleDialog(onDismissRequest=close,title={T("Оформление профиля",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState())) {
            if(!p.direct) {
                HubbleField(description,{ if(it.length<=500)description=it },Modifier.fillMaxWidth(),
                    minLines=2,maxLines=5,label={T("Описание",14,Secondary)})
                V(16)
            }
            T("Значок · "+(profileSymbols.find { it.icon==icon }?.name?:"По умолчанию"),14,Secondary)
            V(8)
            for(group in profileSymbols.chunked(5)) Row(Modifier.fillMaxWidth()) {
                for(symbol in group) Hit(Modifier.weight(1f).height(48.dp),label=symbol.name,
                    selected=symbol.icon==icon,onClick={icon=symbol.icon}) {
                    Box(Modifier.fillMaxSize(),contentAlignment=Alignment.Center) {
                        I(symbol.icon,if(symbol.icon==icon)Accent else Secondary,22)
                    }
                }
            }
            Link("По умолчанию",R.drawable.i_rotateccw){icon=profileIcon("",p.direct)}
        }
    },confirmButton={Btn("Сохранить",primary=true,enabled=!busy){
        val next=p.copy(description=description.trim(),icon=icon)
        vm.persist(vm.data.copy(profiles=vm.data.profiles.map { if(it.id==p.id) next else it })){close()}
    }},dismissButton={Btn("Отмена",click=close)})
}

@Composable internal fun ReserveDialog(p:Profile,close:()->Unit) {
    val vm=Model.current
    var expanded by remember(p.id){mutableStateOf<String?>(null)}
    fun save(s:Source)=vm.updateProfile(p.copy(archive=p.archive.map {if(it.id==s.id)s else it}))
    HubbleDialog(onDismissRequest=close,title={T("Архив",20)},text={
        LazyColumn(Modifier.fillMaxWidth().heightIn(max=480.dp)) {
            item {
                T(if(p.archive.isEmpty())"Сохранённых версий пока нет" else
                    "Резерв используется, когда основные серверы недоступны или медленнее порога.",14,Secondary)
            }
            p.archive.forEachIndexed { index,source ->
                val key=source.id.ifEmpty { index.toString() }
                item {
                    Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                        Hit(Modifier.weight(1f).heightIn(min=68.dp),label=source.name,onClick={expanded=if(expanded==key)null else key}) {
                            Column(Modifier.weight(1f)) {
                                T(source.name,15);T(source.count,13,Muted)
                            }
                            I(if(expanded==key)R.drawable.i_chevrondown else R.drawable.i_chevronright,Muted,17)
                        }
                        if(!vm.client.demo)Toggle(source.enabled,"Резерв "+source.name){ save(source.copy(enabled=!source.enabled)) }
                    }
                    Line()
                }
                if(expanded==key)itemsIndexed(source.servers) { i,node ->
                    val allowed=p.allowed(source,node,true)
                    fun change(next:Server)=save(source.copy(servers=source.servers.toMutableList().apply { set(i,next) }))
                    Row(verticalAlignment=Alignment.CenterVertically) {
                        T(node.name,14,mod=Modifier.weight(1f))
                        if(!vm.client.demo && allowed)Toggle(node.enabled,node.name){change(node.copy(enabled=!node.enabled))}
                    }
                    if(!allowed) T("Исключён фильтром или есть в основном списке",13,Muted)
                    else if(!vm.client.demo) {
                        Row(verticalAlignment=Alignment.CenterVertically) {
                            Priority(node,i,true){change(it)}
                            Spacer(Modifier.weight(1f))
                            T(node.latency.ms(),13,if(node.error==null)Secondary else Bad)
                            if(source.enabled && node.enabled)
                                Tool(R.drawable.i_activity,"Пинг "+node.name,Accent){vm.command(Command.PING,p,p.sources.size+index,i)}
                        }
                        node.error?.let { T(it,13,Bad) }
                    }
                    V(8);Line()
                }
            }
        }
    },confirmButton={Btn("Закрыть",click=close)})
}
