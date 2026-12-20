package dev.hvpn

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

internal fun Server.protocolId():String =
    familyID.ifBlank { protocolNames.entries.firstOrNull { it.value.replace(" ","").equals(protocol.replace(" ",""),true) }?.key ?: protocol.lowercase() }

internal fun Profile.permits(node:Server):Boolean {
    if(protocolPolicy.isBlank() || protocolPolicy=="auto") return node.protocolId() !in legacyProtocols
    val id=node.protocolId()
    return when(protocolPolicy.substringBefore(':')) {
        "only" -> protocolPolicy=="only:"+id
        "priority" -> id in protocolPolicy.substringAfter(':').split(';',',')
        else -> false
    }
}

@Composable internal fun ProtocolDialog(p:Profile,dismiss:()->Unit) {
    val vm=Model.current
    var mode by remember(p.id) { mutableStateOf(p.protocolPolicy.substringBefore(':').ifEmpty{"auto"}) }
    val order=remember(p.id) { mutableStateMapOf<String,Int>().apply {
        p.protocolPolicy.substringAfter(':',"").split(';').forEachIndexed { index,g ->
            g.split(',').filter { it.isNotBlank() }.forEach { put(it,index+1) }
        }
    } }
    val servers=(p.sources+p.archive).flatMap{it.servers}
    val groups=order.entries.groupBy{it.value}.toSortedMap().values
    val value=when(mode){
        "only" -> "only:"+order.keys.singleOrNull().orEmpty()
        "priority" -> "priority:"+groups.joinToString(";"){g->g.map{it.key}.sorted().joinToString(",")}
        else -> ""
    }
    val valid=mode=="auto" || order.isNotEmpty() && order.keys.all { it in protocolNames } && (mode!="only"||order.size==1)
    HubbleDialog(onDismissRequest=dismiss,title={T("Протоколы",20)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(6.dp)) {
            listOf("auto" to "Автоматически","priority" to "По приоритету","only" to "Только один").forEach { (id,title) ->
                Btn(title,if(mode==id)R.drawable.i_check else null,Modifier.fillMaxWidth(),quiet=mode!=id){
                    if(mode!=id){ mode=id;order.clear() }
                }
            }
            if(mode=="priority") T("1 — первая группа. Одинаковые числа дают равный приоритет. Прочерк исключает протокол.",13,Secondary)
            if(mode!="auto") protocolNames.forEach { (key,name) ->
                val count=servers.count{it.protocolId()==key}
                val rank=order[key]?:0
                if(mode=="only"){
                    Btn("$name · $count",if(rank>0) R.drawable.i_check else null,Modifier.fillMaxWidth(),quiet=rank==0){
                        order.clear();order[key]=1
                    }
                }else Row(verticalAlignment=Alignment.CenterVertically) {
                    T("$name · $count",14,mod=Modifier.weight(1f))
                    Btn("−",quiet=true,enabled=rank>0){ if(rank<=1) order.remove(key) else order[key]=rank-1 }
                    T(if(rank==0)"—" else rank.toString(),14)
                    Btn("+",quiet=true,enabled=rank<protocolNames.size){order[key]=rank+1}
                }
            }
            if(valid && servers.none { p.copy(protocolPolicy=value).permits(it) })
                T("Нет подходящих серверов. Подключение через другой протокол запрещено.",13,Secondary)
        }
    },confirmButton={Btn("Сохранить",enabled=valid && vm.request==null){ vm.updateProfile(p.copy(protocolPolicy=value));dismiss() }},
        dismissButton={Btn("Отмена"){dismiss()}})
}
