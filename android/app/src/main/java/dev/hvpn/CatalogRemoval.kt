package dev.hvpn

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier

internal fun Snapshot.sourceUsers(id:String)=vpn.filter { p->
    (p.sources+p.archive).any { it.libraryId==id }
}

// Resolve again under the engine lock. A queued update can finish while the dialog is open.
data class CatalogRemoval(val id:String,val name:String,val source:Boolean,val profiles:List<String>) {
    fun users(data:Snapshot)=if(source)data.sourceUsers(id) else data.profiles.filter { it.route==id }
    fun blocked(data:Snapshot):String? {
        val affected=users(data)
        val current=if(source)data.library.find { it.id==id }?.name else data.sets.find { it.id==id }?.name
        if(id.isBlank() || current!=name || affected.map { it.id }!=profiles)
            return "Список изменился. Открой его заново."
        if(!source && affected.isNotEmpty())
            return "Сначала выбери другой набор в маршрутизации профилей "+affected.joinToString { "«${it.name}»" }+"."
        val active=affected.filter { it.connected || it.failed || it.retrying }
        if(active.isNotEmpty())return "Сначала отключи "+active.joinToString { "«${it.name}»" }+"."
        return null
    }
    fun applyTo(data:Snapshot):Reply {
        blocked(data)?.let { return Reply(data,error=it) }
        if(!source)return Reply(data.copy(sets=data.sets.filterNot { it.id==id },
            profiles=data.profiles.map { if(it.privateRoute==id)it.copy(privateRoute=null) else it }))
        return Reply(data.copy(library=data.library.filterNot { it.id==id },profiles=data.profiles.map { p ->
            if(p.id !in profiles)p else {
                val kept=p.sources.filterNot { it.libraryId==id }
                val reset=kept.isEmpty() && p.type in listOf("Напрямую","SSH","WireGuard")
                p.copy(sources=kept,archive=p.archive.filterNot { it.libraryId==id },lastNode=null,
                    type=if(reset)"Подписки" else p.type,all=if(reset)false else p.all)
            }
        }))
    }
}

@Composable internal fun DeleteCatalogDialog(item:CatalogRemoval,dismiss:()->Unit,done:()->Unit) {
    val target=remember(item.id){item}
    val vm=Model.current
    val blocked=target.blocked(vm.data)
    val affected=target.users(vm.data)
    HubbleDialog(onDismissRequest=dismiss,title={T(if(target.source)"Удалить источник?" else "Удалить набор правил?",19)},
        text={Column(Modifier.verticalScroll(rememberScrollState())) {
            T("«${target.name}»",16,Ink,550)
            V(10)
            T(blocked ?: when {
                !target.source -> "Все правила этого набора будут удалены. Отменить удаление нельзя."
                affected.isEmpty() -> "Для восстановления понадобится исходная конфигурация."
                else -> "Источник и его конфигурации будут удалены из библиотеки и профилей "+
                    affected.joinToString { "«${it.name}»" }+". Профили и правила останутся. Для восстановления понадобится исходная конфигурация."
            },14,Secondary)
        }},
        confirmButton={
            if(blocked==null)Btn("Удалить",enabled=vm.request==null){vm.deleteItem(target,done)}
            else Btn("Понятно",click=dismiss)
        },dismissButton={if(blocked==null)Btn("Отмена",click=dismiss)})
}
