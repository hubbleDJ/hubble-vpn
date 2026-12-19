package dev.hvpn

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable internal fun LibraryButton(p:Profile) {
    val vm=Model.current
    if(vm.client.demo || vm.data.library.isEmpty())return
    var show by remember(p.id){mutableStateOf(false)}
    V(8)
    Btn("Из библиотеки",R.drawable.i_layers,Modifier.fillMaxWidth()){show=true}
    if(show)SourceLibraryDialog(p){show=false}
}

@Composable internal fun SourceLibraryDialog(p:Profile,dismiss:()->Unit) {
    val vm=Model.current
    val items=vm.data.library
    var selected by remember(p.id){mutableStateOf(emptySet<String>())}
    var rename by remember { mutableStateOf<Source?>(null) }
    var remove by remember { mutableStateOf<Source?>(null) }
    val chosen=items.filter { it.id in selected && p.canLink(it) }
    val ready=vm.request==null
    rename?.let { current->
        NameDialog("Название в библиотеке",current.name,{rename=null}){name->
            vm.persist(vm.data.copy(library=items.map { if(it.id==current.id)it.copy(name=name) else it })){rename=null}
        }
        return
    }
    remove?.let { current->
        DeleteCatalogDialog(CatalogRemoval(current.id,current.name,true,vm.data.sourceUsers(current.id).map { it.id }),{remove=null}) {
            selected=selected-current.id
            remove=null
        }
        return
    }
    HubbleDialog(onDismissRequest=dismiss,title={T("Библиотека источников",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState())) {
            T("Для «${p.name}». Фильтры и ручные отключения действуют только в этом профиле.",14,Secondary)
            V(12)
            for(item in items) {
                val users=vm.data.vpn.filter { profile->profile.sources.any { it.libraryId==item.id } }
                val checked=item in chosen
                val available=checked || (p.canLink(item) && (chosen.isEmpty() ||
                    (item.family in listOf("Подписки","OpenVPN") && chosen.first().family==item.family)))
                Row(verticalAlignment=Alignment.CenterVertically) {
                    Hit(Modifier.weight(1f).heightIn(min=68.dp),label=item.name,selected=checked,enabled=available,onClick={
                        selected=if(checked)selected-item.id else selected+item.id
                    }) {
                        H(4);I(if(checked)R.drawable.i_check else R.drawable.i_link,if(checked) Accent else Muted,22);H(12)
                        Column(Modifier.weight(1f).padding(vertical=7.dp)){
                            T(item.name,15,if(checked)Accent else Ink,520)
                            val status=if(p in users)"Уже добавлен" else if(item.family=="Напрямую" && p.route==null)"Сначала назначь правила"
                                else if(item.refreshable && item.servers.isEmpty())"Сначала обнови подписку"
                                else if(!available)"Нужен отдельный профиль" else item.family+" · "+item.servers.size
                            T(if(users.isEmpty())status else status+"  |  "+users.joinToString { it.name },13,Muted)
                        }
                    }
                    Tool(R.drawable.i_pencil,"Название в библиотеке",Accent){rename=item}
                    Tool(R.drawable.i_trash,"Удалить источник",Bad){remove=item}
                }
                Line()
            }
            if(items.isEmpty())Hint("Добавь конфигурацию через «+».")
        }
    },confirmButton={Btn("Добавить",primary=true,enabled=ready && chosen.isNotEmpty()){
        val next=p.link(chosen)
        val profiles=if(next.type=="Напрямую")listOf(next)+(vm.data.profiles-p)
            else vm.data.profiles.map { if(it.id==p.id)next else it }
        vm.persist(vm.data.copy(profiles=profiles)){
            vm.replace(vm.here.copy(source=next.sources.lastIndex,server=0))
            dismiss()
        }
    }},dismissButton={Btn("Отмена",click=dismiss)})
}

@Composable internal fun FilterButton(p:Profile,s:Source,index:Int) {
    val vm=Model.current
    if(vm.client.demo || s.family!="Подписки")return
    var editing by remember(s.id){mutableStateOf(false)}
    Btn(if(s.filters.isEmpty())"Фильтры" else "Фильтры · "+s.filters.size,
        R.drawable.i_listfilter,Modifier.fillMaxWidth()){editing=true}
    if(!editing)return
    var rules by remember(s.id){mutableStateOf(s.filters)}
    val filtered=s.copy(filters=rules.map { it.copy(value=it.value.trim()) })
    val blocksActive=p.connected && s.servers.any { it.id==p.activeNodeId && !filtered.accepts(it) }
    val valid=rules.none { it.value.isBlank() } && !blocksActive && vm.request==null
    HubbleDialog(onDismissRequest={editing=false},title={T("Фильтры серверов",20)},text={
        Column(Modifier.verticalScroll(rememberScrollState())) {
            T(p.name+" · "+s.name,15,Secondary)
            V(6);T("Применяются все условия. Ручные отключения сохраняются.",13,Muted)
            rules.forEachIndexed { i,r->
                fun update(value:ServerFilter){rules=rules.toMutableList().apply { set(i,value) }}
                var expanded by remember { mutableStateOf(false) }
                V(12);Line();V(8)
                Row(verticalAlignment=Alignment.CenterVertically) {
                    Box(Modifier.weight(1f)) {
                        Btn(if(r.field=="name")"Название" else r.field,R.drawable.i_chevronright,Modifier.fillMaxWidth()){expanded=true}
                        HubbleMenu(expanded=expanded,onDismissRequest={expanded=false}) {
                            ServerFilter.fields.forEach { key->
                                MenuChoice(if(key=="name")"Название" else key,key==r.field,onClick={
                                    expanded=false
                                    if(key!=r.field)update(r.copy(field=key,value=""))
                                })
                            }
                        }
                    }
                    Tool(R.drawable.i_trash,"Удалить условие",Muted){rules=rules.filterIndexed { j,_->j!=i }}
                }
                Row(verticalAlignment=Alignment.CenterVertically,modifier=Modifier.heightIn(min=46.dp)) {
                    T(if(r.exclude)"Исключить" else "Оставить",14,mod=Modifier.weight(1f))
                    Toggle(r.exclude,"Исключить совпадения"){update(r.copy(exclude=!r.exclude))}
                }
                Field(r.value,if(r.field=="name")"Часть названия" else "Точное значение",Modifier.fillMaxWidth()){
                    update(r.copy(value=it.take(120)))
                }
                val examples=s.servers.mapNotNull { it.parameters[r.field] }.distinct().take(6)
                if(examples.isNotEmpty()){V(6);T(examples.joinToString(" · "),13,Muted)}
            }
            V(12)
            if(rules.size<16)Btn("Добавить условие",R.drawable.i_plus,Modifier.fillMaxWidth()){
                rules=rules+ServerFilter("name","")
            }
            V(12);T(filtered.count,14,Accent)
            if(blocksActive) T("Фильтр исключает текущий сервер. Сначала отключи профиль.",13,Bad)
        }
    },confirmButton={Btn("Применить",primary=true,enabled=valid){
        vm.persist(vm.data.copy(profiles=vm.data.profiles.map { profile->
            if(profile.id!=p.id)profile else profile.copy(sources=profile.sources.mapIndexed { i,source->
                if(i==index && source.id==s.id)source.copy(filters=filtered.filters) else source
            })
        })){editing=false}
    }},dismissButton={Btn("Отмена"){editing=false}})
}
