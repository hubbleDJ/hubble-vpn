package dev.hvpn

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy

@Composable internal fun LibraryDirectory(mod:Modifier) {
    val vm=Model.current
    var creating by rememberSaveable { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    val entries=vm.data.library
    val current=entries.find { it.id==vm.here.libraryId } ?: entries.firstOrNull()
    val shown=entries.filter { it.name.contains(query.trim(),true) || it.host.contains(query.trim(),true) }
    Column(mod) {
        Heading("Источники"){
            Tool(R.drawable.i_plus,"Добавить источник",Accent,"add-feed"){ creating=true }
        }
        if(entries.isEmpty()){
            Hint("Сохрани подписку, ключ или файл. Подключить источник к профилю можно позже.")
            Btn("Добавить источник",R.drawable.i_plus,Modifier.fillMaxWidth(),true){creating=true}
        }else{
            V(8)
            Field(query,"Найти источник",Modifier.fillMaxWidth()){query=it}
            V(10)
            if(shown.isEmpty()) Hint("Нет совпадений")
            LazyColumn(Modifier.fillMaxWidth()){
                items(shown,key={it.id}) { source->
                    val selected=Split.current && source.id==current?.id
                    Hit(Modifier.fillMaxWidth().heightIn(min=70.dp),label=source.name,selected=selected,
                        onClick={vm.openFeed(source.id)}) {
                        H(9)
                        I(when(source.libraryType){
                            "Подписка"->R.drawable.i_link
                            "OpenVPN"->R.drawable.i_shield
                            "WireGuard"->R.drawable.i_waypoints
                            "SSH"->R.drawable.i_server
                            "Напрямую"->R.drawable.i_globe
                            "VLESS"->R.drawable.i_lockkeyhole
                            else->R.drawable.i_layers
                        },if(selected) Accent else Ink,19)
                        H(11)
                        Column(Modifier.weight(1f).padding(vertical=10.dp)){
                            T(source.name,15,Ink,530,lines=2)
                            V(4)
                            T(source.libraryType+(if(source.refreshable || source.servers.size>1)" · "+source.servers.size else ""),13,Secondary)
                        }
                        H(6)
                        I(R.drawable.i_chevronright,Muted,14)
                        H(7)
                    }
                    Line()
                }
            }
        }
    }
    if(creating)AddLibrarySource { creating=false;query="" }
}

@Composable internal fun FeedScreen() {
    val vm=Model.current
    val entries=vm.data.library
    val source=entries.find { it.id==vm.here.libraryId } ?: entries.firstOrNull()
    if(source==null){
        Column {
            Heading("Серверы",back=!Split.current)
            Hint("Здесь появятся серверы выбранного источника.")
        }
        return
    }
    key(source.id) {
        val users=vm.data.sourceUsers(source.id)
        var creating by remember { mutableStateOf(false) }
        if(creating) NewProfileFromSource(source){creating=false}
        var editing by remember { mutableStateOf(false) }
        var replace by remember { mutableStateOf(false) }
        var manual by remember { mutableStateOf(false) }
        var deleting by remember { mutableStateOf(false) }
        var query by remember { mutableStateOf("") }
        val servers=source.servers.filter { it.name.contains(query.trim(),true) || it.protocol.contains(query.trim(),true) }
        Column(Modifier.fillMaxSize()) {
            Heading(source.name,back=!Split.current) {
                Tool(R.drawable.i_pencil,"Изменить источник",Secondary,"edit-feed"){editing=true}
                Tool(R.drawable.i_trash,"Удалить источник",Bad){deleting=true}
            }
            LazyColumn(Modifier.weight(1f)) {
                item {
                    T(source.host.ifBlank {source.libraryType},14,Secondary)
                    if(source.family=="SSH" || source.family=="WireGuard")PublicKey(source)
                    if(source.servers.isNotEmpty())Btn("Создать профиль",R.drawable.i_layers,Modifier.fillMaxWidth(),enabled=vm.request==null){creating=true}
                    if(!source.refreshable && source.family!="Напрямую") {
                        val inUse=users.any { it.connected || it.failed || it.retrying }
                        Btn("Заменить конфигурацию",R.drawable.i_refreshcw,Modifier.fillMaxWidth(),enabled=!inUse && vm.request==null){replace=true}
                        if(inUse) T("Для замены отключи связанные профили.",13,Muted)
                    }
                    V(12)
                    Row(verticalAlignment=Alignment.CenterVertically){
                        I(R.drawable.i_layers,Muted,16);H(9)
                        T(if(users.isEmpty())"Нет привязанных профилей" else users.joinToString { it.name },14,Muted)
                    }
                    V(16);Line()
                    if(source.refreshable || source.family=="Подписки" && source.servers.size>1){
                        V(16)
                        Row(horizontalArrangement=Arrangement.spacedBy(8.dp)){
                            if(source.refreshable)Btn("Обновить",R.drawable.i_refreshcw,Modifier.weight(1f)){vm.refreshSource(source.id)}
                            if(source.family=="Подписки" && (source.refreshable || source.servers.size>1))Btn("Пинг всех",R.drawable.i_activity,Modifier.weight(1f),true,
                                enabled=source.servers.isNotEmpty()){vm.pingSource(source.id)}
                        }
                    }
                    if(source.family=="Подписки") Caption("Серверы",source.servers.size.toString())
                    else {
                        V(16)
                        T(when(source.family) {
                            "OpenVPN" -> if(source.servers.any { it.needsAuth }) "При подключении понадобятся данные для входа."
                                else "Файлы OpenVPN сохранены на устройстве."
                            "Напрямую" -> "Для прямого подключения выбери профиль с правилами маршрутизации."
                            "SSH" -> "Добавь публичный ключ клиента в authorized_keys на сервере."
                            else -> "Публичный ключ клиента нужен для настройки пира на сервере."
                        },14,Secondary)
                    }
                }
                if(source.family=="Подписки" && (source.refreshable || source.servers.size>1)){
                    item {
                        Field(query,"Найти сервер",Modifier.fillMaxWidth()){query=it}
                        V(8)
                        if(servers.isEmpty()) Hint(if(query.isBlank())"Обнови подписку для загрузки серверов." else "Нет совпадений")
                    }
                }
                if(source.family=="Подписки")items(servers) { node->
                    Row(Modifier.fillMaxWidth().heightIn(min=66.dp),verticalAlignment=Alignment.CenterVertically){
                        Column(Modifier.weight(1f).padding(vertical=10.dp)){
                            T(node.name,15,Ink,510)
                            if(node.name!=node.protocol){V(4);T(node.protocol,13,Muted)}
                        }
                        if(source.family=="Подписки"){
                            H()
                            T(node.error ?: node.latency.ms(),13,if(node.error!=null)Bad else Secondary)
                            Tool(R.drawable.i_activity,"Пинг сервера "+node.name,Accent){vm.pingSource(source.id,node.id)}
                        }
                    }
                    Line()
                }
            }
        }
        if(replace) {
            val close={replace=false;manual=false}
            val kind=when(source.family) {
                "SSH"->"ssh"
                "WireGuard"->"wireguard"
                "OpenVPN"->"openvpn"
                else->"static"
            }
            if(manual || kind=="ssh") CustomDialog(vm,close,kind,{if(manual)manual=false else close()},source)
            else LocalSourceForm(kind,close,{manual=true},close,source)
        }
        if(editing){
            if(source.refreshable) SubscriptionEditor(source){editing=false}
            else NameDialog("Название источника",source.name,{editing=false}){name->
                vm.persist(vm.data.copy(library=entries.map { if(it.id==source.id) it.copy(name=name) else it })){editing=false}
            }
        }
        if(deleting)DeleteCatalogDialog(CatalogRemoval(source.id,source.name,true,users.map { it.id }),{deleting=false}) {
            deleting=false
            vm.section(Page.LIBRARY)
        }
    }
}

internal val Source.libraryType:String get()=when {
    refreshable -> "Подписка"
    family!="Подписки" -> family
    else -> servers.map { it.protocol }.distinct().singleOrNull() ?: "Xray"
}

private val kinds=listOf(
    Triple("url","HTTPS-подписка",R.drawable.i_link),
    Triple("vless","VLESS-ключи",R.drawable.i_lockkeyhole),
    Triple("hysteria2","Hysteria2",R.drawable.i_server),
    Triple("openvpn","OpenVPN",R.drawable.i_shield),
    Triple("wireguard","WireGuard",R.drawable.i_waypoints),
    Triple("static","Серверы · ключи, JSON, YAML",R.drawable.i_layers),
    Triple("ssh","SSH-туннель",R.drawable.i_server),
    Triple("bypass","Прямой маршрут",R.drawable.i_globe)
)

@Composable private fun AddLibrarySource(dismiss:()->Unit) {
    val vm=Model.current
    var kind by rememberSaveable { mutableStateOf("") }
    val back:()->Unit={ if(vm.request==null) kind="" }
    when(kind) {
        ""->HubbleDialog(onDismissRequest=dismiss,title={T("Добавить источник",19)},text={
            Column(Modifier.verticalScroll(rememberScrollState())) {
                for((id,title,icon) in kinds) {
                    Hit(Modifier.fillMaxWidth().heightIn(min=50.dp),label=title,onClick={kind=id}) {
                        I(icon,Accent,18);H(12);Box(Modifier.weight(1f)){T(title,15,Ink,510)}
                        I(R.drawable.i_chevronright,Muted,14)
                    }
                    Line()
                }
            }
        },confirmButton={Btn("Отмена",click=dismiss)})
        "url"->SubscriptionEditor(null,dismiss)
        "ssh","bypass","manual"->CustomDialog(vm,dismiss,if(kind=="manual")"wireguard" else kind,back)
        else->LocalSourceForm(kind,back,{kind="manual"},dismiss)
    }
}

@Composable private fun LocalSourceForm(kind:String,back:()->Unit,manual:()->Unit,dismiss:()->Unit,replacing:Source?=null) {
    val vm=Model.current
    val ready=vm.request==null
    var name by rememberSaveable { mutableStateOf(replacing?.name.orEmpty()) }
    var raw by remember { mutableStateOf("") }
    val links=kind=="vless" || kind=="hysteria2"
    var skipInvalid by remember { mutableStateOf(false) }
    var file by remember { mutableStateOf<android.net.Uri?>(null) }
    var review by remember(raw,file) { mutableStateOf<SourcePreview?>(null) }
    var attachments by remember { mutableStateOf(emptyList<android.net.Uri>()) }
    val bundlePicker=rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { choices->
        if(choices.isNotEmpty()) {
            file=choices.first()
            attachments=if(choices.size==1)emptyList() else choices
        }
    }
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri->
        if(uri!=null){file=uri;raw=""}
    }
    HubbleDialog(onDismissRequest=back,securePolicy=SecureFlagPolicy.SecureOn,
        title={T(kinds.first { it.first==kind }.second,19)},text={
            Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(12.dp)){
                HubbleField(name,{name=it.take(80)},singleLine=true,modifier=Modifier.fillMaxWidth(),
                    label={T("Название",13,Secondary)})
                if(replacing!=null) T("Изменения затронут все связанные профили. Фильтры и подписи сохранятся.",14,Secondary)
                if(links || kind=="static" || kind=="wireguard"){
                    HubbleField(raw,{raw=it;file=null;skipInvalid=false},minLines=if(links)3 else 1,maxLines=5,
                        modifier=Modifier.fillMaxWidth().semantics { password() },keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password),
                        visualTransformation=if(links)MaskedLinks else PasswordVisualTransformation(),
                        label={T(when(kind) {
                            "wireguard"->"Файл .conf или ссылка vpn://"
                            "vless"->"vless://…"
                            "hysteria2"->"hy2://… или hysteria2://…"
                            else->"Ссылки, JSON или YAML"
                        },13,Secondary)})
                    if(links)ServerKeySummary(raw,skipInvalid){skipInvalid=it}
                    if((kind=="static" || kind=="wireguard") && ready) SourceQR(false){ raw=it; file=null; review=null }
                }
                if(!links){
                    T(when(kind){
                        "openvpn"->"Выбери .ovpn вместе с сертификатами и ключами или ZIP с полным комплектом."
                        "wireguard"->"WireGuard или AmneziaWG · один Peer, IPv4/IPv6, DNS и AllowedIPs."
                        else->"По одной ссылке на строку, включая TUIC v5, AnyTLS, SOCKS5 и HTTP(S) с портом. Здесь HTTPS означает прокси. Для подписки выбери «Подписка». Для Cisco укажи anyconnect:// и адрес шлюза отдельно. Нужен ручной вход."
                    }+" До 2 МБ.",13,Secondary)
                    Btn(if(file==null)"Выбрать файл" else if(attachments.isNotEmpty()) "Файлов · ${attachments.size}" else "Файл выбран · заменить",R.drawable.i_plus,Modifier.fillMaxWidth(),enabled=ready){
                        if(kind=="openvpn")bundlePicker.launch(arrayOf("*/*")) else picker.launch(arrayOf("*/*"))
                    }
                }
                review?.let { T(it.summary,14,Secondary) }
                if(kind=="wireguard")Btn("Настроить вручную",R.drawable.i_server,Modifier.fillMaxWidth(),enabled=ready,click=manual)
            }
        },confirmButton={Btn(if(!ready)"Сохранение…" else if(kind=="static" && !vm.client.demo && review==null)"Проверить" else if(review!=null)"Добавить совместимые" else if(replacing!=null)"Заменить" else "Добавить",primary=true,
            enabled=ready && name.isNotBlank() && (raw.isNotBlank() || file!=null)){
            val uri=file
            val text=raw
            val title=name
            val skip=skipInvalid
            val confirmed=review
            if(kind=="static" && !vm.client.demo && confirmed==null){
                var result:SourcePreview?=null
                vm.importCatalog({vm.client.preview(text,uri,false,replacing?.id){result=it}}) { if(raw==text && file==uri)review=result }
            }else if(confirmed!=null) {
                if(replacing==null)vm.createLibrarySource(dismiss){confirmed.save(title)}
                else vm.importCatalog({confirmed.save(title)},dismiss)
            }else if(replacing!=null)vm.importCatalog({vm.client.add(null,text,uri,title,kind,replacing.id,attachments)},dismiss)
            else vm.createLibrarySource(dismiss){vm.client.add(null,text,uri,title,kind,files=attachments,skipInvalid=skip)}
        }},dismissButton={Btn("Назад",enabled=ready,click=back)})
}

@Composable private fun SubscriptionEditor(source:Source?,dismiss:()->Unit) {
    val vm=Model.current
    var name by remember { mutableStateOf(source?.name.orEmpty()) }
    var url by remember { mutableStateOf("") }
    var review by remember(url) { mutableStateOf<SourcePreview?>(null) }
    HubbleDialog(onDismissRequest=dismiss,securePolicy=SecureFlagPolicy.SecureOn,
        title={T(if(source==null)"Добавить подписку" else "Изменить подписку",19)},
        text={
            Column(Modifier.verticalScroll(rememberScrollState())) {
                HubbleField(name,{name=it.take(80)},singleLine=true,modifier=Modifier.fillMaxWidth(),
                    label={T("Название",13,Secondary)})
                V(12)
                HubbleField(url,{url=it},singleLine=true,modifier=Modifier.fillMaxWidth(),
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password),
                    visualTransformation=PasswordVisualTransformation(),
                    label={T(if(source==null)"HTTPS-ссылка" else "Новая HTTPS-ссылка",13,Secondary)})
                V(12)
                if(vm.request==null) SourceQR(true){ url=it;review=null }
                T(review?.summary ?: if(source==null)"Проверь список серверов перед добавлением."
                    else "Оставь ссылку пустой, чтобы сохранить текущую. Новая ссылка обновит серверы во всех связанных профилях.",13,Secondary)
            }
        },
        confirmButton={Btn(if(review!=null)"Добавить совместимые" else if(url.isNotBlank())"Проверить" else "Сохранить",primary=true,
            enabled=vm.request==null && name.isNotBlank() && (source!=null || url.isNotBlank())){
            val link=url
            val confirmed=review
            val title=name
            if(link.isBlank() || vm.client.demo)vm.saveSubscription(source?.id,title,link,dismiss)
            else if(confirmed==null){
                var result:SourcePreview?=null
                vm.importCatalog({vm.client.preview(link,null,true,source?.id){result=it}}){if(url==link)review=result}
            }else if(source==null)vm.createLibrarySource(dismiss){confirmed.save(title)}
            else vm.importCatalog({confirmed.save(title)},dismiss)
        }},dismissButton={Btn("Отмена",click=dismiss)})
}

@Composable private fun NewProfileFromSource(source:Source,dismiss:()->Unit) {
    val vm=Model.current
    val data=vm.data
    val bypass=source.family=="Напрямую"
    val routes=data.sets.filter { route->data.profiles.none { it.privateRoute==route.id } }
    var selected by rememberSaveable(source.id){ mutableStateOf(listOf(source.id)) }
    val initial=if(data.profiles.any { it.name.equals(source.name,true) })
        copyName(source.name,data.profiles.map {it.name}) else source.name
    var name by rememberSaveable(source.id){mutableStateOf(initial)}
    var route by rememberSaveable(source.id){mutableStateOf<String?>(null)}
    val chosen=data.library.filter { it.id in selected && it.family==source.family && it.servers.isNotEmpty() }
    val title=name.trim()
    val duplicate=data.profiles.any { it.name.equals(title,true) }
    val ready=vm.request==null && title.isNotBlank() && !duplicate && chosen.isNotEmpty() &&
        (!bypass || route!=null) && (route==null || routes.any { it.id==route })
    HubbleDialog(onDismissRequest=dismiss,title={T("Новый профиль",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(10.dp)){
            Field(name,"Название профиля",icon=R.drawable.i_pencil){if(it.length<=80 && it.none { ch->ch.isISOControl() })name=it}
            if(duplicate)T("Такой профиль уже есть",13,Bad)
            val options=listOf(if(bypass)"Выбери набор" else "По умолчанию")+routes.map {it.name}
            Picker("Правила",routes.find { it.id==route }?.name ?: options.first(),options){route=routes.getOrNull(it-1)?.id}
            if(bypass && routes.isEmpty())T("Сначала создай набор в разделе «Правила».",13,Muted)
            if(!bypass && route==null)T("Перед подключением проверь, какие адреса пойдут через профиль.",13,Muted)
            T("Источники · ${chosen.size}",14,Secondary)
            val multi=source.family in listOf("Подписки","OpenVPN")
            for(s in data.library.filter { it.id==source.id || multi && it.family==source.family && it.servers.isNotEmpty() }) {
                val on=s.id in selected
                Hit(Modifier.fillMaxWidth().heightIn(min=48.dp),label=s.name,selected=on,enabled=multi,
                    onClick={selected=if(on)selected-s.id else selected+s.id}) {
                    H(10);T(s.name,14,mod=Modifier.weight(1f));if(on)I(R.drawable.i_check,Accent,18);H(10)
                }
            }
        }
    },confirmButton={Btn("Создать",primary=true,enabled=ready){
        val id=java.util.UUID.randomUUID().toString()
        val p=Profile(id,title,R.drawable.i_shield,route=route).link(chosen)
        val order=if(bypass)listOf(p)+data.profiles else data.vpn+p+data.profiles.last()
        vm.persist(data.copy(profiles=order)){dismiss();vm.selectProfile(id)}
    }},dismissButton={Btn("Отмена",click=dismiss)})
}
