package dev.hvpn

import android.app.Application
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.selection.triStateToggleable
import androidx.compose.ui.state.ToggleableState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.text.Normalizer

private fun String.displayType()=when(this) {
    "source" -> "Источник"
    "openvpn" -> "OpenVPN"
    "ssh" -> "SSH"
    "subscription" -> "Подписки"
    "wireguard" -> "WireGuard"
    "bypass" -> "Напрямую"
    else -> "macOS"
}

@Composable internal fun TransferControls(vm:ScreenModel) {
    val backend=vm.client as Backend
    var source by remember { mutableStateOf<Uri?>(null) }
    var preview by remember { mutableStateOf<ImportPreview?>(null) }
    var exporting by remember { mutableStateOf<Snapshot?>(null) }
    var message by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope=rememberCoroutineScope()
    suspend fun openArchive(uri:Uri,password:String?) {
        val opened=backend.preview(uri,password)
        if(opened.data.items().isEmpty()) {
            opened.discard()
            throw Problem((opened.warnings+"В файле нет данных для Android.").joinToString(" "))
        }
        preview=opened
        source=null
    }
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        message=""
        if(uri!=null) scope.launch {
            busy=true
            try { openArchive(uri,null) }
            catch(_:PasswordRequired) { source=uri }
            catch(e:CancellationException) { throw e }
            catch(e:Problem) { vm.error=e.reason }
            catch(_:Exception) { vm.error="Не удалось прочитать файл. Проверь доступ и повтори попытку." }
            finally { busy=false }
        }
    }
    val writer=rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes=vm.pendingExport
        vm.pendingExport=null
        if(uri!=null) {
            if(bytes==null) vm.error="Экспорт прерван. Создай архив заново."
            else scope.launch {
                busy=true
                try {
                    Transfer.save(vm.getApplication<Application>(),uri,bytes)
                    message=if(bytes.plain) "Файл .hvpn сохранён без пароля." else "Зашифрованный файл .hvpn сохранён."
                } catch(e:CancellationException) { throw e }
                catch(_:Exception) { vm.error="Не удалось записать файл. Выбери другую папку." }
                finally { bytes.close();busy=false }
            }
        } else bytes?.close()
    }
    DisposableEffect(Unit) { onDispose { preview?.discard?.invoke() } }
    T("Импорт и экспорт",18,weight=550)
    val ready=!busy && vm.request==null
    NearbyControls(vm,ready && source==null && preview==null && exporting==null,
        onPreview={preview=it;message=""},onStatus={message=it})
    V(20);T("Файл .hvpn",16,weight=550)
    V(6);T("Файл можно сохранить с паролем или без него.",14,Secondary)
    V(12)
    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(12.dp)) {
        Btn(if(TV.current)"Из файла" else "Импорт",R.drawable.i_arrowdown,Modifier.weight(1f),id="import-archive",enabled=ready) {
            try { picker.launch(arrayOf("*/*")) } catch(_:android.content.ActivityNotFoundException) {
                vm.error="На устройстве нет приложения для выбора файлов."
            }
        }
        Btn(if(TV.current)"В файл" else "Экспорт",R.drawable.i_arrowup,Modifier.weight(1f),enabled=ready && vm.data.items().isNotEmpty()) {
            exporting=vm.data
            message=""
        }
    }
    if(busy) { V(10);LinearProgressIndicator(Modifier.fillMaxWidth()) }
    if(message.isNotEmpty()) { V(10);T(message,14,Accent) }
    source?.let { uri ->
        ArchiveDialog(null,null,dismiss={source=null}) { password,_,_ ->
            openArchive(uri,password)
        }
    }
    val opened=preview
    val contents=opened?.data ?: exporting
    if(contents!=null) {
        ArchiveDialog(contents,opened,dismiss={opened?.discard?.invoke();preview=null;exporting=null}) { password,ids,decisions ->
            if(opened==null) {
                vm.pendingExport=backend.export(contents.selected(ids),password)
                try { writer.launch("Hvpn.hvpn") }
                catch(_:android.content.ActivityNotFoundException) {
                    vm.pendingExport?.close()
                    vm.pendingExport=null
                    throw Problem("На устройстве нет приложения для сохранения файлов.")
                }
                exporting=null
            } else {
                if(vm.request!=null) throw Problem("Дождись завершения текущей операции.")
                val selection=contents.pickImport(ids,decisions)
                val selected=selection.data
                if(selected.databases && vm.data.running) throw Problem("Останови VPN или сними отметку с баз GeoIP и GeoSite.")
                preview=null
                vm.importCatalog({opened.commit(ids,decisions)}) {
                    message=listOfNotNull(if(opened.recovery)"Новый каталог создан. Прежние данные сохранены отдельно." else "Импорт завершён",
                        "Источники · ${selection.sources}".takeIf { selection.sources>0 },
                        "Профили · ${selected.vpn.size}".takeIf { selected.vpn.isNotEmpty() },
                        "Наборы правил · ${selection.rules}".takeIf { selection.rules>0 },
                        "Заменено · ${selection.replacements.size}".takeIf { selection.replacements.isNotEmpty() },
                        "Геонаборы · ${selected.geoNames.size}".takeIf { selected.geoNames.isNotEmpty() },
                        "Базы GeoIP и GeoSite".takeIf { selected.databases },
                        "Только для хранения · ${selected.stored.size}".takeIf { selected.stored.isNotEmpty() }
                    ).joinToString("\n")
                }
            }
        }
    }
    if(vm.data.stored.isNotEmpty()) {
        var removing by remember { mutableStateOf<Stored?>(null) }
        var activating by remember { mutableStateOf<Stored?>(null) }
        V(18);T("Только для хранения",15,weight=550)
        V(4);T("Проверь совместимость с этой версией Hvpn или экспортируй копию на Mac.",13,Muted)
        for(item in vm.data.stored) Row(verticalAlignment=Alignment.CenterVertically) {
            T(item.name+" · "+item.type.displayType(),14,mod=Modifier.weight(1f))
            if(item.type!="source") Link("В профили",null){activating=item}
            H(12)
            Link("Удалить",null){ removing=item }
        }
        activating?.let { item ->
            HubbleDialog(onDismissRequest={activating=null},title={T("Перенести «${item.name}» в профили?",18)},
                text={T("Проверим все конфигурации. После переноса профиль останется отключённым.",14)},
                confirmButton={Btn("Перенести",enabled=ready){
                    activating=null
                    vm.importCatalog({backend.activate(item)}){message="Профиль добавлен. Автоподключение выключено."}
                }},dismissButton={Btn("Отмена"){activating=null}})
        }
        removing?.let { item ->
            HubbleDialog(onDismissRequest={removing=null},title={T("Удалить «${item.name}»?",18)},
                text={T("Копия и её конфигурации будут удалены с устройства.",14)},
                confirmButton={Btn("Удалить",enabled=ready){removing=null;vm.persist(vm.data.copy(stored=vm.data.stored-item))}},
                dismissButton={Btn("Отмена"){removing=null}})
        }
    }
}

@Composable internal fun ArchiveDialog(
    data:Snapshot?, preview:ImportPreview?, dismiss:()->Unit, nearby:Boolean=false,
    proceed:suspend (String?,Set<String>,Decisions)->Unit
) {
    val recovery=preview?.recovery==true
    val opening=data==null
    val exporting=!opening && preview==null
    val all=remember(data) { data?.items().orEmpty() }
    val roots=remember(data) { preview?.data?.importRoots() ?: (all-data?.linkedSourceIds().orEmpty()) }
    var selected by remember(data) { mutableStateOf(if(nearby) emptySet() else roots) }
    var actions by remember(preview) { mutableStateOf(preview?.matches.orEmpty().mapValues { it.value.default }) }
    val picked=remember(selected,actions,preview) { preview?.data?.pickImport(selected,actions) }
    val targets=picked?.replacements.orEmpty().map { preview!!.matches.getValue(it).target }
    val duplicate=targets.toSet().size!=targets.size
    var confirming by remember { mutableStateOf(false) }
    var plain by remember { mutableStateOf(nearby) }
    var password by remember { mutableStateOf("") }
    var repeat by remember { mutableStateOf("") }
    var failure by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }
    val scope=rememberCoroutineScope()
    val title=when { recovery && confirming->"Создать новый каталог?";recovery->"Восстановление профилей";nearby->"Что передать";opening->"Открыть файл .hvpn";exporting->"Экспорт";else->"Состав архива" }
    val button=when { recovery->if(confirming)"Создать каталог" else "Продолжить";nearby->"Продолжить";opening->"Открыть";exporting->"Сохранить";confirming->"Заменить";else->"Импортировать" }
    HubbleDialog(onDismissRequest={if(confirming)confirming=false else if(!working)dismiss()},
        securePolicy=SecureFlagPolicy.SecureOn,
        title={T(title,19,weight=580)},
        text={
            Column {
                Column(Modifier.weight(1f,fill=false).verticalScroll(rememberScrollState())) {
                    if(confirming && recovery && picked!=null) {
                        T("Активными станут только выбранные данные. Прежний зашифрованный каталог останется на устройстве отдельно.",15)
                        V(10)
                        T("Профили · ${picked.data.vpn.size}     Источники · ${picked.sources}     Правила · ${picked.rules}",14,Secondary)
                        V(8)
                        T("Если сбой временный, отмени импорт и перезапусти приложение.",14,Secondary)
                    } else if(confirming && picked!=null && preview!=null) {
                        T("Заменить местные данные?",17,weight=550)
                        V(8);T("Замена затронет связанные профили. Отменить импорт после сохранения нельзя.",14,Secondary)
                        if(picked.data.vpn.any { it.id in picked.replacements }) {
                            V(8);T("В заменяемых профилях останутся только выбранные конфигурации.",14,Secondary)
                        }
                        for(id in picked.replacements) {
                            val match=preview.matches.getValue(id)
                            V(8);T(match.name+if(match.users>0)" · профилей ${match.users}" else "",14)
                        }
                    } else if(data!=null) {
                        if(preview!=null) {
                            if(recovery) T("Местный каталог не открылся. Выбери данные для нового каталога. Прежние профили не будут удалены.",14,Accent)
                            else T("Связанные данные выберутся автоматически. Если пропустить совпадение, профиль будет использовать местный вариант.",14,Secondary)
                            if(preview.matches.isNotEmpty()){V(6);T("Совпадения · ${preview.matches.size}",14,Accent)}
                            if(!recovery){V(6);T("При активном VPN изменения применятся сразу.",13,Muted)}
                            for(warning in preview.warnings) { V(6);T(warning,13,Muted) }
                        }
                        Checklist(data,roots,selected,preview,picked,actions,{id,choice->actions=actions+(id to choice)}){selected=it}
                        V(10)
                    }
                    if(nearby) {
                        T("Связанные источники и правила передаются вместе с профилем. Проверь выбор перед отправкой.",14,Secondary)
                    } else if(preview==null) {
                        if(exporting && data.selected(selected).vpn.any { it.route==null && it.sources.any { source->source.servers.any { node->node.protocol in listOf("VLESS","Trojan","VMess","Shadowsocks") } } }) {
                            T("Для профилей Xray без набора правил задай маршруты на Mac перед подключением.",13,Accent)
                            V(10)
                        }
                        if(exporting) {
                            Row(Modifier.fillMaxWidth().heightIn(min=48.dp)
                                .toggleable(plain,enabled=!working,role=Role.Checkbox) { plain=it;failure="" },
                                verticalAlignment=Alignment.CenterVertically) {
                                Checkbox(plain,onCheckedChange=null)
                                H(12);T("Без пароля",14)
                            }
                        }
                        if(plain) {
                            T("Все, у кого есть файл, смогут прочитать ключи, сертификаты и ссылки на подписки.",14,MaterialTheme.colorScheme.error)
                        } else {
                            T(if(exporting) "Задай любой пароль. Он понадобится для открытия файла."
                                else "Введи пароль, заданный при экспорте.",14,Secondary)
                            V(10)
                            SecretField("Пароль",password){password=it;failure=""}
                            if(exporting) { V(8);SecretField("Повтори пароль",repeat){repeat=it;failure=""} }
                        }
                    }
                }
                if(duplicate){V(8);T("Для одной записи можно выбрать только одну замену.",14,MaterialTheme.colorScheme.error)}
                if(picked?.empty==true && selected.isNotEmpty()){V(8);T("Все выбранные записи пропускаются.",14,Muted)}
                if(failure.isNotEmpty()){ V(10);T(failure,14,MaterialTheme.colorScheme.error) }
                if(working){ V(12);LinearProgressIndicator(Modifier.fillMaxWidth()) }
            }
        },
        confirmButton={Btn(button,primary=true,enabled=!working && !duplicate && picked?.empty!=true && (opening || selected.isNotEmpty()) &&
            (preview!=null || plain || password.isNotEmpty())) {
            val normalized=if(plain) null else Normalizer.normalize(password,Normalizer.Form.NFC)
            failure=when {
                exporting && !plain && normalized!=Normalizer.normalize(repeat,Normalizer.Form.NFC) -> "Пароли не совпадают."
                else -> ""
            }
            if(failure.isEmpty() && (recovery || targets.isNotEmpty()) && !confirming)confirming=true
            else if(failure.isEmpty()) {
                working=true
                scope.launch {
                    try { proceed(normalized,selected,actions);password="";repeat="" }
                    catch(e:CancellationException){throw e}
                    catch(e:Problem){failure=e.reason}
                    catch(_:Exception){failure="Не удалось обработать файл. Проверь доступ и повтори попытку."}
                    finally { working=false }
                }
            }
        }},dismissButton={Btn(if(confirming)"Назад" else "Отмена",enabled=!working){if(confirming)confirming=false else dismiss()}})
}

@Composable private fun SecretField(name:String,value:String,update:(String)->Unit) {
    HubbleField(value=value,onValueChange=update,
        label={T(name,14,Secondary)},modifier=Modifier.fillMaxWidth(),singleLine=true,
        keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password,autoCorrectEnabled=false),
        visualTransformation=PasswordVisualTransformation())
}

@Composable private fun Resolution(match:ImportMatch?,action:ImportAction?,linked:Boolean=false,choose:(ImportAction)->Unit) {
    if(match==null || action==null)return
    var show by remember { mutableStateOf(false) }
    Column(Modifier.padding(start=32.dp,bottom=8.dp)) {
        val note=if(linked && action==ImportAction.SKIP)"Используется местный вариант" else "Уже есть"
        T("$note «${match.name}»"+if(match.users>0)" · профилей ${match.users}" else "",13,Secondary)
        Box {
            TextButton(onClick={show=true}) {
                T(action.title,14,Accent,550)
                H(6);I(R.drawable.i_chevrondown,Accent,16)
            }
            HubbleMenu(expanded=show,onDismissRequest={show=false}) {
                ImportAction.entries.forEach { option ->
                    MenuChoice(option.title,option==action,onClick={show=false;choose(option)})
                }
            }
        }
    }
}

@Composable private fun Checklist(data:Snapshot,roots:Set<String>,selected:Set<String>,preview:ImportPreview?,
        picked:ImportSelection?,actions:Decisions,decide:(String,ImportAction)->Unit,update:(Set<String>)->Unit) {
    val chosen=picked?.data ?: data.selected(selected)
    val matches=preview?.matches.orEmpty()
    val required=chosen.profiles.flatMap { listOfNotNull(it.route,it.privateRoute) }.toSet()
    val linked=chosen.linkedSourceIds()
    val bound=data.linkedSourceIds()
    val free=data.library.filterNot { it.id in bound }.map { it.id }.toSet()
    Choice("Выбрать всё",roots,selected,{update(if(it.containsAll(roots)) roots else emptySet())})
    if(preview!=null && selected.isNotEmpty() && !selected.containsAll(roots))
        Link("Снять выбор",null){update(emptySet())}
    if(free.isNotEmpty() && free!=roots) Link("Только без профиля",null){update(free)}
    if(data.library.isNotEmpty()) {
        V(10);T("Источники",15,Accent,550)
        if(linked.isNotEmpty()) {V(4);T("Источники выбранных конфигураций включены автоматически.",13,Muted)}
        for(s in data.library.sortedBy { it.id in bound }) {
            Choice(s.name+" · "+s.libraryType+if(s.id in free)" · без профиля" else "",setOf(s.id),selected,update,locked=s.id in linked)
            if(s.id in linked || s.id in selected)Resolution(matches[s.id],actions[s.id],s.id in linked){decide(s.id,it)}
        }
    }
    if(data.network!=null || data.databases || data.vpn.isNotEmpty() || "general" in roots) {
        V(10);T("Профили и настройки",15,Accent,550)
    }
    if(data.network!=null) Choice("Настройки сети",setOf(SETTINGS_ID),selected,update)
    if(data.databases) Choice("Базы GeoIP и GeoSite",setOf(DATABASES_ID),selected,update)
    for(p in data.vpn) {
        val ids=p.importIds()
        Choice(p.name,ids,selected,update)
        if(ids.any { it in selected })Resolution(matches[p.id],actions[p.id]){decide(p.id,it)}
        if(actions[p.id]!=ImportAction.SKIP || ids.none { it in selected }) Column(Modifier.padding(start=20.dp)) {
            for(s in p.archive) Choice("Резерв · "+s.name,setOf(s.id),selected,update,sub=true)
            for(s in p.sources) Choice(s.name,setOf(s.id),selected,update,sub=true)
        }
    }
    if(data.profiles.any { it.direct && it.hasDirectSettings })
        Choice("Общий · блокировки и проверки",setOf("general"),selected,update)
    if(data.sets.isNotEmpty()) {
        V(10);T("Маршрутизация",15,Accent,550)
        if(required.isNotEmpty()) {V(4);T("Связанные правила включены автоматически.",13,Muted)}
        for(r in data.sets) {
            Choice(r.name+" · "+r.count.rulesLabel(),setOf(r.id),selected,update,locked=r.id in required)
            if(r.id in required || r.id in selected)Resolution(matches[r.id],actions[r.id],r.id in required){decide(r.id,it)}
        }
    }
    if(data.geoNames.isNotEmpty()) {
        val used=chosen.sets.filterNot { actions[it.id]==ImportAction.SKIP }.geoCodes()
        V(10);T("Геонаборы",15,Accent,550)
        for((code,name) in data.geoNames) Choice("$name · $code",setOf(code),selected,update,locked=code in used)
    }
    if(data.stored.isNotEmpty()) {
        V(10);T("Только для хранения",15,Accent,550)
        V(4);T("Исходные конфигурации для возврата на Mac. Подключение на Android недоступно.",13,Muted)
        for(p in data.stored) {
            Choice(p.name+" · "+p.type.displayType(),setOf(p.id),selected,update)
            if(p.id in selected)Resolution(matches[p.id],actions[p.id]){decide(p.id,it)}
        }
    }
}

@Composable private fun Choice(label:String,ids:Set<String>,selected:Set<String>,update:(Set<String>)->Unit,
                               sub:Boolean=false,locked:Boolean=false) {
    val state=when {
        locked || selected.containsAll(ids) -> ToggleableState.On
        ids.any { it in selected } -> ToggleableState.Indeterminate
        else -> ToggleableState.Off
    }
    Row(Modifier.fillMaxWidth().heightIn(min=48.dp).triStateToggleable(state,!locked,Role.Checkbox) {
        update(if(state==ToggleableState.On) selected-ids else selected+ids)
    },verticalAlignment=Alignment.CenterVertically) {
        TriStateCheckbox(state,onClick=null,enabled=!locked)
        H(12);T(label,if(sub) 13 else 14,if(sub) Secondary else Ink,mod=Modifier.weight(1f))
    }
}
