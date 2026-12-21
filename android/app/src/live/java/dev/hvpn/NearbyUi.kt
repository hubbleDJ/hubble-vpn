package dev.hvpn

import android.app.Application
import android.content.pm.PackageManager
import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.*

private fun qrImage(text:String):Bitmap {
    val matrix=QRCodeWriter().encode(text,BarcodeFormat.QR_CODE,512,512)
    val pixels=IntArray(matrix.width*matrix.height) { if(matrix[it%matrix.width,it/matrix.width]) 0xff000000.toInt() else -1 }
    return Bitmap.createBitmap(pixels,matrix.width,matrix.height,Bitmap.Config.ARGB_8888)
}

private enum class Sheet { SEND, DEVICES, SELECT, TRANSFER }

@Composable internal fun NearbyControls(vm:ScreenModel,enabled:Boolean,onPreview:(ImportPreview)->Unit,onStatus:(String)->Unit) {
    val app=vm.getApplication<Application>()
    val nearby=remember(app) { Nearby(app) }
    var sheet by remember { mutableStateOf<Sheet?>(null) }
    var target by remember { mutableStateOf<Destination?>(null) }
    var catalog by remember { mutableStateOf<Snapshot?>(null) }
    var payload by remember { mutableStateOf<Snapshot?>(null) }
    fun close() { sheet=null;target=null;catalog=null;payload=null }
    fun choose(d:Destination){target=d;catalog=vm.data;sheet=Sheet.SELECT}
    V(14)
    T("Передача и синхронизация",16,weight=550)
    V(6);T("Подключи оба устройства к одной сети Wi-Fi или Ethernet. Данные передаются напрямую с шифрованием.",14,Secondary)
    V(12)
    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(12.dp)) {
        Btn(if(TV.current)"Импорт по QR" else "Принять",R.drawable.i_arrowdown,Modifier.weight(1f),primary=true,id="nearby-receive",enabled=enabled) {
            close();onStatus("");sheet=Sheet.TRANSFER
        }
        Btn("Отправить",R.drawable.i_arrowup,Modifier.weight(1f),id="nearby-send",enabled=enabled && vm.data.items().isNotEmpty()) {
            onStatus("");sheet=Sheet.SEND
        }
    }
    V(8);Link("Доверенные устройства",null) { sheet=Sheet.DEVICES }
    val scanner=rememberLauncherForActivityResult(ScanContract()) { result ->
        val text=result.contents ?: return@rememberLauncherForActivityResult
        if(text.startsWith("hvpn:lan:1/") && text.length<=256)choose(Destination(text))
        else {close();vm.error="Нужен QR-код из раздела «Принять» в Hvpn."}
    }
    when(sheet) {
        Sheet.SEND,Sheet.DEVICES -> DeviceList(nearby,(vm.client as Backend).autoSync,vm.data,sheet==Sheet.SEND,::close,::choose,
            canScan=!TV.current && app.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY),
            scan={scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setOrientationLocked(false).setBeepEnabled(false).setBarcodeImageEnabled(false)
                .setPrompt("Наведи камеру на QR-код Hvpn"))})
        Sheet.SELECT -> ArchiveDialog(catalog!!,null,dismiss={close()},nearby=true) { _,ids,_ ->
            payload=catalog!!.selected(ids)
            sheet=Sheet.TRANSFER
        }
        Sheet.TRANSFER -> ExchangeDialog(nearby,vm.client as Backend,target,payload,::close) { preview,failed ->
            close()
            if(preview!=null)onPreview(preview)
            else onStatus("Данные переданы. Заверши импорт на втором устройстве.")
            if(failed)vm.error="Данные переданы, но запомнить устройство не удалось."
        }
        null -> Unit
    }
}

@Composable private fun DeviceList(nearby:Nearby,sync:CatalogSync,data:Snapshot,sending:Boolean,dismiss:()->Unit,
    choose:(Destination)->Unit,canScan:Boolean,scan:()->Unit) {
    var address by remember {mutableStateOf("")}
    var list by remember {mutableStateOf<List<Destination>?>(null)}
    var error by remember {mutableStateOf("")}
    val scope=rememberCoroutineScope()
    val status by sync.statuses.collectAsState()
    LaunchedEffect(status){
        try {list=nearby.devices()}
        catch(e:CancellationException){throw e}
        catch(_:Exception){error="Не удалось прочитать список устройств."}
    }
    var editing by remember { mutableStateOf<Destination?>(null) }
    editing?.let { device ->
        SyncDialog(sync,device,data){ editing=null }
        return
    }
    HubbleDialog(onDismissRequest=dismiss,title={T(if(sending)"Кому отправить" else "Доверенные устройства")},
        text={Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
            if(sending) {
                if(canScan){ Btn("Сканировать QR-код",mod=Modifier.fillMaxWidth(),primary=true,click=scan);V(14) }
                T("Адрес указан под QR-кодом. Для порта 47852 достаточно ввести IP.",14,Secondary)
                V(8)
                HubbleField(address,{address=it.filter { c-> c in "0123456789.:" }.take(21) },Modifier.fillMaxWidth(),
                    singleLine=true,label={T("IP или IP:порт",14,Secondary)})
                V(16)
                if(!list.isNullOrEmpty()) T("Доверенные устройства",15,Accent,550)
            } else {
                T("Выбери данные на отправителе и включи автоприём на втором устройстве. При смене IP Hvpn найдёт его в локальной сети.",14,Secondary)
                if(list?.isEmpty()==true){V(12);T("Пока нет сохранённых устройств.",14)}
            }
            list.orEmpty().forEach { d ->
                V(10)
                T(d.name,15,weight=550)
                T(d.address+" · "+d.pin.take(10),13,Secondary,mono=true)
                if(sending) Link("Выбрать",null){choose(d)}
                else {
                    V(4)
                    T(syncModes.getValue(sync.plan(d.pin).mode),14,Accent)
                    status[d.pin]?.let { T(it,13,Secondary) }
                    Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween) {
                        Link("Настроить",null){editing=d}
                        Link("Забыть",R.drawable.i_trash) {
                            scope.launch {
                                try {
                                    sync.save(d.pin,SyncPlan(),forget=true)
                                    nearby.forget(d)
                                    list=nearby.devices()
                                }
                                catch(e:CancellationException){throw e}
                                catch(_:Exception){error="Не удалось удалить устройство."}
                            }
                        }
                    }
                }
            }
            if(error.isNotEmpty()){V(10);T(error,14)}
        }},
        confirmButton={if(sending) Btn("Далее",enabled=address.isNotBlank()){choose(Destination(address))}
            else Btn("Готово",click=dismiss)},
        dismissButton=if(sending) ({Btn("Отмена",click=dismiss)}) else null)
}

@Composable private fun ExchangeDialog(nearby:Nearby,backend:Backend,target:Destination?,payload:Snapshot?,
    dismiss:()->Unit,finish:(ImportPreview?,Boolean)->Unit) {
    var invitation by remember {mutableStateOf<Invitation?>(null)}
    var peer by remember {mutableStateOf<Pairing?>(null)}
    var status by remember {mutableStateOf(if(target==null)"Открываем приём…" else "Подключаемся…")}
    var failed by remember {mutableStateOf(false)}
    var save by remember {mutableStateOf(false)}
    var changed by remember {mutableStateOf<String?>(null)}
    var awaitingPairing by remember {mutableStateOf(false)}
    val rebind=remember { CompletableDeferred<Unit>() }
    val decision=remember {CompletableDeferred<Boolean?>()}
    val owner=LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val observer=LifecycleEventObserver { _,event-> if(event==Lifecycle.Event.ON_STOP)dismiss() }
        owner.lifecycle.addObserver(observer)
        onDispose {owner.lifecycle.removeObserver(observer)}
    }
    LaunchedEffect(Unit) {
        try {
            nearby.exchange(backend,target,payload,ready={invitation=it},awaitPairing={awaitingPairing=true},
                offerRebind={ name ->
                    changed=name
                    val accepted=withTimeoutOrNull(115_000){rebind.await()}!=null
                    changed=null
                    accepted
                },approve={
                    invitation=null;peer=it
                    val choice=withTimeoutOrNull(115_000){decision.await()}
                    peer=null
                    choice
                },progress={status=it},finish=finish)
        } catch(e:CancellationException){throw e}
        catch(e:Exception) {
            peer=null;invitation=null;changed=null;failed=true
            status=(e as? Problem)?.reason ?: "Передача прервана. Проверь сеть и открой приём заново."
        }
    }
    val qr=invitation
    val device=changed
    val other=peer
    val tv=TV.current
    HubbleDialog(onDismissRequest=dismiss,securePolicy=SecureFlagPolicy.SecureOn,
        title={T(when {
            failed->"Передача не завершена"
            device!=null->"Ключ устройства изменился"
            other?.rebind==true->"Перепривязка"
            other!=null->"Подтверди устройство"
            target==null->"Приём данных"
            else->"Отправка данных"
        })},
        text={Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
            when {
                device!=null -> {
                    T(device,17,weight=550)
                    V(8);T("Так бывает после сброса приложения. По этому адресу может отвечать другое устройство. Данные ещё не отправлены.",14)
                    V(8);T("Проверь, что на нужном устройстве открыт приём. После сверки кода и передачи старая привязка будет заменена. Автосинхронизацию нужно будет настроить заново.",14,Secondary)
                }
                qr!=null -> {
                    if(awaitingPairing) {
                        T("Не удалось подтвердить привязку. Приём открыт. На отправителе нажми «Перепривязать» и сверь код.",14,Accent,550)
                        V(8)
                    }
                    val bitmap=remember(qr){qrImage(qr.qr).asImageBitmap()}
                    Image(bitmap,"QR-код для отправителя",Modifier.align(Alignment.CenterHorizontally)
                        .size(if(tv) 164.dp else 216.dp),filterQuality=FilterQuality.None)
                    V(10);T(qr.address,17,Accent,550,Modifier.align(Alignment.CenterHorizontally),mono=true)
                    if(!awaitingPairing) {
                        V(8);T("В Hvpn выбери «Отправить» и отсканируй QR-код или введи адрес. Приём открыт на 3 минуты.",14,Secondary)
                    }
                }
                other!=null -> {
                    T(other.name,17,weight=550)
                    V(6);T(when {
                        other.rebind -> "Сверь код на обоих экранах. При совпадении подтверди перепривязку и передачу. Устройство будет сохранено."
                        other.trusted -> "Доверенное устройство · "+other.pin.take(10)
                        else -> "Сверь код на обоих устройствах. Если коды разные, отмени передачу."
                    },14,Secondary)
                    V(12);T(other.code.chunked(3).joinToString(" "),28,Accent,550,mono=true)
                    if(!other.trusted && !other.rebind) Row(Modifier.fillMaxWidth().heightIn(min=48.dp)
                        .toggleable(save,role=Role.Checkbox){save=it},verticalAlignment=Alignment.CenterVertically) {
                        Checkbox(save,onCheckedChange=null);H(10);T("Запомнить устройство",14)
                    }
                    if(target==null)T("Перед импортом можно проверить состав.",13,Secondary)
                    else if(payload!=null) {
                        val names=payload.profiles.joinToString { it.name }
                        V(6);T("Записей к отправке · "+payload.items().size,14,Secondary)
                        if(names.isNotBlank())T("Профили · "+names,14,Secondary)
                    }
                }
                else -> {T(status,14);if(!failed){V(12);LinearProgressIndicator(Modifier.fillMaxWidth())}}
            }
        }},
        confirmButton={when {
            device!=null -> Btn("Перепривязать",primary=true){rebind.complete(Unit)}
            other?.rebind==true -> Btn("Коды совпадают",primary=true){decision.complete(true)}
            other!=null -> Btn(if(target==null)"Принять" else "Отправить",primary=true){decision.complete(save)}
            else -> Btn(if(failed)"Закрыть" else "Отмена",click=dismiss)
        }},
        dismissButton=if(device!=null || other!=null) ({Btn("Отмена"){decision.complete(null);dismiss()}}) else null)
}

@Composable private fun SyncDialog(sync:CatalogSync,device:Destination,data:Snapshot,dismiss:()->Unit) {
    val original=remember { sync.plan(device.pin) }
    var mode by remember { mutableStateOf(original.mode) }
    var ids by remember { mutableStateOf(original.ids) }
    var databases by remember { mutableStateOf(original.databases) }
    val rows=data.syncRows()
    val linked=rows.flatMap { it.needs }.toSet()
    val limited=mode=="only" || mode=="except"
    val conflict=sync.conflict(device.pin,mode)
    val missing=ids-rows.map { it.id }.toSet()
    val valid=!conflict && (!limited || ids.isNotEmpty() && missing.isEmpty())
    HubbleDialog(onDismissRequest=dismiss,title={T("Синхронизация · "+device.name)},text={
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
            for((key,name) in syncModes) {
                Row(Modifier.fillMaxWidth().toggleable(mode==key,role=Role.RadioButton) {
                    if(key!=mode) {
                        ids=if(key==original.mode)original.ids else emptySet()
                        mode=key
                    }
                },verticalAlignment=Alignment.CenterVertically) {
                    androidx.compose.material3.RadioButton(mode==key,onClick=null,modifier=Modifier.padding(10.dp))
                    T(name,15,if(mode==key)Accent else Ink)
                }
            }
            V(10)
            T(when {
                conflict -> "Отключи синхронизацию с другими устройствами, чтобы сменить направление."
                mode=="off" -> "Ручной обмен останется доступен."
                mode=="pull" -> "Новые записи добавятся, совпадающие будут заменены. Локальные правки могут быть перезаписаны. Удаления не переносятся."
                mode=="only" -> "Вместе с профилями передаются их источники, правила и ключи."
                else -> "Новые профили добавятся автоматически. Общие источники и правила передаются вместе с выбранными профилями. Ранее переданные записи останутся на получателе."
            },14,Secondary)
            if(limited) {
                V(16)
                T(if(mode=="except")"Что исключить" else "Что отправлять",16,Accent,550)
                if(missing.isNotEmpty()) {
                    T("Часть записей удалена. Проверь выбор.",14)
                    Link("Убрать отсутствующие",null){ids=ids-missing}
                }
                if(mode=="except" && data.stored.isNotEmpty()) {
                    T(if(data.stored.any { it.dependencies==null })
                        "Есть старые архивы без связей. Отправим только источники и правила выбранных профилей."
                        else "Сохранённые оригиналы и их отдельные источники исключены.",14,Secondary)
                }
                val visible=rows.filter { mode=="only" || it.id !in linked && !it.id.startsWith("x:") }
                for((group,items) in visible.groupBy { it.group }) {
                    V(10);T(group,14,Secondary,550)
                    for(item in items) {
                        SyncCheck(item.name,item.id in ids){ids=if(it)ids+item.id else ids-item.id}
                    }
                }
            }
            if(data.databases && mode !in listOf("pull","off")) {
                V(12)
                SyncCheck("Передавать базы GeoIP и GeoSite",databases){databases=it}
                if(databases)T("Для замены баз на получателе нужно остановить VPN.",14,Secondary)
            }
        }
    },confirmButton={
        Btn("Сохранить",primary=true,enabled=valid) {
            val protected=if(mode=="except")rows.dependencies(ids) else emptySet()
            sync.save(device.pin,SyncPlan(mode,if(limited)ids else emptySet(),protected,databases && data.databases))
            dismiss()
        }
    },dismissButton={ Btn("Отмена",click=dismiss) })
}

@Composable private fun SyncCheck(name:String,checked:Boolean,change:(Boolean)->Unit) {
    Row(Modifier.fillMaxWidth().toggleable(checked,role=Role.Checkbox,onValueChange=change),
        verticalAlignment=Alignment.CenterVertically) {
        Checkbox(checked,onCheckedChange=null,modifier=Modifier.padding(10.dp))
        T(name,15)
    }
}
