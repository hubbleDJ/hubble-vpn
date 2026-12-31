package dev.hvpn

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable internal fun ConditionsDialog(p:Profile, dismiss:()->Unit) {
    val vm=Model.current
    var filters by remember(p.id) { mutableStateOf(p.networkFilters) }
    val modes=listOf("Без условия","Применять","Не применять")
    HubbleDialog(onDismissRequest=dismiss,title={T("Условия подключения",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)) {
            T(p.name,16,Accent)
            T("Автоподключение действует во всех сетях или только в выбранных. Исключения имеют приоритет.",14,Secondary)
            if(p.needsAuth)T("Для подключения понадобится войти вручную. Отключение по условию работает автоматически.",14,Secondary)
            if(vm.data.knownNetworks.isEmpty())T("Добавь сеть в настройках в разделе «Знакомые сети».",14,Secondary)
            vm.data.knownNetworks.forEach { n->
                val active=filters.find { it.network==n }
                val mode=when(active?.exclude){null->0;false->1;true->2}
                NetworkChoice(n.name,modes[mode],modes) { selected->
                    filters=filters.filterNot { it.network==n }+
                        if(selected==0)emptyList() else listOf(NetworkFilter(n,selected==2))
                }
                T(n.summary(),13,Muted)
            }
            if(filters.isNotEmpty() && !p.autoConnect)T("При сохранении включится автоподключение.",14,Secondary)
        }
    },confirmButton={Btn("Сохранить",primary=true,enabled=vm.request==null){
        vm.updateProfile(p.copy(networkFilters=filters,autoConnect=filters.isNotEmpty() || p.autoConnect,
            networkPaused=filters==p.networkFilters && p.networkPaused))
        dismiss()
    }},dismissButton={Btn("Отмена"){dismiss()}})
}

@Composable internal fun KnownNetworksButton(vm:ScreenModel) {
    var open by remember { mutableStateOf(false) }
    Btn("Знакомые сети",R.drawable.i_waypoints,Modifier.fillMaxWidth()){open=true}
    if(!open)return
    var adding by remember { mutableStateOf(false) }
    if(adding) {
        AddNetworkDialog(vm){adding=false}
        return
    }
    HubbleDialog(onDismissRequest={open=false},title={T("Знакомые сети",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)) {
            T("Выбери признаки сети, затем задай условия подключения в настройках профиля.",14,Secondary)
            if(vm.data.knownNetworks.isEmpty())T("Пока нет знакомых сетей.",14,Muted)
            vm.data.knownNetworks.forEach { n->
                val users=vm.data.vpn.filter { p->p.networkFilters.any { it.network==n } }
                T(n.name,16,Accent)
                T(n.summary(),13,Secondary)
                if(users.isEmpty())Btn("Удалить",R.drawable.i_trash,enabled=vm.request==null){
                    vm.persist(vm.data.copy(knownNetworks=vm.data.knownNetworks-n))
                } else T("Для удаления сначала сними фильтр в профилях · "+users.joinToString { it.name },13,Muted)
            }
        }
    },confirmButton={Btn("Добавить текущую",primary=true,enabled=vm.request==null){adding=true}},
        dismissButton={Btn("Закрыть"){open=false}})
}

@Composable private fun AddNetworkDialog(vm:ScreenModel,dismiss:()->Unit) {
    val scope=rememberCoroutineScope()
    var checking by remember { mutableStateOf(true) }
    var sample by remember { mutableStateOf<KnownNetwork?>(null) }
    var selected by remember { mutableStateOf(KnownNetwork()) }
    var name by remember { mutableStateOf("") }
    suspend fun refresh(){
        checking=true
        sample=vm.client.currentNetwork()
        sample?.let { n->
            if(name.isEmpty())name=n.ssid
            selected=n.copy(ssid="",mac="")
        }
        checking=false
    }
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()){
        scope.launch { refresh() }
    }
    LaunchedEffect(Unit){refresh()}
    val nets=vm.data.knownNetworks
    val error=when {
        checking -> "Определяем сеть…"
        sample==null -> "Подключись к Wi-Fi или Ethernet и повтори попытку."
        selected==KnownNetwork() -> "Выбери хотя бы один доступный признак."
        nets.any { it.pattern()==selected } -> "Сеть с такими признаками уже есть."
        nets.any { it.name==name.trim() } -> "Выбери другое название."
        else -> ""
    }
    HubbleDialog(onDismissRequest=dismiss,title={T("Добавить текущую сеть",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(10.dp)) {
            Field(name,"Название сети",Modifier.fillMaxWidth(),icon=R.drawable.i_waypoints){name=it.take(80)}
            T("Должны совпасть все отмеченные признаки. SSID и адреса могут повторяться в разных сетях.",14,Secondary)
            sample?.let { n->
                NetworkTrait("Название Wi-Fi (SSID)",n.ssid,selected.ssid){
                    selected=selected.copy(ssid=it)
                }
                if(n.ssid.isEmpty()) {
                    T("Для SSID нужны Wi-Fi и доступ к точной геолокации. В фоне SSID может быть недоступен.",13,Muted)
                    Btn("Запросить доступ к SSID",enabled=!checking){
                        permission.launch(arrayOf(Manifest.permission.ACCESS_COARSE_LOCATION,Manifest.permission.ACCESS_FINE_LOCATION))
                    }
                }
                NetworkTrait("MAC-адрес шлюза",n.mac,selected.mac){selected=selected.copy(mac=it)}
                NetworkTrait("IP шлюза и подсеть",n.gateway,selected.gateway,n.subnet){
                    selected=selected.copy(gateway=it,subnet=if(it.isEmpty())"" else n.subnet)
                }
                NetworkTrait("SHA-256 сертификата роутера",n.certificate,selected.certificate){selected=selected.copy(certificate=it)}
            }
            if(error.isNotEmpty())T(error,14,Secondary)
            if(!checking && sample==null)Btn("Повторить"){scope.launch { refresh() }}
        }
    },confirmButton={Btn("Добавить",primary=true,enabled=name.isNotBlank() && error.isEmpty() && vm.request==null){
        vm.persist(vm.data.copy(knownNetworks=nets+selected.copy(name=name.trim())),dismiss)
    }},dismissButton={Btn("Отмена"){dismiss()}})
}

@Composable private fun NetworkTrait(label:String,value:String,selected:String,extra:String="",set:(String)->Unit) {
    Row(verticalAlignment=Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            T(label,14)
            T(if(value.isEmpty())"Недоступно" else if(extra.isEmpty())value else "$value · $extra",13,Muted)
        }
        if(value.isNotEmpty())Toggle(selected.isNotEmpty(),label){set(if(selected.isEmpty())value else "")}
    }
}
