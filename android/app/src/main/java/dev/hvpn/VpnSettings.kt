package dev.hvpn

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy

@Composable private fun Entry(title:String,value:String,number:Boolean=false,secret:Boolean=false,update:(String)->Unit) {
    HubbleField(value,{ if(it.length<=1024 && (!number || it.all(Char::isDigit)))update(it) },
        modifier=Modifier.fillMaxWidth(),singleLine=true,label={T(title,13,Secondary)},
        keyboardOptions=KeyboardOptions(autoCorrectEnabled=false,keyboardType=when {
            secret->KeyboardType.Password
            number->KeyboardType.Number
            else->KeyboardType.Text
        }),visualTransformation=if(secret)PasswordVisualTransformation() else VisualTransformation.None)
}

@Composable fun LoginDialog(vm:ScreenModel,request:Request) {
    val profile=vm.data.profiles.firstOrNull { it.id==request.profile } ?: return
    var user by remember { mutableStateOf(profile.username) }
    var pass by remember { mutableStateOf("") }
    val gateway=profile.sources.flatMap{it.servers}.firstOrNull{it.familyID=="cstp"}?.name
    val dismiss={ vm.loginRequest=null }
    HubbleDialog(onDismissRequest=dismiss,securePolicy=SecureFlagPolicy.SecureOn,
        title={T(if(gateway==null)"OpenVPN · "+profile.name else "Cisco CSTP · "+gateway,19)},text={
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Entry("Логин",user){user=it}
                Entry(if(profile.otp)"Одноразовый код" else "Пароль",pass,secret=true){pass=it}
                V(10);T("Пароль и код используются только для этого входа.",13,Muted)
            }
        },confirmButton={Btn("Войти",primary=true,enabled=user.isNotBlank()&&pass.isNotEmpty()&&(!profile.otp||pass.matches(Regex("[0-9]{6,8}")))){
            vm.authenticate(request,user.trim()+(gateway?.let{"@"+it} ?: ""),pass)
        }},dismissButton={Btn("Отмена",click=dismiss)})
}

@Composable private fun NetworkRow(label:String,control:@Composable (androidx.compose.ui.unit.Dp)->Unit) {
    val width=(80*LocalDensity.current.fontScale.coerceIn(1f,1.8f)).dp
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        if(maxWidth-width<134.dp) {
            Column { T(label,14);V(4);control(width.coerceAtMost(this@BoxWithConstraints.maxWidth)) }
        } else {
            Row(Modifier.fillMaxWidth().heightIn(min=48.dp),verticalAlignment=Alignment.CenterVertically) {
                T(label,14,mod=Modifier.weight(1f));H(8);control(width)
            }
        }
    }
}

@Composable internal fun NetworkChoice(label:String,value:String,options:List<String>,choose:(Int)->Unit) {
    var open by remember { mutableStateOf(false) }
    Hit(Modifier.fillMaxWidth(),label=label,onClick={open=true}) {
        NetworkRow(label) { width ->
            Box {
                Row(Modifier.width(width).heightIn(min=40.dp).background(Deep,RoundedCornerShape(8.dp)),
                    horizontalArrangement=Arrangement.Center,verticalAlignment=Alignment.CenterVertically) {
                    T(value,14);H(4);I(R.drawable.i_chevrondown,Muted,15)
                }
                HubbleMenu(open,{open=false}) {
                    options.forEachIndexed { index,item-> MenuChoice(item,item==value) {choose(index);open=false} }
                }
            }
        }
    }
}

@Composable fun NetworkControls(vm:ScreenModel) {
    val s=vm.data.network ?: return
    var edit by remember { mutableStateOf(false) }
    KnownNetworksButton(vm)
    V(8)
    Btn("Сеть и выбор сервера",R.drawable.i_slidershorizontal,Modifier.fillMaxWidth()){edit=true}
    V(6);T("${s.ipMode.uppercase()} · порог ${s.threshold} мс · проверка каждые ${s.interval} с",13,Muted)
    if(!edit)return
    var mode by remember { mutableStateOf(s.ipMode) }
    var count by remember { mutableIntStateOf(s.parallel) }
    var ip by remember { mutableStateOf(!s.disableIPCheck) }
    val titles=listOf("Порог задержки, мс","Проверка каждые, с","Пауза переключения, с","Подписки, мин","Геобазы, ч")
    val ranges=listOf(20..5000,10..3600,0..3600,5..1440,1..168)
    val fields=remember { listOf(s.threshold,s.interval,s.cooldown,s.subscriptions,s.geoHours).map {it.toString()}.toMutableStateList() }
    val valid=fields.indices.all { fields[it].toIntOrNull() in ranges[it] }
    HubbleDialog(onDismissRequest={edit=false},title={T("Настройки сети",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)){
            val modes=listOf("auto","ipv4","ipv6")
            if(vm.data.running) T("Тип IP · ${mode.uppercase()}. Для смены останови маршрутизацию.",14,Muted)
            else NetworkChoice("Тип IP",mode.uppercase(),listOf("AUTO","IPV4","IPV6")){mode=modes[it]}
            T("Подписки подключаются через первый сервер, прошедший проверку доступа. Затем Hvpn в фоне сравнивает приоритет и задержку остальных серверов.",13,Muted)
            NetworkChoice("Проверок",count.toString(),listOf("4","8","16")){count=listOf(4,8,16)[it]}
            fields.forEachIndexed { i,value->
                NetworkRow(titles[i]) { width ->
                    var focus by remember { mutableStateOf(false) }
                    val shape=RoundedCornerShape(8.dp)
                    BasicTextField(value,{if(it.length<=1024 && it.all(Char::isDigit))fields[i]=it},
                        Modifier.width(width).heightIn(min=48.dp).onFocusChanged { focus=it.isFocused }
                            .semantics {contentDescription=titles[i]},
                        textStyle=TextStyle(color=Ink,fontFamily=Inter,fontSize=15.sp,textAlign=TextAlign.Center,fontFeatureSettings="tnum"),
                        singleLine=true,cursorBrush=SolidColor(Accent),
                        keyboardOptions=KeyboardOptions(autoCorrectEnabled=false,keyboardType=KeyboardType.Number),
                        decorationBox={inner -> Box(Modifier.fillMaxWidth().heightIn(min=40.dp).background(Deep,shape)
                            .border(1.dp,if(focus) FocusRing else Rim,shape).padding(6.dp),contentAlignment=Alignment.Center){inner()} })
                }
                if(value.toIntOrNull() !in ranges[i])T("От ${ranges[i].first} до ${ranges[i].last}",13,Bad)
            }
            Row(verticalAlignment=Alignment.CenterVertically){
                T("Проверять внешний IP",15,mod=Modifier.weight(1f));Toggle(ip,"внешний IP"){ip=!ip}
            }
            T("Раз в минуту ipify увидит адреса активных профилей, включая прямой IP «Общего».",13,Muted)
        }
    },confirmButton={Btn("Сохранить",primary=true,enabled=valid && vm.request==null){
        val next=NetworkSettings(mode,fields[0].toInt(),count,fields[1].toInt(),fields[2].toInt(),!ip,fields[3].toInt(),fields[4].toInt())
        vm.persist(vm.data.copy(network=next)){edit=false}
    }},dismissButton={Btn("Отмена"){edit=false}})
}

internal fun validSite(site:String):Boolean=runCatching {
    val uri=java.net.URI(site)
    site.length<=2048 && uri.scheme in listOf("https","http") && !uri.host.isNullOrBlank() &&
        uri.userInfo==null && uri.fragment==null && uri.query==null && (uri.port==-1 || uri.port in 1..65535)
}.getOrDefault(false)

@Composable fun CustomDialog(vm:ScreenModel,dismiss:()->Unit,standalone:String?=null,back:()->Unit=dismiss,replacing:Source?=null) {
    val kinds=listOf("wireguard","ssh","bypass")
    val names=listOf("WireGuard","SSH","Напрямую")
    var index by remember { mutableIntStateOf(kinds.indexOf(standalone ?: "wireguard")) }
    var title by remember { mutableStateOf(replacing?.name.orEmpty()) }
    val kind=kinds[index]
    val fields=remember(kind){mutableStateMapOf("port" to if(kind=="ssh")"22" else "51820")}
    val labels=when(kind) {
        "ssh"->mapOf("host" to "Сервер","port" to "Порт","user" to "Пользователь","key" to "Отпечаток хоста SHA256")
        "wireguard"->mapOf("host" to "Сервер","port" to "Порт","key" to "Публичный ключ роутера","ip" to "IPv4 клиента","dns" to "DNS внутри VPN")
        else->emptyMap()
    }
    val p=if(standalone==null)vm.profile else null
    HubbleDialog(onDismissRequest=back,securePolicy=SecureFlagPolicy.SecureOn,
        title={T(if(p==null)names[index] else "Свой сервер",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(8.dp)){
            if(p==null)Entry("Название",title){title=it.take(80)}
            else Picker("Режим",names[index],names){index=it}
            labels.forEach { (key,title)->Entry(title,fields[key].orEmpty(),number=key=="port"){fields[key]=it.trim()} }
            if(replacing!=null)T("Укажи параметры заново. Ключ клиента сохранится. Изменения затронут все связанные профили.",14,Secondary)
            else T(when(kind){
                "bypass"->"Назначь профиль маршрутизации. Совпавшие адреса пойдут напрямую. Профиль станет первым."
                "ssh"->"Только TCP. Сверь SHA256 ключа Ed25519 с сервером. После создания добавь публичный ключ в authorized_keys."
                else->"WireGuard · IPv4. Добавь созданный публичный ключ клиента на роутере."
            },14,Muted)
            if(p!=null && p.route==null)T(if(kind=="bypass")"Сначала выбери правила во вкладке «Маршрутизация»." else "Без набора правил через профиль пойдёт весь трафик.",13,Accent)
        }
    },confirmButton={Btn(if(replacing==null)"Создать" else "Заменить",enabled=vm.request==null && labels.keys.all { !fields[it].isNullOrBlank() } && (if(p==null)title.isNotBlank() else kind!="bypass" || p.route!=null),primary=true){
        val values=fields.toMap()
        if(p==null) {
            val name=title
            if(replacing!=null)vm.importCatalog({vm.client.custom(null,kind,values,name,replacing.id)},dismiss)
            else vm.createLibrarySource(dismiss){vm.client.custom(null,kind,values,name)}
        } else vm.importCatalog({vm.client.custom(p.id,kind,values)}){dismiss();vm.selectProfile(p.id)}
    }},dismissButton={Btn(if(p==null)"Назад" else "Отмена",enabled=vm.request==null,click=back)})
}

@Composable fun PublicKey(p:Profile){
    p.sources.firstOrNull()?.let { PublicKey(it) }
}

@Composable fun PublicKey(source:Source){
    val key=source.servers.firstOrNull()?.parameters?.get("Публичный ключ") ?:return
    Column(Modifier.fillMaxWidth()){
        V(12);T("Публичный ключ клиента",14,Secondary);V(6)
        SelectionContainer { T(key,13,Accent,mono=true) }
        V(12)
    }
}

@android.annotation.TargetApi(30)
@Composable internal fun SystemVpnControl(vm:ScreenModel) {
    val ctx=androidx.compose.ui.platform.LocalContext.current
    if(!ctx.packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_IPSEC_TUNNELS))return
    val service=ctx.getSystemService(android.net.VpnManager::class.java) ?: return
    var visible by remember { mutableStateOf(false) }
    Btn("Системный IKEv2/IPsec",R.drawable.i_settings,Modifier.fillMaxWidth()) { visible=true }
    if(!visible)return
    var host by remember { mutableStateOf("") }
    var identity by remember { mutableStateOf("") }
    var user by remember { mutableStateOf("") }
    var secret by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    var waiting by remember { mutableStateOf(false) }
    val busy=vm.data.running || vm.request!=null
    fun start(){
        if(vm.data.running || vm.request!=null){note="Сначала останови маршрутизацию Hubble.";return}
        try {
            if(android.os.Build.VERSION.SDK_INT>=33)service.startProvisionedVpnProfileSession()
            else @Suppress("DEPRECATION") service.startProvisionedVpnProfile()
            note="Запрос отправлен. Состояние подключения смотри в настройках VPN Android."
        }catch(_:Exception){note="Android не запустил подключение. Проверь разрешение и параметры VPN."}
    }
    val permission=androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()
    ) {
        waiting=false
        if(it.resultCode==android.app.Activity.RESULT_OK)start()
        else note="Нет разрешения Android на подключение."
    }
    HubbleDialog(onDismissRequest={visible=false},securePolicy=SecureFlagPolicy.SecureOn,
        title={T("Системный IKEv2/IPsec",19)},text={
            Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(10.dp)){
                T("Android сохранит один системный профиль Hubble. Новый заменит предыдущий. Подключение займёт системный VPN и заменит текущий туннель. Правила Hubble и автоматический резерв здесь не действуют.",14,Secondary)
                if(busy)T("Сначала останови маршрутизацию Hubble.",14,Secondary)
                Entry("Сервер · имя из сертификата",host){host=it}
                Entry("Идентификатор клиента",identity){identity=it}
                Entry("Логин EAP-MSCHAPv2",user){user=it}
                Entry("Пароль",secret=true,value=secret){secret=it}
                T("Сертификат сервера должен быть доверенным для Android.",13,Secondary)
                Btn("Запустить сохранённый",enabled=!busy && !waiting){start()}
                Btn("Остановить IKEv2",enabled=!busy && !waiting){
                    note=try{service.stopProvisionedVpnProfile();"Запрошена остановка IKEv2."}
                    catch(_:Exception){"Не удалось остановить IKEv2."}
                }
                if(note.isNotBlank())T(note,14)
            }
        },confirmButton={Btn("Сохранить и запустить",primary=true,
            enabled=!busy && !waiting && listOf(host,identity,user,secret).all{it.isNotBlank()}){
            try {
                val server=java.net.IDN.toASCII(host.trim(),java.net.IDN.USE_STD3_ASCII_RULES)
                val profile=android.net.Ikev2VpnProfile.Builder(server,identity.trim())
                    .setAuthUsernamePassword(user,secret,null).build()
                val intent=service.provisionVpnProfile(profile)
                if(intent==null)start() else {waiting=true;permission.launch(intent)}
            }catch(_:Exception){waiting=false;note="Не удалось создать системный профиль. Проверь сервер и параметры входа."}
            finally{secret=""}
        }},dismissButton={Btn("Закрыть"){visible=false}})
}
