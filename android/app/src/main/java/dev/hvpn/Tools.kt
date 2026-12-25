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

import androidx.compose.ui.input.key.*
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.ui.input.pointer.pointerInput

@Composable fun Check() {
    val vm=Model.current
    val tv=TV.current
    Scroll(Modifier.fillMaxSize()) {
        Heading("Проверка маршрута",!Wide.current) {
            if(tv) T(if(vm.data.running) "Маршрутизация активна" else "Отключена",14,Muted)
            else if(Wide.current) Link("К обзору"){vm.back()}
        }
        if(tv) Line()
        V(if(tv) 20 else 38);Caption("Домен или IP-адрес")
        Field(vm.address,"Ссылка, домен или IP",Modifier.fillMaxWidth(),true,R.drawable.i_globe){
            vm.address=it;vm.result=null
        }
        V(26)
        Row {
            Btn("Проверить",R.drawable.i_waypoints,if(tv) Modifier.width(283.dp) else Modifier.fillMaxWidth(),
                true,"check",16) {
                val host=destination(vm.address)
                if(host==null) vm.result="Введи корректную ссылку, домен или IP."
                else {
                    vm.address=host
                    vm.command(Command.CHECK,host=host)
                }
            }
            if(tv) {H(20);Btn("Открыть правила",R.drawable.i_arrowupright){vm.open(Page.SETS)}}
        }
        V(28);Line();V(24)
        if(vm.queued(Command.CHECK)) { LinearProgressIndicator(Modifier.fillMaxWidth());V(12) }
        vm.result?.let {T(it,15,Secondary);V(18)}
        if(tv){T("При активной маршрутизации проверяем HTTPS без пути и параметров.",14,Muted);V(80)}
        T("Порядок профилей",19,weight=570);V(16)
        vm.data.profiles.forEachIndexed { i,p ->
            Hit(Modifier.fillMaxWidth().heightIn(min=65.dp),label=p.name,onClick={vm.selectProfile(p.id)}) {
                T("%02d".format(i+1),13,Muted,mono=true);H(20);I(p.icon,Accent);H(14)
                T(p.name,15,mod=Modifier.weight(1f));T(p.status,13,if(p.connected) Good else Muted)
            }
            Line()
        }
    }
}

@Composable fun History() {
    val vm=Model.current
    val tv=TV.current
    val wide=Wide.current
    var errors by remember {mutableStateOf(false)}
    var category by remember { mutableStateOf(0) }
    val events=vm.data.events.withIndex().filter { (!errors || it.value.error) &&
        (category==0 || it.value.measurement==(category==2)) }
    // New background probes prepend rows. Keep an opened report on screen.
    var selected by remember { mutableStateOf(vm.data.events.getOrNull(vm.event),referentialEqualityPolicy()) }
    val e=events.firstOrNull {it.value===selected}?.value ?: events.firstOrNull()?.value
    val phone=!tv && !wide && !vm.client.demo
    LaunchedEffect(category,errors) { vm.scroll("events").scrollTo(0) }
    Scroll(Modifier.fillMaxSize()) {
        Heading("Журнал",brand=true){
            Tool(R.drawable.i_listfilter,if(errors) "Все события" else "Только ошибки",if(errors) Accent else Muted){errors=!errors}
        }
        if(wide) Line()
        V(if(tv) 14 else 25)
        if(!vm.client.demo) Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.spacedBy(4.dp)) {
            listOf("Все","Команды","Замеры").forEachIndexed { i,name ->
                Btn(name,mod=Modifier.weight(1f),size=13,primary=category==i){category=i;vm.event=0;selected=null}
            }
        }
        if(errors) T("Только ошибки",14,Accent)
        if(e==null){ Hint(when { errors->"Ошибок нет";category==2->"Здесь появятся результаты пинга и проверок доступа.";else->"Нет событий" });return@Scroll }
        val list:@Composable ()->Unit={
            if(!tv) Caption(if(vm.client.demo)"17 декабря" else "Недавние события")
            Scroll(Modifier.heightIn(max=if(tv) 326.dp else if(wide) 578.dp else if(phone) 248.dp else 301.dp),"events") {
                for((index,entry) in events) {
                    val name=vm.data.profiles.first { it.id==entry.profile }.name
                    Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 87.dp else if(phone) 76.dp else 94.dp),if(entry===e) "event" else "",
                        "Подробности ${entry.time}",entry===e,onClick={vm.event=index;selected=entry}) {
                        H(9);I(if(entry.error) R.drawable.i_circlealert else R.drawable.i_circlecheck,
                            if(entry.error) Bad else Good,17);H(10)
                        Column(Modifier.weight(1f)) {
                            Row {
                                T(entry.title+" · "+name,14,Ink,540,Modifier.weight(1f))
                                T(entry.time,13,Secondary);H(6)
                            }
                            V(9);T(entry.message,14,if(entry.error) Bad else Good)
                        }
                    }
                    if(entry!==e) Line()
                }
            }
        }
        val detail:@Composable ()->Unit={
            val p=vm.data.profiles.first { it.id==e.profile }
            Caption("Подробности");V(16);T(e.title+" · "+p.name,20,weight=600);V(9)
            T(e.message,15,if(e.error) Bad else Good);V(25);Line();V(22)
            T("Сейчас",14,Muted);V(14)
            Row(verticalAlignment=Alignment.CenterVertically) {
                Dot(p.connected);H(10);T("Профиль ${p.name} · ${p.status}",15,weight=540)
            }
            V(if(tv) 38 else if(phone) 20 else 54)
            Btn("Открыть профиль",R.drawable.i_layers,Modifier.fillMaxWidth()){vm.selectProfile(p.id,true)}
        }
        if(wide) Row {
            Column(Modifier.weight(1f)){list()};H(19)
            Box(Modifier.width(1.dp).height(if(tv) 335.dp else 630.dp).background(Hair));H(19)
            Column(Modifier.weight(1f)){detail()}
        } else {list();V(10);Line();detail()}
    }
}

@Composable fun Appearance() {
    val vm=Model.current
    val tv=TV.current
    val wide=Wide.current
    val reset={vm.appearance(44,48,wallpaper=false)}
    Scroll(Modifier.fillMaxSize()) {
        Heading(if(vm.client.demo) "Оформление" else "Настройки",!wide) {
            if(wide && !tv) Btn("По умолчанию",R.drawable.i_rotateccw,click=reset)
            else if(vm.client.demo) I(R.drawable.i_settings,Secondary)
        }
        if(tv) Line()
        if(!vm.client.demo) {
            if(vm.updates.release!=null) {
                V(16);UpdateControls(vm.updates)
                V(16);Line()
            }
            V(16)
            TransferControls(vm)
            V(16);NetworkControls(vm)
            if(android.os.Build.VERSION.SDK_INT>=30)SystemVpnControl(vm)
            NotificationControl()
            if(vm.updates.release==null) {
                V(20);Line();V(18)
                UpdateControls(vm.updates)
            }
            V(20);Line();V(18)
            T("Оформление",18,weight=550)
            V(16)
        } else V(if(tv) 38 else if(wide) 60 else 24)
        val preview:@Composable ()->Unit={
            Column(Modifier.fillMaxWidth().background(Color(0xff212534).copy(alpha=1f-vm.transparency*.006f),Shape)
                .border(1.dp,Hair,Shape).padding(15.dp)) {
                Row(verticalAlignment=Alignment.CenterVertically){
                    Logo(38);H(14);T("Лёд",20,Ink,590,Modifier.weight(1f));I(R.drawable.i_circlecheck,Accent)
                }
                if(vm.data.active.isNotEmpty()){V(16);Line();V(8)}
                for(p in vm.data.active.take(2)) Row(Modifier.fillMaxWidth()
                    .background(if(p==vm.data.active.first()) Selected else SolidColor(Color.Transparent),Shape)
                    .padding(10.dp,12.dp),verticalAlignment=Alignment.CenterVertically) {
                    I(p.icon,Accent);H(13);T(p.name,14,mod=Modifier.weight(1f));T(p.latency.ms(),14,Secondary);H(9);Dot()
                }
            }
        }
        val controls:@Composable ()->Unit={
            WallpaperSwitch(vm)
            V(if(tv) 8 else 16)
            Control("Прозрачность","%",R.drawable.i_layers,vm.transparency,60,"glass"){vm.appearance(glass=it)}
            V(if(tv) 14 else 22)
            if(vm.systemWallpaper && !LocalWallpaperBlur.current) {
                Row(verticalAlignment=Alignment.CenterVertically) {
                    I(R.drawable.i_blend,Muted);H(15)
                    T("Размытие",16,Muted,540,Modifier.weight(1f))
                    T("Недоступно",14,Muted)
                }
                V(8)
                T("Android не поддерживает или временно отключил размытие обоев.",13,Muted)
            } else Control("Размытие","px",R.drawable.i_blend,vm.blur,64,"blur"){vm.appearance(radius=it)}
        }
        if(tv) {
            Row {
                Column(Modifier.weight(1f)){preview(); V(40);T("Меняй значение стрелками влево и вправо.",14,Muted)}
                H(52)
                Column(Modifier.weight(1f)){controls();V(18);Btn("По умолчанию",R.drawable.i_rotateccw,Modifier.fillMaxWidth(),click=reset)}
            }
        } else {
            if(wide) Row {
                Column(Modifier.weight(1f)){preview()};H(32)
                Column(Modifier.weight(1f)){V(26);T("Тёмная тема",18,weight=550); V(22);T("Эффекты меняют фон панелей. Текст и значки остаются непрозрачными.",14,Secondary)}
            } else preview()
            V(if(wide) 28 else 16);controls();V(18);Line();V(8)
            Hint(if(wide) "Изменения применяются сразу." else "Прозрачность меняет фон панелей. Текст и значки остаются непрозрачными.")
            V(36)
            if(!wide) Btn("По умолчанию",R.drawable.i_rotateccw,Modifier.fillMaxWidth(),click=reset)
            else Link("К обзору"){vm.section(Page.HOME)}
        }
    }
}
@Composable private fun WallpaperSwitch(vm:ScreenModel) {
    val enabled=vm.systemWallpaper
    val title="Системные обои"
    Hit(Modifier.fillMaxWidth().semantics {
        role=Role.Switch
        toggleableState=androidx.compose.ui.state.ToggleableState(enabled)
    },id="wallpaper",label=title,enabled=vm.wallpaperSupported,onClick={vm.appearance(wallpaper=!enabled)}) {
        H(3);I(R.drawable.i_wallpaper,Accent);H(15)
        T(title,16,Ink,540,Modifier.weight(1f))
        H();SwitchTrack(enabled);H(3)
    }
    if(!vm.wallpaperSupported) T("Системные обои недоступны на этом устройстве.",13,Muted)
    else if(enabled && android.os.Build.VERSION.SDK_INT<34)
        T("На этой версии Android живые обои могут получать координаты касаний.",13,Muted)
}

@Composable private fun Control(name:String,unit:String,icon:Int,value:Int,max:Int,id:String,set:(Int)->Unit) {
    val tv=TV.current
    val vm=Model.current
    var focus by remember {mutableStateOf(false)}
    val requester=remember {FocusRequester()}
    val mode=LocalInputModeManager.current
    val window=LocalWindowInfo.current
    if(tv && vm.target==id) LaunchedEffect(window.isWindowFocused) {
        if(window.isWindowFocused) {
            mode.requestInputMode(androidx.compose.ui.input.InputMode.Keyboard)
            withFrameNanos { }
            if(requester.requestFocus()) vm.target=""
        }
    }
    val now by rememberUpdatedState(value)
    Column(Modifier.fillMaxWidth().border(if(focus) 2.dp else 0.dp,if(focus) Ink else Color.Transparent,Shape)
        .focusRequester(requester).onFocusChanged {focus=it.isFocused;if(focus) vm.hint="← →  Изменить значение"}
        .onPreviewKeyEvent {
            if(it.type!=KeyEventType.KeyDown) false
            else when(it.key) {
                Key.DirectionLeft -> { set(value-1);true }
                Key.DirectionRight -> { set(value+1);true }
                else->false
            }
        }.semantics(mergeDescendants=true) {
            progressBarRangeInfo=ProgressBarRangeInfo(value.toFloat(),0f..max.toFloat(),max-1)
            setProgress {set(it.toInt());true}
        }.focusable().padding(if(tv) 12.dp else 3.dp)) {
        Row(verticalAlignment=Alignment.CenterVertically) {
            I(icon,Accent);H(15);T(name,16,Ink,540,Modifier.weight(1f));T("$value $unit",15,Accent)
        }
        Canvas(Modifier.fillMaxWidth().height(56.dp)
            .pointerInput(max) { detectTapGestures {set(((it.x-12.dp.toPx())/(size.width-24.dp.toPx())*max).toInt())} }
            .pointerInput(max) { detectHorizontalDragGestures {change,_->set(((change.position.x-12.dp.toPx())/(size.width-24.dp.toPx())*max).toInt())} }) {
            val pad=12.dp.toPx()
            val x=pad+(size.width-2*pad)*now/max
            val left=center.copy(x=pad)
            val thumb=center.copy(x=x)
            drawLine(Color(0xff39475d),left,center.copy(x=size.width-pad),5.dp.toPx(),StrokeCap.Round)
            drawLine(Accent,left,thumb,5.dp.toPx(),StrokeCap.Round)
            drawCircle(Ink,10.dp.toPx(),thumb)
            if(focus) drawCircle(Accent,15.dp.toPx(),thumb,style=androidx.compose.ui.graphics.drawscope.Stroke(1.dp.toPx()))
        }
    }
}

@Composable private fun NotificationControl() {
    val context=LocalContext.current
    val notifications=context.getSystemService(android.app.NotificationManager::class.java)
    var enabled by remember { mutableStateOf(notifications.areNotificationsEnabled()) }
    var requested by remember { mutableStateOf(false) }
    val permission=androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestPermission()
    ){ granted -> enabled=granted; requested=true }
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
        enabled=notifications.areNotificationsEnabled()
        onPauseOrDispose { }
    }
    V(12)
    Row(verticalAlignment=Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            T("Управление из уведомления",15,Ink,530)
            T(if(enabled)"Профили и остановка VPN доступны из шторки." else "Разреши уведомления, чтобы управлять VPN из шторки.",13,Muted)
        }
        H(8)
        Tool(if(enabled)R.drawable.i_settings else R.drawable.i_plus,
            if(enabled)"Настройки уведомлений" else "Включить уведомления",Accent) {
            if(!enabled && !requested && android.os.Build.VERSION.SDK_INT>=33)
                permission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
            else runCatching {context.startActivity(android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE,context.packageName))}
        }
    }
}
