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

@Composable fun Side() {
    Pane(Modifier.width(if(TV.current) 231.dp else 221.dp).fillMaxHeight(),Panel.SIDE) {
        val mod=Modifier.fillMaxSize().padding(horizontal=12.dp,vertical=16.dp)
        if(Model.current.here.page.section==Page.LIBRARY.section) LibraryDirectory(mod) else Directory(mod)
    }
}

@Composable fun Details() {
    val vm=Model.current
    val page=vm.here.page
    key(page) {
        when(page) {
            Page.LIBRARY -> if(Split.current) FeedScreen() else LibraryDirectory(Modifier.fillMaxSize())
            Page.FEED -> FeedScreen()
            Page.PROFILES,Page.SETS -> if(!Split.current) Directory(Modifier.fillMaxSize())
                else if(page==Page.PROFILES) ProfileScreen(true) else SetScreen()
            Page.PROFILE,Page.SOURCES,Page.ASSIGN -> ProfileScreen(page==Page.PROFILE)
            Page.SERVERS -> ServerList()
            Page.SERVER -> ServerScreen()
            Page.SET -> SetScreen()
            Page.EDIT -> Editor()
            Page.DOMAIN -> DomainScreen()
            Page.CATALOG -> Catalog()
            Page.HISTORY -> History()
            Page.CHECK -> Check()
            Page.STYLE -> Appearance()
            else -> Unit
        }
    }
}

@Composable fun Heading(title:String,back:Boolean=false,brand:Boolean=false,actions:@Composable RowScope.()->Unit={}) {
    val vm=Model.current
    Row(Modifier.fillMaxWidth().heightIn(min=if(TV.current) 44.dp else 52.dp),verticalAlignment=Alignment.CenterVertically) {
        if(back) Tool(R.drawable.i_arrowleft,"Назад"){vm.up()}
        else if(brand && !Wide.current){ Logo(); H(12) }
        T(title,if(TV.current) 20 else 22,Ink,580,Modifier.weight(1f))
        actions()
    }
}
@Composable fun Hint(message:String) {
    Row(Modifier.padding(vertical=14.dp)) {
        I(R.drawable.i_info,Muted,16);H(10);T(message,13,Muted)
    }
}
@Composable fun Caption(text:String,count:String="") {
    Row(Modifier.fillMaxWidth().padding(vertical=14.dp),verticalAlignment=Alignment.CenterVertically) {
        T(text.uppercase(),11,Muted,620,Modifier.weight(1f));T(count,13,Muted)
    }
}
@Composable fun NameDialog(title:String,initial:String="",dismiss:()->Unit,save:(String)->Unit) {
    var value by remember {mutableStateOf(initial)}
    HubbleDialog(onDismissRequest=dismiss,title={T(title,20)},text={Field(value,"Название"){value=it.take(80)}},
        confirmButton={Btn("Сохранить",primary=true,enabled=value.isNotBlank()){save(value.trim());dismiss()}},
        dismissButton={Btn("Отмена",click=dismiss)})
}
@Composable fun Filter(id:String,hint:String,mod:Modifier=Modifier.fillMaxWidth()):String {
    val vm=Model.current
    val value=vm.filters[id].orEmpty()
    Field(value,hint,mod){vm.filters[id]=it}
    return value.trim()
}
@Composable private fun Directory(mod:Modifier) {
    val vm=Model.current
    val profiles=vm.here.page.section==1
    val tv=TV.current
    val split=Split.current
    var add by remember {mutableStateOf(false)}
    val create={vm.leave { add=true }}
    if(add) NameDialog(if(profiles) "Новый профиль" else "Новый набор",dismiss={add=false}) { name ->
        val id=java.util.UUID.randomUUID().toString()
        if(profiles) {
            val p=Profile(id,name,R.drawable.i_shield)
            vm.persist(vm.data.copy(profiles=vm.data.vpn+p+vm.data.profiles.last())){vm.selectProfile(id)}
        } else {
            vm.persist(vm.data.copy(sets=vm.data.sets+Rules(id,name,R.drawable.i_waypoints))){vm.selectSet(id)}
        }
    }
    Column(mod) {
        Row(verticalAlignment=Alignment.CenterVertically) {
            if(!Wide.current){ Logo(); H(10) }
            T(if(profiles) "Профили" else "Маршрутизация",if(split) 17 else 22,Ink,580,Modifier.weight(1f))
            if(profiles && split) T(vm.data.profiles.size.toString(),13,Muted)
            Tool(R.drawable.i_plus,if(profiles) "Добавить профиль" else "Создать набор",Accent,click=create)
        }
        V(if(tv) 8 else 18)
        val query=Filter("list-$profiles",if(profiles) "Найти профиль" else "Найти набор")
        V(if(tv) 8 else 20)
        if(!split) Caption(if(profiles) "Приоритет подключения" else "Наборы правил",
            if(profiles) vm.data.profiles.size.toString() else vm.data.sets.size.toString())
        Scroll(Modifier.weight(1f).fillMaxWidth(),"directory-$profiles") {
            if(profiles) ProfileRows(vm,query)
            else {
                val shown=vm.data.sets.filter { it.name.contains(query,true) }
                if(shown.isEmpty()) Hint(if(vm.data.sets.isEmpty())"Здесь появятся созданные наборы правил." else "Ничего не найдено")
                for(set in shown) key(set.id) {
                    val selected=split && set.id==vm.here.set
                    Hit(Modifier.fillMaxWidth().heightIn(min=when {tv->60;split->72;else->100}.dp),
                        "set-"+set.id,"Открыть ${set.name}",selected,onClick={vm.leave { vm.selectSet(set.id) }}) {
                        H(7);I(set.icon,if(selected) Accent else Secondary,if(split) 19 else 22);H(12)
                        Column(Modifier.weight(1f).padding(vertical=7.dp)) {
                            T(set.name,if(split) 15 else 16,Ink,550);V(4)
                            T(set.count.rulesLabel(),13,Muted)
                        }
                        if(!split) vm.data.profiles.firstOrNull{it.route==set.id}?.let { T("В профиле ${it.name}",13,Accent) }
                        if(!split || tv) I(R.drawable.i_chevronright,Muted,16)
                        H(6)
                    }
                    if(!split) Line()
                }
                if(!split) Order()
            }
        }
        if(!tv) {
            Line()
            Hint(when {
                !profiles -> "«Игнор» передаёт запрос дальше."
                vm.data.vpn.size<2 -> "Чем выше профиль, тем выше приоритет."
                query.isNotEmpty() -> "Очисти поиск, чтобы изменить порядок профилей."
                else -> "Чем выше профиль, тем выше приоритет. Перетащи его за точечный значок слева."
            })
        }
        if(!split || (tv && !profiles)) Btn(if(profiles) "Добавить профиль" else "Создать набор",
            R.drawable.i_plus,Modifier.fillMaxWidth(),!split,click=create)
    }
}

