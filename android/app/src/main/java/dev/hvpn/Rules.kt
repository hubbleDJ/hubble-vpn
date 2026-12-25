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

import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction

val geoSets=listOf("Россия" to "geoip:ru","Российские домены" to "geosite:category-ru")
private fun icons(index:Int)=if(index==0) R.drawable.i_mappin else R.drawable.i_globe
@Composable fun Order() {
    V(32); T("Порядок проверки",19,Ink,570);V(16)
    for((i,pair) in listOf(Action.BLOCK to "Остановить обработку запроса",Action.IGNORE to "Перейти к следующему профилю",
        Action.VIA to "Направить через профиль").withIndex()) {
        Row(Modifier.padding(vertical=10.dp)) {
            T("0${i+1}",13,Accent,mono=true);H(22)
            Column { T(pair.first.title,15,Ink,560);V(4);T(pair.second,13,Muted) }
        }
    }
}
@Composable fun SetScreen() {
    val vm=Model.current
    val r=vm.rules
    val tv=TV.current
    if(vm.data.sets.isEmpty()) {
        Hint("Создай набор правил кнопкой «+».")
        return
    }
    var deleting by remember(r.id){ mutableStateOf(false) }
    if(deleting)DeleteCatalogDialog(CatalogRemoval(r.id,r.name,false,vm.data.profiles.filter { it.route==r.id }.map { it.id }),{deleting=false}) {
        deleting=false
        if(vm.assignment==r.id)vm.assignment=null
        vm.section(Page.SETS)
        vm.replace(vm.here.copy(set=vm.data.sets.firstOrNull()?.id.orEmpty()))
    }
    val p=vm.data.profiles.find { it.route==r.id }
    val linked=vm.here.page==Page.SET && p!=null
    val go={ if(vm.fromProfile) vm.back() else if(p!=null) vm.selectProfile(p.id) }
    Scroll(Modifier.fillMaxSize()) {
        Heading(r.name,!Split.current) {
            if(tv) T(r.count.rulesLabel(),14,Muted)
            else Tool(R.drawable.i_pencil,"Изменить правила"){vm.edit()}
            Tool(R.drawable.i_trash,"Удалить набор правил",Bad){deleting=true}
        }
        Row(verticalAlignment=Alignment.CenterVertically) {
            I(R.drawable.i_link,Muted,16);H(9)
            if(!tv) T(r.count.rulesLabel(),14,Muted,mod=Modifier.weight(1f))
            if(p!=null) Link("Профиль «${p.name}»",click=go)
            else T("Не назначен",14,Muted)
        }
        Line();V(if(tv) 12 else 34)
        if(!tv) {T("Действия",19,Ink,580);V(14)}
        for(a in Action.entries) {
            Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 63.dp else 66.dp),label=a.title,onClick={vm.edit(a)}) {
                I(a.icon,when(a){Action.VIA->Accent;Action.IGNORE->Secondary;else->Bad});H(16)
                T(a.title,16,Ink,510,Modifier.weight(1f));T(r[a].size.toString(),15,Secondary,mono=true);H(11)
                I(R.drawable.i_chevronright,Muted,16)
            }
            Line()
        }
        if(!tv) Order()
        V(if(tv) 28 else 40)
        if(tv && linked && vm.fromProfile) Btn("Вернуться в профиль",R.drawable.i_layers,Modifier.fillMaxWidth(),id="set-open",click=go)
        else Btn("Редактировать правила",R.drawable.i_pencil,Modifier.fillMaxWidth(),!tv,"set-open"){vm.edit()}
    }
}
@Composable private fun ActionList(r:Rules,vertical:Boolean=false) {
    val vm=Model.current
    val a=vm.action
    var menu by remember {mutableStateOf(false)}
    val change={ value:Action -> vm.action=value;vm.line=0 }
    if(vertical) {
        Caption("Действие")
        Action.entries.forEach { item ->
            Hit(Modifier.fillMaxWidth().heightIn(min=56.dp),label=item.title,selected=item==a,onClick={change(item)}) {
                H(9);I(item.icon,if(item==a) Accent else Secondary);H(10)
                T(item.title,14,mod=Modifier.weight(1f));T(r[item].size.toString(),14);H()
            }
        }
    } else if(Split.current) {
        Row {
            Action.entries.forEach { item ->
                Hit(Modifier.weight(if(item==Action.IGNORE) .7f else 1.15f),label=item.title,selected=item==a,onClick={change(item)}) {
                    H(8);T(item.title,13,if(item==a) Accent else Muted,mod=Modifier.weight(1f));T(r[item].size.toString(),13);H(6)
                }
            }
        }
    } else Box {
        Hit(Modifier.fillMaxWidth(),label=a.title,selected=true,onClick={menu=true}) {
            H(12);I(a.icon,Accent);H(14);T(a.title+"     "+r[a].size,15,Accent,550,Modifier.weight(1f));I(R.drawable.i_chevrondown,Accent);H()
        }
        HubbleMenu(menu,{menu=false}){Action.entries.forEach { item ->
            MenuChoice(item.title+"   "+r[item].size,item==a,onClick={change(item);menu=false})
        }}
    }
}
@Composable private fun AllTraffic(r:Rules) {
    val vm=Model.current
    if(vm.action!=Action.VIA)return
    Hit(Modifier.fillMaxWidth().heightIn(min=48.dp),label="Весь трафик",selected=r.allTraffic,onClick={
        vm.draft=r.withAllTraffic(!r.allTraffic)
        vm.line=0
    }) {
        Checkbox(r.allTraffic,null,Modifier.padding(5.dp))
        Column(Modifier.weight(1f)) {
            T("Весь трафик",14,Ink,550)
            T("Кроме правил «Игнор» и блокировок",12,Muted)
        }
    }
}

@Composable private fun Lines(r:Rules) {
    val vm=Model.current
    val tv=TV.current
    val a=vm.action
    val all=r[a]
    val rows=all.withIndex().filterNot { (vm.client.demo || !tv) && it.value in geoSets.map { g->g.second } }
    val list=vm.lists.getOrPut(r.id+a.name) { LazyListState() }
    val current=rows.firstOrNull{it.index==vm.line} ?: rows.firstOrNull()
    val range by remember(list,rows.size) { derivedStateOf {
        val visible=list.layoutInfo.visibleItemsInfo
        if(visible.isEmpty()) "0" else "${visible.first().index+1}–${visible.last().index+1} из ${rows.size}"
    } }
    Column(Modifier.fillMaxWidth().background(if(tv) Color.Transparent else Deep,Shape).border(1.dp,if(tv) Color.Transparent else Hair,Shape)) {
        Row(verticalAlignment=Alignment.CenterVertically) {
            H(10);if(!tv){I(R.drawable.i_codexml,Muted,17);H()}
            T(if(tv) "ДОМЕНЫ И IP-АДРЕСА" else "Домены и IP-адреса",if(tv) 12 else 14,Secondary,540,Modifier.weight(1f))
            if(tv) T(range,13,Muted)
            Tool(R.drawable.i_plus,"Добавить правило",Accent,if(rows.isEmpty()) "line" else "") {vm.domain(all.size)}
            if(!tv && current!=null) Tool(R.drawable.i_pencil,"Изменить правило",Accent){vm.domain(current.index)}
        }
        if(!tv) Line()
        LazyColumn(Modifier.heightIn(max=if(tv) 250.dp else 336.dp),state=list) {
            items(rows.size) { pos ->
                val (index,value)=rows[pos]
                Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 50.dp else 48.dp),
                    if(index==current?.index) "line" else "","Изменить $value",!tv && index==current?.index,
                    onClick={vm.domain(index)}) {
                    H(9);T("${pos+1}",12,Muted,mod=Modifier.width(26.dp),mono=true)
                    val color=Accent
                    Text(buildAnnotatedString {
                        if(!tv) withStyle(SpanStyle(color=color)){append(value.substringBefore(':')+":")}
                        append(value.substringAfter(':'))
                    },Modifier.weight(1f),fontSize=if(tv) 15.sp else 12.sp,fontFamily=Mono,color=Ink)
                    if(tv) I(R.drawable.i_pencil,Muted,15)
                    if(!vm.client.demo) Tool(R.drawable.i_trash,"Удалить правило $value",Bad) {
                        vm.draft=r.replace(a,all.filterIndexed { i,_ -> i!=index })
                        vm.line=(index-1).coerceAtLeast(0)
                    }
                    H()
                }
            }
        }
        if(!tv) {
            Line()
            Row(Modifier.padding(13.dp)) {
                T(if(rows.isEmpty()) "Нет правил" else "Строка ${rows.indexOf(current)+1}",13,Muted,mod=Modifier.weight(1f))
                T(range,13,Muted)
            }
        }
    }
}
@Composable fun Editor() {
    val vm=Model.current
    val tv=TV.current
    val r=vm.draft ?: vm.rules
    val catalog={
        vm.geoTarget=r.id
        vm.geoAction=vm.action
        vm.open(Page.CATALOG)
    }
    var rename by remember { mutableStateOf(false) }
    if(rename) NameDialog("Название набора",r.name,{rename=false}) {vm.draft=r.copy(name=it)}
    val cancel={vm.up()}
    val users=vm.data.profiles.filter {it.route==r.id}.joinToString {it.name}
    Scroll(Modifier.fillMaxSize()) {
        Heading(if(tv) "Маршрутизация" else r.name,!Split.current && !tv) {
            if(tv) T(r.name+"  /  "+vm.action.title,14,Muted)
            else {
                Tool(R.drawable.i_pencil,"Переименовать"){rename=true}
                if(Split.current) {Link("Отмена",null,cancel);H(15);Btn("Сохранить",R.drawable.i_check,primary=true){vm.commit()}}
            }
        }
        if(tv) {
            Line();V(15)
            Row {
                Column(Modifier.weight(.56f)) {
                    ActionList(r,true);AllTraffic(r);Line();V(10)
                    Btn("GeoSite / GeoIP",R.drawable.i_globe,Modifier.fillMaxWidth(),click=catalog)
                }
                H(18);Box(Modifier.width(1.dp).height(315.dp).background(Hair));H(18)
                Column(Modifier.weight(1f)){Lines(r)}
            }
            V(10);Confirm("Сохранить",cancel){vm.commit()}
        } else {
            if(users.isNotEmpty()) Hint("Изменения затронут подключение $users")
            V(8);ActionList(r);AllTraffic(r);V(16);Lines(r)
            V(8);Row(verticalAlignment=Alignment.CenterVertically) {
                T("GeoSite / GeoIP",17,Ink,560,Modifier.weight(1f));Link("Каталог",click=catalog)
            }
            Row {
                geoSets.forEachIndexed { i,(name,code) ->
                    val lines=r[vm.action]
                    val checked=code in lines
                    Hit(Modifier.weight(if(i==0) .72f else 1.25f),label=name,selected=checked,onClick={
                        vm.draft=r.replace(vm.action,if(checked) lines-code else lines+code)
                    }) {
                        Checkbox(checked,null,Modifier.padding(5.dp));H(4)
                        Column { T(vm.data.geoNames[code] ?: name,13);T(code,10,Muted,mono=true) }
                    }
                }
            }
            V(25)
            if(!Split.current) Confirm("Сохранить",cancel){vm.commit()}
            else { Line();Caption("Порядок проверки");T("Блокировать     →     Игнор     →     Через профиль",14,Secondary) }
        }
    }
}


@Composable fun Picker(label:String,selected:String,labels:List<String>,choose:(Int)->Unit) {
    var menu by remember {mutableStateOf(false)}
    Box {
        Hit(Modifier.fillMaxWidth().heightIn(min=if(TV.current) 52.dp else 62.dp),label=label,onClick={menu=true}) {
            if(!ShortEditor.current) T(label,14,Muted,mod=Modifier.weight(1f))
            T(selected,15,Ink,550,Modifier.weight(1.6f,false))
            H();I(R.drawable.i_chevrondown,Muted,16)
        }
        HubbleMenu(menu,{menu=false}) {
            labels.forEachIndexed { i,s -> MenuChoice(s,s==selected,onClick={choose(i);menu=false}) }
        }
    }
}

@Composable fun DomainScreen() {
    val vm=Model.current
    val r=vm.draft ?: vm.rules
    val tv=TV.current
    val cursor=remember { FocusRequester() }
    val keyboard=LocalSoftwareKeyboardController.current
    val kinds=mapOf("domain_suffix" to "Домен и поддомены","domain" to "Точный домен","ip_cidr" to "IP или подсеть","geoip" to "GeoIP","geosite" to "GeoSite")
    val value=syntax(vm.condition,vm.editor.text)
    val entries=r[vm.action]
    val duplicate=entries.withIndex().any { it.index!=vm.line && it.value==value }
    val valid=value!=null && !duplicate
    fun done() {
        if(valid) {
            val lines=entries.toMutableList()
            if(vm.line in lines.indices) lines[vm.line]=value else lines.add(value)
            vm.draft=r.replace(vm.action,lines)
            vm.back()
        }
    }
    val short=ShortEditor.current
    if(!tv) LaunchedEffect(short){cursor.requestFocus()}
    val field:@Composable ()->Unit = {
        Row(Modifier.fillMaxWidth().background(Deep,Shape).border(1.dp,if(valid) Accent else Bad,Shape)
            .padding(horizontal=14.dp),verticalAlignment=Alignment.CenterVertically) {
            BasicTextField(vm.editor,{vm.editor=it},Modifier.weight(1f).heightIn(min=if(tv) 70.dp else 50.dp)
                .focusRequester(cursor).semantics {contentDescription="Адрес правила"},
                singleLine=true,cursorBrush=SolidColor(Accent),
                decorationBox={inner->Box(contentAlignment=Alignment.CenterStart){inner()}},
                textStyle=TextStyle(fontFamily=Mono,fontSize=if(tv) 22.sp else 16.sp,color=Ink),
                keyboardOptions=KeyboardOptions(imeAction=ImeAction.Done),keyboardActions=KeyboardActions(onDone={done()}))
            if(!tv) Tool(R.drawable.i_circlex,"Очистить"){vm.editor=TextFieldValue()}
            else I(R.drawable.i_pencil,Accent)
        }
    }
    val preview=if(duplicate) "Правило уже есть" else value ?: "Проверь адрес и тип условия"
    if(short) {
        val condition: @Composable () -> Unit = {
            Picker("Условие",kinds.getValue(vm.condition),kinds.values.toList()){vm.condition=kinds.keys.elementAt(it)}
        }
        BoxWithConstraints(Modifier.fillMaxSize()) {
            val inline = maxWidth >= 710.dp && LocalDensity.current.fontScale <= 1.15f
            Scroll(Modifier.fillMaxSize(),"domain-short") {
                Row(verticalAlignment=Alignment.CenterVertically) {
                    if(inline) {
                        Box(Modifier.width(194.dp)) { condition() }
                        H(14)
                    }
                    Column(Modifier.weight(1f)) {
                        field()
                        V(4)
                        T(preview,13,if(valid) Accent else Bad,mono=true)
                    }
                    H(14)
                    Box(Modifier.width(244.dp)){Confirm("Готово",{vm.back()},valid){done()}}
                }
                if(!inline) {
                    V(12)
                    condition()
                }
            }
        }
        return
    }
    Scroll(Modifier.fillMaxSize()) {
        Heading(if(tv) "Правка домена" else "Правило",!Wide.current) {
            if(tv) T(r.name+" / "+vm.action.title,14,Muted)
            else if(Wide.current) Link("Все правила"){vm.back()}
        }
        if(tv) Line() else if(!Compact.current) Caption("Маршрутизация / "+r.name)
        if(!Compact.current) V(10)
        Picker("Условие",kinds.getValue(vm.condition),kinds.values.toList()){vm.condition=kinds.keys.elementAt(it)}
        if(!tv && !Compact.current){ V(9);T(if(vm.condition.startsWith("geo"))"Код набора" else if(vm.condition=="ip_cidr") "Адрес" else "Домен",14,Muted);V(9) }
        field()
        V(if(Compact.current) 6 else 19)
        T(preview,
            if(tv) 16 else 13,if(valid) Accent else Bad,mono=true)
        V(if(Compact.current) 8 else 26)
        if(tv) {
            T(when(vm.condition){"domain_suffix"->"Правило действует для домена и всех его поддоменов."
                "domain"->"Только точное совпадение домена."
                "geoip","geosite"->"Код набора из установленной базы." else->"Совпадение IP или подсети."},14,Secondary)
            V(38)
        }
        Row {
            if(tv) {
                Btn("Изменить",R.drawable.i_pencil,Modifier.width(205.dp),id="change"){cursor.requestFocus();keyboard?.show()}
                Spacer(Modifier.weight(1f))
            }
            Box(if(tv) Modifier.width(340.dp) else Modifier.fillMaxWidth()) {
                Confirm(if(tv) "Сохранить" else "Готово",{vm.back()},valid){done()}
            }
        }
    }
}

private fun geoCatalog(data:Snapshot,draft:Rules?):List<Pair<String,String>> {
    val codes=geoSets.map { it.second }+data.geoNames.keys+
        (data.sets+listOfNotNull(draft)).flatMap { it.entries.values.flatten() }.filter { it.startsWith("geo") }
    return codes.distinct().map { code ->
        val builtin=geoSets.find { it.second==code }
        (data.geoNames[code] ?: builtin?.first ?: code.substringAfter(':')) to code
    }
}

@Composable private fun GeoDialog(code:String,initial:String,dismiss:()->Unit) {
    val vm=Model.current
    var name by rememberSaveable { mutableStateOf(initial) }
    var kind by rememberSaveable { mutableStateOf(if(code.startsWith("geoip:")) 1 else 0) }
    var tag by rememberSaveable { mutableStateOf(code.substringAfter(':')) }
    val key=syntax(if(kind==0)"geosite" else "geoip",tag)
    val duplicate=code.isEmpty() && key in vm.data.geoNames.keys
    val valid=key!=null && !duplicate && name.isNotBlank() && name.none { it.isISOControl() }
    val busy=vm.request!=null
    HubbleDialog(onDismissRequest={if(!busy)dismiss()},title={T(if(code.isEmpty())"Новый геонабор" else "Название набора",19)},text={
        Column(Modifier.verticalScroll(rememberScrollState()),verticalArrangement=Arrangement.spacedBy(10.dp)) {
            Field(name,"Название",icon=R.drawable.i_pencil){if(!busy && it.length<=100)name=it}
            if(code.isBlank()){
                Picker("База",if(kind==0)"GeoSite" else "GeoIP",listOf("GeoSite","GeoIP")){kind=it}
                Field(tag,"Код набора",mono=true,icon=R.drawable.i_globe){if(!busy && it.length<=120)tag=it}
                when {
                    duplicate -> T("Набор уже есть в каталоге.",14,Bad)
                    tag.isNotEmpty() && key==null -> T("Проверь код набора.",14,Bad)
                    else -> T("Укажи код из базы, например "+if(kind==0)"category-ru" else "ru",14,Muted)
                }
            } else T(code,14,Accent,mono=true)
        }
    },confirmButton={Btn("Сохранить",primary=true,enabled=valid && !busy){
        val line=key ?: return@Btn
        vm.persist(vm.data.copy(geoNames=vm.data.geoNames+(line to name.trim()))){
            vm.filters.remove("geo")
            vm.geo=geoCatalog(vm.data,vm.draft).indexOfFirst { it.second==line }.coerceAtLeast(0)
            dismiss()
        }
    }},dismissButton={Btn("Отмена",enabled=!busy,click=dismiss)})
}

@Composable fun Catalog() {
    val vm=Model.current
    val tv=TV.current
    val wide=Wide.current
    val catalog=geoCatalog(vm.data,vm.draft)
    var editing by remember { mutableStateOf<Pair<String,String>?>(null) }
    var removing by remember { mutableStateOf<String?>(null) }
    editing?.let { (name,code) -> GeoDialog(code,name){editing=null} }
    removing?.let { code ->
        HubbleDialog(onDismissRequest={removing=null},title={T("Убрать из каталога?",19)},
            text={T("Название для $code будет удалено. Правила и сами базы сохранятся.",14,Secondary)},
            confirmButton={Btn("Убрать",enabled=vm.request==null){
                vm.persist(vm.data.copy(geoNames=vm.data.geoNames-code)){vm.geo=0;removing=null}
            }},dismissButton={Btn("Отмена"){removing=null}})
    }
    val item=catalog.getOrElse(vm.geo){catalog.first()}
    val r=vm.data.sets.firstOrNull{it.id==vm.geoTarget} ?: vm.rules
    val selected=(vm.draft ?: r)[vm.geoAction].contains(item.second)
    Scroll(Modifier.fillMaxSize()) {
        Heading("Каталог",brand=true){
            if(!vm.client.demo) Tool(R.drawable.i_plus,"Добавить геонабор",Accent){editing="" to ""}
            if(tv) T("GeoSite / GeoIP",14,Muted)
            else Tool(R.drawable.i_settings,if(vm.client.demo) "Оформление" else "Настройки"){vm.open(Page.STYLE)}
        }
        if(wide && !tv) T("Наборы GeoSite и GeoIP",14,Muted)
        if(tv) Line()
        V(if(tv) 20 else 24)
        if(!tv) Filter("geo","Найти набор")
        if(!vm.client.demo) {
            V(8)
            Btn("Обновить геобазы",R.drawable.i_refreshcw,Modifier.fillMaxWidth(),enabled=vm.request==null && !vm.queued(Command.REFRESH)){vm.refreshGeo()}
            if(vm.queued(Command.REFRESH)) LinearProgressIndicator(Modifier.fillMaxWidth())
            vm.result?.takeIf{it.startsWith("Базы ")}?.let { T(it,14,Good) }
        }
        val compact = !tv && !wide && !vm.client.demo
        V(if(tv) 0 else if(compact) 12 else 28)
        val choices: @Composable ()->Unit = {
            if(tv) Filter("geo","Найти набор")
            if(wide) V(18)
            val rows=catalog.withIndex().filter { it.value.toString().contains(vm.filters["geo"].orEmpty(),true) }
            if(rows.isEmpty()) Hint("Ничего не найдено")
            for((i,entry) in rows) {
                Hit(Modifier.fillMaxWidth().heightIn(min=if(tv) 66.dp else 75.dp),
                    if(vm.geo==i) "geo" else "","Выбрать "+entry.first,i==vm.geo,onClick={vm.geo=i}) {
                    H(10); I(icons(i),if(vm.geo==i) Accent else Secondary);H(13)
                    Column {T(entry.first,15,weight=540);V(5);T(entry.second,12,Muted,mono=true)}
                }
            }
        }
        val info:@Composable ()->Unit = {
            Row(verticalAlignment=Alignment.CenterVertically) {
                T(item.first,20,weight=580,mod=Modifier.weight(1f))
                if(!vm.client.demo) {
                    Tool(R.drawable.i_pencil,"Название геонабора"){editing=item}
                    if(item.second in vm.data.geoNames) Tool(R.drawable.i_trash,"Убрать из каталога",Bad){removing=item.second}
                }
            }
            V(12);T(item.second,14,Accent,mono=true)
            if(wide && !tv && vm.geo<2){V(20); T(if(vm.geo==1) "Набор доменов российских сервисов." else "IP-адреса России.",14,Muted)}
            V(if(tv || compact) 14 else 40);Line()
            if(vm.draft==null && vm.data.sets.isEmpty()) Hint("Сначала создай набор в разделе «Правила».")
            else if(vm.draft==null) Picker("Маршрут",r.name,vm.data.sets.map {it.name}){vm.geoTarget=vm.data.sets[it].id}
            else T("Маршрут   "+r.name,15,Secondary,mod=Modifier.padding(vertical=14.dp))
            Picker("Действие",vm.geoAction.title,Action.entries.map {it.title}){vm.geoAction=Action.entries[it]}
            V(if(tv) 26 else if(compact) 14 else 70)
            Btn(if(selected) "Уже в правилах" else "Добавить в правила",R.drawable.i_plus,Modifier.fillMaxWidth(),true,enabled=!selected && r.id.isNotEmpty()) {
                val base=vm.draft ?: r
                if(vm.draft!=null) vm.back() else { vm.selectSet(r.id);vm.edit(vm.geoAction) }
                vm.action=vm.geoAction
                vm.draft=base.replace(vm.action,base[vm.action]+item.second)
            }
            if(vm.draft!=null) Link("К правилам"){vm.back()}
        }
        if(wide) Row {
            Column(Modifier.weight(.75f)){choices()};H(22)
            Box(Modifier.width(1.dp).height(if(tv) 330.dp else 554.dp).background(Hair));H(22)
            Column(Modifier.weight(1f)){info()}
        } else { choices();V(if(compact) 12 else 24);Line();V(if(compact) 10 else 23);info() }
    }
}

