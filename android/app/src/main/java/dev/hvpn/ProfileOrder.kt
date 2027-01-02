package dev.hvpn

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex

// Resolve both IDs against the latest snapshot. Status and measurements can
// change between the start of a gesture and the final write.
internal fun Snapshot.reorderProfile(id:String,targetId:String):Snapshot? {
    val from=profiles.indexOfFirst { it.id==id && !it.direct }
    val to=profiles.indexOfFirst { it.id==targetId && !it.direct }
    if(from<0 || to<0 || from==to)return null
    val rows=profiles.toMutableList()
    rows.add(to,rows.removeAt(from))
    return copy(profiles=rows)
}

@Composable internal fun ProfilePosition(p:Profile,dialog:Boolean=false) {
    val vm=Model.current
    val rows=vm.data.vpn
    val index=rows.indexOfFirst { it.id==p.id }
    if(index<0 || rows.size<2)return
    val tv=TV.current
    val up="priority-up-$dialog-${p.id}"
    val down="priority-down-$dialog-${p.id}"
    Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
        T("Приоритет · ${index+1} из ${rows.size}",14,Secondary,mod=Modifier.weight(1f))
        Btn("Выше",R.drawable.i_arrowup,id=up,quiet=true,enabled=index>0 && vm.request==null){
            vm.moveProfile(p.id,rows[index-1].id) {
                if(tv)vm.target=if(index==1)down else up
            }
        }
        Btn("Ниже",R.drawable.i_arrowdown,id=down,quiet=true,enabled=index<rows.lastIndex && vm.request==null){
            vm.moveProfile(p.id,rows[index+1].id) {
                if(tv)vm.target=if(index+1==rows.lastIndex)up else down
            }
        }
    }
}

// Compare the dragged edge with the midpoint of each adjacent row. Heights
// include the separator and may vary with the text scale or long names.
internal fun dropIndex(heights:List<Int>,start:Int,offset:Float):Int {
    var target=start
    var remaining=kotlin.math.abs(offset)
    val direction=if(offset>0)1 else -1
    while(target+direction in heights.indices) {
        val height=heights[target+direction]
        if(height<=0 || remaining<height/2f)break
        remaining-=height
        target+=direction
    }
    return target
}

private class ProfileDrag(val index:Int,val heights:List<Int>,val initialScroll:Int) {
    var delta by mutableFloatStateOf(0f)
    var direction=0f
    val top=heights.take(index).sum()
    private val bottom=heights.drop(index+1).sum()
    fun offset(scroll:ScrollState)=(delta+scroll.value-initialScroll).coerceIn(-top.toFloat(),bottom.toFloat())
    fun shift(i:Int,scroll:ScrollState):Float {
        val offset=offset(scroll)
        val target=dropIndex(heights,index,offset)
        return when {
            i==index -> offset
            i in (index+1)..target -> -heights[index].toFloat()
            i in target until index -> heights[index].toFloat()
            else -> 0f
        }
    }
}

@Composable private fun EdgeScroll(drag:ProfileDrag,scroll:ScrollState) {
    val margin=with(LocalDensity.current){32.dp.toPx()}
    LaunchedEffect(drag,scroll) {
        while(true) {
            withFrameNanos { }
            val top=drag.top+drag.offset(scroll)-scroll.value
            val bottom=top+drag.heights[drag.index]
            val step=when {
                top<margin && drag.direction<0 -> (top-margin).coerceAtLeast(-margin)
                bottom>scroll.viewportSize-margin && drag.direction>0 -> (bottom-scroll.viewportSize+margin).coerceAtMost(margin)
                else -> 0f
            }
            if(step!=0f)scroll.scrollBy(step/5f)
        }
    }
}

@Composable internal fun ProfileRows(vm:ScreenModel,query:String) {
    val tv=TV.current
    val split=Split.current
    val rows=vm.data.profiles.filter { it.name.contains(query,true) }
    if(rows.isEmpty()){Hint("Ничего не найдено");return}
    val ids=rows.filterNot { it.direct }.map { it.id }
    val reorderable=query.isEmpty() && ids.size>1
    val enabled=reorderable && vm.request==null
    val scroll=vm.scroll("directory-true")
    val heights=remember { mutableMapOf<String,Int>() }
    var drag by remember(ids,query,enabled) { mutableStateOf<ProfileDrag?>(null) }
    drag?.let { EdgeScroll(it,scroll) }
    for((i,p) in rows.withIndex())key(p.id) {
        val selected=split && p.id==vm.here.profile
        val moving=drag?.index==i
        Column(Modifier.fillMaxWidth().onSizeChanged { heights[p.id]=it.height }
            .zIndex(if(moving)1f else 0f)
            .graphicsLayer { translationY=drag?.shift(i,scroll) ?: 0f }
            .then(if(moving)Modifier.background(PopupColor,Shape) else Modifier)) {
            Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
                if(!tv && !p.direct && reorderable) {
                    Box(Modifier.width(if(split)40.dp else 48.dp).height(64.dp)
                        .semantics { contentDescription="Перетащить ${p.name}" }
                        .pointerInput(ids,enabled,p.id) {
                            if(!enabled)return@pointerInput
                            detectVerticalDragGestures(
                                onDragStart={
                                    val sizes=ids.map { heights[it] ?: 0 }
                                    if(sizes.all { it>0 })drag=ProfileDrag(i,sizes,scroll.value)
                                },
                                onDragCancel={drag=null},
                                onDragEnd={
                                    val d=drag
                                    drag=null
                                    if(d!=null)vm.moveProfile(p.id,ids[dropIndex(d.heights,i,d.offset(scroll))])
                                }
                            ){change,amount->
                                change.consume()
                                drag?.let { it.delta+=amount; it.direction=amount }
                            }
                        },contentAlignment=Alignment.Center) {
                        I(R.drawable.i_gripvertical,if(moving)Accent else Muted,19)
                    }
                }
                Hit(Modifier.weight(1f).heightIn(min=when {tv->60;split->72;else->82}.dp),
                    "profile-"+p.id,"Открыть ${p.name}",selected,
                    onClick={vm.leave { vm.selectProfile(p.id,tv || split) }}) {
                    H(6)
                    if(!split && p.direct){I(R.drawable.i_lockkeyhole,Muted,16);H(12)}
                    I(p.icon,if(selected || p.connected) Accent else Secondary,if(split) 19 else 22);H(10)
                    Column(Modifier.weight(1f).padding(vertical=7.dp)) {
                        T(p.name,if(split) 15 else 16,Ink,550);V(4)
                        T(p.type,13,Muted)
                    }
                    if(!split && p.connected && !p.direct) T(p.latency.ms(),13,Good)
                    if(split && p.connected && !p.direct) Dot()
                    else if(p.direct && split) I(R.drawable.i_lockkeyhole,Muted,15)
                    else if(tv || !split && (p.direct || !reorderable)) I(R.drawable.i_chevronright,Muted,16)
                    H(4)
                }
                if(!split && !p.direct && reorderable) {
                    for(delta in listOf(-1,1)) {
                        val target=ids.getOrNull(i+delta)
                        val canMove=target!=null && enabled && drag==null
                        Hit(Modifier.size(48.dp),label=(if(delta<0)"Выше" else "Ниже")+" · "+p.name,
                            enabled=canMove,onClick={target?.let { vm.moveProfile(p.id,it) }}) {
                            Box(Modifier.fillMaxSize(),contentAlignment=Alignment.Center) {
                                I(if(delta<0)R.drawable.i_arrowup else R.drawable.i_arrowdown,if(canMove)Accent else Muted,19)
                            }
                        }
                    }
                }
            }
            if(!split)Line()
        }
    }
}
