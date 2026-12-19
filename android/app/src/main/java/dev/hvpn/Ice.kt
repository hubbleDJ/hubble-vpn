package dev.hvpn

import androidx.compose.foundation.*
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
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
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy

val Ink=Color(0xfff1f5fc)
val Secondary=Color(0xffadbbd0)
val Muted=Color(0xff95a7be)
val Accent=Color(0xffa3d4ff)
val Navy=Color(0xff0b2031)
val Good=Color(0xff73e0bb)
val Bad=Color(0xffffacaa)
val Hair=Color(0x1cc4d9fa)
val Deep=Color(0xff101827)
val CanvasColor=Color(0xff101624)
val MainPanel=Color(0xff151e2f)
val NavPanel=Color(0xff192234)
val PopupColor=Color(0xff192435)
val Rim=Color(0x2bb9d1f4)
val FocusRing=Color(0xffb2e3ff)
val Selected=SolidColor(Color(0xff263b54))
val Soft=SolidColor(Color(0xff263245))
val Shape=RoundedCornerShape(10.dp)
val PopupShape=RoundedCornerShape(16.dp)
val MenuShape=RoundedCornerShape(12.dp)
private val PrimaryFill=Color(0xff2b425d)
private val PrimaryDown=Color(0xff365473)
private val SecondaryDown=Color(0xff35445a)
private val QuietDown=Color(0xff2b3d55)
private val PrimaryText=Color(0xffdfedff)
private val SecondaryText=Color(0xffe2ebf7)
private val QuietText=Color(0xffc6d4e7)
private val DisabledFill=Color(0xff283549)
private val DisabledText=Color(0xff8da0b8)
private val ActionInk=compositionLocalOf { Color.Unspecified }
private val QuietAction=compositionLocalOf { false }

val Inter=FontFamily(Font(R.font.inter))
val Mono=FontFamily(Font(R.font.mono))
val Model=staticCompositionLocalOf<ScreenModel> { error("Missing screen model") }
val TV=compositionLocalOf { false }
val Wide=compositionLocalOf { false }
val ShortEditor=compositionLocalOf { false }
val Compact=compositionLocalOf { false }
val Split=compositionLocalOf { false }
private val DialogTitle=compositionLocalOf { false }

@Composable private fun textTint(color:Color)=if(color==Bad || color==Good) color else ActionInk.current.takeOrElse { color }

@Composable fun T(s:String, size:Int=15, color:Color=Ink, weight:Int=450, mod:Modifier=Modifier,
                  mono:Boolean=false, lines:Int=Int.MAX_VALUE) {
    Text(s,mod,textTint(color),fontSize=if(DialogTitle.current) 20.sp else size.sp,
        fontFamily=if(mono) Mono else Inter,fontWeight=FontWeight(if(DialogTitle.current) 580 else weight),lineHeight=if(DialogTitle.current) 26.sp else (size*1.32).sp,
        letterSpacing=if(mono) 0.sp else (-size*0.019).sp, maxLines=lines,overflow=TextOverflow.Ellipsis,
        style=TextStyle(fontFeatureSettings="tnum"))
}
@Composable fun I(id:Int,color:Color=Secondary,size:Int=20) {
    Icon(painterResource(id),null,Modifier.size(size.dp),tint=textTint(color))
}
@Composable fun Logo(size:Int=28) = Image(painterResource(R.drawable.hvpn),null,Modifier.size(size.dp))
@Composable fun Wordmark(mod:Modifier=Modifier) {
    val label=androidx.compose.ui.text.buildAnnotatedString {
        append("Hubble ")
        pushStyle(androidx.compose.ui.text.SpanStyle(color=Color(0xffacc6e7),fontWeight=FontWeight(510)))
        append("VPN")
        pop()
    }
    Text(label,mod,color=Ink,fontSize=16.sp,fontFamily=Inter,fontWeight=FontWeight(650),letterSpacing=(-.35).sp)
}
@Composable fun V(dp:Int=12) = Spacer(Modifier.height(dp.dp))
@Composable fun H(dp:Int=8) = Spacer(Modifier.width(dp.dp))
@Composable fun Line() = HorizontalDivider(color=Hair,thickness=0.8.dp)
@Composable fun Dot(on:Boolean=true,size:Int=6) {
    Box(Modifier.size(size.dp).background(if(on) Good else Muted,
        androidx.compose.foundation.shape.CircleShape))
}

enum class Panel { MAIN, SIDE, NAV }
@Composable fun Pane(mod:Modifier=Modifier, kind:Panel=Panel.MAIN, content:@Composable BoxScope.()->Unit) {
    val delta=(44-Model.current.transparency)*.0046f
    val base=if(kind==Panel.MAIN) MainPanel else NavPanel
    val alpha=when(kind) { Panel.MAIN->.80f; Panel.NAV->.85f; Panel.SIDE->.82f }
    Box(mod.clip(PopupShape).background(base.copy(alpha=(alpha+delta).coerceIn(0f,1f)))
        .border(1.dp,Rim,PopupShape),content=content)
}

@Composable fun Hit(mod:Modifier=Modifier, id:String="", label:String="", selected:Boolean=false,
                    button:Boolean=false, primary:Boolean=false, enabled:Boolean=true,
                    quiet:Boolean=false, onClick:()->Unit, content:@Composable RowScope.()->Unit) {
    val vm=Model.current
    val tv=TV.current
    var focused by remember { mutableStateOf(false) }
    val focus=remember { FocusRequester() }
    val interactions=remember { MutableInteractionSource() }
    val pressed by interactions.collectIsPressedAsState()
    val fill=when {
        !enabled && button && !quiet -> DisabledFill
        primary -> if(pressed) PrimaryDown else PrimaryFill
        quiet -> if(pressed) QuietDown else Color.Transparent
        button -> if(pressed) SecondaryDown else Soft.value
        selected && pressed -> PrimaryDown
        selected || pressed -> Selected.value
        else -> Color.Transparent
    }
    val ink=when {
        !button -> Color.Unspecified
        !enabled -> DisabledText
        quiet -> QuietText
        primary -> PrimaryText
        else -> SecondaryText
    }
    val shape=if(selected) MenuShape else Shape
    if(tv && id.isNotEmpty() && vm.target==id && enabled) {
        val input=LocalInputModeManager.current
        val window=LocalWindowInfo.current
        LaunchedEffect(id,vm.here,window.isWindowFocused) {
            if(!window.isWindowFocused) return@LaunchedEffect
            input.requestInputMode(androidx.compose.ui.input.InputMode.Keyboard)
            withFrameNanos { }
            if(vm.target==id && focus.requestFocus()) vm.target=""
        }
    }
    Row(mod.heightIn(min=if(tv) 34.dp else 48.dp)
        .alpha(if(enabled || button) 1f else .54f)
        .then(if(focused) Modifier.border(if(tv) 3.dp else 2.dp,FocusRing,shape) else Modifier)
        .padding(if(tv) 3.dp else 0.dp)
        .clip(shape).background(fill)
        .focusRequester(focus).onFocusChanged {
            focused=it.isFocused
            if(it.isFocused && tv) vm.hint=label
        }.semantics {
            if(label.isNotBlank()) contentDescription=label
            if(selected) this.selected=true
        }.clickable(interactionSource=interactions,indication=null,enabled=enabled,role=Role.Button,onClick=onClick),
        verticalAlignment=Alignment.CenterVertically,horizontalArrangement=if(button) Arrangement.Center else Arrangement.Start) {
        CompositionLocalProvider(ActionInk provides ink) { content() }
    }
}

@Composable fun Btn(text:String,icon:Int?=null,mod:Modifier=Modifier,primary:Boolean=false,
                    id:String="",size:Int=14,enabled:Boolean=true,quiet:Boolean=QuietAction.current,click:()->Unit) {
    Hit(mod.heightIn(min=if(TV.current) 46.dp else 48.dp),id,text,button=true,
        primary=primary,enabled=enabled,quiet=quiet,onClick=click) {
        H(7)
        if(icon!=null){ I(icon,Ink,17);H(6) }
        T(text,size,Ink,if(primary) 600 else 500, Modifier.weight(1f,fill=false))
        H(7)
    }
}
@Composable fun Tool(icon:Int,label:String,color:Color=Secondary,id:String="",click:()->Unit) {
    Hit(Modifier.size(if(TV.current) 40.dp else 48.dp),id,label,onClick=click) {
        Box(Modifier.fillMaxSize(),contentAlignment=Alignment.Center){ I(icon,color,21) }
    }
}
@Composable fun Link(text:String,icon:Int?=R.drawable.i_arrowupright,click:()->Unit) {
    Hit(label=text,onClick=click) {
        T(text,14,Accent,500,Modifier.weight(1f,false)); if(icon!=null){H(5);I(icon,Accent,15)}
    }
}
@Composable fun Field(value:String,hint:String,mod:Modifier=Modifier,mono:Boolean=false,
                      icon:Int=R.drawable.i_search,change:(String)->Unit) {
    var focused by remember { mutableStateOf(false) }
    Row(mod.heightIn(min=if(TV.current) 44.dp else 48.dp).background(Deep,Shape)
        .border(if(focused) 1.5.dp else 1.dp,if(focused) FocusRing else Hair,Shape).padding(horizontal=12.dp),
        verticalAlignment=Alignment.CenterVertically) {
        I(icon,Muted,18);H(9)
        BasicTextField(value,change,Modifier.weight(1f).onFocusChanged { focused=it.isFocused }
            .heightIn(min=if(TV.current) 40.dp else 48.dp).semantics {contentDescription=hint},
            singleLine=true,cursorBrush=SolidColor(Accent),
            textStyle=TextStyle(color=Ink,fontSize=15.sp,fontFamily=if(mono) Mono else Inter),
            decorationBox={ inner -> Box(contentAlignment=Alignment.CenterStart) {
                if(value.isEmpty()) T(hint,14,Muted,lines=1)
                inner()
            } })
        if(value.isNotEmpty()) Tool(R.drawable.i_circlex,"Очистить") { change("") }
    }
}
@Composable fun Scroll(mod:Modifier=Modifier,key:String=Model.current.here.toString(),
                       body:@Composable ColumnScope.()->Unit) {
    Column(mod.verticalScroll(Model.current.scroll(key)),content=body)
}


@Composable fun Backdrop(id:Int, radius:Int) {
    val view=LocalView.current
    if(android.os.Build.VERSION.SDK_INT>=31 && view.isHardwareAccelerated) {
        // Kit textures already include most of the softness in the reference.
        Image(painterResource(id),null,Modifier.fillMaxSize().blur((radius*.12f).dp),contentScale=ContentScale.Crop)
    } else {
        val res=LocalContext.current.resources
        val source=remember(id) { android.graphics.BitmapFactory.decodeResource(res,id) }
        val levels=remember(id) { mutableMapOf<Int,ImageBitmap>() }
        val image=levels.getOrPut(radius/8) {
            val factor=1+radius/8*3
            android.graphics.Bitmap.createScaledBitmap(source,source.width/factor,source.height/factor,true).asImageBitmap()
        }
        Image(image,null,Modifier.fillMaxSize(),contentScale=ContentScale.Crop,filterQuality=FilterQuality.Medium)
    }
}

// Keep Material's focus, IME handling, action wrapping and secure window flags.
@Composable internal fun HubbleDialog(
    onDismissRequest:()->Unit,
    confirmButton:@Composable ()->Unit,
    dismissButton:(@Composable ()->Unit)?=null,
    title:@Composable ()->Unit,
    text:(@Composable ()->Unit)?=null,
    securePolicy:SecureFlagPolicy=SecureFlagPolicy.Inherit,
    wide:Boolean=false
) {
    AlertDialog(
        onDismissRequest=onDismissRequest,
        properties=DialogProperties(securePolicy=securePolicy,decorFitsSystemWindows=false,usePlatformDefaultWidth=!wide),
        modifier=Modifier.safeDrawingPadding().then(if(wide) Modifier.width(560.dp).heightIn(max=490.dp) else Modifier).border(1.dp,Rim,PopupShape),
        shape=PopupShape,containerColor=PopupColor,tonalElevation=0.dp,
        title={ CompositionLocalProvider(DialogTitle provides true) { title() } },
        text=text,
        confirmButton=confirmButton,
        dismissButton=if(dismissButton==null) null else ({
            CompositionLocalProvider(QuietAction provides true) { dismissButton() }
        })
    )
}

@Composable internal fun HubbleMenu(expanded:Boolean,onDismissRequest:()->Unit,content:@Composable ColumnScope.()->Unit) {
    DropdownMenu(expanded=expanded,onDismissRequest=onDismissRequest,shape=MenuShape,
        containerColor=PopupColor,tonalElevation=0.dp,shadowElevation=0.dp,
        border=BorderStroke(1.dp,Rim),content=content)
}

@Composable internal fun MenuChoice(label:String,current:Boolean,onClick:()->Unit) {
    DropdownMenuItem(text={T(label,14,if(current) Accent else Ink)},onClick=onClick,
        modifier=Modifier.padding(horizontal=8.dp).heightIn(min=48.dp)
            .clip(MenuShape).background(if(current) Selected.value else Color.Transparent)
            .semantics {selected=current})
}

@Composable internal fun HubbleField(
    value:String, onValueChange:(String)->Unit, modifier:Modifier=Modifier,
    singleLine:Boolean=false, minLines:Int=1, maxLines:Int=if(singleLine) 1 else Int.MAX_VALUE,
    keyboardOptions:androidx.compose.foundation.text.KeyboardOptions=androidx.compose.foundation.text.KeyboardOptions.Default,
    visualTransformation:androidx.compose.ui.text.input.VisualTransformation=androidx.compose.ui.text.input.VisualTransformation.None,
    label:(@Composable ()->Unit)?=null, placeholder:(@Composable ()->Unit)?=null
) {
    OutlinedTextField(value,onValueChange,modifier,singleLine=singleLine,minLines=minLines,maxLines=maxLines,
        keyboardOptions=keyboardOptions,visualTransformation=visualTransformation,label=label,placeholder=placeholder,
        shape=Shape,colors=OutlinedTextFieldDefaults.colors(focusedContainerColor=Deep,unfocusedContainerColor=Deep,
            focusedBorderColor=FocusRing,unfocusedBorderColor=Rim))
}
