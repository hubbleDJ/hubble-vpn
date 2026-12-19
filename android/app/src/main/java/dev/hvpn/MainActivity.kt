package dev.hvpn

import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch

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

import android.content.res.Configuration
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowInfoTracker
import kotlinx.coroutines.flow.map

class MainActivity : ComponentActivity() {
    companion object { const val PROFILES="dev.hvpn.SHOW_PROFILES" }
    override fun onNewIntent(intent:android.content.Intent) {
        super.onNewIntent(intent)
        // The notification opens controls. Intents never execute VPN commands.
        if(intent.action==PROFILES && !model.client.demo)model.leave {model.section(Page.HOME)}
    }
    private val model by viewModels<ScreenModel>()
    private val permission=registerForActivityResult(androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult()){
        model.approval(it.resultCode==RESULT_OK)
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if(!model.client.demo)lifecycleScope.launch {
            repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.STARTED) {
                while(true) {
                    model.updates.check(automatic=true)
                    kotlinx.coroutines.delay(15*60*1000L)
                }
            }
        }
        // The renderer chooses whether to clear transparent pixels on first attach.
        // Switching the format later can leave the previous screen behind the panels.
        window.setFormat(android.graphics.PixelFormat.TRANSLUCENT)
        enableEdgeToEdge(androidx.activity.SystemBarStyle.dark(0),androidx.activity.SystemBarStyle.dark(0))
        val preview=BuildConfig.DEBUG && model.client.demo
        if(preview && savedInstanceState==null) model.fixture(intent.getIntExtra("scenario",0))
        val television=resources.configuration.uiMode and Configuration.UI_MODE_TYPE_MASK == Configuration.UI_MODE_TYPE_TELEVISION ||
            (BuildConfig.DEBUG && intent.getBooleanExtra("tv",false))
        if(television) {
            androidx.core.view.WindowCompat.getInsetsController(window,window.decorView)
                .hide(androidx.core.view.WindowInsetsCompat.Type.systemBars())
            model.focus()
        }
        val hinges=WindowInfoTracker.getOrCreate(this).windowLayoutInfo(this).map { info ->
            info.displayFeatures.filterIsInstance<FoldingFeature>().firstOrNull {
                it.isSeparating || it.occlusionType==FoldingFeature.OcclusionType.FULL
            }
        }
        setContent {
            model.vpnApproval?.let { intent ->
                LaunchedEffect(intent) {
                    model.vpnApproval=null
                    try {permission.launch(intent)} catch (_:android.content.ActivityNotFoundException){model.approval(false)}
                }
            }
            val hinge by hinges.collectAsState(null)
            val density=LocalDensity.current
            val bounds=hinge?.bounds
            val wallpaper=model.systemWallpaper
            val canBlur=wallpaper && useSystemWallpaper(window,model.blur)
            val background=if(wallpaper) Modifier.wallpaperShade(!canBlur && model.blur>0)
                else Modifier.background(CanvasColor)
            BoxWithConstraints(Modifier.fillMaxSize().then(background)) {
                val inset=with(density) {
                    when {
                        bounds==null -> PaddingValues()
                        hinge?.orientation==FoldingFeature.Orientation.VERTICAL ->
                            if(bounds.left>constraints.maxWidth-bounds.right)
                                PaddingValues(end=(constraints.maxWidth-bounds.left).toDp())
                            else PaddingValues(start=bounds.right.toDp())
                        else -> if(bounds.top>constraints.maxHeight-bounds.bottom)
                            PaddingValues(bottom=(constraints.maxHeight-bounds.top).toDp())
                            else PaddingValues(top=bounds.bottom.toDp())
                    }
                }
                val tvDensity=if(television) Density((constraints.maxHeight/540f).coerceIn(1f,4f),density.fontScale) else density
                CompositionLocalProvider(Model provides model,TV provides television,LocalDensity provides tvDensity,
                    LocalWallpaperBlur provides canBlur) {
                    MaterialTheme(colorScheme=darkColorScheme(primary=Accent,onPrimary=Navy,surface=PopupColor,surfaceContainer=PopupColor,surfaceContainerHigh=PopupColor,onSurface=Ink,onSurfaceVariant=Secondary,outline=Rim,error=Bad,background=CanvasColor)) {
                        Shell(Modifier.padding(inset))
                    }
                }
            }
        }
    }
}
// System icons are white even when the home wallpaper is very light.
@Composable private fun Modifier.wallpaperShade(extraShade:Boolean):Modifier {
    val status=WindowInsets.statusBars
    val navigation=WindowInsets.navigationBars
    val shade=Color(0xff0b1120)
    return drawBehind {
        if(extraShade) drawRect(shade.copy(alpha=.24f))
        val top=status.getTop(this).toFloat()
        val bottom=navigation.getBottom(this).toFloat()
        if(top>0) drawRect(Brush.verticalGradient(
            0f to shade.copy(.6f), .5f to shade.copy(.5f), 1f to Color.Transparent, endY=top*2))
        if(bottom>0) drawRect(Brush.verticalGradient(
            0f to Color.Transparent, .5f to shade.copy(.5f), 1f to shade.copy(.6f),
            startY=size.height-bottom*2, endY=size.height))
    }
}

private val menuPages=listOf(Page.HOME,Page.PROFILES,Page.LIBRARY,Page.SETS,Page.CATALOG,Page.HISTORY)
@Composable private fun menu()=if(Model.current.client.demo) menuPages-Page.LIBRARY else menuPages
private val labels=listOf("Обзор","Профили","Источники","Правила","Каталог","Журнал")
private val icons=listOf(R.drawable.i_layoutgrid,R.drawable.i_layers,R.drawable.i_link,R.drawable.i_waypoints,R.drawable.i_globe,R.drawable.i_history)
@Composable private fun NavItem(page:Page,mod:Modifier,showLabel:Boolean=false) {
    val index=menuPages.indexOf(page)
    val vm=Model.current
    val selected=vm.here.page.section==page.section
    val c=if(selected) Accent else Secondary
    Hit(mod,label=labels[index],onClick={vm.leave { vm.section(page) }}) {
        Column(Modifier.fillMaxSize().semantics {this.selected=selected}
            .background(if(selected) Selected.value else Color.Transparent,Shape),
            Arrangement.Center,Alignment.CenterHorizontally) {
            I(icons[index],c,if(Wide.current) 21 else 22)
            if(showLabel){ V(4); T(labels[index],if(Compact.current || !vm.client.demo) 11 else 12,c,500,lines=1) }
        }
    }
}
@Composable private fun Rail() {
    val vm=Model.current
    val tv=TV.current
    Pane(Modifier.width(if(tv) 57.dp else 63.dp).fillMaxHeight(),Panel.NAV) {
        BoxWithConstraints(Modifier.fillMaxSize()) {
            val height=maxHeight
            val roomy=height>=632.dp
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min=height)
                .padding(vertical=if(tv) 14.dp else 20.dp,horizontal=7.dp),horizontalAlignment=Alignment.CenterHorizontally) {
                Logo(if(tv) 31 else 36); V(if(tv || !roomy) 12 else 22);Line();V(12)
                for(item in menu()){NavItem(item,Modifier.size(if(tv) 43.dp else 48.dp)); V(if(tv || !roomy) 7 else 16)}
                Spacer(Modifier.weight(1f))
                if(!tv && roomy) { T("HVPN",11,Muted,600,Modifier.rotate(-90f));V(44) }
                Line();V(10); Tool(R.drawable.i_settings,if(vm.client.demo) "Оформление" else "Настройки",if(vm.here.page==Page.STYLE) Accent else Secondary){vm.leave { vm.open(Page.STYLE) }}
            }
        }
    }
}

@Composable private fun Shell(mod:Modifier) {
    val vm=Model.current
    val tv=TV.current
    val page=vm.here.page
    BackHandler(vm.canBack) { vm.up() }
    BoxWithConstraints(mod.fillMaxSize()) {
        val wide=tv || maxWidth>=600.dp
        // Keep the same input node throughout the IME animation on a landscape phone.
        val shortEditor=!tv && page==Page.DOMAIN && wide && maxHeight<500.dp
        val split= !shortEditor && (tv || (maxWidth>=760.dp && (LocalDensity.current.fontScale<=1.35f || maxWidth>=900.dp))) && (page.section==1 || page.section==2 || page.section==Page.LIBRARY.section) &&
            !(tv && page in listOf(Page.EDIT,Page.DOMAIN))
        val compact=!tv && !wide && (maxWidth<368.dp || LocalDensity.current.fontScale>1.1f)
        CompositionLocalProvider(Wide provides wide,Split provides split,Compact provides compact,ShortEditor provides shortEditor) {
            val bg=if(tv) R.drawable.tv else if(wide) R.drawable.inner else R.drawable.cover
            if(!vm.systemWallpaper) Backdrop(bg,vm.blur)
            val margin=if(tv) Modifier.padding(horizontal=maxWidth*.05f,vertical=maxHeight*.051f).imePadding()
                else Modifier.safeDrawingPadding().padding(horizontal=if(wide) 12.dp else 9.dp,vertical=if(wide) 10.dp else 6.dp)
            Row(Modifier.fillMaxSize().then(margin),Arrangement.Center) {
                if(wide && !shortEditor) { Rail(); H(if(tv) 14 else 11) }
                if(split) { Side(); H(if(tv) 11 else 10) }
                Column(Modifier.weight(1f).widthIn(max=1120.dp)) {
                    Pane(Modifier.fillMaxWidth().weight(1f)) {
                        Column(Modifier.fillMaxSize().padding(horizontal=if(tv) 21.dp else if(wide) 22.dp else 15.dp,
                            vertical=if(tv) 15.dp else if(shortEditor) 4.dp else 12.dp)) {
                            Box(Modifier.weight(1f).fillMaxWidth()) {
                                if(page==Page.HOME) Home() else Details()
                            }
                            if(tv) {
                                V(6)
                                Row(verticalAlignment=Alignment.CenterVertically) {
                                    if(vm.client.demo){ T("Демо",12,Accent);H(10) }
                                    T("OK",12,Secondary,500,Modifier.background(Hair,Shape).padding(6.dp,3.dp))
                                    H(); T(vm.hint.ifBlank{"Выбрать"},13,Muted,mod=Modifier.weight(1f),lines=1)
                                    I(R.drawable.i_cornerdownleft,Muted,15);H()
                                    T(if(vm.here.expanded!=null && page==Page.HOME) "К списку" else "Назад",13,Muted)
                                }
                            }
                        }
                    }
                    if(!wide && page!=Page.DOMAIN) {
                        V(10)
                        val pages=menu()
                        val active=pages.indexOfFirst { it.section==page.section }
                        val showLabels=vm.client.demo || this@BoxWithConstraints.maxWidth.value>=368*LocalDensity.current.fontScale
                        val inset=if(compact || !vm.client.demo) 2.dp else 6.dp
                        val weights=pages.map { item->when {
                            !showLabels || vm.client.demo -> 1f
                            item==Page.LIBRARY -> 1.24f
                            item==Page.HOME -> .8f
                            else -> 1f
                        } }
                        Pane(Modifier.fillMaxWidth().height(if(showLabels) 72.dp else 60.dp),Panel.NAV) {
                            Row(Modifier.padding(horizontal=inset,vertical=6.dp)) {
                                pages.forEachIndexed { index,item-> NavItem(item,Modifier.weight(weights[index]).fillMaxHeight(),showLabels) }
                            }
                            Box(Modifier.fillMaxWidth().height(2.dp).drawBehind {
                                if(active>=0) drawRect(Accent,androidx.compose.ui.geometry.Offset(
                                    inset.toPx()+(size.width-2*inset.toPx())*(weights.take(active).sum()+weights[active]/2)/weights.sum()-13.dp.toPx(),0f),
                                    androidx.compose.ui.geometry.Size(26.dp.toPx(),size.height))
                            })
                        }
                    }
                }
            }
            vm.discard?.let { exit -> HubbleDialog(onDismissRequest={vm.discard=null},
                title={T("Отменить изменения?",19)},text={T("Несохранённые правки будут потеряны.")},
                confirmButton={Btn("Отменить правки"){vm.discard=null; exit()}},
                dismissButton={Btn("Остаться"){vm.discard=null}}) }
            vm.loginRequest?.let { LoginDialog(vm,it) }
            vm.error?.let { msg -> HubbleDialog(onDismissRequest={vm.error=null},title={T("Не удалось выполнить действие",19)},
                text={T(msg)},confirmButton={Btn("Закрыть"){vm.error=null}}) }
        }
    }
}
