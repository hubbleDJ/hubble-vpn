package dev.hvpn

import android.app.Application
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.RemoteViews
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.*

internal data class WidgetRow(val id:String,val name:String,val icon:Int,val detail:String,val latency:String,
    val active:Boolean,val failed:Boolean,val connected:Boolean,val direct:Boolean,val login:Boolean,val busy:Boolean,val empty:Boolean)
internal data class WidgetModel(val rows:List<WidgetRow>,val autoCount:Int,val autoActive:Boolean,
    val autoReady:Boolean,val autoBusy:Boolean)

private fun String.displayName()=if(contains("://") || contains("-----BEGIN"))"VPN" else
    take(90).filterNot { it.isISOControl() }

internal fun Snapshot.widgetModel(request:Request?,startedByAuto:Boolean=false):WidgetModel {
    val busy=request?.takeIf { it.command in listOf(Command.CONNECT,Command.RECONNECT,Command.DISCONNECT) }?.profile
    val rows=profiles.map { p ->
        val text=when {
            p.id==busy -> if(request.command==Command.DISCONNECT)"Отключение…" else "Подключение…"
            p.connected && !p.direct && p.server!="—" -> p.server.displayName()
            !p.direct && !p.inUse && p.sources.isEmpty() -> "Нет конфигураций"
            !p.inUse && p.needsAuth -> "Требуется вход"
            else -> p.status
        }
        WidgetRow(p.id,p.name.displayName(),p.icon,text,p.latency.ms(),p.inUse,p.failed,
            p.connected,p.direct,p.needsAuth,p.id==busy,p.sources.isEmpty())
    }
    val waiting=startedByAuto && running && vpn.none { it.inUse } &&
        automatic.any { it.networkPaused } && autoRequests(true).isEmpty()
    return WidgetModel(rows,automatic.size,autoActive || waiting,automatic.any { it.direct } ||
        autoRequests(true).isNotEmpty(),automatic.any { it.id==busy })
}

open class VpnWidget:AppWidgetProvider() {
    override fun onUpdate(context:Context,manager:AppWidgetManager,ids:IntArray)=refresh(context)
    override fun onAppWidgetOptionsChanged(context:Context,manager:AppWidgetManager,id:Int,options:Bundle)=refresh(context)
    override fun onDeleted(context:Context,ids:IntArray) {
        val prefs=context.getSharedPreferences("widget",0).edit()
        ids.forEach { prefs.remove(it.toString()) }
        prefs.apply()
    }
    override fun onReceive(context:Context,intent:Intent) {
        if(intent.action!=Widgets.PAGE) return super.onReceive(context,intent)
        val id=intent.getIntExtra("widget",-1)
        context.getSharedPreferences("widget",0).edit().putInt(id.toString(),intent.getIntExtra("page",0)).apply()
        refresh(context)
    }
    private fun refresh(context:Context) {
        val pending=goAsync()
        val app=context.applicationContext as Application
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val backend=createClient(app) as Backend
                backend.loadForWidgets()
                Widgets.update(app,backend.snapshots.value.widgetModel(backend.currentCommand.value,backend.autoStartedTunnel))
            } finally {pending.finish()}
        }
    }
}

class AutoWidget:VpnWidget()

// Keep permission and authentication prompts on the foreground user gesture.
// The exported launcher activity never interprets external VPN commands.
class WidgetActionActivity:ComponentActivity() {
    private val consent=registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if(it.resultCode==RESULT_OK)dispatch() else finish()
    }
    override fun onCreate(savedInstanceState:Bundle?) {
        super.onCreate(savedInstanceState)
        if(savedInstanceState!=null)return
        val permission=VpnService.prepare(this)
        if(permission!=null) {
            if(intent.getStringExtra("op") in listOf("stop","off")) {
                val backend=createClient(application) as Backend
                CoroutineScope(Dispatchers.IO).launch {
                    backend.sync()
                    Widgets.update(application,backend.snapshots.value.widgetModel(null,backend.autoStartedTunnel))
                }
                finish()
            } else consent.launch(permission)
        } else dispatch()
    }
    private fun dispatch() {
        val op=intent.getStringExtra("op")
        val profile=intent.getStringExtra("profile")
        if(intent.getBooleanExtra("login",false) && profile!=null) {
            (createClient(application) as Backend).requestLogin(Request(
                if(op=="restart")Command.RECONNECT else Command.CONNECT,profile))
            startActivity(Widgets.open(this))
        } else {
            startForegroundService(Intent(this,TunnelService::class.java).setAction(Widgets.COMMAND)
                .putExtra("op",op).putExtra("profile",profile))
        }
        finish()
    }
}

internal object Widgets {
    const val COMMAND="dev.hvpn.WIDGET_COMMAND"
    const val PAGE="dev.hvpn.WIDGET_PAGE"
    private const val accent=0xFF85CDFF.toInt()
    private const val muted=0xFFB4C3D7.toInt()
    private const val warning=0xFFFFBB86.toInt()
    private const val flags=PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    private fun AppWidgetManager.ids(app:Context,mini:Boolean)=getAppWidgetIds(
        ComponentName(app,if(mini)AutoWidget::class.java else VpnWidget::class.java))
    fun installed(app:Context)=AppWidgetManager.getInstance(app).run {ids(app,false).isNotEmpty() || ids(app,true).isNotEmpty()}
    fun open(app:Context)=Intent(app,MainActivity::class.java).setAction(MainActivity.PROFILES)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
    private fun action(app:Context,op:String,id:String?=null,login:Boolean=false):PendingIntent {
        val uri=Uri.Builder().scheme("hvpn").authority("widget").appendPath(op).appendPath(id.orEmpty()).build()
        return PendingIntent.getActivity(app,0,Intent(app,WidgetActionActivity::class.java)
            .setData(uri).putExtra("op",op).putExtra("profile",id).putExtra("login",login),flags)
    }
    private fun RemoteViews.tint(view:Int,color:Int)=setInt(view,"setColorFilter",color)
    private fun RemoteViews.show(view:Int,visible:Boolean)=setViewVisibility(view,if(visible)View.VISIBLE else View.GONE)

    @Synchronized fun update(app:Application,model:WidgetModel) {
        val manager=AppWidgetManager.getInstance(app)
        for(mini in listOf(false,true))for(id in manager.ids(app,mini)) {
            // A launcher can remove a widget during an update.
            try {
                val options=manager.getAppWidgetOptions(id)
                manager.updateAppWidget(id,render(app,model,id,mini,options))
            } catch(_:IllegalArgumentException) { continue }
              catch(_:SecurityException) { continue }
        }
    }

    private fun render(app:Context,m:WidgetModel,id:Int,mini:Boolean,options:Bundle):RemoteViews {
        val open=PendingIntent.getActivity(app,9,open(app),flags)
        val auto=when {
            m.autoBusy -> open
            m.autoActive -> action(app,"off")
            m.autoReady -> action(app,"on")
            else -> open
        }
        val label=when {
            m.autoBusy -> "В процессе…"
            m.autoActive -> "Отключить"
            m.autoReady -> "Включить"
            m.autoCount>0 -> "Открыть"
            else -> "Настроить"
        }
        val view=RemoteViews(app.packageName,if(mini)R.layout.auto_widget else R.layout.vpn_widget)
        view.tint(R.id.widget_power,when {m.autoBusy->warning;m.autoActive->accent;else->muted})
        view.setContentDescription(R.id.widget_power,"$label · автоподключение")
        if(mini) {
            view.setTextViewText(R.id.widget_count,label+if(m.autoCount>0)" · ${m.autoCount}" else "")
            view.setOnClickPendingIntent(R.id.widget_auto,auto)
            return view
        }
        view.setOnClickPendingIntent(R.id.widget_power,auto)
        view.setOnClickPendingIntent(R.id.widget_open,open)
        val vpn=m.rows.filterNot { it.direct }
        view.setTextViewText(R.id.widget_count,"${vpn.count {it.connected}} из ${vpn.size}")
        view.show(R.id.widget_empty,vpn.isEmpty())
        view.setOnClickPendingIntent(R.id.widget_empty,open)
        val landscape=app.resources.configuration.orientation==Configuration.ORIENTATION_LANDSCAPE
        val height=options.getInt(if(landscape)AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT
            else AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT,250)
        val width=options.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH,280)
        val capacity=if(m.rows.size*54+56<=height) m.rows.size.coerceIn(1,8)
            else ((height-100)/54).coerceIn(1,8)
        val pages=((m.rows.size+capacity-1)/capacity).coerceAtLeast(1)
        val page=app.getSharedPreferences("widget",0).getInt(id.toString(),0).coerceIn(0,pages-1)
        view.removeAllViews(R.id.widget_list)
        view.show(R.id.widget_pages,pages>1)
        view.setTextViewText(R.id.widget_position,"${page+1} / $pages")
        for((button,to) in listOf(R.id.widget_prev to (page+pages-1)%pages,R.id.widget_next to (page+1)%pages)) {
            val intent=Intent(app,VpnWidget::class.java).setAction(PAGE)
                .setData(Uri.parse("hvpn://page/$id/$button")).putExtra("widget",id).putExtra("page",to)
            view.setOnClickPendingIntent(button,PendingIntent.getBroadcast(app,0,intent,flags))
        }
        for(p in m.rows.drop(page*capacity).take(capacity)) {
            val row=RemoteViews(app.packageName,R.layout.widget_row)
            val color=when {p.failed || p.busy ->warning;p.connected->accent;else->muted}
            row.setImageViewResource(R.id.widget_icon,p.icon)
            row.tint(R.id.widget_icon,color)
            row.setTextViewText(R.id.widget_name,p.name)
            row.setTextViewText(R.id.widget_status,p.detail)
            row.setTextColor(R.id.widget_status,color)
            row.setTextViewText(R.id.widget_ping,p.latency)
            row.show(R.id.widget_ping,width>=240)
            row.show(R.id.widget_retry,p.connected && !p.direct && !p.busy)
            row.setOnClickPendingIntent(R.id.widget_retry,action(app,"restart",p.id,p.login))
            row.setImageViewResource(R.id.widget_toggle,when {
                p.direct->R.drawable.i_link
                p.empty && !p.active->R.drawable.i_chevronright
                p.active->R.drawable.i_pause
                else->R.drawable.i_play
            })
            row.tint(R.id.widget_toggle,if(p.active || p.busy)muted else accent)
            val title=when {p.direct || p.busy || p.empty && !p.active->"Открыть";p.active->"Отключить";else->"Подключить"}
            row.setContentDescription(R.id.widget_toggle,"$title · ${p.name}")
            row.setOnClickPendingIntent(R.id.widget_toggle,when {
                p.direct || p.busy || p.empty && !p.active -> open
                p.active -> action(app,"stop",p.id)
                else -> action(app,"connect",p.id,p.login)
            })
            row.setOnClickPendingIntent(R.id.widget_name,open)
            row.setOnClickPendingIntent(R.id.widget_status,open)
            view.addView(R.id.widget_list,row)
        }
        return view
    }
}
