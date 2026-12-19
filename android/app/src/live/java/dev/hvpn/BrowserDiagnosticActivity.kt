package dev.hvpn

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.*
import android.view.Gravity
import android.webkit.*
import android.widget.*
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.WebViewFeature
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.util.concurrent.atomic.AtomicInteger

/** Dedicated process. Never touch the app's WebView, cookies or proxy settings. */
class BrowserDiagnosticActivity:Activity() {
    private val timer=Handler(Looper.getMainLooper())
    private var page:WebView?=null
    private val errors=AtomicInteger()
    private var finished=false
    private var loaded=false
    private var domains=emptyList<String>()
    private companion object { var initialized=false }
    private fun allowed(uri:Uri):Boolean {
        val host=uri.host?.lowercase() ?: return false
        return uri.scheme=="https" && uri.port==-1 && uri.userInfo==null &&
            domains.any {host==it || host.endsWith(".$it")}
    }
    private fun done(text:String){
        if(finished || isDestroyed)return
        finished=true
        setResult(RESULT_OK,Intent().putExtra("report",text))
        finish()
    }
    override fun onCreate(state:Bundle?){
        super.onCreate(state)
        setContentView(TextView(this).apply {
            text="Проверяем страницу в изолированном браузере…\n\nНазад — отменить"
            setBackgroundColor(Color.rgb(18,27,43))
            gravity=Gravity.CENTER
            setPadding(36,32,36,32)
        })
        timer.postDelayed({done("Время ожидания браузера истекло")},17000)
        try {
            val ticket=JSONObject(intent.getStringExtra("ticket") ?: error("ticket"))
            val port=ticket.getInt("Port")
            val names=ticket.getJSONArray("Domains")
            domains=List(names.length()){names.getString(it)}
            val url=ticket.getString("URL")
            require(port in 1024..65535 && allowed(Uri.parse(url)))
            if(!initialized){ WebView.setDataDirectorySuffix("diagnostic");initialized=true }
            check(WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE))
            // No direct fallback, including for implicit bypasses like localhost.
            val config=ProxyConfig.Builder().addProxyRule("http://127.0.0.1:$port").removeImplicitRules().build()
            ProxyController.getInstance().setProxyOverride(config,mainExecutor){
                if(!finished && !isFinishing && !isDestroyed) {
                    runCatching { open(url) }.onFailure { done("Не удалось открыть браузер") }
                }
            }
        } catch(_:Exception){done("Изолированный WebView недоступен на этом устройстве")}
          catch(_:LinkageError){done("На устройстве отсутствует WebView")}
    }
    @SuppressLint("SetJavaScriptEnabled")
    private fun open(url:String){
        val view=WebView(this)
        page=view
        CookieManager.getInstance().apply { setAcceptCookie(false);setAcceptThirdPartyCookies(view,false) }
        view.settings.apply {
            allowFileAccess=false
            allowContentAccess=false
            cacheMode=WebSettings.LOAD_NO_CACHE
            domStorageEnabled=false
            mixedContentMode=WebSettings.MIXED_CONTENT_NEVER_ALLOW
            javaScriptCanOpenWindowsAutomatically=false
            mediaPlaybackRequiresUserGesture=true
            javaScriptEnabled=true
        }
        view.webViewClient=object:WebViewClient(){
            override fun shouldOverrideUrlLoading(v:WebView,r:WebResourceRequest)=!allowed(r.url)
            override fun shouldInterceptRequest(v:WebView,r:WebResourceRequest):WebResourceResponse? {
                if(allowed(r.url))return null
                errors.incrementAndGet()
                return WebResourceResponse("text/plain","UTF-8",403,"Denied",emptyMap(),ByteArrayInputStream(byteArrayOf()))
            }
            override fun onReceivedError(v:WebView,r:WebResourceRequest,e:WebResourceError){
                if(r.isForMainFrame) done("Браузер не смог загрузить страницу") else errors.incrementAndGet()
            }
            override fun onReceivedHttpError(v:WebView,r:WebResourceRequest,rsp:WebResourceResponse){
                if(r.isForMainFrame) done("Страница ответила HTTP "+rsp.statusCode) else errors.incrementAndGet()
            }
            override fun onPageFinished(v:WebView,url:String){loaded=allowed(Uri.parse(url))}
            override fun onRenderProcessGone(v:WebView,detail:RenderProcessGoneDetail):Boolean {
                done("Браузер остановлен")
                return true
            }
        }
        view.measure(android.view.View.MeasureSpec.makeMeasureSpec(1000,android.view.View.MeasureSpec.EXACTLY),
            android.view.View.MeasureSpec.makeMeasureSpec(740,android.view.View.MeasureSpec.EXACTLY))
        view.layout(0,0,1000,740)
        view.loadUrl(url)
        timer.postDelayed({inspect(6)},7000)
    }
    private fun inspect(left:Int) {
        if(!loaded && left>0){timer.postDelayed({inspect(left-1)},1000);return}
        page?.evaluateJavascript("""(()=>{
            const e=performance.getEntriesByType('resource');
            return [document.readyState==='complete' && (document.body?.innerText||'').trim().length>20,
            e.filter(x=>x.initiatorType==='script').length,e.filter(x=>['fetch','xmlhttprequest'].includes(x.initiatorType)).length]
        })()"""){value->
            val values=runCatching {JSONArray(value)}.getOrNull()
            val state=if(loaded && values?.optBoolean(0)==true && errors.get()==0)"Страница отрисована" else "Загрузка неполная"
            done(state+" · скриптов "+(values?.optInt(1) ?: 0)+" · запросов API "+(values?.optInt(2) ?: 0)+" · ошибок ресурсов "+errors.get())
        }
    }
    override fun onDestroy(){
        timer.removeCallbacksAndMessages(null)
        page?.apply { stopLoading();clearCache(true);clearHistory();destroy() }
        page=null
        super.onDestroy()
    }
}
