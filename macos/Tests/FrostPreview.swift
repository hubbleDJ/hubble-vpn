import AppKit
import WebKit
import ScreenCaptureKit

// Standalone visual regression runner. The test bundle has no service executable.
@main @MainActor
final class FrostPreview: NSObject, WKScriptMessageHandlerWithReply {
  static func main() {
    setbuf(stdout,nil)
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    Task { @MainActor in
      do { try await FrostPreview().run(); exit(0) }
      catch { print("Frost preview failed", error); exit(1) }
    }
    app.run()
  }

  var fixture: [String:Any] = [:]
  var offline = false
  var delayNextState = false
  func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage,
                             replyHandler: @escaping (Any?, String?) -> Void) {
    let path = (message.body as? [String:Any])?["path"] as? String ?? ""
    if offline { replyHandler(nil,"offline"); return }
    if path.hasPrefix("/api/hvpn/history") { replyHandler(["status":200,"data":["items":[]]],nil); return }
    guard path.hasPrefix("/api/hvpn/state") else { replyHandler(nil,"Unexpected request"); return }
    if delayNextState {
      delayNextState = false
      Task { @MainActor in
        try? await Task.sleep(for:.seconds(3))
        replyHandler(["status":200,"data":fixture],nil)
      }
      return
    }
    replyHandler(["status":200,"data":fixture],nil)
  }

  enum Failure: Error { case check(String) }
  func run() async throws {
    let env = ProcessInfo.processInfo.environment
    let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory:true)
    try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true)
    let panel = Panel()
    let defaults = UserDefaults.standard
    for key in ["backgroundOpacityPercent","backgroundBlurPercent"] { defaults.removeObject(forKey:key) }
    let web = panel.makeView()
    let messages = web.configuration.userContentController
    messages.removeScriptMessageHandler(forName:"hvpn", contentWorld:.page)
    messages.addScriptMessageHandler(self,contentWorld:.page,name:"hvpn")
    let win = NSWindow(contentRect:NSRect(x:0,y:0,width:1364,height:834),
      styleMask:[.titled,.resizable,.closable,.miniaturizable,.fullSizeContentView],backing:.buffered,defer:false)
    win.appearance = NSAppearance(named:.darkAqua)
    win.contentView = DashboardSurface(web)
    win.center()
    win.level = .floating
    win.orderFrontRegardless()
    NSApp.activate(ignoringOtherApps:true)
    win.makeKeyAndOrderFront(nil)
    let store = RoutingProfileStore()
    let file = try await store.location()
    try FileManager.default.createDirectory(at:file.deletingLastPathComponent(),withIntermediateDirectories:true)
    try await Task.sleep(for:.milliseconds(500))
    let json = try await web.evaluateJavaScript("""
      (()=>{
      const rules = n => ({proxy:Array.from({length:n},(_,i)=>'domain_suffix:' + (['openai.com','chatgpt.com','chatgpt.site','chat.com','oaistatic.com','oaiusercontent.com','oaistatsig.com'][i]||'test-'+i+'.example.org')),ignore:[],block:[],geo:{proxy:[],ignore:[],block:[]}});
      const a=rules(192);a.geo.ignore=['geoip-ru','geosite-category-ru'];
      const b=rules(0);b.block=rules(192).proxy;
      const routes=[['ai','AI',a],['blocked','Блокировка AI',b],['world','Иностранные',rules(498)]].map(([id,name,routing])=>({id:'route-'+id,name,routing}));
      const library={revision:1,profiles:routes};
      const probes={};
      const server=(id,name,latency,pid='ai')=>{
        probes[pid+':'+id]=latency?{status:'done',latency}:{status:'error',error:'Сервер не прошёл проверку через Xray.'};
        return {id,name,type:'vless',enabled:true,parameterValues:{concurrency:'4','x-durev-block':'warp','x-durev-prio':'0','x-durev-sni-change':'true','x-durev-type':'WARP_COMMON'}};
      };
      const team=Array.from({length:38},(_,i)=>({...server('s'+i,i===0?'Auto':i===7?'Длинное имя сервера '+ 'example.'.repeat(17):'Auto '+(i+1),[1375,181,216,0,409,442][i%6],'personal'),enabled:i<35}));
      const source=(id,name,servers)=>({id,name,servers,sourceConfigured:true});
      const profiles=[{id:'work',type:'openvpn',name:'Рабочий',configs:[{id:'work0',name:'Офис'}],routing:rules(157)},
        {id:'ai',type:'subscription',name:'AI',icon:'cpu',routing:a,routingProfileId:'route-ai',configs:[source('main','main',[server('one','AI',1721)]),source('reserve','reserve 1',[server('two','AI 2',757)])]},
        {id:'personal',name:'Личный',type:'subscription',configs:[source('multi','main',team),source('empty','Резерв',[])],routing:rules(498)},
        {id:'white',name:'Белые списки',type:'subscription',routing:rules(193)},{id:'general',type:'direct'}];
      const now=Date.now();
      const runtime={enforcementActive:true,serverProbes:probes,profiles:{ai:{status:'on',latency:734,selectedServerId:'one'},personal:{status:'on',latency:709,selectedServerId:'s1'},general:{status:'direct',latencyProbe:{status:'done',fresh:true,validUntil:now+600000,latency:52}}}};
      const operations=[0,1,2].map(i=>({id:'op'+i,action:i===2?'connect':'ping-profile',profileId:'ai',status:i===2?'done':'error',queuedAt:now-i*120000,error:i===2?'':'Нет ответивших серверов.',result:{profileStatus:'on'}}));
      const data={instanceId:'preview',revision:1,state:{version:2,profiles,settings:{switchThresholdMs:800}},operations,runtime,readiness:{daemon:true,profileCopy:true,ipModeControl:true,geoUpdates:true,probeConcurrency:true,profileLatency:true,operationDetails:true,vlessImport:true,vlessBatchImport:true}};
      return JSON.stringify({library,data});
      })()
      """) as! String
    let raw = try JSONSerialization.jsonObject(with:Data(json.utf8)) as! [String:Any]
    fixture = raw["data"] as! [String:Any]
    if env["HVPN_FROST_SCREEN"] == "startup" {
      var runtime = fixture["runtime"] as! [String:Any]
      var profiles = runtime["profiles"] as! [String:Any]
      profiles["white"] = ["status":"connecting", "requested":true,
        "selection":["stage":"archive","checked":68,"total":282,"reason":"Истекло время ожидания ответа."]]
      profiles["personal"] = ["status":"connecting", "requested":true,
        "selection":["stage":"access","checked":3,"total":68,"reason":"Не удалось установить контрольное TLS-соединение."]]
      runtime["profiles"] = profiles
      fixture["runtime"] = runtime
    }
    if env["HVPN_FROST_SCREEN"] == "sources" {
      var state = fixture["state"] as! [String:Any]
      let servers = ["Амстердам","Франкфурт","Варшава"].enumerated().map { i,name -> [String:Any] in
        ["id":"node-\(i)", "type":"VLESS", "name":name, "supported":true]
      }
      state["sourceLibrary"] = ["Durev","BlackTemple"].enumerated().map { i,name -> [String:Any] in
        ["id":"src-\(i)","name":name,"kind":"url","type":"subscription","count":servers.count,"users":i == 0 ? [] : ["personal","ai"],"host":"example.org","servers":servers]
      }
      fixture["state"] = state
    }
    if env["HVPN_FROST_SCREEN"] == "library" {
      var state = fixture["state"] as! [String:Any]
      state["sourceLibrary"] = ["Durev","BlackTemple","Офис"].enumerated().map { i,name -> [String:Any] in
        ["id":"src-\(i)", "type":i == 2 ? "openvpn":"subscription", "kind":i == 2 ? "file":"url", "name":name, "count":[38,4,0][i], "users":i == 2 ? ["work"]:["ai"]]
      }
      fixture["state"] = state
    }
    try JSONSerialization.data(withJSONObject:raw["library"]!).write(to:file)
    web.reload()
    func js(_ code:String) async throws -> String {
      try await web.evaluateJavaScript("String("+code+")") as? String ?? ""
    }
    func check(_ condition:String) async throws {
      for _ in 0..<60 {
        if (try? await js("Boolean("+condition+")")) == "true" { return }
        try await Task.sleep(for:.milliseconds(100))
      }
      print(try await js("document.body.innerText.slice(0,300)"))
      throw Failure.check(condition)
    }
    try await check("document.querySelectorAll('.profile-card').length===5")
    func visit(_ hash:String) async throws {
      _ = try await js("location.hash='#\(hash)'")
      try await Task.sleep(for:.milliseconds(180))
    }
    // Optional comparison at 1× against the kit's unmodified desktop asset.
    // Only the test bundle owns this second window. AppKit composites the live UI.
    var backdrop: NSWindow?
    if let path=env["HVPN_FROST_BACKDROP"] {
      guard let background = NSImage(contentsOfFile:path) else { throw Failure.check("Background asset") }
      let target = NSWindow(contentRect:win.frame.insetBy(dx:-38,dy:-36),styleMask:.borderless,backing:.buffered,defer:false)
      let image = NSImageView(image:background)
      image.imageScaling = .scaleAxesIndependently
      target.contentView = image
      target.ignoresMouseEvents = true
      target.level = win.level
      target.order(.below, relativeTo:win.windowNumber)
      backdrop = target
    }
    defer { backdrop?.orderOut(nil) }
    func shot(_ name:String) async throws {
      if let only=env["HVPN_FROST_SCREEN"], !name.hasPrefix(only+"-") { return }
      try await Task.sleep(for:.milliseconds(220))
      let checkLayout = try await js("""
        JSON.stringify([...document.querySelectorAll('main,.directory,.directory-detail,.detail-scroll,.directory-sidebar,.source-layout,.rule-fields,.profile-line,.config-row,.detail-tabs,.catalog-body,.journal,.settings-body')].filter(n=>n.scrollWidth>n.clientWidth+2).map(n=>[n.className,n.clientWidth,n.scrollWidth]))
        """)
      if checkLayout != "[]" { print("Overflow", name, checkLayout); throw Failure.check(name) }
      try await check("""
        (()=>{const t=document.querySelector('.directory-detail>.list-toggle');
        const head=document.querySelector('.detail-scroll');
        return !t || t.getBoundingClientRect().bottom<=head.getBoundingClientRect().top})()
        """)
      try await check("""
        (()=>{
          const mark=document.querySelector('.brand img'), title=document.querySelector('.window-heading .wordmark');
          return mark?.naturalWidth>0 && getComputedStyle(mark).borderTopWidth==='0px' &&
            (!title || title.textContent==='Hubble VPN') &&
            [...document.querySelectorAll('.button')].every(b=>{
              const style=getComputedStyle(b);
              return style.backgroundImage==='none' && style.boxShadow==='none' &&
                (!b.disabled || style.opacity==='1');
            });
        })()
        """)
      let image: NSBitmapImageRep
      if #available(macOS 26.0, *) {
        let content = try await SCShareableContent.currentProcess
        guard let own=content.windows.first(where:{$0.windowID==win.windowNumber}) else { throw Failure.check("Test window") }
        let config=SCStreamConfiguration()
        config.width=Int(win.frame.width); config.height=Int(win.frame.height)
        config.showsCursor=false; config.ignoreShadowsSingleWindow=true
        let filter=SCContentFilter(desktopIndependentWindow:own)
        var result:NSBitmapImageRep?
        for attempt in 0..<5 {
          if attempt>0 {
            _ = try await web.takeSnapshot(configuration:nil)
          }
          let frame=try await SCScreenshotManager.captureImage(contentFilter:filter,configuration:config)
          let sample=NSBitmapImageRep(cgImage:frame)
          if (sample.representation(using:.png,properties:[:])?.count ?? 0) > 60000 {
            result=sample;break
          }
          print("Retry",attempt,name,win.isKeyWindow,win.occlusionState,try await js("document.visibilityState+':'+document.body.innerText.slice(0,80)"))
          let frameSize=win.frame.size
          win.setContentSize(NSSize(width:frameSize.width+1,height:frameSize.height))
          try await Task.sleep(for:.milliseconds(120))
          win.setContentSize(frameSize)
          win.orderFrontRegardless()
          win.displayIfNeeded()
          try await Task.sleep(for:.milliseconds(250))
        }
        if result != nil, let backdrop {
          guard let target=content.windows.first(where:{$0.windowID==backdrop.windowNumber}),
                let display=content.displays.first(where:{$0.frame.contains(own.frame)}) else {
            throw Failure.check("Test surfaces outside display")
          }
          let pair=SCContentFilter(display:display, including:[target,own])
          config.sourceRect=own.frame.offsetBy(dx:-display.frame.minX,dy:-display.frame.minY)
          let live=try await SCScreenshotManager.captureImage(contentFilter:pair,configuration:config)
          try NSBitmapImageRep(cgImage:live).representation(using:.png,properties:[:])?.write(to:folder.appendingPathComponent("material-"+name+".png"))
        }
        if let result { image=result } else {
          print("WebKit fallback",name)
          let config=WKSnapshotConfiguration()
          config.snapshotWidth=NSNumber(value:Double(win.frame.width)/2)
          let frame=try await web.takeSnapshot(configuration:config)
          image=NSBitmapImageRep(data:frame.tiffRepresentation!)!
        }
        if name.hasPrefix("01-") || name.hasPrefix("02-") {
          let rail=try await web.evaluateJavaScript("document.querySelector('.sidebar').offsetWidth") as! Int
          let list=try await web.evaluateJavaScript("document.querySelector('.directory-sidebar').offsetWidth") as! Int
          print(name, try await js("JSON.stringify(['.sidebar','.directory-sidebar','.directory-detail'].map(s=>{let r=document.querySelector(s).getBoundingClientRect();return [r.x,r.width]}))"))
          for x in [rail+6,rail+13+list+5] where list>0 || x==rail+6 {
            let alpha=image.colorAt(x:x,y:image.pixelsHigh/2)?.alphaComponent ?? 1
            guard alpha<0.02 else { throw Failure.check("Gap at \(x) alpha \(alpha)") }
          }
        }
      } else {
        let frame=try await web.takeSnapshot(configuration:nil)
        image=NSBitmapImageRep(data:frame.tiffRepresentation!)!
      }
      try image.representation(using:.png,properties:[:])!.write(to:folder.appendingPathComponent(name+".png"))
    }
    let quick=env["HVPN_FROST_QUICK"]=="1"
    for (width,height) in [(1364,834),(1140,724),(835,575),(1572,948)] {
      if backdrop != nil && width != 1364 { continue }
      win.setFrame(NSRect(x:win.frame.minX,y:win.frame.minY,width:CGFloat(width),height:CGFloat(height)), display:true)
      if env["HVPN_FROST_SCREEN"] == "sources" {
        try await visit("sources/src-0")
        try await check("document.querySelectorAll('.feed-server').length===3 && document.querySelectorAll('[data-action=ping-source]').length===4")
        try await shot("sources-\(width)")
        _ = try await js("document.querySelector('[data-action=edit-source]').click()")
        try await check("document.querySelector('dialog[open] input[name=address]').value===''")
        try await shot("sources-edit-\(width)")
        _ = try await js("document.querySelector('dialog [data-action=close-modal]').click()")
        _ = try await js("(()=>{const q=document.querySelector('#feed-query');q.value='Вар';q.dispatchEvent(new Event('input',{bubbles:true}))})()")
        try await check("document.querySelectorAll('.feed-server').length===1 && document.getElementById('feed-results').innerText.includes('Варшава')")
        _ = try await js("(()=>{const q=document.querySelector('#feed-query');q.value='';q.dispatchEvent(new Event('input',{bubbles:true}))})()")
        _ = try await js("document.querySelector('.nav a[href=\"#sources\"]').click()")
        try await check("document.querySelector('.directory-title [data-action=new-source]').offsetWidth>0")
        _ = try await js("document.querySelector('[data-action=new-source]').click()")
        try await check("document.querySelectorAll('dialog[open] [data-kind]').length===7")
        try await shot("sources-picker-\(width)")
        for kind in ["vless","openvpn","wireguard","static","ssh","bypass"] {
          _ = try await js("document.querySelector('[data-kind=\(kind)]').click()")
          try await check("document.querySelector('dialog[open] input[name=title]').required && !document.querySelector('dialog [name=targets]')")
          if kind == "wireguard" {
            _ = try await js("(()=>{const el=document.querySelector('dialog [name=method]');el.value='manual';el.dispatchEvent(new Event('change'))})()")
            try await check("!document.querySelector('dialog [name=host]').matches(':disabled') && document.querySelector('dialog [name=files]').matches(':disabled')")
          }
          try await check("document.querySelector('.local-source .modal-foot').getBoundingClientRect().bottom <= document.querySelector('dialog[open]').getBoundingClientRect().bottom")
          try await shot("sources-\(kind)-\(width)")
          _ = try await js("document.querySelector('dialog [data-back]').click()")
        }
        _ = try await js("document.querySelector('[data-kind=url]').click()")
        try await check("document.querySelector('dialog[open] input[name=address]').required")
        try await shot("sources-add-\(width)")
        _ = try await js("(()=>{const f=document.querySelector('dialog form');f.elements.namedItem('title').value='Test';f.elements.namedItem('address').value='http://invalid.example';f.requestSubmit()})()")
        try await check("document.querySelector('dialog [role=alert]:not([hidden])')?.textContent.includes('https://')")
        _ = try await js("document.querySelector('dialog [data-action=close-modal]').click()")
        continue
      }
      if env["HVPN_FROST_SCREEN"] == "library" {
        try await visit("profile/personal/configs")
        try await check("document.querySelector('.source-head [data-action=library]')")
        _ = try await js("document.querySelector('.source-head [data-action=library]').click()")
        try await check("document.querySelectorAll('.library-entry').length===2")
        _ = try await js("document.querySelector('.library-entry input').click()")
        try await shot("library-\(width)")
        _ = try await js("document.querySelector('dialog [data-action=close-modal]').click()")
        _ = try await js("document.querySelector('.source-head [data-action=source-filters]').click()")
        _ = try await web.evaluateJavaScript("document.querySelector('#more-filters').click();document.querySelector('.source-filter select').value='x-durev-block';document.querySelector('.source-filter input').value='russian';document.querySelector('#more-filters').click()")
        try await shot("library-filters-\(width)")
        _ = try await js("document.querySelector('dialog [data-action=close-modal]').click()")
        continue
      }
      if env["HVPN_FROST_SCREEN"] == "startup" {
        try await visit("main")
        try await check("document.body.innerText.includes('Проверка резерва') && document.body.innerText.includes('Отклонено 3 из 68') && document.querySelectorAll('.selection-note').length===2")
        try await shot("startup-\(width)")
        continue
      }
      try await visit("routing/route-ai")
      try await check("document.querySelector('#route-input')?.value.includes('openai.com')")
      _ = try await web.evaluateJavaScript("document.querySelector('#route-input').focus();document.querySelector('#route-input').setSelectionRange(50,50)")
      try await shot("01-\(width)")
      if width==835 && !quick {
        _ = try await web.evaluateJavaScript("document.querySelector('#route-input').scrollTop=870")
        _ = try await web.evaluateJavaScript("document.querySelector('.directory-detail .list-toggle').click()")
        try await check("document.querySelector('.directory-sidebar').offsetWidth>500")
        _ = try await web.evaluateJavaScript("document.querySelector('.directory-item[aria-current]').click()")
        try await check("document.querySelector('#route-input').scrollTop>850 && document.querySelector('#route-input').selectionStart===50")
      }
      try await visit("profile/ai/configs")
      try await check("document.querySelector('.server-inspector')?.innerText.includes('WARP_COMMON')")
      try await shot("02-\(width)")
      if width == 835 || width == 1364 {
        try await visit("profile/personal/settings")
        try await check("document.querySelector('[data-action=copy-profile]')?.offsetWidth>0")
        _ = try await web.evaluateJavaScript("document.querySelector('[data-action=copy-profile]').click()")
        try await check("document.querySelector('#copy-profile-form input')?.value==='Личный · копия'")
        try await shot("copy-\(width)")
        _ = try await web.evaluateJavaScript("""
          document.querySelector('#copy-profile-form input').value='Личный';
          document.querySelector('#copy-profile-form button[type=submit]').click()
          """)
        try await check("document.querySelector('#modal-error').innerText.length>0")
        _ = try await web.evaluateJavaScript("document.querySelector('#copy-profile-form [data-action=close-modal]').click()")
        try await visit("profile/general/settings")
        try await check("!document.querySelector('[data-action=copy-profile]')")
      }
      try await visit("profile/ai/configs")
      try await check("document.querySelectorAll('.config-row [data-action=delete-config]').length===2")
      try await shot("delete-list-\(width)")
      _ = try await web.evaluateJavaScript("document.querySelector('[data-action=delete-config][data-config=main]').click()")
      try await check("document.querySelector('#delete-config-form [type=submit]')?.disabled && document.querySelector('#modal-error').innerText.includes('отключи')")
      if width == 835 { try await shot("delete-disabled") }
      _ = try await web.evaluateJavaScript("document.querySelector('#delete-config-form [data-action=close-modal]').click()")
      _ = try await web.evaluateJavaScript("document.querySelector('[data-action=delete-config][data-config=reserve]').click()")
      try await check("document.querySelector('#delete-config-form [type=submit]:enabled') && document.querySelector('dialog').innerText.includes('reserve 1')")
      try await shot("delete-confirm-\(width)")
      _ = try await web.evaluateJavaScript("document.querySelector('#delete-config-form [data-action=close-modal]').click()")
      try await visit("profile/personal/configs")
      try await check("document.querySelector('.source-head [data-action=delete-config][data-config=multi]')")
      if quick { continue }
      for (id,route) in [("03","main"),("04","profile/ai/routing"),("05","profile/personal/configs"),("06","settings/appearance"),("07","geodata"),("08","history")] {
        try await visit(route)
        if id=="05" {
          try await check("document.querySelectorAll('[data-action=expand-server]').length===38")
          _ = try await web.evaluateJavaScript("document.querySelectorAll('[data-action=expand-server]')[3].getAttribute('aria-expanded')==='true'||document.querySelectorAll('[data-action=expand-server]')[3].click()")
          try await check("document.querySelector('.server-details .error')!==null")
          _ = try await web.evaluateJavaScript("document.querySelector('.server-details').scrollIntoView({block:'nearest'})")
        }
        try await shot("\(id)-\(width)")
      }
    }
    if !quick && backdrop == nil {
      win.setFrame(NSRect(x:win.frame.minX,y:win.frame.minY,width:1364,height:834), display:true)
      win.center()
      func click(_ selector:String) async throws {
        try await check("document.querySelector('"+selector+"')!==null")
        _ = try await web.evaluateJavaScript("document.querySelector('"+selector+"').click()")
        try await Task.sleep(for:.milliseconds(130))
      }
      func fill(_ selector:String,_ value:String) async throws {
        let encoded = String(data:try JSONEncoder().encode(value),encoding:.utf8)!
        _ = try await web.evaluateJavaScript("""
          (()=>{const input=document.querySelector('\(selector)');input.value=\(encoded);input.dispatchEvent(new Event('input',{bubbles:true}))})()
          """)
      }
      try await click(".log-item:last-child")
      try await check("document.querySelector('.log-detail .live')!==null")
      try await click(".log-detail .button")
      try await check("location.hash==='#profile/ai/configs'")
      try await click(".config-row:nth-of-type(2) .source-pick")
      try await check("document.querySelector('.inspector-name').innerText.includes('AI 2')")
      try await visit("profile/personal/configs")
      try await click("[data-action=expand-server][data-server=s7]")
      try await check("document.querySelector('.server-details strong').innerText.length>110")
      try await shot("servers-long")
      try await fill("[data-server-search]","no results")
      try await check("document.querySelector('.server-empty')!==null")
      try await fill("[data-server-search]","")
      try await visit("profile/ai/routing")
      try await click(".assignment .choice:nth-child(2) input")
      try await check("document.querySelectorAll('.assignment input:checked').length===1")
      try await click(".choice.selected a")
      try await check("location.hash==='#routing/route-blocked'")
      try await click(".preset-head .back-link")
      try await check("document.querySelector('.assignment input:checked').value==='route-blocked'")
      try await click("[data-action=undo-assignment]")
      try await check("document.querySelector('.assignment input:checked').value==='route-ai'")
      try await visit("routing/route-ai")
      try await click(".directory-sidebar .list-toggle")
      try await check("!document.querySelector('.directory-sidebar').offsetWidth")
      try await shot("collapsed")
      try await click(".directory-detail .list-toggle")
      try await fill("#routing-search","no matches")
      try await shot("empty-search")
      try await fill("#routing-search","")
      try await click("[data-tab=block]")
      try await shot("no-rules")
      _ = try await web.evaluateJavaScript("""
        (()=>{const tab=document.querySelector('.rule-actions [aria-selected=true]');tab.focus();
        tab.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowUp',bubbles:true}));})()
        """)
      try await check("document.querySelector('#route-input').dataset.tab==='ignore'")
      try await fill("#route-input","domain_suffix:example.org")
      try await click("[data-action=open-catalog]")
      try await check("document.querySelector('#catalog-tab').value==='ignore'")
      try await click("[data-action=assign-geo]")
      try await check("document.querySelector('#route-input')?.value==='domain_suffix:example.org' && window.hvpnHasDrafts()")
      try await click("[data-action=open-catalog]")
      try await click("[data-action=assign-geo]")
      try await check("document.querySelector('#route-input')?.value==='domain_suffix:example.org' && document.querySelectorAll('[data-geo-choice]:checked').length===2")
      try await visit("routing/route-world")
      try await visit("routing/route-ai")
      try await check("document.querySelector('#route-input').value==='domain_suffix:example.org'")
      try await shot("draft")
      try await click("[data-tab=proxy]")
      _ = try await web.evaluateJavaScript("document.querySelector('#route-input').scrollTop=1395")
      try await click("[data-tab=block]")
      try await click("[data-tab=proxy]")
      try await check("document.querySelector('#route-input').scrollTop>1300")
      try await click("[data-action=rule-help]")
      try await shot("help")
      try await click("[data-action=close-modal]")
      try await visit("settings/network")
      try await shot("network")
      try await visit("settings/transfer")
      try await shot("transfer")
      try await visit("settings/appearance")
      for value in [0,100] {
        try await fill("#background-opacity",String(value))
        try await fill("#background-blur",String(value))
        try await Task.sleep(for:.milliseconds(150))
        guard defaults.integer(forKey:"backgroundOpacityPercent")==100-value,
              defaults.integer(forKey:"backgroundBlurPercent")==value else { throw Failure.check("Preferences") }
        try await shot("appearance-\(value)")
      }
      try await click("[data-action=reset-appearance]")
      try await check("document.querySelector('#background-opacity').value==='44' && document.querySelector('#background-blur').value==='75'")
      _ = try await web.evaluateJavaScript("document.documentElement.classList.add('solid')")
      try await check("getComputedStyle(document.documentElement).getPropertyValue('--background-opacity').trim()==='100%' && getComputedStyle(document.querySelector('.reduced-note')).display!=='none'")
      try await shot("reduced")
      _ = try await web.evaluateJavaScript("document.documentElement.classList.remove('solid')")
      try await visit("main")
      try await click(".profile-toggle[data-profile=ai]")
      try await shot("overview-expanded")
      offline=true
      try await check("document.querySelector('[data-action=retry-daemon]')!==null")
      try await shot("offline")
      offline=false
      try await click("[data-action=retry-daemon]")
      try await check("!document.querySelector('[data-action=retry-daemon]')")
      try await visit("routing/route-ai")
      delayNextState=true
      web.reload()
      try await check("document.querySelector('.loading-state')!==null")
      try await shot("loading")
      try await check("!document.querySelector('.loading-state') && document.querySelector('.preset-head')!==null")
    }
    print("Verified Frost window sizes, masks and live fixture data")
  }
}
