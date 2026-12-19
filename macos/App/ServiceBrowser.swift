import AppKit
import WebKit
import Network

// Never navigate the dashboard or expose its privileged message handlers.
// The service issues a short-lived, per-session HTTPS CONNECT ticket.
@MainActor
final class ServiceBrowser: NSObject, WKNavigationDelegate {
  private var running = false
  private var failed = false
  private var loaded = false
  private var hosts: [String] = []

  func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
               decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    guard let url = action.request.url, let host = url.host?.lowercased(),
          url.scheme == "https", url.user == nil, url.password == nil, url.port == nil,
          hosts.contains(where: { host == $0 || host.hasSuffix("." + $0) }) else {
      decisionHandler(.cancel)
      return
    }
    decisionHandler(.allow)
  }
  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { loaded = true }
  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { failed = true }
  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { failed = true }
  func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { failed = true }

  func run(_ ticket: [String: Any]) async -> String {
    guard !running, let value = ticket["Port"] as? Int, (1024...65535).contains(value),
          let port = NWEndpoint.Port(rawValue: UInt16(value)), let address = ticket["URL"] as? String,
          let url = URL(string: address), url.scheme == "https", let names = ticket["Domains"] as? [String] else {
      return "Проверка недоступна"
    }
    running = true
    hosts = names
    failed = false
    loaded = false
    let config = WKWebViewConfiguration()
    let store = WKWebsiteDataStore.nonPersistent()
    var proxy = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "127.0.0.1", port: port))
    proxy.allowFailover = false
    store.proxyConfigurations = [proxy]
    config.websiteDataStore = store
    config.preferences.javaScriptCanOpenWindowsAutomatically = false
    config.preferences.inactiveSchedulingPolicy = .none
    config.mediaTypesRequiringUserActionForPlayback = .all
    let script = """
      window.__hubbleErrors = 0;
      addEventListener('error',e=>{ if(e.target && e.target!==window)window.__hubbleErrors++ },true);
      """
    config.userContentController.addUserScript(WKUserScript(source:script,injectionTime:.atDocumentStart,forMainFrameOnly:true,in:.defaultClient))
    let view = WKWebView(frame: NSRect(x:0,y:0,width:1000,height:740),configuration:config)
    view.navigationDelegate = self
    defer {
      view.stopLoading()
      view.navigationDelegate = nil
      running = false
      hosts = []
    }
    view.load(URLRequest(url:url,cachePolicy:.reloadIgnoringLocalCacheData,timeoutInterval:12))
    for i in 0..<14 {
      try? await Task.sleep(for:.seconds(1))
      if failed || Task.isCancelled { return "Браузер не смог загрузить страницу через профиль" }
      if loaded && i >= 6 { break }
    }
    let report = """
      const entries=performance.getEntriesByType('resource');
      return [document.readyState==='complete', (document.body?.innerText.trim().length||0)>20,
        entries.filter(x=>x.initiatorType==='script').length, window.__hubbleErrors||0,
        entries.filter(x=>['fetch','xmlhttprequest'].includes(x.initiatorType)).length]
      """
    let output: Any? = try? await view.callAsyncJavaScript(report,arguments:[:],in:nil,contentWorld:.defaultClient)
    guard let data = output as? [NSNumber],
          data.count == 5 else { return "Не удалось получить результат браузера" }
    let state = loaded && data[0].boolValue && data[1].boolValue && data[3].intValue==0 ? "Страница отрисована" : "Загрузка неполная"
    return "\(state) · скриптов \(data[2]) · запросов API \(data[4]) · ошибок ресурсов \(data[3])"
  }
}
