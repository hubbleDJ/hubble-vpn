import AppKit
import CoreImage
import CoreWLAN
import CoreLocation
import ImageIO
import UniformTypeIdentifiers
import Combine
import SwiftUI
import WebKit

struct DashboardView: NSViewRepresentable {
  // The menu and the window share one panel, including pending operations.
  let view: WKWebView
  func makeNSView(context: Context) -> DashboardSurface { DashboardSurface(view) }
  func updateNSView(_ view: DashboardSurface, context: Context) {}
}

// Keep WebKit above the materials so labels and controls stay sharp. Each
// surface has its own mask: there is no material in the gap between them.
final class DashboardSurface: NSView {
  private let web: WKWebView
  private let rail = NSVisualEffectView()
  private let list = NSVisualEffectView()
  private let pane = NSVisualEffectView()
  private var lastRadius: CGFloat = 0
  private var lastStrength = 0

  init(_ web: WKWebView) {
    self.web = web
    super.init(frame: web.frame)
    for effect in [rail, list, pane] {
      effect.blendingMode = .behindWindow
      effect.material = .underWindowBackground
      effect.state = .active
      effect.isHidden = true
      addSubview(effect)
    }
    addSubview(web)
    web.frame = bounds
    web.autoresizingMask = [.width, .height]
  }

  required init?(coder: NSCoder) { nil }

  override func layout() {
    super.layout()
    updateBackdrop()
  }

  func updateBackdrop() {
    guard let dashboard = web as? DashboardWebView else { return }
    let strength = dashboard.opacityPercent == 100 || NSWorkspace.shared.accessibilityDisplayShouldReduceTransparency
      ? 0 : dashboard.blurPercent
    let metrics = dashboard.metrics
    let split = metrics.list > 0
    rail.isHidden = strength == 0
    list.isHidden = strength == 0 || !split
    pane.isHidden = strength == 0
    guard strength > 0 else { return }

    // Measurements in CSS points come from the visible layout, including
    // compact widths and a collapsed list. Never blur the two cut-outs.
    let zoom = web.pageZoom
    let start = (metrics.rail + metrics.gap) * zoom
    let detail = start + (split ? (metrics.list + metrics.secondGap) * zoom : 0)
    rail.frame = NSRect(x: 0, y: 0, width: metrics.rail * zoom, height: bounds.height)
    list.frame = NSRect(x: start, y: 0, width: metrics.list * zoom, height: bounds.height)
    pane.frame = NSRect(x: detail, y: 0, width: max(0, bounds.width - detail), height: bounds.height)
    let radius = (metrics.radius * zoom).rounded()
    guard lastRadius != radius || lastStrength != strength else { return }
    lastRadius = radius
    lastStrength = strength
    // AppKit controls the blur kernel. Mix the material with the unfiltered
    // backdrop through its alpha mask, independently of the HTML surface tint.
    let side = 2 * radius + 2
    let mask = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
      NSColor(white: 1, alpha: CGFloat(strength) / 100).setFill()
      NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius).fill()
      return true
    }
    mask.capInsets = NSEdgeInsets(top: radius, left: radius, bottom: radius, right: radius)
    mask.resizingMode = .stretch
    rail.maskImage = mask
    list.maskImage = mask
    pane.maskImage = mask
  }
}

// Style only the dashboard, including when the shared view reattaches after closing.
private final class DashboardWebView: WKWebView {
  private var windowUpdates = Set<AnyCancellable>()

  override var pageZoom: CGFloat {
    didSet {
      placeWindowButtons()
      updateBackdrop()
    }
  }

  struct Metrics: Decodable, Equatable {
    let rail, gap, list, secondGap, radius: CGFloat
  }
  var metrics = Metrics(rail: 76, gap: 13, list: 0, secondGap: 10, radius: 21) {
    didSet {
      if oldValue != metrics { placeWindowButtons(); updateBackdrop() }
    }
  }

  var blurPercent = 75 { didSet { updateBackdrop() } }
  var opacityPercent = 56 { didSet { updateBackdrop() } }

  private func updateBackdrop() {
    (superview as? DashboardSurface)?.updateBackdrop()
  }

  override func viewDidMoveToWindow() {
    super.viewDidMoveToWindow()
    windowUpdates.removeAll()
    guard let window else { return }
    NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.accessibilityDisplayOptionsDidChangeNotification)
      .receive(on: DispatchQueue.main)
      .sink { [weak self] _ in self?.syncAccessibility() }
      .store(in: &windowUpdates)
    window.titlebarAppearsTransparent = true
    window.titlebarSeparatorStyle = .none
    window.titleVisibility = .hidden
    // The sidebar and workspace paint their own surfaces. Leave the space between them clear.
    window.isOpaque = false
    window.backgroundColor = .clear
    window.hasShadow = false

    // AppKit can lay out the title bar again on resize or when leaving full screen.
    let center = NotificationCenter.default
    center.publisher(for: NSWindow.didUpdateNotification, object: window)
      .sink { [weak self] _ in self?.placeWindowButtons() }
      .store(in: &windowUpdates)
    // A resize at the same time as a WebKit zoom can reset the frame after
    // didUpdate. Reposition on the next main-queue turn, after AppKit layout.
    for event in [NSWindow.didResizeNotification, NSWindow.didEndLiveResizeNotification,
                  NSWindow.didExitFullScreenNotification, NSWindow.didDeminiaturizeNotification] {
      center.publisher(for: event, object: window)
        .receive(on: DispatchQueue.main)
        .sink { [weak self] _ in self?.placeWindowButtons() }
        .store(in: &windowUpdates)
    }
    placeWindowButtons()
  }

  func syncAccessibility() {
    updateBackdrop()
    let reduce = NSWorkspace.shared.accessibilityDisplayShouldReduceTransparency
    evaluateJavaScript("document.documentElement.classList.toggle('solid', \(reduce))")
  }

  private func placeWindowButtons() {
    guard let window, !window.styleMask.contains(.fullScreen),
          let close = window.standardWindowButton(.closeButton) else { return }
    let start = ((metrics.rail + metrics.gap) * pageZoom).rounded() + 22
    let shift = start - close.convert(close.bounds, to: nil).minX
    guard abs(shift) > 0.5,
          let minimize = window.standardWindowButton(.miniaturizeButton),
          let zoom = window.standardWindowButton(.zoomButton) else { return }
    for button in [close, minimize, zoom] {
      button.setFrameOrigin(NSPoint(x: button.frame.minX + shift, y: button.frame.minY))
    }
  }
}

@MainActor
final class Panel: NSObject, WKScriptMessageHandlerWithReply, WKNavigationDelegate, WKUIDelegate {
  private lazy var location = CLLocationManager()

  private let serviceBrowser = ServiceBrowser()
  let tray = TrayCache()
  private var transferring = false
  private let updates = AppUpdates()
  private let routingProfiles = RoutingProfileStore()
  private let entry = Bundle.main.resourceURL!.appendingPathComponent("Web/index.html")
  private func trusted(_ url: URL?) -> Bool {
    guard let url, url.isFileURL else { return false }
    return url.standardizedFileURL.path == entry.standardizedFileURL.path
  }

  func makeView() -> WKWebView {
    let config = WKWebViewConfiguration()
    config.websiteDataStore = .nonPersistent()
    if #available(macOS 14.0, *) { config.preferences.inactiveSchedulingPolicy = .throttle }
    config.preferences.javaScriptCanOpenWindowsAutomatically = false
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpn")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnTransfer")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnTray")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnSidebar")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnLayout")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnBackgroundOpacity")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnBackgroundBlur")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnRoutingProfiles")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnUpdate")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnBrowser")
    config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "hvpnSourceQR")
    let view = DashboardWebView(frame: .zero, configuration: config)
    view.navigationDelegate = self
    view.uiDelegate = self
    // macOS WebKit also paints a page backing behind transparent HTML.
    if view.responds(to: NSSelectorFromString("setDrawsBackground:")) ||
        view.responds(to: NSSelectorFromString("_setDrawsBackground:")) {
      view.setValue(false, forKey: "drawsBackground")
    }
    view.underPageBackgroundColor = .clear
    view.loadFileURL(entry, allowingReadAccessTo: entry.deletingLastPathComponent())
    #if !PREVIEW_TEST
    CatalogSync.shared.start(store: routingProfiles, view: view)
    #endif
    return view
  }

  func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction,
               decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    decisionHandler(action.targetFrame?.isMainFrame == true && trusted(action.request.url) ? .allow : .cancel)
  }

  func webViewWebContentProcessDidTerminate(_ view: WKWebView) {
    tray.invalidate()
    view.loadFileURL(entry, allowingReadAccessTo: entry.deletingLastPathComponent())
    #if !PREVIEW_TEST
    CatalogSync.shared.start(store: routingProfiles, view: view)
    #endif
  }

  func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
    guard frame.isMainFrame, trusted(frame.request.url), let window = webView.window else {
      completionHandler(nil)
      return
    }
    let panel = NSOpenPanel()
    panel.allowsMultipleSelection = parameters.allowsMultipleSelection
    panel.canChooseDirectories = false
    panel.canChooseFiles = true
    panel.beginSheetModal(for: window) { answer in completionHandler(answer == .OK ? panel.urls : nil) }
  }

  func userContentController(_ content: WKUserContentController, didReceive message: WKScriptMessage,
                             replyHandler: @escaping (Any?, String?) -> Void) {
    guard message.frameInfo.isMainFrame, trusted(message.frameInfo.request.url) else {
      replyHandler(nil, "Запрос недоступен")
      return
    }
    if message.name == "hvpnSourceQR", let window = message.webView?.window {
      let panel = NSOpenPanel()
      panel.allowedContentTypes = [.png, .jpeg, .heic]
      panel.allowsMultipleSelection = false
      panel.beginSheetModal(for: window) { result in
        guard result == .OK, let url = panel.url else { replyHandler(nil, nil); return }
        Task {
          let value = await Task.detached(priority: .userInitiated) { () -> String? in
            guard let file = try? FileHandle(forReadingFrom: url) else { return nil }
            defer { try? file.close() }
            guard let data = try? file.read(upToCount: 8_388_609), data.count <= 8_388_608,
                  let source = CGImageSourceCreateWithData(data as CFData, nil),
                  let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                    kCGImageSourceCreateThumbnailFromImageAlways: true,
                    kCGImageSourceCreateThumbnailWithTransform: true,
                    kCGImageSourceThumbnailMaxPixelSize: 1800
                  ] as CFDictionary),
                  let reader = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                          options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
            else { return nil }
            let results = reader.features(in: CIImage(cgImage: image))
            guard results.count == 1, let text = (results.first as? CIQRCodeFeature)?.messageString,
                  !text.isEmpty, text.utf8.count <= 8192 else { return nil }
            return text
          }.value
          replyHandler(value, value == nil ? "Не удалось прочитать QR-код" : nil)
        }
      }
      return
    }
    if message.name == "hvpnBrowser", let ticket = message.body as? [String: Any] {
      Task { @MainActor in replyHandler(await serviceBrowser.run(ticket),nil) }
      return
    }
    if message.name == "hvpnUpdate", let action = message.body as? String {
      Task { @MainActor in replyHandler(await updates.request(action), nil) }
      return
    }
    if message.name == "hvpnLayout", let view = message.webView as? DashboardWebView,
       let body = message.body as? [String: Any],
       let data = try? JSONSerialization.data(withJSONObject: body),
       let metrics = try? JSONDecoder().decode(DashboardWebView.Metrics.self, from: data),
       [metrics.rail, metrics.gap, metrics.list, metrics.secondGap, metrics.radius].allSatisfy({ (0...400).contains($0) }) {
      view.metrics = metrics
      view.syncAccessibility()
      replyHandler(true, nil)
      return
    }
    if message.name == "hvpnTransfer", let body = message.body as? [String: Any], !transferring {
      transferring = true
      Task { @MainActor in
        defer { transferring = false }
        do { replyHandler(try await TransferDialog.run(body, store: routingProfiles), nil) }
        catch let error as TransferError { replyHandler(nil, error.rawValue) }
        catch { replyHandler(nil, "Не удалось прочитать или записать файл. Проверь права доступа и свободное место.") }
      }
      return
    }
    if message.name == "hvpnRoutingProfiles", let body = message.body as? String {
      Task {
        do { replyHandler(try await routingProfiles.handle(body), nil) }
        catch { replyHandler(nil, "Не удалось прочитать или сохранить профили маршрутизации.") }
      }
      return
    }
    if message.name == "hvpnBackgroundOpacity" || message.name == "hvpnBackgroundBlur" {
      let blur = message.name == "hvpnBackgroundBlur"
      let key = blur ? "backgroundBlurPercent" : "backgroundOpacityPercent"
      if let percent = message.body as? Int, (0...100).contains(percent) {
        UserDefaults.standard.set(percent, forKey: key)
      } else if message.body as? String != "read" {
        replyHandler(nil, "Ожидается процент от 0 до 100")
        return
      }
      let fallback = blur ? 75 : 56
      let saved = UserDefaults.standard.object(forKey: key) as? Int ?? fallback
      let percent = (0...100).contains(saved) ? saved : fallback
      if let web = message.webView as? DashboardWebView {
        if blur { web.blurPercent = percent } else { web.opacityPercent = percent }
      }
      replyHandler(percent, nil)
      return
    }
    if message.name == "hvpnSidebar" {
      let key = "sidebarCollapsed"
      if let collapsed = message.body as? Bool { UserDefaults.standard.set(collapsed, forKey: key) }
      replyHandler(UserDefaults.standard.bool(forKey: key), nil)
      return
    }
    // The menu receives only display data. This handler cannot issue commands.
    if message.name == "hvpnTray" {
      guard let snapshot = try? TraySnapshot.decode(message.body) else {
        replyHandler(nil, "Не удалось прочитать состояние меню")
        return
      }
      tray.update(snapshot)
      replyHandler(true, nil)
      return
    }
    guard message.name == "hvpn", let request = message.body as? [String: Any], let path = request["path"] as? String,
          path.hasPrefix("/api/hvpn/"), path.utf8.count < 512 else {
      replyHandler(nil, "Запрос недоступен")
      return
    }
    var payload: [String: Any] = ["Action": "panel", "Path": path, "AppID": Bridge.appID,
                                  "Local": request["local"] as? Bool ?? false]
    #if PREVIEW_TEST
    if path == "/api/hvpn/current-network" {
      let network = ["ssid": "Guest", "gateway": "192.168.18.1", "subnet": "192.168.18.0/24",
                     "mac": "02:22:33:44:55:66", "certificate": String(repeating: "a", count: 64)]
      replyHandler(["status": 200, "data": ["network": network]], nil)
      return
    }
    #else
    if path == "/api/hvpn/current-network" || request["observeSSID"] as? Bool == true {
      if path == "/api/hvpn/current-network", let body = request["body"] as? [String: Any],
         body["allowSSID"] as? Bool == true, location.authorizationStatus == .notDetermined {
        location.requestWhenInUseAuthorization()
      }
      var wifi = ["SSID": "", "Interface": ""]
      if location.authorizationStatus == .authorizedAlways,
         let adapter = CWWiFiClient.shared().interface(), let ssid = adapter.ssid(),
         let name = adapter.interfaceName {
        wifi = ["SSID": ssid, "Interface": name]
      }
      payload["WiFi"] = wifi
    }
    #endif
    if let body = request["body"] as? [String: Any] { payload["Body"] = body }
    #if PREVIEW_TEST
    payload["Action"] = "panel-preview"
    #endif
    guard let bytes = try? JSONSerialization.data(withJSONObject: payload), bytes.count < 50 << 20 else {
      replyHandler(nil, "Запрос слишком большой")
      return
    }
    Task {
      let response = await Task.detached(priority: .userInitiated) { Bridge.send(bytes) }.value
      guard let response, let result = try? JSONSerialization.jsonObject(with: response) as? [String: Any],
            let panel = result["Panel"] as? [String: Any] else {
        replyHandler(nil, "Служба Hvpn недоступна")
        return
      }
      replyHandler(panel, nil)
    }
  }
}


// Match the WebKit live indicator in Web/styles.css.
enum HvpnPalette {
  static let live = NSColor(srgbRed: 130/255, green: 228/255, blue: 181/255, alpha: 1)
}
