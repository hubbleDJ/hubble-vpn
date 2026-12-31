import AppKit
import ScreenCaptureKit
import WebKit
import SwiftUI

// Only panel-preview and an in-memory handler. Never use the service socket.
@main
struct RenderTest {
  @MainActor static func main() {
    setbuf(stdout, nil)
    if ProcessInfo.processInfo.environment["HVPN_TEST_WINDOW"] == "1" {
      Task { @MainActor in
        do {
          try await checkWindow()
          exit(0)
        } catch {
          print("Window preview failed", error)
          exit(1)
        }
      }
      HvpnApp.main()
      return
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    Task { @MainActor in
      do {
        try await run()
        exit(0)
      } catch {
        print("Preview failed", error)
        exit(1)
      }
    }
    app.run()
    exit(1)
  }

  // Exercise the same SwiftUI WindowGroup as the app. PREVIEW_TEST disables the live session.
  @MainActor static func checkWindow() async throws {
    func webView(in root: NSView) -> WKWebView? {
      if let web = root as? WKWebView { return web }
      for child in root.subviews {
        if let web = webView(in: child) { return web }
      }
      return nil
    }
    for _ in 0..<120 {
      try await Task.sleep(for: .milliseconds(100))
      guard let window = NSApp.windows.first(where: { $0.contentView.flatMap(webView) != nil }),
            let root = window.contentView, let web = webView(in: root) else { continue }
      if !window.isVisible { window.orderFront(nil) }
      guard (try? await web.evaluateJavaScript("document.querySelector('.sidebar') !== null")) as? Bool == true else { continue }
      NSApp.activate(ignoringOtherApps: true)
      window.makeKeyAndOrderFront(nil)
      window.orderFrontRegardless()
      web.configuration.preferences.inactiveSchedulingPolicy = .none
      window.setFrame(NSRect(x: window.frame.minX, y: window.frame.minY, width: 1140, height: 724), display: true)
      window.center()
      try await Task.sleep(for: .milliseconds(500))
      let top = web.convert(web.bounds, to:nil).maxY
      guard let button = window.standardWindowButton(.closeButton), !button.isHidden, window.isMovable else {
        throw Failure.invalidPreview(#line)
      }
      let controls = button.convert(button.bounds, to:nil)
      print("Dashboard top inset",window.frame.height-top, "controls inset",window.frame.height-controls.minY)
      if #available(macOS 26.0, *) {
        let bitmap = try await windowBitmap(window, root)
        let output = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("titlebar.png")
        try bitmap.representation(using:.png, properties:[:])?.write(to:output)
        guard let gap = try await web.evaluateJavaScript("""
          (document.querySelector('.sidebar').getBoundingClientRect().right +
           document.querySelector('.workspace').getBoundingClientRect().left) / 2
          """) as? Double else { throw Failure.invalidPreview(#line) }
        let x = Int(gap * CGFloat(bitmap.pixelsWide) / window.frame.width)
        let mid = bitmap.pixelsHigh / 2
        let samples = [18, mid, bitmap.pixelsHigh - 24].map { bitmap.colorAt(x:x, y:$0)?.alphaComponent ?? 1 }
        print("Gap alpha", samples, "window opaque", window.isOpaque, "WebKit opaque", web.isOpaque)
        guard !window.isOpaque, samples.allSatisfy({ $0 < 0.02 }),
              (bitmap.colorAt(x:x-40, y:mid)?.alphaComponent ?? 0) > 0.50,
              (bitmap.colorAt(x:x+40, y:mid)?.alphaComponent ?? 0) > 0.50 else {
          throw Failure.invalidPreview(#line)
        }
        // Show a known backdrop without capturing the desktop or any other app.
        let original = window.backgroundColor
        window.backgroundColor = .systemOrange
        defer { window.backgroundColor = original }
        window.displayIfNeeded()
        try await Task.sleep(for: .milliseconds(450))
        let contrast = try await windowBitmap(window, root)
        let proof = output.deletingLastPathComponent().appendingPathComponent("contrast.png")
        try contrast.representation(using:.png, properties:[:])?.write(to:proof)
        guard let revealed = contrast.colorAt(x:x, y:mid)?.usingColorSpace(.sRGB),
              revealed.redComponent > 0.6, revealed.alphaComponent > 0.99 else {
          throw Failure.invalidPreview(#line)
        }
      }
      if #available(macOS 26.0, *), let variant = ProcessInfo.processInfo.environment["HVPN_TEST_BLUR"], variant != "0" {
        try await verifyBackdrop(web, window, variant)
      }
      func verifyButtons() async throws {
        guard let left = try await web.evaluateJavaScript("document.querySelector('.workspace').getBoundingClientRect().left") as? Double,
              let brand = try await web.evaluateJavaScript("document.querySelector('.brand').getBoundingClientRect().top") as? Double,
              brand < 12, abs(window.frame.height - web.convert(web.bounds, to: nil).maxY) < 1 else {
          throw Failure.invalidPreview(#line)
        }
        var previous = left * web.pageZoom
        for kind in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
          guard let control = window.standardWindowButton(kind), !control.isHidden, control.isEnabled else {
            throw Failure.invalidPreview(#line)
          }
          let rect = control.convert(control.bounds, to: nil)
          let center = NSPoint(x: rect.midX, y: rect.midY)
          let hit = root.superview?.hitTest(center)
          guard rect.minX > previous, window.frame.height - rect.minY <= 32 * web.pageZoom,
                kind != .closeButton || abs(rect.minX - previous - 22) < 1,
                hit === control || hit?.isDescendant(of: control) == true else {
            print("Misplaced control", kind.rawValue, rect, "previous edge", previous, "zoom", web.pageZoom, "hit", hit === control)
            throw Failure.invalidPreview(#line)
          }
          previous = rect.maxX
        }
        print("Verified native controls over workspace and hit testing", window.frame.size, web.pageZoom)
      }
      try await verifyButtons()
      for width in [900, 1100, 900] {
        web.pageZoom = 1.25
        try await Task.sleep(for: .milliseconds(300))
        try await verifyButtons()
        web.pageZoom = 1
        window.setContentSize(NSSize(width: CGFloat(width), height: 620))
        try await Task.sleep(for: .milliseconds(300))
        try await verifyButtons()
      }
      if ProcessInfo.processInfo.environment["HVPN_TEST_FULLSCREEN"] == "1" {
        NSApp.activate(ignoringOtherApps:true)
        window.makeKeyAndOrderFront(nil)
        print("Entering fullscreen, key",window.isKeyWindow,"active",NSApp.isActive,"behavior", window.collectionBehavior.rawValue)
        window.toggleFullScreen(nil)
        for _ in 0..<50 where !window.styleMask.contains(.fullScreen) {
          try await Task.sleep(for:.milliseconds(100))
        }
        try await Task.sleep(for: .seconds(1))
        print("Fullscreen",window.styleMask.contains(.fullScreen),window.frame.size)
        guard window.styleMask.contains(.fullScreen),
              try await web.evaluateJavaScript("document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth+1") as? Bool == true else {
          throw Failure.invalidPreview(#line)
        }
        let bitmap = try await windowBitmap(window, root)
        let output = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("fullscreen.png")
        try bitmap.representation(using:.png, properties:[:])?.write(to:output)
        window.toggleFullScreen(nil)
        try await Task.sleep(for: .seconds(1))
        try await verifyButtons()
      }
      window.standardWindowButton(.miniaturizeButton)?.performClick(nil)
      try await Task.sleep(for: .seconds(1))
      guard window.isMiniaturized else { throw Failure.invalidPreview(#line) }
      window.deminiaturize(nil)
      try await Task.sleep(for: .seconds(1))
      try await verifyButtons()
      window.standardWindowButton(.closeButton)?.performClick(nil)
      try await Task.sleep(for: .milliseconds(400))
      guard !window.isVisible else { throw Failure.invalidPreview(#line) }
      print("Verified minimize, restore and close")
      return
    }
    print("Timed out waiting for dashboard, windows:", NSApp.windows.count,
          "with WebKit:", NSApp.windows.filter { $0.contentView.flatMap(webView) != nil }.count)
    throw Failure.noImage
  }

  @MainActor static func run() async throws {
    let transferStore = RoutingProfileStore()
    let request = Data(#"{"op":"export","choice":{"revision":7,"libraryRevision":0,"profiles":["work"],"configs":["work0"],"archives":[],"routes":[],"geo":[],"settings":true}}"#.utf8)
    let raw = try await transferStore.transfer(request)
    let pass = UUID().uuidString
    let encrypted = try TransferCipher.encrypt(raw, password: pass)
    let decrypted = try TransferCipher.decrypt(encrypted, password: pass)
    let secondCopy = try TransferCipher.encrypt(raw, password: pass)
    precondition(raw == decrypted && encrypted != secondCopy && encrypted.range(of: Data("work0".utf8)) == nil)
    var damaged = encrypted
    damaged[damaged.count - 1] ^= 1
    precondition((try? TransferCipher.decrypt(damaged, password: pass)) == nil)
    precondition((try? TransferCipher.decrypt(encrypted, password: UUID().uuidString)) == nil)
    let unprotected = try TransferCipher.packPlain(raw)
    let restored = try TransferCipher.unpackPlain(unprotected)
    precondition(raw == restored && (try? TransferCipher.needsPassword(unprotected)) == false)
    precondition((try? TransferCipher.needsPassword(encrypted)) == true)
    precondition((try? TransferCipher.unpackPlain(encrypted)) == nil)
    precondition((try? TransferCipher.decrypt(unprotected, password: pass)) == nil)
    precondition((try? TransferCipher.encrypt(raw, password: "")) == nil)
    damaged = unprotected
    damaged[damaged.count - 1] ^= 1
    precondition((try? TransferCipher.unpackPlain(damaged)) == nil)
    let transferPreview = try await transferStore.transfer(Data(#"{"op":"inspect"}"#.utf8), payload: decrypted)
    let counts = try JSONSerialization.jsonObject(with: transferPreview) as? [String: Any]
    precondition(counts?["copies"] as? Int == 1 && counts?["configs"] as? Int == 1 && counts?["bundles"] == nil)
    // The preview has its own bundle identifier and preference domain.
    let opacityKey = "backgroundOpacityPercent"
    let defaults = UserDefaults.standard
    let blurKey = "backgroundBlurPercent"
    let originalBlur = defaults.object(forKey: blurKey)
    defer { defaults.set(originalBlur, forKey: blurKey) }
    defaults.removeObject(forKey: blurKey)
    let originalOpacity = defaults.object(forKey: opacityKey)
    defer { defaults.set(originalOpacity, forKey: opacityKey) }
    defaults.removeObject(forKey: opacityKey)
    let panel = Panel()
    let view = panel.makeView()
    let controller = TrayController(webView: view, cache: panel.tray)
    let prepared = controller.menu.items.first?.view
    view.frame = NSRect(x: 0, y: 0, width: 1440, height: 980)
    let window = NSWindow(contentRect: view.frame, styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
    window.contentView = view
    window.appearance = NSAppearance(named: .darkAqua)
    guard window.titlebarAppearsTransparent, window.titleVisibility == .hidden,
          window.titlebarSeparatorStyle == .none, window.isMovable,
          [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton].allSatisfy({
            window.standardWindowButton($0)?.isHidden == false
          }) else { throw Failure.invalidPreview(#line) }
    func check(_ code: String, _ detail: String) async throws {
      for _ in 0..<120 {
        if let result = try? await view.evaluateJavaScript("Boolean(" + code + ")") as? Bool, result {return}
        try await Task.sleep(for: .milliseconds(100))
      }
      let report = try? await view.evaluateJavaScript("[location.hash,document.title,document.querySelector('.directory-detail')?.innerText.slice(0,440),document.querySelector('.directory-detail')?.offsetWidth,document.body.innerText.slice(0,240)]")
      print("Failed",detail,report ?? "")
      throw Failure.invalidPreview(#line)
    }
    try await check("document.querySelectorAll('.profile-card').length === 6 && document.querySelector('.desktop-notice')?.innerText.includes('Локальный режим') && document.querySelector('[href=\"#main\"].active')", "local home")
    try await check("!document.querySelector('[data-action=restart-daemon]') && !document.body.innerText.includes('Обновить демон')", "no service restart control")
    let local = try await TraySnapshot.read(view)
    guard !local.ready, local.rows.count == 6,
          !HvpnDelegate().applicationShouldTerminateAfterLastWindowClosed(NSApp) else { throw Failure.invalidPreview(#line) }
    try await check("document.querySelectorAll('[data-action=start-routing]:disabled').length === 2 && document.querySelector('.card-auth-form') && !document.body.innerText.includes('undefined')", "controls")
    let picture = try await view.takeSnapshot(configuration: nil)
    guard let tiff = picture.tiffRepresentation, let png = NSBitmapImageRep(data:tiff)?.representation(using:.png,properties:[:]) else { throw Failure.noImage }
    try png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
    for (route, visible) in [
      ("profiles","Профили"),("profile/work/configs","Конфигурации"),
      ("profile/work/routing","Маршрутизация"),("profile/work/access","Проверка доступа"),
      ("profile/work/settings","Название профиля"),("profile/personal/archive","Архив"),
      ("geodata","GeoSite"),("history","Переключения"),("settings","Настройки"),("main","Обзор")
    ] {
      _ = try await view.evaluateJavaScript("location.hash = '#\(route)'")
      try await check("document.querySelector('main').innerText.includes('\(visible)') && document.title.includes('Hvpn')",route)
    }
    try await check("document.querySelectorAll('.profile-card').length === 6 && window.innerWidth >= document.documentElement.scrollWidth","return")
    _ = try await view.evaluateJavaScript("location.hash = '#profile/work/settings'")
    try await check("document.getElementById('settings-name')", "edit profile")
    try await check("""
      document.querySelectorAll('.icon-choice').length === 30 &&
      new Set(Array.from(document.querySelectorAll('.icon-choice svg'), s => s.innerHTML)).size === 30 &&
      document.getElementById('profile-icon-briefcase').checked &&
      document.querySelector('[data-action=reset-icon]').disabled
      """, "icon choices and default")
    _ = try await view.evaluateJavaScript("""
      document.getElementById('profile-icon-game').click()
      document.querySelector('[data-action=reset-icon]').click()
      """)
    try await check("document.querySelector('.detail-heading [data-icon=briefcase]') && document.getElementById('profile-icon-briefcase').checked", "reset icon")
    _ = try await view.evaluateJavaScript("document.getElementById('profile-icon-home').click()")
    try await check("document.querySelector('.detail-heading [data-icon=home]') && document.querySelector('.icon-selection').innerText.includes('Дом')", "icon preview")
    let beforeSave = try await TraySnapshot.read(view)
    guard beforeSave.rows.first?.symbol == "briefcase.fill" else { throw Failure.invalidPreview(#line) }
    let rect = try await view.evaluateJavaScript("""
      (() => {
        const picker = document.querySelector('.icon-picker')
        const {x, y, width, height} = picker.getBoundingClientRect()
        return [x, y, width, height]
      })()
      """)
    guard let box = rect as? [Double], box.count == 4 else { throw Failure.invalidPreview(#line) }
    let crop = WKSnapshotConfiguration()
    crop.rect = CGRect(x: box[0], y: box[1], width: box[2], height: box[3]).insetBy(dx: -14, dy: -12).integral
    let preview = try await view.takeSnapshot(configuration: crop)
    guard let data = preview.tiffRepresentation,
          let icons = NSBitmapImageRep(data: data)?.representation(using: .png, properties: [:]) else { throw Failure.noImage }
    try icons.write(to: URL(fileURLWithPath: CommandLine.arguments[1]).deletingLastPathComponent().appendingPathComponent("icons.png"))
    let initialSize = view.frame.size
    view.setFrameSize(NSSize(width: 840, height: initialSize.height))
    try await check("""
      window.innerWidth === 840 && document.querySelector('.icon-options').scrollWidth <= document.querySelector('.icon-options').clientWidth &&
      Array.from(document.querySelectorAll('.icon-choice')).every(c => c.clientWidth >= 32) &&
      document.getElementById('profile-icon-home').checked
      """, "narrow icon picker")
    view.setFrameSize(initialSize)
    _ = try await view.evaluateJavaScript("""
      (() => {
        const input = document.getElementById('settings-name')
        input.value = 'Демо-профиль'
        input.dispatchEvent(new Event('input',{bubbles:true}))
        document.getElementById('settings-auto-connect').click()
        document.getElementById('profile-settings').requestSubmit()
        return true
      })()
      """)
    try await check("document.getElementById('toasts').innerText.includes('Настройки сохранены')","save")
    view.loadFileURL(Bundle.main.resourceURL!.appendingPathComponent("Web/index.html"), allowingReadAccessTo: Bundle.main.resourceURL!.appendingPathComponent("Web"))
    try await check("document.querySelector('.card-grid')?.innerText.includes('Демо-профиль')", "saved profile on home")
    try await check("document.querySelector('.profile-card [data-icon=home]')", "saved icon on home")
    let afterSave = try await TraySnapshot.read(view)
    guard afterSave.rows.first?.symbol == "house.fill" else { throw Failure.invalidPreview(#line) }
    _ = try await view.evaluateJavaScript("location.hash = '#profiles'")
    try await check("document.querySelector('.profile-row [data-icon=home]')", "saved icon on profile list")
    _ = try await view.evaluateJavaScript("location.hash = '#profile/general/settings'")
    try await check("document.getElementById('profile-icon-globe')?.checked", "general icon")
    _ = try await view.evaluateJavaScript("""
      document.getElementById('profile-icon-star').click()
      document.getElementById('profile-settings').requestSubmit()
      """)
    try await check("document.getElementById('toasts').innerText.includes('Настройки сохранены')", "save general icon")
    view.loadFileURL(Bundle.main.resourceURL!.appendingPathComponent("Web/index.html"), allowingReadAccessTo: Bundle.main.resourceURL!.appendingPathComponent("Web"))
    try await check("document.querySelector('.direct-card [data-icon=star]')", "saved general icon")
    let general = try await TraySnapshot.read(view)
    guard general.rows.first?.symbol == "house.fill", general.rows.last?.symbol == "star.fill" else {
      throw Failure.invalidPreview(#line)
    }
    print("Verified 30 distinct choices, preview, reset, persistence, General and menu symbols.")
    let messages = view.configuration.userContentController
    let routing = RoutingTestHandler()
    messages.removeScriptMessageHandler(forName: "hvpn", contentWorld: .page)
    messages.addScriptMessageHandler(routing, contentWorld: .page, name: "hvpn")
    view.reload()
    try await check("document.querySelectorAll('.profile-card').length === 1 && document.querySelectorAll('[data-action=start-routing]:enabled').length === 2 && document.querySelector('.desktop-notice')?.innerText.includes('Other VPN (utun5)')", "VPN notification without blocking")
    try await check("document.querySelector('.desktop-notice').innerText.includes('другой DNS') && !document.querySelector('.desktop-notice').innerText.includes('Можно включить')", "DNS conflict before retry")
    _ = try await view.evaluateJavaScript("document.querySelector('.direct-card [data-action=start-routing]').click()")
    try await check("document.querySelector('.direct-card.connected')?.innerText.includes('Правила активны') && document.querySelector('[data-action=stop-routing]:enabled')", "General started")
    try await check("!document.querySelector('.desktop-notice').innerText.includes('другой DNS')", "cleared DNS issue")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=stop-routing]').click()")
    try await check("document.querySelector('.direct-card [data-action=start-routing]:enabled')", "General stopped")
    _ = try await view.evaluateJavaScript("document.querySelector('.direct-card [data-action=start-routing]').click()")
    try await check("document.querySelector('.desktop-notice')?.innerText.includes('Пропал прямой маршрут') && !document.querySelector('.direct-card.connected') && document.querySelector('.overview-title')?.innerText.includes('Ожидаем восстановления сети') && document.querySelector('.summary-stop[data-action=stop-routing]:enabled') !== null && document.querySelector('.direct-card [data-action=start-routing]:enabled') !== null", "waiting for network with stop and manual retry available")
    _ = try await view.evaluateJavaScript("document.querySelector('.direct-card [data-action=start-routing]').click()")
    try await check("document.querySelector('.direct-card.connected') && !document.querySelector('.desktop-notice').innerText.includes('Пропал прямой маршрут')", "successful retry cleared rollback")
    guard routing.actions == ["start-routing", "stop-routing", "start-routing", "start-routing"] else { throw Failure.invalidPreview(#line) }
    func savePreview(_ name: String) async throws {
      try await Task.sleep(for: .milliseconds(230))
      let config = WKSnapshotConfiguration()
      config.snapshotWidth = NSNumber(value: Double(view.frame.width) / 2)
      let frame = try await view.takeSnapshot(configuration: config)
      guard let data = frame.tiffRepresentation,
            let png = NSBitmapImageRep(data:data)?.representation(using:.png,properties:[:]) else { throw Failure.noImage }
      try png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]).deletingLastPathComponent().appendingPathComponent(name))
    }
    let tray = TrayTestHandler()
    messages.removeScriptMessageHandler(forName: "hvpn", contentWorld: .page)
    messages.addScriptMessageHandler(tray, contentWorld: .page, name: "hvpn")
    view.reload()
    try await check("document.querySelectorAll('.profile-card').length === 6 && document.body.textContent.includes('Тестовый сервер')", "menu fixture")
    try await check("!document.body.innerText.includes('Ошибка кандидата') && document.querySelector('.runtime-error')?.innerText.includes('Туннель прервался')", "only real connection errors on cards")
    view.setFrameSize(NSSize(width: 1030, height: initialSize.height))
    try await check("""
      window.innerWidth===1030 && document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth && document.documentElement.scrollWidth<=innerWidth &&
      Array.from(document.querySelectorAll('.profile-line')).every(row=>row.clientWidth>700 && row.scrollWidth<=row.clientWidth+1) &&
      document.querySelector('.card-actions [data-action=reconnect]:disabled') &&
      document.querySelector('.card-actions [data-action=disconnect]:enabled')
      ""","readable overview rows with independent controls")
    try await check("document.querySelector('.exit-info')?.textContent.includes('192.0.2.4') && document.querySelector('.exit-info').textContent.includes('2 за 6 мин') && document.querySelector('.exit-info').textContent.includes('1 мин 20 с')", "egress and server interval")
    let sidebarLayout = """
      (() => {
        const bar = document.querySelector('.sidebar'), toggle = bar.querySelector('.sidebar-toggle');
        const brand = bar.querySelector('.brand').getBoundingClientRect(), button = toggle.getBoundingClientRect();
        const settings = bar.querySelector('a[href="#settings"]').getBoundingClientRect();
        const rail = bar.getBoundingClientRect(), pane = document.querySelector('.workspace').getBoundingClientRect();
        if (rail.left !== 0 || rail.top !== 0 || rail.bottom !== innerHeight || Math.abs(pane.left - rail.right - 13) > .5 ||
            Math.abs(bar.querySelector('.nav').getBoundingClientRect().bottom - bar.querySelector('a[href="#history"]').getBoundingClientRect().bottom - 5) > .5 ||
            pane.top !== 0 || pane.right !== innerWidth || pane.bottom !== innerHeight) return false;
        const collapsed = !!bar.closest('.is-collapsed');
        return toggle.title === (collapsed ? 'Развернуть панель' : 'Свернуть панель') &&
          toggle.getAttribute('aria-label') === toggle.title && toggle.textContent.trim()==='HVPN' &&
          button.width >= 30 && button.right <= bar.getBoundingClientRect().right &&
          button.top>=brand.bottom && button.bottom<=settings.top && bar.clientWidth < 90 &&
          settings.height > 0 && settings.bottom <= innerHeight && settings.bottom >= bar.getBoundingClientRect().bottom-17;
      })()
      """
    try await check(sidebarLayout, "sidebar header toggle and bottom settings")
    for (width,height) in [(835,575),(988,1274),(880,1150),(1690,800),(1920,1080),(1320,900),(1030,704)] {
      view.setFrameSize(NSSize(width: CGFloat(width), height: CGFloat(height)))
      try await check("innerWidth===\(width) && document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth && document.documentElement.scrollWidth<=innerWidth && " + sidebarLayout,"rail and list \(width)")
      try await savePreview("size-\(width).png")
    }
    view.pageZoom = 1.25
    try await Task.sleep(for: .milliseconds(250))
    print("Zoom viewport",try await view.evaluateJavaScript("[innerWidth,document.documentElement.scrollWidth,document.querySelector('main').clientWidth,document.querySelector('main').scrollWidth]") ?? "")
    try await savePreview("zoom.png")
    try await check("innerWidth < 900 && document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth+1 && document.documentElement.scrollWidth<=innerWidth+1","zoomed overview")
    view.pageZoom = 1
    try await check("innerWidth===1030","reset zoom")
    try await savePreview("overview.png")
    try await check("""
      document.querySelector('.profile-toggle[data-profile=personal]').closest('article').querySelector('.card-actions [data-action=disconnect]:enabled') &&
      document.querySelector('.profile-toggle[data-profile=media]').closest('article').querySelector('.card-actions [data-action=connect]:enabled') &&
      [...document.querySelectorAll('.card-actions button')].every(b=>b.title && !b.closest('.profile-toggle'))
      ""","overview actions and tooltips")

    _ = try await view.evaluateJavaScript("document.querySelector('.profile-toggle[data-profile=personal]').click()")
    try await check("document.querySelector('.expanded .profile-details').innerText.includes('Тестовый сервер') && document.querySelector('.expanded .profile-toggle').ariaExpanded==='true'","expand active profile")
    try await check("""
      document.querySelector('.expanded.over-threshold .threshold-note')?.innerText.includes('800 мс') &&
      document.querySelector('.expanded .detail-controls [data-action=disconnect]:enabled') &&
      document.querySelector('.expanded .detail-controls [data-action=reconnect]:enabled') &&
      !document.querySelector('.direct-card.over-threshold')
      ""","live subscription threshold and expanded controls")
    try await savePreview("expanded.png")
    for (width,height) in [(680,540),(835,575),(1130,880),(1690,800),(1030,704)] {
      view.setFrameSize(NSSize(width: CGFloat(width), height: CGFloat(height)))
      try await check("""
        innerWidth===\(width) && [...document.querySelectorAll('.content,.expanded,.profile-line,.profile-toggle,.expanded .profile-details,.expanded .detail-controls')].every(el => el.scrollWidth<=el.clientWidth+1) &&
        document.querySelector('.expanded .detail-controls').getBoundingClientRect().top >= document.querySelector('.expanded .profile-facts').getBoundingClientRect().bottom
        """, "expanded layout \(width)")
      try await savePreview("expanded-\(width).png")
    }
    _ = try await view.evaluateJavaScript("document.querySelector('.expanded summary').click(); window.hvpnRefreshMenu?.()")
    try await check("document.querySelector('.expanded .diagnostics[open]')?.innerText.includes('Смены сервера')","expanded diagnostics")
    try await savePreview("diagnostics.png")
    _ = try await view.evaluateJavaScript("document.querySelector('.expanded .collapse').click()")
    try await check("!document.querySelector('.expanded')","collapse active profile")
    _ = try await view.evaluateJavaScript("document.querySelector('.profile-toggle[data-profile=office]').click()")
    try await check("document.querySelector('.expanded .card-auth-form')?.offsetHeight>0","inline OTP")
    try await savePreview("office.png")
    _ = try await view.evaluateJavaScript("document.querySelector('.expanded .collapse').click()")
    for (route,selector) in [("profiles",".profiles-list"),("geodata",".catalog-body"),("profile/personal/access",".access-panel"),("profile/personal/archive",".profile-archive"),("main","#route-query")] {
      _ = try await view.evaluateJavaScript("location.hash='#\(route)'")
      try await check("document.querySelector('\(selector)') && document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth && document.documentElement.scrollWidth<=innerWidth",route)
      if route != "main" { try await savePreview(route.split(separator:"/").last! + ".png") }
      if route == "profile/personal/access" {
        try await check("document.querySelectorAll('[data-service-choice] option').length>=8","service catalog")
        _ = try await view.evaluateJavaScript("""
          (()=>{for(const [attr,value] of [['service-choice','instagram'],['service-mode','preferred']]){
            const el=document.querySelector('[data-'+attr+']'); el.value=value;
            el.dispatchEvent(new Event('change',{bubbles:true}));
          }})()
          """)
        try await check("document.querySelector('[data-service-mode]').value==='preferred' && !document.querySelector('[data-access-url]')","service choice")
        try await check("document.querySelectorAll('.service-step').length===3 && document.querySelector('.service-detail').open","partial service details")
        try await savePreview("access-services.png")
        _ = try await view.evaluateJavaScript("document.querySelector('[data-action=preview-service-routes]').click()")
        try await check("document.querySelector('.service-preview code')?.textContent==='domain:i.ytimg.com' && document.querySelectorAll('.service-preview code').length===1","only exact direct hosts")
        _ = try await view.evaluateJavaScript("document.querySelector('[data-action=cancel-service-routes]').click()")
      }
      if route == "profiles" {
        _ = try await view.evaluateJavaScript("""
          (()=>{const input=document.querySelector('#profile-search');
            input.value='Лич';input.dispatchEvent(new Event('input',{bubbles:true}));})()
          """)
        try await check("document.querySelectorAll('.profile-order-row').length===1 && document.querySelector('.profile-order-row').dataset.profile==='personal'","query profile")
        _ = try await view.evaluateJavaScript("""
          (()=>{const input=document.querySelector('#profile-search'); input.value='';
            input.dispatchEvent(new Event('input',{bubbles:true}));
            const filter=document.querySelector('#profile-filter');filter.value='openvpn';
            filter.dispatchEvent(new Event('change',{bubbles:true}));})()
          """)
        try await check("document.querySelectorAll('.profile-order-row').length===2","filter type")
        _ = try await view.evaluateJavaScript("document.querySelector('#profile-filter').value='all';document.querySelector('#profile-filter').dispatchEvent(new Event('change',{bubbles:true}))")
        try await check("!document.querySelector('.profile-order-row:last-child').draggable && !document.querySelector('.profile-order-row:last-child button') && document.querySelector('.profile-order-row:first-child [data-action=move-up]').disabled","order limits")
        let originalSize = view.frame.size
        view.setFrameSize(NSSize(width: 710, height: 640))
        try await check("innerWidth===710 && document.querySelector('.directory-sidebar').offsetWidth>550 && !document.querySelector('.directory-detail').offsetWidth", "compact list")
        _ = try await view.evaluateJavaScript("document.querySelector('.profile-order-row[data-profile=personal] a').click()")
        try await check("document.querySelector('.directory-detail').offsetWidth>550 && document.querySelector('.directory-detail>.list-toggle').offsetWidth && !document.querySelector('.directory-sidebar').offsetWidth", "compact detail")
        try await savePreview("compact-detail.png")
        _ = try await view.evaluateJavaScript("document.querySelector('.directory-detail>.list-toggle').click()")
        try await check("document.querySelector('.directory-sidebar').offsetWidth>550 && document.querySelector('.directory-item[aria-current]').closest('[data-profile]').dataset.profile==='personal'", "compact return")
        view.setFrameSize(originalSize)
      }
      if route == "geodata" {
        _ = try await view.evaluateJavaScript("document.querySelector('.catalog-name [data-action=edit-geo]').click()")
        try await check("document.querySelector('#geo-name').value && document.querySelector('[data-action=cancel-geo]')","edit Geo")
        try await savePreview("geo-edit.png")
        _ = try await view.evaluateJavaScript("document.querySelector('[data-action=cancel-geo]').click()")
      }
    }
    view.setFrameSize(NSSize(width: 1030, height: initialSize.height))
    for (address,host) in [
      ("https://ru.pinterest.com/pin/571886852703614296/", "ru.pinterest.com"),
      ("https://EXAMPLE.org:8443/" + String(repeating:"a",count:700) + "?q=1#part", "example.org"),
      ("example.com:443/page", "example.com"), ("//пример.рф/страница", "xn--e1afmkfd.xn--p1ai"),
      ("192.0.2.1:8080", "192.0.2.1"), ("[2001:db8::1]:443", "2001:db8::1"),
      ("2001:db8::2", "2001:db8::2"), ("localhost", "localhost"),
      ("https://", ""), ("invalid host", ""), ("example.org:70000", "")
    ] {
      tray.routeHost = nil
      _ = try await view.evaluateJavaScript("""
        (() => {
          const input = document.getElementById('route-query');
          input.value = '\(address)';
          input.dispatchEvent(new Event('input',{bubbles:true}));
          input.form.requestSubmit();
        })()
        """)
      let expected = host.isEmpty ? "Введи ссылку" : host + " → Тест · HTTPS 200"
      try await check("document.querySelector('#route-test output').textContent.includes('\(expected)')", "route lookup")
      guard tray.routeHost == (host.isEmpty ? nil : host) else { throw Failure.invalidPreview(#line) }
    }
    _ = try await view.evaluateJavaScript("document.getElementById('route-query').value='';document.getElementById('route-query').dispatchEvent(new Event('input',{bubbles:true}))")
    print("Verified URL, IDN, IP, port and invalid route inputs.")
    _ = try await view.evaluateJavaScript("location.hash='#settings/network'")
    for width in [835,1030] {
      view.setFrameSize(NSSize(width: CGFloat(width), height: initialSize.height))
      try await check("""
        innerWidth === \(width) && (() => {
          const form = document.querySelector('#global-settings');
          if (!form) return false;
          const controls = [...form.querySelectorAll('input.input, select')];
          const interval = form.querySelector('#global-pingIntervalSeconds');
          const parallel = form.querySelector('#global-probeConcurrency');
          return controls.length >= 7 && controls.every(el => el.offsetHeight >= 30 && el.offsetHeight===interval.offsetHeight) &&
            [...form.querySelectorAll('select')].every(el => getComputedStyle(el).backgroundImage !== 'none') &&
            Math.abs(interval.getBoundingClientRect().right - parallel.getBoundingClientRect().right) < 1 && interval.getBoundingClientRect().bottom<=parallel.getBoundingClientRect().top+1 &&
            form.scrollWidth <= form.clientWidth;
        })()
        """, "consistent settings controls at \(width)")
    }
    view.setFrameSize(NSSize(width: 1030, height: 704))
    try await check("document.querySelector('[form=global-settings]').form === document.querySelector('#global-settings')","save settings binding")
    _ = try await view.evaluateJavaScript("location.hash='#settings/appearance'")
    try await check("document.querySelector('#background-opacity')?.value==='44' && document.querySelector('#background-opacity-value').value==='44 %'","default Frost transparency")
    try await check("document.querySelector('#background-blur')?.value==='75' && document.querySelector('#blur-hint').hidden", "default material intensity")
    try await savePreview("settings.png")
    _ = try await view.evaluateJavaScript("location.hash='#settings/updates'")
    try await check("document.querySelector('[data-action=check-update]') && document.querySelector('#update-panel')?.textContent.includes('GitHub')","GitHub update preferences")
    try await savePreview("updates.png")
    _ = try await view.evaluateJavaScript("location.hash='#settings/appearance'")
    try await check("!!document.querySelector('#background-opacity')","return from updates")
    let writesBeforeOpacity = tray.writes
    func changeOpacity(_ value: Int) async throws {
      _ = try await view.evaluateJavaScript("""
        (()=>{const slider=document.querySelector('#background-opacity');
          slider.value=100-\(value);
          slider.dispatchEvent(new Event('input',{bubbles:true}));
          slider.dispatchEvent(new Event('change',{bubbles:true}));
        })()
        """)
      try await check("""
        document.querySelector('#background-opacity-value').value==='\(100-value) %' &&
        ['.directory-detail','.sidebar'].every(sel=>{
          const style=getComputedStyle(document.querySelector(sel));
          const ctx=document.createElement('canvas').getContext('2d');
          ctx.fillStyle=style.backgroundColor;ctx.fillRect(0,0,1,1);
          return style.opacity==='1' && Math.abs(ctx.getImageData(0,0,1,1).data[3]/255-\(value)/100)<.01
        })
        ""","live opacity \(value)")
      for _ in 0..<50 {
        if defaults.object(forKey: opacityKey) as? Int == value { return }
        try await Task.sleep(for:.milliseconds(20))
      }
      throw Failure.invalidPreview(#line)
    }
    try await changeOpacity(65)
    _ = try await view.evaluateJavaScript("""
      (()=>{const slider=document.querySelector('#background-blur');
        slider.value=75; slider.dispatchEvent(new Event('input',{bubbles:true}));
      })()
      """)
    try await check("""
      document.querySelector('#blur-hint').hidden && document.querySelector('#background-blur-value').value==='75 %' &&
        ['.directory-sidebar','.directory-detail','.sidebar'].every(sel=>{
          const ctx=document.createElement('canvas').getContext('2d')
          ctx.fillStyle=getComputedStyle(document.querySelector(sel)).backgroundColor
          ctx.fillRect(0,0,1,1)
          const alpha=ctx.getImageData(0,0,1,1).data[3]
          return alpha>0 && alpha<255
        })
      ""","translucent controls and blur feedback")
    // Synthetic backdrop for snapshots, without capturing the desktop.
    _ = try await view.evaluateJavaScript("document.body.style.background='linear-gradient(115deg,#142b4b,#734638)'")
    try await savePreview("opacity-65.png")
    try await changeOpacity(0)
    try await savePreview("opacity-0.png")
    _ = try await view.evaluateJavaScript("document.body.style.background=''")
    try await changeOpacity(75)
    guard tray.writes == writesBeforeOpacity else { throw Failure.invalidPreview(#line) }
    _ = try await view.evaluateJavaScript("location.hash='#settings/transfer'")
    try await check("document.querySelector('[data-action=export-backup]') && document.querySelector('[data-action=import-backup]')","transfer commands")
    try await check("document.querySelector('[data-action=nearby-receive]') && document.querySelector('[data-action=nearby-devices]')", "nearby commands")
    try await savePreview("nearby-settings.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=nearby-send]').click()")
    try await check("document.querySelector('#export-file:disabled') && !document.querySelector('.transfer-options input:checked')", "nearby starts empty")
    _ = try await view.evaluateJavaScript("document.querySelector('input[name=profiles][value=personal]').click()")
    try await check("document.querySelectorAll('input[name=profiles]:checked').length===1 && document.querySelector('input[value=src-shared]:checked:disabled') && !document.querySelector('#export-file').disabled", "nearby one profile")
    try await savePreview("nearby-pick.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=close-modal]').click()")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=export-backup]').click()")
    try await check("document.querySelector('#export-file')", "export dialog")
    try await check("document.querySelector('input[value=src-shared]:checked:disabled')", "bound source follows profile")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-all=free]').click()")
    try await check("document.querySelectorAll('.transfer-options input:checked').length===2 && document.querySelectorAll('input[name=sourceIds]:checked').length===2 && !document.querySelector('#export-file').disabled", "export only unbound sources")
    try await savePreview("export-sources.png")
    _ = try await view.evaluateJavaScript("document.querySelector('input[value=src-shared]').click()")
    try await check("document.querySelectorAll('input[name=sourceIds]:checked').length===3 && !document.querySelector('input[name=profiles]:checked')", "select linked source alone")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-all=no]').click()")
    try await check("document.querySelector('#export-file').disabled", "empty export disabled")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-all=yes]').click()")
    try await savePreview("export.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-all=no]').click(); document.querySelector('.transfer-options input[name=settings]').click(); document.querySelector('.transfer-options').scrollTop = 100000")
    try await check("!document.querySelector('#export-file').disabled && document.querySelectorAll('.transfer-options input:checked').length===1", "select only settings")
    try await savePreview("export-options.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=close-modal]').click()")
    _ = try await view.evaluateJavaScript("location.hash='#main'")
    try await check("document.querySelector('.recent-actions')", "back from settings")
    for width in [990,835] {
      view.setFrameSize(NSSize(width: CGFloat(width), height: 605))
      try await check("""
        window.innerWidth===\(width) && (() => {
          const panel=document.querySelector('.recent-actions');
          const rows=Array.from(panel.querySelectorAll('.events > .event'));
          return !document.querySelector('.lower-grid,.flow-list') && rows.length===3 &&
            Math.abs(panel.offsetWidth-document.querySelector('#route-test').offsetWidth)<3 &&
            rows.every(row=>{
              const title=row.querySelector('.event-title');
              return row.scrollWidth <= row.clientWidth+1 && title.offsetWidth>240 &&
                title.offsetHeight < 25 && row.querySelector('small').offsetHeight < 45;
            }) && (widthCheck(panel));
          function widthCheck(panel) {
            const meta=panel.querySelector('.event-meta'), label=panel.querySelector('.event-title');
            return panel.clientWidth>=620 || meta.getBoundingClientRect().top>=label.getBoundingClientRect().bottom;
          }
        })()
        ""","full-width readable activity at \(width)")
      _ = try await view.evaluateJavaScript("document.querySelector('.recent-actions').scrollIntoView({block:'end',behavior:'instant'})")
      try await Task.sleep(for: .milliseconds(100))
      try await check(sidebarLayout, "sidebar after scrolling at \(width)")
      try await savePreview("activity-\(width).png")
      _ = try await view.evaluateJavaScript("document.querySelector('.event-details summary').click()")
      try await check("document.querySelector('.event-details[open] .event-facts')?.offsetHeight>0 && document.querySelector('.events').scrollWidth<=document.querySelector('.events').clientWidth", "activity details")
      _ = try await view.evaluateJavaScript("document.querySelector('.event-details summary').click()")
    }
    _ = try await view.evaluateJavaScript("document.querySelector('.events-more summary').click()")
    try await check("document.querySelector('.events-more[open] .event')?.offsetHeight>0", "show older activity")
    _ = try await view.evaluateJavaScript("document.querySelector('.events-more summary').click();document.querySelector('main').scrollTop=0")
    view.setFrameSize(NSSize(width: 1030, height: initialSize.height))
    _ = try await view.evaluateJavaScript("document.querySelector('.sidebar-toggle').click()")
    try await check("document.querySelector('.is-collapsed .sidebar').clientWidth < 90 && !document.querySelector('.nav-label-text').offsetWidth", "collapsed sidebar")
    try await check(sidebarLayout, "collapsed sidebar controls")
    view.setFrameSize(NSSize(width: 835, height: 575))
    try await check("innerWidth===835 && innerHeight===575 && " + sidebarLayout, "compact sidebar controls")
    view.setFrameSize(NSSize(width: 1030, height: initialSize.height))
    _ = try await view.evaluateJavaScript("location.hash='#routing'")
    try await check("document.querySelector('.routing-empty') && !document.querySelector('.routing-step')","no VPN profiles in routing")
    let writes = tray.writes
    _ = try await view.evaluateJavaScript("document.querySelector('a[href=\"#routing/new\"]').click()")
    try await check("document.querySelector('#routing-name') && document.querySelector('.routing-preset [data-geo-choice]')","new routing profile")
    _ = try await view.evaluateJavaScript("""
      (() => {
        function set(selector, value) { const el=document.querySelector(selector); el.value=value;
          el.dispatchEvent(new Event('input',{bubbles:true})); }
        function tab(key) { document.querySelector('button[data-tab='+key+']').click(); }
        set('#routing-name','Видео');
        const all=document.querySelector('[data-all-routes]');
        const rules=document.querySelector('#route-input');
        set('#route-input','domain:keep.example');
        all.click();
        if(!rules.value.includes('0.0.0.0/0')||!rules.value.includes('::/0'))throw Error('missing defaults');
        all.click();
        if(rules.value!=='domain:keep.example')throw Error('removed other rules');
        set('#route-input','domain_suffix:example.com\\ndomain:media.example.org');
        tab('ignore');
        set('#route-input','10.0.0.0/8');
        document.querySelector('[data-geo-choice]').click();
        tab('block'); set('#route-input','domain:ads.example.org');
        tab('proxy');
      })()
      """)
    try await check("""
      document.querySelector('#routing-name').value==='Видео' &&
      document.querySelector('#route-input').value.includes('media.example.org') &&
      Array.from(document.querySelectorAll('.routing-preset [role=tab] small')).map(t=>t.textContent).join()==='2,2,1'
      """, "independent actions")
    try await savePreview("routing-editor.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=save-routing-profile]').click()")
    try await check("document.querySelector('.routing-step')?.innerText.includes('5 правил')","saved routing profile")
    _ = try await view.evaluateJavaScript("document.querySelector('.routing-step').click()")
    try await check("document.querySelector('#routing-name')?.value==='Видео'", "edit routing profile")
    _ = try await view.evaluateJavaScript("""
      (()=>{const input=document.querySelector('#routing-name'); input.value='Видеосервисы';
        input.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('button[data-tab=block]').click();
        const rules=document.querySelector('#route-input'); rules.value='domain:tracker.example.org';
        rules.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('[data-action=save-routing-profile]').click();})()
      """)
    try await check("document.querySelectorAll('.routing-step').length===1 && document.querySelector('.routing-step strong').textContent==='Видеосервисы'","rename in place")
    _ = try await view.evaluateJavaScript("document.querySelector('.routing-step').click()")
    try await check("document.querySelector('#routing-name')?.value==='Видеосервисы'", "saved name")
    _ = try await view.evaluateJavaScript("document.querySelector('button[data-tab=ignore]').click()")
    try await check("document.querySelector('[data-geo-choice]:checked') && document.querySelector('#route-input').value==='10.0.0.0/8'", "saved geo selection")
    _ = try await view.evaluateJavaScript("""
      document.querySelector('#routing-name').value='Отменено';
      document.querySelector('#routing-name').dispatchEvent(new Event('input',{bubbles:true}));
      document.querySelector('[data-action=cancel-routing]').click()
      """)
    try await check("document.querySelector('#routing-name')?.value==='Видеосервисы' && location.hash==='#routing'", "cancel changes")
    let saved = try await RoutingProfileStore().handle("read")
    guard tray.writes == writes, saved.contains("Видеосервисы"), saved.contains("tracker.example.org"),
          !saved.contains("Отменено"), !saved.contains("ads.example.org") else { throw Failure.invalidPreview(#line) }
    _ = try await view.evaluateJavaScript("location.hash='#routing/new'")
    try await check("document.querySelector('#routing-name')?.value==='' && document.querySelector('#route-input').value===''", "second profile starts empty")
    _ = try await view.evaluateJavaScript("""
      (()=>{const input=document.querySelector('#routing-name'); input.value='Домашняя сеть';
        input.dispatchEvent(new Event('input',{bubbles:true}));
        const rules=document.querySelector('#route-input'); rules.value=['192.168.1.0/24','2001:db8::/32',
          ...Array.from({length:110},(_,i)=>'domain:route-'+i+'.example.org')].join('\\n');
        rules.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('[data-action=save-routing-profile]').click();})()
      """)
    try await check("document.querySelectorAll('.routing-step').length===2 && document.querySelector('.routing-step strong').textContent==='Видеосервисы'", "multiple routing profiles")
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/routing'")
    try await check("""
      document.querySelector('[data-action=save-routes][data-profile=personal]') &&
      document.querySelector('#route-input').value==='' && !document.querySelector('.routing-preset')
      ""","connection rules untouched")
    _ = try await view.evaluateJavaScript("location.hash='#routing'")
    try await check("document.querySelectorAll('.routing-step').length===2 && !document.querySelector('.toast')", "return to routing list")
    guard tray.writes == writes else { throw Failure.invalidPreview(#line) }
    try await savePreview("routing.png")
    _ = try await view.evaluateJavaScript("""
      (()=>{const search=document.querySelector('#routing-search');
        search.value='видео'; search.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('.routing-step').click()})()
    """)
    try await check("document.querySelectorAll('.routing-step').length===1 && document.querySelector('#routing-name').value==='Видеосервисы'", "find rule set")
    _ = try await view.evaluateJavaScript("""
      (()=>{const search=document.querySelector('#routing-search');
        search.value='';search.dispatchEvent(new Event('input',{bubbles:true}));
        const name=document.querySelector('#routing-name');
        name.focus(); name.value='Черновик';name.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('.routing-step:last-child').click()})()
    """)
    try await check("document.querySelector('#routing-name').value==='Домашняя сеть'", "switch rule set")
    _ = try await view.evaluateJavaScript("document.querySelector('.routing-step').click()")
    try await check("document.querySelector('#routing-name').value==='Черновик'", "preserve draft")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=cancel-routing]').click()")
    try await check("document.querySelector('#routing-name').value==='Видеосервисы'", "cancel restored draft")
    guard tray.writes == writes else { throw Failure.invalidPreview(#line) }
    print("Verified offline routing creation, edit, GeoIP, cancel, file readback and no service writes.")
    _ = try await view.evaluateJavaScript("document.querySelector('.sidebar-toggle').click();location.hash='#profiles'")
    try await check("document.querySelector('[data-action=toggle-filter]')", "profile filters")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=toggle-filter]').click()")
    try await check("""
      (()=>{const a=document.querySelector('#profile-search'),b=document.querySelector('#profile-filter');
        return a && b && a.offsetHeight===b.offsetHeight && a.offsetWidth===b.offsetWidth && b.offsetHeight>=38})()
      ""","equal search and select")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=add-profile]').click()")
    for kind in ["bypass","ssh","wireguard"] {
      _ = try await view.evaluateJavaScript("document.querySelector('[data-action=choose-type][data-type=\(kind)]').click()")
      try await check("document.querySelector('#profile-form [name=targets]') && !document.querySelector('.subscription-fields') && !!document.querySelector('#profile-form [name=key]') === \(kind != "bypass")","custom endpoint")
    }
    try await check("document.querySelector('[name=ip]').value === '10.77.0.2' && document.querySelector('[name=port]').value === '51820'","WireGuard defaults")
    try await check("getComputedStyle(document.querySelector('dialog')).backgroundColor!==getComputedStyle(document.querySelector('.workspace')).backgroundColor", "dialog tint")
    try await savePreview("home-vpn.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=close-modal]').click()")
    view.setFrameSize(initialSize)
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/configs'")
    try await check("document.querySelector('.unused-parameters')?.innerText.includes('concurrency') && document.querySelector('.unused-parameters').innerText.includes('8')", "parameter values")
    _ = try await view.evaluateJavaScript("document.querySelector('.source-pick[data-config=second]').click()")
    try await check("""
      [...document.querySelectorAll('.unused-parameters')].some(el =>
        el.innerText.includes('regular') && el.innerText.includes('WARP_COMMON') &&
        !el.innerText.includes('скрыто') && el.scrollWidth <= el.clientWidth)
      """, "provider parameter labels")
    view.setFrameSize(NSSize(width: 835, height: 575))
    try await check("innerWidth===835 && document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth+1 && [...document.querySelectorAll('.directory-detail,.server-inspector')].every(el=>el.scrollWidth<=el.clientWidth+1) && document.querySelectorAll('.server-inspector button').length>=4","server actions at minimum width")
    _ = try await view.evaluateJavaScript("document.querySelector('.server-inspector').scrollIntoView({block:'center'})")
    try await savePreview("servers.png")
    view.setFrameSize(NSSize(width: 1440, height: 850))
    try await check("""
      innerWidth===1440 && ['.directory-sidebar','.directory-detail','.sidebar'].every(sel=>{
        const ctx=document.createElement('canvas').getContext('2d')
        ctx.fillStyle=getComputedStyle(document.querySelector(sel)).backgroundColor
        ctx.fillRect(0,0,1,1)
        return ctx.getImageData(0,0,1,1).data[3]<255
      })
      """, "translucent server inspector, directory and rail")
    _ = try await view.evaluateJavaScript("document.body.style.background='linear-gradient(115deg,#142b4b,#734638)'")
    try await savePreview("blur-servers.png")
    _ = try await view.evaluateJavaScript("document.body.style.background=''")
    view.setFrameSize(NSSize(width: 835, height: 575))
    try await check("""
      (() => {
        const field = document.querySelector('.server-priority output')
        const original = field.value
        try {
          return ['-999', '0', '999'].every(n => {
            field.value = n
            const box = field.getBoundingClientRect()
            return field.scrollWidth <= field.clientWidth + 1 &&
              field.previousElementSibling.getBoundingClientRect().right <= box.left &&
              field.nextElementSibling.getBoundingClientRect().left >= box.right
          })
        } finally { field.value = original }
      })()
      """, "priority controls and extreme values")
    // Measure within the same JS task so a status poll cannot replace the temporary DOM.
    let stress = try await view.evaluateJavaScript("""
      (() => {
        const head=document.querySelector('.detail-heading h1');
        head.textContent='Очень длинное название '.repeat(3);
        const list=document.querySelector('.source-list'), sample=list.querySelector('.config-group');
        for(let i=0;i<25;i++) {
          const copy=sample.cloneNode(true);
          copy.querySelector('.config-title').textContent='длинная-конфигурация-'.repeat(5);
          document.querySelector('.inspector-name h3').textContent='www.'+'x'.repeat(60)+'.example.org';
          list.append(copy);
        }
        const main=document.querySelector('main');
        return [document.querySelectorAll('.config-group').length, main.scrollWidth, main.clientWidth]
      })()
      """)
    guard let sizes = stress as? [Int], sizes[0] >= 27, sizes[1] <= sizes[2]+1 else {
      print("Unexpected layout for long names and large config list",stress ?? "")
      throw Failure.invalidPreview(#line)
    }
    _ = try await view.evaluateJavaScript("location.hash='#profiles'")
    try await check("document.querySelector('.directory.at-index') && document.querySelectorAll('.config-group').length===2","discard layout stress test")
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/configs'")
    try await check("document.querySelectorAll('.config-group').length===2","configuration data unchanged")
    _ = try await view.evaluateJavaScript("document.querySelector('main').scrollTop=0")
    view.setFrameSize(initialSize)
    for action in ["add-config","add-vless"] {
      _ = try await view.evaluateJavaScript("document.querySelector('.config-picker summary').click()")
      try await check("document.querySelectorAll('.config-picker[open] button:enabled').length===2","add options")
      if action == "add-config" { try await savePreview("configs.png") }
      _ = try await view.evaluateJavaScript("document.querySelector('[data-action=\(action)]').click()")
      try await savePreview("\(action).png")
      try await check("document.querySelector('#profile-form') && !document.querySelector('[name=tier]') && !document.querySelector('.config-picker[open]')","open add form")
      try await check("document.querySelector('#profile-form').innerText.includes('VLESS') === \(action == "add-vless")", "selected source")
      _ = try await view.evaluateJavaScript("document.querySelector('[data-action=close-modal]').click()")
    }
    _ = try await view.evaluateJavaScript("location.hash = '#history'")
    try await check("document.querySelector('.journal .log-item')","command log")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-kind=switches]').click()")
    try await check("""
      document.querySelector('.history-table tbody')?.innerText.includes('Текущий сеанс сохранён') &&
      document.querySelector('.history-table tbody').innerText.includes('Ошибка кандидата') &&
      document.querySelector('.history-table tbody').innerText.includes('Кандидат · Другой сервер') &&
      document.querySelector('.history-table tbody').innerText.includes('Кандидат отклонён') &&
      document.querySelector('.history-table tbody').innerText.includes('video.invalid — HTTP 503') &&
      document.querySelector('.history-table tbody').innerText.includes('Сбой проверки сайта') &&
      document.querySelector('.history-table tbody').innerText.includes('chat.invalid — Ошибка DNS') &&
      document.querySelector('.history-table tbody').innerText.includes('Тестовый сервер') &&
      !document.querySelector('.history-table tbody [aria-label="сменился на"]')
      """, "failed switch in history")
    try await savePreview("history.png")
    _ = try await view.evaluateJavaScript("location.hash = '#main'")
    try await check("document.querySelectorAll('.profile-card').length === 6", "back from history")
    window.contentView = nil
    let snapshot = try await TraySnapshot.read(view)
    guard snapshot.ready, snapshot.active.count == 2, let vpn = snapshot.active.first,
          snapshot.active.last?.config == "router", snapshot.active.last?.latency == 128,
          snapshot.active.last?.symbol == "house.fill", vpn.symbol == "person.fill",
          vpn.autoConnect == true, vpn.config == "second", vpn.server == "Тестовый сервер", vpn.latency == 1257, vpn.overThreshold == true, vpn.reason.isEmpty,
          snapshot.rows.last?.latency == 12, TrayMark.image.isTemplate,
          let otp = snapshot.rows.first(where: { $0.id == "office" }) else { throw Failure.invalidPreview(#line) }
    guard panel.tray.snapshot == snapshot else { throw Failure.invalidPreview(#line) }
    try await checkTray(controller, prepared, view, tray, panel.tray)
    let off = try await TraySnapshot.read(view, action: "stop", profile: vpn)
    guard off.active.map(\.id) == ["home"], panel.tray.snapshot == off else { throw Failure.invalidPreview(#line) }
    let group = try await TraySnapshot.read(view, action: "auto-start")
    guard group.active.map(\.id) == ["personal","home"] else { throw Failure.invalidPreview(#line) }
    _ = try await TraySnapshot.read(view, action: "start", profile: vpn)
    _ = try await TraySnapshot.read(view, action: "reconnect", profile: vpn)
    guard tray.actions == ["disconnect","connect","reconnect"] else { throw Failure.invalidPreview(#line) }
    let settings = try await TraySnapshot.read(view, action: "settings", profile: vpn)
    guard settings.showWindow else { throw Failure.invalidPreview(#line) }
    window.contentView = view
    try await check("location.hash === '#profile/personal/configs' && document.querySelector('#profile-form input')?.value === 'Вторая подписка'", "exact active configuration")
    _ = try await view.evaluateJavaScript("document.querySelector('#modal [data-action=close-modal]').click()")
    let auth = try await TraySnapshot.read(view, action: "start", profile: otp)
    guard auth.showWindow, tray.actions.count == 3 else { throw Failure.invalidPreview(#line) }
    try await check("document.querySelector('#auth-form')?.dataset.profile === 'office'", "menu login")
    try await savePreview("otp.png")
    // Read the two library entries created above and apply them only to the
    // temporary local catalogue via the actual bundled management bridge.
    messages.removeScriptMessageHandler(forName: "hvpn", contentWorld: .page)
    messages.addScriptMessageHandler(panel, contentWorld: .page, name: "hvpn")
    window.contentView = view
    view.setFrameSize(NSSize(width: 1050, height: 900))
    let entry = Bundle.main.resourceURL!.appendingPathComponent("Web/index.html")
    view.loadFileURL(entry, allowingReadAccessTo: entry.deletingLastPathComponent())
    try await check("document.querySelector('.direct-card [data-icon=star]') && document.querySelector('.desktop-notice')?.innerText.includes('Локальный режим')", "local routes")
    for id in ["personal","work"] {
      _ = try await view.evaluateJavaScript("location.hash='#profile/\(id)/routing'")
      try await check("document.querySelector('#route-input')?.dataset.profile==='\(id)' && document.querySelector('[data-mode=custom]')?.getAttribute('aria-pressed')==='true'","original routing")
      _ = try await view.evaluateJavaScript("document.querySelector('[data-mode=linked]').click()")
      try await check("document.querySelectorAll('.assignment input[type=radio][name=routing-source]').length===2 && !document.querySelector('.assignment input:checked') && document.querySelector('[data-action=save-routes]').disabled", "single choice required")
      _ = try await view.evaluateJavaScript("""
        document.querySelectorAll('.assignment input')[1].click();
        document.querySelector('.assignment-preview summary').click();
        """)
      try await check("document.querySelector('.linked-group code')?.innerText==='192.168.1.0/24' && !document.querySelector('#route-input')", "preview before save")
      if id == "personal" {
        try await check("document.querySelectorAll('.linked-group code').length===112 && document.querySelector('[data-mode=linked]').ariaPressed==='true' && document.querySelectorAll('.linked-group details:not([open]) code').length===108","long rule preview")
        try await savePreview("linked-personal.png")
        _ = try await view.evaluateJavaScript("document.querySelector('.linked-group summary').click()")
        try await check("document.querySelector('.linked-group details[open] code:last-child')?.innerText==='domain:route-109.example.org'","expand all rules")
        _ = try await view.evaluateJavaScript("document.querySelector('.linked-group summary').click()")
      }
      _ = try await view.evaluateJavaScript("document.querySelector('[data-action=save-routes]').click()")
      try await check("document.querySelector('.route-source strong')?.innerText==='Домашняя сеть' && !document.querySelector('[data-action=save-routes]').disabled", "linked source saved")
      if id=="personal" {
        try await check("!document.querySelector('.toast')","save notification cleared")
        try await savePreview("linked-saved.png")
      }
    }
    _ = try await view.evaluateJavaScript("document.querySelector('.choice.selected a').click()")
    try await check("document.querySelector('#routing-name')?.value==='Домашняя сеть' && document.querySelector('.preset-head p').innerText.includes('Демо-профиль')", "linked connections disclosed")
    _ = try await view.evaluateJavaScript("""
      (()=>{const input=document.querySelector('#route-input');input.value='192.168.2.0/24';
        input.dispatchEvent(new Event('input',{bubbles:true}));
        document.querySelector('[data-action=save-routing-profile]').click();})()
      """)
    try await check("document.querySelectorAll('.routing-step').length===2 && !document.querySelector('.routing-preset').disabled && document.querySelector('.toast')?.innerText.includes('сохранён')", "edit shared profile")
    view.loadFileURL(entry, allowingReadAccessTo: entry.deletingLastPathComponent())
    try await check("document.querySelector('.direct-card [data-icon=star]')", "restart with saved bindings")
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/routing'")
    try await check("document.querySelector('.assignment-preview summary')", "restored assignment preview")
    _ = try await view.evaluateJavaScript("document.querySelector('.assignment-preview summary').click()")
    try await check("document.querySelector('.assignment-preview[open] .linked-group code')?.textContent==='192.168.2.0/24' && document.querySelector('.choice.selected strong').textContent==='Домашняя сеть'", "shared profile reloaded")
    try await check("document.querySelector('[data-mode=linked][aria-pressed=true].active') && !document.querySelector('[data-mode=custom].active')","selected mode after reload")
    try await savePreview("linked.png")
    let previous = view.frame.size
    for width in [835,1030,1140,1440] {
      view.setFrameSize(NSSize(width: CGFloat(width),height: 775))
      try await check("""
        innerWidth===\(width) && ['.directory','.directory-sidebar','.directory-detail'].every(sel=>{
          const node=document.querySelector(sel);
          if(sel==='.directory-sidebar' && innerWidth<1040)return !node.offsetWidth && document.querySelector('.directory-detail>.list-toggle').offsetWidth>0;
          return node.offsetWidth>150 && node.scrollWidth<=node.clientWidth+1
        }) && document.querySelector('.directory-item[aria-current]').closest('[data-profile]').dataset.profile==='personal'
        ""","split layout at \(width)")
      try await savePreview("split-\(width).png")
    }
    view.setFrameSize(previous)
    _ = try await view.evaluateJavaScript("document.querySelector('.profile-order-row[data-profile=work] a').click()")
    try await check("location.hash==='#profile/work/routing' && document.querySelector('[data-mode=custom]')?.dataset.profile==='work'", "preserve tab on switch to OpenVPN")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-mode=custom]').click()")
    try await check("document.querySelector('#route-input')?.value==='test.invalid'", "custom rules retained")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=save-routes]').click()")
    try await check("document.querySelector('.route-source strong')?.innerText==='Кастомный'", "detach routing")
    try await savePreview("custom.png")
    print("Verified linked routing, propagation, persistence, and restoration of custom rules.")
    _ = try await view.evaluateJavaScript("location.hash='#routing'")
    try await check("document.querySelectorAll('.routing-step').length===2","two sets before removal")
    _ = try await view.evaluateJavaScript("document.querySelector('.routing-step:last-child').click()")
    try await check("document.querySelector('#routing-name')?.value==='Домашняя сеть'","assigned set")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-routing-profile]').click()")
    try await check("!document.querySelector('#remove-set') && document.querySelector('#modal').innerText.includes('Личный')","assigned set protected")
    _ = try await view.evaluateJavaScript("document.querySelector('#modal [data-action=close-modal]').click();document.querySelector('.routing-step').click()")
    try await check("document.querySelector('#routing-name')?.value==='Видеосервисы'","unused set")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-routing-profile]').click()")
    try await check("document.querySelector('#remove-set')","confirm removal")
    try await savePreview("delete-set.png")
    _ = try await view.evaluateJavaScript("document.querySelector('#remove-set').click()")
    try await check("document.querySelectorAll('.routing-step').length===1 && document.querySelector('#routing-name')?.value==='Домашняя сеть'","deleted only unused set")
    let remaining = try await RoutingProfileStore().handle("read")
    guard remaining.contains("Домашняя сеть"), !remaining.contains("Видеосервисы") else { throw Failure.invalidPreview(#line) }
    print("Verified routing deletion and protection for an assigned set.")
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/settings'")
    try await check("document.querySelector('[data-action=copy-profile][data-profile=personal]')", "copy action")
    _ = try await view.evaluateJavaScript("location.hash='#settings/known'")
    try await check("document.querySelector('[data-action=add-network]')", "network library")
    try await check("document.querySelectorAll('[data-action=remove-network]').length===2", "known networks listed")
    try await savePreview("known-networks.png")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=add-network]').click()")
    try await check("document.querySelector('#network-name')?.value==='Guest'", "sample network")
    try await savePreview("add-network.png")
    _ = try await view.evaluateJavaScript("document.querySelector('#network-name').form.requestSubmit()")
    try await check("document.querySelectorAll('[data-action=remove-network]').length===3 && !document.querySelector('dialog[open]')", "network saved")
    _ = try await view.evaluateJavaScript("document.querySelectorAll('[data-action=remove-network]')[2].click()")
    try await check("document.querySelectorAll('[data-action=remove-network]').length===2", "unused network removed")
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/settings'")
    try await check("document.querySelector('[data-action=copy-profile][data-profile=personal]')", "return to profile")
    try await check("document.querySelectorAll('select[data-network]').length===2", "filter per network")
    _ = try await view.evaluateJavaScript("""
      (()=>{const set=(i,v)=>{const s=document.querySelectorAll('select[data-network]')[i];
        s.value=v;s.dispatchEvent(new Event('change',{bubbles:true}))};
        set(0,'include');set(1,'exclude');document.querySelector('select[data-network]').scrollIntoView({block:'center'})})()
      """)
    try await check("document.querySelector('#settings-auto-connect').checked && document.querySelectorAll('select[data-network]')[1].value==='exclude'", "network filters")
    try await savePreview("profile-networks.png")
    _ = try await view.evaluateJavaScript("document.getElementById('profile-settings').requestSubmit()")
    try await check("document.body.innerText.includes('Настройки сохранены.')", "saved filters")
    _ = try await view.evaluateJavaScript("location.hash='#settings/known'")
    try await check("document.querySelectorAll('[data-action=remove-network]:disabled').length===2", "bound network protection")
    _ = try await view.evaluateJavaScript("location.hash='#profile/personal/settings'")
    try await check("document.querySelector('[data-action=copy-profile][data-profile=personal]')", "profile after save")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=copy-profile]').click()")
    try await check("document.querySelector('#copy-profile-form input')?.value==='Личный · копия'", "suggested copy name")
    _ = try await view.evaluateJavaScript("document.querySelector('#copy-profile-form').requestSubmit()")
    try await check("""
      document.querySelector('.directory-detail h1')?.innerText==='Личный · копия' &&
      document.querySelector('#route-input')?.value==='192.168.2.0/24' &&
      document.querySelector('.route-source strong')?.innerText==='Кастомный'
      """, "independent copy with effective rules")
    let copiedRoute = try await view.evaluateJavaScript("location.hash") as! String
    _ = try await view.evaluateJavaScript("""
      (()=>{const input=document.querySelector('#route-input');input.value='domain_suffix:copy.example.org';
      input.dispatchEvent(new Event('input',{bubbles:true}));
      document.querySelector('[data-action=save-routes]').click()})()
      """)
    // Immediately create another profile. The final disk check must still
    // see the edited rules, even if the preceding save is in flight.
    for kind in ["bypass","ssh","wireguard"] {
      _ = try await view.evaluateJavaScript("location.hash='#profiles'")
      try await check("document.querySelector('[data-action=add-profile]')","custom profiles")
      _ = try await view.evaluateJavaScript("""
        (()=>{
          document.querySelector('[data-action=add-profile]').click();
          document.querySelector('[data-action=choose-type][data-type=\(kind)]').click();
          const f=document.querySelector('#profile-form');
          f.elements.profileName.value='Test \(kind)';
          f.elements.targets.value='router.test';
          if(f.elements.host) f.elements.host.value='remote.test';
          if(f.elements.user) f.elements.user.value='guest';
          if(f.elements.key) f.elements.key.value=f.elements.user?'SHA256:'+'A'.repeat(43):btoa('a'.repeat(32));
          f.requestSubmit();
        })()
        """)
      try await check("document.querySelector('.own-connection') && document.querySelector('.directory-detail h1').innerText==='Test \(kind)'","save \(kind)")
      if kind=="wireguard" {
        _ = try await view.evaluateJavaScript("document.querySelector('[data-action=edit-endpoint]').click()")
        try await check("document.querySelector('[name=host]')?.value==='remote.test'","edit endpoint")
        _ = try await view.evaluateJavaScript("document.querySelector('[data-action=close-modal]').click()")
      }
    }
    print("Verified creation of bypass, SSH and WireGuard profiles through the packaged bridge.")
    _ = try await view.evaluateJavaScript("location.hash='\(copiedRoute)'")
    try await check("document.querySelector('#route-input')?.value==='domain_suffix:copy.example.org'", "edited copy after creating profiles")
    _ = try await view.evaluateJavaScript("document.body.dataset.beforeReload='yes'")
    view.reload()
    try await check("!document.body.dataset.beforeReload && document.querySelector('#route-input')?.value==='domain_suffix:copy.example.org'", "saved copied rules after reload")
    try await savePreview("copied-profile.png")
    print("Verified profile copy and editing an independent snapshot of linked rules.")
    _ = try await view.evaluateJavaScript("location.hash='#profile/work/configs'")
    try await check("document.querySelector('[data-action=delete-config][data-config=work0]')", "remove action")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-config]').click()")
    try await check("document.querySelector('#delete-config-form [type=submit]:enabled') && document.querySelector('#delete-config-form').innerText.includes('последняя')", "remove last configuration")
    _ = try await view.evaluateJavaScript("document.querySelector('#delete-config-form [data-action=close-modal]').click()")
    try await check("document.querySelector('.source-pick[data-config=work0]') && !document.querySelector('dialog[open]')", "cancel removal")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-config]').click();document.querySelector('#delete-config-form').requestSubmit()")
    try await check("!document.querySelector('dialog[open]') && document.querySelector('.empty-state')?.innerText.includes('Первая конфигурация')", "empty source list")
    _ = try await view.evaluateJavaScript("document.body.dataset.beforeReload='yes'")
    view.reload()
    try await check("!document.body.dataset.beforeReload && location.hash==='#profile/work/configs' && document.querySelector('[data-action=add-config][data-profile=work]') && !document.querySelector('.source-pick')", "empty profile persisted")
    print("Verified cancellation and persisted removal of a single configuration without deleting its profile.")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=library][data-profile=work]').click()")
    try await check("document.querySelector('.library-entry input:enabled') && document.querySelector('.library-entry').innerText.includes('Демо')", "detached OpenVPN source")
    _ = try await view.evaluateJavaScript("document.querySelector('.library-entry input').click(); document.querySelector('dialog form').requestSubmit()")
    try await check("!document.querySelector('dialog[open]') && document.querySelector('.source-pick')?.innerText.includes('Демо')", "relink saved OpenVPN source")
    _ = try await view.evaluateJavaScript("document.body.dataset.beforeReload='yes'")
    view.reload()
    try await check("!document.body.dataset.beforeReload && document.querySelector('.source-pick')?.innerText.includes('Демо')", "persisted link after reload")
    print("Verified reusing detached OpenVPN configuration in the packaged library.")
    _ = try await view.evaluateJavaScript("location.hash='#sources'")
    try await check("document.querySelector('[data-action=new-source]')","source library")
    _ = try await view.evaluateJavaScript("""
      (()=>{
        document.querySelector('[data-action=new-source]').click()
        document.querySelector('[data-kind=vless]').click()
        const f=document.querySelector('form.local-source');
        f.elements.namedItem('title').value='Local key';
        f.elements.namedItem('key').value='vless://\(UUID().uuidString)@test.invalid:443?security=tls&type=tcp#Local';
        f.requestSubmit()
      })()
      """)
    try await check("!document.querySelector('dialog[open]') && document.querySelector('.feed-view h1')?.innerText==='Local key' && document.querySelector('.feed-users')?.innerText.includes('Нет привязанных профилей')","standalone key saved")
    _ = try await view.evaluateJavaScript("document.body.dataset.beforeReload='yes'")
    view.reload()
    try await check("!document.body.dataset.beforeReload && document.querySelector('.feed-view h1')?.innerText==='Local key' && document.querySelectorAll('.feed-server').length===1","standalone key reloaded")
    try await savePreview("standalone-key.png")
    print("Verified standalone VLESS creation and reload through the packaged bridge.")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-source]').click()")
    try await check("document.querySelector('#modal[open] h2')?.innerText.includes('Local key')","delete source confirmation")
    _ = try await view.evaluateJavaScript("document.querySelector('#modal [data-action=close-modal]').click()")
    try await check("!document.querySelector('dialog[open]') && document.querySelector('.feed-view h1')?.innerText==='Local key'","cancel source removal")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-source]').click();document.querySelector('#modal form').requestSubmit()")
    try await check("!document.querySelector('dialog[open]') && location.hash==='#sources' && !document.body.innerText.includes('Local key')","delete standalone source")
    _ = try await view.evaluateJavaScript("Array.from(document.querySelectorAll('.directory-item')).find(a=>a.innerText.includes('Демо')).click()")
    try await check("document.querySelector('.feed-view h1')?.innerText.includes('Демо')", "bound OpenVPN source")
    _ = try await view.evaluateJavaScript("document.querySelector('[data-action=delete-source]').click()")
    try await check("document.querySelector('#modal[open]')?.innerText.includes('Демо-профиль')","disclose affected profiles")
    try await savePreview("delete-source.png")
    _ = try await view.evaluateJavaScript("document.querySelector('#modal form').requestSubmit()")
    try await check("!document.querySelector('dialog[open]') && location.hash==='#sources'", "remove bound source")
    _ = try await view.evaluateJavaScript("location.hash='#profile/work/configs'")
    try await check("document.querySelector('.empty-state')?.innerText.includes('Первая конфигурация')","profile preserved after removing source")
    print("Verified standalone and linked source removal.")
    _ = try await view.evaluateJavaScript("location.hash='#sources'")
    try await check("document.querySelector('[data-action=new-source]')", "return to source library")
    for kind in ["vless", "hysteria2"] {
      let scheme = kind == "vless" ? "vless" : "hy2"
      let label = kind == "vless" ? "VLESS" : "Hysteria2"
      _ = try await view.evaluateJavaScript("""
        (()=>{
          document.querySelector('[data-action=new-source]').click()
          document.querySelector('[data-kind=\(kind)]').click()
          const f=document.querySelector('form.local-source');
          f.elements.namedItem('title').value='Lab \(label)';
          const input=f.elements.namedItem('key');
          const a='\(scheme)://\(UUID().uuidString)@test.invalid:443#North';
          const b='\(scheme)://\(UUID().uuidString)@test.invalid:8443#South';
          input.value=[a,'',b,a].join('\\n');
          input.dispatchEvent(new Event('input'));
        })()
        """)
      try await check("document.querySelector('.key-list [role=status]').innerText.includes('повторов 1')", "multiple links preview")
      try await savePreview("keys-\(kind).png")
      _ = try await view.evaluateJavaScript("document.querySelector('form.local-source').requestSubmit()")
      try await check("!document.querySelector('dialog[open]') && document.querySelector('.feed-view h1')?.innerText==='Lab \(label)' && document.querySelectorAll('.feed-server').length===2","multiple keys, one source")
      try await savePreview("servers-\(kind).png")
    }
    _ = try await view.evaluateJavaScript("location.hash='#settings/appearance'")
    try await check("document.querySelector('#background-opacity')?.value==='25'", "return to appearance")
    try await changeOpacity(0)
    _ = try await view.evaluateJavaScript("document.body.dataset.beforeReload='yes'")
    view.reload()
    try await check("!document.body.dataset.beforeReload && document.querySelector('#background-opacity')?.value==='100' && document.querySelector('#background-opacity-value').value==='100 %'", "restore zero after reload")
    try await changeOpacity(100)
    try await check("document.querySelector('#background-blur')?.value==='75' && !document.querySelector('#blur-hint').hidden", "restore blur after reload")
    print("Verified background opacity, blur, native preferences, zero after reload and no VPN writes.")
    withExtendedLifetime((window, panel)) {}
    print("Verified dashboard, rollback, General, cached menu while window closed, latency, actions, selected configuration and OTP.")
    try Data("OK".utf8).write(to: URL(fileURLWithPath: CommandLine.arguments[1]).appendingPathExtension("ok"))
  }

  // Do not wait on a new WebKit reply when AppKit asks to size the menu.
  @MainActor private static func checkTray(_ controller: TrayController, _ host: NSView?, _ view: WKWebView,
                                         _ handler: TrayTestHandler, _ cache: TrayCache) async throws {
    let menu = controller.menu
    guard let host, let snapshot = cache.snapshot, menu.delegate === controller,
          menu.items.count == 1, !menu.autoenablesItems, menu.items.first?.isEnabled == true else {
      throw Failure.invalidPreview(#line)
    }
    handler.pause = true
    defer { handler.resume() }
    for _ in 0..<50 {
      _ = try await view.evaluateJavaScript("window.hvpnRefreshMenu()")
      if handler.held != nil { break }
      try await Task.sleep(for: .milliseconds(50))
    }
    guard handler.held != nil else { throw Failure.invalidPreview(#line) }
    var timings = [Double]()
    for _ in 0..<5 {
      let start = ProcessInfo.processInfo.systemUptime
      menu.update()
      host.layoutSubtreeIfNeeded()
      timings.append((ProcessInfo.processInfo.systemUptime - start) * 1000)
      guard menu.items.first?.view === host, cache.snapshot?.rows.count == 6,
            host.frame.width == 366, (420...430).contains(host.frame.height) else {
        print("Menu was not ready on open", host.frame.size)
        throw Failure.invalidPreview(#line)
      }
    }
    let full = host.frame.size
    // Two profiles need exactly four fewer rows, without empty space below.
    cache.update(TraySnapshot(ready: true, showWindow: false, notice: "", rows: Array(snapshot.rows.prefix(2))))
    try await Task.sleep(for: .milliseconds(50))
    menu.update()
    guard host.frame.width == full.width, full.height - host.frame.height == 4 * 50 else {
      print("Unexpected compact row spacing", full, host.frame.size)
      throw Failure.invalidPreview(#line)
    }
    let extra = TrayProfile(id: "extra", name: "Дополнительный", type: "subscription", config: "",
                            status: "off", detail: "Отключён", reason: "", server: nil, latency: nil, symbolName: nil)
    cache.update(TraySnapshot(ready: true, showWindow: false, notice: "", rows: snapshot.rows + [extra]))
    try await Task.sleep(for: .milliseconds(50))
    menu.update()
    guard host.frame.size == full else {
      print("More than six profiles should scroll", full, host.frame.size)
      throw Failure.invalidPreview(#line)
    }
    cache.invalidate()
    try await Task.sleep(for: .milliseconds(50))
    menu.update()
    guard host.frame.height < full.height else {
      print("Failed to shrink menu", full, host.frame.size)
      throw Failure.invalidPreview(#line)
    }
    cache.update(snapshot)
    try await Task.sleep(for: .milliseconds(50))
    menu.update()
    guard host.frame.size == full, handler.held != nil else {
      print("Failed to restore menu", full, host.frame.size)
      throw Failure.invalidPreview(#line)
    }
    print("Five native menu updates from cache (ms)", timings)
    // Test the full refresh interval without holding a visible menu open.
    // A real menu is dismissed by clicks in other applications.
    _ = try await view.evaluateJavaScript("""
      window.menuRefreshCount = 0;
      window.hvpnRefreshMenu = () => { window.menuRefreshCount++ };
      true
      """)
    controller.menuWillOpen(menu)
    try await Task.sleep(for: .milliseconds(2300))
    controller.menuDidClose(menu)
    guard let refreshes = try await view.evaluateJavaScript("window.menuRefreshCount") as? Int,
          refreshes >= 2 else { throw Failure.invalidPreview(#line) }
    try await Task.sleep(for: .milliseconds(2200))
    guard try await view.evaluateJavaScript("window.menuRefreshCount") as? Int == refreshes else {
      throw Failure.invalidPreview(#line)
    }
    print("Verified periodic refresh and cancellation.")
    let env = ProcessInfo.processInfo.environment
    if env["HVPN_TEST_STATUS_MENU"] == "1" || env["HVPN_TEST_MENU_POINTER"] == "1" {
      try await checkStatusItem(controller, host, view, pointer: env["HVPN_TEST_MENU_POINTER"] == "1")
      guard handler.held != nil else { throw Failure.invalidPreview(#line) }
    }
  }

  // Optional visible test. Use only our preview's temporary status item and
  // its menu window. All requests go to the in-memory handler.
  @MainActor private static func checkStatusItem(_ controller: TrayController, _ host: NSView,
                                                _ view: WKWebView, pointer: Bool) async throws {
    let menu = controller.menu
    controller.install()
    let item = controller.item
    defer { NSStatusBar.system.removeStatusItem(item) }
    guard item.menu === menu, let button = item.button else { throw Failure.invalidPreview(#line) }
    button.image = NSImage(systemSymbolName: "testtube.2", accessibilityDescription: "Hvpn Preview")
    button.title = "Тест"
    button.imagePosition = .imageLeading
    button.setAccessibilityLabel("Hvpn Preview")
    try await Task.sleep(for: .milliseconds(450))
    let directory = URL(fileURLWithPath: CommandLine.arguments[1]).deletingLastPathComponent()
    let originalAppearance = NSApp.appearance
    defer { NSApp.appearance = originalAppearance }
    for (appearance, name) in [(NSAppearance.Name.darkAqua, "menu.png"), (.aqua, "menu-light.png")] {
      NSApp.appearance = NSAppearance(named: appearance)
      menu.appearance = NSAppearance(named: appearance)
      host.appearance = menu.appearance
      let before = try await view.evaluateJavaScript("window.menuRefreshCount") as? Int
      if pointer {
        guard let bar = button.window else { throw Failure.invalidPreview(#line) }
        print("Hover over the temporary Тест status item, then move into its menu.")
        for _ in 0..<1500 {
          if host.window?.isVisible == true || bar.frame.contains(NSEvent.mouseLocation) { break }
          try await Task.sleep(for: .milliseconds(200))
        }
        guard host.window?.isVisible == true || bar.frame.contains(NSEvent.mouseLocation) else {
          print("Pointer did not reach the status button")
          throw Failure.invalidPreview(#line)
        }
        print("Menu bar revealed")
      }
      // Let the menu start a nested event-tracking loop outside the main
      // dispatch queue so WebKit and the capture task can still run.
      let timeout = Timer(fire: Date(timeIntervalSinceNow: pointer ? 35 : 6), interval: 0, repeats: false) { _ in
        MainActor.assumeIsolated { controller.menu.cancelTrackingWithoutAnimation() }
      }
      RunLoop.main.add(timeout, forMode: .common)
      defer { timeout.invalidate(); menu.cancelTrackingWithoutAnimation() }
      RunLoop.main.perform {
        if host.window?.isVisible != true { button.performClick(nil) }
      }
      for _ in 0..<50 {
        if host.window?.isVisible == true { break }
        try await Task.sleep(for: .milliseconds(30))
      }
      guard let window = host.window, window.isVisible, host.enclosingMenuItem?.menu === menu else {
        print("Status menu did not open")
        throw Failure.invalidPreview(#line)
      }
      if pointer {
        for _ in 0..<150 {
          if window.frame.contains(NSEvent.mouseLocation) { break }
          try await Task.sleep(for: .milliseconds(200))
        }
        try await Task.sleep(for: .milliseconds(1000))
        guard window.isVisible, window.frame.contains(NSEvent.mouseLocation),
              button.window?.occlusionState.contains(.visible) == true else {
          print("No pointer in menu or menu bar hidden")
          throw Failure.invalidPreview(#line)
        }
        print("Status item still visible while pointer inside the menu")
        return
      }
      try await Task.sleep(for: .milliseconds(750))
      guard window.isVisible, host.frame.width == 366, (420...430).contains(host.frame.height),
            window.frame.width <= 368, window.frame.height <= host.frame.height + 20 else {
        print("Native menu unavailable or oversized", name, window.frame.size, host.frame.size, window.isVisible)
        throw Failure.invalidPreview(#line)
      }
      let bitmap = try await windowBitmap(window, host)
      guard let png = bitmap.representation(using: .png, properties: [:]) else { throw Failure.noImage }
      try png.write(to: directory.appendingPathComponent(name))
      print("Native status menu", name, window.frame.size, "content", host.frame.size)
      menu.cancelTrackingWithoutAnimation()
      try await Task.sleep(for: .milliseconds(200))
      guard host.window?.isVisible != true, let before,
            let after = try await view.evaluateJavaScript("window.menuRefreshCount") as? Int,
            after > before else { throw Failure.invalidPreview(#line) }
    }
    print("Verified native menu tracking, refresh and dismissal.")
  }

  // Capture only the preview's own window, including the native material.
  // Use only the two fixture windows from this process, never the user's desktop.
  @available(macOS 26.0, *)
  @MainActor static func verifyBackdrop(_ web: WKWebView, _ window: NSWindow, _ variant: String) async throws {
    let defaults = UserDefaults.standard
    let opacityKey = "backgroundOpacityPercent", blurKey = "backgroundBlurPercent"
    let savedOpacity = defaults.object(forKey: opacityKey), savedBlur = defaults.object(forKey: blurKey)
    defer {
      defaults.set(savedOpacity, forKey: opacityKey)
      defaults.set(savedBlur, forKey: blurKey)
    }
    let oldLevel = window.level
    window.level = .floating
    defer { window.level = oldLevel }
    let target = NSWindow(contentRect: window.frame, styleMask: .borderless, backing: .buffered, defer: false)
    target.level = .floating
    let sample = NSImage(size: window.frame.size, flipped: false) { rect in
      NSGradient(starting: NSColor.systemIndigo, ending: NSColor.systemTeal)?.draw(in: rect, angle: 15)
      NSColor.white.withAlphaComponent(0.55).setFill()
      for y in stride(from: 0, to: Int(rect.height), by: 18) {
        NSRect(x:0,y:y,width:Int(rect.width),height:6).fill()
      }
      return true
    }
    target.contentView = NSImageView(image: sample)
    target.order(.below, relativeTo: window.windowNumber)
    defer { target.orderOut(nil) }
    _ = try await web.evaluateJavaScript("location.hash='#settings/appearance'")
    for _ in 0..<50 {
      if try await web.evaluateJavaScript("!!document.querySelector('#background-opacity')") as? Bool == true { break }
      try await Task.sleep(for:.milliseconds(40))
    }
    let content = try await SCShareableContent.currentProcess
    let selected = content.windows.filter { $0.windowID == window.windowNumber || $0.windowID == target.windowNumber }
    print("Fixture windows", selected.count, "displays", content.displays.count)
    let folder = Bundle.main.bundleURL.deletingLastPathComponent()
    let samples = [("dark", 75), ("light", 75), ("busy", 75), ("0", 0), ("50", 50), ("100", 100)]
    guard variant=="1" || samples.contains(where:{ $0.0 == variant }) else { throw Failure.invalidPreview(#line) }
    for (label, value) in samples where variant=="1" || variant==label {
      target.backgroundColor = label == "light" ? .white : .black
      target.contentView?.isHidden = label == "dark" || label == "light"
      target.displayIfNeeded()
      _ = try await web.evaluateJavaScript("""
        (()=>{for(const [id,v] of [['opacity',44],['blur',\(value)]]){
          const input=document.getElementById('background-'+id);
          input.value=v; input.dispatchEvent(new Event('input',{bubbles:true}));
          input.dispatchEvent(new Event('change',{bubbles:true}));
        }})()
        """)
      try await Task.sleep(for: .milliseconds(220))
      let effects = web.superview?.subviews.compactMap { $0 as? NSVisualEffectView } ?? []
      print("Blur", value, "layers", effects.map { $0.frame }, "saved", defaults.integer(forKey:blurKey))
      guard effects.count == 3, effects.allSatisfy({ $0.blendingMode == .behindWindow && $0.isHidden == (value == 0) }),
            value == 0 || effects[1].frame.minX - effects[0].frame.maxX == 13,
            value == 0 || effects[2].frame.minX - effects[1].frame.maxX == 10,
            defaults.integer(forKey:blurKey) == value else { throw Failure.invalidPreview(#line) }
      let own = try await windowBitmap(window, web)
      print("Material capture",label,"key window",window.isKeyWindow)
      try own.representation(using:.png, properties:[:])?.write(to: folder.appendingPathComponent("material-\(label).png"))
      if selected.count == 2, let main = selected.first(where: { $0.windowID == window.windowNumber }),
         let display = content.displays.first(where: { $0.frame.contains(main.frame) }) {
        let filter = SCContentFilter(display: display, including: selected)
        let config = SCStreamConfiguration()
        config.sourceRect = main.frame.offsetBy(dx: -display.frame.minX, dy: -display.frame.minY)
        config.width = Int(main.frame.width)
        config.height = Int(main.frame.height)
        config.showsCursor = false
        let result = try await SCScreenshotManager.captureImage(contentFilter:filter, configuration:config)
        try NSBitmapImageRep(cgImage: result).representation(using:.png,properties:[:])?.write(to:folder.appendingPathComponent("blur-\(label).png"))
      }
    }
    print("Verified blur material layout and native settings")
  }

  @MainActor static func windowBitmap(_ window: NSWindow, _ menu: NSView) async throws -> NSBitmapImageRep {
    if #available(macOS 26.0, *) {
      let content = try await SCShareableContent.currentProcess
      guard let own = content.windows.first(where: { $0.windowID == window.windowNumber }) else { throw Failure.noImage }
      let config = SCStreamConfiguration()
      config.width = Int(window.frame.width * 2)
      config.height = Int(window.frame.height * 2)
      config.showsCursor = false
      config.ignoreShadowsSingleWindow = true
      let image = try await SCScreenshotManager.captureImage(
        contentFilter: SCContentFilter(desktopIndependentWindow: own), configuration: config)
      return NSBitmapImageRep(cgImage: image)
    }
    guard let bitmap = menu.bitmapImageRepForCachingDisplay(in: menu.bounds) else { throw Failure.noImage }
    menu.cacheDisplay(in: menu.bounds, to: bitmap)
    return bitmap
  }
  enum Failure: Error { case invalidPreview(Int), noImage }
}

@MainActor
private final class TrayTestHandler: NSObject, WKScriptMessageHandlerWithReply {
  var routeHost: String?
  var writes = 0
  var actions: [String] = []
  var pause = false
  var held: (() -> Void)?
  func resume() {
    pause = false
    held?()
    held = nil
  }
  func userContentController(_ userContentController: WKUserContentController,
                             didReceive message: WKScriptMessage,
                             replyHandler: @escaping (Any?, String?) -> Void) {
    let request = message.body as? [String: Any]
    if request?["body"] != nil { writes += 1 }
    let path = request?["path"] as? String ?? ""
    if path == "/api/hvpn/route" {
      routeHost = (request?["body"] as? [String:Any])?["host"] as? String
      let https = (request?["body"] as? [String:Any])?["testHTTPS"] as? Bool == true
      return replyHandler(["status":200, "data":["route":"Тест", "https":https ? "HTTPS 200" : ""]],nil)
    }
    if path.hasPrefix("/api/hvpn/history") {
      let failed: [String: Any] = ["seq":1,"profileId":"personal","trigger":"switch_failed",
        "oldServerId":"sample","attemptedServerId":"other","error":"Ошибка кандидата.",
        "oldLatencyMs":800,"attemptedLatencyMs":300]
      let candidate: [String: Any] = ["seq":2,"profileId":"personal","trigger":"candidate_failed",
        "attemptedServerId":"other","siteErrors":["video.invalid — HTTP 503 (45 мс)"]]
      let access: [String: Any] = ["seq":3,"profileId":"personal","trigger":"access_failed",
        "oldServerId":"sample","siteErrors":["chat.invalid — Ошибка DNS (52 мс)"]]
      return replyHandler(["status":200,"data":["items":[access,candidate,failed]]],nil)
    }
    if path == "/api/hvpn/action" {
      guard let body = request?["body"] as? [String: Any], body["profileId"] as? String == "personal",
            let action = body["action"] as? String else { return replyHandler(nil, "Unexpected profile") }
      actions.append(action)
    } else if !path.hasPrefix("/api/hvpn/state") { return replyHandler(nil, "Unexpected request") }
    let selected = actions.last != "disconnect"
    let profiles: [[String:Any]] = [
      ["id":"personal","name":"Личный","type":"subscription","icon":"person","autoConnect":true,
       "accessChecks":[["id":"video","url":"https://www.youtube.com/","service":"youtube","mode":"diagnostic"]],"configs":[
        ["id":"first","name":"Первая подписка","servers":[["id":"other","name":"Другой сервер","type":"vless","parameterValues":["x-durev-prio":"2","concurrency":"8","x-durev-fixed":"true"]]]],
        ["id":"second","name":"Вторая подписка","sourceId":"src-shared","servers":[["id":"sample","name":"Тестовый сервер",
          "supportStatus":"supported","ignoredParameters":["concurrency","x-durev-block","x-durev-type"],
          "parameterValues":["concurrency":"8","x-durev-block":"regular","x-durev-type":"WARP_COMMON"]]]]]],
      ["id":"office","name":"Рабочий","type":"openvpn","authMode":"otp","configs":[["id":"file","name":"Офис"]]],
      ["id":"home","name":"Дом","type":"openvpn","icon":"home","configs":[["id":"router","name":"Домашний сервер"]]],
      ["id":"travel","name":"Путешествия","type":"subscription","icon":"plane"],
      ["id":"media","name":"Медиатека","type":"subscription","icon":"video"],
      ["id":"general","type":"direct"]
    ]
    let samples: [[String:Any]] = [
      ["id":"older","action":"refresh-geodata","status":"done","queuedAt":1797423510000],
      ["id":"connected","action":"connect","profileId":"office","status":"done","queuedAt":1797423659000,
        "result":["profileStatus":"on","tunnelConnected":true,"routingReady":true]],
      ["id":"ping","action":"ping-profile","profileId":"office","status":"error","queuedAt":1797423696000,
        "error":"Нет ответивших сайтов."],
      ["id":"refresh","action":"refresh-profile","profileId":"media","status":"error","queuedAt":1797423736000,
        "error":"Не удалось обновить подписку. Прежняя версия сохранена."]
    ]
    let operations: [[String:Any]] = actions.isEmpty ? samples : actions.enumerated().map { index, action in
      ["id":String(index+1),"action":action,"profileId":"personal","status":"done"]
    }
    let runtime: [String:Any] = [
      "personal":["status":selected ? "on" : "off","receivedBytes":130080,"sentBytes":92600,
        "connectedAt":Date().timeIntervalSince1970*1000-650000,"selectedServerId":"sample","latency":1257,"error":"Ошибка кандидата.",
        "egress":["ip":"192.0.2.4","changes":2,"meanChangeMs":120000,"switches":3,"meanSwitchMs":80000,"observedMs":360000]],
      "office":["status":"auth_required","needsLogin":true],
      "home":["status":"on","tunnelConnected":true,"routingReady":true,"selectedConfigId":"router","latencyProbe":["status":"done","fresh":true,
        "validUntil":Date().timeIntervalSince1970*1000+60000,"latency":128]],
      "travel":["status":"error","error":"Туннель прервался."],
      "media":["status":"off"],
      "general":["status":"direct","latencyProbe":["status":"done","fresh":true,
        "validUntil":Date().timeIntervalSince1970*1000+60000,"latency":12]]
    ]
    let data: [String:Any] = [
      "instanceId":"tray","revision":2,"state":["version":2,"profiles":profiles,"sourceLibrary":[
        ["id":"src-shared","name":"Вторая подписка","kind":"url","type":"subscription","users":["personal"]],
        ["id":"src-office","name":"Офисный сервер","kind":"file","type":"openvpn","users":[]],
        ["id":"src-home","name":"Домашний роутер","kind":"wireguard","type":"wireguard","users":[]]
      ],"settings":["switchThresholdMs":800]],
      "readiness":["daemon":true,"ipModeControl":true,"geoUpdates":true,"probeConcurrency":true,"profileLatency":true,"operationDetails":true,"vlessImport":true,"vlessBatchImport":true],"operations":operations,
      "operation":operations.last ?? [:],"runtime":["enforcementActive":true,
        "accessResults":["personal:video":["status":"partial","url":"https://www.youtube.com/","steps":[
          ["Label":"Страница","Host":"www.youtube.com","Route":"via","Profile":"personal","State":"ok","Status":200,"MS":104],
          ["Label":"JavaScript","Host":"i.ytimg.com","Route":"direct","Profile":"general","State":"ok","Status":200,"MS":130],
          ["Label":"Видео","Host":"","Route":"","Profile":"","State":"partial","MS":0,"Note":"Нет открытой ссылки на поток"]
        ]]],
        "ipMode":["active":"auto","saved":"auto"],"geodata":["updatedAt":1797418200000,"nextCheckAt":1797504600000],"profiles":runtime]
    ]
    if pause && path.hasPrefix("/api/hvpn/state") {
      held = { replyHandler(["status":200,"data":data],nil) }
    } else {
      replyHandler(["status":200,"data":data],nil)
    }
  }
}

@MainActor
private final class RoutingTestHandler: NSObject, WKScriptMessageHandlerWithReply {
  var actions: [String] = []
  func userContentController(_ userContentController: WKUserContentController,
                             didReceive message: WKScriptMessage,
                             replyHandler: @escaping (Any?, String?) -> Void) {
    let request = message.body as? [String: Any]
    let path = request?["path"] as? String ?? ""
    if path == "/api/hvpn/action" {
      guard let body = request?["body"] as? [String: Any],
            body["profileId"] as? String == "general", let action = body["action"] as? String else {
        return replyHandler(nil, "Unexpected routing action")
      }
      actions.append(action)
    } else if !path.hasPrefix("/api/hvpn/state") {
      return replyHandler(nil, "Unexpected request")
    }
    let rolledBack = actions.count == 3
    let active = actions.last == "start-routing" && !rolledBack
    let issue = actions.isEmpty ? "DNS Hvpn зарегистрирован, но macOS выбрала другой DNS по умолчанию." :
      (rolledBack ? "Пропал прямой маршрут через физическую сеть. Маршрутизация возобновится автоматически после восстановления сети." : "")
    let data: [String: Any] = [
      "instanceId": "test", "revision": 1,
      "state": ["version": 2, "profiles": [["id": "general", "type": "direct"]]],
      "readiness": ["daemon": true, "otherVPN": "Other VPN (utun5)",
                    "problem": issue],
      "runtime": ["enforcementActive": active, "waitingForNetwork": rolledBack, "profiles": ["general": ["status": active ? "direct" : "off"]]]
    ]
    replyHandler(["status": 200, "data": data], nil)
  }
}
