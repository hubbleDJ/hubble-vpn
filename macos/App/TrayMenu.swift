import AppKit
import Combine
import SwiftUI
import WebKit

@MainActor
final class TrayController: NSObject, NSMenuDelegate {
  private let webView: WKWebView
  private let entry = NSMenuItem()
  private var prepareRows: AnyCancellable?
  private var refresh: Timer?
  let menu = NSMenu(title: "Hvpn")
  private(set) lazy var item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
  var openWindow: OpenWindowAction?

  init(webView: WKWebView, cache: TrayCache) {
    self.webView = webView
    super.init()

    // Keep one hosting view and its state across presentations. AppKit owns
    // the menu window, mouse tracking, placement and dismissal.
    let content = TrayView(webView: webView, cache: cache,
      reveal: { [weak self] in self?.reveal() },
      quit: { [weak self] in self?.quit() })
      .fixedSize()
      .onGeometryChange(for: CGSize.self) { $0.size } action: { [weak self] size in
        self?.resize(to: size)
      }
    let host = NSHostingView(rootView: content)
    host.sizingOptions = []
    host.setFrameSize(host.fittingSize)
    entry.view = host
    menu.autoenablesItems = false
    menu.addItem(entry)
    menu.delegate = self

    // Warm up the first list when the dashboard publishes it. Latency and
    // traffic changes must not force a layout while the menu is closed.
    prepareRows = cache.$snapshot.map { $0?.rows.count ?? 0 }
      .removeDuplicates().receive(on: RunLoop.main)
      .sink { [weak self] _ in
        guard let self, let host = self.entry.view, host.window == nil else { return }
        self.resize(to: host.fittingSize)
        host.layoutSubtreeIfNeeded()
      }
  }

  func install() {
    item.button?.image = TrayMark.image
    item.button?.setAccessibilityLabel("Hubble VPN")
    item.menu = menu
  }

  private func resize(to size: CGSize) {
    guard let host = entry.view, size.width > 0, size.height > 0, host.frame.size != size else { return }
    host.setFrameSize(size)
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    // The host is detached while closed. Size it from the cached snapshot
    // before tracking begins, even if the profile count changed meanwhile.
    if let host = entry.view { resize(to: host.fittingSize) }
  }

  func menuWillOpen(_ menu: NSMenu) {
    // Menu tracking has its own run-loop mode. Never wait for WebKit or the
    // daemon before presenting the cached rows.
    refresh?.invalidate()
    let timer = Timer(fireAt: .now, interval: 2, target: self,
                      selector: #selector(refreshMenu), userInfo: nil, repeats: true)
    refresh = timer
    RunLoop.main.add(timer, forMode: .common)
  }

  @objc private func refreshMenu() {
    webView.evaluateJavaScript("window.hvpnRefreshMenu?.()", completionHandler: nil)
  }

  func menuDidClose(_ menu: NSMenu) {
    refresh?.invalidate()
    refresh = nil
  }

  private func reveal() {
    menu.cancelTrackingWithoutAnimation()
    if let window = webView.window, window.isVisible || window.isMiniaturized {
      if window.isMiniaturized { window.deminiaturize(nil) }
      window.makeKeyAndOrderFront(nil)
    } else {
      openWindow?(id: "main")
    }
    NSApp.activate(ignoringOtherApps: true)
  }

  private func quit() {
    menu.cancelTrackingWithoutAnimation()
    NSApp.terminate(nil)
  }
}
