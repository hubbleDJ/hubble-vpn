import AppKit
import SwiftUI
import WebKit

@MainActor
final class HvpnDelegate: NSObject, NSApplicationDelegate {
  private let panel = Panel()
  lazy var dashboard = panel.makeView()
  lazy var tray = TrayController(webView: dashboard, cache: panel.tray)
  private var owner: Process?
  private var input: FileHandle?
  private var quitting = false
  private var confirmingQuit = false

  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

  func applicationDidFinishLaunching(_ notification: Notification) {
    #if !PREVIEW_TEST
    tray.install()
    startSession()
    #endif
  }

  private func startSession() {
    guard !quitting, owner == nil,
          let url = Bundle.main.url(forAuxiliaryExecutable: "hvpnctl") else { return }
    let task = Process(), pipe = Pipe()
    task.executableURL = url
    task.arguments = ["app-session"]
    task.standardInput = pipe
    task.standardOutput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice
    task.terminationHandler = { [weak self] finished in
      Task { @MainActor in
        guard let self, self.owner === finished else { return }
        self.owner = nil
        self.input = nil
        if self.quitting {
          NSApp.reply(toApplicationShouldTerminate: true)
        } else {
          try? await Task.sleep(for: .seconds(2))
          self.startSession()
        }
      }
    }
    do {
      try task.run()
      owner = task
      input = pipe.fileHandleForWriting
      try input?.write(contentsOf: Data(Bridge.appID.utf8))
    } catch {
      try? input?.close()
      input = nil
      if task.isRunning { task.terminate() }
    }
  }

  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if !quitting && !confirmingQuit {
      confirmingQuit = true
      Task { @MainActor in
        // Closing the last window retains the dashboard. Only quitting the
        // process would discard in-memory edits.
        let dirty = try? await dashboard.evaluateJavaScript("window.hvpnHasDrafts?.()")
        if dirty as? Bool == true {
          let alert = NSAlert()
          alert.messageText = "Есть несохранённые правила"
          alert.informativeText = "При выходе из Hvpn черновики маршрутизации будут потеряны."
          alert.addButton(withTitle: "Вернуться")
          alert.addButton(withTitle: "Выйти без сохранения")
          if alert.runModal() != .alertSecondButtonReturn {
            confirmingQuit = false
            NSApp.reply(toApplicationShouldTerminate: false)
            return
          }
        }
        confirmingQuit = false
        quitting = true
        stopSession()
      }
    }
    return .terminateLater
  }

  private func stopSession() {
    guard let task = owner else {
      NSApp.reply(toApplicationShouldTerminate: true)
      return
    }
    // Only a real exit closes the pipe. Await cleanup without blocking AppKit.
    try? input?.close()
    input = nil
    Task { @MainActor [weak self] in
      try? await Task.sleep(for: .seconds(8))
      guard let self, self.owner === task else { return }
      self.owner = nil
      if task.isRunning { task.terminate() }
      NSApp.reply(toApplicationShouldTerminate: true)
    }
  }
}

#if !PREVIEW_TEST
@main
#endif
struct HvpnApp: App {
  @NSApplicationDelegateAdaptor(HvpnDelegate.self) var delegate
  @Environment(\.openWindow) private var openWindow

  var body: some Scene {
    WindowGroup("Hvpn", id: "main") {
      DashboardView(view: delegate.dashboard).frame(minWidth: 835, minHeight: 575)
        .ignoresSafeArea(.container, edges: .top)
        .onAppear { delegate.tray.openWindow = openWindow }
        .preferredColorScheme(.dark)
    }
    .windowStyle(.hiddenTitleBar)
    .defaultSize(width: 1364, height: 834)
    .windowResizability(.contentMinSize)
    .commands {
      CommandGroup(replacing: .newItem) {}
      CommandGroup(replacing: .appTermination) {
        Button("Закрыть Hvpn") { NSApp.terminate(nil) }.keyboardShortcut("q")
      }
    }
  }
}
