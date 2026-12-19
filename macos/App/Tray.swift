import AppKit
import SwiftUI
import WebKit

struct TrayProfile: Decodable, Identifiable, Equatable {
  let id, name, type, config, status, detail, reason: String
  let server: String?
  let latency: Int?
  var overThreshold: Bool? = nil
  var autoConnect: Bool? = nil
  let symbolName: String?
  var general: Bool { type == "direct" }
  var connected: Bool { status == "on" }
  var running: Bool { ["on", "connecting", "waiting", "stopping"].contains(status) }

  var symbol: String {
    if let symbolName, !symbolName.isEmpty { return symbolName }
    if general { return "globe" }
    if type == "bypass" { return "globe" }
    if type == "ssh" { return "lock.fill" }
    if type == "wireguard" { return "house.fill" }
    return type == "openvpn" ? "briefcase.fill" : "shield.lefthalf.filled"
  }
  var outline: String {
    if symbol == "shield.lefthalf.filled" { return "shield" }
    return symbol.hasSuffix(".fill") ? String(symbol.dropLast(5)) : symbol
  }
  var tint: Color {
    switch status {
    case "on": return general ? .secondary : Color(nsColor: HvpnPalette.live)
    case "connecting", "waiting", "stopping", "auth": return .orange
    case "error": return .red
    default: return .secondary
    }
  }
}

struct TraySnapshot: Decodable, Equatable {
  let ready, showWindow: Bool
  let notice: String
  let rows: [TrayProfile]
  var active: [TrayProfile] { rows.filter { !$0.general && $0.running } }
  var inactive: [TrayProfile] { rows.filter { !$0.general && !$0.running } }

  @MainActor static func read(_ view: WKWebView, action: String = "state", profile: TrayProfile? = nil) async throws -> TraySnapshot {
    let output: Any? = try await withCheckedThrowingContinuation { continuation in
      view.callAsyncJavaScript("return await window.hvpnMenu(action, id, config);",
        arguments: ["action": action, "id": profile?.id ?? "", "config": profile?.config ?? ""],
        in: nil, in: .page) { result in continuation.resume(with: result) }
    }
    return try decode(output)
  }

  static func decode(_ output: Any?) throws -> TraySnapshot {
    guard let data = output as? [String: Any] else { throw CocoaError(.coderReadCorrupt) }
    return try JSONDecoder().decode(Self.self, from: JSONSerialization.data(withJSONObject: data))
  }
}

// Shared by the dashboard and the status menu, even when both are hidden.
@MainActor
final class TrayCache: ObservableObject {
  @Published private(set) var snapshot: TraySnapshot?

  func update(_ next: TraySnapshot) {
    if snapshot != next { snapshot = next }
  }

  func invalidate() {
    snapshot = TraySnapshot(ready: false, showWindow: false, notice: "Восстанавливаем связь с приложением…", rows: [])
  }
}

struct TrayView: View {
  let webView: WKWebView
  @ObservedObject var cache: TrayCache
  let reveal: () -> Void
  let quit: () -> Void
  private var state: TraySnapshot? { cache.snapshot }
  @State private var pending = Set<String>()
  @State private var note = ""

  private func perform(_ action: String, _ profile: TrayProfile? = nil) {
    let key = profile?.id ?? "$auto"
    guard !pending.contains(key), !pending.contains("$auto") else { return }
    pending.insert(key)
    note = ""
    Task { @MainActor in
      defer { pending.remove(key) }
      do {
        let next = try await TraySnapshot.read(webView, action: action, profile: profile)
        note = next.notice
        if next.showWindow { reveal() }
      } catch {
        note = "Команда не подтверждена. Проверь состояние в окне Hvpn."
      }
    }
  }

  @Environment(\.colorScheme) private var colorScheme
  private static let width: CGFloat = 366
  private static let rowHeight: CGFloat = 50
  private static let controlSize: CGFloat = 30
  private static let inset: CGFloat = 5
  private static let padding: CGFloat = 9

  var body: some View {
    VStack(spacing: 0) {
      header
      separator
      let notice = !note.isEmpty ? note : state?.notice ?? ""
      if !notice.isEmpty {
        Label(notice, systemImage: "exclamationmark.triangle.fill")
          .font(.callout).foregroundStyle(.primary, .orange)
          .fixedSize(horizontal: false, vertical: true)
          .padding(.horizontal, Self.inset + Self.padding).padding(.vertical, 6)
      }
      if let state, !state.rows.isEmpty {
        let automatic = state.rows.filter { $0.autoConnect == true }
        if !automatic.isEmpty {
          let running = automatic.contains { !$0.general && $0.running } ||
            (state.active.isEmpty && automatic.contains { $0.general && $0.running })
          Button { perform(running ? "auto-stop" : "auto-start") } label: {
            HStack(spacing: 8) {
              Image(systemName: "power").foregroundStyle(running ? activeColor : captionColor)
                .frame(width: 20)
              Text("Автоподключение").fontWeight(.medium)
              Text("\(automatic.count)").foregroundStyle(captionColor)
              Spacer()
              if pending.contains("$auto") { ProgressView().controlSize(.small) }
              else { Text(running ? "Отключить" : "Включить") }
            }
            .padding(.horizontal, Self.padding).frame(height: 36).contentShape(Rectangle())
          }
          .buttonStyle(TrayButtonStyle()).padding(.horizontal, Self.inset)
          .disabled(!state.ready || !pending.isEmpty)
          separator
        }
        profiles(state).disabled(pending.contains("$auto"))
      } else if notice.isEmpty {
        ProgressView().controlSize(.small).padding(10)
      }
      separator
      Button(action: quit) {
        HStack {
          Text("Закрыть Hvpn")
          Spacer()
          Text("⌘Q").foregroundStyle(captionColor)
        }
        .padding(.horizontal, Self.padding).frame(height: 34).contentShape(Rectangle())
      }
      .buttonStyle(TrayButtonStyle())
      .help("Отключить VPN, остановить маршрутизацию и выйти")
      .padding(.horizontal, Self.inset)
    }
    .frame(width: Self.width)
    .font(.system(size: 13, weight: .regular))
    .task(id: note) {
      guard !note.isEmpty else { return }
      do { try await Task.sleep(for: .seconds(3)) } catch { return }
      note = ""
    }
  }

  private var separator: some View {
    Divider().padding(.horizontal, Self.inset + Self.padding).padding(.vertical, 2)
  }

  private var header: some View {
    HStack(spacing: 7) {
      Image(nsImage: TrayMark.brand).resizable().scaledToFit().frame(width: 28, height: 28).accessibilityHidden(true)
      (Text("Hubble ").fontWeight(.semibold) + Text("VPN").fontWeight(.medium)
        .foregroundColor(colorScheme == .dark ? Color(red: 172/255, green: 198/255, blue: 231/255) : captionColor))
        .font(.system(size: 15)).fixedSize()
      if let state, state.ready {
        let count = state.rows.filter { !$0.general }.count
        if count > 0 {
          let connected = state.active.filter(\.connected).count
          Text("\(connected) из \(count)")
            .font(.system(size: 12, weight: .regular)).foregroundStyle(captionColor).monospacedDigit()
            .accessibilityLabel("Подключено \(connected) из \(count)")
        }
      }
      Spacer()
      Button(action: reveal) {
        HStack(spacing: 4) {
          Text("Открыть")
          Image(systemName: "arrow.up.right").font(.system(size: 10, weight: .regular))
        }
        .font(.system(size: 13, weight: .regular)).padding(.horizontal, Self.padding).frame(height: 26).contentShape(Rectangle())
      }
      .buttonStyle(TrayButtonStyle())
      .accessibilityLabel("Открыть Hvpn").help("Открыть окно Hvpn")
    }
    .padding(.leading, Self.padding).padding(.horizontal, Self.inset).frame(height: 40)
  }

  private func profiles(_ state: TraySnapshot) -> some View {
    let connections = state.active + state.inactive
    let general = state.rows.filter(\.general)
    return ScrollView {
      LazyVStack(spacing: 0) {
        ForEach(connections) { profile in
          row(profile, shared: false)
            .overlay(alignment: .bottom) {
              if profile.id != connections.last?.id || !general.isEmpty {
                Divider().padding(.horizontal, Self.padding)
              }
            }
        }
        ForEach(general) { profile in
          row(profile, shared: !state.active.isEmpty)
        }
      }.padding(.horizontal, Self.inset)
    }
    .scrollBounceBehavior(.basedOnSize)
    .frame(height: CGFloat(min(state.rows.count, 6)) * Self.rowHeight)
  }

  private var captionColor: Color {
    Color.primary.opacity(colorScheme == .dark ? 0.76 : 0.82)
  }

  private var activeColor: Color {
    colorScheme == .dark ? Color(nsColor: HvpnPalette.live) : Color(red: 0.03, green: 0.36, blue: 0.62)
  }

  private func row(_ profile: TrayProfile, shared: Bool) -> some View {
    let subtitle = profile.connected ? (profile.server.flatMap { $0.isEmpty ? nil : $0 } ?? profile.detail) : profile.detail
    let latency = profile.latency.map { "\($0) мс" } ?? "—"
    let delayNote = profile.overThreshold == true ? "Задержка выше порога переключения" : profile.reason
    let warning: Color = colorScheme == .dark ? Color(red: 0.98, green: 0.77, blue: 0.48) : Color(red: 0.44, green: 0.18, blue: 0.01)
    let help = [profile.name, subtitle, profile.detail == subtitle ? "" : profile.detail, delayNote]
    return HStack(spacing: 2) {
      Button { perform("settings", profile) } label: {
        HStack(spacing: 8) {
          Image(systemName: profile.outline)
            .font(.system(size: 16)).frame(width: 21)
            .foregroundStyle(profile.connected && !profile.general ? activeColor : .primary)
          VStack(alignment: .leading, spacing: 2) {
            Text(profile.name).font(.system(size: 13, weight: .medium)).lineLimit(1)
            HStack(spacing: 5) {
              Circle().fill(profile.connected && !profile.general ? activeColor : profile.tint).frame(width: 6, height: 6)
              Text(subtitle).font(.system(size: 12)).foregroundStyle(captionColor).lineLimit(1)
            }
          }.frame(maxWidth: .infinity, alignment: .leading)
          Text(latency).monospacedDigit().lineLimit(1).minimumScaleFactor(0.8)
            .frame(width: 70, alignment: .trailing)
            .foregroundStyle(profile.overThreshold == true ? warning : profile.latency == nil ? captionColor : .primary)
            .help(delayNote)
        }
        .padding(.leading, Self.padding).padding(.trailing, 6)
        .frame(height: Self.rowHeight).contentShape(Rectangle())
      }
      .buttonStyle(TrayButtonStyle())
      .accessibilityLabel("Настройки \(profile.name), \(profile.detail), \(latency), \(delayNote)")
      .help(help.filter { !$0.isEmpty }.joined(separator: " · "))
      HStack(spacing: 0) {
        if pending.contains(profile.id) || profile.status == "stopping" {
          ProgressView().controlSize(.small).frame(width: Self.controlSize)
        } else if shared {
          Image(systemName: "link").foregroundStyle(captionColor)
            .frame(width: Self.controlSize)
            .accessibilityLabel("Общий туннель используется другими профилями")
            .help("«Общий» используется всеми подключениями. Остановить всю маршрутизацию можно в окне Hvpn.")
        } else if profile.running {
          if profile.status != "connecting" {
            control("arrow.clockwise", "Перезапустить", "reconnect", profile)
          }
          control("pause", "Остановить", "stop", profile)
        } else {
          control("play", "Запустить", "start", profile)
        }
      }
      .frame(width: 2 * Self.controlSize, alignment: .trailing)
      .disabled(state?.ready != true)
    }
    .padding(.trailing, Self.padding).frame(height: Self.rowHeight)
  }

  private func control(_ symbol: String, _ title: String, _ action: String, _ profile: TrayProfile) -> some View {
    Button { perform(action, profile) } label: {
      Image(systemName: symbol).font(.system(size: 13, weight: .regular))
        .frame(width: Self.controlSize, height: Self.controlSize).contentShape(Rectangle())
    }
    .buttonStyle(TrayButtonStyle())
    .help("\(title) · \(profile.name)").accessibilityLabel("\(title) \(profile.name)")
  }
}

// Highlight only the current click target.
private struct TrayButtonStyle: ButtonStyle {
  @State private var hovering = false
  @Environment(\.colorScheme) private var scheme
  @Environment(\.isEnabled) private var enabled

  func makeBody(configuration: Configuration) -> some View {
    configuration.label
      .background(configuration.isPressed && scheme == .dark ? Color(red: 38/255, green: 59/255, blue: 84/255)
                    : Color.primary.opacity(configuration.isPressed ? 0.18 : hovering && enabled ? 0.1 : 0),
                  in: RoundedRectangle(cornerRadius: 6, style: .continuous))
      .onHover { hovering = $0 }
      .opacity(enabled ? 1 : 0.45)
  }
}
