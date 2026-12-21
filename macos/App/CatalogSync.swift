import Combine
import CryptoKit
import SwiftUI
import WebKit

struct SyncRow: Decodable, Identifiable {
  let id, name, group: String
  let needs: [String]
}

struct SyncPlan: Codable {
  var mode = "off"
  var ids = Set<String>()
  var protected = Set<String>()
  var databases = false
  var receives: Bool { mode == "pull" }
  var publishes: Bool { ["all", "only", "except"].contains(mode) }
  var title: String {
    switch mode {
    case "pull": return "Автоприём"
    case "all": return "Отправка · всё"
    case "only": return "Выбрано · \(ids.count)"
    case "except": return "Исключено · \(ids.count)"
    default: return "Вручную"
    }
  }
}

@MainActor final class CatalogSync: ObservableObject {
  static let shared = CatalogSync()
  private let defaults = UserDefaults.standard
  private let key = "hvpn.sync.v1"
  private weak var view: WKWebView?
  private var store: RoutingProfileStore?
  private var job: Task<Void, Never>?
  private var session: NearbyPipe?
  @Published private(set) var plans: [String: SyncPlan] = [:]
  let addressUpdates = PassthroughSubject<(pin: String, address: String), Never>()
  @Published private var status: [String: String] = [:]

  func start(store: RoutingProfileStore, view: WKWebView) {
    self.store = store
    self.view = view
    if let data = defaults.data(forKey: key),
       let saved = try? JSONDecoder().decode([String: SyncPlan].self, from: data) {
      plans = saved
      restart()
    }
  }

  func summary(_ pin: String) -> String {
    let title = plans[pin]?.title ?? "Вручную"
    return title + (status[pin].map { " · " + $0 } ?? "")
  }

  func conflict(_ pin: String, _ plan: SyncPlan) -> Bool {
    plans.contains { other, existing in
      other != pin && (plan.receives || (plan.publishes && existing.receives))
    }
  }

  func save(_ pin: String, _ plan: SyncPlan) {
    guard !conflict(pin, plan) else { return }
    plans[pin] = plan.mode == "off" ? nil : plan
    defaults.set(try? JSONEncoder().encode(plans), forKey: key)
    defaults.removeObject(forKey: key+".last."+pin)
    status[pin] = nil
    restart()
  }

  func forget(_ pin: String) {
    defaults.removeObject(forKey: key+".links."+pin)
    save(pin, SyncPlan())
  }

  func rows() async throws -> [SyncRow] {
    guard let store else { throw TransferError.catalog }
    let raw = try await store.transfer(Data(#"{"op":"syncRows"}"#.utf8))
    return try JSONDecoder().decode([SyncRow].self, from: raw)
  }

  func restart() {
    job?.cancel()
    session?.stop()
    session = nil
    guard !plans.isEmpty, let store else { return }
    job = Task {
      guard let dir = try? await store.location().deletingLastPathComponent().appendingPathComponent("nearby") else { return }
      while !Task.isCancelled {
        let source = plans.first(where: { $0.value.receives })?.key
        let pins = plans.filter { $0.value.publishes }.map(\.key)
        if source == nil && pins.isEmpty { return }
        var failed = false
        var pairingMismatch = false
        do {
          let pipe = try NearbyPipe(directory: dir, action: source == nil ? "publish" : "pull",
                                     target: "", pin: source ?? "", pins: pins,
                                     digest: defaults.string(forKey: key+".last."+(source ?? "")) ?? "")
          session = pipe
          defer { pipe.stop(); if session === pipe { session = nil } }
          let event = try await Task.detached { try pipe.next() }.value
          try Task.checkCancellation()
          if let source {
            pairingMismatch = event.reason == "mismatch"
            try await pull(pipe, event, source, store)
          } else if event.event != "idle" {
            try await publish(pipe, event, store)
          }
        } catch {
          if Task.isCancelled { return }
          failed = true
          if let source {
            status[source] = pairingMismatch ? "Проверь ключ. Для перепривязки начни ручную передачу." : "Повтор через минуту"
          }
          else { for pin in pins where status[pin] == nil { status[pin] = "Ожидание сети" } }
        }
        let delay = source != nil ? (failed ? 60 : 45) : (failed ? 3 : 0)
        if delay > 0 { try? await Task.sleep(for: .seconds(delay)) }
      }
    }
  }

  private func complete(_ pin: String, _ event: NearbyEvent) {
    if let address = event.address { addressUpdates.send((pin, address)) }
    status[pin] = "Проверено " + Date.now.formatted(date: .omitted, time: .shortened)
  }

  private func publish(_ pipe: NearbyPipe, _ request: NearbyEvent, _ store: RoutingProfileStore) async throws {
    guard request.event == "request", let pin = request.pin, let plan = plans[pin], plan.publishes else {
      throw TransferError.catalog
    }
    status[pin] = "Проверка…"
    do {
      let policy = try JSONSerialization.jsonObject(with: JSONEncoder().encode(plan))
      let raw = try await store.transfer(JSONSerialization.data(withJSONObject: ["op": "syncExport", "policy": policy]))
      try Task.checkCancellation()
      let done = try await Task.detached {
        let digest = Data(SHA256.hash(data: raw)).base64EncodedString()
        let data = try digest == request.digest ? Data() : TransferCipher.packPlain(raw)
        try pipe.send(data, digest: digest)
        return try pipe.next()
      }.value
      try Task.checkCancellation()
      guard done.event == "done" else { throw TransferError.catalog }
      complete(pin, done)
    } catch {
      if !Task.isCancelled { status[pin] = "Проверь выбор и сеть" }
      throw error
    }
  }

  private func pull(_ pipe: NearbyPipe, _ event: NearbyEvent, _ pin: String, _ store: RoutingProfileStore) async throws {
    if event.event == "done" { complete(pin, event); return }
    guard event.event == "data", let size = event.size, let digest = event.digest, let view else {
      throw TransferError.catalog
    }
    let raw = try await Task.detached { try pipe.receive(size, acknowledge: false) }.value
    guard try await view.evaluateJavaScript("window.hvpnCanSync?.()") as? Bool == true else {
      status[pin] = "Ждём сохранения правок"
      return
    }
    try Task.checkCancellation()
    let mapKey = key+".links."+pin
    let links = defaults.dictionary(forKey: mapKey) as? [String:String] ?? [:]
    let request: [String:Any] = ["op":"syncInstall", "links":links]
    let result = try await store.transfer(JSONSerialization.data(withJSONObject: request), payload: raw)
    let next = try JSONDecoder().decode([String:String].self, from: result)
    try Task.checkCancellation()
    defaults.set(next, forKey: mapKey)
    defaults.set(digest, forKey: key+".last."+pin)
    _ = try? await view.evaluateJavaScript("void window.hvpnAfterSync?.()")
    try pipe.write(["ok":true])
    let done = try await Task.detached { try pipe.next() }.value
    try Task.checkCancellation()
    guard done.event == "done" else { throw TransferError.catalog }
    complete(pin, done)
  }
}

struct SyncSettings: View {
  let device: NearbyDevice
  let close: () -> Void
  @ObservedObject private var sync = CatalogSync.shared
  @State private var draft = SyncPlan()
  @State private var items: [SyncRow] = []
  @State private var failed = false

  private var linked: Set<String> { Set(items.flatMap(\.needs)) }
  private var visible: [SyncRow] { items.filter { draft.mode == "only" || !linked.contains($0.id) } }
  private var limited: Bool { draft.mode == "except" || draft.mode == "only" }
  private var selection: Set<String> { draft.ids.intersection(visible.map(\.id)) }

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text(device.name).font(.title2.bold()).lineLimit(1)
      Text(sync.summary(device.pin)).foregroundStyle(.secondary)
      Picker("Синхронизация", selection: $draft.mode) {
        Text("Вручную").tag("off")
        Text("Принимать автоматически").tag("pull")
        Text("Отправлять всё").tag("all")
        Text("Отправлять всё, кроме…").tag("except")
        Text("Отправлять выбранное").tag("only")
      }.onChange(of: draft.mode) { old, new in
        if new != sync.plans[device.pin]?.mode { draft.ids = [] }
        else { draft.ids = sync.plans[device.pin]?.ids ?? [] }
      }
      ScrollView {
        VStack(alignment: .leading, spacing: 9) {
          if sync.conflict(device.pin, draft) {
            Text("Для приёма нужен один источник. Сначала отключи синхронизацию с другими устройствами.").foregroundStyle(.orange)
          } else if draft.receives {
            Text("Это устройство сможет менять твои профили, ключи, правила и настройки без дополнительных запросов. Совпадения будут заменены. Отсутствующие записи останутся на Mac.")
          } else if draft.publishes {
            Text("Включи автоприём на втором устройстве. Вместе с профилями уходят их ключи и правила. Общие источники нужны всем использующим их профилям.")
            Toggle("Также передавать файлы баз GeoIP и GeoSite", isOn: $draft.databases)
            if limited {
              Text(draft.mode == "only" ? "Что передавать" : "Что исключить").font(.headline)
              if failed { Text("Не удалось открыть каталог.").foregroundStyle(.orange) }
              if !draft.ids.isSubset(of: Set(visible.map(\.id))) {
                Text("Состав каталога изменился. Проверь выбор.").foregroundStyle(.orange)
              }
              ForEach(visible) { row in
                Toggle(isOn: Binding(get: { draft.ids.contains(row.id) }, set: { enabled in
                  if enabled { draft.ids.insert(row.id) } else { draft.ids.remove(row.id) }
                })) {
                  HStack { Text(row.name); Spacer(); Text(row.group).font(.caption).foregroundStyle(.secondary) }
                }
              }
            }
          } else {
            Text("Автообмен выключен. Для ручной передачи выбери «Принять» или «Отправить».")
          }
        }.frame(maxWidth: .infinity, alignment: .leading)
      }
      HStack {
        Button("Назад", action: close).keyboardShortcut(.cancelAction)
        Spacer()
        Button("Сохранить") {
          draft.ids = limited ? selection : []
          draft.protected = draft.mode == "except" ? dependencies(draft.ids) : []
          sync.save(device.pin, draft)
          close()
        }.buttonStyle(.borderedProminent)
          .disabled(sync.conflict(device.pin, draft) || (limited && selection.isEmpty))
      }
    }.multilineTextAlignment(.leading).task {
      draft = sync.plans[device.pin] ?? SyncPlan()
      do { items = try await sync.rows() } catch { failed = true }
    }
  }

  private func dependencies(_ roots: Set<String>) -> Set<String> {
    var found = roots
    for _ in 0..<3 {
      for item in items where found.contains(item.id) { found.formUnion(item.needs) }
    }
    return found.subtracting(roots)
  }
}
