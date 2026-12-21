import SwiftUI
import CoreImage.CIFilterBuiltins

struct NearbyDevice: Codable, Identifiable {
  let name, address, pin: String
  var id: String { pin }
}

struct NearbyEvent: Decodable {
  let event: String
  let devices: [NearbyDevice]?
  let address, qr, name, pin, code, reason: String?
  let trusted, saveFailed, rebind: Bool?
  let replaced: String?
  let size: Int?
  let digest: String?
}

// The native side owns the pairing material and archive. Only the choice
// and completion status cross the WebKit bridge.
final class NearbyPipe: @unchecked Sendable {
  let task = Process()
  private let input = Pipe(), output = Pipe()

  init(directory: URL, action: String, target: String, pin: String, pins: [String] = [], digest: String = "") throws {
    guard let url = Bundle.main.url(forAuxiliaryExecutable: "hvpnctl") else { throw TransferError.catalog }
    task.executableURL = url
    task.arguments = ["nearby"]
    task.standardInput = input
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    try task.run()
    do {
      try write(["dir": directory.path, "op": action, "name": Host.current().localizedName ?? "Mac",
                 "target": target, "pin": pin, "pins": pins, "digest": digest])
    } catch { stop(); throw error }
  }

  func stop() { if task.isRunning { task.terminate() } }
  deinit { stop() }

  func write(_ value: [String: Any]) throws {
    try input.fileHandleForWriting.write(contentsOf: JSONSerialization.data(withJSONObject: value) + Data([10]))
  }

  // One background reader per session. Binary data follows the size line
  // without base64 expansion, and never needs an intermediate file.
  func next() throws -> NearbyEvent {
    var line = Data()
    while line.count < 65536 {
      guard let byte = try output.fileHandleForReading.read(upToCount: 1)?.first else { throw TransferError.catalog }
      if byte == 10 { return try JSONDecoder().decode(NearbyEvent.self, from: line) }
      line.append(byte)
    }
    throw TransferError.size
  }

  func send(_ archive: Data, digest: String = "") throws {
    try write(["size": archive.count, "digest": digest])
    try input.fileHandleForWriting.write(contentsOf: archive)
  }

  func receive(_ size: Int, acknowledge: Bool = true) throws -> Data {
    guard (1...TransferCipher.fileLimit).contains(size) else { throw TransferError.size }
    var data = Data()
    data.reserveCapacity(size)
    while data.count < size {
      guard let part = try output.fileHandleForReading.read(upToCount: min(size - data.count, 65536)),
            !part.isEmpty else { throw TransferError.damaged }
      data.append(part)
    }
    let raw = try TransferCipher.unpackPlain(data)
    if acknowledge { try write(["ok": true]) }
    return raw
  }
}

@MainActor final class NearbyWindow: NSObject, ObservableObject, NSWindowDelegate {
  fileprivate enum Phase {
    case waiting(String), keyChanged(String), choose, devices, sync(NearbyDevice), receive(String, NSImage), confirm(NearbyEvent), failed(String)
  }
  @Published fileprivate var phase = Phase.waiting("Подготовка…")
  @Published fileprivate var devices: [NearbyDevice] = []
  @Published fileprivate var remember = false
  @Published fileprivate var awaitingPairing = false
  @Published fileprivate var address = ""
  fileprivate let op: String
  private let directory: URL
  private let outgoing: Data?
  private var worker: NearbyPipe?
  private var expiry: Task<Void, Never>?
  private var panel: NSPanel?
  private var completion: CheckedContinuation<Data?, Never>?

  init(directory: URL, op: String, outgoing: Data?) {
    self.directory = directory
    self.op = op
    self.outgoing = outgoing
  }

  func present() async -> Data? {
    await withCheckedContinuation { result in
      completion = result
      let panel = NSPanel(contentRect: .zero, styleMask: [.titled,.closable], backing: .buffered, defer: false)
      panel.title = "Hvpn · Локальная сеть"
      panel.appearance = NSAppearance(named: .darkAqua)
      panel.isReleasedWhenClosed = false
      panel.sharingType = .none
      panel.delegate = self
      panel.contentView = NSHostingView(rootView: NearbyView(model: self))
      panel.setContentSize(NSSize(width: 472, height: 484))
      self.panel = panel
      if let parent = NSApp.keyWindow, parent.attachedSheet == nil {
        parent.beginSheet(panel)
      } else {
        panel.center()
        panel.makeKeyAndOrderFront(nil)
      }
      start(op == "import" ? "receive" : "list")
    }
  }

  func windowWillClose(_ notification: Notification) { finish() }

  fileprivate func finish(_ result: Data? = nil) {
    guard let done = completion else { return }
    completion = nil
    expiry?.cancel()
    worker?.stop()
    worker = nil
    if let panel {
      panel.sheetParent?.endSheet(panel)
      panel.orderOut(nil)
      panel.contentView = nil
      self.panel = nil
    }
    done.resume(returning: result)
  }

  private func fail(_ reason: String?) {
    expiry?.cancel()
    worker?.stop()
    worker = nil
    let text: String
    switch reason {
    case "mismatch": text = "Не удалось подтвердить устройство. Проверь адрес или используй новый QR-код. Данные не отправлены."
    case "pairing": text = "Отправитель не подтвердил ключ. Открой приём заново и попроси отправителя ввести адрес вручную или отсканировать новый QR-код."
    case "network": text = "Подключи Mac к сети Wi-Fi или Ethernet с локальным IPv4-адресом."
    case "rejected": text = "Передача отклонена."
    case "timeout": text = "Время ожидания истекло. Открой приём заново."
    case "invalid": text = "Проверь адрес и порт на экране приёма."
    case "damaged": text = "Архив не прошёл проверку. Повтори отправку."
    default: text = "Проверь доступ к локальной сети и открой приём на втором устройстве. Оба устройства должны быть в одной сети."
    }
    phase = .failed(text)
  }

  private func limitConfirmationTime() {
    expiry?.cancel()
    expiry = Task { [weak self] in
      try? await Task.sleep(for: .seconds(115))
      if !Task.isCancelled { self?.fail("timeout") }
    }
  }

  fileprivate func rebind() {
    guard case .keyChanged = phase, let worker else { return }
    expiry?.cancel()
    do {
      try worker.write(["rebind": true])
      phase = .waiting("Подключаемся для сверки кода…")
    } catch { fail(nil) }
  }

  fileprivate func approve() {
    guard case .confirm(let peer) = phase, let worker else { return }
    expiry?.cancel()
    do {
      try worker.write(["allow": true, "remember": peer.rebind == true || remember])
      phase = .waiting("Ждём подтверждения на втором устройстве…")
    } catch { fail(nil) }
  }

  fileprivate func start(_ action: String, target: String = "", pin: String = "") {
    if action == "forget" { CatalogSync.shared.forget(pin) }
    expiry?.cancel()
    worker?.stop()
    worker = nil
    remember = false
    awaitingPairing = false
    phase = .waiting(action == "send" ? "Подключаемся…" : "Подготовка…")
    do {
      let pipe = try NearbyPipe(directory: directory, action: action, target: target, pin: pin)
      worker = pipe
      Task { await consume(pipe, action) }
    } catch { fail(nil) }
  }

  private func consume(_ pipe: NearbyPipe, _ action: String) async {
    var received: Data?
    var sent = false
    do {
      while worker === pipe {
        let reply = try await Task.detached { try pipe.next() }.value
        guard worker === pipe else { return }
        switch reply.event {
        case "devices":
          devices = (reply.devices ?? []).sorted { $0.name < $1.name }
          phase = op == "devices" ? .devices : .choose
          return
        case "ready":
          let qr = CIFilter.qrCodeGenerator()
          qr.message = Data((reply.qr ?? "").utf8)
          qr.correctionLevel = "M"
          guard let image = qr.outputImage?.transformed(by: CGAffineTransform(scaleX: 8,y: 8)),
                let cg = CIContext().createCGImage(image, from: image.extent) else { throw TransferError.catalog }
          phase = .receive(reply.address ?? "", NSImage(cgImage: cg, size: image.extent.size))
        case "awaitPairing":
          guard action == "receive", case .receive = phase else { throw TransferError.catalog }
          awaitingPairing = true
        case "keyChanged":
          guard action == "send", !sent else { throw TransferError.catalog }
          phase = .keyChanged(reply.name ?? "Устройство")
          limitConfirmationTime()
        case "peer":
          phase = .confirm(reply)
          limitConfirmationTime()
        case "send":
          guard let outgoing, action == "send", !sent else { throw TransferError.catalog }
          phase = .waiting("Передаём выбранные данные…")
          try await Task.detached { try pipe.send(outgoing) }.value
          sent = true
        case "data":
          guard action == "receive", received == nil, let size = reply.size else { throw TransferError.catalog }
          phase = .waiting("Получаем данные…")
          received = try await Task.detached { try pipe.receive(size) }.value
        case "done":
          if action == "forget" { start("list"); return }
          guard sent || received != nil else { throw TransferError.catalog }
          if let replaced = reply.replaced { CatalogSync.shared.forget(replaced) }
          if reply.saveFailed == true {
            let alert = NSAlert()
            alert.messageText = "Данные переданы, но запомнить устройство не удалось."
            alert.runModal()
          }
          finish(received ?? Data())
          return
        default: fail(reply.reason); return
        }
      }
    } catch TransferError.damaged {
      if worker === pipe { fail("damaged") }
    } catch {
      if worker === pipe { fail(nil) }
    }
  }
}

private struct NearbyView: View {
  @ObservedObject var model: NearbyWindow
  @ObservedObject private var sync = CatalogSync.shared

  var body: some View {
    VStack(spacing: 16) {
      switch model.phase {
      case .waiting(let text):
        Spacer()
        ProgressView().controlSize(.small)
        Text(text)
      case .sync(let peer):
        SyncSettings(device: peer) { model.phase = .devices }
      case .devices, .choose:
        let sending = model.op == "export"
        Text(sending ? "Кому отправить" : "Доверенные устройства").font(.title2.bold())
        if sending {
          Text("Открой «Принять» на втором устройстве и введи адрес с его экрана.").foregroundStyle(.secondary)
          HStack {
            TextField("IP или IP:порт", text: $model.address).textFieldStyle(.roundedBorder)
            Button("Далее") { model.start("send", target: model.address) }
              .disabled(model.address.isEmpty).keyboardShortcut(.defaultAction)
          }.controlSize(.large)
          if !model.devices.isEmpty { Text("Доверенные устройства").font(.headline) }
        } else {
          Text("Настрой синхронизацию для каждого устройства. При смене IP Hvpn найдёт его в локальной сети.").foregroundStyle(.secondary)
          if model.devices.isEmpty { Text("Пока нет сохранённых устройств.") }
        }
        ScrollView {
          ForEach(model.devices) { device in
            HStack {
              Image(systemName: "checkmark.shield").foregroundStyle(.cyan)
              VStack(alignment: .leading) {
                Text(device.name).lineLimit(1)
                if !sending { Text(sync.summary(device.pin)).font(.caption).foregroundStyle(.cyan) }
                Text(device.address + " · " + device.pin.prefix(10)).font(.caption.monospaced()).foregroundStyle(.secondary)
              }
              Spacer()
              if !sending { Button("Настроить") { model.phase = .sync(device) } }
              Button(sending ? "Выбрать" : "Забыть") {
                model.start(sending ? "send" : "forget", target: device.address, pin: device.pin)
              }
            }.padding(.vertical, 6)
            Divider()
          }
        }
      case .receive(let address, let qr):
        Text("Приём данных").font(.title2.bold())
        Image(nsImage: qr).interpolation(.none).resizable().scaledToFit().frame(width: 220,height: 220)
          .padding(14).background(.white).accessibilityLabel("QR-код для отправителя")
        Text(address).font(.title3.monospaced()).textSelection(.enabled).foregroundStyle(.cyan)
        if model.awaitingPairing {
          Text("Не удалось подтвердить привязку. Приём открыт. На отправителе нажми «Перепривязать» и сверь код.").foregroundStyle(.orange)
        } else {
          Text("В Hvpn выбери «Отправить» и отсканируй QR-код или введи адрес. Приём открыт на 3 минуты.").foregroundStyle(.secondary)
        }
      case .keyChanged(let name):
        Spacer()
        Image(systemName: "exclamationmark.shield").font(.largeTitle).foregroundStyle(.orange)
        Text("Ключ устройства изменился").font(.title2.bold())
        Text(name).font(.headline).lineLimit(2)
        Text("Так бывает после сброса приложения. По этому адресу может отвечать другое устройство. Данные ещё не отправлены.")
        Text("Проверь, что на нужном устройстве открыт приём. После сверки кода и передачи старая привязка будет заменена. Автосинхронизацию нужно будет настроить заново.").foregroundStyle(.secondary)
        Button("Перепривязать") { model.rebind() }
          .buttonStyle(.borderedProminent).controlSize(.large)
      case .confirm(let peer):
        Spacer()
        Text(peer.name ?? "Устройство").font(.title2.bold()).lineLimit(2)
        if peer.rebind == true {
          Text("Сверь код на обоих экранах. При совпадении подтверди перепривязку и передачу. Устройство будет сохранено.")
        } else if peer.trusted == true {
          Text("Доверенное устройство · " + String((peer.pin ?? "").prefix(10))).foregroundStyle(.secondary)
        } else {
          Text("Сверь код на обоих устройствах. Если коды разные, отмени передачу.")
        }
        Text(peer.code ?? "").font(.system(size: 38, weight: .medium, design: .monospaced)).foregroundStyle(.cyan)
        if peer.trusted != true && peer.rebind != true { Toggle("Запомнить устройство", isOn: $model.remember) }
        Button(peer.rebind == true ? "Коды совпадают" : (model.op == "import" ? "Принять" : "Отправить")) { model.approve() }
          .buttonStyle(.borderedProminent).controlSize(.large)
      case .failed(let reason):
        Spacer()
        Image(systemName: "exclamationmark.triangle").font(.title).foregroundStyle(.orange)
        Text("Передача не завершена").font(.title2.bold())
        Text(reason).foregroundStyle(.secondary)
        Button("Повторить") { model.start(model.op == "import" ? "receive" : "list") }
      }
      Spacer(minLength: 0)
      if case .sync = model.phase { EmptyView() } else {
        Button(model.op == "devices" ? "Готово" : "Отмена") { model.finish() }.keyboardShortcut(.cancelAction)
      }
    }.padding(24).frame(width: 472,height: 484).multilineTextAlignment(.center)
      .onReceive(sync.addressUpdates) { update in
        guard let index = model.devices.firstIndex(where: { $0.pin == update.pin }) else { return }
        let current = model.devices[index]
        if current.address != update.address {
          model.devices[index] = NearbyDevice(name: current.name, address: update.address, pin: current.pin)
        }
      }
  }
}
