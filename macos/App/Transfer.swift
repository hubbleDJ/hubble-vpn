import AppKit
import CommonCrypto
import CryptoKit
import Security
import UniformTypeIdentifiers

enum TransferError: String, Error {
  case invalid = "Неверный пароль или повреждённый файл Hvpn."
  case size = "Лимит файла Hvpn — 192 МиБ. Выбери меньше данных или раздели экспорт на несколько файлов."
  case catalog = "Не удалось перенести данные. Проверь состав файла и обнови каталог. Возможно, он изменился или превышен лимит."
  case password = "Пароли не совпадают."
  case damaged = "Файл Hvpn повреждён или имеет неизвестный формат."
}

enum TransferCipher {
  private static let magic = Data("HVPN\u{1}".utf8)
  private static let plainMagic = Data("HVPN\u{2}".utf8)
  static let limit = 192 << 20
  static let fileLimit = limit + magic.count + 16 + 12 + 16

  private static func key(_ password: String, salt: Data) throws -> SymmetricKey {
    guard !password.isEmpty else { throw TransferError.invalid }
    let password = password.precomposedStringWithCanonicalMapping
    var output = [UInt8](repeating: 0, count: 32)
    defer { output.withUnsafeMutableBytes { _ = memset_s($0.baseAddress!, $0.count, 0, $0.count) } }
    let status = password.withCString { ptr in
      salt.withUnsafeBytes { bytes in
        CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), ptr, password.utf8.count,
          bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
          600_000, &output, 32)
      }
    }
    guard status == kCCSuccess else { throw TransferError.invalid }
    return SymmetricKey(data: output)
  }

  static func needsPassword(_ data: Data) throws -> Bool {
    if data.starts(with: magic) && data.count > magic.count + 16 + 28 { return true }
    if data.starts(with: plainMagic) && data.count > plainMagic.count + SHA256.Digest.byteCount { return false }
    throw TransferError.damaged
  }

  // v2 carries the same catalog in cleartext. The digest only detects damage.
  static func packPlain(_ data: Data) throws -> Data {
    guard !data.isEmpty, data.count <= limit else { throw TransferError.size }
    return plainMagic + Data(SHA256.hash(data: data)) + data
  }

  static func unpackPlain(_ data: Data) throws -> Data {
    guard try !needsPassword(data) else { throw TransferError.damaged }
    let payload = data.dropFirst(plainMagic.count + SHA256.Digest.byteCount)
    guard payload.count <= limit else { throw TransferError.size }
    let digest = data.dropFirst(plainMagic.count).prefix(SHA256.Digest.byteCount)
    guard digest.elementsEqual(SHA256.hash(data: payload)) else { throw TransferError.damaged }
    return Data(payload)
  }

  static func encrypt(_ data: Data, password: String) throws -> Data {
    guard !data.isEmpty, data.count <= limit else { throw TransferError.size }
    var random = [UInt8](repeating: 0, count: 16)
    guard SecRandomCopyBytes(kSecRandomDefault, 16, &random) == errSecSuccess else { throw TransferError.invalid }
    let header = magic + Data(random)
    let box = try AES.GCM.seal(data, using: key(password, salt: Data(random)), authenticating: header)
    guard let combined = box.combined else { throw TransferError.invalid }
    return header + combined
  }

  static func decrypt(_ data: Data, password: String) throws -> Data {
    let length = magic.count + 16
    guard data.count <= fileLimit, data.count > length + 28, data.starts(with: magic) else { throw TransferError.invalid }
    let header = data.prefix(length)
    do {
      let box = try AES.GCM.SealedBox(combined: data.dropFirst(length))
      return try AES.GCM.open(box, using: key(password, salt: header.suffix(16)), authenticating: header)
    } catch { throw TransferError.invalid }
  }
}

// Serialize with edits to the routing library. Secret material only crosses
// anonymous pipes between the signed app and its bundled catalog helper.
extension RoutingProfileStore {
  func transfer(_ request: Data, payload: Data = Data()) throws -> Data {
    let process = Process()
    let input = Pipe(), output = Pipe()
    #if PREVIEW_TEST
    let home = ProcessInfo.processInfo.environment["HOME"]!
    #else
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    #endif
    let archive = Bundle.main.resourceURL!.appendingPathComponent("management.pyz")
    process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
    process.arguments = ["-IBS", archive.path, "--transfer"]
    process.environment = ["HOME": home, "HVPN_ROUTING_FILE": try location().path,
                           "PATH": "/usr/bin:/bin", "LC_CTYPE": "UTF-8"]
    process.standardInput = input
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    do {
      try input.fileHandleForWriting.write(contentsOf: request + Data([10]))
      try input.fileHandleForWriting.write(contentsOf: payload)
      try input.fileHandleForWriting.close()
      let data = try output.fileHandleForReading.readToEnd()
      process.waitUntilExit()
      if process.terminationStatus == 2 { throw TransferError.size }
      guard process.terminationStatus == 0, let data, !data.isEmpty,
            data.count <= TransferCipher.limit else { throw TransferError.catalog }
      return data
    } catch {
      try? input.fileHandleForWriting.close()
      if process.isRunning { process.terminate() }
      throw (error as? TransferError) ?? TransferError.catalog
    }
  }
}

@MainActor private final class TransferFields: NSView, NSTextFieldDelegate {
  let first = NSSecureTextField()
  let second = NSSecureTextField()
  let plain = NSButton(checkboxWithTitle: "Без пароля", target: nil, action: nil)
  private let warning = NSTextField(wrappingLabelWithString: "")
  private let submit: NSButton
  private let exporting: Bool

  init(exporting: Bool, submit: NSButton) {
    self.exporting = exporting
    self.submit = submit
    super.init(frame: NSRect(x: 0, y: 0, width: 324, height: exporting ? 148 : 28))
    first.placeholderString = "Пароль файла"
    first.frame = NSRect(x: 0, y: exporting ? 86 : 0, width: 324, height: 26)
    first.delegate = self
    addSubview(first)
    if exporting {
      plain.frame = NSRect(x: 0, y: 122, width: 324, height: 22)
      plain.target = self
      plain.action = #selector(toggleProtection)
      addSubview(plain)
      second.frame = NSRect(x: 0, y: 50, width: 324, height: 26)
      second.placeholderString = "Повтори пароль"
      second.delegate = self
      addSubview(second)
      first.nextKeyView = second
      warning.frame = NSRect(x: 0, y: 0, width: 324, height: 42)
      warning.font = .systemFont(ofSize: 12)
      warning.textColor = .systemOrange
      addSubview(warning)
    }
    refresh()
  }

  required init?(coder: NSCoder) { nil }

  @objc private func toggleProtection() {
    let enabled = plain.state != .on
    first.isEnabled = enabled
    second.isEnabled = enabled
    if enabled { window?.makeFirstResponder(first) }
    refresh()
  }

  func controlTextDidChange(_ obj: Notification) { refresh() }

  private func refresh() {
    let withoutPassword = exporting && plain.state == .on
    let matches = !exporting || first.stringValue == second.stringValue
    submit.isEnabled = withoutPassword || (!first.stringValue.isEmpty && matches)
    warning.stringValue = withoutPassword
      ? "Все, у кого есть файл, смогут прочитать ключи, сертификаты и ссылки на подписки."
      : (!matches && !second.stringValue.isEmpty ? "Пароли не совпадают." : "")
  }
}

@MainActor enum TransferDialog {
  private enum Protection {
    case plain
    case encrypted(String)
  }

  private static func protection(export: Bool) throws -> Protection? {
    let alert = NSAlert()
    alert.messageText = export ? "Защита файла Hvpn" : "Открыть файл Hvpn"
    alert.informativeText = export
      ? "Задай любой пароль или выбери «Без пароля». Для открытия зашифрованного файла понадобится тот же пароль."
      : "Введи пароль, заданный при экспорте. Перед импортом можно проверить состав файла."
    let submit = alert.addButton(withTitle: export ? "Сохранить" : "Продолжить")
    alert.addButton(withTitle: "Отмена")
    let fields = TransferFields(exporting: export, submit: submit)
    alert.accessoryView = fields
    alert.window.initialFirstResponder = fields.first
    defer { fields.first.stringValue = ""; fields.second.stringValue = "" }
    guard alert.runModal() == .alertFirstButtonReturn else { return nil }
    if export && fields.plain.state == .on { return .plain }
    let value = fields.first.stringValue
    guard !value.isEmpty, !export || value == fields.second.stringValue else { throw TransferError.password }
    return .encrypted(value)
  }

  // Set owner-only permissions before publishing the archive, including when
  // replacing a file that had broader permissions.
  nonisolated private static func save(_ data: Data, to url: URL) throws {
    let files = FileManager.default
    let staging = try files.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                appropriateFor: url, create: true)
    defer { try? files.removeItem(at: staging) }
    let temp = staging.appendingPathComponent("export.hvpn")
    guard files.createFile(atPath: temp.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
      throw CocoaError(.fileWriteUnknown)
    }
    let file = try FileHandle(forWritingTo: temp)
    try file.write(contentsOf: data)
    try file.close()
    guard rename(temp.path, url.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
  }

  static func run(_ request: [String: Any], store: RoutingProfileStore) async throws -> String {
    if request["nearby"] as? Bool == true {
      let directory = try await store.location().deletingLastPathComponent().appendingPathComponent("nearby")
      let op = request["op"] as? String
      var archive: Data?
      if op == "export" {
        var query = request
        query.removeValue(forKey: "nearby")
        let raw = try await store.transfer(JSONSerialization.data(withJSONObject: query))
        archive = try await Task.detached { try TransferCipher.packPlain(raw) }.value
      }
      guard let op, ["import","export","devices"].contains(op) else { throw TransferError.invalid }
      let session = NearbyWindow(directory: directory, op: op, outgoing: archive)
      guard let result = await session.present() else { return "cancel" }
      if op == "export" { return "sent" }
      return try await importRaw(result, store: store)
    }
    let type = UTType(filenameExtension: "hvpn") ?? .data
    if request["op"] as? String == "export" {
      let panel = NSSavePanel()
      panel.allowedContentTypes = [type]
      panel.nameFieldStringValue = "Hvpn.hvpn"
      guard panel.runModal() == .OK, let url = panel.url, let mode = try protection(export: true) else { return "cancel" }
      let raw = try await store.transfer(JSONSerialization.data(withJSONObject: request))
      return try await Task.detached {
        switch mode {
        case .plain:
          try save(TransferCipher.packPlain(raw), to: url)
          return "savedPlain"
        case .encrypted(let pass):
          try save(TransferCipher.encrypt(raw, password: pass), to: url)
          return "saved"
        }
      }.value
    }
    guard request["op"] as? String == "import" else { throw TransferError.invalid }
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [type]
    guard panel.runModal() == .OK, let url = panel.url else { return "cancel" }
    let archive = try await Task.detached {
      let file = try FileHandle(forReadingFrom: url)
      defer { try? file.close() }
      guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true,
            let data = try file.read(upToCount: TransferCipher.fileLimit + 1),
            data.count <= TransferCipher.fileLimit else { throw TransferError.size }
      return data
    }.value
    let raw: Data
    if try TransferCipher.needsPassword(archive) {
      guard case .encrypted(let pass) = try protection(export: false) else { return "cancel" }
      raw = try await Task.detached { try TransferCipher.decrypt(archive, password: pass) }.value
    } else {
      raw = try await Task.detached { try TransferCipher.unpackPlain(archive) }.value
    }
    return try await importRaw(raw, store: store)
  }

  private static func importRaw(_ raw: Data, store: RoutingProfileStore) async throws -> String {
    let data = try await store.transfer(Data(#"{"op":"options"}"#.utf8), payload: raw)
    let menu = try JSONDecoder().decode(ImportOptions.self, from: data)
    guard let choice = menu.choose() else { return "cancel" }
    let request: [String: Any] = ["op": "inspect", "revision": menu.revision,
      "libraryRevision": menu.libraryRevision, "choice": choice]
    let result = try await store.transfer(JSONSerialization.data(withJSONObject: request), payload: raw)
    guard var info = try JSONSerialization.jsonObject(with: result) as? [String: Any] else { throw TransferError.catalog }
    func count(_ key: String) -> Int { info[key] as? Int ?? 0 }
    var lines = ["Профили — \(count("profiles")), конфигурации — \(count("configs"))",
                 "Профили маршрутизации — \(count("routes")), из них новых — \(count("newRoutes"))",
                 "Геонаборы — \(count("geo")), из них новых — \(count("newGeo"))"]
    if count("sourceCount") > 0 {
      lines.insert("Источники — \(count("sourceCount")), из них новых — \(count("newSources"))", at: 0)
    }
    if count("copies") > 0 { lines.append("Совпадения будут добавлены как копии (\(count("copies"))).") }
    if count("replaced") > 0 { lines.append("Будут заменены местные записи (\(count("replaced"))), включая данные в связанных профилях.") }
    if count("auto") > 0 { lines.append("С автоподключением — \(count("auto")).") }
    if info["general"] as? Bool == true { lines.append("У «Общего» объединятся блокировки и проверки, обновятся значок и автоподключение.") }
    if info["settings"] as? Bool == true { lines.append("Общие настройки будут заменены.") }
    if info["databases"] as? Bool == true { lines.append("Будут установлены базы GeoIP и GeoSite из файла.") }
    let alert = NSAlert()
    alert.messageText = "Импортировать в Hvpn?"
    alert.informativeText = lines.joined(separator: "\n") + "\n\nПродолжай, только если доверяешь источнику файла."
    alert.addButton(withTitle: "Импортировать")
    alert.addButton(withTitle: "Отмена")
    guard alert.runModal() == .alertFirstButtonReturn else { return "cancel" }
    info["op"] = "commit"
    info["choice"] = choice
    _ = try await store.transfer(JSONSerialization.data(withJSONObject: info), payload: raw)
    return "imported"
  }
}
