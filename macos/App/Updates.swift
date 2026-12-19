import AppKit
import CryptoKit
import Foundation

enum UpdateError: Error {
  case unavailable, invalid, missing, install, interrupted, resetPartial
}

// Only the tag is used to construct the asset URL. Neither the UI nor the
// manifest can supply an arbitrary URL, file path or installer command.
struct AppRelease {
  static let base = "https://github.com/hubbleDJ/hubble-vpn/releases/"
  static let latest = URL(string: base + "latest/download/hvpn-update.txt")!
  let version: String
  let build: Int
  let size: Int
  let digest: String
  var url: URL { URL(string: Self.base + "download/v\(version)/Hubble-VPN-macOS-arm64.pkg")! }

  init(_ data: Data, key: String) throws {
    guard data.count <= 4096, let text = String(data: data, encoding: .ascii) else { throw UpdateError.invalid }
    let parts = text.components(separatedBy: "\n")
    guard parts.count == 3, parts[2].isEmpty,
          let pk = Data(base64Encoded: key), let sig = Data(base64Encoded: parts[1]),
          let publicKey = try? P256.Signing.PublicKey(derRepresentation: pk),
          let signature = try? P256.Signing.ECDSASignature(derRepresentation: sig),
          publicKey.isValidSignature(signature, for: Data(parts[0].utf8)) else { throw UpdateError.invalid }
    let p = parts[0].components(separatedBy: "|")
    guard p.count == 7, p[0] == "hvpn-v1",
          p[1].wholeMatch(of: #/[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}/#) != nil,
          let number = Int(p[2]), (1...2100000000).contains(number),
          let bytes = Int(p[3]), (1...134217728).contains(bytes),
          p[4].wholeMatch(of: #/[a-f0-9]{64}/#) != nil else { throw UpdateError.invalid }
    version = p[1]; build = number; size = bytes; digest = p[4]
  }

  func verify(_ data: Data) throws {
    guard data.count == size,
          SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == digest
    else { throw UpdateError.invalid }
  }
}

// One transfer per instance. URLSession serializes the delegate callbacks.
// Write packets as they arrive so a broken connection leaves a usable prefix.
private final class GitHubDownload: NSObject, URLSessionDataDelegate, @unchecked Sendable {
  private let limit: Int
  private let file: FileHandle?
  private let offset: Int
  private let report: @Sendable (Int) -> Void
  private var received = 0
  private var manifest = Data()
  private var failure: Error?
  private var completion: CheckedContinuation<Data, Error>?

  init(_ limit: Int, file: FileHandle? = nil, offset: Int = 0,
       report: @escaping @Sendable (Int) -> Void = { _ in }) {
    self.limit = limit
    self.file = file
    self.offset = offset
    self.report = report
  }

  private func headers(_ request: URLRequest) -> URLRequest {
    var request = request
    request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
    if offset > 0 { request.setValue("bytes=\(offset)-", forHTTPHeaderField: "Range") }
    return request
  }

  func urlSession(_ session: URLSession, task: URLSessionTask,
                  willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                  completionHandler: @escaping (URLRequest?) -> Void) {
    guard let url = request.url, url.scheme == "https", url.user == nil, url.password == nil,
          url.port == nil || url.port == 443,
          ["github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"].contains(url.host ?? "")
    else { completionHandler(nil); return }
    completionHandler(headers(request))
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                  completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
    do {
      guard let http = response as? HTTPURLResponse else { throw UpdateError.unavailable }
      let range = http.value(forHTTPHeaderField: "Content-Range")
      switch http.statusCode {
      case 200:
        guard range == nil else { throw UpdateError.invalid }
        received = 0
      case 206 where file != nil:
        guard offset > 0, range?.lowercased() == "bytes \(offset)-\(limit-1)/\(limit)" else { throw UpdateError.resetPartial }
        received = offset
      case 416: throw UpdateError.resetPartial
      case 404: throw UpdateError.missing
      case 408, 429, 500...599: throw file == nil ? UpdateError.unavailable : UpdateError.interrupted
      default: throw UpdateError.unavailable
      }
      guard (http.value(forHTTPHeaderField:"Content-Encoding") ?? "identity").lowercased() == "identity",
            response.expectedContentLength <= Int64(limit - received) else { throw UpdateError.invalid }
      if let file {
        if received == 0 { try file.truncate(atOffset: 0) }
        try file.seek(toOffset: UInt64(received))
        report(received * 100 / limit)
      }
      completionHandler(.allow)
    } catch {
      failure = error
      completionHandler(.cancel)
    }
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    guard failure == nil else { return }
    do {
      guard data.count <= limit - received else {
        try file?.truncate(atOffset: 0)
        throw UpdateError.invalid
      }
      if let file { try file.write(contentsOf: data) } else { manifest.append(data) }
      let before = received * 100 / limit
      received += data.count
      if before != received * 100 / limit { report(received * 100 / limit) }
    } catch {
      failure = error
      dataTask.cancel()
    }
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    defer { completion = nil }
    if let issue = failure ?? error { completion?.resume(throwing: issue) }
    else if file != nil && received != limit { completion?.resume(throwing: UpdateError.interrupted) }
    else { completion?.resume(returning: manifest) }
  }

  func get(_ url: URL, configuration: URLSessionConfiguration = .ephemeral) async throws -> Data {
    configuration.timeoutIntervalForRequest = 20
    configuration.timeoutIntervalForResource = file == nil ? 35 : 300
    configuration.httpShouldSetCookies = false
    configuration.urlCredentialStorage = nil
    configuration.urlCache = nil
    let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        completion = continuation
        let task = session.dataTask(with: headers(URLRequest(url: url)))
        task.resume()
        if Task.isCancelled { task.cancel() }
      }
    } onCancel: {
      session.getAllTasks { tasks in tasks.forEach { $0.cancel() } }
    }
  }
}

struct PackageDownload {
  let release: AppRelease
  let folder: URL
  var partial: URL { folder.appendingPathComponent("update-\(release.digest).part") }

  private func retryable(_ error: Error) -> Bool {
    if case UpdateError.interrupted = error { return true }
    guard let urlError = error as? URLError else { return false }
    return [.networkConnectionLost, .notConnectedToInternet, .cannotConnectToHost, .cannotFindHost,
            .dnsLookupFailed, .timedOut, .dataNotAllowed, .badServerResponse, .cannotDecodeRawData].contains(urlError.code)
  }

  func run(configuration: URLSessionConfiguration = .ephemeral,
           pause: (Int) async throws -> Void = { try await Task.sleep(for: .seconds($0)) },
           report: @escaping @Sendable (Int, Int) -> Void = { _,_ in }) async throws -> Data {
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
    let fd = open(partial.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_EXLOCK | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw UpdateError.unavailable }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? file.close() }
    let delays = [1,2,4,8,16,30]
    var retries = 0
    var reset = false
    while true {
      try Task.checkCancellation()
      let offset = Int(try file.seekToEnd())
      if offset > release.size { try file.truncate(atOffset: 0); continue }
      do {
        if offset < release.size {
          report(offset * 100 / release.size, 0)
          let transfer = GitHubDownload(release.size, file: file, offset: offset) { report($0, 0) }
          _ = try await transfer.get(release.url, configuration: configuration)
        }
        try Task.checkCancellation()
        let data = try Data(contentsOf: partial)
        do { try release.verify(data) }
        catch {
          try file.truncate(atOffset: 0)
          guard offset > 0 && !reset else { throw error }
          reset = true
          continue
        }
        return data
      } catch UpdateError.resetPartial {
        try file.truncate(atOffset: 0)
        guard offset > 0 && !reset else { throw UpdateError.invalid }
        reset = true
      } catch {
        try Task.checkCancellation()
        guard retryable(error) else { throw error }
        let saved = Int(try file.seekToEnd())
        if saved == release.size { continue }
        guard retries < delays.count else { throw UpdateError.interrupted }
        let seconds = delays[retries]
        retries += 1
        report(saved * 100 / release.size, seconds)
        try await pause(seconds)
      }
    }
  }
}

@MainActor
final class AppUpdates {
  private let prefs = UserDefaults.standard
  private let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
  private let build = Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 0
  private let key = Bundle.main.object(forInfoDictionaryKey: "HvpnUpdatePublicKey") as? String ?? ""
  private var available: AppRelease?
  private var active = false
  private var nextCheck = Date.distantPast
  private var note = ""
  private var failed = false

  private func state() -> [String: Any] {
    ["version":version, "build":build, "available":available?.version ?? "", "size":available?.size ?? 0,
     "note":note, "failed":failed, "checked":prefs.double(forKey:"updates.checked") * 1000]
  }

  func request(_ action: String) async -> [String: Any] {
    if action == "status" { return state() }
    guard !active, ["auto", "check", "install"].contains(action) else { return state() }
    #if PREVIEW_TEST
    return state()
    #else
    if action == "auto" {
      let age = Date().timeIntervalSince1970 - prefs.double(forKey:"updates.current.\(build)")
      guard nextCheck < Date(), !(0..<43200).contains(age) else { return state() }
    }
    active = true
    defer { active = false }
    failed = false
    do {
      guard build > 0 else { throw UpdateError.invalid }
      if action == "install" {
        guard let release = available, release.build > build else { throw UpdateError.invalid }
        note = "Скачиваем установщик…"
        let url = try await Self.prepare(release) { [weak self] percent, seconds in
          Task { @MainActor in
            guard let self, self.active else { return }
            self.note = seconds > 0 ? "Загрузка прервалась на \(percent)%. Повтор через \(seconds) с." :
              (percent == 100 ? "Проверяем установщик…" : "Скачиваем установщик · \(percent)%")
          }
        }
        guard NSWorkspace.shared.open(url) else { throw UpdateError.install }
        note = "Заверши установку в системном окне macOS."
      } else {
        nextCheck = Date().addingTimeInterval(1800)
        let release = try await Self.latest(key)
        available = release.build > build ? release : nil
        let now = Date().timeIntervalSince1970
        prefs.set(now, forKey:"updates.checked")
        if available == nil { prefs.set(now, forKey:"updates.current.\(build)") }
        nextCheck = Date().addingTimeInterval(43200)
        note = available == nil ? "Установлена последняя версия." : ""
      }
    } catch {
      failed = true
      switch error {
      case UpdateError.invalid: note = "Проверка подлинности не пройдена. Установка отменена."
      case UpdateError.missing: note = "Релиз пока недоступен. Повтори проверку позже."
      case UpdateError.interrupted: note = "Загрузка прервалась. Нажми «Обновить», чтобы продолжить."
      case UpdateError.install: note = "Не удалось открыть установщик macOS."
      default: note = "Не удалось получить обновление с GitHub. Проверь подключение и повтори."
      }
    }
    return state()
    #endif
  }

  nonisolated static func latest(_ key: String) async throws -> AppRelease {
    let data = try await GitHubDownload(4096).get(AppRelease.latest)
    return try AppRelease(data, key: key)
  }

  nonisolated static func download(_ release: AppRelease,
                                   report: @escaping @Sendable (Int, Int) -> Void = { _,_ in }) async throws -> Data {
    let job = PackageDownload(release: release, folder: try cache())
    let data = try await job.run(report: report)
    try? FileManager.default.removeItem(at: job.partial)
    return data
  }

  private nonisolated static func cache() throws -> URL {
    try FileManager.default.url(for: .cachesDirectory, in: .userDomainMask,
                                appropriateFor: nil, create: true)
      .appendingPathComponent("ru.hvpn.desktop.app/Updates", isDirectory: true)
  }

  nonisolated static func prepare(_ release: AppRelease,
                                  report: @escaping @Sendable (Int, Int) -> Void) async throws -> URL {
    let data = try await download(release, report: report)
    let destination = try cache().appendingPathComponent("Hubble-VPN.pkg")
    try data.write(to: destination, options: .atomic)
    return destination
  }
}
