import AppKit
import CryptoKit
import Foundation

enum UpdateError: Error {
  case unavailable, invalid, missing, install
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

private final class GitHubDownload: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
  private let limit: Int
  init(_ limit: Int) { self.limit = limit }

  func urlSession(_ session: URLSession, task: URLSessionTask,
                  willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                  completionHandler: @escaping (URLRequest?) -> Void) {
    let host = request.url?.host ?? ""
    let trusted = host == "github.com" || host == "release-assets.githubusercontent.com" || host == "objects.githubusercontent.com"
    completionHandler(trusted && request.url?.scheme == "https" ? request : nil)
  }

  func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                  didWriteData bytesWritten: Int64, totalBytesWritten: Int64,
                  totalBytesExpectedToWrite: Int64) {
    if totalBytesWritten > limit || totalBytesExpectedToWrite > limit { downloadTask.cancel() }
  }
  func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {}

  func get(_ url: URL) async throws -> Data {
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForRequest = 20
    config.timeoutIntervalForResource = limit <= 4096 ? 35 : 300
    config.httpShouldSetCookies = false
    config.urlCredentialStorage = nil
    let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
    defer { session.finishTasksAndInvalidate() }
    let (path, response) = try await session.download(from: url, delegate: self)
    defer { try? FileManager.default.removeItem(at: path) }
    guard let http = response as? HTTPURLResponse else { throw UpdateError.unavailable }
    if http.statusCode == 404 { throw UpdateError.missing }
    guard http.statusCode == 200 else { throw UpdateError.unavailable }
    guard let size = try path.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= limit else {
      throw UpdateError.invalid
    }
    return try Data(contentsOf: path, options: .mappedIfSafe)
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
        let url = try await Self.prepare(release)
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

  nonisolated static func download(_ release: AppRelease) async throws -> Data {
    let data = try await GitHubDownload(release.size).get(release.url)
    try release.verify(data)
    return data
  }

  nonisolated static func prepare(_ release: AppRelease) async throws -> URL {
    let data = try await download(release)
    let root = try FileManager.default.url(for: .cachesDirectory, in: .userDomainMask,
                                           appropriateFor: nil, create: true)
    let folder = root.appendingPathComponent("ru.hvpn.desktop.app/Updates", isDirectory: true)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                            attributes: [.posixPermissions: 0o700])
    let destination = folder.appendingPathComponent("Hubble-VPN.pkg")
    try data.write(to: destination, options: .atomic)
    return destination
  }
}
