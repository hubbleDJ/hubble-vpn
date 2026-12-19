import Foundation

// Run against a real, signed release directory. The URL protocol interrupts
// the response in the middle of a PKG without touching a live VPN session.
private final class InterruptedAsset: URLProtocol {
  struct Reply {
    let status: Int, data: Data, range: String?, breakLink: Bool
    init(_ status: Int, _ data: Data = Data(), range: String? = nil, breakLink: Bool = false) {
      self.status = status
      self.data = data
      self.range = range
      self.breakLink = breakLink
    }
  }
  static var replies: [Reply] = []
  static var requests: [String] = []
  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func startLoading() {
    precondition(request.value(forHTTPHeaderField: "Accept-Encoding") == "identity")
    Self.requests.append(request.value(forHTTPHeaderField: "Range") ?? "full")
    let next = Self.replies.removeFirst()
    var headers: [String:String] = [:]
    headers["Content-Range"] = next.range
    let response = HTTPURLResponse(url: request.url!, statusCode: next.status,
                                   httpVersion: "HTTP/1.1", headerFields: headers)!
    client!.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    if !next.data.isEmpty { client!.urlProtocol(self, didLoad: next.data) }
    if next.breakLink {
      // Let URLSession deliver the prefix before the connection is lost.
      DispatchQueue.global().asyncAfter(deadline: .now() + 0.15) {
        self.client?.urlProtocol(self, didFailWithError: URLError(.networkConnectionLost))
      }
    }
    else { client!.urlProtocolDidFinishLoading(self) }
  }
  override func stopLoading() {}
}

@main
struct ResumeCheck {
  static func main() async throws {
    typealias Reply = InterruptedAsset.Reply
    let dir = URL(fileURLWithPath: CommandLine.arguments[1])
    let key = try String(contentsOfFile:"release/channel.properties", encoding:.utf8)
      .components(separatedBy:"publicKey=")[1].trimmingCharacters(in:.whitespacesAndNewlines)
    let release = try AppRelease(Data(contentsOf: dir.appendingPathComponent("hvpn-update.txt")), key: key)
    let data = try Data(contentsOf: dir.appendingPathComponent(release.url.lastPathComponent))
    try release.verify(data)
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: folder) }
    let job = PackageDownload(release: release, folder: folder)
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [InterruptedAsset.self]
    let offset = 70013
    let prefix = data.prefix(offset), suffix = data.dropFirst(offset)
    let range = "bytes \(offset)-\(data.count-1)/\(data.count)"
    let header = "bytes=\(offset)-"
    let rest = Reply(206,suffix,range:range)
    var waits: [Int] = []
    func run(_ replies: [Reply]) async throws -> Data {
      InterruptedAsset.replies = replies
      InterruptedAsset.requests = []
      waits = []
      return try await job.run(configuration: config, pause: { waits.append($0) })
    }
    let resumed = try await run([Reply(200,prefix,breakLink:true),rest])
    precondition(resumed == data && InterruptedAsset.requests == ["full",header] && waits == [1])
    try FileManager.default.removeItem(at: job.partial)
    do {
      _ = try await run([Reply(200,prefix)] + Array(repeating:Reply(503),count:6))
      fatalError("retry budget ignored")
    } catch UpdateError.interrupted {}
    precondition(waits == [1,2,4,8,16,30])
    let saved = try Data(contentsOf:job.partial)
    precondition(saved == prefix)
    let reopened = try await run([rest])
    precondition(reopened == data && InterruptedAsset.requests == [header])
    try prefix.write(to:job.partial)
    let replaced = try await run([Reply(200,data)])
    precondition(replaced == data && InterruptedAsset.requests == [header])
    for reply in [Reply(416),Reply(206,suffix,range:"bytes 3-8/9"),rest] {
      try Data(count:offset).write(to:job.partial)
      let recovered = try await run([reply, Reply(200,data)])
      precondition(recovered == data && InterruptedAsset.requests == [header,"full"])
    }
    try FileManager.default.removeItem(at: job.partial)
    for reply in [Reply(200,Data(count:data.count)),Reply(200,data+Data([1])),rest] {
      do { _ = try await run([reply]); fatalError("invalid update accepted") }
      catch UpdateError.invalid {}
      let partial = try Data(contentsOf:job.partial)
      precondition(partial.isEmpty && waits.isEmpty)
    }
    print("Verified PKG resume, retry budget, restart, HTTP 200/206/416 and invalid data.")
    if CommandLine.arguments.contains("--online") {
      try data.dropLast(1048576).write(to:job.partial)
      let actual = try await job.run()
      precondition(actual == data)
      print("Verified PKG resumed from GitHub.")
    }
  }
}
