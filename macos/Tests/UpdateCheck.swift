import Foundation

// Compile with macos/App/Updates.swift. Never opens Installer or changes VPN state.
@main
struct UpdateCheck {
  static func main() async throws {
    let dir = URL(fileURLWithPath: CommandLine.arguments[1])
    let key = try String(contentsOfFile:"release/channel.properties", encoding:.utf8)
      .components(separatedBy:"publicKey=")[1].trimmingCharacters(in:.whitespacesAndNewlines)
    let manifest = try Data(contentsOf: dir.appendingPathComponent("hvpn-update.txt"))
    let release = try AppRelease(manifest, key:key)
    var invalid = manifest
    invalid[3] ^= 1
    precondition((try? AppRelease(invalid, key:key)) == nil)
    var file = try Data(contentsOf: dir.appendingPathComponent(release.url.lastPathComponent))
    try release.verify(file)
    file[0] ^= 1
    do { try release.verify(file); fatalError("accepted modified PKG") } catch UpdateError.invalid {}
    if CommandLine.arguments.contains("--online") {
      let remote = try await AppUpdates.latest(key)
      precondition(remote.build == release.build && remote.digest == release.digest)
      let package = try await AppUpdates.download(remote)
      try release.verify(package)
    }
    print("Verified update v\(release.version) (\(release.build)), rejected modified signature and package.")
  }
}
