import Foundation

// The library stays independent of the service. The panel publishes effective
// snapshots only for connections explicitly linked to the saved rule set.
actor RoutingProfileStore {
  private struct Groups: Codable {
    let proxy, ignore, block: [String]
    func valid(limit: Int, length: Int) -> Bool {
      [proxy, ignore, block].allSatisfy { group in
        group.count <= limit && group.allSatisfy {
          !$0.isEmpty && $0.utf16.count <= length && $0.rangeOfCharacter(from: .controlCharacters) == nil
        }
      }
    }
  }
  private struct Rules: Codable {
    let proxy, ignore, block: [String]
    let geo: Groups
  }
  private struct Profile: Codable {
    let id, name: String
    let routing: Rules
    var valid: Bool {
      id.range(of: "^route-[A-Za-z0-9_-]{1,96}$", options: .regularExpression) != nil &&
        !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && name.utf16.count <= 100 &&
        Groups(proxy: routing.proxy, ignore: routing.ignore, block: routing.block).valid(limit: 500, length: 512) &&
        routing.geo.valid(limit: 200, length: 128)
    }
  }
  private struct Catalog: Codable {
    var revision = 0
    var profiles: [Profile] = []
  }
  private struct Edit: Decodable {
    let revision: Int
    let profile: Profile?
    let deleteId: String?
  }
  private enum Failure: Error { case invalid }

  func location() throws -> URL {
    #if PREVIEW_TEST
    let base = Bundle.main.bundleURL.deletingLastPathComponent()
    #else
    let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                           appropriateFor: nil, create: true)
    #endif
    return base.appendingPathComponent("ru.hvpn.desktop", isDirectory: true)
      .appendingPathComponent("routing-profiles.json")
  }

  func handle(_ request: String) throws -> String {
    let file = try location()
    let decoder = JSONDecoder()
    var catalog: Catalog
    do { catalog = try decoder.decode(Catalog.self, from: Data(contentsOf: file)) }
    catch CocoaError.fileReadNoSuchFile { catalog = Catalog() }
    guard catalog.profiles.allSatisfy({ $0.valid }) else { throw Failure.invalid }
    if request != "read" {
      let edit = try decoder.decode(Edit.self, from: Data(request.utf8))
      guard edit.revision == catalog.revision else { throw Failure.invalid }
      if let id = edit.deleteId {
        guard edit.profile == nil, let index = catalog.profiles.firstIndex(where: { $0.id == id })
          else { throw Failure.invalid }
        catalog.profiles.remove(at: index)
      } else if let profile = edit.profile, profile.valid {
        if let index = catalog.profiles.firstIndex(where: { $0.id == profile.id }) {
          catalog.profiles[index] = profile
        } else {
          catalog.profiles.append(profile)
        }
      } else { throw Failure.invalid }
      catalog.revision += 1
    }
    let data = try JSONEncoder().encode(catalog)
    if request != "read" {
      try FileManager.default.createDirectory(at: file.deletingLastPathComponent(),
        withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      try data.write(to: file, options: .atomic)
    }
    return String(decoding: data, as: UTF8.self)
  }
}
