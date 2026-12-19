import Foundation

// Only structured requests from the bundled UI. No HTTP, shell or secrets on argv.
enum Bridge {
  // Only native code knows which running application owns this connection.
  static let appID = UUID().uuidString

  static func send(_ bytes: Data) -> Data? {
    guard let url = Bundle.main.url(forAuxiliaryExecutable: "hvpnctl") else { return nil }
    let process = Process(), input = Pipe(), reply = Pipe()
    process.executableURL = url
    process.standardInput = input
    process.standardOutput = reply
    process.standardError = FileHandle.nullDevice
    do {
      try process.run()
      try input.fileHandleForWriting.write(contentsOf: bytes)
      try input.fileHandleForWriting.close()
      let data = reply.fileHandleForReading.readDataToEndOfFile()
      process.waitUntilExit()
      guard process.terminationStatus == 0 else { return nil }
      return data
    } catch {
      if process.isRunning { process.terminate() }
      return nil
    }
  }
}
