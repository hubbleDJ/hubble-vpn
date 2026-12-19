import AppKit

enum TrayMark {
  static let brand: NSImage = {
    if let url = Bundle.main.url(forResource: "brand", withExtension: "png", subdirectory: "Web"),
       let mark = NSImage(contentsOf: url) { return mark }
    return NSImage(systemSymbolName: "h.circle", accessibilityDescription: "Hubble VPN") ?? NSImage()
  }()

  // Use the same transparent silhouette, leaving the menu-bar tint to macOS.
  static let image: NSImage = {
    let mask = NSImage(size: NSSize(width: 20, height: 20), flipped: false) { rect in
      brand.draw(in: rect)
      return true
    }
    mask.isTemplate = true
    return mask
  }()
}
