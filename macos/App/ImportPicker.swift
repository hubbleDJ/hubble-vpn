import SwiftUI

struct ImportOptions: Decodable {
  struct Row: Decodable, Identifiable {
    let id, group, name, hint, parent: String
    let needs: [String]
    let match, action, target: String?
    let users: Int?
  }
  let revision, libraryRevision: Int
  let rows: [Row]

  @MainActor func choose() -> [String: Any]? {
    let panel = NSPanel(contentRect: .zero, styleMask: [.titled, .closable, .resizable],
                        backing: .buffered, defer: false)
    panel.title = "Импорт в Hvpn"
    panel.appearance = NSAppearance(named: .darkAqua)
    panel.isReleasedWhenClosed = false
    var choice: [String: Any]?
    let view = ImportPicker(rows: rows) { result in
      choice = result
      NSApp.stopModal()
    }
    panel.contentView = NSHostingView(rootView: view)
    let height = min(660, (NSScreen.main?.visibleFrame.height ?? 800) - 90)
    panel.setContentSize(NSSize(width: 660, height: height))
    panel.center()
    let close = NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification,
      object: panel, queue: .main) { _ in
        MainActor.assumeIsolated { NSApp.stopModal() }
      }
    NSApp.runModal(for: panel)
    NotificationCenter.default.removeObserver(close)
    panel.orderOut(nil)
    return choice
  }
}

private struct ImportPicker: View {
  typealias Row = ImportOptions.Row
  let rows: [Row]
  let finish: ([String: Any]?) -> Void
  private let roots: Set<String>
  private let children: [String: [Row]]
  private let byID: [String: Row]
  @State private var selected: Set<String>
  @State private var actions: [String: String]

  init(rows: [Row], finish: @escaping ([String: Any]?) -> Void) {
    self.rows = rows
    self.finish = finish
    children = Dictionary(grouping: rows, by: \.parent)
    byID = Dictionary(uniqueKeysWithValues: rows.map { ($0.id, $0) })
    roots = Set(rows.map(\.id)).subtracting(rows.flatMap(\.needs))
    _selected = State(initialValue: roots)
    _actions = State(initialValue: Dictionary(uniqueKeysWithValues: rows.compactMap { row in
      row.action.map { (row.id, $0) }
    }))
  }

  private var dependencies: Set<String> {
    var required = Set<String>()
    func include(_ id: String) {
      guard actions[id] != "skip", let row = byID[id] else { return }
      for dep in row.needs where required.insert(dep).inserted { include(dep) }
    }
    for id in selected {
      guard let row = byID[id] else { continue }
      if row.parent.isEmpty || (selected.contains(row.parent) && actions[row.parent] != "skip") {
        include(id)
      }
    }
    return required
  }

  @ViewBuilder private func entry(_ row: Row, required: Set<String>) -> some View {
    let locked = required.contains(row.id)
    let checked = locked || selected.contains(row.id)
    let skip = actions[row.id] == "skip"
    HStack(spacing: 12) {
      Toggle(isOn: Binding(get: { checked }, set: { on in
        let ids = [row.id] + (children[row.id] ?? []).map(\.id)
        if on { selected.formUnion(ids) } else { selected.subtract(ids) }
      })) {
        VStack(alignment: .leading, spacing: 3) {
          Text(row.name).fontWeight(row.parent.isEmpty ? .medium : .regular)
            .foregroundStyle(Color(nsColor: .labelColor)).lineLimit(2).help(row.name)
          if !row.hint.isEmpty { Text(row.hint).font(.caption).foregroundStyle(.secondary) }
          if checked, actions[row.id] == "replace", row.id.hasPrefix("p:") {
            Text("В профиле останутся только выбранные конфигурации").font(.caption).foregroundStyle(.orange)
          }
          if checked, let match = row.match {
            let count = row.users ?? 0
            let note = skip && locked ? "Используется местный вариант" : "Уже есть"
            Text("\(note) «\(match)»" + (count > 0 ? " · профилей \(count)" : ""))
              .font(.caption).foregroundStyle(actions[row.id] == "replace" ? Color.orange : Color.secondary)
          } else if locked {
            Text("Нужно для выбранных данных").font(.caption).foregroundStyle(.secondary)
          }
        }
      }.toggleStyle(.checkbox).disabled(locked)
      Spacer(minLength: 0)
      if row.match != nil && checked {
        Picker("Совпадение для \(row.name)", selection: Binding(get: { actions[row.id] ?? "skip" }, set: { actions[row.id] = $0 })) {
          Text("Пропустить").tag("skip")
          Text("Создать копию").tag("copy")
          Text("Заменить").tag("replace")
        }.labelsHidden().frame(width: 157)
      }
    }.padding(.leading, row.parent.isEmpty ? 0 : 24).padding(.vertical, 5)
  }

  var body: some View {
    let needed = dependencies
    let active = selected.union(needed).filter {
      guard let row = byID[$0] else { return false }
      return actions[$0] != "skip" && (row.parent.isEmpty || (selected.contains(row.parent) && actions[row.parent] != "skip"))
    }
    let replacing = active.compactMap { actions[$0] == "replace" ? byID[$0]?.target : nil }
    let duplicate = replacing.count != Set(replacing).count
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("Состав архива").font(.title2.bold())
        Spacer()
        Button("Выбрать всё") { selected = roots }.buttonStyle(ImportActionStyle(.secondary))
        Button("Снять выбор") { selected.removeAll() }.buttonStyle(ImportActionStyle(.secondary))
      }
      Text("Связанные источники и правила выбираются автоматически. Если пропустить совпадение, профиль будет использовать местный вариант.")
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      Divider()
      ScrollView {
        LazyVStack(alignment: .leading, spacing: 3) {
          ForEach(rows.indices, id: \.self) { i in
            let row = rows[i]
            if i == 0 || row.group != rows[i-1].group {
              Text(row.group).font(.headline).foregroundStyle(.tint).padding(.top, 8)
            }
            if row.parent.isEmpty || (selected.contains(row.parent) && actions[row.parent] != "skip") {
              entry(row, required: needed)
            }
          }
        }.padding(.trailing, 10)
      }
      Divider()
      HStack {
        if duplicate {
          Text("Для одной записи можно выбрать только одну замену.").foregroundStyle(.orange)
        } else if !replacing.isEmpty {
          Text("Будет заменено — \(replacing.count). Проверь связанные профили.").foregroundStyle(.orange)
        } else {
          Text("Выбрано — \(active.count)").foregroundStyle(.secondary)
        }
        Spacer()
        Button("Отмена") { finish(nil) }.keyboardShortcut(.cancelAction).buttonStyle(ImportActionStyle(.cancel))
        Button("Продолжить") { finish(["ids": Array(selected), "actions": actions]) }
          .disabled(active.isEmpty || duplicate).keyboardShortcut(.defaultAction).buttonStyle(ImportActionStyle(.primary))
      }
    }.padding(20).frame(minWidth: 520, minHeight: 360)
      .background(Color(red: 25/255, green: 36/255, blue: 53/255))
      .tint(Color(red: 163/255, green: 212/255, blue: 1))
  }
}

private struct ImportActionStyle: ButtonStyle {
  enum Role { case primary, secondary, cancel }
  let role: Role
  @Environment(\.isEnabled) private var enabled
  @Environment(\.isFocused) private var focused
  @State private var hovering = false

  init(_ role: Role) { self.role = role }

  private func palette(pressed: Bool) -> (Color, Color) {
    func rgb(_ hex: Int) -> Color {
      Color(red: Double(hex >> 16)/255, green: Double(hex >> 8 & 255)/255, blue: Double(hex & 255)/255)
    }
    guard enabled else { return (rgb(0x283549), rgb(0x8da0b8)) }
    switch role {
    case .primary: return (rgb(pressed ? 0x365473 : 0x2b425d), rgb(0xdfedff))
    case .secondary: return (rgb(pressed ? 0x35445a : 0x263245), rgb(0xe2ebf7))
    case .cancel: return (pressed ? rgb(0x2b3d55) : .clear, rgb(0xc6d4e7))
    }
  }

  func makeBody(configuration: Configuration) -> some View {
    let (fill, text) = palette(pressed: configuration.isPressed)
    let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
    configuration.label.font(.system(size: 14, weight: .medium)).foregroundStyle(text)
      .padding(.horizontal, 14).frame(minHeight: 36).contentShape(shape)
      .background(fill, in: shape)
      .overlay(shape.fill(Color.white.opacity(hovering && enabled && !configuration.isPressed ? 0.05 : 0)))
      .overlay(shape.strokeBorder(Color(red: 178/255, green: 227/255, blue: 1), lineWidth: focused ? 2 : 0))
      .onHover { hovering = $0 }
  }
}
