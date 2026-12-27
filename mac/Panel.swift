import AppKit
import CoreImage.CIFilterBuiltins
import SwiftUI

private enum Page: String {
  case home = "SnapRelay"
  case history = "接收记录"
  case settings = "设置"
  case relays = "中继服务器"
  case pair = "设备配对"
}

private func copyText(_ value: String) {
  let pb = NSPasteboard.general
  pb.clearContents()
  pb.setString(value, forType: .string)
}

private func qr(_ string: String) -> NSImage? {
  let filter = CIFilter.qrCodeGenerator()
  filter.message = Data(string.utf8)
  filter.correctionLevel = "M"
  guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 5, y: 5)),
    let bitmap = CIContext().createCGImage(output, from: output.extent)
  else { return nil }
  return NSImage(cgImage: bitmap, size: output.extent.size)
}

private struct IconButton: View {
  let name: String
  let title: String
  let action: () -> Void
  init(_ name: String, _ title: String, _ action: @escaping () -> Void) {
    self.name = name
    self.title = title
    self.action = action
  }
  var body: some View {
    Button(action: action) {
      Image(systemName: name).font(.system(size: 14, weight: .medium)).frame(width: 24, height: 24)
    }.buttonStyle(.borderless).help(title).accessibilityLabel(title)
  }
}

private struct ValueLine: View {
  let item: Receipt
  private var icon: String {
    if item.link == "LAN" { return "wifi" }
    if item.link == "蓝牙" { return "wave.3.right" }
    if item.link.hasPrefix("中继") { return "cloud" }
    return "network"
  }
  var body: some View {
    HStack(spacing: 10) {
      Image(systemName: icon)
        .foregroundStyle(.secondary).frame(width: 18)
      VStack(alignment: .leading, spacing: 3) {
        Text(item.dimensions).fontWeight(.medium)
        Text("\(item.size)  ·  \(item.link)").font(.caption).foregroundStyle(.secondary)
      }
      Spacer()
      VStack(alignment: .trailing, spacing: 3) {
        Text(item.date.formatted(date: .omitted, time: .standard))
        Text("\(item.ms) ms").font(.caption).foregroundStyle(.secondary)
      }
    }.monospacedDigit().padding(.vertical, 4)
  }
}

struct RelayPanel: View {
  @ObservedObject var model: Receiver
  @State private var page = Page.home
  @State private var login = Agent.enabled
  @State private var error = ""
  @ObservedObject private var pairingSession = Pairing.shared
  @ObservedObject private var advertisement = Advertisement.shared
  @ObservedObject private var relayStore = RelayStore.shared
  @ObservedObject private var bt = BluetoothReceiver.shared
  @State private var editingRelay: RelayConfig?
  @State private var relayError = ""
  @State private var code: NSImage?
  @State private var copied = ""
  @State private var aliasDraft = Pairing.shared.name
  @AppStorage("toastSeconds") private var seconds = 2

  var body: some View {
    VStack(spacing: 14) {
      HStack(spacing: 8) {
        if page == .home {
          Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(
            width: 32, height: 32
          )
          .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
          VStack(alignment: .leading, spacing: 2) {
            Text("SnapRelay").font(.headline)
            HStack(spacing: 5) {
              Circle().fill(model.paused ? Color.orange : model.online ? .green : .secondary).frame(
                width: 7, height: 7)
              Text(model.status).font(.caption).foregroundStyle(.secondary)
            }
          }
          Spacer()
          IconButton("arrow.clockwise", "重启服务") {
            log("手动重启服务")
            model.restart()
          }
          IconButton("gearshape", "设置") { page = .settings }
        } else {
          IconButton("chevron.left", "返回") {
            page = editingRelay != nil ? .relays : .home
            editingRelay = nil
            relayError = ""
            pairingSession.revoke()
            code = nil
            copied = ""
          }
          Text(page.rawValue).font(.headline)
          Spacer()
        }
      }
      Divider()
      switch page {
      case .home: home
      case .history: history
      case .settings: settings
      case .relays: relaysPage
      case .pair: pairing
      }
    }
    .padding(18).frame(width: 356).fixedSize(horizontal: false, vertical: true)
    .onDisappear {
      page = .home
      editingRelay = nil
      relayError = ""
      code = nil
      copied = ""
    }
  }

  private func endpoint(_ key: String, _ title: String, _ symbol: String, _ port: String)
    -> some View
  {
    let route = model.routes[key] ?? Route()
    return HStack(spacing: 9) {
      Image(systemName: symbol).foregroundStyle(route.ready ? Color.accentColor : .secondary).frame(
        width: 20)
      VStack(alignment: .leading, spacing: 2) {
        Text(title).fontWeight(.medium)
        Text(route.ip.isEmpty ? "暂无 IPv4 地址" : route.ip + ":" + port)
          .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).textSelection(
            .enabled)
      }
      Spacer()
      Text(route.state).font(.caption).foregroundStyle(route.ready ? Color.secondary : .orange)
    }
  }

  @ViewBuilder private var home: some View {
    VStack(spacing: 12) {
      endpoint("LAN", "局域网 · HTTPS", "wifi", "18766")
      endpoint("TS-TLS", "Tailscale · HTTPS", "network", "18766")
      ForEach(relayStore.relays.filter(\.enabled)) { relay in
        let state = relayStore.statuses[relay.id] ?? "连接中"
        let connected = isRelayConnectedState(state)
        HStack(spacing: 9) {
          Image(systemName: "cloud")
            .foregroundStyle(connected ? Color.accentColor : .secondary)
            .frame(width: 20)
          VStack(alignment: .leading, spacing: 2) {
            Text("中继 · \(relay.name)").fontWeight(.medium)
            Text(relay.url)
              .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
              .lineLimit(1).truncationMode(.middle)
          }
          Spacer()
          Text(state).font(.caption).foregroundStyle(connected ? Color.secondary : .orange)
        }
      }
      if bt.enabled {
        HStack(spacing: 9) {
          Image(systemName: "wave.3.right")
            .foregroundStyle(bt.status.hasPrefix("监听中") ? Color.accentColor : .secondary)
            .frame(width: 20)
          Text("蓝牙 RFCOMM").fontWeight(.medium)
          Spacer()
          Text(bt.status).font(.caption)
            .foregroundStyle(bt.status.hasPrefix("监听中") ? Color.secondary : .orange)
        }
      }
    }
    if !model.problem.isEmpty { Text(model.problem).foregroundStyle(.orange).font(.caption) }
    Divider()
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        Text("最近接收").font(.subheadline).foregroundStyle(.secondary)
        Spacer()
        Button("全部记录  ›") { page = .history }.buttonStyle(.link)
      }
      if let last = model.history.first {
        ValueLine(item: last)
      } else {
        Label("等待第一张截图", systemImage: "photo").foregroundStyle(.secondary)
          .frame(maxWidth: .infinity, minHeight: 40)
      }
    }
    HStack(spacing: 10) {
      Button {
        model.toggle()
      } label: {
        Label(
          model.paused ? "恢复接收" : "暂停接收", systemImage: model.paused ? "play.fill" : "pause.fill"
        )
        .frame(maxWidth: .infinity)
      }.buttonStyle(.glassProminent).controlSize(.large)
      Button {
        page = .pair
      } label: {
        Label("设备配对", systemImage: "qrcode").frame(maxWidth: .infinity)
      }.buttonStyle(.glass).controlSize(.large)
    }
    Divider()
    HStack {
      Button {
        NSWorkspace.shared.activateFileViewerSelecting([logfile])
      } label: {
        Label("查看日志", systemImage: "doc.text")
      }
      Spacer()
      Button("退出 SnapRelay") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }.buttonStyle(.plain).foregroundStyle(.secondary)
  }

  @ViewBuilder private var history: some View {
    if model.history.isEmpty {
      Text("还没有接收记录").foregroundStyle(.secondary).padding(.vertical, 28)
    } else {
      ScrollView {
        VStack(spacing: 7) {
          ForEach(model.history) { item in
            ValueLine(item: item).help(item.date.formatted(date: .numeric, time: .standard))
            if item.id != model.history.last?.id { Divider() }
          }
        }.padding(.trailing, 4)
      }.frame(height: min(340, CGFloat(model.history.count) * 56))
    }
    Text("仅保留最近 10 条记录，不保存图片。").font(.caption).foregroundStyle(.secondary)
  }

  @ViewBuilder private var settings: some View {
    Toggle(
      "登录时启动",
      isOn: Binding(
        get: { login },
        set: { value in
          do {
            try Agent.login(value)
            login = Agent.enabled
            error = ""
          } catch let e { error = e.localizedDescription }
        })
    ).toggleStyle(.switch)
    Toggle(
      "蓝牙接收（离线兜底）",
      isOn: Binding(
        get: { bt.enabled },
        set: { bt.setEnabled($0) })
    ).toggleStyle(.switch)
    Text("蓝牙状态：\(bt.status)。开启后会请求蓝牙权限并发布 RFCOMM 服务，需先在系统设置中与平板配对。")
      .font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
    Divider()
    VStack(alignment: .leading, spacing: 6) {
      Text("局域网发现别名").font(.subheadline).fontWeight(.medium)
      HStack {
        TextField("默认匿名别名（不广播电脑名）", text: $aliasDraft).textFieldStyle(.roundedBorder)
        Button("保存") { pairingSession.setAlias(aliasDraft); aliasDraft = pairingSession.name }
      }
      Text("Bonjour 默认使用 \(Pairing.sanitizeAlias("", fallbackID: pairingSession.id))，避免公开真实电脑名。")
        .font(.caption).foregroundStyle(.secondary)
    }
    if !error.isEmpty { Text(error).font(.caption).foregroundStyle(.orange) }
    Divider()
    Button {
      page = .relays
    } label: {
      HStack {
        Label("VPS 中继服务器", systemImage: "cloud")
        Spacer()
        Text("\(relayStore.relays.filter(\.enabled).count) 个已启用")
          .font(.caption).foregroundStyle(.secondary)
        Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
      }
    }.buttonStyle(.plain)
    Divider()
    Picker("剪贴板浮动提示", selection: $seconds) {
      Text("关闭").tag(0)
      ForEach(1...5, id: \.self) { Text("\($0) 秒").tag($0) }
    }.pickerStyle(.menu)
    Text("在鼠标所在屏幕右上角显示。连续接收时只保留最新提示。")
      .font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
    Button("预览提示") {
      model.notify?(
        Receipt(id: UUID(), date: Date(), width: 3200, height: 2136, bytes: 0, ms: 182, link: "LAN")
      )
    }.disabled(seconds == 0)
  }

  @ViewBuilder private var relaysPage: some View {
    if let draft = editingRelay {
      VStack(alignment: .leading, spacing: 8) {
        TextField("名称（如：香港 VPS）", text: Binding(
          get: { editingRelay?.name ?? draft.name },
          set: { editingRelay?.name = $0 }
        )).textFieldStyle(.roundedBorder)
        TextField("地址（如：https://relay.example.com）", text: Binding(
          get: { editingRelay?.url ?? draft.url },
          set: { editingRelay?.url = $0 }
        )).textFieldStyle(.roundedBorder)
        SecureField("访问密钥（可选 X-Relay-Auth）", text: Binding(
          get: { editingRelay?.auth ?? draft.auth },
          set: { editingRelay?.auth = $0 }
        )).textFieldStyle(.roundedBorder)
        TextField("证书 SHA-256（自签名 HTTPS 可选）", text: Binding(
          get: { editingRelay?.pin ?? draft.pin },
          set: { editingRelay?.pin = $0 }
        )).textFieldStyle(.roundedBorder)
        if !relayError.isEmpty {
          Text(relayError).font(.caption).foregroundStyle(.orange)
        }
        HStack {
          Button("取消") {
            editingRelay = nil
            relayError = ""
          }
          Spacer()
          Button("保存") {
            guard let candidate = editingRelay else { return }
            do {
              try relayStore.upsert(candidate)
              editingRelay = nil
              relayError = ""
            } catch let e { relayError = e.localizedDescription }
          }.buttonStyle(.glassProminent)
        }
      }
    } else {
      if relayStore.relays.isEmpty {
        Text("还没有配置自建中继。添加后可在无局域网和 Tailscale 不稳定时自动端到端加密传输。")
          .font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
      } else {
        ForEach(relayStore.relays) { relay in
          HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
              Text(relay.name).fontWeight(.medium)
              Text(relay.url).font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
              Text(relayStore.statuses[relay.id] ?? (relay.enabled ? "连接中" : "已停用"))
                .font(.caption2).foregroundStyle(.secondary)
            }
            Spacer()
            Toggle("", isOn: Binding(
              get: { relay.enabled },
              set: { relayStore.setEnabled(id: relay.id, enabled: $0) }
            )).labelsHidden().toggleStyle(.switch).controlSize(.mini)
            IconButton("pencil", "编辑") { editingRelay = relay }
            IconButton("trash", "删除") { relayStore.remove(id: relay.id) }
          }
        }
      }
      Button {
        editingRelay = RelayConfig(name: "", url: "https://")
        relayError = ""
      } label: {
        Label("添加中继服务器", systemImage: "plus").frame(maxWidth: .infinity)
      }.buttonStyle(.glassProminent).controlSize(.regular)
    }
  }

  private func showCode() {
    let payload: [String: String] = [
      "ip": model.routes["TS-TLS"]?.ip ?? "", "port": "18766",
      "lan": model.routes["LAN"]?.ip ?? "", "pin": model.pin,
      "name": pairingSession.name, "id": pairingSession.id, "lanPort": "18766",
      "v": "2", "code": pairingSession.issue(),
    ]
    if let data = try? JSONEncoder().encode(payload) {
      code = qr(String(decoding: data, as: UTF8.self))
    }
  }

  @ViewBuilder private var pairing: some View {
    if let code {
      Text(pairingSession.name).font(.headline).lineLimit(1)
      if pairingSession.code != nil {
        Image(nsImage: code).interpolation(.none).resizable().frame(width: 246, height: 246)
          .padding(16).background(.white, in: RoundedRectangle(cornerRadius: 12))
        Text("请用 SnapRelay 扫码并确认。仅可使用一次，2 分钟内有效。")
          .font(.caption).foregroundStyle(.secondary)
      } else {
        Text("配对码已使用或已过期。").foregroundStyle(.secondary)
      }
      Button("关闭二维码") {
        pairingSession.revoke()
        self.code = nil
      }
    } else {
      pairingDetails
    }
  }

  @ViewBuilder private var pairingDetails: some View {
    VStack(alignment: .leading, spacing: 12) {
      ForEach(["TS-TLS", "LAN"], id: \.self) { key in
        if let ip = model.routes[key]?.ip, !ip.isEmpty {
          LabeledContent(
            key == "TS-TLS" ? "Tailscale · HTTPS" : "局域网 · HTTPS", value: ip + ":18766")
        }
      }
      if model.routes["LAN"]?.ready == true {
        if advertisement.published {
          Label("局域网发现已开启", systemImage: "bonjour").font(.caption).foregroundStyle(.secondary)
        } else {
          Text("等待发布局域网服务。若长时间未就绪，请在系统设置的“隐私与安全性 → 本地网络”中允许 SnapRelay，再重启接收服务。仍可扫码配对。")
            .font(.caption).foregroundStyle(.secondary)
        }
      }
      Divider()
      HStack {
        Text("Token").fontWeight(.medium)
        Spacer()
        Text("••••••••  " + String(token.suffix(4))).monospaced()
        IconButton("doc.on.doc", "复制 Token") {
          copyText(token)
          copied = "已复制 Token"
        }
      }
      if !model.pin.isEmpty {
        HStack {
          Text("证书 SHA-256")
          Spacer()
          IconButton("doc.on.doc", "复制证书指纹") {
            copyText(model.pin)
            copied = "已复制证书指纹"
          }
        }
        Text(model.pin).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
          .textSelection(.enabled)
      }
      if !copied.isEmpty { Text(copied).font(.caption).foregroundStyle(.secondary) }
    }
    Button {
      showCode()
    } label: {
      Label("显示一次性配对码", systemImage: "qrcode").frame(maxWidth: .infinity)
    }
    .buttonStyle(.glassProminent).controlSize(.large)
    .disabled(token.isEmpty || model.pin.isEmpty ||
      (model.routes["LAN"]?.ready != true && model.routes["TS-TLS"]?.ready != true))
    Text("仅生成两分钟一次性配对码，已移除长期密钥二维码入口。")
      .font(.caption).foregroundStyle(.secondary)
  }
}

private struct ToastView: View {
  let receipt: Receipt
  var body: some View {
    HStack(spacing: 12) {
      Image(systemName: "checkmark.circle.fill").font(.system(size: 26)).foregroundStyle(.green)
      VStack(alignment: .leading, spacing: 4) {
        Text("截图已复制").font(.headline)
        Text("\(receipt.dimensions)  ·  \(receipt.ms) ms  ·  \(receipt.link)")
          .monospacedDigit().foregroundStyle(.secondary)
      }
      Spacer(minLength: 0)
    }.padding(.horizontal, 17).frame(width: 288, height: 70)
      .glassEffect(.regular, in: RoundedRectangle(cornerRadius: 21, style: .continuous))
      .padding(6)
  }
}

private final class PassivePanel: NSPanel {
  override var canBecomeKey: Bool { false }
  override var canBecomeMain: Bool { false }
}

final class ToastController {
  private let panel = PassivePanel(
    contentRect: NSRect(x: 0, y: 0, width: 300, height: 82),
    styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
  private var dismiss: DispatchWorkItem?
  private var generation = 0
  init() {
    panel.level = .statusBar
    panel.isOpaque = false
    panel.backgroundColor = .clear
    panel.hasShadow = true
    panel.hidesOnDeactivate = false
    panel.isReleasedWhenClosed = false
    panel.ignoresMouseEvents = true
    panel.animationBehavior = .none
    panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle, .transient]
    panel.sharingType = .none
  }
  func show(_ receipt: Receipt) {
    let seconds = defaults.integer(forKey: "toastSeconds")
    guard seconds > 0,
      let screen = NSScreen.screens.first(where: { $0.frame.contains(NSEvent.mouseLocation) })
        ?? NSScreen.main
    else { return }
    generation += 1
    let ticket = generation
    dismiss?.cancel()
    let updating = panel.isVisible
    let target = screen.visibleFrame
    panel.contentView = NSHostingView(rootView: ToastView(receipt: receipt))
    panel.setFrame(
      NSRect(x: target.maxX - 312, y: target.maxY - 90, width: 300, height: 82), display: true)
    panel.alphaValue = 1
    panel.orderFrontRegardless()
    log(
      "提示 \(updating ? "合并更新":"显示") visible=\(panel.isVisible) key=\(panel.isKeyWindow) screen=\(screen.localizedName)"
    )
    let work = DispatchWorkItem { [weak self] in
      guard let self, ticket == generation else { return }
      NSAnimationContext.runAnimationGroup { context in
        context.duration = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion ? 0 : 0.2
        self.panel.animator().alphaValue = 0
      } completionHandler: { [weak self] in
        guard let self, ticket == self.generation else { return }
        self.panel.orderOut(nil)
        log("提示消失 visible=\(self.panel.isVisible)")
      }
    }
    dismiss = work
    DispatchQueue.main.asyncAfter(deadline: .now() + Double(min(seconds, 5)), execute: work)
  }
}
