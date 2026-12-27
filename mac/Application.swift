import AppKit
import Network
import SwiftUI

@main
final class RelayApplication: NSObject, NSApplicationDelegate, NSPopoverDelegate {
  private let model = Receiver()
  private let toast = ToastController()
  private var item: NSStatusItem!
  private let popover = NSPopover()
  private var signals = [DispatchSourceSignal]()

  static func main() {
    signal(SIGPIPE, SIG_IGN)
    umask(0o077)
    defaults.register(defaults: ["toastSeconds": 2])
    do {
      for dir in [folder, logs] {
        try fm.createDirectory(
          at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      }
      let args = CommandLine.arguments
      if args.contains("--install") {
        if !args.contains("--session-only") { try Agent.login(true) }
        try Agent.launch()
        return
      }
      if !args.contains("--agent") {
        do {
          try Agent.launch()
          return
        } catch { log("未能交由 launchd 启动，改为本次独立运行 \(error)") }
      }
    } catch {
      fputs("SnapRelay startup: \(error)\n", stderr)
      exit(1)
    }
    guard Agent.begin() else { return }
    NSSetUncaughtExceptionHandler { exception in
      log("未捕获异常 \(exception.name.rawValue) \(exception.callStackSymbols.prefix(10))")
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = RelayApplication()
    app.delegate = delegate
    withExtendedLifetime(delegate) { app.run() }
  }
  func applicationDidFinishLaunching(_ notification: Notification) {
    item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    item.button?.target = self
    item.button?.action = #selector(togglePanel)
    item.button?.setAccessibilityLabel("SnapRelay")
    popover.behavior = .transient
    popover.delegate = self
    popover.animates = !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
    model.changed = { [weak self] in self?.updateIcon() }
    model.notify = { [weak self] in self?.toast.show($0) }
    model.start()
    for sig in [SIGTERM, SIGINT] {
      signal(sig, SIG_IGN)
      let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
      source.setEventHandler {
        log("收到终止信号 \(sig)")
        NSApp.terminate(nil)
      }
      source.resume()
      signals.append(source)
    }
  }
  private func updateIcon() {
    let name =
      model.paused
      ? "pause.circle" : (model.online ? "photo.on.rectangle.angled" : "exclamationmark.triangle")
    let image = NSImage(
      systemSymbolName: name, accessibilityDescription: "SnapRelay " + model.status)
    image?.isTemplate = true
    item.button?.image = image
    item.button?.toolTip = "SnapRelay · " + model.status
  }
  @objc func togglePanel() {
    if popover.isShown {
      popover.performClose(nil)
      return
    }
    guard let button = item.button else { return }
    let host = NSHostingController(rootView: RelayPanel(model: model))
    host.sizingOptions = [.preferredContentSize]
    popover.contentViewController = host
    popover.contentSize = host.view.fittingSize
    popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
    log("面板打开 \(popover.contentSize)")
  }
  func popoverDidClose(_ notification: Notification) {
    popover.contentViewController = nil
  }
  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool
  {
    if !popover.isShown { togglePanel() }
    return true
  }
  func applicationWillTerminate(_ notification: Notification) {
    model.shutdown()
    log("正常退出 pid=\(getpid())")
    try? fm.removeItem(at: Agent.marker)
  }
}
