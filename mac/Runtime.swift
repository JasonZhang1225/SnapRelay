import AppKit
import Foundation
import Network
import dnssd

#if LOCAL_TEST
let defaults = UserDefaults(suiteName: "dev.snaprelay.localtest.\(ProcessInfo.processInfo.processIdentifier)")!
let logs = folder.appendingPathComponent("logs")
#else
let defaults = UserDefaults.standard
let logs = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/SnapRelay")
#endif
let logfile = logs.appendingPathComponent("receiver.log")
private let stamp: DateFormatter = {
  let f = DateFormatter()
  f.locale = Locale(identifier: "en_US_POSIX")
  f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
  return f
}()
private let logLock = NSLock()
func log(_ message: String) {
  logLock.lock()
  defer { logLock.unlock() }
  let line = "[\(stamp.string(from:Date()))] \(message)\n"
  #if LOCAL_TEST
    print(line, terminator: "")
  #else
    if let size = try? logfile.resourceValues(forKeys: [.fileSizeKey]).fileSize, size >= 1_048_576 {
      for n in (1...3).reversed() {
        let target = logfile.appendingPathExtension(String(n))
        try? fm.removeItem(at: target)
        try? fm.moveItem(
          at: n == 1 ? logfile : logfile.appendingPathExtension(String(n - 1)), to: target)
      }
    }
    let fd = open(logfile.path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0o600)
    if fd >= 0 {
      defer { Darwin.close(fd) }
      line.withCString { _ = Darwin.write(fd, $0, strlen($0)) }
    }
  #endif
}

enum Agent {
  static let label = "dev.snaprelay.receiver"
  static let domain = "gui/\(getuid())"
  static let plist = fm.homeDirectoryForCurrentUser.appendingPathComponent(
    "Library/LaunchAgents/\(label).plist")
  static let session = folder.appendingPathComponent("session.plist")
  static let marker = folder.appendingPathComponent("running")
  static var enabled: Bool { fm.fileExists(atPath: plist.path) }
  static var lock: Int32 = -1

  static func write(to path: URL) throws {
    guard let exe = Bundle.main.executablePath else { throw CocoaError(.fileNoSuchFile) }
    let config: [String: Any] = [
      "Label": label, "ProgramArguments": [exe, "--agent"],
      "LimitLoadToSessionType": "Aqua", "RunAtLoad": true,
      "KeepAlive": ["SuccessfulExit": false], "ThrottleInterval": 10,
      "ProcessType": "Interactive", "ExitTimeOut": 8,
      "StandardErrorPath": logs.appendingPathComponent("diagnostic.log").path,
    ]
    try fm.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
    try PropertyListSerialization.data(fromPropertyList: config, format: .xml, options: 0).write(
      to: path, options: .atomic)
  }
  static func login(_ value: Bool) throws {
    if value { try write(to: plist) } else if enabled { try fm.removeItem(at: plist) }
    log("登录启动 \(value)")
  }
  @discardableResult static func ctl(_ args: [String]) -> (Int32, String) {
    let task = Process()
    let pipe = Pipe()
    task.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    task.arguments = args
    task.standardOutput = pipe
    task.standardError = pipe
    do {
      try task.run()
      let data = pipe.fileHandleForReading.readDataToEndOfFile()
      task.waitUntilExit()
      return (task.terminationStatus, String(decoding: data, as: UTF8.self))
    } catch { return (-1, error.localizedDescription) }
  }
  static func launch() throws {
    let target = domain + "/" + label
    if ctl(["print", target]).0 == 0 {
      let result = ctl(["kickstart", target])
      if result.0 == 0 { return }
      log("kickstart failed \(result.1)")
    }
    let dest = enabled ? plist : session
    try write(to: dest)
    let result = ctl(["bootstrap", domain, dest.path])
    if result.0 != 0 {
      log(result.1)
      throw CocoaError(.executableLoad)
    }
  }
  static func begin() -> Bool {
    lock = open(folder.appendingPathComponent("app.lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
    guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else {
      log("拒绝重复启动")
      return false
    }
    let diagnostic = logs.appendingPathComponent("diagnostic.log")
    if let bytes = try? diagnostic.resourceValues(forKeys: [.fileSizeKey]).fileSize,
      bytes >= 1_048_576
    {
      let backup = diagnostic.appendingPathExtension("1")
      try? fm.removeItem(at: backup)
      if (try? fm.copyItem(at: diagnostic, to: backup)) != nil {
        _ = truncate(diagnostic.path, 0)
        _ = lseek(STDERR_FILENO, 0, SEEK_SET)
      }
    }
    if let prior = try? String(contentsOf: marker, encoding: .utf8) {
      let reason = ctl(["print", domain + "/" + label]).1.split(separator: "\n").filter {
        $0.contains("last exit") || $0.contains("terminating signal")
      }.joined(separator: " ")
      log("上次进程未正常清理 \(prior) \(reason)")
    }
    try? "pid=\(getpid()) started=\(Date())".write(to: marker, atomically: true, encoding: .utf8)
    log("启动 pid=\(getpid()) ppid=\(getppid()) uid=\(getuid())")
    return true
  }
}

struct Route {
  var ip = ""
  var state = "等待网络"
  var ready: Bool { state == "监听中" }
}

func addressList() -> [String: String] {
  var list: UnsafeMutablePointer<ifaddrs>?
  guard getifaddrs(&list) == 0 else { return [:] }
  defer { freeifaddrs(list) }
  var result = [String: String]()
  var cursor = list
  while let item = cursor?.pointee {
    cursor = item.ifa_next
    guard let sa = item.ifa_addr, sa.pointee.sa_family == AF_INET,
      item.ifa_flags & UInt32(IFF_UP) != 0
    else { continue }
    let name = String(cString: item.ifa_name)
    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
    guard
      getnameinfo(
        sa, socklen_t(sa.pointee.sa_len), &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0
    else { continue }
    let ip = String(
      decoding: buf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    guard let a = IPv4Address(ip)?.rawValue else { continue }
    if name.hasPrefix("utun"), a[0] == 100, (64...127).contains(a[1]) { result[name] = ip }
    if name.hasPrefix("en"),
      a[0] == 10 || (a[0] == 172 && (16...31).contains(a[1])) || (a[0] == 192 && a[1] == 168)
    {
      result[name] = ip
    }
  }
  return result
}

// Publish only on the interface owning our private HTTPS address. A Bonjour
// permission error must never take down the listener or the Tailscale route.
final class Advertisement: ObservableObject {
  static let shared = Advertisement()
  @Published private(set) var published = false
  private var service: DNSServiceRef?
  private var activeInterface: String?
  func stop() {
    if let service { DNSServiceRefDeallocate(service) }
    service = nil
    activeInterface = nil
    published = false
  }
  func republish() {
    guard let iface = activeInterface else { return }
    stop()
    publish(interface: iface)
  }
  func publish(interface: String) {
    let index = if_nametoindex(interface)
    guard index != 0, service == nil else { return }
    activeInterface = interface
    let device = Pairing.shared
    let txt = NetService.data(fromTXTRecord: [
      "id": Data(device.id.utf8), "name": Data(device.name.utf8), "v": Data("2".utf8)
    ])
    let status = txt.withUnsafeBytes { bytes in
      DNSServiceRegister(
        &service, 0, index, device.name, "_snaprelay._tcp", "local.", nil,
        UInt16(18766).bigEndian, UInt16(txt.count), bytes.baseAddress,
        { ref, _, error, _, _, _, _ in
          guard ref == Advertisement.shared.service else { return }
          Advertisement.shared.published = error == 0
          log(error == 0 ? "Bonjour 已发布" : "Bonjour 不可用 (\(error))")
        }, nil)
    }
    guard status == 0, let service else {
      self.service = nil
      activeInterface = nil
      log("Bonjour 发布失败 (\(status))")
      return
    }
    let result = DNSServiceSetDispatchQueue(service, .main)
    if result != 0 {
      stop()
      log("Bonjour 回调不可用 (\(result))")
    }
  }
}

final class Receiver: ObservableObject {
  @Published var routes = ["LAN": Route(), "TS-TLS": Route()]
  @Published var paused = defaults.bool(forKey: "paused")
  @Published var pin = ""
  @Published var history = [Receipt]()
  @Published var problem = ""
  var changed: (() -> Void)?
  var notify: ((Receipt) -> Void)?
  private let advertisement = Advertisement.shared
  // Plaintext TS listener (18765) is retired; both LAN and Tailscale require pinned TLS on 18766.
  private let channels = ["LAN", "TS-TLS"]
  private var listeners = [String: NWListener]()
  private var timer: Timer?
  private let path = NWPathMonitor()
  private var lastPathFingerprint = ""
  private var networkNotifyWork: DispatchWorkItem?
  private var wake: NSObjectProtocol?
  private var makingCertificate = false
  private let historyFile = folder.appendingPathComponent("history.json")
  var online: Bool { routes["LAN"]?.ready == true || routes["TS-TLS"]?.ready == true }
  var status: String {
    if paused { return "已暂停" }
    if !problem.isEmpty { return "需要检查配置" }
    return online ? "正在接收" : "等待连接"
  }
  func start() {
    if let data = try? Data(contentsOf: historyFile),
      let stored = try? JSONDecoder().decode([Receipt].self, from: data)
    {
      history = Array(stored.prefix(10))
    }
    received = { [weak self] item in
      guard let self else { return }
      history = [item] + history.prefix(9)
      do { try JSONEncoder().encode(history).write(to: historyFile, options: .atomic) } catch {
        log("无法保存接收记录 \(error)")
      }
      notify?(item)
    }
    Pairing.shared.onAliasChanged = { [weak self] in
      self?.advertisement.republish()
    }
    path.pathUpdateHandler = { [weak self] nwPath in
      guard let self else { return }
      self.refresh()
      #if !LOCAL_TEST
        let ifaces = nwPath.availableInterfaces.map { "\($0.name):\($0.type)" }.sorted().joined(separator: ",")
        let fp = "\(nwPath.status)-\(ifaces)"
        guard fp != self.lastPathFingerprint else { return }
        let isInitial = self.lastPathFingerprint.isEmpty
        self.lastPathFingerprint = fp
        guard !isInitial else { return }
        self.networkNotifyWork?.cancel()
        let satisfied = nwPath.status == .satisfied
        let work = DispatchWorkItem {
          RelayStore.shared.notifyNetworkChanged(satisfied: satisfied)
        }
        self.networkNotifyWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25, execute: work)
      #endif
    }
    path.start(queue: .main)
    wake = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
    ) { [weak self] _ in
      log("系统唤醒")
      self?.restart()
    }
    timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
      self?.refresh()
    }
    refresh()
    #if !LOCAL_TEST
      RelayStore.shared.start { [weak self] in self?.paused ?? false }
      BluetoothReceiver.shared.start { [weak self] in self?.paused ?? false }
    #endif
  }
  func toggle() {
    paused.toggle()
    defaults.set(paused, forKey: "paused")
    log(paused ? "主动暂停" : "恢复接收")
    restart()
  }
  private var stopping = false
  private var settling = false
  func shutdown() {
    stopping = true
    networkNotifyWork?.cancel()
    path.cancel()
    timer?.invalidate()
    if let wake { NSWorkspace.shared.notificationCenter.removeObserver(wake) }
    for key in channels { stop(key) }
    #if !LOCAL_TEST
      RelayStore.shared.shutdown()
      BluetoothReceiver.shared.shutdown()
    #endif
  }
  func restart() {
    for key in channels {
      stop(key)
      routes[key]?.state = paused ? "已暂停" : "重新连接"
    }
    changed?()
    #if !LOCAL_TEST
      RelayStore.shared.restart()
      BluetoothReceiver.shared.restart()
    #endif
    // NWListener.cancel releases the socket asynchronously.
    guard !settling else { return }
    settling = true
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.20) { [weak self] in
      self?.settling = false
      self?.refresh()
    }
  }
  private func stop(_ key: String) {
    if key == "LAN" { advertisement.stop() }
    listeners.removeValue(forKey: key)?.cancel()
    for c in Array(clients.values) where c.link == key { c.close() }
  }
  private func configureCertificate() {
    guard !makingCertificate, let url = Bundle.main.url(forResource: "lan", withExtension: "sh")
    else { return }
    makingCertificate = true
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/bash")
    task.arguments = [url.path, "--certificate-only"]
    task.standardOutput = FileHandle.nullDevice
    task.terminationHandler = { [weak self] proc in
      DispatchQueue.main.async {
        self?.makingCertificate = false
        if fm.fileExists(atPath: folder.appendingPathComponent("lan.p12").path) {
          self?.refresh()
        } else {
          log("证书初始化未完成 \(proc.terminationStatus)")
        }
      }
    }
    do { try task.run() } catch {
      makingCertificate = false
      log("证书初始化失败 \(error)")
    }
  }
  func refresh() {
    guard !stopping, !settling else { return }
    defer { changed?() }
    if token.isEmpty {
      do {
        try loadCredentials()
        problem = ""
      } catch {
        problem = "无法读取配对密钥，请检查 ~/.snaprelay"
        log("密钥错误 \(error)")
        return
      }
    }
    let all = addressList()
    let lan = all.keys.filter { $0.hasPrefix("en") }.sorted().compactMap { all[$0] }.first ?? ""
    let tunnels = all.filter { $0.key.hasPrefix("utun") }.values
    let ts = tunnels.count == 1 ? (tunnels.first ?? "") : ""
    for (key, ip) in [("LAN", lan), ("TS-TLS", ts)] {
      if routes[key]?.ip != ip { stop(key) }
      if paused || ip.isEmpty {
        routes[key] = Route(
          ip: ip, state: paused ? "已暂停" : (key == "TS-TLS" && tunnels.count > 1 ? "地址冲突" : "等待网络"))
        continue
      }
      if listeners[key] != nil { continue }
      routes[key] = Route(ip: ip, state: "连接中")
      do {
        if !fm.fileExists(atPath: folder.appendingPathComponent("lan.p12").path) {
          configureCertificate()
          continue
        }
        let (params, nextPin) = try lanParameters(ip, tailscale: key == "TS-TLS")
        pin = nextPin
        let listener = try NWListener(using: params)
        listeners[key] = listener
        listener.newConnectionHandler = { [weak self, weak listener] c in
          guard let self, let listener, listeners[key] === listener, !paused else {
            c.cancel()
            return
          }
          _ = Request(c, key)
        }
        listener.stateUpdateHandler = { [weak self, weak listener] state in
          guard let self, let listener, listeners[key] === listener else { return }
          switch state {
          case .ready:
            routes[key]?.state = "监听中"
            if key == "LAN", let interface = all.first(where: { $0.value == ip })?.key {
              advertisement.publish(interface: interface)
            }
          case .waiting:
            if key == "LAN" { advertisement.stop() }
            routes[key]?.state = "等待网络"
          case .failed(let error):
            routes[key]?.state = error == .posix(.EADDRINUSE) ? "端口被占用" : "等待重试"
            stop(key)
          case .cancelled: listeners[key] = nil
          default: break
          }
          log("\(key) \(ip) \(state)")
          changed?()
        }
        listener.start(queue: .main)
      } catch {
        routes[key]?.state = "等待重试"
        log("\(key) 监听失败 \(error)")
      }
    }
  }
}
