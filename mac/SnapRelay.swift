import AppKit
import CryptoKit
import ImageIO
import Network
import Security
import SystemConfiguration
import zlib

// Plain RGBA rows and fast lossless deflate avoid the cost of adaptive PNG
// filtering on large, opaque JPEG screenshots. Keep ImageIO for other images.
func clipboardPNG(_ cg: CGImage, _ type: String, _ original: Data) -> Data? {
  if type == "public.png" { return original }
  if type == "public.jpeg", cg.width * cg.height <= 12_000_000,
    let png = quickPNG(cg)
  {
    return png
  }
  return NSBitmapImageRep(cgImage: cg).representation(using: .png, properties: [:])
}

func quickPNG(_ image: CGImage) -> Data? {
  let w = image.width
  let h = image.height
  let stride = w * 4 + 1
  var raw = Data(count: stride * h)
  let ok = raw.withUnsafeMutableBytes { bytes -> Bool in
    guard let ptr = bytes.baseAddress, let space = CGColorSpace(name: CGColorSpace.sRGB),
      let ctx = CGContext(
        data: ptr, width: w, height: h, bitsPerComponent: 8,
        bytesPerRow: w * 4, space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
    else { return false }
    ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
    ctx.flush()
    // Insert each PNG row's filter byte, expanding in place from the end.
    for y in (0..<h).reversed() {
      memmove(ptr + y * stride + 1, ptr + y * w * 4, w * 4)
      ptr.storeBytes(of: UInt8(0), toByteOffset: y * stride, as: UInt8.self)
    }
    return true
  }
  guard ok else { return nil }
  var length = compressBound(uLong(raw.count))
  var body = Data(count: Int(length))
  let status = raw.withUnsafeBytes { source in
    body.withUnsafeMutableBytes { dest in
      compress2(
        dest.bindMemory(to: UInt8.self).baseAddress, &length,
        source.bindMemory(to: UInt8.self).baseAddress, uLong(source.count), Z_BEST_SPEED)
    }
  }
  guard status == Z_OK else { return nil }
  body.count = Int(length)
  func int32(_ value: Int) -> Data {
    withUnsafeBytes(of: UInt32(value).bigEndian) { Data($0) }
  }
  var png = Data([137, 80, 78, 71, 13, 10, 26, 10])
  func chunk(_ name: String, _ data: Data) {
    png.append(int32(data.count))
    let offset = png.count
    png.append(contentsOf: name.utf8)
    png.append(data)
    let crc = png.withUnsafeBytes { bytes in
      crc32(
        0, bytes.bindMemory(to: UInt8.self).baseAddress!.advanced(by: offset), uInt(data.count + 4))
    }
    png.append(int32(Int(crc)))
  }
  chunk("IHDR", int32(w) + int32(h) + Data([8, 6, 0, 0, 0]))
  chunk("sRGB", Data([0]))
  chunk("IDAT", body)
  chunk("IEND", Data())
  return png
}

let maxBytes = 32 * 1024 * 1024
let maxClients = 16
let httpBufferBudget = BufferBudget(limit: 64 * 1024 * 1024)
let fm = FileManager.default
#if LOCAL_TEST
let testHome = ProcessInfo.processInfo.environment["SNAPRELAY_TEST_HOME"]
  ?? {
    fputs("FATAL: LOCAL_TEST requires SNAPRELAY_TEST_HOME\n", stderr)
    exit(99)
  }()
let folder: URL = {
  let root = URL(fileURLWithPath: testHome, isDirectory: true).resolvingSymlinksInPath()
  let target = root.appendingPathComponent(".snaprelay").resolvingSymlinksInPath()
  guard testHome.hasPrefix("/"), root != fm.homeDirectoryForCurrentUser.resolvingSymlinksInPath(),
    target.path == root.appendingPathComponent(".snaprelay").path,
    fm.fileExists(atPath: root.appendingPathComponent(".snaprelay-test-home").path)
  else { fatalError("Refusing non-isolated test directory") }
  return target
}()
#else
let folder = fm.homeDirectoryForCurrentUser.appendingPathComponent(".snaprelay")
#endif
let file = folder.appendingPathComponent("token")
var token = ""
func loadCredentials() throws {
  try fm.createDirectory(
    at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  if !fm.fileExists(atPath: file.path) {
    var random = [UInt8](repeating: 0, count: 32)
    guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else {
      throw CocoaError(.fileWriteUnknown)
    }
    let value = random.map { String(format: "%02x", $0) }.joined()
    try Data(value.utf8).write(to: file, options: .withoutOverwriting)
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
  }
  let value = try String(contentsOf: file, encoding: .utf8).trimmingCharacters(
    in: .whitespacesAndNewlines)
  guard value.count == 64, value.allSatisfy({ $0.isHexDigit }) else {
    throw CocoaError(.fileReadCorruptFile)
  }
  token = value
}

enum RedeemResult: Equatable {
  case ok(String)
  case unauthorized
  case rateLimited
}

// Issuance and redemption are serialized on the same main queue as Request.
// A code can survive the popover closing while Android waits for confirmation.
// Bonjour defaults to an anonymous alias rather than the Mac's real computer name.
final class Pairing: ObservableObject {
  static let shared = Pairing()
  static var relaysProvider: (() -> [[String: Any]])?
  let id: String
  @Published private(set) var name: String
  @Published private(set) var code: String?
  var onAliasChanged: (() -> Void)?
  private var deadline = ContinuousClock.now
  private var failedAttemptsBySource = [String: [Date]]()
  private var lockedUntilBySource = [String: Date]()
  private var globalFailedAttempts = [Date]()
  private var globalLockedUntil: Date?
  private let maxFailuresPerSource = 5
  private let maxGlobalFailures = 20
  private let maxTrackedSources = 256
  private let failureWindow: TimeInterval = 60
  private let lockoutDuration: TimeInterval = 60

  init() {
    if let saved = defaults.string(forKey: "receiverID"), UUID(uuidString: saved) != nil {
      id = saved
    } else {
      id = UUID().uuidString.lowercased()
      defaults.set(id, forKey: "receiverID")
    }
    let custom = defaults.string(forKey: "receiverAlias")?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    name = Self.sanitizeAlias(custom, fallbackID: id)
  }

  static func sanitizeAlias(_ raw: String, fallbackID: String) -> String {
    var clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    clean = String(clean.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
    while clean.utf8.count > 63 { clean.removeLast() }
    if clean.isEmpty {
      return "SnapRelay-" + String(fallbackID.prefix(4)).uppercased()
    }
    return clean
  }

  func setAlias(_ raw: String) {
    let sanitized = Self.sanitizeAlias(raw, fallbackID: id)
    name = sanitized
    defaults.set(raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : sanitized, forKey: "receiverAlias")
    onAliasChanged?()
  }

  func resetRateLimitForTesting() {
    failedAttemptsBySource.removeAll()
    lockedUntilBySource.removeAll()
    globalFailedAttempts.removeAll()
    globalLockedUntil = nil
  }

  private func pruneRateLimits(now: Date) {
    lockedUntilBySource = lockedUntilBySource.filter { now < $0.value }
    failedAttemptsBySource = failedAttemptsBySource.compactMapValues { attempts in
      let kept = attempts.filter { now.timeIntervalSince($0) <= failureWindow }
      return kept.isEmpty ? nil : kept
    }
    globalFailedAttempts.removeAll { now.timeIntervalSince($0) > failureWindow }
    if let gl = globalLockedUntil, now >= gl { globalLockedUntil = nil }
  }

  func issue() -> String {
    // Issuing a fresh pairing code intentionally clears prior lockout state so the user is never stranded.
    resetRateLimitForTesting()
    var bytes = [UInt8](repeating: 0, count: 32)
    if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
      let fallback = UUID().uuidString.lowercased()
      deadline = .now + .seconds(120)
      code = fallback
      return fallback
    }
    let value = bytes.map { String(format: "%02x", $0) }.joined()
    deadline = .now + .seconds(120)
    code = value
    DispatchQueue.main.asyncAfter(deadline: .now() + 120) { [weak self] in
      if self?.code == value { self?.revoke() }
    }
    return value
  }
  func revoke() { code = nil }
  func redeem(_ authorization: String?, source: String = "local", now: Date = Date()) -> RedeemResult {
    // Never count failures or lock pairing when no valid pairing code is active.
    guard let code, ContinuousClock.now < deadline else {
      return .unauthorized
    }
    pruneRateLimits(now: now)
    if let gl = globalLockedUntil, now < gl {
      return .rateLimited
    }
    if let srcLock = lockedUntilBySource[source], now < srcLock {
      return .rateLimited
    }
    guard let authorization, timingSafeEqual(authorization, "Bearer " + code) else {
      if failedAttemptsBySource[source] == nil && failedAttemptsBySource.count >= maxTrackedSources {
        if let oldest = failedAttemptsBySource.min(by: { ($0.value.last ?? .distantPast) < ($1.value.last ?? .distantPast) }) {
          failedAttemptsBySource.removeValue(forKey: oldest.key)
        }
      }
      var attempts = failedAttemptsBySource[source] ?? []
      attempts.append(now)
      globalFailedAttempts.append(now)
      if globalFailedAttempts.count >= maxGlobalFailures {
        globalLockedUntil = now.addingTimeInterval(lockoutDuration)
        globalFailedAttempts.removeAll()
        failedAttemptsBySource.removeAll()
        revoke()
        log("配对全局失败次数过多，已临时锁定 60 秒并撤销当前配对码")
        return .rateLimited
      }
      if attempts.count >= maxFailuresPerSource {
        if lockedUntilBySource.count >= maxTrackedSources {
          if let oldestLock = lockedUntilBySource.min(by: { $0.value < $1.value }) {
            lockedUntilBySource.removeValue(forKey: oldestLock.key)
          }
        }
        lockedUntilBySource[source] = now.addingTimeInterval(lockoutDuration)
        failedAttemptsBySource.removeValue(forKey: source)
        log("配对来源失败次数过多，已临时锁定该来源 60 秒")
        return .rateLimited
      }
      failedAttemptsBySource[source] = attempts
      return .unauthorized
    }
    var payload: [String: Any] = ["id": id, "name": name, "token": token]
    if let relays = Self.relaysProvider?(), !relays.isEmpty { payload["relays"] = relays }
    guard let json = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    else { return .unauthorized }
    resetRateLimitForTesting()
    revoke()
    return .ok(String(decoding: json, as: UTF8.self))
  }
}

struct Receipt: Identifiable, Codable {
  let id: UUID
  let date: Date
  let width, height, bytes, ms: Int
  let link: String
  var dimensions: String { "\(width) × \(height)" }
  var size: String { ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file) }
}
var received: ((Receipt) -> Void)?
var clients = [ObjectIdentifier: Request]()
let decodeQueue = DispatchQueue(label: "dev.snaprelay.decode", qos: .userInitiated)
var sequence = 0

final class Request {
  let connection: NWConnection
  let link: String
  let remoteIP: String
  var start = ProcessInfo.processInfo.systemUptime
  var order = 0
  var buffer = Data()
  var reservedBytes = 0
  var size: Int?
  var isBench = false
  var id = ""
  var done = false
  var keep = false
  var idle = false
  var client: UUID?
  var seq: Int64?
  var tsMs: Int64?
  var deadline: DispatchWorkItem?
  var requests = 0
  var reservation: DeliveryReservation?

  init(_ c: NWConnection, _ link: String = "LAN") {
    connection = c
    self.link = link
    switch c.endpoint {
    case .hostPort(let host, _):
      switch host {
      case .ipv4(let v4): remoteIP = "\(v4)"
      case .ipv6(let v6): remoteIP = "\(v6)".split(separator: "%", maxSplits: 1).first.map(String.init) ?? "\(v6)"
      case .name(let n, _): remoteIP = n
      @unknown default: remoteIP = "unknown"
      }
    default:
      remoteIP = "unknown"
    }
    guard clients.count < maxClients else {
      log("\(link) 拒绝连接：达到并发上限 \(maxClients)")
      c.cancel()
      return
    }
    clients[ObjectIdentifier(self)] = self
    log("\(link) 连接 \(c.endpoint)")
    c.start(queue: .main)
    begin()
  }

  deinit {
    releaseBuffer()
  }

  private func releaseBuffer() {
    if reservedBytes > 0 {
      httpBufferBudget.release(reservedBytes)
      reservedBytes = 0
    }
    buffer = Data()
  }

  func begin() {
    sequence += 1
    order = sequence
    start = ProcessInfo.processInfo.systemUptime
    idle = false
    requests += 1
    arm(10) // Header timeout
    read()
  }

  func arm(_ seconds: Int) {
    deadline?.cancel()
    let task = DispatchWorkItem { [weak self] in
      guard let self, !self.done else { return }
      if self.idle { self.close() } else { self.reply(408, "Timeout") }
    }
    deadline = task
    DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(seconds), execute: task)
  }

  func close() {
    deadline?.cancel()
    if let res = reservation {
      reservation = nil
      DeliveryCoordinator.shared.abort(res, status: 400, message: "Client disconnected")
    }
    releaseBuffer()
    done = true
    clients.removeValue(forKey: ObjectIdentifier(self))
    connection.cancel()
  }

  func reply(_ status: Int, _ message: String, privateJSON: String? = nil, extraHeaders: String = "") {
    guard !done else { return }
    deadline?.cancel()
    done = true
    if let res = reservation {
      reservation = nil
      DeliveryCoordinator.shared.abort(res, status: status, message: message)
    }
    let ms = Int((ProcessInfo.processInfo.systemUptime - start) * 1000)
    let bytesCount = buffer.count
    let kbps = bytesCount * 8 / max(1, ms)
    log(
      "#\(order) \(link) \(status) \(message) · \(bytesCount) B · \(ms) ms · \(kbps) kbps · request=\(requests)"
    )
    // Never send credential-bearing JSON to the diagnostic log.
    let body = (privateJSON ?? message) + "\n"
    let type = privateJSON == nil ? "text/plain" : "application/json"
    let metadata = status == 200 && (message == "SnapRelay OK" || privateJSON != nil)
      ? "Cache-Control: no-store\r\nX-Snap-Device: \(Pairing.shared.id)\r\n" : ""
    let reuse = keep && status == 200 && requests < 100
    let mode = reuse ? "keep-alive\r\nKeep-Alive: timeout=60" : "close"
    let response =
      "HTTP/1.1 \(status) \(status == 200 ? "OK" : "Error")\r\n\(metadata)\(extraHeaders)Content-Type: \(type); charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nConnection: \(mode)\r\n\r\n"
      + body
    releaseBuffer()
    // A peer stalled during TLS negotiation may never consume our error reply.
    let cutoff = DispatchWorkItem { [weak self] in self?.close() }
    deadline = cutoff
    DispatchQueue.main.asyncAfter(deadline: .now() + 5, execute: cutoff)
    connection.send(
      content: Data(response.utf8),
      completion: .contentProcessed { [self] error in
        cutoff.cancel()
        guard clients[ObjectIdentifier(self)] != nil else { return }
        guard error == nil && reuse else {
          close()
          return
        }
        done = false
        size = nil
        isBench = false
        id = ""
        client = nil
        seq = nil
        tsMs = nil
        keep = false
        idle = true
        arm(60)
        read()
      })
  }

  func read() {
    connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) {
      [self] data, _, eof, error in
      guard !done else { return }
      if idle {
        guard let data, !data.isEmpty else {
          close()
          return
        }
        idle = false
        sequence += 1
        order = sequence
        requests += 1
        start = ProcessInfo.processInfo.systemUptime
        arm(10)
      }
      if let data, !data.isEmpty {
        let cap = (size ?? (16384 + 65536))
        if buffer.count + data.count > cap && size != nil {
          return reply(400, "Length mismatch")
        }
        if !httpBufferBudget.reserve(data.count) {
          return reply(503, "Buffer busy", extraHeaders: "Retry-After: 1\r\n")
        }
        reservedBytes += data.count
        buffer.append(data)
      }
      if size == nil {
        if let end = buffer.range(of: Data([13, 10, 13, 10])) {
          guard end.upperBound <= 16384,
            let header = String(data: buffer[..<end.lowerBound], encoding: .utf8)
          else { return reply(400, "Bad header") }
          let remainder = Data(buffer[end.upperBound...])
          releaseBuffer()
          if !remainder.isEmpty {
            guard httpBufferBudget.reserve(remainder.count) else {
              return reply(503, "Buffer busy", extraHeaders: "Retry-After: 1\r\n")
            }
            reservedBytes = remainder.count
            buffer = remainder
          }
          parse(header)
        } else if buffer.count > 16384 {
          return reply(431, "Header too large")
        }
      }
      if done { return }
      if let size, buffer.count >= size {
        guard buffer.count == size else { return reply(400, "Length mismatch") }
        return isBench ? reply(200, "Bench OK") : copyImage()
      }
      if eof || error != nil { return reply(400, "Incomplete request") }
      read()
    }
  }

  func parse(_ header: String) {
    let lines = header.components(separatedBy: "\r\n")
    var fields = [String: String]()
    for line in lines.dropFirst() {
      guard let colon = line.firstIndex(of: ":") else { return reply(400, "Bad header") }
      let key = line[..<colon].lowercased()
      guard fields[key] == nil else { return reply(400, "Duplicate header") }
      fields[key] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
    }
    let parts = lines[0].split(separator: " ")
    guard parts.count == 3 else { return reply(400, "Bad request") }
    guard link == "LAN" || link == "TS-TLS" else {
      return reply(426, "HTTPS required")
    }
    if parts[0] == "POST", parts[1] == "/pair" {
      guard buffer.isEmpty, fields["transfer-encoding"] == nil,
        (fields["content-length"] ?? "0") == "0"
      else { return reply(400, "Unexpected body") }
      switch Pairing.shared.redeem(fields["authorization"], source: remoteIP) {
      case .ok(let json):
        return reply(200, "Paired", privateJSON: json)
      case .rateLimited:
        return reply(429, "Too many pairing attempts", extraHeaders: "Retry-After: 60\r\n")
      case .unauthorized:
        return reply(401, "Unauthorized")
      }
    }
    guard !token.isEmpty,
      let authHeader = fields["authorization"],
      timingSafeEqual(authHeader, "Bearer " + token)
    else { return reply(401, "Unauthorized") }
    keep = parts[2] == "HTTP/1.1" && fields["connection"]?.lowercased() != "close"
    if parts[0] == "GET", parts[1] == "/health" {
      guard buffer.isEmpty, fields["transfer-encoding"] == nil,
        (fields["content-length"] ?? "0") == "0"
      else { return reply(400, "Unexpected body") }
      return reply(200, "SnapRelay OK")
    }
    if parts[0] == "GET", parts[1] == "/relays" {
      guard buffer.isEmpty, fields["transfer-encoding"] == nil,
        (fields["content-length"] ?? "0") == "0"
      else { return reply(400, "Unexpected body") }
      let list = Pairing.relaysProvider?() ?? []
      guard let json = try? JSONSerialization.data(withJSONObject: ["relays": list], options: [.sortedKeys])
      else { return reply(500, "Encode error") }
      return reply(200, "Relays", privateJSON: String(decoding: json, as: UTF8.self))
    }
    if parts[0] == "POST", parts[1] == "/bench" {
      guard fields["transfer-encoding"] == nil, let n = Int(fields["content-length"] ?? ""), n > 0
      else { return reply(411, "Content-Length required") }
      guard n <= 8 * 1024 * 1024 else { return reply(413, "Over 8 MiB") }
      size = n
      isBench = true
      arm(45)
      return
    }
    guard parts[0] == "POST", parts[1] == "/upload" else { return reply(404, "Unknown route") }
    guard fields["transfer-encoding"] == nil, let n = Int(fields["content-length"] ?? ""), n > 0
    else { return reply(411, "Content-Length required") }
    guard n <= maxBytes else { return reply(413, "Over 32 MiB") }
    size = n
    id = fields["x-snap-id"] ?? ""
    if let tsRaw = fields["x-snap-ts"] {
      guard let parsedTs = Int64(tsRaw), parsedTs > 0 else {
        return reply(400, "Invalid timestamp")
      }
      tsMs = parsedTs
    }
    if fields["x-snap-client"] != nil || fields["x-snap-seq"] != nil {
      guard let key = UUID(uuidString: fields["x-snap-client"] ?? ""),
        let value = Int64(fields["x-snap-seq"] ?? ""), value > 0,
        UUID(uuidString: id) != nil
      else { return reply(400, "Invalid sequence") }
      client = key
      seq = value
    }
    arm(45)
    if fields["expect"]?.lowercased() == "100-continue" {
      connection.send(content: Data("HTTP/1.1 100 Continue\r\n\r\n".utf8), completion: .idempotent)
    }
  }

  func mark(_ event: String) {
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    let elapsed = Int((ProcessInfo.processInfo.systemUptime - start) * 1000)
    let key = UUID(uuidString: id) == nil ? "connection-\(order)" : id
    log("\(event) epoch_ms=\(now) elapsed_ms=\(elapsed) id=\(key)")
  }

  func copyImage() {
    mark("image_received")
    let decision = DeliveryCoordinator.shared.reserve(
      id: id,
      client: client,
      seq: seq,
      tsMs: tsMs,
      order: order,
      onCoalesced: { [weak self] status, message in
        DispatchQueue.main.async { self?.reply(status, message) }
      }
    )
    switch decision {
    case .duplicateCommitted, .stale:
      return reply(200, "Skipped")
    case .coalesced:
      return
    case .rejected(let code, let message):
      return reply(code, message)
    case .proceed(let res):
      reservation = res
    }
    guard pendingDecodes < maxPendingDecodes else {
      return reply(503, "Decoder busy", extraHeaders: "Retry-After: 1\r\n")
    }
    pendingDecodes += 1
    let payload = buffer
    decodeQueue.async { [weak self] in
      let decoded = decodeImage(payload)
      DispatchQueue.main.async {
        pendingDecodes = max(0, pendingDecodes - 1)
        self?.writeImage(decoded)
      }
    }
  }

  func writeImage(_ decoded: (Int, Int, Data)?) {
    dispatchPrecondition(condition: .onQueue(.main))
    guard !done, let res = reservation else { return }
    if DeliveryCoordinator.shared.isStaleCommitted(res) {
      reservation = nil
      DeliveryCoordinator.shared.abort(res, status: 200, message: "Skipped")
      return reply(200, "Skipped")
    }
    guard let (w, h, png) = decoded else {
      reservation = nil
      DeliveryCoordinator.shared.abort(res, status: 415, message: "Invalid or oversized image")
      return reply(415, "Invalid or oversized image")
    }
    mark("clipboard_start")
    let (status, message) = DeliveryCoordinator.shared.commit(res, width: w, height: h) {
      clipboardWriter(png)
    }
    reservation = nil
    if status == 200 && message.hasPrefix("Copied ") {
      mark("clipboard_written")
      let receipt = Receipt(
        id: UUID(), date: Date(), width: w, height: h, bytes: buffer.count,
        ms: Int((ProcessInfo.processInfo.systemUptime - start) * 1000), link: link)
      reply(status, message)
      received?(receipt)
    } else {
      reply(status, message)
    }
  }
}

func decodeImage(_ buffer: Data) -> (Int, Int, Data)? {
  autoreleasepool {
    guard let src = CGImageSourceCreateWithData(buffer as CFData, nil),
      let type = CGImageSourceGetType(src) as String?,
      ["public.png", "public.jpeg", "org.webmproject.webp"].contains(type),
      let info = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
      let w = info[kCGImagePropertyPixelWidth] as? Int,
      let h = info[kCGImagePropertyPixelHeight] as? Int,
      w > 0, h > 0, w <= 40_000_000 / h,
      let cg = CGImageSourceCreateImageAtIndex(
        src, 0, [kCGImageSourceShouldCacheImmediately: true] as CFDictionary),
      CGImageSourceGetStatusAtIndex(src, 0) == .statusComplete,
      let png = clipboardPNG(cg, type, buffer)
    else { return nil }
    return (w, h, png)
  }
}

private func loadP12Passphrase() -> String {
  let passFile = folder.appendingPathComponent("lan.pass")
  if let saved = try? String(contentsOf: passFile, encoding: .utf8)
    .trimmingCharacters(in: .whitespacesAndNewlines),
    !saved.isEmpty
  {
    return saved
  }
  // Backward compatibility for pre-existing legacy lan.p12 generated before lan.pass migration.
  return "SnapRelay"
}

func lanParameters(_ host: String, tailscale: Bool = false) throws -> (NWParameters, String) {
  guard let address = IPv4Address(host), #available(macOS 15, *) else {
    throw CocoaError(.featureUnsupported)
  }
  let bytes = address.rawValue
  let local = bytes[0] == 10 || (bytes[0] == 192 && bytes[1] == 168)
      || (bytes[0] == 172 && (16...31).contains(bytes[1]))
  let overlay = bytes[0] == 100 && (64...127).contains(bytes[1])
  guard tailscale ? overlay : local else { throw CocoaError(.fileReadInvalidFileName) }
  let p12 = try Data(contentsOf: folder.appendingPathComponent("lan.p12"))
  var imported: CFArray?
  let options =
    [kSecImportExportPassphrase as String: loadP12Passphrase(), kSecImportToMemoryOnly as String: true]
    as [String: Any]
  let status = SecPKCS12Import(p12 as CFData, options as CFDictionary, &imported)
  guard status == errSecSuccess, let entry = (imported as? [[String: Any]])?.first,
    let item = entry[kSecImportItemIdentity as String]
  else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
  guard CFGetTypeID(item as CFTypeRef) == SecIdentityGetTypeID() else {
    throw CocoaError(.fileReadCorruptFile)
  }
  let identity = item as! SecIdentity
  var cert: SecCertificate?
  guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert,
    let localIdentity = sec_identity_create(identity)
  else { throw CocoaError(.fileReadCorruptFile) }
  let pin = SHA256.hash(data: SecCertificateCopyData(cert) as Data).map {
    String(format: "%02x", $0)
  }.joined()
  let tls = NWProtocolTLS.Options()
  sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
  sec_protocol_options_set_local_identity(tls.securityProtocolOptions, localIdentity)
  let settings = NWParameters(tls: tls)
  settings.requiredLocalEndpoint = .hostPort(host: .ipv4(address), port: 18766)
  settings.allowLocalEndpointReuse = true
  return (settings, pin)
}
