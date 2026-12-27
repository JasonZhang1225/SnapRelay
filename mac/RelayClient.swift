import AppKit
import CryptoKit
import Foundation
import Network
import Security

struct RelayConfig: Identifiable, Codable, Equatable {
  var id: String
  var name: String
  var url: String
  var auth: String
  var pin: String
  var enabled: Bool
  var priority: Int

  init(
    id: String = UUID().uuidString.lowercased(),
    name: String,
    url: String,
    auth: String = "",
    pin: String = "",
    enabled: Bool = true,
    priority: Int = 0
  ) {
    self.id = id
    self.name = name
    self.url = url
    self.auth = auth
    self.pin = pin
    self.enabled = enabled
    self.priority = priority
  }

  func normalized() throws -> RelayConfig {
    let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
    var cleanURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
    while cleanURL.hasSuffix("/") { cleanURL.removeLast() }
    let cleanAuth = auth.trimmingCharacters(in: .whitespacesAndNewlines)
    let cleanPin = pin.filter { !$0.isWhitespace && $0 != ":" }.lowercased()
    guard !cleanName.isEmpty, cleanName.count <= 64,
      !cleanName.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
    else { throw NSError(domain: "SnapRelay", code: 1, userInfo: [NSLocalizedDescriptionKey: "中继名称无效"]) }
    guard !cleanURL.unicodeScalars.contains(where: {
      CharacterSet.controlCharacters.contains($0) || CharacterSet.whitespaces.contains($0)
    }),
      let comps = URLComponents(string: cleanURL),
      let scheme = comps.scheme?.lowercased(), scheme == "https" || scheme == "http",
      let host = comps.host, !host.isEmpty,
      comps.user == nil, comps.password == nil, comps.query == nil, comps.fragment == nil,
      !comps.path.contains(".."), !comps.path.contains("\\")
    else { throw NSError(domain: "SnapRelay", code: 2, userInfo: [NSLocalizedDescriptionKey: "请输入有效的 HTTPS 中继地址（仅回环测试允许 HTTP）"]) }
    if scheme == "http" && !isLoopbackHost(host) {
      throw NSError(domain: "SnapRelay", code: 4, userInfo: [NSLocalizedDescriptionKey: "公网中继仅允许 HTTPS；HTTP 仅限 127.0.0.1 / ::1 回环测试"])
    }
    if !cleanPin.isEmpty {
      guard cleanPin.count == 64, cleanPin.allSatisfy({ $0.isHexDigit }), scheme == "https" else {
        throw NSError(domain: "SnapRelay", code: 3, userInfo: [NSLocalizedDescriptionKey: "证书指纹需要 64 位 SHA-256 且使用 HTTPS"])
      }
    }
    return RelayConfig(
      id: id.lowercased(), name: cleanName, url: cleanURL, auth: cleanAuth, pin: cleanPin,
      enabled: enabled, priority: priority)
  }

  func asDictionary() -> [String: Any] {
    [
      "id": id, "name": name, "url": url, "auth": auth,
      "pin": pin, "enabled": enabled, "priority": priority,
    ]
  }
}

enum SecureEnvelope {
  private static let magic = Data([0x53, 0x52, 0x31, 0x01]) // "SR1\x01"

  private static func tokenBytes(_ token: String) -> Data {
    if token.count == 64, token.allSatisfy({ $0.isHexDigit }) {
      var out = Data(capacity: 32)
      var idx = token.startIndex
      while idx < token.endIndex {
        let next = token.index(idx, offsetBy: 2)
        if let byte = UInt8(token[idx..<next], radix: 16) { out.append(byte) }
        idx = next
      }
      if out.count == 32 { return out }
    }
    return Data(token.utf8)
  }

  static func room(from token: String) -> String {
    let key = SymmetricKey(data: tokenBytes(token))
    let mac = HMAC<SHA256>.authenticationCode(for: Data("snaprelay-room-v1".utf8), using: key)
    return String(mac.map { String(format: "%02x", $0) }.joined().prefix(32))
  }

  private static func key(from token: String) -> SymmetricKey {
    let root = SymmetricKey(data: tokenBytes(token))
    let derived = HMAC<SHA256>.authenticationCode(for: Data("snaprelay-e2e-key-v1".utf8), using: root)
    return SymmetricKey(data: derived)
  }

  static func seal(header: [String: Any], payload: Data = Data(), token: String) throws -> Data {
    let headerData = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
    var plain = Data(capacity: 4 + headerData.count + payload.count)
    var len = UInt32(headerData.count).bigEndian
    withUnsafeBytes(of: &len) { plain.append(contentsOf: $0) }
    plain.append(headerData)
    plain.append(payload)
    let aad = Data(room(from: token).utf8)
    let sealed = try AES.GCM.seal(plain, using: key(from: token), authenticating: aad)
    var out = Data(capacity: 4 + 12 + sealed.ciphertext.count + sealed.tag.count)
    out.append(magic)
    out.append(contentsOf: sealed.nonce)
    out.append(sealed.ciphertext)
    out.append(sealed.tag)
    return out
  }

  static func open(_ envelope: Data, token: String) throws -> ([String: Any], Data) {
    guard envelope.count >= 32, envelope.prefix(4) == magic else {
      throw NSError(domain: "SnapRelay", code: 10, userInfo: [NSLocalizedDescriptionKey: "Invalid envelope"])
    }
    let nonceData = envelope.subdata(in: 4..<16)
    let tagStart = envelope.count - 16
    let ciphertext = envelope.subdata(in: 16..<tagStart)
    let tag = envelope.subdata(in: tagStart..<envelope.count)
    let nonce = try AES.GCM.Nonce(data: nonceData)
    let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
    let aad = Data(room(from: token).utf8)
    let plain = try AES.GCM.open(box, using: key(from: token), authenticating: aad)
    guard plain.count >= 4 else {
      throw NSError(domain: "SnapRelay", code: 11, userInfo: [NSLocalizedDescriptionKey: "Truncated frame"])
    }
    let headerLen =
      (Int(plain[plain.startIndex]) << 24) | (Int(plain[plain.startIndex + 1]) << 16)
      | (Int(plain[plain.startIndex + 2]) << 8) | Int(plain[plain.startIndex + 3])
    guard headerLen > 0, headerLen <= 16384, plain.count >= 4 + headerLen else {
      throw NSError(domain: "SnapRelay", code: 12, userInfo: [NSLocalizedDescriptionKey: "Invalid header length"])
    }
    let headerData = plain.subdata(in: 4..<(4 + headerLen))
    guard let obj = try JSONSerialization.jsonObject(with: headerData) as? [String: Any] else {
      throw NSError(domain: "SnapRelay", code: 13, userInfo: [NSLocalizedDescriptionKey: "Invalid header JSON"])
    }
    let body = plain.count > 4 + headerLen ? plain.subdata(in: (4 + headerLen)..<plain.count) : Data()
    return (obj, body)
  }
}

func processEncryptedEnvelope(
  _ envelope: Data, link: String,
  onAuthenticated: (() -> Void)? = nil,
  completion: @escaping (Data) -> Void
) {
  let run = {
    let start = ProcessInfo.processInfo.systemUptime
    sequence += 1
    let order = sequence

    func reply(_ status: Int, _ message: String, bytes: Int = 0) {
      let ms = Int((ProcessInfo.processInfo.systemUptime - start) * 1000)
      let kbps = bytes * 8 / max(1, ms)
      log("#\(order) \(link) \(status) \(message) · \(bytes) B · \(ms) ms · \(kbps) kbps · e2e=SR1")
      let body =
        (try? SecureEnvelope.seal(
          header: ["status": status, "message": message, "device": Pairing.shared.id],
          token: token)) ?? Data()
      completion(body)
    }

    guard !token.isEmpty else { return reply(503, "No token") }
    let header: [String: Any]
    let payload: Data
    do {
      (header, payload) = try SecureEnvelope.open(envelope, token: token)
    } catch {
      return reply(401, "Unauthorized", bytes: envelope.count)
    }
    onAuthenticated?()
    let kind = header["kind"] as? String ?? ""
    if kind == "health" {
      return reply(200, "SnapRelay OK")
    }
    if kind == "bench" {
      guard payload.count <= 8 * 1024 * 1024 else { return reply(413, "Over 8 MiB") }
      return reply(200, "Bench OK", bytes: payload.count)
    }
    guard kind == "upload", !payload.isEmpty, payload.count <= maxBytes else {
      return reply(400, "Invalid upload")
    }
    let id = header["id"] as? String ?? ""
    var client: UUID?
    var seq: Int64?
    var tsMs: Int64?
    if let tsNum = header["ts"] as? NSNumber {
      let v = tsNum.int64Value
      guard v > 0 else { return reply(400, "Invalid timestamp") }
      tsMs = v
    }
    if header["client"] != nil || header["seq"] != nil {
      guard let cRaw = header["client"] as? String,
        let sNum = header["seq"] as? NSNumber,
        let cUUID = UUID(uuidString: cRaw),
        sNum.int64Value > 0,
        UUID(uuidString: id) != nil
      else {
        return reply(400, "Invalid sequence")
      }
      client = cUUID
      seq = sNum.int64Value
    }
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    let key = UUID(uuidString: id) == nil ? "e2e-\(order)" : id
    log("image_received epoch_ms=\(now) elapsed_ms=\(Int((ProcessInfo.processInfo.systemUptime - start) * 1000)) id=\(key) link=\(link)")

    let reservation: DeliveryReservation
    let decision = DeliveryCoordinator.shared.reserve(
      id: id,
      client: client,
      seq: seq,
      tsMs: tsMs,
      order: order,
      onCoalesced: { status, message in
        DispatchQueue.main.async { reply(status, message, bytes: payload.count) }
      }
    )
    switch decision {
    case .duplicateCommitted, .stale:
      return reply(200, "Skipped", bytes: payload.count)
    case .coalesced:
      return
    case .rejected(let code, let message):
      return reply(code, message, bytes: payload.count)
    case .proceed(let res):
      reservation = res
    }
    guard pendingDecodes < maxPendingDecodes else {
      DeliveryCoordinator.shared.abort(reservation, status: 503, message: "Decoder busy")
      return reply(503, "Decoder busy", bytes: payload.count)
    }
    pendingDecodes += 1
    decodeQueue.async {
      let decoded = decodeImage(payload)
      DispatchQueue.main.async {
        pendingDecodes = max(0, pendingDecodes - 1)
        if DeliveryCoordinator.shared.isStaleCommitted(reservation) {
          DeliveryCoordinator.shared.abort(reservation, status: 200, message: "Skipped")
          return reply(200, "Skipped", bytes: payload.count)
        }
        guard let (w, h, png) = decoded else {
          DeliveryCoordinator.shared.abort(reservation, status: 415, message: "Invalid or oversized image")
          return reply(415, "Invalid or oversized image", bytes: payload.count)
        }
        log("clipboard_start epoch_ms=\(Int64(Date().timeIntervalSince1970 * 1000)) id=\(key) link=\(link)")
        let (status, message) = DeliveryCoordinator.shared.commit(reservation, width: w, height: h) {
          clipboardWriter(png)
        }
        if status == 200 && message.hasPrefix("Copied ") {
          log("clipboard_written epoch_ms=\(Int64(Date().timeIntervalSince1970 * 1000)) id=\(key) link=\(link)")
          let receipt = Receipt(
            id: UUID(), date: Date(), width: w, height: h, bytes: payload.count,
            ms: Int((ProcessInfo.processInfo.systemUptime - start) * 1000), link: link)
          reply(status, message, bytes: payload.count)
          received?(receipt)
        } else {
          reply(status, message, bytes: payload.count)
        }
      }
    }
  }
  if Thread.isMainThread { run() } else { DispatchQueue.main.async(execute: run) }
}

/// Binary WebSocket wire framing ("SRW1") shared with snaprelay-relay v0.7.0.
enum RelayWSFrame {
  static let magic = Data([0x53, 0x52, 0x57, 0x31]) // "SRW1"
  static let headerLength = 8
  static let typeFrame: UInt8 = 0x01
  static let typeAck: UInt8 = 0x02
  static let kindImage: UInt8 = 0x01
  static let kindProbe: UInt8 = 0x02
  static let maxAckBytes = 4096

  static func validReqID(_ raw: String) -> Bool {
    let bytes = Array(raw.utf8)
    guard bytes.count >= 8 && bytes.count <= 64 else { return false }
    for b in bytes {
      let ok = (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66)
        || (b >= 0x41 && b <= 0x46) || b == 0x2d
      if !ok { return false }
    }
    return true
  }

  static func decodeIncoming(_ raw: Data, maxPayload: Int) -> (kind: String, reqID: String, payload: Data)? {
    guard raw.count >= headerLength, raw.prefix(4) == magic else { return nil }
    let base = raw.startIndex
    guard raw[base + 4] == typeFrame else { return nil }
    let kind: String
    switch raw[base + 5] {
    case kindImage: kind = "image"
    case kindProbe: kind = "probe"
    default: return nil
    }
    let reqLen = (Int(raw[base + 6]) << 8) | Int(raw[base + 7])
    guard reqLen >= 8, reqLen <= 64, raw.count >= headerLength + reqLen else { return nil }
    let reqStart = base + headerLength
    let reqEnd = reqStart + reqLen
    guard let reqID = String(data: raw[reqStart..<reqEnd], encoding: .ascii),
      validReqID(reqID)
    else { return nil }
    let payload = Data(raw[reqEnd..<raw.endIndex])
    guard payload.count >= 32, payload.count <= maxPayload else { return nil }
    return (kind, reqID, payload)
  }

  static func encodeAck(reqID: String, payload: Data) -> Data? {
    guard validReqID(reqID), payload.count <= maxAckBytes else { return nil }
    let reqBytes = Data(reqID.utf8)
    var out = Data(capacity: headerLength + reqBytes.count + payload.count)
    out.append(magic)
    out.append(typeAck)
    out.append(0)
    var len = UInt16(reqBytes.count).bigEndian
    withUnsafeBytes(of: &len) { out.append(contentsOf: $0) }
    out.append(reqBytes)
    out.append(payload)
    return out
  }
}

/// Converts a validated relay base URL to its WebSocket endpoint URL without ever
/// downgrading HTTPS to plaintext ws:// or allowing non-loopback plaintext ws://.
func relayWebSocketURL(baseURL: String, room: String) -> URL? {
  guard let comps = URLComponents(string: baseURL),
    let scheme = comps.scheme?.lowercased(),
    let host = comps.host, !host.isEmpty,
    comps.user == nil, comps.password == nil, comps.query == nil, comps.fragment == nil,
    !comps.path.contains(".."), !comps.path.contains("\\")
  else { return nil }
  let wsScheme: String
  if scheme == "https" {
    wsScheme = "wss"
  } else if scheme == "http", isLoopbackHost(host) {
    wsScheme = "ws"
  } else {
    return nil
  }
  var wsComps = comps
  wsComps.scheme = wsScheme
  var basePath = comps.path
  while basePath.hasSuffix("/") { basePath.removeLast() }
  wsComps.path = basePath + "/v1/ws"
  wsComps.queryItems = [URLQueryItem(name: "room", value: room)]
  return wsComps.url
}

func isRelayConnectedState(_ state: String) -> Bool {
  state == "WSS 已连接" || state == "长轮询中" || state == "长轮询（兼容）"
}

private func isSystemTLSError(_ err: NSError) -> Bool {
  guard err.domain == NSURLErrorDomain else { return false }
  return err.code == NSURLErrorServerCertificateUntrusted
    || err.code == NSURLErrorServerCertificateHasBadDate
    || err.code == NSURLErrorServerCertificateHasUnknownRoot
    || err.code == NSURLErrorServerCertificateNotYetValid
    || err.code == NSURLErrorClientCertificateRejected
    || err.code == NSURLErrorSecureConnectionFailed
}

private final class BoundedTaskState {
  let maxBody: Int
  var buffer = Data()
  var response: HTTPURLResponse?
  var overflowed = false
  var cont: CheckedContinuation<PinnedHTTPResponse, Error>?
  init(maxBody: Int) { self.maxBody = maxBody }
}

/// Shared URLSession delegate for BOTH pinned and unpinned relay sessions:
/// - Always refuses HTTP redirects to prevent SSRF or pin/scheme downgrade.
/// - When `pin` is provided, requires matching host, valid cert dates, and constant-time SHA-256 leaf match.
/// - When `pin` is empty, delegates server trust to standard OS TLS validation.
/// - Enforces strict streaming response-body limits for `boundedData(session:request:maxBody:)`.
final class RelaySessionDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, @unchecked Sendable {
  let host: String
  let pin: String
  private let lock = NSLock()
  private var activeTasks = [Int: BoundedTaskState]()

  init(host: String, pin: String) {
    self.host = host.lowercased()
    self.pin = pin.lowercased()
  }

  func boundedData(
    session: URLSession,
    request: URLRequest,
    maxBody: Int,
    uploadBody: Data? = nil
  ) async throws -> PinnedHTTPResponse {
    let task: URLSessionDataTask
    if let uploadBody {
      task = session.uploadTask(with: request, from: uploadBody)
    } else {
      task = session.dataTask(with: request)
    }
    let taskID = task.taskIdentifier
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let st = BoundedTaskState(maxBody: max(0, maxBody))
        st.cont = cont
        lock.lock()
        activeTasks[taskID] = st
        lock.unlock()
        task.resume()
      }
    } onCancel: {
      task.cancel()
    }
  }

  func urlSession(
    _ session: URLSession, dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
  ) {
    lock.lock()
    guard let st = activeTasks[dataTask.taskIdentifier] else {
      lock.unlock()
      completionHandler(.allow)
      return
    }
    if response.expectedContentLength > Int64(st.maxBody) {
      st.overflowed = true
      lock.unlock()
      completionHandler(.cancel)
      return
    }
    st.response = response as? HTTPURLResponse
    lock.unlock()
    completionHandler(.allow)
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    lock.lock()
    guard let st = activeTasks[dataTask.taskIdentifier] else {
      lock.unlock()
      return
    }
    if data.count > st.maxBody - st.buffer.count {
      st.overflowed = true
      lock.unlock()
      dataTask.cancel()
      return
    }
    st.buffer.append(data)
    lock.unlock()
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    lock.lock()
    let st = activeTasks.removeValue(forKey: task.taskIdentifier)
    lock.unlock()
    guard let st, let cont = st.cont else { return }
    st.cont = nil
    if st.overflowed {
      cont.resume(throwing: PinnedHTTPError.responseTooLarge)
      return
    }
    if let error {
      cont.resume(throwing: error)
      return
    }
    guard let http = st.response ?? (task.response as? HTTPURLResponse) else {
      cont.resume(throwing: PinnedHTTPError.malformedResponse)
      return
    }
    var headers = [String: String]()
    for (k, v) in http.allHeaderFields {
      if let ks = k as? String, let vs = v as? String {
        headers[ks.lowercased()] = vs
      }
    }
    cont.resume(returning: PinnedHTTPResponse(statusCode: http.statusCode, headers: headers, body: st.buffer))
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    log("拒绝中继重定向 status=\(response.statusCode)")
    completionHandler(nil)
  }

  func urlSession(
    _ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
      completionHandler(.performDefaultHandling, nil)
      return
    }
    guard !pin.isEmpty else {
      completionHandler(.performDefaultHandling, nil)
      return
    }
    guard let trust = challenge.protectionSpace.serverTrust,
      challenge.protectionSpace.host.lowercased() == host,
      let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
      let leaf = chain.first,
      isCertificateValidNow(leaf)
    else {
      completionHandler(.cancelAuthenticationChallenge, nil)
      return
    }
    let der = SecCertificateCopyData(leaf) as Data
    let digest = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    if timingSafeEqual(digest, pin) {
      completionHandler(.useCredential, URLCredential(trust: trust))
    } else {
      completionHandler(.cancelAuthenticationChallenge, nil)
    }
  }
}

struct PinnedHTTPResponse {
  let statusCode: Int
  let headers: [String: String]
  let body: Data
}

enum PinnedHTTPError: Error {
  case invalidURL
  case tlsFailed
  case malformedResponse
  case responseTooLarge
  case timeout
  case transport(String)
}

enum RelayWSError: Error, Equatable {
  case invalidURL
  case tlsFailed
  case authFailed(Int)
  case redirectRefused(Int)
  case unsupported(Int)
  case rateLimitedOrBusy(Int)
  case protocolError(String)
  case closed(Int)
  case pingTimeout
  case transport(String)

  static func fromHandshakeHTTPStatus(_ code: Int) -> RelayWSError {
    switch code {
    case 401, 403:
      return .authFailed(code)
    case 300...399:
      return .redirectRefused(code)
    case 404, 405, 501, 426:
      return .unsupported(code)
    case 429, 503:
      return .rateLimitedOrBusy(code)
    default:
      return .transport("HTTP \(code)")
    }
  }
}

/// TLS-pinned HTTP/1.1 client built directly on Network.framework (NWConnection).
/// Used when a relay specifies a 64-hex SHA-256 leaf certificate pin (e.g. self-signed public-IP
/// VPS relays). Avoids CFNetwork ATS rejecting long-lived self-signed IP certificates while
/// keeping Info.plist ATS-strict (no NSAllowsArbitraryLoads) and refusing all redirects.
private final class SendableFlag: @unchecked Sendable {
  private let lock = NSLock()
  private var value = false
  func set() {
    lock.lock()
    value = true
    lock.unlock()
  }
  func get() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    return value
  }
}

private final class SendableBox<T>: @unchecked Sendable {
  private let lock = NSLock()
  private var value: T
  init(_ value: T) { self.value = value }
  func get() -> T {
    lock.lock()
    defer { lock.unlock() }
    return value
  }
  func set(_ next: T) {
    lock.lock()
    value = next
    lock.unlock()
  }
  func withLock<R>(_ body: (inout T) -> R) -> R {
    lock.lock()
    defer { lock.unlock() }
    return body(&value)
  }
}

final class PinnedHTTPClient: @unchecked Sendable {
  private let host: String
  private let port: UInt16
  private let basePath: String
  private let pin: String
  private let queue = DispatchQueue(label: "dev.snaprelay.pinned-relay", qos: .userInitiated)

  init?(baseURL: String, pin: String) {
    guard let comps = URLComponents(string: baseURL),
      comps.scheme?.lowercased() == "https",
      let host = comps.host, !host.isEmpty
    else { return nil }
    self.host = host
    self.port = UInt16(comps.port ?? 443)
    var path = comps.path
    while path.hasSuffix("/") { path.removeLast() }
    self.basePath = path
    self.pin = pin.lowercased()
  }

  static func parseChunked(_ raw: Data, maxBody: Int) -> Data? {
    var out = Data()
    var idx = raw.startIndex
    let crlf = Data([0x0d, 0x0a])
    while true {
      guard let lineEnd = raw.range(of: crlf, in: idx..<raw.endIndex) else { return nil }
      let lineStr = String(decoding: raw[idx..<lineEnd.lowerBound], as: UTF8.self)
      let sizeHex = lineStr.split(separator: ";", maxSplits: 1).first?
        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      guard !sizeHex.isEmpty, sizeHex.count <= 16,
        let chunkSize = Int(sizeHex, radix: 16), chunkSize >= 0
      else {
        return nil
      }
      idx = lineEnd.upperBound
      if chunkSize == 0 { return out }
      guard out.count <= maxBody, chunkSize <= maxBody - out.count else { return nil }
      guard raw.distance(from: idx, to: raw.endIndex) >= chunkSize + 2 else { return nil }
      out.append(raw[idx..<(idx + chunkSize)])
      idx += chunkSize
      guard raw[idx] == 0x0d && raw[idx + 1] == 0x0a else { return nil }
      idx += 2
    }
  }

  private static func tryParseResponse(
    _ buffer: Data, eof: Bool, maxBody: Int
  ) -> Result<PinnedHTTPResponse?, PinnedHTTPError> {
    let sep = Data([0x0d, 0x0a, 0x0d, 0x0a])
    guard let headerEnd = buffer.range(of: sep) else {
      if buffer.count > 65536 { return .failure(.responseTooLarge) }
      return eof ? .failure(.malformedResponse) : .success(nil)
    }
    let headerData = buffer[buffer.startIndex..<headerEnd.lowerBound]
    guard headerData.count <= 65536 else { return .failure(.responseTooLarge) }
    let headerStr = String(decoding: headerData, as: UTF8.self)
    let lines = headerStr.components(separatedBy: "\r\n")
    guard let statusLine = lines.first else { return .failure(.malformedResponse) }
    let parts = statusLine.split(separator: " ", maxSplits: 2)
    guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."),
      let statusCode = Int(parts[1]), (100...599).contains(statusCode)
    else { return .failure(.malformedResponse) }

    var headers = [String: String]()
    for line in lines.dropFirst() {
      guard let colon = line.firstIndex(of: ":") else { continue }
      let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
      let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
      headers[k] = v
    }

    let bodySlice = Data(buffer[headerEnd.upperBound...])
    if statusCode == 204 || statusCode == 304 || (100...199).contains(statusCode) {
      return .success(PinnedHTTPResponse(statusCode: statusCode, headers: headers, body: Data()))
    }
    if let te = headers["transfer-encoding"]?.lowercased(), te.contains("chunked") {
      if let decoded = parseChunked(bodySlice, maxBody: maxBody) {
        return .success(PinnedHTTPResponse(statusCode: statusCode, headers: headers, body: decoded))
      }
      if bodySlice.count > maxBody + 65536 { return .failure(.responseTooLarge) }
      return eof ? .failure(.malformedResponse) : .success(nil)
    }
    if let clStr = headers["content-length"], let cl = Int(clStr) {
      guard cl >= 0, cl <= maxBody else { return .failure(.responseTooLarge) }
      if bodySlice.count >= cl {
        return .success(
          PinnedHTTPResponse(statusCode: statusCode, headers: headers, body: bodySlice.prefix(cl)))
      }
      return eof ? .failure(.malformedResponse) : .success(nil)
    }
    if bodySlice.count > maxBody { return .failure(.responseTooLarge) }
    if eof {
      return .success(PinnedHTTPResponse(statusCode: statusCode, headers: headers, body: bodySlice))
    }
    return .success(nil)
  }

  func request(
    method: String,
    pathAndQuery: String,
    auth: String,
    body: Data = Data(),
    timeoutSeconds: TimeInterval,
    connectionHeader: String = "close",
    extraHeaders: [(String, String)] = []
  ) async throws -> PinnedHTTPResponse {
    let targetPath = basePath + pathAndQuery
    let hostHeader = port == 443 ? host : "\(host):\(port)"
    var reqLines = [
      "\(method) \(targetPath) HTTP/1.1",
      "Host: \(hostHeader)",
      "Connection: \(connectionHeader)",
      "User-Agent: SnapRelay/0.7.1",
    ]
    if !auth.isEmpty {
      reqLines.append("X-Relay-Auth: \(auth)")
    }
    for (k, v) in extraHeaders {
      reqLines.append("\(k): \(v)")
    }
    if method == "POST" {
      reqLines.append("Content-Type: application/octet-stream")
      reqLines.append("Content-Length: \(body.count)")
    }
    var wire = Data((reqLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
    if !body.isEmpty { wire.append(body) }
    let wireData = wire

    let pinExpected = self.pin
    let tlsOptions = NWProtocolTLS.Options()
    sec_protocol_options_set_min_tls_protocol_version(tlsOptions.securityProtocolOptions, .TLSv12)
    let tlsPinRejected = SendableFlag()
    sec_protocol_options_set_verify_block(
      tlsOptions.securityProtocolOptions,
      { _, secTrust, verifyComplete in
        let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
          let leaf = chain.first,
          isCertificateValidNow(leaf)
        else {
          tlsPinRejected.set()
          verifyComplete(false)
          return
        }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        let ok = timingSafeEqual(digest, pinExpected)
        if !ok {
          tlsPinRejected.set()
        }
        verifyComplete(ok)
      },
      queue
    )

    let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
    guard let nwPort = NWEndpoint.Port(rawValue: port) else {
      throw PinnedHTTPError.invalidURL
    }
    let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
    let maxBody = maxBytes + 65536
    let state = SendableBox<(finished: Bool, timeoutWork: DispatchWorkItem?, recvBuf: Data)>(
      (false, nil, Data())
    )

    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let finishOnce: @Sendable (Result<PinnedHTTPResponse, Error>) -> Void = { result in
          let shouldResume: (Bool, DispatchWorkItem?) = state.withLock { st in
            if st.finished { return (false, nil) }
            st.finished = true
            let w = st.timeoutWork
            st.timeoutWork = nil
            return (true, w)
          }
          guard shouldResume.0 else { return }
          shouldResume.1?.cancel()
          conn.stateUpdateHandler = nil
          conn.cancel()
          cont.resume(with: result)
        }

        let tw = DispatchWorkItem {
          finishOnce(.failure(PinnedHTTPError.timeout))
        }
        state.withLock { $0.timeoutWork = tw }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: tw)

        @Sendable func readMore() {
          conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, err in
            let currentBuf: Data = state.withLock { st in
              if let data, !data.isEmpty { st.recvBuf.append(data) }
              return st.recvBuf
            }
            if currentBuf.count > maxBody + 131072 {
              finishOnce(.failure(PinnedHTTPError.responseTooLarge))
              return
            }
            let eof = isComplete || err != nil
            switch Self.tryParseResponse(currentBuf, eof: eof, maxBody: maxBody) {
            case .success(let resp?):
              finishOnce(.success(resp))
            case .success(nil):
              if let err {
                finishOnce(.failure(tlsPinRejected.get() ? PinnedHTTPError.tlsFailed : PinnedHTTPError.transport("\(err)")))
              } else {
                readMore()
              }
            case .failure(let parseErr):
              if err != nil && tlsPinRejected.get() {
                finishOnce(.failure(PinnedHTTPError.tlsFailed))
                return
              }
              finishOnce(.failure(parseErr))
            }
          }
        }

        conn.stateUpdateHandler = { connState in
          switch connState {
          case .ready:
            conn.send(content: wireData, completion: .contentProcessed { sendErr in
              if let sendErr {
                finishOnce(.failure(PinnedHTTPError.transport("\(sendErr)")))
              } else {
                readMore()
              }
            })
          case .failed(let err):
            if tlsPinRejected.get() {
              finishOnce(.failure(PinnedHTTPError.tlsFailed))
            } else {
              finishOnce(.failure(PinnedHTTPError.transport("\(err)")))
            }
          case .waiting(let err):
            if tlsPinRejected.get() {
              finishOnce(.failure(PinnedHTTPError.tlsFailed))
            } else if case .tls = err {
              finishOnce(.failure(PinnedHTTPError.tlsFailed))
            }
          case .cancelled:
            finishOnce(.failure(CancellationError()))
          default:
            break
          }
        }
        conn.start(queue: queue)
      }
    } onCancel: {
      let tw: DispatchWorkItem? = state.withLock { st in
        let w = st.timeoutWork
        st.timeoutWork = nil
        return w
      }
      tw?.cancel()
      conn.cancel()
    }
  }
}

/// Abstract bidirectional binary WebSocket handle implemented by:
/// - `SystemWSHandle` (URLSessionWebSocketTask + OS TLS validation + redirect refusal) when unpinned.
/// - `PinnedWSHandle` (Network.framework NWProtocolTLS + NWProtocolWebSocket) when SHA-256 leaf-pinned.
protocol RelayWSHandle: AnyObject, Sendable {
  func receiveBinary() async throws -> Data
  func sendBinary(_ data: Data, timeoutSeconds: TimeInterval) async throws
  func ping(timeoutSeconds: TimeInterval) async throws
  func close(goingAway: Bool)
}

private final class SystemWSDelegate: NSObject, URLSessionWebSocketDelegate, URLSessionTaskDelegate, @unchecked Sendable {
  let state = SendableBox<(
    opened: Bool,
    connectCont: CheckedContinuation<Void, Error>?,
    connectTimer: DispatchWorkItem?
  )>((false, nil, nil))

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    log("拒绝中继 WebSocket 重定向 status=\(response.statusCode)")
    completionHandler(nil)
  }

  func urlSession(
    _ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    // Unpinned WSS strictly uses OS system TLS trust verification.
    completionHandler(.performDefaultHandling, nil)
  }

  func urlSession(
    _ session: URLSession, webSocketTask: URLSessionWebSocketTask,
    didOpenWithProtocol proto: String?
  ) {
    let (cont, timer) = state.withLock { st -> (CheckedContinuation<Void, Error>?, DispatchWorkItem?) in
      st.opened = true
      let c = st.connectCont
      let t = st.connectTimer
      st.connectCont = nil
      st.connectTimer = nil
      return (c, t)
    }
    timer?.cancel()
    cont?.resume(returning: ())
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    let (cont, timer) = state.withLock { st -> (CheckedContinuation<Void, Error>?, DispatchWorkItem?) in
      let c = st.connectCont
      let t = st.connectTimer
      st.connectCont = nil
      st.connectTimer = nil
      return (c, t)
    }
    timer?.cancel()
    guard let cont else { return }
    if let http = task.response as? HTTPURLResponse {
      cont.resume(throwing: RelayWSError.fromHandshakeHTTPStatus(http.statusCode))
      return
    }
    if let ns = error as NSError? {
      if isSystemTLSError(ns) {
        cont.resume(throwing: RelayWSError.tlsFailed)
      } else if ns.domain == NSURLErrorDomain && ns.code == NSURLErrorCancelled {
        cont.resume(throwing: CancellationError())
      } else {
        cont.resume(throwing: RelayWSError.transport("NSURLError \(ns.code)"))
      }
      return
    }
    cont.resume(throwing: RelayWSError.closed(1000))
  }
}

private final class SystemWSHandle: RelayWSHandle, @unchecked Sendable {
  private let session: URLSession
  private let task: URLSessionWebSocketTask
  private let queue = DispatchQueue(label: "dev.snaprelay.sys-ws", qos: .userInitiated)
  private let closedFlag = SendableFlag()

  private init(session: URLSession, task: URLSessionWebSocketTask) {
    self.session = session
    self.task = task
  }

  static func connect(
    wsURL: URL, auth: String, connectTimeout: TimeInterval
  ) async throws -> SystemWSHandle {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.urlCache = nil
    cfg.timeoutIntervalForRequest = max(15, connectTimeout)
    let delegate = SystemWSDelegate()
    let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    var req = URLRequest(url: wsURL, timeoutInterval: connectTimeout)
    req.setValue("SnapRelay/0.7.1", forHTTPHeaderField: "User-Agent")
    if !auth.isEmpty {
      req.setValue(auth, forHTTPHeaderField: "X-Relay-Auth")
    }
    let wsTask = session.webSocketTask(with: req)
    wsTask.maximumMessageSize = maxBytes + 65536
    let timeoutQueue = DispatchQueue(label: "dev.snaprelay.sys-ws-connect", qos: .userInitiated)

    do {
      try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
          let tw = DispatchWorkItem {
            let pending = delegate.state.withLock { st -> CheckedContinuation<Void, Error>? in
              let c = st.connectCont
              st.connectCont = nil
              st.connectTimer = nil
              return c
            }
            if let pending {
              wsTask.cancel(with: .goingAway, reason: nil)
              session.invalidateAndCancel()
              pending.resume(throwing: RelayWSError.transport("connect timeout"))
            }
          }
          delegate.state.withLock { st in
            st.connectCont = cont
            st.connectTimer = tw
          }
          timeoutQueue.asyncAfter(deadline: .now() + connectTimeout, execute: tw)
          wsTask.resume()
        }
      } onCancel: {
        let (pending, tw) = delegate.state.withLock { st -> (CheckedContinuation<Void, Error>?, DispatchWorkItem?) in
          let c = st.connectCont
          let t = st.connectTimer
          st.connectCont = nil
          st.connectTimer = nil
          return (c, t)
        }
        tw?.cancel()
        wsTask.cancel(with: .goingAway, reason: nil)
        session.invalidateAndCancel()
        pending?.resume(throwing: CancellationError())
      }
    } catch {
      wsTask.cancel(with: .goingAway, reason: nil)
      session.invalidateAndCancel()
      throw error
    }
    return SystemWSHandle(session: session, task: wsTask)
  }

  func receiveBinary() async throws -> Data {
    do {
      let msg = try await task.receive()
      switch msg {
      case .data(let data):
        return data
      case .string:
        throw RelayWSError.protocolError("unexpected text frame")
      @unknown default:
        throw RelayWSError.protocolError("unknown frame type")
      }
    } catch let err as RelayWSError {
      throw err
    } catch let err as NSError {
      if Task.isCancelled {
        throw CancellationError()
      }
      if closedFlag.get() || err.code == NSURLErrorCancelled {
        throw RelayWSError.closed(1001)
      }
      if isSystemTLSError(err) {
        throw RelayWSError.tlsFailed
      }
      let code = task.closeCode.rawValue
      if code != 0 {
        throw RelayWSError.closed(code)
      }
      throw RelayWSError.transport("recv \(err.code)")
    }
  }

  func sendBinary(_ data: Data, timeoutSeconds: TimeInterval) async throws {
    let state = SendableBox<(done: Bool, timer: DispatchWorkItem?)>((false, nil))
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
      let finishOnce: @Sendable (Result<Void, Error>) -> Void = { result in
        let res: (Bool, DispatchWorkItem?) = state.withLock { st in
          if st.done { return (false, nil) }
          st.done = true
          let t = st.timer
          st.timer = nil
          return (true, t)
        }
        guard res.0 else { return }
        res.1?.cancel()
        cont.resume(with: result)
      }
      let tw = DispatchWorkItem { [weak self] in
        self?.close(goingAway: true)
        finishOnce(.failure(RelayWSError.transport("ws send timeout")))
      }
      state.withLock { $0.timer = tw }
      queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: tw)
      task.send(.data(data)) { err in
        if let err {
          finishOnce(.failure(RelayWSError.transport("\(err)")))
        } else {
          finishOnce(.success(()))
        }
      }
    }
  }

  func ping(timeoutSeconds: TimeInterval) async throws {
    let state = SendableBox<(done: Bool, timer: DispatchWorkItem?, cont: CheckedContinuation<Void, Error>?)>((false, nil, nil))
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
        let finishOnce: @Sendable (Result<Void, Error>) -> Void = { result in
          let res: (CheckedContinuation<Void, Error>?, DispatchWorkItem?) = state.withLock { st in
            if st.done { return (nil, nil) }
            st.done = true
            let c = st.cont
            let t = st.timer
            st.cont = nil
            st.timer = nil
            return (c, t)
          }
          guard let c = res.0 else { return }
          res.1?.cancel()
          c.resume(with: result)
        }
        let tw = DispatchWorkItem {
          finishOnce(.failure(RelayWSError.pingTimeout))
        }
        let cancelledEarly: Bool = state.withLock { st in
          if st.done { return true }
          st.cont = cont
          st.timer = tw
          return false
        }
        if cancelledEarly {
          cont.resume(throwing: CancellationError())
          return
        }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: tw)
        task.sendPing { err in
          if let err {
            finishOnce(.failure(RelayWSError.transport("ping \(err)")))
          } else {
            finishOnce(.success(()))
          }
        }
      }
    } onCancel: {
      let res: (CheckedContinuation<Void, Error>?, DispatchWorkItem?) = state.withLock { st in
        if st.done { return (nil, nil) }
        st.done = true
        let c = st.cont
        let t = st.timer
        st.cont = nil
        st.timer = nil
        return (c, t)
      }
      res.1?.cancel()
      res.0?.resume(throwing: CancellationError())
    }
  }

  func close(goingAway: Bool) {
    closedFlag.set()
    task.cancel(with: goingAway ? .goingAway : .normalClosure, reason: nil)
    session.invalidateAndCancel()
  }
}

private final class PinnedWSHandle: RelayWSHandle, @unchecked Sendable {
  private let conn: NWConnection
  private let queue: DispatchQueue
  private let tlsPinRejected: SendableFlag
  private let closedFlag = SendableFlag()

  private init(conn: NWConnection, queue: DispatchQueue, tlsPinRejected: SendableFlag) {
    self.conn = conn
    self.queue = queue
    self.tlsPinRejected = tlsPinRejected
  }

  private static func randomWebSocketKey() -> String {
    var bytes = [UInt8](repeating: 0, count: 16)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    return Data(bytes).base64EncodedString()
  }

  private static func diagnoseRejectedHandshake(
    pinnedClient: PinnedHTTPClient, room: String, auth: String
  ) async -> RelayWSError {
    do {
      let resp = try await pinnedClient.request(
        method: "GET",
        pathAndQuery: "/v1/ws?room=\(room)",
        auth: auth,
        timeoutSeconds: 8,
        connectionHeader: "Upgrade",
        extraHeaders: [
          ("Upgrade", "websocket"),
          ("Sec-WebSocket-Version", "13"),
          ("Sec-WebSocket-Key", randomWebSocketKey()),
        ]
      )
      if resp.statusCode == 101 {
        return .transport("transient websocket handshake")
      }
      return RelayWSError.fromHandshakeHTTPStatus(resp.statusCode)
    } catch PinnedHTTPError.tlsFailed {
      return .tlsFailed
    } catch is CancellationError {
      return .closed(1001)
    } catch {
      return .transport("\(error)")
    }
  }

  static func connect(
    wsURL: URL,
    room: String,
    auth: String,
    pin: String,
    pinnedClient: PinnedHTTPClient,
    connectTimeout: TimeInterval
  ) async throws -> PinnedWSHandle {
    let queue = DispatchQueue(label: "dev.snaprelay.pinned-ws", qos: .userInitiated)
    let tlsPinRejected = SendableFlag()
    let pinExpected = pin.lowercased()

    let tlsOptions = NWProtocolTLS.Options()
    sec_protocol_options_set_min_tls_protocol_version(tlsOptions.securityProtocolOptions, .TLSv12)
    sec_protocol_options_set_verify_block(
      tlsOptions.securityProtocolOptions,
      { _, secTrust, verifyComplete in
        let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
          let leaf = chain.first,
          isCertificateValidNow(leaf)
        else {
          tlsPinRejected.set()
          verifyComplete(false)
          return
        }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        let ok = timingSafeEqual(digest, pinExpected)
        if !ok {
          tlsPinRejected.set()
        }
        verifyComplete(ok)
      },
      queue
    )

    let wsOptions = NWProtocolWebSocket.Options()
    wsOptions.autoReplyPing = true
    wsOptions.maximumMessageSize = maxBytes + 65536
    var headers: [(String, String)] = [("User-Agent", "SnapRelay/0.7.1")]
    if !auth.isEmpty {
      headers.append(("X-Relay-Auth", auth))
    }
    wsOptions.setAdditionalHeaders(headers)

    let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
    params.defaultProtocolStack.applicationProtocols.insert(wsOptions, at: 0)
    let conn = NWConnection(to: .url(wsURL), using: params)

    enum ConnectOutcome {
      case ready
      case needsHTTPDiagnosis(String)
      case failure(Error)
    }

    let connectState = SendableBox<(done: Bool, timer: DispatchWorkItem?)>((false, nil))
    let outcome: ConnectOutcome = await withTaskCancellationHandler {
      await withCheckedContinuation { (cont: CheckedContinuation<ConnectOutcome, Never>) in
        let finishOnce: @Sendable (ConnectOutcome) -> Void = { out in
          let res: (Bool, DispatchWorkItem?) = connectState.withLock { st in
            if st.done { return (false, nil) }
            st.done = true
            let t = st.timer
            st.timer = nil
            return (true, t)
          }
          guard res.0 else { return }
          res.1?.cancel()
          conn.stateUpdateHandler = nil
          if case .ready = out {
            // Keep connection alive.
          } else {
            conn.cancel()
          }
          cont.resume(returning: out)
        }

        let tw = DispatchWorkItem {
          finishOnce(.failure(RelayWSError.transport("connect timeout")))
        }
        connectState.withLock { $0.timer = tw }
        queue.asyncAfter(deadline: .now() + connectTimeout, execute: tw)

        conn.stateUpdateHandler = { state in
          switch state {
          case .ready:
            finishOnce(.ready)
          case .failed(let err):
            if tlsPinRejected.get() {
              finishOnce(.failure(RelayWSError.tlsFailed))
            } else if case .tls = err {
              finishOnce(.failure(RelayWSError.tlsFailed))
            } else {
              finishOnce(.needsHTTPDiagnosis("\(err)"))
            }
          case .waiting(let err):
            if tlsPinRejected.get() {
              finishOnce(.failure(RelayWSError.tlsFailed))
            } else if case .tls = err {
              finishOnce(.failure(RelayWSError.tlsFailed))
            } else if case .posix(let code) = err {
              if code == .ECONNABORTED || code == .EPROTO || code == .EINVAL {
                // NWProtocolWebSocket collapses non-101 HTTP rejections to POSIX 53 (ECONNABORTED).
                finishOnce(.needsHTTPDiagnosis("posix \(code.rawValue)"))
              } else if code == .ECONNREFUSED || code == .ENETUNREACH || code == .EHOSTUNREACH || code == .ETIMEDOUT {
                finishOnce(.failure(RelayWSError.transport("posix \(code.rawValue)")))
              }
            }
          case .cancelled:
            finishOnce(.failure(CancellationError()))
          default:
            break
          }
        }
        conn.start(queue: queue)
      }
    } onCancel: {
      let tw: DispatchWorkItem? = connectState.withLock { st in
        let t = st.timer
        st.timer = nil
        return t
      }
      tw?.cancel()
      conn.cancel()
    }

    switch outcome {
    case .ready:
      return PinnedWSHandle(conn: conn, queue: queue, tlsPinRejected: tlsPinRejected)
    case .failure(let err):
      throw err
    case .needsHTTPDiagnosis:
      if Task.isCancelled { throw CancellationError() }
      throw await diagnoseRejectedHandshake(pinnedClient: pinnedClient, room: room, auth: auth)
    }
  }

  func receiveBinary() async throws -> Data {
    while true {
      let data: Data? = try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
          conn.receiveMessage { [weak self] content, context, _, error in
            guard let self else {
              cont.resume(throwing: CancellationError())
              return
            }
            if let wsMeta = context?.protocolMetadata(definition: NWProtocolWebSocket.definition)
              as? NWProtocolWebSocket.Metadata
            {
              switch wsMeta.opcode {
              case .binary:
                if let content, !content.isEmpty {
                  cont.resume(returning: content)
                } else {
                  cont.resume(throwing: RelayWSError.protocolError("empty binary frame"))
                }
                return
              case .ping, .pong:
                cont.resume(returning: nil)
                return
              case .close:
                let code: Int
                switch wsMeta.closeCode {
                case .protocolCode(let d): code = Int(d.rawValue)
                case .applicationCode(let v): code = Int(v)
                case .privateCode(let v): code = Int(v)
                @unknown default: code = 1000
                }
                cont.resume(throwing: RelayWSError.closed(code))
                return
              case .text:
                cont.resume(throwing: RelayWSError.protocolError("unexpected text frame"))
                return
              default:
                break
              }
            }
            if let error {
              if self.closedFlag.get() {
                cont.resume(throwing: RelayWSError.closed(1001))
              } else if self.tlsPinRejected.get() {
                cont.resume(throwing: RelayWSError.tlsFailed)
              } else {
                cont.resume(throwing: RelayWSError.transport("\(error)"))
              }
              return
            }
            if self.closedFlag.get() {
              cont.resume(throwing: RelayWSError.closed(1001))
            } else {
              cont.resume(throwing: RelayWSError.closed(1006))
            }
          }
        }
      } onCancel: { [weak self] in
        self?.close(goingAway: true)
      }
      if let data { return data }
    }
  }

  func sendBinary(_ data: Data, timeoutSeconds: TimeInterval) async throws {
    let state = SendableBox<(done: Bool, timer: DispatchWorkItem?)>((false, nil))
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
      let finishOnce: @Sendable (Result<Void, Error>) -> Void = { result in
        let res: (Bool, DispatchWorkItem?) = state.withLock { st in
          if st.done { return (false, nil) }
          st.done = true
          let t = st.timer
          st.timer = nil
          return (true, t)
        }
        guard res.0 else { return }
        res.1?.cancel()
        cont.resume(with: result)
      }
      let tw = DispatchWorkItem { [weak self] in
        self?.close(goingAway: true)
        finishOnce(.failure(RelayWSError.transport("ws send timeout")))
      }
      state.withLock { $0.timer = tw }
      queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: tw)

      let meta = NWProtocolWebSocket.Metadata(opcode: .binary)
      let ctx = NWConnection.ContentContext(identifier: "srw1-ack", metadata: [meta])
      conn.send(content: data, contentContext: ctx, isComplete: true, completion: .contentProcessed { err in
        if let err {
          finishOnce(.failure(RelayWSError.transport("\(err)")))
        } else {
          finishOnce(.success(()))
        }
      })
    }
  }

  func ping(timeoutSeconds: TimeInterval) async throws {
    let state = SendableBox<(done: Bool, timer: DispatchWorkItem?, cont: CheckedContinuation<Void, Error>?)>((false, nil, nil))
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
        let finishOnce: @Sendable (Result<Void, Error>) -> Void = { result in
          let res: (CheckedContinuation<Void, Error>?, DispatchWorkItem?) = state.withLock { st in
            if st.done { return (nil, nil) }
            st.done = true
            let c = st.cont
            let t = st.timer
            st.cont = nil
            st.timer = nil
            return (c, t)
          }
          guard let c = res.0 else { return }
          res.1?.cancel()
          c.resume(with: result)
        }
        let tw = DispatchWorkItem {
          finishOnce(.failure(RelayWSError.pingTimeout))
        }
        let cancelledEarly: Bool = state.withLock { st in
          if st.done { return true }
          st.cont = cont
          st.timer = tw
          return false
        }
        if cancelledEarly {
          cont.resume(throwing: CancellationError())
          return
        }
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: tw)

        let meta = NWProtocolWebSocket.Metadata(opcode: .ping)
        meta.setPongHandler(queue) { err in
          if let err {
            finishOnce(.failure(RelayWSError.transport("pong \(err)")))
          } else {
            finishOnce(.success(()))
          }
        }
        let ctx = NWConnection.ContentContext(identifier: "ping", metadata: [meta])
        conn.send(content: nil, contentContext: ctx, isComplete: true, completion: .contentProcessed { err in
          if let err {
            finishOnce(.failure(RelayWSError.transport("ping send \(err)")))
          }
        })
      }
    } onCancel: {
      let res: (CheckedContinuation<Void, Error>?, DispatchWorkItem?) = state.withLock { st in
        if st.done { return (nil, nil) }
        st.done = true
        let c = st.cont
        let t = st.timer
        st.cont = nil
        st.timer = nil
        return (c, t)
      }
      res.1?.cancel()
      res.0?.resume(throwing: CancellationError())
    }
  }

  func close(goingAway: Bool) {
    guard !closedFlag.get() else { return }
    closedFlag.set()
    let meta = NWProtocolWebSocket.Metadata(opcode: .close)
    meta.closeCode = goingAway ? .protocolCode(.goingAway) : .protocolCode(.normalClosure)
    let ctx = NWConnection.ContentContext(identifier: "close", metadata: [meta])
    conn.send(content: nil, contentContext: ctx, isComplete: true, completion: .contentProcessed { [conn] _ in
      conn.cancel()
    })
    queue.asyncAfter(deadline: .now() + 0.15) { [conn] in
      conn.cancel()
    }
  }
}

private final class InterruptibleSleeper: @unchecked Sendable {
  private let queue = DispatchQueue(label: "dev.snaprelay.relay-sleep", qos: .utility)
  private let state = SendableBox<(
    cont: CheckedContinuation<Bool, Never>?,
    timer: DispatchWorkItem?,
    pendingWake: Bool
  )>((nil, nil, false))

  /// Sleeps up to `seconds`. Returns `true` if woken early by `wake()` or cancellation.
  func sleep(seconds: TimeInterval) async -> Bool {
    guard seconds > 0 else { return false }
    return await withTaskCancellationHandler {
      await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
        let shouldWakeImmediately: Bool = state.withLock { st in
          if st.pendingWake {
            st.pendingWake = false
            return true
          }
          let tw = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let pending = self.state.withLock { s -> CheckedContinuation<Bool, Never>? in
              let c = s.cont
              s.cont = nil
              s.timer = nil
              return c
            }
            pending?.resume(returning: false)
          }
          st.cont = cont
          st.timer = tw
          queue.asyncAfter(deadline: .now() + seconds, execute: tw)
          return false
        }
        if shouldWakeImmediately {
          cont.resume(returning: true)
        }
      }
    } onCancel: {
      self.wake()
    }
  }

  func wake() {
    let (cont, timer) = state.withLock { st -> (CheckedContinuation<Bool, Never>?, DispatchWorkItem?) in
      if let c = st.cont {
        let t = st.timer
        st.cont = nil
        st.timer = nil
        return (c, t)
      }
      st.pendingWake = true
      return (nil, nil)
    }
    timer?.cancel()
    cont?.resume(returning: true)
  }

  func clearPendingWake() {
    state.withLock { $0.pendingWake = false }
  }
}

struct RelayWorkerOptions: Sendable {
  var pingIntervalSeconds: TimeInterval = 30
  var pongTimeoutSeconds: TimeInterval = 10
  var networkProbeTimeoutSeconds: TimeInterval = 3
  var connectTimeoutSeconds: TimeInterval = 15
  var ackTimeoutSeconds: TimeInterval = 10
  var baseBackoffSeconds: TimeInterval = 0.5
  var maxBackoffSeconds: TimeInterval = 15
  var authBackoffSeconds: TimeInterval = 15
  var fallbackReprobeSeconds: TimeInterval = 300
  var stableResetSeconds: TimeInterval = 5
  var maxInFlightFrames: Int = 8
  var forceLongPoll: Bool = false
}

final class RelayWorker: @unchecked Sendable {
  let config: RelayConfig
  let options: RelayWorkerOptions
  private let session: URLSession
  private let sessionDelegate: RelaySessionDelegate
  private let pinnedClient: PinnedHTTPClient?
  private let onState: @Sendable (String) -> Void
  private let isPaused: @Sendable () -> Bool
  private let sleeper = InterruptibleSleeper()
  private let maxBusyAcks = 4
  private let runtime = SendableBox<(
    task: Task<Void, Never>?,
    stopped: Bool,
    activeWS: RelayWSHandle?,
    inFlight: Int,
    busyAckInFlight: Int,
    resetBackoff: Bool
  )>((nil, false, nil, 0, 0, false))

  init(
    config: RelayConfig,
    options: RelayWorkerOptions = RelayWorkerOptions(),
    isPaused: @escaping @Sendable () -> Bool,
    onState: @escaping @Sendable (String) -> Void
  ) {
    self.config = config
    self.options = options
    self.isPaused = isPaused
    self.onState = onState
    let cfg = URLSessionConfiguration.ephemeral
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.urlCache = nil
    cfg.timeoutIntervalForRequest = 35
    cfg.timeoutIntervalForResource = 55
    cfg.httpMaximumConnectionsPerHost = 4
    let host = URLComponents(string: config.url)?.host ?? ""
    // Always attach RelaySessionDelegate so redirects are refused and responses stay bounded.
    let delegate = RelaySessionDelegate(host: host, pin: config.pin)
    self.sessionDelegate = delegate
    self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    self.pinnedClient = config.pin.isEmpty ? nil : PinnedHTTPClient(baseURL: config.url, pin: config.pin)
  }

  func start() {
    let shouldStart: Bool = runtime.withLock { st in
      guard st.task == nil, !st.stopped else { return false }
      st.task = Task { [weak self] in
        await self?.loop()
      }
      return true
    }
    _ = shouldStart
  }

  func stop() {
    let (task, ws) = runtime.withLock { st -> (Task<Void, Never>?, RelayWSHandle?) in
      st.stopped = true
      let t = st.task
      let w = st.activeWS
      st.task = nil
      st.activeWS = nil
      return (t, w)
    }
    ws?.close(goingAway: true)
    sleeper.wake()
    task?.cancel()
    session.invalidateAndCancel()
  }

  /// Invoked when macOS network reachability or active interface changes.
  /// - If backing off/disconnected and network is satisfied: wakes sleep immediately with reset backoff.
  /// - If a WSS connection is active: performs a fast ping probe; closes & reconnects immediately if dead.
  func notifyNetworkChanged(satisfied: Bool) {
    let (stopped, activeWS) = runtime.withLock { st -> (Bool, RelayWSHandle?) in
      if satisfied { st.resetBackoff = true }
      return (st.stopped, st.activeWS)
    }
    guard !stopped else { return }
    if satisfied {
      sleeper.wake()
    } else if activeWS == nil {
      setStatus("等待网络")
    }
    if let ws = activeWS {
      let timeout = options.networkProbeTimeoutSeconds
      let name = config.name
      Task {
        do {
          try await ws.ping(timeoutSeconds: timeout)
        } catch {
          log("中继 \(name) 网络切换探测超时，立即重连")
          ws.close(goingAway: true)
        }
      }
    }
  }

  private var isStopped: Bool {
    runtime.withLock { $0.stopped }
  }

  private func setStatus(_ status: String) {
    DispatchQueue.main.async { [weak self] in
      guard let self, !self.isStopped else { return }
      self.onState(status)
    }
  }

  private func jittered(_ base: TimeInterval) -> TimeInterval {
    guard base > 0 else { return 0 }
    return base * Double.random(in: 0.75...1.25)
  }

  private func auth(_ req: inout URLRequest) {
    req.setValue("SnapRelay/0.7.1", forHTTPHeaderField: "User-Agent")
    if !config.auth.isEmpty {
      req.setValue(config.auth, forHTTPHeaderField: "X-Relay-Auth")
    }
  }

  private func connectWS(room: String) async throws -> RelayWSHandle {
    guard let wsURL = relayWebSocketURL(baseURL: config.url, room: room) else {
      throw RelayWSError.invalidURL
    }
    if let pinnedClient {
      return try await PinnedWSHandle.connect(
        wsURL: wsURL,
        room: room,
        auth: config.auth,
        pin: config.pin,
        pinnedClient: pinnedClient,
        connectTimeout: options.connectTimeoutSeconds
      )
    }
    return try await SystemWSHandle.connect(
      wsURL: wsURL,
      auth: config.auth,
      connectTimeout: options.connectTimeoutSeconds
    )
  }

  private func fetchPull(room: String) async throws -> (Int, String, Data) {
    let pathAndQuery = "/v1/pull?room=\(room)&wait=20"
    if let pinnedClient {
      let resp = try await pinnedClient.request(
        method: "GET", pathAndQuery: pathAndQuery, auth: config.auth, timeoutSeconds: 32)
      return (resp.statusCode, resp.headers["x-relay-req"] ?? "", resp.body)
    }
    guard let url = URL(string: "\(config.url)\(pathAndQuery)") else {
      throw PinnedHTTPError.invalidURL
    }
    var req = URLRequest(url: url, timeoutInterval: 32)
    req.httpMethod = "GET"
    auth(&req)
    let resp = try await sessionDelegate.boundedData(
      session: session, request: req, maxBody: maxBytes + 65536)
    return (resp.statusCode, resp.headers["x-relay-req"] ?? "", resp.body)
  }

  private func runWSSession(room: String, onHealthy: @escaping @Sendable () -> Void) async throws -> Bool {
    setStatus("连接中")
    let ws = try await connectWS(room: room)
    if Task.isCancelled || isStopped {
      ws.close(goingAway: true)
      throw CancellationError()
    }
    runtime.withLock { $0.activeWS = ws }
    let connectedAt = ContinuousClock.now
    setStatus("WSS 已连接")
    log("中继 \(config.name) WSS 已建立")

    let pingInterval = options.pingIntervalSeconds
    let pongTimeout = options.pongTimeoutSeconds
    let relayName = config.name
    let pingFailed = SendableFlag()
    let heartbeat = Task {
      while !Task.isCancelled {
        let nanos = UInt64(max(0.02, pingInterval) * 1_000_000_000)
        try? await Task.sleep(nanoseconds: nanos)
        if Task.isCancelled { break }
        do {
          try await ws.ping(timeoutSeconds: pongTimeout)
          onHealthy()
        } catch {
          if !Task.isCancelled {
            pingFailed.set()
            log("中继 \(relayName) WSS 心跳超时 \(error)")
            ws.close(goingAway: true)
          }
          break
        }
      }
    }

    defer {
      heartbeat.cancel()
      runtime.withLock { st in
        if st.activeWS === ws { st.activeWS = nil }
      }
      ws.close(goingAway: true)
    }

    while !Task.isCancelled && !isStopped {
      if isPaused() || token.isEmpty {
        ws.close(goingAway: false)
        return true
      }
      let raw: Data
      do {
        raw = try await ws.receiveBinary()
      } catch {
        if Task.isCancelled || isStopped { throw CancellationError() }
        if pingFailed.get() { throw RelayWSError.pingTimeout }
        throw error
      }
      if Task.isCancelled || isStopped { break }
      guard let frame = RelayWSFrame.decodeIncoming(raw, maxPayload: maxBytes + 65536) else {
        throw RelayWSError.protocolError("invalid SRW1 frame")
      }
      let accepted: Bool = runtime.withLock { st in
        if st.inFlight >= options.maxInFlightFrames { return false }
        st.inFlight += 1
        return true
      }
      if !accepted {
        let shouldSendBusy: Bool = runtime.withLock { st in
          guard st.busyAckInFlight < maxBusyAcks else { return false }
          st.busyAckInFlight += 1
          return true
        }
        if shouldSendBusy {
          let busyAck = (try? SecureEnvelope.seal(
            header: ["status": 503, "message": "Receiver busy", "device": Pairing.shared.id],
            token: token)) ?? Data()
          let reqID = frame.reqID
          Task { [weak self] in
            defer {
              self?.runtime.withLock { st in st.busyAckInFlight = max(0, st.busyAckInFlight - 1) }
            }
            await self?.sendAckViaWSOrHTTP(ws: ws, room: room, reqID: reqID, ackData: busyAck)
          }
        }
        continue
      }

      let link = "中继 \(config.name)"
      let reqID = frame.reqID
      // Only reset reconnect backoff after AEAD authentication succeeds (SR-23).
      processEncryptedEnvelope(frame.payload, link: link, onAuthenticated: onHealthy) { [weak self] ackData in
        guard let self else { return }
        self.runtime.withLock { st in st.inFlight = max(0, st.inFlight - 1) }
        guard !self.isStopped else { return }
        Task {
          await self.sendAckViaWSOrHTTP(ws: ws, room: room, reqID: reqID, ackData: ackData)
        }
      }
    }
    return (ContinuousClock.now - connectedAt) >= .seconds(options.stableResetSeconds)
  }

  private func runLongPollStep(room: String, backoff: inout TimeInterval) async -> Bool {
    do {
      let (statusCode, reqID, data) = try await fetchPull(room: room)
      if Task.isCancelled || isStopped { return false }
      switch statusCode {
      case 204:
        backoff = options.baseBackoffSeconds
        setStatus("长轮询（兼容）")
      case 200:
        backoff = options.baseBackoffSeconds
        setStatus("长轮询（兼容）")
        if !reqID.isEmpty, !data.isEmpty, data.count <= maxBytes + 65536 {
          let link = "中继 \(config.name)"
          processEncryptedEnvelope(data, link: link) { [weak self] ackData in
            guard let self, !self.isStopped else { return }
            Task { await self.sendHttpAck(room: room, reqID: reqID, ackData: ackData) }
          }
        }
      case 300...399:
        setStatus("拒绝重定向")
        _ = await sleeper.sleep(seconds: jittered(options.authBackoffSeconds))
      case 401, 403:
        setStatus("认证失败")
        _ = await sleeper.sleep(seconds: jittered(options.authBackoffSeconds))
      default:
        setStatus("等待重试")
        log("中继 \(config.name) pull HTTP \(statusCode)")
        _ = await sleeper.sleep(seconds: jittered(backoff))
        backoff = min(options.maxBackoffSeconds, backoff * 2)
      }
      return true
    } catch is CancellationError {
      return false
    } catch PinnedHTTPError.invalidURL {
      setStatus("地址无效")
      return false
    } catch PinnedHTTPError.tlsFailed {
      setStatus("证书错误")
      log("中继 \(config.name) pull 证书指纹或有效期校验失败")
      _ = await sleeper.sleep(seconds: jittered(backoff))
      backoff = min(options.maxBackoffSeconds, backoff * 2)
      return true
    } catch let err as PinnedHTTPError {
      if Task.isCancelled || isStopped { return false }
      setStatus("等待重试")
      log("中继 \(config.name) pull 错误 \(err)")
      _ = await sleeper.sleep(seconds: jittered(backoff))
      backoff = min(options.maxBackoffSeconds, backoff * 2)
      return true
    } catch let err as NSError {
      if Task.isCancelled || isStopped || err.code == NSURLErrorCancelled { return false }
      setStatus(isSystemTLSError(err) ? "证书错误" : "等待重试")
      log("中继 \(config.name) pull 错误 \(err.code)")
      _ = await sleeper.sleep(seconds: jittered(backoff))
      backoff = min(options.maxBackoffSeconds, backoff * 2)
      return true
    }
  }

  private func loop() async {
    var backoff: TimeInterval = options.baseBackoffSeconds
    var wsFallbackUntil: ContinuousClock.Instant? = options.forceLongPoll
      ? ContinuousClock.now + .seconds(86400 * 365) : nil
    setStatus("连接中")

    while !Task.isCancelled && !isStopped {
      let shouldReset: Bool = runtime.withLock { st in
        let r = st.resetBackoff
        st.resetBackoff = false
        return r
      }
      if shouldReset { backoff = options.baseBackoffSeconds }
      sleeper.clearPendingWake()

      if isPaused() || token.isEmpty {
        setStatus(isPaused() ? "已暂停" : "等待密钥")
        _ = await sleeper.sleep(seconds: 1.0)
        continue
      }
      let room = SecureEnvelope.room(from: token)

      if let until = wsFallbackUntil, ContinuousClock.now < until {
        let keepGoing = await runLongPollStep(room: room, backoff: &backoff)
        if !keepGoing { break }
        continue
      } else if wsFallbackUntil != nil && !options.forceLongPoll {
        wsFallbackUntil = nil
      }

      let sessionStart = ContinuousClock.now
      let sessionHealthy = SendableFlag()
      do {
        let stable = try await runWSSession(room: room) { sessionHealthy.set() }
        if Task.isCancelled || isStopped { break }
        if stable || sessionHealthy.get() { backoff = options.baseBackoffSeconds }
      } catch is CancellationError {
        if Task.isCancelled || isStopped { break }
        if sessionHealthy.get() || (ContinuousClock.now - sessionStart) >= .seconds(options.stableResetSeconds) {
          backoff = options.baseBackoffSeconds
        }
        setStatus("等待重试")
        let woken = await sleeper.sleep(seconds: jittered(backoff))
        backoff = woken ? options.baseBackoffSeconds : min(options.maxBackoffSeconds, backoff * 2)
      } catch RelayWSError.invalidURL {
        setStatus("地址无效")
        return
      } catch RelayWSError.tlsFailed {
        // Security invariant: NEVER fall back to HTTP long-poll or plaintext on TLS/pin errors.
        setStatus("证书错误")
        log("中继 \(config.name) WSS 证书指纹或有效期校验失败")
        _ = await sleeper.sleep(seconds: jittered(backoff))
        backoff = min(options.maxBackoffSeconds, backoff * 2)
      } catch RelayWSError.authFailed(let code) {
        // Security invariant: NEVER fall back to HTTP long-poll on credential/auth errors.
        setStatus("认证失败")
        log("中继 \(config.name) WSS 认证失败 HTTP \(code)")
        _ = await sleeper.sleep(seconds: jittered(options.authBackoffSeconds))
      } catch RelayWSError.redirectRefused(let code) {
        // Security invariant: NEVER follow redirects or fall back on redirect responses.
        setStatus("拒绝重定向")
        log("中继 \(config.name) WSS 拒绝重定向 HTTP \(code)")
        _ = await sleeper.sleep(seconds: jittered(options.authBackoffSeconds))
      } catch RelayWSError.unsupported(let code) {
        // Older relay server (e.g. v0.6.0 returning 404) or proxy without WS upgrade:
        // safely fall back to HTTPS long-polling over the same TLS/pin/auth configuration.
        log("中继 \(config.name) 不支持 WebSocket (HTTP \(code))，自动回退 HTTPS 长轮询")
        wsFallbackUntil = ContinuousClock.now + .seconds(options.fallbackReprobeSeconds)
        backoff = options.baseBackoffSeconds
        setStatus("长轮询（兼容）")
      } catch let err as RelayWSError {
        if Task.isCancelled || isStopped { break }
        if sessionHealthy.get() || (ContinuousClock.now - sessionStart) >= .seconds(options.stableResetSeconds) {
          backoff = options.baseBackoffSeconds
        }
        setStatus("等待重试")
        log("中继 \(config.name) WSS 断开 \(err)，\(String(format: "%.1f", backoff))s 后重连")
        let woken = await sleeper.sleep(seconds: jittered(backoff))
        backoff = woken ? options.baseBackoffSeconds : min(options.maxBackoffSeconds, backoff * 2)
      } catch {
        if Task.isCancelled || isStopped { break }
        if sessionHealthy.get() || (ContinuousClock.now - sessionStart) >= .seconds(options.stableResetSeconds) {
          backoff = options.baseBackoffSeconds
        }
        setStatus("等待重试")
        log("中继 \(config.name) WSS 异常 \(error)")
        let woken = await sleeper.sleep(seconds: jittered(backoff))
        backoff = woken ? options.baseBackoffSeconds : min(options.maxBackoffSeconds, backoff * 2)
      }
    }
  }

  private func sendAckViaWSOrHTTP(ws: RelayWSHandle, room: String, reqID: String, ackData: Data) async {
    guard !isStopped else { return }
    if let wire = RelayWSFrame.encodeAck(reqID: reqID, payload: ackData) {
      do {
        try await ws.sendBinary(wire, timeoutSeconds: options.ackTimeoutSeconds)
        return
      } catch {
        if isStopped { return }
        log("中继 \(config.name) WSS ACK 发送失败，尝试 HTTPS 回执补发 \(error)")
      }
    }
    await sendHttpAck(room: room, reqID: reqID, ackData: ackData)
  }

  private func sendHttpAck(room: String, reqID: String, ackData: Data) async {
    guard !isStopped else { return }
    let pathAndQuery = "/v1/ack?room=\(room)&req=\(reqID)"
    for attempt in 0...1 {
      guard !isStopped else { return }
      do {
        if let pinnedClient {
          _ = try await pinnedClient.request(
            method: "POST", pathAndQuery: pathAndQuery, auth: config.auth,
            body: ackData, timeoutSeconds: 15)
          return
        }
        guard let url = URL(string: "\(config.url)\(pathAndQuery)") else { return }
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpMethod = "POST"
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        auth(&req)
        _ = try await sessionDelegate.boundedData(
          session: session, request: req, maxBody: 65536, uploadBody: ackData)
        return
      } catch {
        if attempt == 1 || isStopped {
          log("中继 \(config.name) ack 失败 \(error)")
        } else {
          try? await Task.sleep(nanoseconds: 250_000_000)
        }
      }
    }
  }
}

final class RelayStore: ObservableObject {
  static let shared = RelayStore()
  @Published private(set) var relays = [RelayConfig]()
  @Published private(set) var statuses = [String: String]()
  private let storeFile = folder.appendingPathComponent("relays.json")
  private var workers = [String: RelayWorker]()
  private var pausedProvider: @Sendable () -> Bool = { false }
  private var running = false

  init() {
    load()
    Pairing.relaysProvider = { [weak self] in
      self?.exportableRelays() ?? []
    }
  }

  func exportableRelays() -> [[String: Any]] {
    relays.filter(\.enabled).sorted { $0.priority < $1.priority }.map { $0.asDictionary() }
  }

  private func load() {
    guard let data = try? Data(contentsOf: storeFile),
      let list = try? JSONDecoder().decode([RelayConfig].self, from: data)
    else { return }
    relays = list.compactMap { try? $0.normalized() }
  }

  private func persist() throws {
    try fm.createDirectory(
      at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let data = try JSONEncoder().encode(relays)
    try data.write(to: storeFile, options: .atomic)
    try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storeFile.path)
  }

  func start(paused: @escaping @Sendable () -> Bool) {
    pausedProvider = paused
    running = true
    reconcile()
  }

  func reload() {
    load()
    reconcile()
  }

  func restart() {
    stopAll()
    if running { reconcile() }
  }

  func notifyNetworkChanged(satisfied: Bool) {
    guard running else { return }
    for worker in workers.values {
      worker.notifyNetworkChanged(satisfied: satisfied)
    }
  }

  func stopAll() {
    for worker in workers.values { worker.stop() }
    workers.removeAll()
  }

  func shutdown() {
    running = false
    stopAll()
  }

  func upsert(_ item: RelayConfig) throws {
    let clean = try item.normalized()
    if let idx = relays.firstIndex(where: { $0.id == clean.id }) {
      relays[idx] = clean
    } else {
      relays.append(clean)
    }
    try persist()
    log("中继配置已更新 id=\(clean.id) name=\(clean.name) enabled=\(clean.enabled)")
    reconcile()
  }

  func remove(id: String) {
    relays.removeAll { $0.id == id }
    statuses.removeValue(forKey: id)
    workers.removeValue(forKey: id)?.stop()
    try? persist()
    log("中继配置已删除 id=\(id)")
  }

  func setEnabled(id: String, enabled: Bool) {
    guard let idx = relays.firstIndex(where: { $0.id == id }) else { return }
    relays[idx].enabled = enabled
    try? persist()
    reconcile()
  }

  private func reconcile() {
    let activeIDs = Set(relays.filter(\.enabled).map(\.id))
    for id in Array(workers.keys) where !activeIDs.contains(id) {
      workers.removeValue(forKey: id)?.stop()
      statuses[id] = "已停用"
    }
    guard running else { return }
    for relay in relays {
      if !relay.enabled {
        statuses[relay.id] = "已停用"
        continue
      }
      if let existing = workers[relay.id], existing.config == relay {
        continue
      }
      workers.removeValue(forKey: relay.id)?.stop()
      let worker = RelayWorker(config: relay, isPaused: pausedProvider) { [weak self] state in
        self?.statuses[relay.id] = state
      }
      workers[relay.id] = worker
      worker.start()
    }
  }
}
