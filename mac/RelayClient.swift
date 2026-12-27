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
  _ envelope: Data, link: String, completion: @escaping (Data) -> Void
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

/// Shared URLSession delegate for BOTH pinned and unpinned relay sessions:
/// - Always refuses HTTP redirects to prevent SSRF or pin/scheme downgrade.
/// - When `pin` is provided, requires matching host, valid cert dates, and constant-time SHA-256 leaf match.
/// - When `pin` is empty, delegates server trust to standard OS TLS validation.
final class RelaySessionDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
  let host: String
  let pin: String
  init(host: String, pin: String) {
    self.host = host.lowercased()
    self.pin = pin.lowercased()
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

  private static func parseChunked(_ raw: Data, maxBody: Int) -> Data? {
    var out = Data()
    var idx = raw.startIndex
    let crlf = Data([0x0d, 0x0a])
    while true {
      guard let lineEnd = raw.range(of: crlf, in: idx..<raw.endIndex) else { return nil }
      let lineStr = String(decoding: raw[idx..<lineEnd.lowerBound], as: UTF8.self)
      let sizeHex = lineStr.split(separator: ";", maxSplits: 1).first?
        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      guard !sizeHex.isEmpty, let chunkSize = Int(sizeHex, radix: 16), chunkSize >= 0 else {
        return nil
      }
      idx = lineEnd.upperBound
      if chunkSize == 0 { return out }
      guard out.count + chunkSize <= maxBody else { return nil }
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
    timeoutSeconds: TimeInterval
  ) async throws -> PinnedHTTPResponse {
    let targetPath = basePath + pathAndQuery
    let hostHeader = port == 443 ? host : "\(host):\(port)"
    var reqLines = [
      "\(method) \(targetPath) HTTP/1.1",
      "Host: \(hostHeader)",
      "Connection: close",
      "User-Agent: SnapRelay/0.6.0",
    ]
    if !auth.isEmpty {
      reqLines.append("X-Relay-Auth: \(auth)")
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
    let stateLock = NSLock()
    var finished = false
    var timeoutWork: DispatchWorkItem?

    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        func finish(_ result: Result<PinnedHTTPResponse, Error>) {
          stateLock.lock()
          if finished {
            stateLock.unlock()
            return
          }
          finished = true
          let tw = timeoutWork
          timeoutWork = nil
          stateLock.unlock()
          tw?.cancel()
          conn.stateUpdateHandler = nil
          conn.cancel()
          cont.resume(with: result)
        }

        let tw = DispatchWorkItem {
          finish(.failure(PinnedHTTPError.timeout))
        }
        stateLock.lock()
        timeoutWork = tw
        stateLock.unlock()
        queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: tw)

        var recvBuf = Data()
        func readMore() {
          conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, err in
            if let data, !data.isEmpty {
              recvBuf.append(data)
            }
            if recvBuf.count > maxBody + 131072 {
              finish(.failure(PinnedHTTPError.responseTooLarge))
              return
            }
            let eof = isComplete || err != nil
            switch Self.tryParseResponse(recvBuf, eof: eof, maxBody: maxBody) {
            case .success(let resp?):
              finish(.success(resp))
            case .success(nil):
              if let err {
                finish(.failure(tlsPinRejected.get() ? PinnedHTTPError.tlsFailed : PinnedHTTPError.transport("\(err)")))
              } else {
                readMore()
              }
            case .failure(let parseErr):
              if err != nil && tlsPinRejected.get() {
                finish(.failure(PinnedHTTPError.tlsFailed))
                return
              }
              finish(.failure(parseErr))
            }
          }
        }

        conn.stateUpdateHandler = { state in
          switch state {
          case .ready:
            conn.send(content: wireData, completion: .contentProcessed { sendErr in
              if let sendErr {
                finish(.failure(PinnedHTTPError.transport("\(sendErr)")))
              } else {
                readMore()
              }
            })
          case .failed(let err):
            if tlsPinRejected.get() {
              finish(.failure(PinnedHTTPError.tlsFailed))
            } else {
              finish(.failure(PinnedHTTPError.transport("\(err)")))
            }
          case .waiting(let err):
            if case .tls = err {
              finish(.failure(PinnedHTTPError.tlsFailed))
            }
          case .cancelled:
            finish(.failure(CancellationError()))
          default:
            break
          }
        }
        conn.start(queue: queue)
      }
    } onCancel: {
      stateLock.lock()
      let tw = timeoutWork
      timeoutWork = nil
      stateLock.unlock()
      tw?.cancel()
      conn.cancel()
    }
  }
}

private final class RelayWorker {
  let config: RelayConfig
  private let session: URLSession
  private let pinnedClient: PinnedHTTPClient?
  private let onState: (String) -> Void
  private let isPaused: () -> Bool
  private var task: Task<Void, Never>?
  private var stopped = false

  init(config: RelayConfig, isPaused: @escaping () -> Bool, onState: @escaping (String) -> Void) {
    self.config = config
    self.isPaused = isPaused
    self.onState = onState
    let cfg = URLSessionConfiguration.ephemeral
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.urlCache = nil
    cfg.timeoutIntervalForRequest = 35
    cfg.timeoutIntervalForResource = 55
    cfg.httpMaximumConnectionsPerHost = 4
    let host = URLComponents(string: config.url)?.host ?? ""
    // Always attach RelaySessionDelegate so redirects are refused for BOTH pinned and unpinned sessions.
    let delegate = RelaySessionDelegate(host: host, pin: config.pin)
    self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    self.pinnedClient = config.pin.isEmpty ? nil : PinnedHTTPClient(baseURL: config.url, pin: config.pin)
  }

  func start() {
    guard task == nil, !stopped else { return }
    task = Task { [weak self] in
      await self?.loop()
    }
  }

  func stop() {
    stopped = true
    task?.cancel()
    task = nil
    session.invalidateAndCancel()
  }

  private func setStatus(_ status: String) {
    DispatchQueue.main.async { [weak self] in
      guard let self, !self.stopped else { return }
      self.onState(status)
    }
  }

  private func auth(_ req: inout URLRequest) {
    if !config.auth.isEmpty {
      req.setValue(config.auth, forHTTPHeaderField: "X-Relay-Auth")
    }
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
    let (data, resp) = try await session.data(for: req)
    guard let http = resp as? HTTPURLResponse else {
      throw PinnedHTTPError.malformedResponse
    }
    return (http.statusCode, http.value(forHTTPHeaderField: "X-Relay-Req") ?? "", data)
  }

  private func loop() async {
    var backoff: UInt64 = 1
    setStatus("连接中")
    while !Task.isCancelled && !stopped {
      if isPaused() || token.isEmpty {
        setStatus(isPaused() ? "已暂停" : "等待密钥")
        try? await Task.sleep(nanoseconds: 1_000_000_000)
        continue
      }
      let room = SecureEnvelope.room(from: token)
      do {
        let (statusCode, reqID, data) = try await fetchPull(room: room)
        if Task.isCancelled || stopped { break }
        switch statusCode {
        case 204:
          backoff = 1
          setStatus("长轮询中")
        case 200:
          backoff = 1
          setStatus("长轮询中")
          if !reqID.isEmpty, !data.isEmpty, data.count <= maxBytes + 65536 {
            let link = "中继 \(config.name)"
            processEncryptedEnvelope(data, link: link) { [weak self] ackData in
              guard let self, !self.stopped else { return }
              Task { await self.sendAck(room: room, reqID: reqID, ackData: ackData) }
            }
          }
        case 300...399:
          setStatus("拒绝重定向")
          try? await Task.sleep(nanoseconds: 15_000_000_000)
        case 401, 403:
          setStatus("认证失败")
          try? await Task.sleep(nanoseconds: 15_000_000_000)
        default:
          setStatus("等待重试")
          log("中继 \(config.name) pull HTTP \(statusCode)")
          try? await Task.sleep(nanoseconds: backoff * 1_000_000_000)
          backoff = min(15, backoff * 2)
        }
      } catch is CancellationError {
        break
      } catch PinnedHTTPError.invalidURL {
        setStatus("地址无效")
        return
      } catch PinnedHTTPError.tlsFailed {
        setStatus("证书错误")
        log("中继 \(config.name) pull 证书指纹或有效期校验失败")
        try? await Task.sleep(nanoseconds: backoff * 1_000_000_000)
        backoff = min(15, backoff * 2)
      } catch let err as PinnedHTTPError {
        if Task.isCancelled || stopped { break }
        setStatus("等待重试")
        log("中继 \(config.name) pull 错误 \(err)")
        try? await Task.sleep(nanoseconds: backoff * 1_000_000_000)
        backoff = min(15, backoff * 2)
      } catch let err as NSError {
        if Task.isCancelled || stopped || err.code == NSURLErrorCancelled { break }
        let isTLS = err.domain == NSURLErrorDomain && (
          err.code == NSURLErrorServerCertificateUntrusted
            || err.code == NSURLErrorServerCertificateHasBadDate
            || err.code == NSURLErrorServerCertificateHasUnknownRoot
            || err.code == NSURLErrorClientCertificateRejected
            || err.code == NSURLErrorSecureConnectionFailed)
        setStatus(isTLS ? "证书错误" : "等待重试")
        log("中继 \(config.name) pull 错误 \(err.code)")
        try? await Task.sleep(nanoseconds: backoff * 1_000_000_000)
        backoff = min(15, backoff * 2)
      }
    }
  }

  private func sendAck(room: String, reqID: String, ackData: Data) async {
    guard !stopped else { return }
    let pathAndQuery = "/v1/ack?room=\(room)&req=\(reqID)"
    for attempt in 0...1 {
      guard !stopped else { return }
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
        _ = try await session.upload(for: req, from: ackData)
        return
      } catch {
        if attempt == 1 || stopped {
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
  private var pausedProvider: () -> Bool = { false }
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

  func start(paused: @escaping () -> Bool) {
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
