import AppKit
import Foundation
import Security

/// Constant-time string comparison backed by Darwin's timingsafe_bcmp.
func timingSafeEqual(_ lhs: String, _ rhs: String) -> Bool {
  let a = Array(lhs.utf8)
  let b = Array(rhs.utf8)
  guard a.count == b.count else { return false }
  if a.isEmpty { return true }
  return a.withUnsafeBytes { pa in
    b.withUnsafeBytes { pb in
      timingsafe_bcmp(pa.baseAddress, pb.baseAddress, a.count) == 0
    }
  }
}

func isLoopbackHost(_ raw: String) -> Bool {
  var h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
  if h.hasPrefix("[") && h.hasSuffix("]") {
    h = String(h.dropFirst().dropLast())
  }
  return h == "127.0.0.1" || h == "::1"
}

/// Thread-safe byte budget shared across active buffers on a single subsystem.
final class BufferBudget {
  private let lock = NSLock()
  let limit: Int
  private(set) var used = 0

  init(limit: Int) {
    self.limit = max(1, limit)
  }

  func reserve(_ bytes: Int) -> Bool {
    guard bytes >= 0 else { return false }
    lock.lock()
    defer { lock.unlock() }
    guard bytes <= limit - used else { return false }
    used += bytes
    return true
  }

  func release(_ bytes: Int) {
    guard bytes > 0 else { return }
    lock.lock()
    defer { lock.unlock() }
    used = max(0, used - bytes)
  }
}

struct DeliveryReservation {
  let id: String
  let client: String?
  let seq: Int64?
  let order: Int
  let token: UUID
}

enum ReserveDecision {
  case proceed(DeliveryReservation)
  case duplicateCommitted
  case coalesced
  case stale
  case rejected(Int, String)
}

private struct PersistedClientState: Codable {
  var highWater: Int64
  var lastUpdatedMs: Int64
}

private struct PersistedDeliveryState: Codable {
  var version: Int = 1
  var clients: [String: PersistedClientState]
  var recentIDs: [String]
  var evictedFloorSeq: Int64
}

private final class InFlightEntry {
  let token: UUID
  let id: String
  let client: String?
  let seq: Int64?
  let order: Int
  var waiters = [(Int, String) -> Void]()

  init(token: UUID, id: String, client: String?, seq: Int64?, order: Int) {
    self.token = token
    self.id = id
    self.client = client
    self.seq = seq
    self.order = order
  }
}

/// Unified deduplication and committed-high-watermark state machine shared by
/// LAN, TS-TLS, Bluetooth RFCOMM, and encrypted relays.
///
/// Design invariants:
/// - Never advances committedHighWater or recentIDs until clipboard write succeeds.
/// - Separates in-flight reservations from committed state so decode/clipboard failures
///   never block retries or valid earlier frames.
/// - Bounds client table and recent ID history; evicting stale clients raises evictedFloorSeq
///   so evicted epoch-based sequence numbers cannot be replayed.
/// - Clipboard and disk persistence are not atomic across processes; persistence failures
///   retain in-memory committed state and surface a warning log.
final class DeliveryCoordinator {
  static let shared = DeliveryCoordinator(
    stateFile: folder.appendingPathComponent("delivery_state.json")
  )

  let maxClients: Int
  let maxRecentIDs: Int
  let maxSkewMs: Int64
  let clientIdleEvictionMs: Int64
  private let stateFile: URL?
  private let lock = NSRecursiveLock()

  private var clients = [String: PersistedClientState]()
  private var recentIDs = [String]()
  private var recentSet = Set<String>()
  private var evictedFloorSeq: Int64 = 0
  private var committedOrder = 0
  private var inFlightByID = [String: InFlightEntry]()
  private(set) var persistFailed = false

  init(
    stateFile: URL?,
    maxClients: Int = 64,
    maxRecentIDs: Int = 512,
    maxSkewMs: Int64 = 10 * 60 * 1000,
    clientIdleEvictionMs: Int64 = 30 * 24 * 60 * 60 * 1000
  ) {
    self.stateFile = stateFile
    self.maxClients = max(1, maxClients)
    self.maxRecentIDs = max(1, maxRecentIDs)
    self.maxSkewMs = maxSkewMs
    self.clientIdleEvictionMs = clientIdleEvictionMs
    load()
  }

  private func load() {
    guard let stateFile,
      let data = try? Data(contentsOf: stateFile),
      let decoded = try? JSONDecoder().decode(PersistedDeliveryState.self, from: data)
    else { return }
    clients = decoded.clients
    recentIDs = Array(decoded.recentIDs.suffix(maxRecentIDs))
    recentSet = Set(recentIDs)
    evictedFloorSeq = decoded.evictedFloorSeq
  }

  private func persistLocked() {
    guard let stateFile else { return }
    let snapshot = PersistedDeliveryState(
      version: 1,
      clients: clients,
      recentIDs: recentIDs,
      evictedFloorSeq: evictedFloorSeq
    )
    do {
      let dir = stateFile.deletingLastPathComponent()
      try fm.createDirectory(
        at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      let data = try JSONEncoder().encode(snapshot)
      try data.write(to: stateFile, options: .atomic)
      try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: stateFile.path)
      persistFailed = false
    } catch {
      persistFailed = true
      log("去重状态落盘失败（保留内存态防重放） \(error)")
    }
  }

  func resetForTesting() {
    lock.lock()
    defer { lock.unlock() }
    clients.removeAll()
    recentIDs.removeAll()
    recentSet.removeAll()
    evictedFloorSeq = 0
    committedOrder = 0
    inFlightByID.removeAll()
    persistFailed = false
  }

  func reserve(
    id rawID: String,
    client: UUID?,
    seq: Int64?,
    tsMs: Int64?,
    order: Int,
    nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
    onCoalesced: ((Int, String) -> Void)? = nil
  ) -> ReserveDecision {
    lock.lock()
    defer { lock.unlock() }

    if let tsMs, abs(nowMs - tsMs) > maxSkewMs {
      return .rejected(400, "Clock skew too large")
    }
    let id = rawID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let clientKey = client?.uuidString.lowercased()
    if clientKey != nil || seq != nil {
      guard let clientKey, let seq, seq > 0, UUID(uuidString: id) != nil else {
        return .rejected(400, "Invalid sequence")
      }
      _ = clientKey
    }

    if !id.isEmpty && recentSet.contains(id) {
      return .duplicateCommitted
    }

    if !id.isEmpty, let existing = inFlightByID[id] {
      if let onCoalesced {
        existing.waiters.append(onCoalesced)
        return .coalesced
      }
      return .duplicateCommitted
    }

    if let clientKey, let seq {
      if let state = clients[clientKey] {
        if seq <= state.highWater { return .stale }
      } else {
        if seq <= evictedFloorSeq { return .stale }
        if clients.count >= maxClients {
          // Only evict clients inactive beyond clientIdleEvictionMs, raising evictedFloorSeq.
          let idleVictims = clients.filter { nowMs - $0.value.lastUpdatedMs >= clientIdleEvictionMs }
          if let oldest = idleVictims.min(by: { $0.value.lastUpdatedMs < $1.value.lastUpdatedMs }) {
            evictedFloorSeq = max(evictedFloorSeq, oldest.value.highWater)
            clients.removeValue(forKey: oldest.key)
          } else {
            return .rejected(503, "Client state full")
          }
        }
      }
    } else if order <= committedOrder {
      return .stale
    }

    let token = UUID()
    let reservation = DeliveryReservation(
      id: id, client: clientKey, seq: seq, order: order, token: token)
    if !id.isEmpty {
      inFlightByID[id] = InFlightEntry(
        token: token, id: id, client: clientKey, seq: seq, order: order)
    }
    return .proceed(reservation)
  }

  private func takeWaitersLocked(_ reservation: DeliveryReservation) -> [(Int, String) -> Void] {
    guard !reservation.id.isEmpty, let entry = inFlightByID[reservation.id],
      entry.token == reservation.token
    else { return [] }
    inFlightByID.removeValue(forKey: reservation.id)
    return entry.waiters
  }

  func abort(_ reservation: DeliveryReservation, status: Int, message: String) {
    lock.lock()
    let waiters = takeWaitersLocked(reservation)
    lock.unlock()
    for waiter in waiters { waiter(status, message) }
  }

  func isStaleCommitted(_ reservation: DeliveryReservation) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if !reservation.id.isEmpty && recentSet.contains(reservation.id) { return true }
    if let clientKey = reservation.client, let seq = reservation.seq {
      if let state = clients[clientKey] {
        return seq <= state.highWater
      }
      return seq <= evictedFloorSeq
    }
    return reservation.order <= committedOrder
  }

  func commit(
    _ reservation: DeliveryReservation,
    width: Int,
    height: Int,
    nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
    writer: () -> Bool
  ) -> (Int, String) {
    lock.lock()
    if isStaleCommitted(reservation) {
      let waiters = takeWaitersLocked(reservation)
      lock.unlock()
      for waiter in waiters { waiter(200, "Skipped") }
      return (200, "Skipped")
    }
    lock.unlock()

    // Execute clipboard write outside the coordinator lock, serialized by callers on main queue.
    guard writer() else {
      abort(reservation, status: 500, message: "Clipboard error")
      return (500, "Clipboard error")
    }

    lock.lock()
    committedOrder = max(committedOrder, reservation.order)
    if let clientKey = reservation.client, let seq = reservation.seq {
      let prev = clients[clientKey]?.highWater ?? 0
      clients[clientKey] = PersistedClientState(
        highWater: max(prev, seq), lastUpdatedMs: nowMs)
    }
    if !reservation.id.isEmpty && !recentSet.contains(reservation.id) {
      recentIDs.append(reservation.id)
      recentSet.insert(reservation.id)
      while recentIDs.count > maxRecentIDs {
        let evicted = recentIDs.removeFirst()
        recentSet.remove(evicted)
      }
    }
    persistLocked()
    let waiters = takeWaitersLocked(reservation)
    lock.unlock()

    for waiter in waiters { waiter(200, "Skipped") }
    return (200, "Copied \(width)×\(height)")
  }
}

/// Checks whether a certificate's NotBefore / NotAfter validity window includes `now`.
func isCertificateValidNow(_ cert: SecCertificate, now: Date = Date()) -> Bool {
  let keys = [kSecOIDX509V1ValidityNotBefore, kSecOIDX509V1ValidityNotAfter] as CFArray
  guard let dict = SecCertificateCopyValues(cert, keys, nil) as? [CFString: Any] else {
    return false
  }
  guard
    let nbEntry = dict[kSecOIDX509V1ValidityNotBefore] as? [CFString: Any],
    let naEntry = dict[kSecOIDX509V1ValidityNotAfter] as? [CFString: Any],
    let nbVal = nbEntry[kSecPropertyKeyValue] as? NSNumber,
    let naVal = naEntry[kSecPropertyKeyValue] as? NSNumber
  else {
    return false
  }
  let notBefore = Date(timeIntervalSinceReferenceDate: nbVal.doubleValue)
  let notAfter = Date(timeIntervalSinceReferenceDate: naVal.doubleValue)
  return now >= notBefore && now <= notAfter
}

/// Pure stateful parser for 4-byte big-endian length-prefixed Bluetooth RFCOMM frames.
final class BluetoothFrameParser {
  enum ParseError: Error, Equatable {
    case invalidLength(Int)
    case bufferLimitExceeded
    case incompleteFrameTimeout
  }

  let maxFrameBytes: Int
  let frameTimeout: TimeInterval
  private let budget: BufferBudget
  private(set) var buffer = Data()
  private var incompleteStartedAt: TimeInterval?

  init(maxFrameBytes: Int, frameTimeout: TimeInterval = 15, budget: BufferBudget) {
    self.maxFrameBytes = maxFrameBytes
    self.frameTimeout = frameTimeout
    self.budget = budget
  }

  var hasPendingIncompleteFrame: Bool { !buffer.isEmpty }

  deinit {
    clear()
  }

  func clear() {
    if !buffer.isEmpty {
      budget.release(buffer.count)
      buffer = Data()
    }
    incompleteStartedAt = nil
  }

  func checkTimeout(now: TimeInterval) -> Bool {
    guard !buffer.isEmpty, let started = incompleteStartedAt else { return false }
    return (now - started) >= frameTimeout
  }

  func append(_ chunk: Data, now: TimeInterval) throws -> [Data] {
    guard !chunk.isEmpty else { return [] }
    if buffer.isEmpty {
      incompleteStartedAt = now
    } else if checkTimeout(now: now) {
      clear()
      throw ParseError.incompleteFrameTimeout
    }
    guard chunk.count <= maxFrameBytes + 4 - buffer.count, budget.reserve(chunk.count) else {
      clear()
      throw ParseError.bufferLimitExceeded
    }
    buffer.append(chunk)

    var frames = [Data]()
    while buffer.count >= 4 {
      let b0 = Int(buffer[buffer.startIndex])
      let b1 = Int(buffer[buffer.startIndex + 1])
      let b2 = Int(buffer[buffer.startIndex + 2])
      let b3 = Int(buffer[buffer.startIndex + 3])
      let frameLen = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
      guard frameLen > 0, frameLen <= maxFrameBytes else {
        clear()
        throw ParseError.invalidLength(frameLen)
      }
      let totalNeeded = 4 + frameLen
      guard buffer.count >= totalNeeded else { break }
      let frame = buffer.subdata(in: 4..<totalNeeded)
      frames.append(frame)
      budget.release(totalNeeded)
      if totalNeeded == buffer.count {
        buffer = Data()
      } else {
        buffer = Data(buffer[totalNeeded...])
      }
    }
    if buffer.isEmpty {
      incompleteStartedAt = nil
    } else if !frames.isEmpty {
      incompleteStartedAt = now
    }
    return frames
  }
}

/// Injectable clipboard sink so isolated tests never overwrite the real macOS pasteboard.
var clipboardWriter: (Data) -> Bool = { png in
  #if LOCAL_TEST
  fatalError("Install a mock clipboard writer before running a delivery test")
  #else
  let board = NSPasteboard.general
  board.clearContents()
  return board.setData(png, forType: .png)
  #endif
}

var pendingDecodes = 0
let maxPendingDecodes = 4
