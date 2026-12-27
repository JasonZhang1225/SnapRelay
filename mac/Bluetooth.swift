import CoreBluetooth
import Foundation
import IOBluetooth

// UUID 5a11a0e0-5e1f-4b9e-9a5d-534e41505245 (last 6 bytes = "SNAPRE").
private let snapRelayBluetoothUUID: [UInt8] = [
  0x5a, 0x11, 0xa0, 0xe0, 0x5e, 0x1f, 0x4b, 0x9e,
  0x9a, 0x5d, 0x53, 0x4e, 0x41, 0x50, 0x52, 0x45,
]

private let maxBluetoothChannels = 4
private let bluetoothBufferBudget = BufferBudget(limit: 36 * 1024 * 1024)
private let bluetoothFrameTimeout: TimeInterval = 15

final class BluetoothReceiver: NSObject, ObservableObject, IOBluetoothRFCOMMChannelDelegate {
  static let shared = BluetoothReceiver()
  @Published private(set) var enabled = defaults.bool(forKey: "bluetoothEnabled")
  @Published private(set) var status = defaults.bool(forKey: "bluetoothEnabled") ? "等待启动" : "已关闭"

  private var record: IOBluetoothSDPServiceRecord?
  private var notification: IOBluetoothUserNotification?
  private var channelID: BluetoothRFCOMMChannelID = 0
  // Strongly retain open channels until closed so ARC does not tear them down early.
  private var channels = [ObjectIdentifier: IOBluetoothRFCOMMChannel]()
  private var parsers = [ObjectIdentifier: BluetoothFrameParser]()
  private var timers = [ObjectIdentifier: DispatchWorkItem]()
  private var pausedProvider: () -> Bool = { false }
  private var running = false
  private var serviceGeneration: UInt64 = 0
  private var retryWork: DispatchWorkItem?
  private var powerObservers = [NSObjectProtocol]()
  private let tccProbeQueue = DispatchQueue(label: "dev.snaprelay.bt-init", qos: .utility)

  func start(paused: @escaping () -> Bool) {
    pausedProvider = paused
    running = true
    installPowerObservers()
    if enabled { scheduleOpenService(attempt: 0) }
  }

  func setEnabled(_ value: Bool) {
    enabled = value
    defaults.set(value, forKey: "bluetoothEnabled")
    if value && running {
      scheduleOpenService(attempt: 0)
    } else {
      closeService()
      status = "已关闭"
    }
  }

  func restart() {
    guard running else { return }
    closeService()
    if enabled {
      status = "正在重启"
      scheduleOpenService(attempt: 0, initialDelay: 0.25)
    } else {
      status = "已关闭"
    }
  }

  func shutdown() {
    running = false
    removePowerObservers()
    closeService()
  }

  private func installPowerObservers() {
    guard powerObservers.isEmpty else { return }
    let nc = NotificationCenter.default
    let onName = NSNotification.Name.IOBluetoothHostControllerPoweredOn
    let offName = NSNotification.Name.IOBluetoothHostControllerPoweredOff
    powerObservers.append(
      nc.addObserver(forName: onName, object: nil, queue: .main) { [weak self] _ in
        guard let self, self.running, self.enabled else { return }
        log("蓝牙控制器已开启，重建 RFCOMM 监听")
        self.closeService()
        self.scheduleOpenService(attempt: 0, initialDelay: 0.25)
      }
    )
    powerObservers.append(
      nc.addObserver(forName: offName, object: nil, queue: .main) { [weak self] _ in
        guard let self else { return }
        log("蓝牙控制器已关闭")
        self.closeService()
        if self.enabled { self.status = "蓝牙未开启" }
      }
    )
  }

  private func removePowerObservers() {
    let nc = NotificationCenter.default
    for obs in powerObservers { nc.removeObserver(obs) }
    powerObservers.removeAll()
  }

  private func scheduleOpenService(attempt: Int, initialDelay: TimeInterval = 0.0) {
    retryWork?.cancel()
    retryWork = nil
    guard running, enabled, record == nil else { return }
    let auth = CBManager.authorization
    if auth == .denied || auth == .restricted {
      status = "蓝牙未授权"
      log("蓝牙权限被拒绝 auth=\(auth.rawValue)")
      return
    }
    serviceGeneration &+= 1
    let gen = serviceGeneration
    let delay = initialDelay > 0 ? initialDelay : (attempt == 0 ? 0.15 : min(2.0, 0.25 * Double(attempt)))
    if auth == .notDetermined {
      status = "等待蓝牙授权"
    }
    // Probe IOBluetoothHostController off the main queue so a pending macOS Bluetooth TCC dialog
    // never blocks LAN/TS-TLS listeners or the menu bar UI.
    tccProbeQueue.async { [weak self] in
      let controller = IOBluetoothHostController.default()
      let poweredOn = controller?.powerState == kBluetoothHCIPowerStateON
      DispatchQueue.main.async { [weak self] in
        guard let self, self.serviceGeneration == gen, self.running, self.enabled, self.record == nil else {
          return
        }
        let postAuth = CBManager.authorization
        if postAuth == .denied || postAuth == .restricted {
          self.status = "蓝牙未授权"
          log("蓝牙权限未允许 auth=\(postAuth.rawValue)")
          return
        }
        if !poweredOn {
          self.status = "等待蓝牙就绪"
          guard attempt < 8 else {
            self.status = "蓝牙未开启"
            log("蓝牙控制器未就绪，停止重试")
            return
          }
          let work = DispatchWorkItem { [weak self] in
            guard let self, self.serviceGeneration == gen, self.running, self.enabled else { return }
            self.scheduleOpenService(attempt: attempt + 1)
          }
          self.retryWork = work
          DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
          return
        }
        let work = DispatchWorkItem { [weak self] in
          guard let self, self.serviceGeneration == gen, self.running, self.enabled else { return }
          self.openService(generation: gen)
        }
        self.retryWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
      }
    }
  }

  // Rotate across dedicated RFCOMM channels [23..29] on each publish/restart.
  // macOS bluetoothd retains a stale per-peer Incoming Connection record (channel=C, linkhandle=0)
  // after a connection closes; re-registering the same channel C immediately hits
  // OI_RFCOMM_Accept(0) -> status 916 and aborts listener registration (causing STATUS 121).
  // Rotating to a different channel ensures register() never collides with the previous channel,
  // and the next incoming connection overwrites the per-peer slot cleanly.
  // Android resolves the active channel dynamically by SERVICE_UUID via SDP on every connect.
  private static let rfcommChannelPool: [UInt8] = [23, 24, 25, 26, 27, 28, 29]

  private func nextCandidateChannels() -> [UInt8] {
    let pool = Self.rfcommChannelPool
    let last = UInt8(clamping: defaults.integer(forKey: "lastBluetoothRFCOMMChannel"))
    let startIdx: Int
    if let idx = pool.firstIndex(of: last) {
      startIdx = (idx + 1) % pool.count
    } else {
      startIdx = 0
    }
    return (0..<pool.count).map { pool[(startIdx + $0) % pool.count] }
  }

  private func openService(generation gen: UInt64) {
    guard running, enabled, record == nil, serviceGeneration == gen else { return }
    guard IOBluetoothHostController.default()?.powerState == kBluetoothHCIPowerStateON else {
      scheduleOpenService(attempt: 1)
      return
    }
    let serviceUUID = IOBluetoothSDPUUID(bytes: snapRelayBluetoothUUID, length: snapRelayBluetoothUUID.count)
    let sppUUID = IOBluetoothSDPUUID(uuid16: 0x1101)
    let rfcommUUID = IOBluetoothSDPUUID(uuid16: 0x0003)
    let l2capUUID = IOBluetoothSDPUUID(uuid16: 0x0100)

    var publishedRecord: IOBluetoothSDPServiceRecord?
    var assigned: BluetoothRFCOMMChannelID = 0
    for candidate in nextCandidateChannels() {
      let dict: NSMutableDictionary = [
        "0001 - ServiceClassIDList": [serviceUUID as Any, sppUUID as Any],
        "0004 - ProtocolDescriptorList": [
          [l2capUUID as Any],
          [rfcommUUID as Any, NSNumber(value: candidate)],
        ],
        "0100 - ServiceName*": "SnapRelay",
      ]
      guard let published = IOBluetoothSDPServiceRecord.publishedServiceRecord(with: dict as [NSObject: AnyObject]) else {
        continue
      }
      var ch: BluetoothRFCOMMChannelID = 0
      if published.getRFCOMMChannelID(&ch) == kIOReturnSuccess, ch != 0 {
        publishedRecord = published
        assigned = ch
        break
      }
      published.remove()
    }

    guard let published = publishedRecord else {
      status = "蓝牙未就绪或未授权"
      log("蓝牙 SDP 发布失败")
      return
    }
    record = published
    channelID = assigned
    defaults.set(Int(assigned), forKey: "lastBluetoothRFCOMMChannel")
    notification = IOBluetoothRFCOMMChannel.register(
      forChannelOpenNotifications: self,
      selector: #selector(channelOpened(_:channel:)),
      withChannelID: assigned,
      direction: kIOBluetoothUserNotificationChannelDirectionIncoming
    )
    status = notification != nil ? "监听中 (CH \(assigned))" : "蓝牙注册失败"
    log("蓝牙 RFCOMM 已发布 channel=\(assigned) notif=\(notification != nil)")
  }

  private func closeService() {
    serviceGeneration &+= 1
    retryWork?.cancel()
    retryWork = nil
    notification?.unregister()
    notification = nil
    for timer in timers.values { timer.cancel() }
    timers.removeAll()
    for parser in parsers.values { parser.clear() }
    parsers.removeAll()
    for ch in channels.values { ch.close() }
    channels.removeAll()
    record?.remove()
    record = nil
    channelID = 0
  }

  private func dropChannel(_ rfcommChannel: IOBluetoothRFCOMMChannel, close: Bool) {
    let key = ObjectIdentifier(rfcommChannel)
    timers.removeValue(forKey: key)?.cancel()
    parsers.removeValue(forKey: key)?.clear()
    channels.removeValue(forKey: key)
    if close { rfcommChannel.close() }
  }

  private func armFrameTimer(for rfcommChannel: IOBluetoothRFCOMMChannel) {
    let key = ObjectIdentifier(rfcommChannel)
    timers.removeValue(forKey: key)?.cancel()
    guard let parser = parsers[key], parser.hasPendingIncompleteFrame else { return }
    let work = DispatchWorkItem { [weak self, weak rfcommChannel] in
      guard let self, let rfcommChannel else { return }
      let k = ObjectIdentifier(rfcommChannel)
      guard let p = self.parsers[k], p.checkTimeout(now: ProcessInfo.processInfo.systemUptime) else {
        return
      }
      log("蓝牙未完成帧超时，关闭通道 channel=\(rfcommChannel.getID())")
      self.dropChannel(rfcommChannel, close: true)
    }
    timers[key] = work
    DispatchQueue.main.asyncAfter(deadline: .now() + bluetoothFrameTimeout, execute: work)
  }

  @objc private func channelOpened(
    _ notification: IOBluetoothUserNotification, channel: IOBluetoothRFCOMMChannel
  ) {
    if pausedProvider() || channels.count >= maxBluetoothChannels {
      log("蓝牙拒绝新连接 paused=\(pausedProvider()) count=\(channels.count)")
      channel.close()
      return
    }
    let key = ObjectIdentifier(channel)
    channels[key] = channel
    parsers[key] = BluetoothFrameParser(
      maxFrameBytes: maxBytes + 65536,
      frameTimeout: bluetoothFrameTimeout,
      budget: bluetoothBufferBudget
    )
    let setResult = channel.setDelegate(self)
    log("蓝牙连接已建立 channel=\(channel.getID()) mtu=\(channel.getMTU()) delegate=\(setResult)")
  }

  func rfcommChannelOpenComplete(_ rfcommChannel: IOBluetoothRFCOMMChannel!, status error: IOReturn) {
    log("蓝牙通道打开完成 channel=\(rfcommChannel?.getID() ?? 0) status=\(error)")
  }

  func rfcommChannelClosed(_ rfcommChannel: IOBluetoothRFCOMMChannel!) {
    guard let rfcommChannel else { return }
    let key = ObjectIdentifier(rfcommChannel)
    let rem = parsers[key]?.buffer.count ?? 0
    dropChannel(rfcommChannel, close: false)
    log("蓝牙连接已关闭 channel=\(rfcommChannel.getID()) pending=\(rem)")
  }

  func rfcommChannelData(
    _ rfcommChannel: IOBluetoothRFCOMMChannel!, data dataPointer: UnsafeMutableRawPointer!,
    length dataLength: Int
  ) {
    guard let rfcommChannel, let dataPointer, dataLength > 0 else { return }
    let key = ObjectIdentifier(rfcommChannel)
    guard let parser = parsers[key] else {
      rfcommChannel.close()
      return
    }
    let chunk = Data(bytes: dataPointer, count: dataLength)
    let frames: [Data]
    do {
      frames = try parser.append(chunk, now: ProcessInfo.processInfo.systemUptime)
    } catch {
      log("蓝牙帧解析失败，关闭通道 \(error)")
      dropChannel(rfcommChannel, close: true)
      return
    }
    armFrameTimer(for: rfcommChannel)
    for frame in frames {
      log("蓝牙收到完整帧 bytes=\(frame.count)")
      processEncryptedEnvelope(frame, link: "蓝牙") { [weak self, weak rfcommChannel] ack in
        guard let self, let rfcommChannel, rfcommChannel.isOpen() else {
          log("蓝牙回执跳过（通道已关闭）")
          return
        }
        var packet = Data(capacity: 4 + ack.count)
        var n = UInt32(ack.count).bigEndian
        withUnsafeBytes(of: &n) { packet.append(contentsOf: $0) }
        packet.append(ack)
        let mtu = max(64, Int(rfcommChannel.getMTU()))
        var offset = 0
        while offset < packet.count {
          let count = min(mtu, packet.count - offset)
          let chunk = packet.subdata(in: offset..<(offset + count))
          let status = chunk.withUnsafeBytes { raw -> IOReturn in
            guard let ptr = raw.baseAddress else { return kIOReturnBadArgument }
            return rfcommChannel.writeSync(UnsafeMutableRawPointer(mutating: ptr), length: UInt16(count))
          }
          if status != kIOReturnSuccess {
            log("蓝牙写入回执失败 status=\(status)")
            self.dropChannel(rfcommChannel, close: true)
            return
          }
          offset += count
        }
        log("蓝牙已写入回执 bytes=\(ack.count)")
      }
    }
  }
}
