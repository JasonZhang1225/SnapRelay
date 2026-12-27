#!/usr/bin/env python3
"""Isolated end-to-end WebSocket hybrid transport, security, interop & recovery test suite.

Safety guarantees:
- Runs exclusively with a temporary HOME directory (never reads ~/.snaprelay).
- Uses an in-memory mock clipboardWriter (never touches NSPasteboard.general).
- Generates ephemeral certs inside temp directories (no Keychain, no real credentials).
- Binds ephemeral ports strictly on 127.0.0.1.

Coverage:
1. 0.7.0 Mac pinned WSS <-> 0.7.0 Go relay: health probe, 300 KB bench, 2 MiB payload,
   encrypted PNG upload + ACK on same WSS, replay/dedup rejection, wrong SR1 token rejection.
2. Cross-version interop:
   - 0.7.0 Mac <-> real v0.6.0 Go relay (compiled from git tag v0.6.0): automatic HTTPS
     long-poll fallback (HTTP 404 -> "长轮询（兼容）"), health + image upload succeed.
   - Legacy 0.6.0 HTTPS long-poll receiver <-> 0.7.0 Go relay: coexists cleanly.
3. Security invariants (NO fallback to long-poll, NO plaintext downgrade):
   - Wrong X-Relay-Auth -> 401 "认证失败" with ZERO /v1/pull requests.
   - Wrong SHA-256 pin -> "证书错误" with ZERO /v1/pull requests.
   - Expired TLS leaf certificate even with MATCHING SHA-256 pin -> "证书错误", ZERO /v1/pull.
   - Unpinned self-signed HTTPS cert -> OS TLS verification rejects ("证书错误"), ZERO /v1/pull.
   - HTTP 302 redirect on /v1/ws (both pinned HTTPS and loopback HTTP) -> "拒绝重定向",
     redirect target never contacted, ZERO /v1/pull requests.
4. Reconnect, network-switch wakeup, multi-node racing dedup, latest-wins, clean stop().
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
MAC_DIR = ROOT / "mac"
RELAY_DIR = ROOT / "relay"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_self_signed_cert(dir_path: Path, name: str, days_valid: int | None = 30, expired: bool = False) -> tuple[Path, Path, str]:
    cert_path = dir_path / f"{name}.crt"
    key_path = dir_path / f"{name}.key"
    if not expired:
        subprocess.run(
            [
                "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-days", str(days_valid or 30),
                "-subj", "/CN=SnapRelay-WS-Test",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-addext", "extendedKeyUsage=serverAuth",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        # Create a real X.509 certificate with NotBefore/NotAfter strictly in the past (2020).
        ca_key = dir_path / f"{name}-ca.key"
        ca_cert = dir_path / f"{name}-ca.crt"
        csr = dir_path / f"{name}.csr"
        db = dir_path / f"{name}-index.txt"
        serial = dir_path / f"{name}-serial"
        cnf = dir_path / f"{name}-ca.cnf"
        db.write_text("", encoding="utf-8")
        serial.write_text("1000\n", encoding="utf-8")
        cnf.write_text(
            f"""[ ca ]
default_ca = CA_default
[ CA_default ]
dir = {dir_path}
database = {db}
new_certs_dir = {dir_path}
certificate = {ca_cert}
private_key = {ca_key}
serial = {serial}
default_md = sha256
policy = policy_any
x509_extensions = v3_ext
[ policy_any ]
commonName = supplied
[ v3_ext ]
subjectAltName = IP:127.0.0.1,DNS:localhost
extendedKeyUsage = serverAuth
""",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(ca_key), "-out", str(ca_cert),
                "-days", "10", "-subj", "/CN=SnapRelay-Expired-CA",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "/usr/bin/openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(csr),
                "-subj", "/CN=SnapRelay-Expired-Leaf",
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                "/usr/bin/openssl", "ca", "-batch", "-config", str(cnf),
                "-startdate", "20200101000000Z", "-enddate", "20200102000000Z",
                "-in", str(csr), "-out", str(cert_path),
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    der = subprocess.check_output(
        ["/usr/bin/openssl", "x509", "-in", str(cert_path), "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    pin = hashlib.sha256(der).hexdigest()
    return cert_path, key_path, pin


def start_relay(bin_path: Path, port: int, auth: str, cert: Path | None = None, key: Path | None = None):
    args = [str(bin_path), "-listen", f"127.0.0.1:{port}", "-auth", auth]
    if cert and key:
        args += ["-cert", str(cert), "-key", str(key)]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    # Wait until listening on TCP port.
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"relay exited early ({proc.returncode}): {out}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.03)
    else:
        proc.terminate()
        raise RuntimeError(f"relay did not start on port {port}")
    return proc


def build_v060_relay(out_bin: Path, tmp: Path) -> Path:
    src_dir = tmp / "relay-v060"
    src_dir.mkdir(parents=True, exist_ok=True)
    go_mod = subprocess.check_output(["git", "show", "v0.6.0:relay/go.mod"], cwd=ROOT)
    main_go = subprocess.check_output(["git", "show", "v0.6.0:relay/main.go"], cwd=ROOT)
    (src_dir / "go.mod").write_bytes(go_mod)
    (src_dir / "main.go").write_bytes(main_go)
    env = os.environ.copy()
    env["GOTOOLCHAIN"] = "local"
    subprocess.run(["go", "build", "-o", str(out_bin), "."], cwd=src_dir, check=True, env=env)
    return out_bin


SWIFT_WS_DRIVER = r'''
import AppKit
import CryptoKit
import Foundation
import Network
import Security

func assertTrue(_ cond: Bool, _ msg: String, line: Int = #line) {
  if !cond {
    fputs("FAIL line \(line): \(msg)\n", stderr)
    exit(1)
  }
}

func tinyPNG(r: UInt8, g: UInt8, b: UInt8) -> Data {
  let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: 2, pixelsHigh: 2, bitsPerSample: 8,
    samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
  for y in 0..<2 {
    for x in 0..<2 {
      rep.setColor(
        NSColor(srgbRed: CGFloat(r)/255, green: CGFloat(g)/255, blue: CGFloat(b)/255, alpha: 1),
        atX: x, y: y)
    }
  }
  return rep.representation(using: .png, properties: [:])!
}

final class StateRecorder: @unchecked Sendable {
  private let lock = NSLock()
  private var states = [String]()
  func record(_ s: String) {
    lock.lock()
    states.append(s)
    lock.unlock()
  }
  func current() -> String {
    lock.lock()
    defer { lock.unlock() }
    return states.last ?? ""
  }
  func all() -> [String] {
    lock.lock()
    defer { lock.unlock() }
    return states
  }
  func waitFor(_ target: String, timeout: TimeInterval = 5.0) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
      if all().contains(target) { return true }
      try? await Task.sleep(nanoseconds: 25_000_000)
    }
    return false
  }
  func waitUntilCurrent(_ target: String, timeout: TimeInterval = 5.0) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
      if current() == target { return true }
      try? await Task.sleep(nanoseconds: 25_000_000)
    }
    return false
  }
}

final class ClipboardBox: @unchecked Sendable {
  private let lock = NSLock()
  private var items = [Data]()
  func append(_ d: Data) {
    lock.lock()
    items.append(d)
    lock.unlock()
  }
  func count() -> Int {
    lock.lock()
    defer { lock.unlock() }
    return items.count
  }
  func last() -> Data? {
    lock.lock()
    defer { lock.unlock() }
    return items.last
  }
  func reset() {
    lock.lock()
    items.removeAll()
    lock.unlock()
  }
}

func pushToRelay(
  baseURL: String, pin: String, auth: String, room: String, reqID: String,
  kind: String = "image", envelope: Data, waitSec: Int = 6
) async throws -> (Int, Data) {
  let path = "/v1/push?room=\(room)&req=\(reqID)&wait=\(waitSec)"
  if !pin.isEmpty {
    let client = PinnedHTTPClient(baseURL: baseURL, pin: pin)!
    let resp = try await client.request(
      method: "POST", pathAndQuery: path, auth: auth, body: envelope,
      timeoutSeconds: Double(waitSec + 4), extraHeaders: [("X-Relay-Kind", kind)])
    return (resp.statusCode, resp.body)
  }
  let url = URL(string: "\(baseURL)\(path)")!
  var req = URLRequest(url: url, timeoutInterval: Double(waitSec + 4))
  req.httpMethod = "POST"
  req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
  req.setValue(kind, forHTTPHeaderField: "X-Relay-Kind")
  if !auth.isEmpty { req.setValue(auth, forHTTPHeaderField: "X-Relay-Auth") }
  let (data, resp) = try await URLSession.shared.upload(for: req, from: envelope)
  return ((resp as! HTTPURLResponse).statusCode, data)
}

@main
struct WSE2EDriver {
  static func main() async {
    signal(SIGPIPE, SIG_IGN)
    setbuf(stdout, nil)
    let cfgPath = CommandLine.arguments[1]
    let cfgData = try! Data(contentsOf: URL(fileURLWithPath: cfgPath))
    let cfg = try! JSONSerialization.jsonObject(with: cfgData) as! [String: Any]

    let mode = cfg["mode"] as! String
    let clip = ClipboardBox()
    clipboardWriter = { png in
      clip.append(png)
      return true
    }

    // Always test pure SRW1 framing + URL hardening first in "unit" or "all" mode.
    if mode == "unit" {
      // URL hardening: https -> wss (never ws), non-loopback http rejected, loopback http -> ws.
      let u1 = relayWebSocketURL(baseURL: "https://relay.example.invalid:8443/sub", room: String(repeating: "a", count: 32))
      assertTrue(u1?.absoluteString == "wss://relay.example.invalid:8443/sub/v1/ws?room=\(String(repeating: "a", count: 32))", "https -> wss")
      let u2 = relayWebSocketURL(baseURL: "http://127.0.0.1:18770", room: String(repeating: "b", count: 32))
      assertTrue(u2?.absoluteString == "ws://127.0.0.1:18770/v1/ws?room=\(String(repeating: "b", count: 32))", "loopback http -> ws")
      assertTrue(relayWebSocketURL(baseURL: "http://relay.example.invalid", room: String(repeating: "b", count: 32)) == nil, "public http rejected")
      assertTrue(relayWebSocketURL(baseURL: "https://user:pass@relay.example.invalid", room: String(repeating: "b", count: 32)) == nil, "userinfo rejected")

      // SRW1 ACK encode & malformed frame rejection.
      let req = "11111111-2222-3333-4444-555555555555"
      let ackWire = RelayWSFrame.encodeAck(reqID: req, payload: Data("ack".utf8))
      assertTrue(ackWire != nil, "encodeAck succeeds")
      assertTrue(RelayWSFrame.encodeAck(reqID: "bad", payload: Data()) == nil, "short reqID rejected")
      assertTrue(RelayWSFrame.encodeAck(reqID: req, payload: Data(repeating: 1, count: 4097)) == nil, "oversized ack rejected")
      assertTrue(RelayWSFrame.decodeIncoming(Data("BAD!".utf8), maxPayload: 1024) == nil, "bad magic rejected")
      assertTrue(RelayWSFrame.decodeIncoming(ackWire!, maxPayload: 1024) == nil, "ack type rejected as incoming frame")

      // Error classification checks: auth/redirect/tls NEVER map to .unsupported.
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(401) == .authFailed(401), "401 -> authFailed")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(403) == .authFailed(403), "403 -> authFailed")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(302) == .redirectRefused(302), "302 -> redirectRefused")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(404) == .unsupported(404), "404 -> unsupported")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(405) == .unsupported(405), "405 -> unsupported")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(501) == .unsupported(501), "501 -> unsupported")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(426) == .unsupported(426), "426 -> unsupported")
      assertTrue(RelayWSError.fromHandshakeHTTPStatus(503) == .rateLimitedOrBusy(503), "503 -> busy")
      print("WS_UNIT_PASS")
      return
    }

    token = cfg["token"] as! String
    let room = SecureEnvelope.room(from: token)
    let auth = cfg["auth"] as! String
    DeliveryCoordinator.shared.resetForTesting()

    if mode == "core_wss" {
      let url = cfg["url"] as! String
      let pin = cfg["pin"] as! String
      let rec = StateRecorder()
      var opts = RelayWorkerOptions()
      opts.pingIntervalSeconds = 1.0
      opts.pongTimeoutSeconds = 2.0
      let worker = RelayWorker(
        config: RelayConfig(name: "Node07", url: url, auth: auth, pin: pin),
        options: opts,
        isPaused: { false },
        onState: { rec.record($0) }
      )
      worker.start()
      assertTrue(await rec.waitFor("WSS 已连接", timeout: 5.0), "worker reached WSS 已连接, got \(rec.all())")

      // 1. Health probe over WSS.
      let healthEnv = try! SecureEnvelope.seal(header: ["kind": "health"], token: token)
      let (hc, hb) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "probe", envelope: healthEnv)
      assertTrue(hc == 200, "health HTTP 200 got \(hc)")
      let (hh, _) = try! SecureEnvelope.open(hb, token: token)
      assertTrue(hh["status"] as? Int == 200 && (hh["message"] as? String) == "SnapRelay OK", "health ack ok")
      assertTrue(clip.count() == 0, "health probe must not write clipboard")

      // 2. 2 MiB bench frame (exceeds URLSession default 1 MiB limit!) without clipboard write.
      let bigPayload = Data(repeating: 0x5A, count: 2 * 1024 * 1024)
      let benchEnv = try! SecureEnvelope.seal(header: ["kind": "bench"], payload: bigPayload, token: token)
      let (bc, bb) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: benchEnv, waitSec: 12)
      assertTrue(bc == 200, "2 MiB bench HTTP 200 got \(bc)")
      let (bh, _) = try! SecureEnvelope.open(bb, token: token)
      assertTrue(bh["status"] as? Int == 200 && (bh["message"] as? String) == "Bench OK", "2 MiB bench ack ok")
      assertTrue(clip.count() == 0, "bench must not write clipboard")

      // 3. Real PNG upload over WSS -> clipboard written + encrypted ACK.
      let clientID = UUID().uuidString.lowercased()
      let imgID1 = UUID().uuidString.lowercased()
      let png1 = tinyPNG(r: 10, g: 200, b: 50)
      let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
      let upEnv1 = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": imgID1, "client": clientID, "seq": 100, "ts": nowMs],
        payload: png1, token: token)
      let (uc1, ub1) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: upEnv1)
      assertTrue(uc1 == 200, "upload1 HTTP 200 got \(uc1)")
      let (uh1, _) = try! SecureEnvelope.open(ub1, token: token)
      assertTrue(uh1["status"] as? Int == 200 && (uh1["message"] as? String)?.hasPrefix("Copied ") == true, "upload1 copied: \(uh1)")
      assertTrue(clip.count() == 1 && clip.last() == png1, "clipboard received png1")

      // 4. Replay of same imgID1 -> 200 Skipped, clipboard NOT rewritten.
      let (ucDup, ubDup) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: upEnv1)
      assertTrue(ucDup == 200, "replay HTTP 200 got \(ucDup)")
      let (uhDup, _) = try! SecureEnvelope.open(ubDup, token: token)
      assertTrue(uhDup["status"] as? Int == 200 && (uhDup["message"] as? String) == "Skipped", "replay skipped")
      assertTrue(clip.count() == 1, "clipboard unchanged on replay")

      // 5. Stale seq (99 < 100) -> 200 Skipped, clipboard NOT rewritten.
      let staleEnv = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": UUID().uuidString.lowercased(), "client": clientID, "seq": 99, "ts": nowMs],
        payload: tinyPNG(r: 255, g: 0, b: 0), token: token)
      let (ucStale, ubStale) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: staleEnv)
      assertTrue(ucStale == 200, "stale HTTP 200 got \(ucStale)")
      let (uhStale, _) = try! SecureEnvelope.open(ubStale, token: token)
      assertTrue((uhStale["message"] as? String) == "Skipped", "stale skipped")
      assertTrue(clip.count() == 1, "clipboard unchanged on stale seq")

      // 6. Wrong SR1 token (valid relay room/auth, invalid E2E key) -> Mac returns 401 encrypted ack & no clipboard write.
      let wrongToken = String(repeating: "fe", count: 32)
      let badE2E = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": UUID().uuidString.lowercased()],
        payload: png1, token: wrongToken)
      let (ucBad, ubBad) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: badE2E)
      assertTrue(ucBad == 200, "relay forwards opaque frame, got \(ucBad)")
      let (uhBad, _) = try! SecureEnvelope.open(ubBad, token: token)
      assertTrue(uhBad["status"] as? Int == 401, "Mac rejects wrong E2E token with 401, got \(uhBad)")
      assertTrue(clip.count() == 1, "clipboard unchanged on wrong E2E token")

      // 7. Clean stop() closes WSS -> subsequent push gets immediate 503 Receiver offline.
      worker.stop()
      try? await Task.sleep(nanoseconds: 200_000_000)
      let (offCode, _) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "probe", envelope: healthEnv)
      assertTrue(offCode == 503, "after worker.stop() relay must return 503, got \(offCode)")
      print("CORE_WSS_PASS")
      return
    }

    if mode == "fallback_v060" {
      let url = cfg["url"] as! String
      let pin = cfg["pin"] as! String
      let rec = StateRecorder()
      let worker = RelayWorker(
        config: RelayConfig(name: "Old060", url: url, auth: auth, pin: pin),
        isPaused: { false },
        onState: { rec.record($0) }
      )
      worker.start()
      assertTrue(await rec.waitFor("长轮询（兼容）", timeout: 6.0), "expected fallback to 长轮询（兼容）, got \(rec.all())")
      try? await Task.sleep(nanoseconds: 250_000_000)

      let png = tinyPNG(r: 90, g: 30, b: 210)
      let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
      let upEnv = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": UUID().uuidString.lowercased(), "client": UUID().uuidString.lowercased(), "seq": 1, "ts": nowMs],
        payload: png, token: token)
      let (code, body) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: upEnv)
      assertTrue(code == 200, "v0.6.0 fallback upload got \(code)")
      let (hdr, _) = try! SecureEnvelope.open(body, token: token)
      assertTrue(hdr["status"] as? Int == 200 && (hdr["message"] as? String)?.hasPrefix("Copied ") == true, "fallback copied: \(hdr)")
      assertTrue(clip.count() == 1 && clip.last() == png, "clipboard updated via v0.6.0 fallback")
      worker.stop()
      print("FALLBACK_V060_PASS")
      return
    }

    if mode == "legacy_mac_to_070" {
      let url = cfg["url"] as! String
      let pin = cfg["pin"] as! String
      let rec = StateRecorder()
      var opts = RelayWorkerOptions()
      opts.forceLongPoll = true
      let worker = RelayWorker(
        config: RelayConfig(name: "LegacyMac", url: url, auth: auth, pin: pin),
        options: opts,
        isPaused: { false },
        onState: { rec.record($0) }
      )
      worker.start()
      try? await Task.sleep(nanoseconds: 250_000_000)

      let png = tinyPNG(r: 120, g: 40, b: 180)
      let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
      let upEnv = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": UUID().uuidString.lowercased(), "client": UUID().uuidString.lowercased(), "seq": 1, "ts": nowMs],
        payload: png, token: token)
      let (code, body) = try! await pushToRelay(
        baseURL: url, pin: pin, auth: auth, room: room,
        reqID: UUID().uuidString.lowercased(), kind: "image", envelope: upEnv)
      assertTrue(code == 200, "legacy Mac -> 0.7.0 relay got \(code)")
      let (hdr, _) = try! SecureEnvelope.open(body, token: token)
      assertTrue(hdr["status"] as? Int == 200 && (hdr["message"] as? String)?.hasPrefix("Copied ") == true, "legacy copied: \(hdr)")
      assertTrue(clip.count() == 1 && clip.last() == png, "clipboard updated via legacy long-poll on 0.7.0 relay")
      worker.stop()
      print("LEGACY_MAC_TO_070_PASS")
      return
    }

    if mode == "heartbeat_timeout" {
      let url = cfg["url"] as! String
      let pin = cfg["pin"] as! String
      let rec = StateRecorder()
      var opts = RelayWorkerOptions()
      opts.pingIntervalSeconds = 0.25
      opts.pongTimeoutSeconds = 0.35
      opts.baseBackoffSeconds = 0.2
      opts.maxBackoffSeconds = 0.5
      let worker = RelayWorker(
        config: RelayConfig(name: "BlackholeNode", url: url, auth: auth, pin: pin),
        options: opts,
        isPaused: { false },
        onState: { rec.record($0) }
      )
      worker.start()
      assertTrue(await rec.waitFor("WSS 已连接", timeout: 4.0), "initial connect to blackhole WS")
      assertTrue(await rec.waitFor("等待重试", timeout: 4.0), "expected heartbeat timeout -> 等待重试, got \(rec.all())")
      worker.stop()
      print("HEARTBEAT_TIMEOUT_PASS")
      return
    }

    if mode == "security_reject" {
      let url = cfg["url"] as! String
      let pin = cfg["pin"] as! String
      let expectedStatus = cfg["expected_status"] as! String
      let rec = StateRecorder()
      var opts = RelayWorkerOptions()
      opts.baseBackoffSeconds = 0.5
      opts.authBackoffSeconds = 0.5
      let worker = RelayWorker(
        config: RelayConfig(name: "SecNode", url: url, auth: auth, pin: pin),
        options: opts,
        isPaused: { false },
        onState: { rec.record($0) }
      )
      worker.start()
      assertTrue(await rec.waitFor(expectedStatus, timeout: 6.0), "expected status \(expectedStatus), got \(rec.all())")
      // Wait briefly to confirm it NEVER falls back to long-polling!
      try? await Task.sleep(nanoseconds: 500_000_000)
      assertTrue(!rec.all().contains("长轮询（兼容）") && !rec.all().contains("长轮询中") && !rec.all().contains("WSS 已连接"),
                 "security error must NEVER fallback or connect, saw \(rec.all())")
      worker.stop()
      print("SECURITY_REJECT_PASS:\(expectedStatus)")
      return
    }

    if mode == "multi_node_race" {
      let urlA = cfg["urlA"] as! String
      let pinA = cfg["pinA"] as! String
      let urlB = cfg["urlB"] as! String
      let pinB = cfg["pinB"] as! String
      let recA = StateRecorder()
      let recB = StateRecorder()
      let wA = RelayWorker(config: RelayConfig(name: "NodeA", url: urlA, auth: auth, pin: pinA), isPaused: { false }, onState: { recA.record($0) })
      let wB = RelayWorker(config: RelayConfig(name: "NodeB", url: urlB, auth: auth, pin: pinB), isPaused: { false }, onState: { recB.record($0) })
      wA.start()
      wB.start()
      assertTrue(await recA.waitFor("WSS 已连接", timeout: 5.0), "NodeA WSS connected")
      assertTrue(await recB.waitFor("WSS 已连接", timeout: 5.0), "NodeB WSS connected")

      // Simultaneously push the SAME screenshot (same id/client/seq) to BOTH relays.
      let clientID = UUID().uuidString.lowercased()
      let imgID = UUID().uuidString.lowercased()
      let png = tinyPNG(r: 12, g: 34, b: 56)
      let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
      let env = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": imgID, "client": clientID, "seq": 500, "ts": nowMs],
        payload: png, token: token)

      let tA = Task { try await pushToRelay(baseURL: urlA, pin: pinA, auth: auth, room: room, reqID: UUID().uuidString.lowercased(), envelope: env) }
      let tB = Task { try await pushToRelay(baseURL: urlB, pin: pinB, auth: auth, room: room, reqID: UUID().uuidString.lowercased(), envelope: env) }
      let resA = try! await tA.value
      let resB = try! await tB.value
      assertTrue(resA.0 == 200 && resB.0 == 200, "both legs got 200: A=\(resA.0) B=\(resB.0)")
      let (hA, _) = try! SecureEnvelope.open(resA.1, token: token)
      let (hB, _) = try! SecureEnvelope.open(resB.1, token: token)
      let msgs = [hA["message"] as? String ?? "", hB["message"] as? String ?? ""]
      let copiedCount = msgs.filter { $0.hasPrefix("Copied ") }.count
      let skippedCount = msgs.filter { $0 == "Skipped" }.count
      assertTrue(copiedCount == 1 && skippedCount == 1, "multi-node race must yield 1 Copied + 1 Skipped, got \(msgs)")
      assertTrue(clip.count() == 1, "clipboard must be written exactly once, got \(clip.count())")

      // Rapid sequential burst (seq 501..505) on NodeA: final clipboard must be seq 505.
      var expectedFinal = Data()
      for i in 1...5 {
        let p = tinyPNG(r: UInt8(i * 40), g: 100, b: 200)
        if i == 5 { expectedFinal = p }
        let e = try! SecureEnvelope.seal(
          header: ["kind": "upload", "id": UUID().uuidString.lowercased(), "client": clientID, "seq": Int64(500 + i), "ts": nowMs + Int64(i)],
          payload: p, token: token)
        let (c, _) = try! await pushToRelay(baseURL: urlA, pin: pinA, auth: auth, room: room, reqID: UUID().uuidString.lowercased(), envelope: e)
        assertTrue(c == 200, "burst \(i) got \(c)")
      }
      assertTrue(clip.last() == expectedFinal, "latest screenshot won on clipboard")
      wA.stop()
      wB.stop()
      print("MULTI_NODE_RACE_PASS")
      return
    }

    if mode == "reconnect_and_net_switch" {
      let url = cfg["url"] as! String
      let pin = cfg["pin"] as! String
      let ctrlFile = cfg["ctrl_file"] as! String
      let rec = StateRecorder()
      var opts = RelayWorkerOptions()
      opts.baseBackoffSeconds = 12.0 // Intentionally long backoff to prove notifyNetworkChanged wakes immediately!
      opts.maxBackoffSeconds = 12.0
      opts.pingIntervalSeconds = 1.0
      opts.pongTimeoutSeconds = 1.0
      let worker = RelayWorker(
        config: RelayConfig(name: "RecNode", url: url, auth: auth, pin: pin),
        options: opts,
        isPaused: { false },
        onState: { rec.record($0) }
      )
      worker.start()
      assertTrue(await rec.waitFor("WSS 已连接", timeout: 5.0), "initial WSS connected")

      // Signal Python to kill and restart the relay.
      try! "CONNECTED_1\n".write(toFile: ctrlFile + ".ready1", atomically: true, encoding: .utf8)
      // Wait for worker to notice disconnect and enter "等待重试".
      assertTrue(await rec.waitUntilCurrent("等待重试", timeout: 5.0), "expected 等待重试 after relay kill, got \(rec.all())")

      // Wait until Python signals relay is back up on same port.
      let deadline = Date().addingTimeInterval(6.0)
      while !FileManager.default.fileExists(atPath: ctrlFile + ".restarted") && Date() < deadline {
        try? await Task.sleep(nanoseconds: 30_000_000)
      }
      assertTrue(FileManager.default.fileExists(atPath: ctrlFile + ".restarted"), "python restarted relay")

      // Trigger network switch notification -> MUST wake 12s backoff and reconnect in < 2s!
      let wakeStart = ProcessInfo.processInfo.systemUptime
      worker.notifyNetworkChanged(satisfied: true)
      assertTrue(await rec.waitUntilCurrent("WSS 已连接", timeout: 2.5), "expected fast reconnect after notifyNetworkChanged, got \(rec.all())")
      let recoverMs = Int((ProcessInfo.processInfo.systemUptime - wakeStart) * 1000)
      assertTrue(recoverMs < 2000, "reconnect took too long: \(recoverMs) ms")

      // Verify post-reconnect image upload works end-to-end.
      let png = tinyPNG(r: 77, g: 88, b: 99)
      let env = try! SecureEnvelope.seal(
        header: ["kind": "upload", "id": UUID().uuidString.lowercased(), "client": UUID().uuidString.lowercased(), "seq": 1, "ts": Int64(Date().timeIntervalSince1970 * 1000)],
        payload: png, token: token)
      let (c, b) = try! await pushToRelay(baseURL: url, pin: pin, auth: auth, room: room, reqID: UUID().uuidString.lowercased(), envelope: env)
      assertTrue(c == 200, "post-reconnect upload got \(c)")
      let (h, _) = try! SecureEnvelope.open(b, token: token)
      assertTrue((h["message"] as? String)?.hasPrefix("Copied ") == true, "post-reconnect copied")
      worker.stop()
      print("RECONNECT_NET_SWITCH_PASS recover_ms=\(recoverMs)")
      return
    }

    fatalError("Unknown mode: \(mode)")
  }
}
'''


def run_driver(binary: Path, env: dict[str, str], tmp: Path, cfg: dict) -> str:
    cfg_path = tmp / f"cfg-{cfg['mode']}-{uuid.uuid4().hex[:6]}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = subprocess.run([str(binary), str(cfg_path)], env=env, capture_output=True, text=True, timeout=45)
    if proc.returncode != 0:
        raise AssertionError(
            f"Driver failed (mode={cfg['mode']}, rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="snaprelay-ws-e2e-") as td:
        tmp = Path(td)
        fake_home = tmp / "home"
        (fake_home / ".snaprelay").mkdir(parents=True, mode=0o700)
        (fake_home / ".snaprelay-test-home").touch()
        env = os.environ.copy()
        env["HOME"] = str(fake_home)
        env["SNAPRELAY_TEST_HOME"] = str(fake_home)
        env["GOTOOLCHAIN"] = "local"

        # Use host Go module/build caches for compiling relay binaries (Swift binary uses isolated fake_home).
        go_env = os.environ.copy()
        go_env["GOTOOLCHAIN"] = "local"

        # Compile 0.7.0 relay, 0.6.0 relay, and Swift E2E driver.
        relay_070 = tmp / "snaprelay-relay-070"
        subprocess.run(["go", "build", "-o", str(relay_070), "."], cwd=RELAY_DIR, check=True, env=go_env)
        relay_060 = build_v060_relay(tmp / "snaprelay-relay-060", tmp)

        driver_src = tmp / "WSE2EDriver.swift"
        driver_bin = tmp / "WSE2EDriver"
        driver_src.write_text(SWIFT_WS_DRIVER, encoding="utf-8")
        subprocess.run(
            [
                "swiftc", "-DLOCAL_TEST", "-parse-as-library",
                "-target", f"{os.uname().machine}-apple-macosx26.0",
                "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift",
                str(driver_src), "-o", str(driver_bin),
            ],
            cwd=MAC_DIR, check=True, env=env,
        )

        # 0. Unit checks
        out = run_driver(driver_bin, env, tmp, {"mode": "unit"})
        assert "WS_UNIT_PASS" in out, out
        print("1. WS_UNIT_PASS")

        token = "a1" * 32
        auth = "ws-e2e-secret-" + uuid.uuid4().hex
        cert_ok, key_ok, pin_ok = gen_self_signed_cert(tmp, "ok")
        cert_exp, key_exp, pin_exp = gen_self_signed_cert(tmp, "expired", expired=True)

        # 1. Core 0.7.0 WSS over pinned self-signed TLS
        port_tls = free_port()
        p_tls = start_relay(relay_070, port_tls, auth, cert_ok, key_ok)
        try:
            out = run_driver(driver_bin, env, tmp, {
                "mode": "core_wss",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_tls}",
                "pin": pin_ok,
            })
            assert "CORE_WSS_PASS" in out, out
            print("2. CORE_WSS_PINNED_TLS_PASS")

            # Also verify loopback unpinned ws:// (SystemWSHandle / URLSessionWebSocketTask path)
            port_http = free_port()
            p_http = start_relay(relay_070, port_http, auth)
            try:
                out = run_driver(driver_bin, env, tmp, {
                    "mode": "core_wss",
                    "token": token,
                    "auth": auth,
                    "url": f"http://127.0.0.1:{port_http}",
                    "pin": "",
                })
                assert "CORE_WSS_PASS" in out, out
                print("3. CORE_WS_SYSTEM_SESSION_PASS")
            finally:
                p_http.terminate()
                p_http.wait(timeout=3)

            # Security checks against 0.7.0 TLS relay:
            # 3a. Wrong auth (pinned) -> "认证失败", NO fallback
            out = run_driver(driver_bin, env, tmp, {
                "mode": "security_reject",
                "token": token,
                "auth": "wrong-auth-secret-00000000",
                "url": f"https://127.0.0.1:{port_tls}",
                "pin": pin_ok,
                "expected_status": "认证失败",
            })
            assert "SECURITY_REJECT_PASS:认证失败" in out, out

            # 3b. Wrong pin -> "证书错误", NO fallback
            out = run_driver(driver_bin, env, tmp, {
                "mode": "security_reject",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_tls}",
                "pin": "f" * 64,
                "expected_status": "证书错误",
            })
            assert "SECURITY_REJECT_PASS:证书错误" in out, out

            # 3c. Unpinned self-signed HTTPS cert -> OS TLS verification rejects ("证书错误")
            out = run_driver(driver_bin, env, tmp, {
                "mode": "security_reject",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_tls}",
                "pin": "",
                "expected_status": "证书错误",
            })
            assert "SECURITY_REJECT_PASS:证书错误" in out, out
            print("4. SECURITY_AUTH_AND_PIN_AND_SYSTEM_TLS_PASS")
        finally:
            p_tls.terminate()
            p_tls.wait(timeout=3)

        # 4. Expired leaf cert with MATCHING pin -> MUST reject ("证书错误")!
        port_exp = free_port()
        p_exp = start_relay(relay_070, port_exp, auth, cert_exp, key_exp)
        try:
            out = run_driver(driver_bin, env, tmp, {
                "mode": "security_reject",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_exp}",
                "pin": pin_exp,
                "expected_status": "证书错误",
            })
            assert "SECURITY_REJECT_PASS:证书错误" in out, out
            print("5. EXPIRED_CERT_WITH_MATCHING_PIN_REJECTED_PASS")
        finally:
            p_exp.terminate()
            p_exp.wait(timeout=3)

        # 5. Tracking mock server verifying ZERO /v1/pull calls on 401 and 302 (both HTTP & pinned HTTPS).
        for use_tls in (False, True):
            for inject_code, expected_label in ((401, "认证失败"), (302, "拒绝重定向")):
                hits = {"pull": 0, "target": 0, "ws": 0}

                class SpyHandler(BaseHTTPRequestHandler):
                    def do_GET(self):
                        if self.path.startswith("/v1/pull"):
                            hits["pull"] += 1
                            self.send_response(204)
                            self.end_headers()
                        elif self.path.startswith("/target"):
                            hits["target"] += 1
                            self.send_response(200)
                            self.end_headers()
                        else:
                            hits["ws"] += 1
                            self.send_response(inject_code)
                            if inject_code == 302:
                                self.send_header("Location", f"{'https' if use_tls else 'http'}://127.0.0.1:{httpd.server_port}/target")
                            self.send_header("Content-Length", "0")
                            self.end_headers()

                    def log_message(self, *a):
                        pass

                httpd = HTTPServer(("127.0.0.1", 0), SpyHandler)
                if use_tls:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(str(cert_ok), str(key_ok))
                    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
                t = threading.Thread(target=httpd.serve_forever, daemon=True)
                t.start()
                try:
                    out = run_driver(driver_bin, env, tmp, {
                        "mode": "security_reject",
                        "token": token,
                        "auth": auth,
                        "url": f"{'https' if use_tls else 'http'}://127.0.0.1:{httpd.server_port}",
                        "pin": pin_ok if use_tls else "",
                        "expected_status": expected_label,
                    })
                    assert f"SECURITY_REJECT_PASS:{expected_label}" in out, out
                    assert hits["ws"] >= 1, f"expected ws attempt, got {hits}"
                    assert hits["pull"] == 0, f"MUST NOT fallback to /v1/pull on {inject_code} (tls={use_tls}): {hits}"
                    assert hits["target"] == 0, f"MUST NOT follow redirect on {inject_code} (tls={use_tls}): {hits}"
                finally:
                    httpd.shutdown()
                    httpd.server_close()
        print("6. ZERO_FALLBACK_ON_401_AND_302_REDIRECT_REFUSED_PASS")

        # 6. Cross-version interop: 0.7.0 Mac <-> REAL v0.6.0 Go relay (pinned HTTPS)
        port_060 = free_port()
        p_060 = start_relay(relay_060, port_060, auth, cert_ok, key_ok)
        try:
            out = run_driver(driver_bin, env, tmp, {
                "mode": "fallback_v060",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_060}",
                "pin": pin_ok,
            })
            assert "FALLBACK_V060_PASS" in out, out
            print("7. CROSS_VERSION_070_MAC_TO_060_RELAY_FALLBACK_PASS")
        finally:
            p_060.terminate()
            p_060.wait(timeout=3)

        # 6b. Cross-version interop: legacy 0.6.0-mode Mac (HTTPS long-poll) <-> 0.7.0 Go relay
        port_070_compat = free_port()
        p_070_compat = start_relay(relay_070, port_070_compat, auth, cert_ok, key_ok)
        try:
            out = run_driver(driver_bin, env, tmp, {
                "mode": "legacy_mac_to_070",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_070_compat}",
                "pin": pin_ok,
            })
            assert "LEGACY_MAC_TO_070_PASS" in out, out
            print("7b. CROSS_VERSION_LEGACY_MAC_TO_070_RELAY_PASS")
        finally:
            p_070_compat.terminate()
            p_070_compat.wait(timeout=3)

        # 6c. Client-side heartbeat timeout detection (BOTH unpinned WS & pinned TLS WSS!)
        import base64
        for bh_tls in (False, True):
            bh_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            bh_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            bh_sock.bind(("127.0.0.1", 0))
            bh_port = bh_sock.getsockname()[1]
            bh_sock.listen(4)
            bh_ctx = None
            if bh_tls:
                bh_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                bh_ctx.load_cert_chain(str(cert_ok), str(key_ok))
            bh_stop = threading.Event()
            bh_conns: list[socket.socket] = []

            def blackhole_ws(sock=bh_sock, ctx=bh_ctx, stop=bh_stop, conns=bh_conns):
                sock.settimeout(0.2)
                while not stop.is_set():
                    try:
                        c, _ = sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        if ctx is not None:
                            c = ctx.wrap_socket(c, server_side=True)
                        conns.append(c)
                        c.settimeout(2.0)
                        raw = b""
                        while b"\r\n\r\n" not in raw:
                            chunk = c.recv(4096)
                            if not chunk:
                                break
                            raw += chunk
                        key = ""
                        for line in raw.decode("utf-8", errors="ignore").split("\r\n"):
                            if line.lower().startswith("sec-websocket-key:"):
                                key = line.split(":", 1)[1].strip()
                        if key:
                            accept = base64.b64encode(
                                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                            ).decode()
                            resp = (
                                "HTTP/1.1 101 Switching Protocols\r\n"
                                "Upgrade: websocket\r\n"
                                "Connection: Upgrade\r\n"
                                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                            ).encode()
                            c.sendall(resp)
                            # Intentionally never send Pong frames; keep socket open until test ends.
                    except OSError:
                        try:
                            c.close()
                        except OSError:
                            pass

            bh_thread = threading.Thread(target=blackhole_ws, daemon=True)
            bh_thread.start()
            try:
                out = run_driver(driver_bin, env, tmp, {
                    "mode": "heartbeat_timeout",
                    "token": token,
                    "auth": auth,
                    "url": f"{'https' if bh_tls else 'http'}://127.0.0.1:{bh_port}",
                    "pin": pin_ok if bh_tls else "",
                })
                assert "HEARTBEAT_TIMEOUT_PASS" in out, out
            finally:
                bh_stop.set()
                for c in bh_conns:
                    try:
                        c.close()
                    except OSError:
                        pass
                bh_sock.close()
                bh_thread.join(timeout=2)
        print("7c. CLIENT_HEARTBEAT_TIMEOUT_RECOVERY_BOTH_PATHS_PASS")

        # 7. Multi-node racing + dedup + sequential burst latest-wins
        port_a = free_port()
        port_b = free_port()
        p_a = start_relay(relay_070, port_a, auth, cert_ok, key_ok)
        p_b = start_relay(relay_070, port_b, auth, cert_ok, key_ok)
        try:
            out = run_driver(driver_bin, env, tmp, {
                "mode": "multi_node_race",
                "token": token,
                "auth": auth,
                "urlA": f"https://127.0.0.1:{port_a}",
                "pinA": pin_ok,
                "urlB": f"https://127.0.0.1:{port_b}",
                "pinB": pin_ok,
            })
            assert "MULTI_NODE_RACE_PASS" in out, out
            print("8. MULTI_NODE_RACE_AND_LATEST_WINS_PASS")
        finally:
            p_a.terminate()
            p_b.terminate()
            p_a.wait(timeout=3)
            p_b.wait(timeout=3)

        # 8. Disconnect + relay restart + network-switch fast wakeup reconnect
        port_rec = free_port()
        ctrl = tmp / "rec_ctrl"
        p_rec = start_relay(relay_070, port_rec, auth, cert_ok, key_ok)
        restarted_proc = None
        try:
            cfg_rec = tmp / "cfg-rec.json"
            cfg_rec.write_text(json.dumps({
                "mode": "reconnect_and_net_switch",
                "token": token,
                "auth": auth,
                "url": f"https://127.0.0.1:{port_rec}",
                "pin": pin_ok,
                "ctrl_file": str(ctrl),
            }), encoding="utf-8")
            drv = subprocess.Popen([str(driver_bin), str(cfg_rec)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.time() + 10.0
            while not Path(str(ctrl) + ".ready1").exists() and time.time() < deadline:
                time.sleep(0.05)
            assert Path(str(ctrl) + ".ready1").exists(), "driver did not reach initial WSS"

            # Kill relay to simulate abrupt link/server drop.
            p_rec.terminate()
            p_rec.wait(timeout=3)
            time.sleep(0.35)

            # Restart relay on same port and signal driver to invoke notifyNetworkChanged.
            restarted_proc = start_relay(relay_070, port_rec, auth, cert_ok, key_ok)
            Path(str(ctrl) + ".restarted").write_text("1\n", encoding="utf-8")

            stdout, stderr = drv.communicate(timeout=20)
            assert drv.returncode == 0 and "RECONNECT_NET_SWITCH_PASS" in stdout, (drv.returncode, stdout, stderr)
            print("9.", [l for l in stdout.splitlines() if "RECONNECT_NET_SWITCH_PASS" in l][0])
        finally:
            if p_rec.poll() is None:
                p_rec.terminate()
                p_rec.wait(timeout=3)
            if restarted_proc is not None and restarted_proc.poll() is None:
                restarted_proc.terminate()
                restarted_proc.wait(timeout=3)

    print("ALL_WS_E2E_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
