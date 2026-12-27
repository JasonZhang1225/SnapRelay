#!/usr/bin/env python3
"""Isolated unattended security & protocol test suite for SnapRelay Mac receiver.

Safety guarantees:
- Runs exclusively with a temporary HOME directory (never reads ~/.snaprelay).
- Generates an ephemeral self-signed certificate inside the temp directory (no Keychain).
- Replaces clipboardWriter with an in-memory mock (never touches NSPasteboard.general).
- Does not import or invoke Bluetooth APIs or launch any GUI app.
- Binds ephemeral ports strictly on 127.0.0.1.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import select
import ssl
import subprocess
import tempfile
import threading
import time
import uuid

MAC_DIR = Path(__file__).resolve().parents[1]

SWIFT_HARNESS = r'''
import Foundation
import Network
import Security
import AppKit

// Minimal in-memory 1x1 PNG generator (no ImageMagick / no external files).
func tinyPNG(r: UInt8, g: UInt8, b: UInt8) -> Data {
  let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: 2, pixelsHigh: 2, bitsPerSample: 8,
    samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
  for y in 0..<2 {
    for x in 0..<2 {
      rep.setColor(NSColor(srgbRed: CGFloat(r)/255, green: CGFloat(g)/255, blue: CGFloat(b)/255, alpha: 1), atX: x, y: y)
    }
  }
  return rep.representation(using: .png, properties: [:])!
}

func assertEq<T: Equatable>(_ a: T, _ b: T, _ msg: String, line: Int = #line) {
  if a != b {
    fputs("FAIL line \(line): \(msg) got=\(a) expected=\(b)\n", stderr)
    exit(1)
  }
}

func assertTrue(_ cond: Bool, _ msg: String, line: Int = #line) {
  if !cond {
    fputs("FAIL line \(line): \(msg)\n", stderr)
    exit(1)
  }
}

func testUnitComponents(tmpDir: URL) throws {
  // 1. Constant-time compare & loopback detection
  assertTrue(timingSafeEqual("abcdef", "abcdef"), "timingSafeEqual identical")
  assertTrue(!timingSafeEqual("abcdef", "abcdeg"), "timingSafeEqual diff")
  assertTrue(!timingSafeEqual("abc", "abcd"), "timingSafeEqual length diff")
  assertTrue(isLoopbackHost("127.0.0.1"), "loopback v4")
  assertTrue(isLoopbackHost("::1"), "loopback v6")
  assertTrue(isLoopbackHost("[::1]"), "loopback v6 brackets")
  assertTrue(!isLoopbackHost("localhost"), "localhost rejected as ambiguous")
  assertTrue(!isLoopbackHost("0.0.0.0"), "wildcard rejected")
  assertTrue(!isLoopbackHost("192.0.2.10"), "public rejected")

  // 2. RelayConfig URL hardening
  let okHttps = try RelayConfig(name: "Pub", url: "https://relay.example.invalid/").normalized()
  assertEq(okHttps.url, "https://relay.example.invalid", "trailing slash trimmed")
  _ = try RelayConfig(name: "Loop4", url: "http://127.0.0.1:18770").normalized()
  _ = try RelayConfig(name: "Loop6", url: "http://[::1]:18770").normalized()
  for bad in [
    "http://relay.example.invalid",
    "ftp://relay.example.invalid",
    "https://user:pass@relay.example.invalid",
    "https://relay.example.invalid?x=1",
    "https://relay.example.invalid#frag",
    "https://relay.example.invalid/../escape",
  ] {
    let failed = (try? RelayConfig(name: "Bad", url: bad).normalized()) == nil
    assertTrue(failed, "RelayConfig should reject \(bad)")
  }
  let badPin = (try? RelayConfig(name: "BadPin", url: "http://127.0.0.1:18770", pin: String(repeating: "a", count: 64)).normalized()) == nil
  assertTrue(badPin, "RelayConfig should reject pin on http")

  // 3. Anonymous Bonjour default & custom alias preservation
  defaults.removeObject(forKey: "receiverAlias")
  let p = Pairing()
  assertTrue(p.name.hasPrefix("SnapRelay-"), "default Bonjour alias should be anonymous, got \(p.name)")
  let savedId = p.id
  p.setAlias("Studio Desk")
  assertEq(p.name, "Studio Desk", "custom alias set")
  assertEq(p.id, savedId, "receiverID preserved on alias change")
  p.setAlias("")
  assertTrue(p.name.hasPrefix("SnapRelay-"), "empty alias reverts to anonymous")

  // 4. Pairing one-time code, SR-03 no-code non-lockout & per-source rate limiting
  p.resetRateLimitForTesting()
  let base = Date(timeIntervalSince1970: 1_700_000_000)
  // SR-03: no active pairing code must never accumulate failures or lock pairing.
  for _ in 0..<10 {
    assertEq(p.redeem("Bearer wrong", source: "192.0.2.50", now: base), .unauthorized, "no active code stays unauthorized")
  }
  let firstCode = p.issue()
  let secondCode = p.issue()
  assertTrue(firstCode.count == 64 && secondCode.count == 64, "pairing code 64-hex random")
  assertEq(p.redeem("Bearer " + firstCode), .unauthorized, "old code revoked")
  p.resetRateLimitForTesting()
  for _ in 0..<4 {
    assertEq(p.redeem("Bearer wrong", source: "192.0.2.50", now: base), .unauthorized, "wrong attempt unauthorized")
  }
  assertEq(p.redeem("Bearer wrong", source: "192.0.2.50", now: base), .rateLimited, "5th failure locks offending source")
  assertEq(p.redeem("Bearer " + secondCode, source: "192.0.2.50", now: base.addingTimeInterval(10)), .rateLimited, "locked source rejects valid code")
  // Other LAN source must NOT be locked out and active code remains usable (SR-03).
  assertTrue(p.code != nil, "single source lockout must not revoke active code")
  if case .ok = p.redeem("Bearer " + secondCode, source: "192.0.2.51", now: base.addingTimeInterval(10)) {
    // ok
  } else {
    assertTrue(false, "legitimate source should still redeem active code")
  }
  // Issuing a new code resets lockout even for the previously locked source.
  let thirdCode = p.issue()
  if case .ok = p.redeem("Bearer " + thirdCode, source: "192.0.2.50", now: base.addingTimeInterval(12)) {
    // ok
  } else {
    assertTrue(false, "issue() should clear prior lockout")
  }
  assertEq(p.redeem("Bearer " + thirdCode, source: "192.0.2.50", now: base.addingTimeInterval(13)), .unauthorized, "replayed one-time code rejected")

  // 5. DeliveryCoordinator: decode failure, clipboard failure, out-of-order, restart replay, coalescing, skew, bounds
  let stateFile = tmpDir.appendingPathComponent("delivery_state.json")
  let dc = DeliveryCoordinator(stateFile: stateFile, maxClients: 2, maxRecentIDs: 4, maxSkewMs: 60_000, clientIdleEvictionMs: 1_000)
  let c1 = UUID()
  let nowMs: Int64 = 1_700_000_000_000

  // Decode failure on seq 10 MUST NOT bump committed watermark -> seq 9 and retry of seq 10 both succeed!
  guard case .proceed(let r10Fail) = dc.reserve(id: "00000000-0000-4000-8000-000000000010", client: c1, seq: 10, tsMs: nowMs, order: 1, nowMs: nowMs) else {
    fatalError("expected proceed r10Fail")
  }
  dc.abort(r10Fail, status: 415, message: "Invalid image")
  guard case .proceed(let r9) = dc.reserve(id: "00000000-0000-4000-8000-000000000009", client: c1, seq: 9, tsMs: nowMs, order: 2, nowMs: nowMs) else {
    fatalError("expected seq 9 still accepted after seq 10 decode failure")
  }
  let (s9, m9) = dc.commit(r9, width: 10, height: 10, nowMs: nowMs) { true }
  assertEq(s9, 200, "seq 9 committed")
  assertTrue(m9.hasPrefix("Copied "), "seq 9 copied")

  // Clipboard failure on seq 10 MUST NOT bump watermark -> retry of seq 10 succeeds!
  guard case .proceed(let r10ClipFail) = dc.reserve(id: "00000000-0000-4000-8000-000000000010", client: c1, seq: 10, tsMs: nowMs, order: 3, nowMs: nowMs) else {
    fatalError("expected retry of seq 10 after decode failure")
  }
  let (s10Fail, _) = dc.commit(r10ClipFail, width: 10, height: 10, nowMs: nowMs) { false }
  assertEq(s10Fail, 500, "clipboard failure returns 500")

  // Duplicate in-flight race coalescing
  var coalescedResult: (Int, String)?
  guard case .proceed(let r10Win) = dc.reserve(id: "00000000-0000-4000-8000-000000000010", client: c1, seq: 10, tsMs: nowMs, order: 4, nowMs: nowMs) else {
    fatalError("expected retry of seq 10 after clipboard failure")
  }
  let dupDecision = dc.reserve(id: "00000000-0000-4000-8000-000000000010", client: c1, seq: 10, tsMs: nowMs, order: 5, nowMs: nowMs) { s, m in
    coalescedResult = (s, m)
  }
  if case .coalesced = dupDecision {} else { assertTrue(false, "expected coalesced") }
  let (s10Ok, _) = dc.commit(r10Win, width: 20, height: 20, nowMs: nowMs) { true }
  assertEq(s10Ok, 200, "seq 10 committed")
  assertEq(coalescedResult?.0, 200, "coalesced waiter got 200")
  assertEq(coalescedResult?.1, "Skipped", "coalesced waiter got idempotent Skipped")

  // Stale older seq after seq 10 committed rejected
  if case .stale = dc.reserve(id: "00000000-0000-4000-8000-000000000008", client: c1, seq: 8, tsMs: nowMs, order: 6, nowMs: nowMs) {} else {
    assertTrue(false, "expected seq 8 stale")
  }
  // Restart replay check via reload from disk
  let dcReloaded = DeliveryCoordinator(stateFile: stateFile, maxClients: 2, maxRecentIDs: 4, maxSkewMs: 60_000, clientIdleEvictionMs: 1_000)
  if case .duplicateCommitted = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000010", client: c1, seq: 10, tsMs: nowMs, order: 1, nowMs: nowMs) {} else {
    assertTrue(false, "expected replay after restart rejected as duplicate")
  }
  if case .stale = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000007", client: c1, seq: 7, tsMs: nowMs, order: 2, nowMs: nowMs) {} else {
    assertTrue(false, "expected stale seq after restart rejected")
  }
  // Clock skew rejected
  if case .rejected(let code, _) = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000011", client: c1, seq: 11, tsMs: nowMs - 120_000, order: 3, nowMs: nowMs) {
    assertEq(code, 400, "clock skew returns 400")
  } else { assertTrue(false, "expected clock skew rejection") }

  // Bounded client table: full non-idle rejects 3rd client; idle eviction raises evictedFloorSeq
  let c2 = UUID(); let c3 = UUID()
  guard case .proceed(let rc2) = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000020", client: c2, seq: 15, tsMs: nowMs, order: 4, nowMs: nowMs) else {
    fatalError("expected c2 proceed")
  }
  _ = dcReloaded.commit(rc2, width: 1, height: 1, nowMs: nowMs) { true }
  if case .rejected(let code, _) = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000030", client: c3, seq: 20, tsMs: nowMs, order: 5, nowMs: nowMs) {
    assertEq(code, 503, "active client table full returns 503")
  } else { assertTrue(false, "expected 503 when client table full") }
  // After idle window passes, c1 (highWater=10) may be evicted raising evictedFloorSeq=10 -> stale seq 9 still rejected!
  let laterMs = nowMs + 5_000
  guard case .proceed(let rc3) = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000031", client: c3, seq: 20, tsMs: laterMs, order: 6, nowMs: laterMs) else {
    fatalError("expected c3 proceed after idle eviction")
  }
  _ = dcReloaded.commit(rc3, width: 1, height: 1, nowMs: laterMs) { true }
  if case .stale = dcReloaded.reserve(id: "00000000-0000-4000-8000-000000000099", client: c1, seq: 9, tsMs: laterMs, order: 7, nowMs: laterMs) {} else {
    assertTrue(false, "expected evicted client stale seq rejected by evictedFloorSeq")
  }

  // 6. BluetoothFrameParser: split chunks, coalesced frames, invalid length, budget cap, timeout
  let btBudget = BufferBudget(limit: 128)
  let parser = BluetoothFrameParser(maxFrameBytes: 64, frameTimeout: 1.0, budget: btBudget)
  func frame(_ s: String) -> Data {
    let b = Data(s.utf8)
    var out = Data()
    var n = UInt32(b.count).bigEndian
    withUnsafeBytes(of: &n) { out.append(contentsOf: $0) }
    out.append(b)
    return out
  }
  let combined = frame("hello") + frame("world!")
  let p1 = try parser.append(combined.prefix(3), now: 10.0)
  assertEq(p1.count, 0, "split header yields no frames")
  let p2 = try parser.append(combined.dropFirst(3), now: 10.2)
  assertEq(p2.count, 2, "coalesced chunk yields 2 frames")
  assertEq(String(decoding: p2[0], as: UTF8.self), "hello", "frame 1")
  assertEq(String(decoding: p2[1], as: UTF8.self), "world!", "frame 2")
  assertEq(btBudget.used, 0, "budget released after frames")

  // Timeout check
  _ = try parser.append(Data([0, 0, 0, 10, 1, 2]), now: 20.0)
  assertTrue(!parser.checkTimeout(now: 20.5), "not timed out yet")
  assertTrue(parser.checkTimeout(now: 21.1), "timed out after 1s")
  var sawTimeout = false
  do { _ = try parser.append(Data([3]), now: 21.2) } catch BluetoothFrameParser.ParseError.incompleteFrameTimeout { sawTimeout = true }
  assertTrue(sawTimeout, "expected incompleteFrameTimeout")
  assertEq(btBudget.used, 0, "budget released after timeout")

  // Oversized length rejected
  var sawInvalid = false
  do { _ = try parser.append(Data([0, 0, 1, 0]), now: 30.0) } catch BluetoothFrameParser.ParseError.invalidLength { sawInvalid = true }
  assertTrue(sawInvalid, "expected invalidLength")
  assertEq(btBudget.used, 0, "budget released after invalidLength")

  // 7. SR1 envelope round-trip + wrong token + tamper
  let tok = String(repeating: "ab", count: 32)
  let sealed = try SecureEnvelope.seal(header: ["kind": "health"], payload: Data("ok".utf8), token: tok)
  let (hdr, body) = try SecureEnvelope.open(sealed, token: tok)
  assertEq(hdr["kind"] as? String, "health", "SR1 header")
  assertEq(body, Data("ok".utf8), "SR1 body")
  assertTrue((try? SecureEnvelope.open(sealed, token: String(repeating: "cd", count: 32))) == nil, "SR1 wrong token")
  var tampered = sealed
  tampered[tampered.count - 1] ^= 0xff
  assertTrue((try? SecureEnvelope.open(tampered, token: tok)) == nil, "SR1 tamper")

  // 7b. SR-04: PinnedHTTPClient.parseChunked rejects integer-overflow chunk sizes safely.
  let overflowPayload = Data("1\r\na\r\n7fffffffffffffff\r\n".utf8)
  assertTrue(PinnedHTTPClient.parseChunked(overflowPayload, maxBody: 1024) == nil, "SR-04 overflow chunk must return nil")
  let hugeHexPayload = Data("ffffffffffffffffffffffff\r\n".utf8)
  assertTrue(PinnedHTTPClient.parseChunked(hugeHexPayload, maxBody: 1024) == nil, "SR-04 huge hex chunk must return nil")
  let okChunked = Data("5\r\nhello\r\n0\r\n\r\n".utf8)
  assertEq(PinnedHTTPClient.parseChunked(okChunked, maxBody: 1024), Data("hello".utf8), "valid chunked parses")

  // 8. Redirect refusal test via RelaySessionDelegate (pinned & unpinned)
  let dPinned = RelaySessionDelegate(host: "127.0.0.1", pin: String(repeating: "a", count: 64))
  let dUnpinned = RelaySessionDelegate(host: "127.0.0.1", pin: "")
  let fakeResp = HTTPURLResponse(url: URL(string: "https://127.0.0.1/x")!, statusCode: 302, httpVersion: nil, headerFields: ["Location": "https://evil.invalid"])!
  let dummyTask = URLSession.shared.dataTask(with: URL(string: "https://127.0.0.1/x")!)
  for del in [dPinned, dUnpinned] {
    var redirected: URLRequest? = URLRequest(url: URL(string: "https://evil.invalid")!)
    del.urlSession(URLSession.shared, task: dummyTask, willPerformHTTPRedirection: fakeResp, newRequest: redirected!) { req in
      redirected = req
    }
    assertTrue(redirected == nil, "RelaySessionDelegate must refuse redirect")
  }
  dummyTask.cancel()

  print("SWIFT_UNIT_PASS")
}

@main
struct SecuritySuite {
  static func main() throws {
    signal(SIGPIPE, SIG_IGN)
    setbuf(stdout, nil)
    let tmpDir = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
    // Inject mock clipboard sink — NEVER write to NSPasteboard.general.
    var mockClipboard = [Data]()
    clipboardWriter = { png in
      mockClipboard.append(png)
      return true
    }
    try testUnitComponents(tmpDir: tmpDir)

    if CommandLine.arguments.contains("--unit-only") {
      return
    }

    // Start ephemeral loopback server for LAN + TS-TLS + rejected plaintext TS.
    token = String(repeating: "12", count: 32)
    DeliveryCoordinator.shared.resetForTesting()
    Pairing.shared.resetRateLimitForTesting()
    Pairing.relaysProvider = { [["id": "r1", "name": "NodeA", "url": "https://relay.example.invalid", "auth": "", "pin": "", "enabled": true, "priority": 0]] }
    let code = Pairing.shared.issue()
    let (lan, pin) = try lanParameters("192.168.1.1")
    let (tsTls, tsPin) = try lanParameters("100.64.0.1", tailscale: true)
    precondition(pin == tsPin)
    var ready = Set<String>()
    var listeners = [NWListener]()
    let pipe = FileHandle(fileDescriptor: Int32(CommandLine.arguments[1])!)
    for (key, params) in [("LAN", lan), ("TS-TLS", tsTls), ("TS", NWParameters.tcp)] {
      params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
      let listener = try NWListener(using: params)
      listeners.append(listener)
      listener.newConnectionHandler = { _ = Request($0, key) }
      listener.stateUpdateHandler = { state in
        if case .failed = state { exit(2) }
        guard case .ready = state else { return }
        ready.insert(key)
        guard ready.count == 3 else { return }
        var info: [String: String] = ["pin": pin, "code": code, "token": token, "id": Pairing.shared.id]
        for (idx, route) in ["LAN", "TS-TLS", "TS"].enumerated() {
          info[route] = String(listeners[idx].port!.rawValue)
        }
        let png = tinyPNG(r: 20, g: 120, b: 220)
        info["png_hex"] = png.map { String(format: "%02x", $0) }.joined()
        if let payload = try? JSONEncoder().encode(info) {
          pipe.write(payload + Data([10]))
        }
      }
      listener.start(queue: .main)
    }
    RunLoop.main.run()
  }
}
'''


def make_isolated_home(tmp: Path) -> None:
    snap_dir = tmp / ".snaprelay"
    snap_dir.mkdir(parents=True, mode=0o700)
    # Generate isolated test cert with random passphrase in lan.pass (no Keychain!).
    (snap_dir / "lan.pass").write_text("test-only-passphrase-0123456789\n", encoding="utf-8")
    os.chmod(snap_dir / "lan.pass", 0o600)
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
            "-days", "7", "-sha256",
            "-keyout", str(snap_dir / "key.pem"),
            "-out", str(snap_dir / "cert.pem"),
            "-subj", "/CN=SnapRelay-Test",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "/usr/bin/openssl", "pkcs12", "-export",
            "-in", str(snap_dir / "cert.pem"),
            "-inkey", str(snap_dir / "key.pem"),
            "-out", str(snap_dir / "lan.p12"),
            "-passout", f"file:{snap_dir / 'lan.pass'}",
            "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def req(route: str, port: int, pin: str, method: str, path: str, headers: dict[str, str], body: bytes | None = None):
    if route == "TS":
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    else:
        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=4, context=ctx)
        conn.connect()
        got_pin = hashlib.sha256(conn.sock.getpeercert(True)).hexdigest()
        assert got_pin == pin, (route, got_pin, pin)
    try:
        conn.request(method, path, body, headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, resp.headers, data
    finally:
        conn.close()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="snaprelay-sec-") as td:
        tmp = Path(td)
        fake_home = tmp / "home"
        make_isolated_home(fake_home)
        env = os.environ.copy()
        env["HOME"] = str(fake_home)
        (fake_home / ".snaprelay-test-home").touch()
        env["SNAPRELAY_TEST_HOME"] = str(fake_home)

        harness = tmp / "SecuritySuite.swift"
        harness.write_text(SWIFT_HARNESS, encoding="utf-8")
        binary = tmp / "SecuritySuite"

        subprocess.run(
            [
                "swiftc", "-DLOCAL_TEST",
                "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift",
                str(harness),
                "-o", str(binary),
            ],
            cwd=MAC_DIR,
            check=True,
            env=env,
        )

        # Start server with pipe for fixture data.
        reader, writer = os.pipe()
        proc = subprocess.Popen([str(binary), str(writer), str(tmp)], pass_fds=[writer], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        os.close(writer)
        try:
            with os.fdopen(reader) as f:
                assert select.select([f], [], [], 10)[0], "Swift harness timed out"
                info = json.loads(f.readline())
            pin = info["pin"]
            code = info["code"]
            tok = info["token"]
            png = bytes.fromhex(info["png_hex"])
            lan_port = int(info["LAN"])
            ts_tls_port = int(info["TS-TLS"])
            ts_port = int(info["TS"])

            # Plaintext TS listener must refuse with 426 HTTPS required.
            st, _, _ = req("TS", ts_port, pin, "GET", "/health", {"Authorization": "Bearer " + tok})
            assert st == 426, f"expected plaintext TS 426, got {st}"

            # TS-TLS supports /pair, /health, /relays, /bench, /upload!
            st, _, body = req("TS-TLS", ts_tls_port, pin, "POST", "/pair", {"Authorization": "Bearer " + code})
            assert st == 200 and json.loads(body)["token"] == tok, (st, body)
            # Replay rejected on LAN.
            st, _, _ = req("LAN", lan_port, pin, "POST", "/pair", {"Authorization": "Bearer " + code})
            assert st == 401, f"replay should fail 401, got {st}"

            for route, port in [("LAN", lan_port), ("TS-TLS", ts_tls_port)]:
                st, hdrs, body = req(route, port, pin, "GET", "/health", {"Authorization": "Bearer " + tok})
                assert st == 200 and body == b"SnapRelay OK\n" and hdrs["X-Snap-Device"] == info["id"]
                st, _, _ = req(route, port, pin, "GET", "/health", {"Authorization": "Bearer wrong"})
                assert st == 401
                st, _, body = req(route, port, pin, "GET", "/relays", {"Authorization": "Bearer " + tok})
                assert st == 200 and json.loads(body)["relays"][0]["name"] == "NodeA"
                st, _, body = req(route, port, pin, "POST", "/bench", {"Authorization": "Bearer " + tok}, b"x" * 128)
                assert st == 200 and body == b"Bench OK\n"

            # Upload dedup & decode failure recovery over TS-TLS.
            client = str(uuid.uuid4())
            bad_id = str(uuid.uuid4())
            now_ms = str(int(time.time() * 1000))
            st, _, _ = req(
                "TS-TLS", ts_tls_port, pin, "POST", "/upload",
                {"Authorization": "Bearer " + tok, "X-Snap-Client": client, "X-Snap-Seq": "10", "X-Snap-Id": bad_id, "X-Snap-Ts": now_ms},
                b"not-a-valid-image",
            )
            assert st == 415, f"expected 415 for corrupt image, got {st}"
            # Earlier seq 9 must still succeed!
            id9 = str(uuid.uuid4())
            st, _, body = req(
                "TS-TLS", ts_tls_port, pin, "POST", "/upload",
                {"Authorization": "Bearer " + tok, "X-Snap-Client": client, "X-Snap-Seq": "9", "X-Snap-Id": id9, "X-Snap-Ts": now_ms},
                png,
            )
            assert st == 200 and body.startswith(b"Copied "), (st, body)
            # Retry of seq 10 with valid image succeeds; duplicate returns Skipped.
            st, _, body = req(
                "TS-TLS", ts_tls_port, pin, "POST", "/upload",
                {"Authorization": "Bearer " + tok, "X-Snap-Client": client, "X-Snap-Seq": "10", "X-Snap-Id": bad_id, "X-Snap-Ts": now_ms},
                png,
            )
            assert st == 200 and body.startswith(b"Copied "), (st, body)
            st, _, body = req(
                "LAN", lan_port, pin, "POST", "/upload",
                {"Authorization": "Bearer " + tok, "X-Snap-Client": client, "X-Snap-Seq": "10", "X-Snap-Id": bad_id, "X-Snap-Ts": now_ms},
                png,
            )
            assert st == 200 and body == b"Skipped\n", (st, body)
            # Excessive clock skew rejected with 400.
            st, _, _ = req(
                "LAN", lan_port, pin, "POST", "/upload",
                {"Authorization": "Bearer " + tok, "X-Snap-Client": client, "X-Snap-Seq": "11", "X-Snap-Id": str(uuid.uuid4()), "X-Snap-Ts": str(int(time.time() * 1000) - 3_600_000)},
                png,
            )
            assert st == 400, f"expected 400 clock skew, got {st}"
            # Verify DeliveryCoordinator state persisted inside temp HOME only.
            state_path = fake_home / ".snaprelay" / "delivery_state.json"
            assert state_path.is_file(), "expected persisted delivery_state.json in temp HOME"
            mode = state_path.stat().st_mode & 0o777
            assert mode == 0o600, f"expected 0600 permissions on delivery_state.json, got {oct(mode)}"

            print("MAC_TS_TLS_AND_DELIVERY_PASS")
        finally:
            proc.terminate()
            out, err = proc.communicate(timeout=5)
            assert b"SWIFT_UNIT_PASS" in out, (out.decode(errors="ignore"), err.decode(errors="ignore"))
            assert tok.encode() not in out and code.encode() not in out, "Secret leaked into logs!"
            print("MAC_LOG_REDACTION_PASS")

        # Test RelaySessionDelegate redirect refusal (and SR-05 boundedData streaming limit) against loopback server.
        redir_code = r'''
import Foundation
@main
struct RedirTestMain {
  static func main() async {
    let cfg = URLSessionConfiguration.ephemeral
    let del = RelaySessionDelegate(host: "127.0.0.1", pin: "")
    let sess = URLSession(configuration: cfg, delegate: del, delegateQueue: nil)
    let startURL = URL(string: CommandLine.arguments[1])!
    let bigURL = URL(string: CommandLine.arguments[2])!
    let resp = try! await del.boundedData(session: sess, request: URLRequest(url: startURL), maxBody: 1024)
    guard resp.statusCode == 302 else {
      fputs("expected unfollowed 302, got \(resp.statusCode)\n", stderr)
      exit(1)
    }
    var gotTooLarge = false
    do {
      _ = try await del.boundedData(session: sess, request: URLRequest(url: bigURL), maxBody: 1024)
    } catch PinnedHTTPError.responseTooLarge {
      gotTooLarge = true
    } catch {
      fputs("expected responseTooLarge, got \(error)\n", stderr)
      exit(1)
    }
    guard gotTooLarge else {
      fputs("boundedData failed to reject oversized stream\n", stderr)
      exit(1)
    }
    print("LIVE_REDIRECT_REFUSED_PASS")
  }
}
'''
        from http.server import BaseHTTPRequestHandler, HTTPServer

        hit_target = False

        class RedirHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                nonlocal hit_target
                if self.path == "/target":
                    hit_target = True
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"should-not-hit")
                elif self.path == "/big":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    # Stream without Content-Length exceeding maxBody=1024.
                    for _ in range(16):
                        try:
                            self.wfile.write(b"A" * 512)
                            self.wfile.flush()
                        except BrokenPipeError:
                            break
                else:
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{httpd.server_port}/target")
                    self.end_headers()

            def log_message(self, *args):
                pass

        httpd = HTTPServer(("127.0.0.1", 0), RedirHandler)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            r_src = tmp / "RedirTest.swift"
            r_bin = tmp / "RedirTest"
            r_src.write_text(redir_code, encoding="utf-8")
            subprocess.run(
                ["swiftc", "-DLOCAL_TEST", "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift", str(r_src), "-o", str(r_bin)],
                cwd=MAC_DIR,
                check=True,
                env=env,
            )
            r_out = subprocess.check_output(
                [str(r_bin), f"http://127.0.0.1:{httpd.server_port}/start", f"http://127.0.0.1:{httpd.server_port}/big"],
                env=env, text=True,
            )
            assert "LIVE_REDIRECT_REFUSED_PASS" in r_out and not hit_target
            print("LIVE_REDIRECT_AND_BOUNDED_READ_PASS")
        finally:
            httpd.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
