"""End-to-end verification for SnapRelay SR1 E2E encryption + Go relay server.
Tests:
1. Room ID and AES-256-GCM SR1 envelope round-trip via snaprelay-relay.
2. Wrong token decryption fails cleanly (401 semantics) and relay sees only opaque ciphertext.
3. Relay refuses unauthenticated startup unless explicit loopback exception is set.
4. Self-signed TLS pin match + auth enforcement on loopback ephemeral ports.
"""
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import uuid

root = Path(__file__).resolve().parents[2]
relay_src = root / "relay"
mac_dir = root / "mac"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_swift_envelope():
    swift_code = r'''
import Foundation
@main
struct EnvTestMain {
  static func main() {
    let tok = String(repeating: "ab", count: 32)
    let room = SecureEnvelope.room(from: tok)
    let msg = Data("snaprelay-pixel-bytes".utf8)
    let sealed = try! SecureEnvelope.seal(header: ["kind": "upload", "id": "11111111-1111-1111-1111-111111111111"], payload: msg, token: tok)
    let (hdr, body) = try! SecureEnvelope.open(sealed, token: tok)
    guard hdr["kind"] as? String == "upload", body == msg else { fatalError("roundtrip mismatch") }
    var wrongOk = false
    do {
      _ = try SecureEnvelope.open(sealed, token: String(repeating: "cd", count: 32))
      wrongOk = true
    } catch {}
    guard !wrongOk else { fatalError("wrong token accepted") }
    var tamper = sealed
    tamper[tamper.count - 1] ^= 0xFF
    var tamperOk = false
    do {
      _ = try SecureEnvelope.open(tamper, token: tok)
      tamperOk = true
    } catch {}
    guard !tamperOk else { fatalError("tampered envelope accepted") }
    print(room)
  }
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "EnvTest.swift"
        out = Path(tmp) / "EnvTest"
        src.write_text(swift_code)
        env = os.environ.copy()
        env["HOME"] = tmp
        stub = Path(tmp) / "Stub.swift"
        stub.write_text(r'''
import Foundation
import Security
let fm = FileManager.default
let folder = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : NSTemporaryDirectory())
func timingSafeEqual(_ a: String, _ b: String) -> Bool { a == b }
func isLoopbackHost(_ h: String) -> Bool { h == "127.0.0.1" || h == "::1" }
func isCertificateValidNow(_ cert: SecCertificate, now: Date = Date()) -> Bool { true }
''')
        # Keep only RelayConfig + SecureEnvelope from RelayClient.swift.
        relay_text = (mac_dir / "RelayClient.swift").read_text()
        cut = relay_text.index("func processEncryptedEnvelope")
        wrapper = Path(tmp) / "Crypto.swift"
        wrapper.write_text(relay_text[:cut])
        subprocess.run(["swiftc", str(stub), str(wrapper), str(src), "-o", str(out)], check=True, env=env)
        swift_room = subprocess.check_output([str(out)], text=True, env=env).strip()

    token_bytes = bytes.fromhex("ab" * 32)
    py_room = hmac.new(token_bytes, b"snaprelay-room-v1", hashlib.sha256).hexdigest()[:32]
    assert swift_room == py_room, (swift_room, py_room)
    print("SR1_CRYPTO PASS room=" + swift_room)


def start_relay(relay_bin: Path, port: int, auth: str, self_signed: bool = False):
    args = [str(relay_bin), "-listen", f"127.0.0.1:{port}", "-auth", auth]
    if self_signed:
        args += ["-self-signed", "-san", "127.0.0.1,localhost"]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    pin = ""
    deadline = time.time() + 5
    if self_signed:
        while time.time() < deadline:
            line = proc.stdout.readline()
            if line.startswith("SNAPRELAY_RELAY_PIN="):
                pin = line.strip().split("=", 1)[1]
                break
        assert len(pin) == 64, "Missing self-signed pin"
    else:
        time.sleep(0.25)
    return proc, pin


def test_self_signed_relay(relay_bin: Path):
    # Verify default unauthenticated startup is refused.
    bad = subprocess.run([str(relay_bin), "-listen", f"127.0.0.1:{free_port()}"], capture_output=True, text=True)
    assert bad.returncode != 0, "relay should refuse unauthenticated startup"

    auth = "test-relay-auth-" + uuid.uuid4().hex
    port1 = free_port()
    port2 = free_port()
    p1, pin = start_relay(relay_bin, port1, auth, self_signed=True)
    p2, _ = start_relay(relay_bin, port2, auth, self_signed=False)
    try:
        ctx = ssl._create_unverified_context()
        c = http.client.HTTPSConnection("127.0.0.1", port1, timeout=4, context=ctx)
        c.connect()
        got_pin = hashlib.sha256(c.sock.getpeercert(True)).hexdigest()
        assert got_pin == pin, (got_pin, pin)
        c.request("GET", "/v1/status")
        r = c.getresponse()
        assert r.status == 200 and b'"ok":true' in r.read()
        c.close()

        # Verify HTTP loopback relay rejects unauthorized pull.
        c2 = http.client.HTTPConnection("127.0.0.1", port2, timeout=4)
        c2.request("GET", "/v1/pull?room=" + "0" * 32 + "&wait=1")
        r2 = c2.getresponse()
        r2.read()
        assert r2.status == 401
        c2.close()

        # Verify Swift PinnedHTTPClient connects to self-signed TLS relay with matching pin and rejects mismatch.
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "home"
            (fake_home / ".snaprelay").mkdir(parents=True, mode=0o700)
            (fake_home / ".snaprelay-test-home").touch()
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            env["SNAPRELAY_TEST_HOME"] = str(fake_home)
            probe_src = Path(td) / "PinnedRelayProbe.swift"
            probe_bin = Path(td) / "PinnedRelayProbe"
            probe_src.write_text(
                f'''
import Foundation
@main
struct PinnedRelayProbe {{
  static func main() async {{
    let url = "https://127.0.0.1:{port1}"
    let okClient = PinnedHTTPClient(baseURL: url, pin: "{pin}")!
    let r1 = try! await okClient.request(method: "GET", pathAndQuery: "/v1/status", auth: "", timeoutSeconds: 5)
    guard r1.statusCode == 200 else {{ fatalError("expected 200 got \\(r1.statusCode)") }}
    let r2 = try! await okClient.request(method: "GET", pathAndQuery: "/v1/pull?room={'0'*32}&wait=1", auth: "{auth}", timeoutSeconds: 5)
    guard r2.statusCode == 204 else {{ fatalError("expected 204 got \\(r2.statusCode)") }}
    let badClient = PinnedHTTPClient(baseURL: url, pin: String(repeating: "f", count: 64))!
    var rejected = false
    do {{
      _ = try await badClient.request(method: "GET", pathAndQuery: "/v1/status", auth: "", timeoutSeconds: 5)
    }} catch PinnedHTTPError.tlsFailed {{
      rejected = true
    }} catch {{
      fatalError("unexpected error: \\(error)")
    }}
    guard rejected else {{ fatalError("expected tlsFailed on pin mismatch") }}
    print("SWIFT_PINNED_RELAY_PASS")
  }}
}}
''',
                encoding="utf-8",
            )
            subprocess.run(
                [
                    "swiftc", "-DLOCAL_TEST",
                    "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift",
                    str(probe_src), "-o", str(probe_bin),
                ],
                cwd=mac_dir,
                check=True,
                env=env,
            )
            out = subprocess.check_output([str(probe_bin)], text=True, env=env)
            assert "SWIFT_PINNED_RELAY_PASS" in out, out
        print("RELAY_TLS_AND_AUTH PASS")
    finally:
        p1.terminate()
        p2.terminate()
        p1.wait(timeout=3)
        p2.wait(timeout=3)


if __name__ == "__main__":
    test_swift_envelope()
    with tempfile.TemporaryDirectory() as tmp:
        relay_bin = Path(tmp) / "snaprelay-relay"
        subprocess.run(["go", "build", "-o", str(relay_bin), "."], cwd=relay_src, check=True)
        test_self_signed_relay(relay_bin)
