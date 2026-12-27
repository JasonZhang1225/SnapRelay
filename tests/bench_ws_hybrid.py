#!/usr/bin/env python3
"""Repeatable isolated local empirical benchmark: SnapRelay v0.6.0 HTTPS long-poll vs v0.7.0 WSS hybrid.

Safety & isolation guarantees:
- Compiles unmodified v0.6.0 relay + Mac client from git tag `v0.6.0` and v0.7.0 from current HEAD
  inside a temporary directory.
- Runs strictly with temporary HOME directories and an in-memory mock clipboardWriter.
- Uses ephemeral self-signed TLS certificates (SHA-256 leaf-pinned) on 127.0.0.1 only.
- Never touches ~/.snaprelay, real credentials, NSPasteboard, Bluetooth, or remote VPS hosts.
- Measures real wall-clock latency, exact wire bytes & TCP connection counts via a transparent
  TCP proxy, and real macOS kernel resource/energy counters via `proc_pid_rusage(RUSAGE_INFO_V4)`
  (no sudo required; no estimated/fabricated numbers).
"""
from __future__ import annotations

import argparse
from collections import deque
import ctypes
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import platform
import queue
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
MAC_DIR = ROOT / "mac"
RELAY_DIR = ROOT / "relay"


# ---------------------------------------------------------------------------
# macOS proc_pid_rusage (RUSAGE_INFO_V4) — zero-sudo kernel CPU/wakeup/energy
# ---------------------------------------------------------------------------
class _RUsageInfoV4(ctypes.Structure):
    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
        ("ri_cpu_time_qos_default", ctypes.c_uint64),
        ("ri_cpu_time_qos_maintenance", ctypes.c_uint64),
        ("ri_cpu_time_qos_background", ctypes.c_uint64),
        ("ri_cpu_time_qos_utility", ctypes.c_uint64),
        ("ri_cpu_time_qos_legacy", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_initiated", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_interactive", ctypes.c_uint64),
        ("ri_billed_system_time", ctypes.c_uint64),
        ("ri_serviced_system_time", ctypes.c_uint64),
        ("ri_logical_writes", ctypes.c_uint64),
        ("ri_lifetime_max_phys_footprint", ctypes.c_uint64),
        ("ri_instructions", ctypes.c_uint64),
        ("ri_cycles", ctypes.c_uint64),
        ("ri_billed_energy", ctypes.c_uint64),
        ("ri_serviced_energy", ctypes.c_uint64),
        ("ri_interval_max_phys_footprint", ctypes.c_uint64),
        ("ri_runnable_time", ctypes.c_uint64),
    ]


class _MachTimebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


_LIBSYS = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
_TB = _MachTimebase()
_LIBSYS.mach_timebase_info(ctypes.byref(_TB))
_MACH_TO_MS = (_TB.numer / _TB.denom) / 1e6


def read_rusage(pid: int) -> dict[str, float | int]:
    info = _RUsageInfoV4()
    rc = _LIBSYS.proc_pid_rusage(pid, 4, ctypes.byref(info))
    if rc != 0:
        raise RuntimeError(f"proc_pid_rusage({pid}) failed: rc={rc}")
    return {
        "user_ms": info.ri_user_time * _MACH_TO_MS,
        "sys_ms": info.ri_system_time * _MACH_TO_MS,
        "cpu_ms": (info.ri_user_time + info.ri_system_time) * _MACH_TO_MS,
        "pkg_idle_wkups": int(info.ri_pkg_idle_wkups),
        "interrupt_wkups": int(info.ri_interrupt_wkups),
        "billed_energy_raw": int(info.ri_billed_energy),
        "cycles": int(info.ri_cycles),
        "phys_footprint_kb": info.ri_phys_footprint / 1024.0,
    }


def delta_rusage(before: dict, after: dict) -> dict[str, float | int]:
    return {
        "user_ms": round(after["user_ms"] - before["user_ms"], 3),
        "sys_ms": round(after["sys_ms"] - before["sys_ms"], 3),
        "cpu_ms": round(after["cpu_ms"] - before["cpu_ms"], 3),
        "pkg_idle_wkups": int(after["pkg_idle_wkups"] - before["pkg_idle_wkups"]),
        "interrupt_wkups": int(after["interrupt_wkups"] - before["interrupt_wkups"]),
        "billed_energy_raw": int(after["billed_energy_raw"] - before["billed_energy_raw"]),
        "cycles": int(after["cycles"] - before["cycles"]),
        "phys_footprint_mb": round(after["phys_footprint_kb"] / 1024.0, 2),
    }


# ---------------------------------------------------------------------------
# Transparent TCP Metering & Optional Latency-Emulating Proxy
# ---------------------------------------------------------------------------
class MeterProxy:
    def __init__(self, target_host: str, target_port: int, one_way_ms: float = 0.0):
        self.target_host = target_host
        self.target_port = target_port
        self.one_way_sec = one_way_ms / 1000.0
        self._lock = threading.Lock()
        self.tx_bytes = 0  # client -> server
        self.rx_bytes = 0  # server -> client
        self.connections_opened = 0
        self.active_connections = 0
        self.peak_connections = 0
        self._blocking = False
        self._stop = threading.Event()
        self._active_sockets: set[socket.socket] = set()

        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = self._srv.getsockname()[1]
        self._srv.listen(64)
        self._srv.settimeout(0.2)
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def reset_stats(self) -> None:
        with self._lock:
            self.tx_bytes = 0
            self.rx_bytes = 0
            self.connections_opened = 0
            self.peak_connections = self.active_connections

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "tx_bytes": self.tx_bytes,
                "rx_bytes": self.rx_bytes,
                "total_bytes": self.tx_bytes + self.rx_bytes,
                "connections_opened": self.connections_opened,
                "active_connections": self.active_connections,
                "peak_connections": self.peak_connections,
            }

    def set_blocking(self, block: bool) -> None:
        with self._lock:
            self._blocking = block
            socks = list(self._active_sockets) if block else []
        if block:
            for s in socks:
                try:
                    # Force RST-like abrupt termination (SO_LINGER 0) to simulate sudden network drop.
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self.set_blocking(True)
        try:
            self._srv.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=2)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client_sock, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                if self._blocking:
                    client_sock.close()
                    continue
                self.connections_opened += 1
                self.active_connections += 1
                if self.active_connections > self.peak_connections:
                    self.peak_connections = self.active_connections
                self._active_sockets.add(client_sock)
            t = threading.Thread(target=self._handle_conn, args=(client_sock,), daemon=True)
            t.start()

    def _handle_conn(self, client_sock: socket.socket) -> None:
        server_sock = None
        try:
            if self.one_way_sec > 0:
                time.sleep(self.one_way_sec)
            server_sock = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
            server_sock.settimeout(None)
            client_sock.settimeout(None)
            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            server_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self._lock:
                if self._blocking:
                    client_sock.close()
                    server_sock.close()
                    return
                self._active_sockets.add(server_sock)

            t1 = threading.Thread(target=self._pipe, args=(client_sock, server_sock, True), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(server_sock, client_sock, False), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
            pass
        finally:
            with self._lock:
                self._active_sockets.discard(client_sock)
                if server_sock is not None:
                    self._active_sockets.discard(server_sock)
                self.active_connections = max(0, self.active_connections - 1)
            for s in (client_sock, server_sock):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def _pipe(self, src: socket.socket, dst: socket.socket, is_tx: bool) -> None:
        if self.one_way_sec <= 0:
            try:
                while not self._stop.is_set():
                    data = src.recv(65536)
                    if not data:
                        break
                    with self._lock:
                        if is_tx:
                            self.tx_bytes += len(data)
                        else:
                            self.rx_bytes += len(data)
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            return

        # Delay-preserving FIFO pipe: preserves byte order while adding propagation delay.
        q: queue.Queue[tuple[float, bytes] | None] = queue.Queue(maxsize=256)

        def writer():
            try:
                while True:
                    item = q.get()
                    if item is None:
                        break
                    due, payload = item
                    rem = due - time.monotonic()
                    if rem > 0:
                        time.sleep(rem)
                    dst.sendall(payload)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        wt = threading.Thread(target=writer, daemon=True)
        wt.start()
        try:
            while not self._stop.is_set():
                data = src.recv(65536)
                if not data:
                    break
                with self._lock:
                    if is_tx:
                        self.tx_bytes += len(data)
                    else:
                        self.rx_bytes += len(data)
                q.put((time.monotonic() + self.one_way_sec, data))
        except OSError:
            pass
        finally:
            q.put(None)
            wt.join(timeout=2)


# ---------------------------------------------------------------------------
# Helpers: Cert, Relay Build, Mac Receiver Harness, SR1 Sender
# ---------------------------------------------------------------------------
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_cert(tmp: Path) -> tuple[Path, Path, str]:
    cert = tmp / "bench.crt"
    key = tmp / "bench.key"
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "30",
            "-subj", "/CN=SnapRelay-Bench",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-addext", "extendedKeyUsage=serverAuth",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    der = subprocess.check_output(["/usr/bin/openssl", "x509", "-in", str(cert), "-outform", "DER"], stderr=subprocess.DEVNULL)
    return cert, key, hashlib.sha256(der).hexdigest()


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return round(s[0], 2)
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(s[int(k)], 2)
    return round(s[f] * (c - k) + s[c] * (k - f), 2)


def summarize_latencies(vals: list[float], failures: int, total: int) -> dict[str, float | int]:
    return {
        "n": total,
        "ok": len(vals),
        "failures": failures,
        "fail_rate_pct": round(100.0 * failures / max(1, total), 2),
        "p50_ms": percentile(vals, 50),
        "p95_ms": percentile(vals, 95),
        "mean_ms": round(statistics.mean(vals), 2) if vals else 0.0,
        "min_ms": round(min(vals), 2) if vals else 0.0,
        "max_ms": round(max(vals), 2) if vals else 0.0,
    }


MAC_BENCH_RUNNER = r'''
import AppKit
import Foundation

// Deterministic realistic ~300 KB PNG generator (runs only when --gen-png is passed).
func makeRealisticPNG(width: Int, height: Int) -> Data {
  let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height, bitsPerSample: 8,
    samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: width * 4, bitsPerPixel: 32)!
  var seed: UInt64 = 0x5EED1234ABCD9876
  if let ptr = rep.bitmapData {
    for y in 0..<height {
      for x in 0..<width {
        seed = seed &* 6364136223846793005 &+ 1442695040888963407
        let n = UInt8((seed >> 33) & 0x3F)
        let off = (y * width + x) * 4
        ptr[off] = UInt8((x * 255 / max(1, width)) & 0xFF) ^ n
        ptr[off + 1] = UInt8((y * 255 / max(1, height)) & 0xFF) ^ (n >> 1)
        ptr[off + 2] = UInt8(((x + y) * 127 / max(1, width + height)) & 0xFF) ^ (n & 0x1F)
        ptr[off + 3] = 255
      }
    }
  }
  return rep.representation(using: .png, properties: [:])!
}

@main
struct MacBenchRunner {
  static func main() {
    signal(SIGPIPE, SIG_IGN)
    setbuf(stdout, nil)

    if CommandLine.arguments.count >= 3 && CommandLine.arguments[1] == "--gen-png" {
      let outPath = CommandLine.arguments[2]
      let png = makeRealisticPNG(width: 520, height: 320)
      try! png.write(to: URL(fileURLWithPath: outPath))
      print("PNG_BYTES=\(png.count)")
      return
    }

    if CommandLine.arguments.count >= 4 && CommandLine.arguments[1] == "--seal-fixture" {
      // Pre-seal N envelopes or a health envelope using exact Swift SR1 CryptoKit implementation.
      let tok = CommandLine.arguments[2]
      let pngPath = CommandLine.arguments[3]
      let outDir = CommandLine.arguments[4]
      let count = Int(CommandLine.arguments[5])!
      let png = try! Data(contentsOf: URL(fileURLWithPath: pngPath))
      let clientID = UUID().uuidString.lowercased()
      let baseTs = Int64(Date().timeIntervalSince1970 * 1000)
      let health = try! SecureEnvelope.seal(header: ["kind": "health"], token: tok)
      try! health.write(to: URL(fileURLWithPath: outDir + "/health.sr1"))
      for i in 1...count {
        let env = try! SecureEnvelope.seal(
          header: ["kind": "upload", "id": UUID().uuidString.lowercased(), "client": clientID, "seq": Int64(i), "ts": baseTs + Int64(i)],
          payload: png, token: tok)
        try! env.write(to: URL(fileURLWithPath: outDir + "/img_\(i).sr1"))
      }
      print("SEALED count=\(count) room=\(SecureEnvelope.room(from: tok)) bytes=\(png.count)")
      return
    }

    // Receiver mode: --receive <token> <relayURL> <auth> <pin>
    token = CommandLine.arguments[2]
    let relayURL = CommandLine.arguments[3]
    let auth = CommandLine.arguments[4]
    let pin = CommandLine.arguments[5]

    DeliveryCoordinator.shared.resetForTesting()
    clipboardWriter = { _ in true }

    let relay = RelayConfig(id: "bench-node", name: "BenchRelay", url: relayURL, auth: auth, pin: pin, enabled: true, priority: 0)
    try! RelayStore.shared.upsert(relay)
    RelayStore.shared.start { false }

    // Background stdin command reader (for NET_WAKE or STOP).
    DispatchQueue.global(qos: .userInitiated).async {
      while let line = readLine() {
        let cmd = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if cmd == "STOP" {
          DispatchQueue.main.async {
            RelayStore.shared.shutdown()
            exit(0)
          }
          break
        }
        #if HAS_NET_NOTIFY
        if cmd == "NET_WAKE" {
          DispatchQueue.main.async {
            RelayStore.shared.notifyNetworkChanged(satisfied: true)
          }
        }
        #endif
      }
    }

    print("RECEIVER_READY pid=\(getpid())")
    RunLoop.main.run()
  }
}
'''


def build_artifacts(tmp: Path) -> dict[str, Path]:
    go_env = os.environ.copy()
    go_env["GOTOOLCHAIN"] = "local"

    # 1. Build real v0.6.0 relay from git tag v0.6.0
    r060_dir = tmp / "src-relay-060"
    r060_dir.mkdir()
    (r060_dir / "go.mod").write_bytes(subprocess.check_output(["git", "show", "v0.6.0:relay/go.mod"], cwd=ROOT))
    (r060_dir / "main.go").write_bytes(subprocess.check_output(["git", "show", "v0.6.0:relay/main.go"], cwd=ROOT))
    relay_060 = tmp / "relay-060"
    subprocess.run(["go", "build", "-o", str(relay_060), "."], cwd=r060_dir, check=True, env=go_env)

    # 2. Build v0.7.0 relay from working tree
    relay_070 = tmp / "relay-070"
    subprocess.run(["go", "build", "-o", str(relay_070), "."], cwd=RELAY_DIR, check=True, env=go_env)

    # 3. Build real v0.6.0 Mac receiver runner from git tag v0.6.0
    m060_dir = tmp / "src-mac-060"
    m060_dir.mkdir()
    for fname in ("DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift"):
        (m060_dir / fname).write_bytes(subprocess.check_output(["git", "show", f"v0.6.0:mac/{fname}"], cwd=ROOT))
    runner_src = tmp / "MacBenchRunner.swift"
    runner_src.write_text(MAC_BENCH_RUNNER, encoding="utf-8")

    arch = os.uname().machine
    mac_060 = tmp / "mac-060"
    subprocess.run(
        [
            "swiftc", "-O", "-DLOCAL_TEST", "-parse-as-library",
            "-target", f"{arch}-apple-macosx26.0",
            "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift",
            str(runner_src), "-o", str(mac_060),
        ],
        cwd=m060_dir, check=True,
    )

    # 4. Build v0.7.0 Mac receiver runner from working tree
    mac_070 = tmp / "mac-070"
    subprocess.run(
        [
            "swiftc", "-O", "-DLOCAL_TEST", "-DHAS_NET_NOTIFY", "-parse-as-library",
            "-target", f"{arch}-apple-macosx26.0",
            "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift", "RelayClient.swift",
            str(runner_src), "-o", str(mac_070),
        ],
        cwd=MAC_DIR, check=True,
    )

    return {
        "relay_060": relay_060,
        "relay_070": relay_070,
        "mac_060": mac_060,
        "mac_070": mac_070,
    }


def make_isolated_env(home: Path) -> dict[str, str]:
    (home / ".snaprelay").mkdir(parents=True, mode=0o700, exist_ok=True)
    (home / ".snaprelay-test-home").touch()
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["SNAPRELAY_TEST_HOME"] = str(home)
    return env


def start_relay(bin_path: Path, port: int, auth: str, cert: Path, key: Path) -> subprocess.Popen:
    proc = subprocess.Popen(
        [str(bin_path), "-listen", f"127.0.0.1:{port}", "-auth", auth, "-cert", str(cert), "-key", str(key)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.02)
    proc.terminate()
    raise RuntimeError("relay startup timeout")


def start_mac(bin_path: Path, home: Path, token: str, relay_url: str, auth: str, pin: str) -> subprocess.Popen:
    env = make_isolated_env(home)
    proc = subprocess.Popen(
        [str(bin_path), "--receive", token, relay_url, auth, pin],
        env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    deadline = time.time() + 5.0
    ready = False
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        if "RECEIVER_READY" in line:
            ready = True
            break
    if not ready:
        proc.terminate()
        raise RuntimeError("Mac receiver did not become ready")
    # Drain stdout in background so pipe never blocks during burst transfers.
    def _drain():
        try:
            for _ in proc.stdout:
                pass
        except Exception:
            pass
    threading.Thread(target=_drain, daemon=True).start()
    return proc


def stop_mac(proc: subprocess.Popen) -> None:
    try:
        if proc.stdin:
            proc.stdin.write("STOP\n")
            proc.stdin.flush()
        proc.wait(timeout=3)
    except Exception:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()


def push_once(port: int, auth: str, room: str, payload: bytes, kind: str = "image", wait_sec: int = 10) -> tuple[int, float]:
    ctx = ssl._create_unverified_context()
    req_id = str(uuid.uuid4())
    t0 = time.perf_counter()
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=wait_sec + 4, context=ctx)
    try:
        conn.request(
            "POST",
            f"/v1/push?room={room}&req={req_id}&wait={wait_sec}",
            body=payload,
            headers={
                "Content-Type": "application/octet-stream",
                "X-Relay-Auth": auth,
                "X-Relay-Kind": kind,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        _ = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return resp.status, elapsed_ms
    except Exception:
        return 0, (time.perf_counter() - t0) * 1000.0
    finally:
        conn.close()


def wait_receiver_online(relay_port: int, auth: str, room: str, health_env: bytes, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, _ = push_once(relay_port, auth, room, health_env, kind="probe", wait_sec=3)
        if code == 200:
            return
        time.sleep(0.05)
    raise RuntimeError("receiver did not come online in time")


def run_profile(
    label: str,
    version: str,
    relay_bin: Path,
    mac_bin: Path,
    cert: Path,
    key: Path,
    pin: str,
    token: str,
    room: str,
    auth: str,
    health_env: bytes,
    img_envs: list[bytes],
    tmp: Path,
    one_way_ms: float,
    first_trials: int,
    cont_count: int,
    idle_seconds: int,
    recover_trials: int,
) -> dict:
    print(f"\n=== Running {version} [{label}] (one_way={one_way_ms}ms / RTT={one_way_ms*2:.0f}ms) ===", flush=True)
    relay_port = free_port()
    relay_proc = start_relay(relay_bin, relay_port, auth, cert, key)
    proxy = MeterProxy("127.0.0.1", relay_port, one_way_ms=one_way_ms)
    relay_url = f"https://127.0.0.1:{proxy.port}"

    try:
        # 1. First-image latency (N independent fresh receiver sessions -> first image push)
        first_vals: list[float] = []
        first_fail = 0
        for i in range(first_trials):
            h = tmp / f"home-{version}-{label}-first-{i}"
            m = start_mac(mac_bin, h, token, relay_url, auth, pin)
            try:
                wait_receiver_online(relay_port, auth, room, health_env)
                # Push the first real image on a fresh receiver session.
                code, ms = push_once(relay_port, auth, room, img_envs[i], kind="image", wait_sec=12)
                if code == 200:
                    first_vals.append(ms)
                else:
                    first_fail += 1
            finally:
                stop_mac(m)
        first_summary = summarize_latencies(first_vals, first_fail, first_trials)
        print(f"  first_image: P50={first_summary['p50_ms']}ms P95={first_summary['p95_ms']}ms fail={first_summary['failures']}/{first_trials}", flush=True)

        # 2. Continuous transfer (N back-to-back images on persistent session) + CPU/energy/conns
        h_main = tmp / f"home-{version}-{label}-main"
        mac_proc = start_mac(mac_bin, h_main, token, relay_url, auth, pin)
        try:
            wait_receiver_online(relay_port, auth, room, health_env)
            time.sleep(0.2)
            proxy.reset_stats()
            mac_ru0 = read_rusage(mac_proc.pid)
            rel_ru0 = read_rusage(relay_proc.pid)

            cont_vals: list[float] = []
            cont_fail = 0
            for i in range(cont_count):
                env_bytes = img_envs[first_trials + i]
                code, ms = push_once(relay_port, auth, room, env_bytes, kind="image", wait_sec=12)
                if code == 200:
                    cont_vals.append(ms)
                else:
                    cont_fail += 1

            mac_ru1 = read_rusage(mac_proc.pid)
            rel_ru1 = read_rusage(relay_proc.pid)
            cont_net = proxy.stats()
            cont_summary = summarize_latencies(cont_vals, cont_fail, cont_count)
            cont_summary["mac_to_relay_conns_opened"] = cont_net["connections_opened"]
            cont_summary["mac_to_relay_total_bytes"] = cont_net["total_bytes"]
            cont_summary["mac_rusage"] = delta_rusage(mac_ru0, mac_ru1)
            cont_summary["relay_rusage"] = delta_rusage(rel_ru0, rel_ru1)
            print(
                f"  continuous ({cont_count}): P50={cont_summary['p50_ms']}ms P95={cont_summary['p95_ms']}ms "
                f"fail={cont_summary['failures']}/{cont_count} conns={cont_net['connections_opened']} "
                f"mac_cpu={cont_summary['mac_rusage']['cpu_ms']}ms",
                flush=True,
            )

            # 3. Idle traffic, connection count, and kernel CPU/wakeup/energy over `idle_seconds`
            time.sleep(0.5)
            proxy.reset_stats()
            idle_mac0 = read_rusage(mac_proc.pid)
            idle_rel0 = read_rusage(relay_proc.pid)
            t_idle_start = time.monotonic()
            time.sleep(idle_seconds)
            actual_idle = time.monotonic() - t_idle_start
            idle_mac1 = read_rusage(mac_proc.pid)
            idle_rel1 = read_rusage(relay_proc.pid)
            idle_net = proxy.stats()
            idle_summary = {
                "duration_sec": round(actual_idle, 2),
                "tx_bytes": idle_net["tx_bytes"],
                "rx_bytes": idle_net["rx_bytes"],
                "total_bytes": idle_net["total_bytes"],
                "bytes_per_min": round(idle_net["total_bytes"] * 60.0 / actual_idle, 1),
                "connections_opened": idle_net["connections_opened"],
                "active_connections_end": idle_net["active_connections"],
                "peak_connections": idle_net["peak_connections"],
                "mac_rusage": delta_rusage(idle_mac0, idle_mac1),
                "relay_rusage": delta_rusage(idle_rel0, idle_rel1),
            }
            print(
                f"  idle ({idle_seconds}s): bytes={idle_net['total_bytes']} ({idle_summary['bytes_per_min']} B/min) "
                f"new_conns={idle_net['connections_opened']} active={idle_net['active_connections']} "
                f"mac_cpu={idle_summary['mac_rusage']['cpu_ms']}ms "
                f"mac_wkups={idle_summary['mac_rusage']['interrupt_wkups']}/{idle_summary['mac_rusage']['pkg_idle_wkups']} "
                f"mac_energy_raw={idle_summary['mac_rusage']['billed_energy_raw']}",
                flush=True,
            )

            # 4. Network interruption recovery (passive backoff, plus NWPathMonitor wakeup for 0.7.0)
            def measure_recovery(send_net_wake: bool) -> dict:
                rec_vals: list[float] = []
                rec_fail = 0
                for _ in range(recover_trials):
                    wait_receiver_online(relay_port, auth, room, health_env, timeout=10.0)
                    time.sleep(0.15)
                    # Abruptly sever active Mac <-> Relay TCP socket and block for 500 ms.
                    proxy.set_blocking(True)
                    time.sleep(0.5)
                    t_restore = time.perf_counter()
                    proxy.set_blocking(False)
                    if send_net_wake and mac_proc.stdin:
                        mac_proc.stdin.write("NET_WAKE\n")
                        mac_proc.stdin.flush()
                    # Poll until first end-to-end encrypted health probe succeeds (200).
                    recovered = False
                    deadline = time.perf_counter() + 12.0
                    while time.perf_counter() < deadline:
                        code, _ = push_once(relay_port, auth, room, health_env, kind="probe", wait_sec=2)
                        if code == 200:
                            rec_vals.append((time.perf_counter() - t_restore) * 1000.0)
                            recovered = True
                            break
                        time.sleep(0.05)
                    if not recovered:
                        rec_fail += 1
                return summarize_latencies(rec_vals, rec_fail, recover_trials)

            recovery_passive = measure_recovery(send_net_wake=False)
            print(f"  recovery_passive: P50={recovery_passive['p50_ms']}ms P95={recovery_passive['p95_ms']}ms fail={recovery_passive['failures']}/{recover_trials}", flush=True)
            recovery_net_wake = None
            if version == "0.7.0":
                recovery_net_wake = measure_recovery(send_net_wake=True)
                print(f"  recovery_net_wake: P50={recovery_net_wake['p50_ms']}ms P95={recovery_net_wake['p95_ms']}ms fail={recovery_net_wake['failures']}/{recover_trials}", flush=True)

            return {
                "version": version,
                "profile": label,
                "one_way_ms": one_way_ms,
                "emulated_rtt_ms": one_way_ms * 2,
                "first_image": first_summary,
                "continuous": cont_summary,
                "idle": idle_summary,
                "recovery_passive": recovery_passive,
                "recovery_net_wake": recovery_net_wake,
            }
        finally:
            stop_mac(mac_proc)
    finally:
        proxy.close()
        relay_proc.terminate()
        try:
            relay_proc.wait(timeout=3)
        except Exception:
            relay_proc.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="Local repeatable empirical benchmark: v0.6.0 HTTPS vs v0.7.0 WSS.")
    parser.add_argument("--first-trials", type=int, default=8)
    parser.add_argument("--cont-count", type=int, default=25)
    parser.add_argument("--idle-seconds", type=int, default=65)
    parser.add_argument("--recover-trials", type=int, default=5)
    parser.add_argument("--out-json", type=str, default="")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="snaprelay-bench-") as td:
        tmp = Path(td)
        bins = build_artifacts(tmp)
        cert, key, pin = gen_cert(tmp)
        token = "b2" * 32
        auth = "bench-relay-secret-" + uuid.uuid4().hex

        # Generate ~300 KB realistic PNG and pre-seal SR1 envelopes using Swift CryptoKit.
        png_path = tmp / "sample.png"
        fix_home = tmp / "home-fixture"
        fix_env = make_isolated_env(fix_home)
        gen_out = subprocess.check_output([str(bins["mac_070"]), "--gen-png", str(png_path)], env=fix_env, text=True).strip()
        png_bytes = png_path.stat().st_size

        total_imgs = args.first_trials + args.cont_count
        seal_dir = tmp / "envelopes"
        seal_dir.mkdir()
        seal_out = subprocess.check_output(
            [str(bins["mac_070"]), "--seal-fixture", token, str(png_path), str(seal_dir), str(total_imgs)],
            env=fix_env, text=True,
        ).strip()
        room = [p.split("=")[1] for p in seal_out.split() if p.startswith("room=")][0]
        health_env = (seal_dir / "health.sr1").read_bytes()
        img_envs = [(seal_dir / f"img_{i}.sr1").read_bytes() for i in range(1, total_imgs + 1)]
        print(f"Prepared fixture: {gen_out}, SR1 envelope={len(img_envs[0])} B, {seal_out}", flush=True)

        results = []
        profiles = [
            ("loopback_0ms", 0.0),
            ("emulated_wan_60ms", 30.0),
        ]
        for label, one_way in profiles:
            for ver, rkey, mkey in (
                ("0.6.0", "relay_060", "mac_060"),
                ("0.7.0", "relay_070", "mac_070"),
            ):
                res = run_profile(
                    label=label,
                    version=ver,
                    relay_bin=bins[rkey],
                    mac_bin=bins[mkey],
                    cert=cert,
                    key=key,
                    pin=pin,
                    token=token,
                    room=room,
                    auth=auth,
                    health_env=health_env,
                    img_envs=img_envs,
                    tmp=tmp,
                    one_way_ms=one_way,
                    first_trials=args.first_trials,
                    cont_count=args.cont_count,
                    idle_seconds=args.idle_seconds,
                    recover_trials=args.recover_trials,
                )
                results.append(res)

        report = {
            "schema": "snaprelay-ws-benchmark-v1",
            "host_arch": platform.machine(),
            "macos_version": platform.mac_ver()[0],
            "go_version": subprocess.check_output(["go", "version"], text=True).strip(),
            "swift_version": subprocess.check_output(["swift", "--version"], text=True).splitlines()[0].strip(),
            "fixture_png_bytes": png_bytes,
            "fixture_sr1_bytes": len(img_envs[0]),
            "params": {
                "first_trials": args.first_trials,
                "cont_count": args.cont_count,
                "idle_seconds": args.idle_seconds,
                "recover_trials": args.recover_trials,
            },
            "results": results,
        }
        if args.out_json:
            Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("\n=== BENCHMARK_JSON_START ===")
        print(json.dumps(report, indent=2))
        print("=== BENCHMARK_JSON_END ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
