"""Isolated pairing loopback test using a temporary HOME (no ~/.snaprelay access)."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import select
import ssl
import subprocess
import tempfile

mac = Path(__file__).resolve().parents[1]


def make_temp_home(home: Path) -> None:
    snap = home / ".snaprelay"
    snap.mkdir(parents=True, mode=0o700)
    (snap / "lan.pass").write_text("pairing-test-passphrase-01234567\n", encoding="utf-8")
    os.chmod(snap / "lan.pass", 0o600)
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509",
            "-days", "7", "-sha256",
            "-keyout", str(snap / "key.pem"), "-out", str(snap / "cert.pem"),
            "-subj", "/CN=SnapRelay-Test",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "/usr/bin/openssl", "pkcs12", "-export",
            "-in", str(snap / "cert.pem"), "-inkey", str(snap / "key.pem"),
            "-out", str(snap / "lan.p12"),
            "-passout", f"file:{snap / 'lan.pass'}",
            "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def request(route, test, credential, status, path="/pair", body=None):
    if route == "TS":
        conn = http.client.HTTPConnection("127.0.0.1", int(test[route]), timeout=4)
    else:
        conn = http.client.HTTPSConnection("127.0.0.1", int(test[route]), timeout=4,
                                           context=ssl._create_unverified_context())
        conn.connect()
        assert hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() == test["pin"]
    try:
        conn.request("POST" if path == "/pair" else "GET", path, body,
                     {"Authorization": "Bearer " + credential})
        response = conn.getresponse()
        assert response.status == status, (route, status, response.status)
        if status == 200:
            assert response.headers["X-Snap-Device"] == test["id"]
            assert response.headers["Cache-Control"] == "no-store"
        return response.read()
    finally:
        conn.close()


with tempfile.TemporaryDirectory() as temp:
    tmp = Path(temp)
    fake_home = tmp / "home"
    make_temp_home(fake_home)
    env = os.environ.copy()
    env["HOME"] = str(fake_home)
    (fake_home / ".snaprelay-test-home").touch()
    env["SNAPRELAY_TEST_HOME"] = str(fake_home)
    binary = tmp / "PairingTest"
    subprocess.run(
        ["swiftc", "-DLOCAL_TEST", "DeliveryState.swift", "SnapRelay.swift", "Runtime.swift",
         "tests/PairingLoopback.swift", "-o", binary],
        cwd=mac, check=True, env=env,
    )
    for exchange, replay in [("LAN", "TS-TLS"), ("TS-TLS", "LAN")]:
        reader, writer = os.pipe()
        server = subprocess.Popen([binary, str(writer)], pass_fds=[writer], stdout=subprocess.PIPE, env=env)
        os.close(writer)
        try:
            with os.fdopen(reader) as fixture:
                assert select.select([fixture], [], [], 6)[0], "Listener timeout"
                test = json.loads(fixture.readline())
            request("TS", test, test["code"], 426)
            request(exchange, test, "wrong", 401)
            request(exchange, test, test["code"], 400, body=b"unexpected")
            result = json.loads(request(exchange, test, test["code"], 200))
            assert result["token"] == test["token"] and result["id"] == test["id"] and result["name"].startswith("SnapRelay-")
            request(replay, test, test["code"], 401)
            for route in ("LAN", "TS-TLS"):
                assert request(route, test, test["token"], 200, "/health") == b"SnapRelay OK\n"
            print(exchange, "PASS")
        finally:
            server.terminate()
            logs = server.communicate(timeout=5)[0]
        assert b"200 Paired" in logs
        assert test["code"].encode() not in logs and test["token"].encode() not in logs
