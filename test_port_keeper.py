"""Port Keeper 本地测试：端口扫描、冲突检测、推荐、配置、审计。"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SERVER = ROOT / "app" / "bin" / "port_server.py"
SOCK = "/tmp/port-keeper-test.sock"
DATA = tempfile.mkdtemp(prefix="port-keeper-data-")
SCAN = tempfile.mkdtemp(prefix="port-keeper-scan-")


def request(method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, str]:
    import http.client

    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(SOCK)

    class UnixConnection(http.client.HTTPConnection):
        def __init__(self):
            super().__init__("localhost")

        def connect(self):
            self.sock = client

    conn = UnixConnection()
    conn.request(method, path, body=body, headers=headers or {})
    response = conn.getresponse()
    payload = response.read().decode("utf-8", "replace")
    conn.close()
    return response.status, payload


def main() -> int:
    for name, ports in (("alpha", "18500:80"), ("beta", "18500:80"), ("gamma", "18501:81")):
        d = Path(SCAN) / name
        d.mkdir(parents=True)
        (d / "config.ini").write_text(json.dumps({"id": name, "version": "1.0.0", "application_type": "docker"}), encoding="utf-8")
        compose = "services:\n  web:\n    image: nginx:1.25.0\n    ports:\n      - \"%s\"\n" % ports
        (d / "docker-compose.yml").write_text(compose, encoding="utf-8")

    if os.path.exists(SOCK):
        os.unlink(SOCK)
    env = {**os.environ, "SOCKET_PATH": SOCK, "DATA_DIR": DATA, "AUTH_DISABLED": "0", "PORT_KEEPER_ROOTS": SCAN}
    proc = subprocess.Popen([sys.executable, str(SERVER)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    failures = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail[:200]}")
        if not ok:
            failures.append(name)

    try:
        for _ in range(30):
            if os.path.exists(SOCK):
                break
            time.sleep(0.3)
        check("socket_ready", os.path.exists(SOCK))
        status, _ = request("GET", "/api/health")
        check("auth_401", status == 401, str(status))
        auth = {"Cookie": "TMSESSNAME=test; X-Csrf-Token=csrf", "X-Csrf-Token": "csrf"}
        status, body = request("GET", "/api/health", headers=auth)
        check("auth_200", status == 200 and "port-keeper" in body, body[:160])
        status, body = request("GET", "/api/scan", headers=auth)
        parsed = json.loads(body) if status == 200 else {}
        check("scan", status == 200 and parsed.get("summary", {}).get("apps") == 3, body[:200])
        check("declared", parsed.get("summary", {}).get("declared_ports") == 2, json.dumps(parsed.get("summary")))
        check("conflict", any(c.get("port") == 18500 and set(c.get("apps") or []) == {"alpha", "beta"} for c in parsed.get("conflicts") or []), body[:300])
        rec = parsed.get("recommended_free") or []
        check("recommend_free", len(rec) == 5 and 18500 not in rec and 18501 not in rec, str(rec))
        cfg_body = json.dumps({"range_start": 19000, "range_end": 19099}).encode()
        status, body = request("POST", "/api/config", body=cfg_body, headers={**auth, "Content-Type": "application/json"})
        check("config_write", status == 200 and "19000" in body, body[:200])
        status, body = request("GET", "/api/recommend?n=3", headers=auth)
        parsed2 = json.loads(body) if status == 200 else {}
        check("recommend_19000", status == 200 and all(19000 <= p <= 19099 for p in (parsed2.get("recommended") or [])) and len(parsed2.get("recommended") or []) == 3, body[:200])
        status, body = request("GET", "/api/audit?limit=20", headers=auth)
        check("audit", status == 200 and '"kind": "scan"' in body and '"kind": "recommend"' in body, body[:200])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(DATA, ignore_errors=True)
        shutil.rmtree(SCAN, ignore_errors=True)

    print("failures", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
