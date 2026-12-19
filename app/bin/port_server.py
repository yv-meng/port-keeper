#!/usr/bin/env python3
"""TOS Port Keeper：扫描已装应用声明的宿主机端口与系统监听端口，检测冲突并推荐空闲端口；.sock 认证 + 审计。"""

import json
import os
import re
import socketserver
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from pathlib import Path

APP_ID = "port-keeper"
DATA_DIR = Path(os.environ.get("DATA_DIR") or f"/usr/local/{APP_ID}/data")
SOCKET_PATH = os.environ.get("SOCKET_PATH") or f"/var/api/{APP_ID}.sock"
AUTH_DISABLED = os.environ.get("AUTH_DISABLED") == "1"
DEFAULT_ROOTS = [p.strip() for p in (os.environ.get("PORT_KEEPER_ROOTS") or "/usr/local,/Volume1/@apps/DockerEngine/application,/Volume2/@apps/DockerEngine/application").split(",") if p.strip()]
CONFIG_PATH = DATA_DIR / "config.json"
AUDIT_PATH = DATA_DIR / "audit.log"
PORT_MIN, PORT_MAX = 18000, 19999

DATA_DIR.mkdir(parents=True, exist_ok=True)


def audit(entry: dict) -> None:
    try:
        if AUDIT_PATH.is_file() and AUDIT_PATH.stat().st_size > 2 * 1024 * 1024:
            AUDIT_PATH.replace(AUDIT_PATH.with_suffix(".log.1"))
        with AUDIT_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def load_config() -> dict:
    cfg = {"roots": [], "range_start": PORT_MIN, "range_end": PORT_MAX}
    stored = read_json(CONFIG_PATH)
    if isinstance(stored, dict):
        cfg.update({k: stored.get(k) for k in cfg if k in stored})
    if not isinstance(cfg.get("roots"), list):
        cfg["roots"] = []
    return cfg


def save_config(cfg: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def listening_ports() -> list:
    ports = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            state = str(parts[3]).upper()
            if state != "0A":
                continue
            local = parts[1].split(":")
            if len(local) == 2:
                try:
                    ports.add(int(local[1], 16))
                except ValueError:
                    continue
    return sorted(ports)


def declared_ports(compose_text: str) -> list:
    ports = []
    for match in re.finditer(r"^\s*-\s*[\"']?(\d{2,5}):(\d{2,5})(?:/(?:tcp|udp))?[\"']?", compose_text, re.MULTILINE):
        try:
            port = int(match.group(1))
        except ValueError:
            continue
        if 1 <= port <= 65535:
            ports.append(port)
    return sorted(set(ports))


def scan_root(root: Path) -> list:
    apps = []
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return apps
    for app_dir in entries:
        if not app_dir.is_dir() or app_dir.name.startswith("."):
            continue
        config = read_json(app_dir / "config.ini") or {}
        compose_text = ""
        for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml"):
            candidate = app_dir / name
            if candidate.is_file():
                try:
                    compose_text = candidate.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    compose_text = ""
                break
        if not config and not compose_text:
            continue
        ports = declared_ports(compose_text)
        if not ports and not config:
            continue
        apps.append({
            "app_id": str(config.get("id") or app_dir.name),
            "version": str(config.get("version") or ""),
            "type": str(config.get("application_type") or ("docker" if compose_text else "unknown")),
            "root": str(root),
            "ports": ports,
        })
    return apps


def scan_all() -> dict:
    cfg = load_config()
    roots = []
    for r in DEFAULT_ROOTS + [str(x) for x in cfg.get("roots") or [] if str(x).strip()]:
        if r and r not in roots:
            roots.append(r)
    apps, skipped, seen = [], [], set()
    for r in roots:
        root = Path(r)
        if not root.is_dir():
            skipped.append({"root": r, "reason": "not_found"})
            continue
        if not os.access(str(root), os.R_OK):
            skipped.append({"root": r, "reason": "permission_denied"})
            continue
        try:
            for app in scan_root(root):
                key = (app["app_id"], app["root"])
                if key in seen:
                    continue
                seen.add(key)
                apps.append(app)
        except PermissionError:
            skipped.append({"root": r, "reason": "permission_denied"})
    listening = listening_ports()
    port_apps = {}
    for app in apps:
        for port in app["ports"]:
            port_apps.setdefault(port, []).append(app["app_id"])
    conflicts = [{"port": p, "apps": a} for p, a in sorted(port_apps.items()) if len(a) > 1]
    declared = set(port_apps)
    not_listening = sorted(p for p in declared if p not in set(listening))
    start = int(cfg.get("range_start") or PORT_MIN)
    end = int(cfg.get("range_end") or PORT_MAX)
    free = []
    used = declared | set(listening)
    for p in range(start, end + 1):
        if p not in used:
            free.append(p)
            if len(free) >= 5:
                break
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "roots": roots,
        "skipped_roots": skipped,
        "summary": {
            "apps": len(apps), "declared_ports": len(declared), "listening_ports": len(listening),
            "conflicts": len(conflicts), "declared_not_listening": len(not_listening),
        },
        "apps": apps,
        "listening": listening,
        "conflicts": conflicts,
        "declared_not_listening": not_listening,
        "recommended_free": free,
    }


def to_markdown(report: dict) -> str:
    lines = ["# TOS Port Keeper Report", "", f"- Generated: {report['generated_at']}",
             f"- Apps: {report['summary']['apps']}, declared ports: {report['summary']['declared_ports']}, "
             f"listening: {report['summary']['listening_ports']}, conflicts: {report['summary']['conflicts']}", ""]
    lines += ["| App | Type | Declared host ports | Root |", "|---|---|---|---|"]
    for app in report["apps"]:
        lines.append(f"| {app['app_id']} | {app['type']} | {', '.join(str(p) for p in app['ports']) or '-'} | {app['root']} |")
    if report["conflicts"]:
        lines += ["", "## Conflicts", ""]
        for c in report["conflicts"]:
            lines.append(f"- port {c['port']}: {', '.join(c['apps'])}")
    if report["recommended_free"]:
        lines += ["", f"Recommended free ports: {', '.join(str(p) for p in report['recommended_free'])}"]
    return "\n".join(lines) + "\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "PortKeeper/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _send(self, status: int, payload, content_type: str = "application/json") -> None:
        if isinstance(payload, bytes):
            body = payload
        elif content_type.startswith("text/"):
            body = str(payload).encode("utf-8")
        else:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Csrf-Token, Cookie")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if AUTH_DISABLED:
            return True
        return bool((self.headers.get("X-Csrf-Token") or "").strip()) and bool((self.headers.get("Cookie") or "").strip())

    def do_OPTIONS(self):  # noqa: N802
        self._send(204, b"")

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path in ("/", f"/{APP_ID}", f"/{APP_ID}/"):
            self._send(200, {"app": APP_ID, "status": "running"})
            return
        if not self._authorized():
            self._send(401, {"error": "unauthorized", "reason": "missing Cookie/X-Csrf-Token"})
            return
        if path.endswith("/api/health"):
            self._send(200, {"ok": True, "app": APP_ID})
        elif path.endswith("/api/scan"):
            report = scan_all()
            audit({"ts": report["generated_at"], "kind": "scan", "apps": report["summary"]["apps"], "conflicts": report["summary"]["conflicts"]})
            self._send(200, report)
        elif path.endswith("/api/recommend"):
            query = urllib.parse.parse_qs(parsed.query)
            try:
                count = min(20, max(1, int((query.get("n") or ["5"])[0])))
            except ValueError:
                count = 5
            report = scan_all()
            audit({"ts": report["generated_at"], "kind": "recommend", "n": count})
            self._send(200, {"recommended": report["recommended_free"][:count], "conflicts": report["conflicts"]})
        elif path.endswith("/api/report"):
            report = scan_all()
            audit({"ts": report["generated_at"], "kind": "report"})
            self._send(200, to_markdown(report), "text/markdown; charset=utf-8")
        elif path.endswith("/api/config"):
            self._send(200, load_config())
        elif path.endswith("/api/audit"):
            query = urllib.parse.parse_qs(parsed.query)
            try:
                limit = min(500, max(1, int((query.get("limit") or ["50"])[0])))
            except ValueError:
                limit = 50
            records = []
            try:
                for line in AUDIT_PATH.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
                    try:
                        records.append(json.loads(line))
                    except ValueError:
                        continue
            except OSError:
                pass
            self._send(200, records)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if not self._authorized():
            self._send(401, {"error": "unauthorized"})
            return
        if parsed.path.endswith("/api/config"):
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                self._send(400, {"error": "invalid json"})
                return
            cfg = load_config()
            if isinstance(payload.get("roots"), list):
                cfg["roots"] = [str(x) for x in payload["roots"] if str(x).strip()][:20]
            for key in ("range_start", "range_end"):
                try:
                    if key in payload:
                        cfg[key] = int(payload[key])
                except (TypeError, ValueError):
                    pass
            save_config(cfg)
            audit({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "kind": "config"})
            self._send(200, {"ok": True, "config": cfg})
        else:
            self._send(404, {"error": "not found"})


class ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> int:
    if os.path.exists(SOCKET_PATH):
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass
    os.makedirs(os.path.dirname(SOCKET_PATH), exist_ok=True)
    server = ThreadingUnixServer(SOCKET_PATH, Handler)
    try:
        os.chmod(SOCKET_PATH, 0o660)
    except OSError:
        pass
    print(f"{APP_ID} listening on {SOCKET_PATH}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
