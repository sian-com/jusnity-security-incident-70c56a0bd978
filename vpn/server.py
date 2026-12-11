"""SSL-VPN ゲートウェイの教材用エミュレーター（main：脆弱構成）。

実在の VPN 製品の挙動・脆弱性を再現するものではありません。
「VPN の認証を通ると社内ネットワークへトンネルが張られる」という構造だけを、
HTTP の小さなプロキシとして教材用に置き換えています。

- POST /vpn/login           {"username": ..., "password": ...} -> {"session": ...}
- GET  /vpn/tunnel/<target>/<path>   Authorization: Bearer <session>
- GET  /health
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-vpn-gateway-lab"
VARIANT = "vulnerable-main"
DB_URL = os.environ["VPN_DATABASE_URL"]
MAX_BODY = 4096

# VPN の内側から届く宛先。main では社内ポータルだけでなく業務サーバにも届く。
TUNNEL_ROUTES = {
    "intranet": "http://intranet:8080",
    "bizsrv": "http://bizsrv:8000",
}

SESSIONS: dict[str, str] = {}  # session token -> username
SESSIONS_LOCK = threading.Lock()


def db():
    return psycopg.connect(DB_URL, autocommit=True, connect_timeout=3)


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000).hex()
    return hmac.compare_digest(calc, hash_hex)


def authenticate(username: str, password: str) -> bool:
    # 脆弱：VPN 機器ローカルのアカウント表だけを見ている。
    # Directory（directory_accounts）で無効化したアカウントでも、ここに残っていれば認証が通る。
    with db() as conn:
        row = conn.execute(
            "SELECT password_salt, password_hash, enabled FROM vpn_local_accounts WHERE username = %s",
            (username,),
        ).fetchone()
    if not row or not row[2]:
        return False
    return verify_password(password, row[0], row[1])


class Handler(BaseHTTPRequestHandler):
    server_version = "LabVPN/0.1"
    sys_version = ""

    def log_message(self, fmt, *args):  # 標準出力のアクセスログは使わない（監査記録の代わりにはならない）
        return

    def send_json(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def session_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token = auth[len("Bearer "):].strip()
        with SESSIONS_LOCK:
            # 脆弱：発行済みセッションは、その後に Directory でアカウントを無効化しても使い続けられる
            return SESSIONS.get(token)

    def do_GET(self):
        if self.path == "/health":
            try:
                with db() as conn:
                    n = conn.execute("SELECT count(*) FROM vpn_local_accounts").fetchone()[0]
            except Exception:
                return self.send_json(503, {"service": SERVICE, "variant": VARIANT, "db": "unavailable"})
            return self.send_json(200, {"service": SERVICE, "variant": VARIANT, "accounts_seeded": n})

        if self.path.startswith("/vpn/tunnel/"):
            user = self.session_user()
            if user is None:
                return self.send_json(401, {"detail": "authentication_required"})
            rest = self.path[len("/vpn/tunnel/"):]
            target, _, sub = rest.partition("/")
            base = TUNNEL_ROUTES.get(target)
            if base is None:
                return self.send_json(404, {"detail": "unknown_target"})
            try:
                with urllib.request.urlopen(f"{base}/{sub}", timeout=3) as r:
                    status, ctype, body = r.status, r.headers.get("Content-Type", "application/octet-stream"), r.read()
            except urllib.error.HTTPError as e:
                status, ctype, body = e.code, e.headers.get("Content-Type", "text/plain"), e.read()
            except Exception:
                return self.send_json(502, {"detail": "upstream_unreachable"})
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        return self.send_json(404, {"detail": "not_found"})

    def do_POST(self):
        if self.path != "/vpn/login":
            return self.send_json(404, {"detail": "not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_BODY:
                raise ValueError("bad length")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            username = data["username"]
            password = data["password"]
            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError("bad types")
        except Exception:
            return self.send_json(400, {"detail": "bad_request"})

        if not authenticate(username, password):
            return self.send_json(401, {"detail": "invalid_credentials"})
        token = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            SESSIONS[token] = username
        return self.send_json(200, {"session": token, "username": username})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
