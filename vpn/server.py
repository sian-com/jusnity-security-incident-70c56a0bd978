"""SSL-VPN ゲートウェイの教材用エミュレーター（solution：修正済み構成）。

実在の VPN 製品の挙動・脆弱性を再現するものではありません。

- POST /vpn/login           {"username": ..., "password": ...} -> {"session": ...}
- GET  /vpn/tunnel/<target>/<path>   Authorization: Bearer <session>
- GET  /health

修正内容
- 層1：認証時と、トンネル利用のたびに Directory（directory_accounts.status）が active かを確かめる。
       disabled になったアカウントのセッションは破棄する。
- 層2：トンネルの宛先を社内ポータル（intranet）だけにする（ネットワーク分離・DB 最小権限は compose と init.sql）。
- 層3：ログイン・トンネル利用の成否を vpn_auth_events に記録し、無効化アカウントの利用と
       許可外の宛先への接続に alert = TRUE を立てる。パスワードとトークンは記録しない。
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-vpn-gateway-lab"
VARIANT = "hardened-solution"
DB_URL = os.environ["VPN_DATABASE_URL"]
MAX_BODY = 4096
MAX_LOGGED_USERNAME = 64

# 層2：VPN の内側から届けてよい宛先は社内ポータルだけ
TUNNEL_ROUTES = {
    "intranet": "http://intranet:8080",
}

# 存在しないユーザーでも同じ計算量にするためのダミー
_DUMMY_SALT = "00" * 8
_DUMMY_HASH = "00" * 32

SESSIONS: dict[str, str] = {}  # session token -> username
SESSIONS_LOCK = threading.Lock()


def db():
    return psycopg.connect(DB_URL, autocommit=True, connect_timeout=3)


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 100_000).hex()
    return hmac.compare_digest(calc, hash_hex)


def directory_active(username: str) -> bool:
    with db() as conn:
        row = conn.execute(
            "SELECT status FROM directory_accounts WHERE username = %s", (username,)
        ).fetchone()
    return bool(row) and row[0] == "active"


def authenticate(username: str, password: str) -> str:
    """'allowed' / 'denied_account_disabled' / 'denied_invalid_credentials' を返す。"""
    with db() as conn:
        row = conn.execute(
            """
            SELECT l.password_salt, l.password_hash, l.enabled, d.status
              FROM vpn_local_accounts l
              LEFT JOIN directory_accounts d ON d.username = l.username
             WHERE l.username = %s
            """,
            (username,),
        ).fetchone()
    if not row:
        verify_password(password, _DUMMY_SALT, _DUMMY_HASH)
        return "denied_invalid_credentials"
    salt, hashed, enabled, dir_status = row
    pw_ok = verify_password(password, salt, hashed)
    # 層1：機器ローカルの表だけでなく、Directory の状態を正とする（Directory に無いアカウントも通さない）
    if dir_status != "active" or not enabled:
        return "denied_account_disabled"
    return "allowed" if pw_ok else "denied_invalid_credentials"


def record_event(username, event_type: str, decision: str, alert: bool, source_ip: str, detail: str | None) -> None:
    """層3：認証・トンネル利用の記録。パスワード・トークン・業務データは入れない。"""
    if isinstance(username, str):
        username = username[:MAX_LOGGED_USERNAME]
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO vpn_auth_events (username, event_type, decision, alert, source_ip, detail)"
                " VALUES (%s, %s, %s, %s, %s, %s)",
                (username, event_type, decision, alert, source_ip, detail),
            )
    except Exception as e:  # 記録の失敗は標準エラーに残す（本番なら監視側で検知する）
        print(f"audit write failed: {type(e).__name__}", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    server_version = "LabVPN/0.1"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def send_json(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def bearer(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return auth[len("Bearer "):].strip() or None

    def do_GET(self):
        if self.path == "/health":
            try:
                with db() as conn:
                    n = conn.execute("SELECT count(*) FROM vpn_local_accounts").fetchone()[0]
            except Exception:
                return self.send_json(503, {"service": SERVICE, "variant": VARIANT, "db": "unavailable"})
            return self.send_json(200, {"service": SERVICE, "variant": VARIANT, "accounts_seeded": n})

        if self.path.startswith("/vpn/tunnel/"):
            return self.tunnel()

        return self.send_json(404, {"detail": "not_found"})

    def tunnel(self):
        ip = self.client_address[0]
        rest = self.path[len("/vpn/tunnel/"):]
        target, _, sub = rest.partition("/")
        target_label = target[:32]

        token = self.bearer()
        with SESSIONS_LOCK:
            user = SESSIONS.get(token) if token else None
        if user is None:
            record_event(None, "vpn_tunnel", "denied_invalid_session", False, ip, f"target={target_label}")
            return self.send_json(401, {"detail": "authentication_required"})

        # 層1：セッションの利用のたびに Directory の状態を確かめ、無効化されていれば破棄する
        try:
            active = directory_active(user)
        except Exception:
            return self.send_json(503, {"detail": "directory_unavailable"})
        if not active:
            with SESSIONS_LOCK:
                for t in [t for t, u in SESSIONS.items() if u == user]:
                    del SESSIONS[t]
            record_event(user, "vpn_tunnel", "denied_account_disabled", True, ip, f"target={target_label}")
            return self.send_json(401, {"detail": "session_revoked"})

        base = TUNNEL_ROUTES.get(target)
        if base is None:
            record_event(user, "vpn_tunnel", "denied_target_not_allowed", True, ip, f"target={target_label}")
            return self.send_json(403, {"detail": "target_not_allowed"})

        record_event(user, "vpn_tunnel", "allowed", False, ip, f"target={target_label}")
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
            if not isinstance(username, str) or not isinstance(password, str) or "\x00" in username or "\x00" in password:
                raise ValueError("bad types or nul byte")
        except Exception:
            return self.send_json(400, {"detail": "bad_request"})

        ip = self.client_address[0]
        try:
            decision = authenticate(username, password)
        except Exception:
            return self.send_json(503, {"detail": "directory_unavailable"})

        if decision != "allowed":
            record_event(username, "vpn_login", decision, decision == "denied_account_disabled", ip, None)
            # 無効化・パスワード違い・存在しないユーザーで同じ応答にする（アカウントの有無を教えない）
            return self.send_json(401, {"detail": "invalid_credentials"})

        token = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            SESSIONS[token] = username
        record_event(username, "vpn_login", "allowed", False, ip, None)
        return self.send_json(200, {"session": token, "username": username})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
