"""社内業務用サーバの教材用エミュレーター（solution：修正済み構成）。

保険契約データの「共有ファイル」を HTTP で配る小さなサーバです（すべて架空データ）。
- GET /health
- GET /share/                       共有フォルダの一覧
- GET /share/contracts_export.csv   契約データの一括出力

修正内容（層4・教材用に足した関連対策）：一括出力の口座番号は下4桁だけを残して伏せる。
"""
import csv
import io
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-biz-records-lab"
VARIANT = "hardened-solution"
DB_URL = os.environ["BIZ_DATABASE_URL"]

EXPORT_COLUMNS = [
    "policy_no", "holder_name", "holder_address", "holder_phone", "holder_email",
    "product_type", "bank_name", "bank_account_no",
]
ACCOUNT_COL = EXPORT_COLUMNS.index("bank_account_no")


def mask_account(no: str) -> str:
    no = str(no)
    if len(no) <= 4:
        return "*" * len(no)
    return "*" * (len(no) - 4) + no[-4:]


def db():
    return psycopg.connect(DB_URL, autocommit=True, connect_timeout=3)


def build_export() -> str:
    with db() as conn:
        rows = conn.execute(
            f"SELECT {', '.join(EXPORT_COLUMNS)} FROM contracts ORDER BY policy_no"
        ).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(EXPORT_COLUMNS)
    for r in rows:
        row = list(r)
        row[ACCOUNT_COL] = mask_account(row[ACCOUNT_COL])
        w.writerow(row)
    return buf.getvalue()


class Handler(BaseHTTPRequestHandler):
    server_version = "LabBiz/0.1"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def send_body(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, obj) -> None:
        self.send_body(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/health":
            try:
                with db() as conn:
                    n = conn.execute("SELECT count(*) FROM contracts").fetchone()[0]
            except Exception:
                return self.send_json(503, {"service": SERVICE, "variant": VARIANT, "db": "unavailable"})
            return self.send_json(200, {"service": SERVICE, "variant": VARIANT, "contracts": n})
        if self.path in ("/share", "/share/"):
            return self.send_json(200, {"files": ["contracts_export.csv"]})
        if self.path == "/share/contracts_export.csv":
            return self.send_body(200, build_export().encode("utf-8"), "text/csv; charset=utf-8")
        return self.send_json(404, {"detail": "not_found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
