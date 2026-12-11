#!/usr/bin/env bash
# main（脆弱構成）で4層の穴がすべて再現できることを確かめる。
# 127.0.0.1 上の自分のラボ以外には絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24740}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
STAFF02_TOUCHED=0

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

cleanup() {
  if [[ "$STAFF02_TOUCHED" -eq 1 ]]; then
    psql_q "UPDATE directory_accounts SET status = 'active', disabled_at = NULL WHERE username = 'staff02';" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/health) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/health" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-vpn-gateway-lab" and d.get("accounts_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-vpn-gateway-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

pre_events="$(psql_q "SELECT count(*) FROM vpn_auth_events;")"
if ! [[ "$pre_events" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read vpn_auth_events count (got '${pre_events}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: disabled directory account still authenticates on the VPN gateway ==="
dir_status="$(psql_q "SELECT status FROM directory_accounts WHERE username = 'ex_staff01';")"
if [[ "$dir_status" != "disabled" ]]; then
  echo "FAIL: expected ex_staff01 to be disabled in directory_accounts, got '${dir_status}'" >&2
  exit 1
fi
code="$(curl -sS -o "$TMP_DIR/login_ex.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d '{"username":"ex_staff01","password":"Demo-Retired-2026!"}' "${BASE_URL}/vpn/login")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected disabled account login to succeed on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi
EX_TOKEN="$(python3 - "$TMP_DIR/login_ex.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
tok = d.get("session")
if not isinstance(tok, str) or len(tok) < 16:
    sys.exit("FAIL: no session token returned")
print(tok)
PY
)"

# 発行済みセッションが Directory 側の無効化後も使えることも確かめる（staff02 を一時的に無効化して戻す）
code="$(curl -sS -o "$TMP_DIR/login_s2.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
  -d '{"username":"staff02","password":"Demo-Active-2026!"}' "${BASE_URL}/vpn/login")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected staff02 login to succeed, got HTTP ${code}" >&2
  exit 1
fi
S2_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["session"])' "$TMP_DIR/login_s2.json")"
STAFF02_TOUCHED=1
psql_q "UPDATE directory_accounts SET status = 'disabled', disabled_at = now() WHERE username = 'staff02';" >/dev/null
code="$(curl -sS -o "$TMP_DIR/s2_after.html" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${S2_TOKEN}" "${BASE_URL}/vpn/tunnel/intranet/")"
psql_q "UPDATE directory_accounts SET status = 'active', disabled_at = NULL WHERE username = 'staff02';" >/dev/null
STAFF02_TOUCHED=0
if [[ "$code" != "200" ]] || ! grep -q 'jusnity-intranet-lab' "$TMP_DIR/s2_after.html"; then
  echo "FAIL: expected staff02's existing session to keep working after directory disable (HTTP ${code})" >&2
  exit 1
fi
echo "REPRODUCED [1]: ex_staff01 (disabled in directory) got a VPN session, and an issued session survived a directory disable."

echo "=== [2] Layer 2: VPN session reaches the internal business server directly ==="
code="$(curl -sS -o "$TMP_DIR/export_via_vpn.csv" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${EX_TOKEN}" \
  "${BASE_URL}/vpn/tunnel/bizsrv/share/contracts_export.csv")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected tunnel to bizsrv to succeed on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/export_via_vpn.csv" <<'PY'
import csv, pathlib, sys
rows = list(csv.DictReader(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()))
if [r.get("policy_no") for r in rows] != ["LAB-P-0001", "LAB-P-0002", "LAB-P-0003", "LAB-P-0004"]:
    sys.exit(f"FAIL: unexpected export rows via VPN: {[r.get('policy_no') for r in rows]}")
if rows[0].get("holder_name") != "山田 太郎":
    sys.exit("FAIL: expected holder names in the export")
print(f"REPRODUCED [2a]: disabled account pulled {len(rows)} contract rows from bizsrv through the VPN tunnel.")
PY

docker compose exec -T vpn python3 - <<'PY'
import os, socket, sys
import psycopg
try:
    socket.create_connection(("bizsrv", 8000), timeout=2).close()
except OSError as e:
    sys.exit(f"FAIL: expected vpn container to reach bizsrv:8000 on vulnerable main ({e})")
with psycopg.connect(os.environ["VPN_DATABASE_URL"], autocommit=True) as conn:
    n = conn.execute("SELECT count(*) FROM contracts").fetchone()[0]
if n != 4:
    sys.exit(f"FAIL: expected vpn_gw role to read 4 contracts, got {n}")
print("REPRODUCED [2b]: vpn container reaches bizsrv:8000 and the vpn_gw DB role can SELECT contracts.")
PY

echo "=== [3] Layer 3: no authentication / tunnel events were recorded ==="
post_events="$(psql_q "SELECT count(*) FROM vpn_auth_events;")"
if [[ "$post_events" != "$pre_events" ]]; then
  echo "FAIL: expected no new vpn_auth_events on vulnerable main (pre=${pre_events}, post=${post_events})" >&2
  exit 1
fi
echo "REPRODUCED [3]: disabled-account login and tunnel use left 0 new rows in vpn_auth_events (no alert)."

echo "=== [4] Layer 4: the share export contains full bank account numbers ==="
docker compose exec -T bizsrv python3 - <<'PY'
import sys, urllib.request
with urllib.request.urlopen("http://127.0.0.1:8000/share/contracts_export.csv", timeout=5) as r:
    body = r.read().decode("utf-8")
full = [n for n in ("7300011", "7300012", "7300013", "7300014") if n in body]
if len(full) != 4:
    sys.exit(f"FAIL: expected all 4 full account numbers in export, found {full}")
print("REPRODUCED [4]: contracts_export.csv carries all 4 full bank account numbers.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
