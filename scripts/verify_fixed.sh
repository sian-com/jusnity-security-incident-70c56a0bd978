#!/usr/bin/env bash
# solution（4層の修正済み構成）を層ごとに独立に検証する。どれか1層でも修正を戻すと失敗する。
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

# login <name> <user> <password>  -> HTTP code（本文は $TMP_DIR/<name>.json）
login() {
  python3 - "$TMP_DIR/$1.body" "$2" "$3" <<'PY'
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.dumps({"username": sys.argv[2], "password": sys.argv[3]}), encoding="utf-8")
PY
  curl -sS -o "$TMP_DIR/$1.json" -w '%{http_code}' -m 10 -H 'Content-Type: application/json' \
    --data-binary "@$TMP_DIR/$1.body" "${BASE_URL}/vpn/login"
}

# expect_json <file> <python-literal>
expect_json() {
  python3 - "$1" "$2" <<'PY'
import ast, json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = ast.literal_eval(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} (want {want!r}) in {sys.argv[1]}")
PY
}

session_of() {
  python3 - "$1" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
tok = d.get("session")
if not isinstance(tok, str) or len(tok) < 32:
    sys.exit(f"FAIL: no valid session token in {sys.argv[1]}")
print(tok)
PY
}

check_code() {  # check_code <got> <want> <label>
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3: expected HTTP $2, got $1" >&2
    exit 1
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/health) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/health" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-vpn-gateway-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-vpn-gateway-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 再実行に備えて staff02 を active に戻し、この回で増えた記録だけを見る
psql_q "UPDATE directory_accounts SET status = 'active', disabled_at = NULL WHERE username = 'staff02';" >/dev/null
start_max_id="$(psql_q "SELECT coalesce(max(event_id), 0) FROM vpn_auth_events;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read vpn_auth_events (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: credential revocation (directory is the source of truth, sessions re-checked) ==="
code="$(login ex 'ex_staff01' 'Demo-Retired-2026!')"; check_code "$code" 401 "disabled account ex_staff01 with correct password"
expect_json "$TMP_DIR/ex.json" "{'detail': 'invalid_credentials'}"
code="$(login wrong 'staff03' 'not-the-password')"; check_code "$code" 401 "active account with wrong password"
expect_json "$TMP_DIR/wrong.json" "{'detail': 'invalid_credentials'}"
code="$(login nouser 'nobody99' 'Demo-Active-3033!')"; check_code "$code" 401 "unknown user"
expect_json "$TMP_DIR/nouser.json" "{'detail': 'invalid_credentials'}"
code="$(curl -sS -o "$TMP_DIR/bad.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d '{"username":' "${BASE_URL}/vpn/login")"
check_code "$code" 400 "malformed login body"

code="$(login s3 'staff03' 'Demo-Active-3033!')"; check_code "$code" 200 "active staff03 login"
S3_TOKEN="$(session_of "$TMP_DIR/s3.json")"
code="$(curl -sS -o "$TMP_DIR/s3_portal.html" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${S3_TOKEN}" "${BASE_URL}/vpn/tunnel/intranet/")"
check_code "$code" 200 "staff03 tunnel to intranet"
grep -q 'data-lab="jusnity-intranet-lab"' "$TMP_DIR/s3_portal.html" || { echo "FAIL: intranet marker missing" >&2; exit 1; }

code="$(login s2 'staff02' 'Demo-Active-2026!')"; check_code "$code" 200 "active staff02 login"
S2_TOKEN="$(session_of "$TMP_DIR/s2.json")"
code="$(curl -sS -o "$TMP_DIR/s2_portal.html" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${S2_TOKEN}" "${BASE_URL}/vpn/tunnel/intranet/")"
check_code "$code" 200 "staff02 tunnel before revocation"
STAFF02_TOUCHED=1
psql_q "UPDATE directory_accounts SET status = 'disabled', disabled_at = now() WHERE username = 'staff02';" >/dev/null
code="$(curl -sS -o "$TMP_DIR/s2_revoked.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${S2_TOKEN}" "${BASE_URL}/vpn/tunnel/intranet/")"
check_code "$code" 401 "staff02 existing session after directory disable"
expect_json "$TMP_DIR/s2_revoked.json" "{'detail': 'session_revoked'}"
code="$(login s2b 'staff02' 'Demo-Active-2026!')"; check_code "$code" 401 "staff02 re-login after directory disable"
expect_json "$TMP_DIR/s2b.json" "{'detail': 'invalid_credentials'}"
psql_q "UPDATE directory_accounts SET status = 'active', disabled_at = NULL WHERE username = 'staff02';" >/dev/null
STAFF02_TOUCHED=0
code="$(curl -sS -o "$TMP_DIR/s2_dead.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${S2_TOKEN}" "${BASE_URL}/vpn/tunnel/intranet/")"
check_code "$code" 401 "revoked staff02 session must stay dead after re-activation"
expect_json "$TMP_DIR/s2_dead.json" "{'detail': 'authentication_required'}"
echo "PASS [1]: disabled/unknown/wrong-password logins rejected with identical 401, active login works, and sessions are revoked on directory disable."

echo "=== [2] Layer 2: reach segmentation (tunnel allowlist, network split, DB least privilege) ==="
code="$(curl -sS -o "$TMP_DIR/s3_biz.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${S3_TOKEN}" "${BASE_URL}/vpn/tunnel/bizsrv/share/contracts_export.csv")"
check_code "$code" 403 "staff03 tunnel to bizsrv"
expect_json "$TMP_DIR/s3_biz.json" "{'detail': 'target_not_allowed'}"

docker compose exec -T vpn python3 - <<'PY'
import os, socket, sys
import psycopg
try:
    socket.create_connection(("bizsrv", 8000), timeout=2).close()
    sys.exit("FAIL: vpn container can still open a TCP connection to bizsrv:8000")
except OSError:
    pass
with psycopg.connect(os.environ["VPN_DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT count(*) FROM directory_accounts").fetchone()[0] != 3:
        sys.exit("FAIL: vpn_gw must still read directory_accounts")
    for label, sql in [
        ("select_contracts", "SELECT holder_name FROM contracts LIMIT 1"),
        ("update_directory", "UPDATE directory_accounts SET status = 'active' WHERE username = 'ex_staff01'"),
        ("delete_events", "DELETE FROM vpn_auth_events"),
        ("update_events", "UPDATE vpn_auth_events SET alert = FALSE"),
    ]:
        try:
            conn.execute(sql)
            sys.exit(f"FAIL: vpn_gw {label} unexpectedly succeeded")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: vpn_gw {label} failed with unexpected sqlstate={e.sqlstate}")
    st = open("/proc/1/status").read()
    uid = [l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0]
    if uid == "0":
        sys.exit("FAIL: vpn PID 1 runs as root")
print("PASS [2a]: vpn cannot reach bizsrv:8000, vpn_gw is limited to auth tables (4 ops denied with 42501), PID 1 non-root.")
PY

docker compose exec -T bizsrv python3 - <<'PY'
import json, sys, urllib.request
with urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=5) as r:
    d = json.load(r)
if d != {"service": "jusnity-biz-records-lab", "variant": "hardened-solution", "contracts": 4}:
    sys.exit(f"FAIL: bizsrv health unexpected {d}")
st = open("/proc/1/status").read()
if [l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0] == "0":
    sys.exit("FAIL: bizsrv PID 1 runs as root")
print("PASS [2b]: bizsrv is still healthy inside its own segment (4 contracts, PID 1 non-root).")
PY

python3 - "$PORT" "$(docker compose ps -q vpn)" "$(docker compose ps -q bizsrv)" "$(docker compose ps -q db)" "$(docker compose ps -q intranet)" <<'PY'
import json, subprocess, sys
port, vpn, biz, db, intra = sys.argv[1:6]
if not all((vpn, biz, db, intra)):
    sys.exit("FAIL: a lab container is missing")
def insp(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("bizsrv", biz), ("db", db), ("intranet", intra)):
    if any(v for v in insp(cid, "{{json .NetworkSettings.Ports}}").values()):
        sys.exit(f"FAIL: {name} publishes host ports")
vp = insp(vpn, "{{json .NetworkSettings.Ports}}")
b = vp.get("8080/tcp") or []
if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port or any(v for k, v in vp.items() if k != "8080/tcp"):
    sys.exit(f"FAIL: vpn port binding is not strictly 127.0.0.1:{port}: {vp}")
vpn_nets = set(insp(vpn, "{{json .NetworkSettings.Networks}}"))
biz_nets = set(insp(biz, "{{json .NetworkSettings.Networks}}"))
if vpn_nets & biz_nets:
    sys.exit(f"FAIL: vpn and bizsrv share networks {vpn_nets & biz_nets}")
for n in biz_nets | set(insp(db, "{{json .NetworkSettings.Networks}}")):
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: network {n} used by bizsrv/db is not internal (egress possible)")
print(f"PASS [2c]: only vpn publishes 127.0.0.1:{port}; vpn and bizsrv share no network; bizsrv/db networks are internal.")
PY

echo "=== [3] Layer 3: monitoring of every login/tunnel decision in vpn_auth_events (exact 1-to-1) ==="
docker compose exec -T db psql -U postgres -d lab_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT username, event_type, decision, alert, source_ip, detail FROM vpn_auth_events WHERE event_id > ${start_max_id} ORDER BY event_id) t;" \
  > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" "$S3_TOKEN" "$S2_TOKEN" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    ("ex_staff01", "vpn_login", "denied_account_disabled", True),
    ("staff03", "vpn_login", "denied_invalid_credentials", False),
    ("nobody99", "vpn_login", "denied_invalid_credentials", False),
    ("staff03", "vpn_login", "allowed", False),
    ("staff03", "vpn_tunnel", "allowed", False),
    ("staff02", "vpn_login", "allowed", False),
    ("staff02", "vpn_tunnel", "allowed", False),
    ("staff02", "vpn_tunnel", "denied_account_disabled", True),
    ("staff02", "vpn_login", "denied_account_disabled", True),
    (None, "vpn_tunnel", "denied_invalid_session", False),
    ("staff03", "vpn_tunnel", "denied_target_not_allowed", True),
]
actual = [(r["username"], r["event_type"], r["decision"], r["alert"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: vpn_auth_events mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if any(not r.get("source_ip") for r in rows):
    sys.exit("FAIL: source_ip missing in some events")
for secret in ("Demo-Retired-2026!", "Demo-Active-2026!", "Demo-Active-3033!", "not-the-password", sys.argv[2], sys.argv[3], "山田 太郎", "7300011"):
    if secret in raw:
        sys.exit("FAIL: a password, session token or business record leaked into vpn_auth_events")
print(f"PASS [3]: {len(actual)} events matched 1-to-1 (4 alerts), with no password/token/business data stored.")
PY

echo "=== [4] Layer 4: share export keeps business columns but masks bank account numbers ==="
docker compose exec -T bizsrv python3 - <<'PY'
import csv, sys, urllib.request
with urllib.request.urlopen("http://127.0.0.1:8000/share/contracts_export.csv", timeout=5) as r:
    if r.status != 200:
        sys.exit(f"FAIL: export HTTP {r.status}")
    body = r.read().decode("utf-8")
rows = list(csv.DictReader(body.splitlines()))
if [r.get("policy_no") for r in rows] != ["LAB-P-0001", "LAB-P-0002", "LAB-P-0003", "LAB-P-0004"]:
    sys.exit(f"FAIL: export rows changed: {[r.get('policy_no') for r in rows]}")
for full in ("7300011", "7300012", "7300013", "7300014"):
    if full in body:
        sys.exit(f"FAIL: full account number {full} still in export")
masked = [r.get("bank_account_no") for r in rows]
if masked != ["***0011", "***0012", "***0013", "***0014"]:
    sys.exit(f"FAIL: unexpected masked account values {masked}")
if rows[0].get("holder_name") != "山田 太郎":
    sys.exit("FAIL: business columns were dropped from export")
print("PASS [4]: export keeps 4 policies and business columns; account numbers are masked to the last 4 digits.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
