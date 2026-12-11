#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を別々に確かめる。
# どれか1層の修正を戻すと、その層の検査が終了コード 1 で落ちる。正常系（ログイン・正規の再設定・閲覧）も確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22580}"
ADMIN_PORT="${LAB_ADMIN_PORT:-22581}"
PUBLIC_URL="http://127.0.0.1:${PORT}"
ADMIN_URL="http://127.0.0.1:${ADMIN_PORT}"
SERVICE_ID="jusnity-order-admin-lab"
KEYPHRASE="lab-shared-keyphrase-demo"

TMP_DIR="$(mktemp -d)"

psql_q() {
  docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U postgres -d lab_order -t -A -c "$1"
}

cleanup() {
  # 再実行しても通るよう、テストで書き換えた状態（秘密・有効状態・ロック）を元に戻す
  psql_q "UPDATE lab_admin_accounts SET is_active = TRUE WHERE login_id IN ('ops-admin', 'orders-admin');
          UPDATE lab_admin_accounts SET secret_sha256 = encode(sha256('secret-orders-admin-demo'::bytea), 'hex') WHERE login_id = 'orders-admin';
          DELETE FROM lab_auth_throttle;" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# http <method> <url> <json-body-or-empty> [auth] -> prints status; body $TMP_DIR/body, headers $TMP_DIR/hdr
http() {
  local method="$1" url="$2" body="$3" auth="${4:-}"
  local args=(-sS --path-as-is -o "$TMP_DIR/body" -D "$TMP_DIR/hdr" -w '%{http_code}' -m 5 -X "$method")
  if [[ -n "$body" ]]; then args+=(-H 'Content-Type: application/json' -d "$body"); fi
  if [[ -n "$auth" ]]; then args+=(-H "Authorization: Bearer ${auth}"); fi
  curl "${args[@]}" "$url"
}

assert_no_store() {
  grep -qi '^cache-control:.*no-store' "$TMP_DIR/hdr" || fail "expected Cache-Control: no-store header ($1)"
}

login_token() {  # <login_id> <secret> -> prints token on stdout (or empty)
  local code
  code="$(http POST "${ADMIN_URL}/admin/login" "{\"login_id\":\"$1\",\"secret\":\"$2\"}")"
  [[ "$code" == "200" ]] || return 1
  assert_no_store "POST /admin/login"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("token",""))' "$TMP_DIR/body"
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${PUBLIC_URL} and ${ADMIN_URL} ==="
for base in "$PUBLIC_URL" "$ADMIN_URL"; do
  ready_ok=0
  for _ in $(seq 1 40); do
    resp="$(curl -fsS -m 2 "${base}/ready" 2>/dev/null || true)"
    rc=0
    printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" else (2 if d.get("service")==sys.argv[1] else 1))' "$SERVICE_ID" 2>/dev/null || rc=$?
    if [[ "$rc" -eq 0 ]]; then
      ready_ok=1; break
    elif [[ "$rc" -eq 2 ]]; then
      fail "${SERVICE_ID} on ${base} responded with unexpected variant (expected hardened-solution): ${resp}"
    fi
    sleep 1
  done
  [[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${base} (another service on this port?)"
done

start_attempts="$(psql_q "SELECT coalesce(max(attempt_id),0) FROM lab_reset_attempts;")"
[[ "$start_attempts" =~ ^[0-9]+$ ]] || fail "could not read lab_reset_attempts (${start_attempts})"

echo "=== [1] Layer 1: password reset needs a one-time token; the shared keyphrase alone cannot take over an account ==="
# 正常系：正しい秘密でログインでき、管理閲覧・CSV 出力が HTTP 200（Cache-Control: no-store）で通る
tok="$(login_token ops-admin secret-ops-admin-demo)" || fail "ops-admin login with the seeded secret failed"
[[ -n "$tok" ]] || fail "ops-admin login returned no token"
code="$(http GET "${ADMIN_URL}/admin/me" "" "$tok")"
[[ "$code" == "200" ]] || fail "authenticated GET /admin/me expected 200, got ${code}"
assert_no_store "GET /admin/me"
code="$(http GET "${ADMIN_URL}/admin/orgs" "" "$tok")"
[[ "$code" == "200" ]] || fail "authenticated GET /admin/orgs expected 200, got ${code}"
assert_no_store "GET /admin/orgs"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("count")==8 and len(d.get("items",[]))==8 else 1)' "$TMP_DIR/body" \
  || fail "GET /admin/orgs expected 8 items"
code="$(http GET "${ADMIN_URL}/admin/orgs.csv" "" "$tok")"
[[ "$code" == "200" ]] || fail "authenticated GET /admin/orgs.csv expected 200, got ${code}"
assert_no_store "GET /admin/orgs.csv"
grep -q '^org_id,org_code,org_name,' "$TMP_DIR/body" || fail "GET /admin/orgs.csv missing CSV header"
grep -q 'ORG-0001' "$TMP_DIR/body" || fail "GET /admin/orgs.csv missing sample org row"

# 無効化アカウントの既存セッション即失効：is_active=FALSE にすると有効期限内トークンでも 401
psql_q "UPDATE lab_admin_accounts SET is_active = FALSE WHERE login_id = 'ops-admin';" >/dev/null
code="$(http GET "${ADMIN_URL}/admin/me" "" "$tok")"
psql_q "UPDATE lab_admin_accounts SET is_active = TRUE WHERE login_id = 'ops-admin';" >/dev/null
[[ "$code" == "401" ]] || fail "deactivated account existing session expected 401, got ${code}"
code="$(http GET "${ADMIN_URL}/admin/me" "" "$tok")"
[[ "$code" == "200" ]] || fail "re-activated account session expected 200, got ${code}"

# 合言葉だけ（トークンなし）では再設定できない
ATTACKER_SECRET="attacker-chosen-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
code="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"orders-admin\",\"keyphrase\":\"${KEYPHRASE}\",\"new_secret\":\"${ATTACKER_SECRET}\"}")"
[[ "$code" == "401" ]] || fail "keyphrase-only reset expected 401, got ${code}"
code="$(http POST "${ADMIN_URL}/admin/login" "{\"login_id\":\"orders-admin\",\"secret\":\"${ATTACKER_SECRET}\"}")"
[[ "$code" == "401" ]] || fail "login with attacker-chosen secret unexpectedly succeeded (got ${code})"
code="$(http POST "${ADMIN_URL}/admin/login" "{\"login_id\":\"orders-admin\",\"secret\":\"secret-orders-admin-demo\"}")"
[[ "$code" == "200" ]] || fail "orders-admin original secret should still work, got ${code}"

# 列挙できない：request はアカウントの有無で応答が変わらない（202・同じ本文）。confirm の失敗応答も一定（401・同じ本文）
code_req_known="$(http POST "${ADMIN_URL}/admin/reset/request" "{\"login_id\":\"orders-admin\"}")"
cp "$TMP_DIR/body" "$TMP_DIR/req_known"
[[ "$code_req_known" == "202" ]] || fail "reset/request for orders-admin expected 202 (uniform), got ${code_req_known}"
OTT_OLD="$(psql_q "SELECT reset_token FROM lab_contact_outbox o JOIN lab_admin_accounts a ON a.admin_id=o.admin_id WHERE a.login_id='orders-admin' ORDER BY msg_id DESC LIMIT 1;")"
[[ -n "$OTT_OLD" ]] || fail "first reset/request for orders-admin did not deliver a token"
code_req_unknown="$(http POST "${ADMIN_URL}/admin/reset/request" "{\"login_id\":\"no-such-admin\"}")"
cp "$TMP_DIR/body" "$TMP_DIR/req_unknown"
[[ "$code_req_unknown" == "202" ]] || fail "reset/request for no-such-admin expected 202 (uniform), got ${code_req_unknown}"
diff -q "$TMP_DIR/req_known" "$TMP_DIR/req_unknown" >/dev/null || fail "reset/request body differs between known and unknown account"

code_deny_known="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"orders-admin\",\"new_secret\":\"x\",\"reset_token\":\"bogus\"}")"
cp "$TMP_DIR/body" "$TMP_DIR/deny_known"
code_deny_unknown="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"no-such-admin\",\"new_secret\":\"x\",\"reset_token\":\"bogus\"}")"
cp "$TMP_DIR/body" "$TMP_DIR/deny_unknown"
[[ "$code_deny_known" == "401" && "$code_deny_unknown" == "401" ]] || fail "reset denial status mismatch (known=${code_deny_known}, unknown=${code_deny_unknown})"
diff -q "$TMP_DIR/deny_known" "$TMP_DIR/deny_unknown" >/dev/null || fail "reset denial body differs between known and unknown account (enumeration)"

# 無効化済みアカウントにはトークンが発行されない
code="$(http POST "${ADMIN_URL}/admin/reset/request" "{\"login_id\":\"retired-admin\"}")"
[[ "$code" == "202" ]] || fail "reset/request for retired-admin expected 202 (uniform), got ${code}"
retired_tokens="$(psql_q "SELECT count(*) FROM lab_reset_tokens t JOIN lab_admin_accounts a ON a.admin_id=t.admin_id WHERE a.login_id='retired-admin';")"
[[ "$retired_tokens" == "0" ]] || fail "a reset token was issued for a deactivated account (count=${retired_tokens})"

# 正規の再設定：登録済みの連絡先に届いた使い捨てトークンで再設定できる（＋旧未使用トークン失効＋成功時に既存セッション失効）
SESS="$(login_token orders-admin secret-orders-admin-demo)" || fail "orders-admin login (for session test) failed"
code="$(http GET "${ADMIN_URL}/admin/me" "" "$SESS")"
[[ "$code" == "200" ]] || fail "orders-admin session should be valid before reset, got ${code}"
code="$(http POST "${ADMIN_URL}/admin/reset/request" "{\"login_id\":\"orders-admin\"}")"
[[ "$code" == "202" ]] || fail "second reset/request for orders-admin expected 202, got ${code}"
OTT="$(psql_q "SELECT reset_token FROM lab_contact_outbox o JOIN lab_admin_accounts a ON a.admin_id=o.admin_id WHERE a.login_id='orders-admin' ORDER BY msg_id DESC LIMIT 1;")"
[[ -n "$OTT" && "$OTT" != "$OTT_OLD" ]] || fail "no new one-time token was delivered for orders-admin"
# 先に発行された旧トークンは再発行時に失効している
code="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"orders-admin\",\"new_secret\":\"stale-try\",\"reset_token\":\"${OTT_OLD}\"}")"
[[ "$code" == "401" ]] || fail "superseded reset token should be invalidated, got ${code}"
NEWSECRET="rotated-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
code="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"orders-admin\",\"new_secret\":\"${NEWSECRET}\",\"reset_token\":\"${OTT}\"}")"
[[ "$code" == "200" ]] || fail "legitimate reset with the one-time token expected 200, got ${code}"
# 既存セッションが無効になっている
code="$(http GET "${ADMIN_URL}/admin/me" "" "$SESS")"
[[ "$code" == "401" ]] || fail "existing session should be revoked after reset, got ${code}"
# トークンは1回限り（再利用できない）
code="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"orders-admin\",\"new_secret\":\"z\",\"reset_token\":\"${OTT}\"}")"
[[ "$code" == "401" ]] || fail "one-time token was accepted twice (got ${code})"
# 新しい秘密でログインできる
code="$(http POST "${ADMIN_URL}/admin/login" "{\"login_id\":\"orders-admin\",\"secret\":\"${NEWSECRET}\"}")"
[[ "$code" == "200" ]] || fail "login with the rotated secret expected 200, got ${code}"

# 有効期限切れトークンは拒否される
code="$(http POST "${ADMIN_URL}/admin/reset/request" "{\"login_id\":\"orders-admin\"}")"
[[ "$code" == "202" ]] || fail "reset/request for expiry test expected 202, got ${code}"
OTT_EXP="$(psql_q "SELECT reset_token FROM lab_contact_outbox o JOIN lab_admin_accounts a ON a.admin_id=o.admin_id WHERE a.login_id='orders-admin' ORDER BY msg_id DESC LIMIT 1;")"
psql_q "UPDATE lab_reset_tokens SET expires_at = NOW() - INTERVAL '1 second' WHERE admin_id = (SELECT admin_id FROM lab_admin_accounts WHERE login_id='orders-admin') AND used = FALSE;" >/dev/null
code="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"orders-admin\",\"new_secret\":\"expired-try\",\"reset_token\":\"${OTT_EXP}\"}")"
[[ "$code" == "401" ]] || fail "expired reset token should be rejected with 401, got ${code}"

# 試行回数の制限：reset・login・reset/request の連続試行でロックする（429）
locked=0
for _ in $(seq 1 8); do
  c="$(http POST "${ADMIN_URL}/admin/reset" "{\"login_id\":\"ops-admin\",\"new_secret\":\"x\",\"reset_token\":\"bad\"}")"
  if [[ "$c" == "429" ]]; then locked=1; break; fi
  [[ "$c" == "401" ]] || fail "bad reset attempt expected 401 before lock, got ${c}"
done
[[ "$locked" -eq 1 ]] || fail "expected repeated bad reset attempts to be rate-limited (429)"

login_locked=0
for _ in $(seq 1 8); do
  c="$(http POST "${ADMIN_URL}/admin/login" "{\"login_id\":\"throttle-login-probe\",\"secret\":\"wrong\"}")"
  if [[ "$c" == "429" ]]; then login_locked=1; break; fi
  [[ "$c" == "401" ]] || fail "bad login attempt expected 401 before lock, got ${c}"
done
[[ "$login_locked" -eq 1 ]] || fail "expected repeated bad login attempts to be rate-limited (429)"

req_locked=0
for _ in $(seq 1 8); do
  c="$(http POST "${ADMIN_URL}/admin/reset/request" "{\"login_id\":\"throttle-req-probe\"}")"
  if [[ "$c" == "429" ]]; then req_locked=1; break; fi
  [[ "$c" == "202" ]] || fail "reset/request expected 202 before lock, got ${c}"
done
[[ "$req_locked" -eq 1 ]] || fail "expected repeated reset/request attempts to be rate-limited (429)"

echo "PASS [1]: authenticated views, active-session check, keyphrase refusal, uniform responses, token invalidation/expiry, session revocation, and rate limits (reset/login/request) verified."

echo "=== [2] Layer 2: the admin console is unreachable from the public entry; only the admin entry serves /admin/ ==="
probe=0
for path in /admin /admin/me /admin/orgs /admin/orgs.csv; do
  code="$(http GET "${PUBLIC_URL}${path}" "" "$tok")"
  [[ "$code" == "404" ]] || fail "public ${path} expected 404, got ${code}"
  probe=$((probe+1))
done
for path in /admin/reset /admin/reset/request; do
  code="$(http POST "${PUBLIC_URL}${path}" "{\"login_id\":\"orders-admin\",\"keyphrase\":\"${KEYPHRASE}\",\"new_secret\":\"x\"}")"
  [[ "$code" == "404" ]] || fail "public ${path} expected 404, got ${code}"
  probe=$((probe+1))
done
# パス正規化バイパス検証：有効な管理者トークンを付けたうえで 404/400 で遮断されることを確認する
for path in //admin/orgs /./admin/orgs /%61dmin/orgs /ADMIN/orgs "/admin/orgs?x=1" "/admin%2Forgs"; do
  code="$(http GET "${PUBLIC_URL}${path}" "" "$tok")"
  [[ "$code" == "404" || "$code" == "400" ]] || fail "public variant ${path} expected 404/400 with auth token, got ${code}"
  probe=$((probe+1))
done
# 管理者側も /admin/ プレフィックス外や /ready への非 GET を遮断する
code="$(http GET "${ADMIN_URL}/administrator" "" "$tok")"
[[ "$code" == "404" ]] || fail "admin /administrator expected 404, got ${code}"
code="$(http POST "${ADMIN_URL}/ready" "{}")"
[[ "$code" == "403" ]] || fail "POST ${ADMIN_URL}/ready expected 403, got ${code}"
# 正常系：公開側は案内ページと ready を返す。管理者用の入口は /admin/ に到達する（未認証は 401）
code="$(http GET "${PUBLIC_URL}/" "")"; [[ "$code" == "200" ]] || fail "public / expected 200, got ${code}"
grep -q "id='lab-public'" "$TMP_DIR/body" || fail "public page marker missing"
code="$(http GET "${PUBLIC_URL}/ready" "")"; [[ "$code" == "200" ]] || fail "public /ready expected 200, got ${code}"
code="$(http GET "${ADMIN_URL}/admin/me" "")"; [[ "$code" == "401" ]] || fail "admin entry /admin/me expected 401 (reachable), got ${code}"
# ホスト側の公開ポート：gateway の2つだけが 127.0.0.1 に出ていて、api と db は出ていない
api_cid="$(docker compose ps -q api)"; db_cid="$(docker compose ps -q db)"; gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not resolve container ids for this project"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" "$ADMIN_PORT" <<'PY'
import json, subprocess, sys
api_cid, db_cid, gw_cid, port, admin_port = sys.argv[1:6]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
for name, cid in (("api", api_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports(cid)}")
gw = {k: v for k, v in ports(gw_cid).items() if v}
want = {"8080/tcp": [("127.0.0.1", port)], "8081/tcp": [("127.0.0.1", admin_port)]}
got = {k: sorted((b.get("HostIp"), b.get("HostPort")) for b in v) for k, v in gw.items()}
if got != want:
    sys.exit(f"FAIL: gateway bindings {got} != {want}")
PY
echo "PASS [2]: ${probe} public-entry probes to /admin (including auth-bearing path variants) were refused (404/400); public page, ready, admin-entry reachability and port bindings verified."

echo "=== [3] Layer 3: the integration role is least-privileged; the app role is append-only for logs ==="
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
# api コンテナには未使用の連携用資格情報を渡していないこと
if os.environ.get("INTEGRATION_DATABASE_URL"):
    sys.exit("FAIL: api container should not carry unused INTEGRATION_DATABASE_URL")
integration_dsn = "postgresql://lab_integration:lab_integration_demo_pass@db:5432/lab_order"
# 連携用ロール：会員団体データの参照だけ。秘密・合言葉の参照や更新・削除は拒否
with psycopg.connect(integration_dsn) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: integration role is superuser")
    conn.rollback()
    # 正の対照：会員団体データは読める
    try:
        conn.execute("SELECT org_code FROM lab_member_orgs LIMIT 1")
        conn.rollback()
    except psycopg.Error as e:
        sys.exit(f"FAIL: integration role cannot read lab_member_orgs (needed): {e.sqlstate}")
    for label, sql in [
        ("read_secret", "SELECT secret_sha256 FROM lab_admin_accounts LIMIT 1"),
        ("read_keyphrase", "SELECT shared_keyphrase FROM lab_recovery_config LIMIT 1"),
        ("update_orgs", "UPDATE lab_member_orgs SET phone = 'x'"),
        ("delete_logs", "DELETE FROM lab_reset_attempts"),
        ("read_tokens", "SELECT token_sha256 FROM lab_reset_tokens LIMIT 1"),
    ]:
        try:
            conn.execute(sql); conn.rollback()
            sys.exit(f"FAIL: integration {label} unexpectedly allowed")
        except psycopg.Error as e:
            conn.rollback()
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: integration {label} unexpected sqlstate={e.sqlstate}")
print("integration role OK")

# アプリ本体ロール：試行の記録は追記だけ（閲覧・更新・削除・TRUNCATE は拒否）。is_active の更新も拒否
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: app role is superuser")
    conn.rollback()
    for label, sql in [
        ("select_logs", "SELECT * FROM lab_reset_attempts LIMIT 1"),
        ("update_logs", "UPDATE lab_reset_attempts SET decision = 'x'"),
        ("delete_logs", "DELETE FROM lab_reset_attempts"),
        ("truncate_logs", "TRUNCATE lab_reset_attempts"),
        ("read_keyphrase", "SELECT shared_keyphrase FROM lab_recovery_config LIMIT 1"),
        ("activate_account", "UPDATE lab_admin_accounts SET is_active = TRUE"),
    ]:
        try:
            conn.execute(sql); conn.rollback()
            sys.exit(f"FAIL: app {label} unexpectedly allowed")
        except psycopg.Error as e:
            conn.rollback()
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: app {label} unexpected sqlstate={e.sqlstate}")
print("app role OK")
PY
echo "PASS [3]: integration role limited to reading member-org data; unused integration DSN removed from api; app role is append-only for logs and cannot read the keyphrase or re-activate accounts."

echo "=== [4] Layer 4: reset attempts are logged append-only, old logs are kept, and no PII/token leaks into the log table ==="
new_attempts="$(psql_q "SELECT count(*) FROM lab_reset_attempts WHERE attempt_id > ${start_attempts};")"
[[ "$new_attempts" =~ ^[0-9]+$ && "$new_attempts" -ge 10 ]] || fail "expected the reset attempts above to be logged (>=10), got ${new_attempts}"
decisions="$(psql_q "SELECT string_agg(DISTINCT decision, ',' ORDER BY decision) FROM lab_reset_attempts WHERE attempt_id > ${start_attempts};")"
for d in completed denied_locked denied_token denied_unknown issued login_failed login_locked; do
  [[ "$decisions" == *"$d"* ]] || fail "expected a '${d}' row among the logged attempts, got decisions=${decisions}"
done
src_cnt="$(psql_q "SELECT count(*) FROM lab_reset_attempts WHERE attempt_id > ${start_attempts} AND source LIKE 'admin_entry:%';")"
[[ "$src_cnt" == "$new_attempts" ]] || fail "expected all new attempts to record source with entry and client IP (${src_cnt}/${new_attempts})"
old_logs="$(psql_q "SELECT count(*) FROM lab_reset_attempts WHERE logged_at < NOW() - INTERVAL '180 days';")"
[[ "$old_logs" == "2" ]] || fail "expected the 200-day and 360-day old logs to be kept, got ${old_logs}"
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM lab_reset_attempts) t;" > "$TMP_DIR/all_logs.json"
python3 - "$TMP_DIR/all_logs.json" "$NEWSECRET" "$OTT" "$OTT_OLD" "$OTT_EXP" <<'PY'
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
for secret in ("サンプル第", "090-0000-00", "03-0000-00", "見本町", sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5],
               "lab-shared-keyphrase-demo", "secret-orders-admin-demo", "secret-ops-admin-demo"):
    if secret in raw:
        sys.exit(f"FAIL: reset-attempt log contains sensitive value '{secret}'")
print("no PII/token in the log table")
PY
echo "PASS [4]: ${new_attempts} attempts logged with decisions {${decisions}} and client-IP sources; 200/360-day logs kept; no PII, secret, token, or keyphrase in the log table."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
