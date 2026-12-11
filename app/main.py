"""会員団体向け注文の管理コンソール（デモ）。

多層修正済みの構成（solution ブランチ）。架空データのみを扱う。
- 層1 コード（再設定）：合言葉だけでは通さず、登録済みの連絡先に送る使い捨てトークンを必須にし、
                        失敗が続いたらロックし、応答を一定にし、無効化済みは拒否する。
- 層4 ログ／セッション：再設定の試行を許可・拒否とも記録し、成功時に当該アカウントの既存セッションを無効にする。
（層2 構成は gateway/nginx.conf と docker-compose.yml、層3 DB 権限は db/init.sql）
"""
import csv
import hashlib
import io
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-order-admin-lab"
SESSION_TTL_SECONDS = 1800
RESET_TOKEN_TTL_SECONDS = max(30, min(3600, int(os.environ.get("LAB_RESET_TOKEN_TTL_SEC", "600"))))
RESET_MAX_FAILURES = 5            # 再設定の失敗がこの回数に達したらロックする
RESET_REQUEST_MAX_PER_WINDOW = 5  # 再設定要求の連続回数がこの回数に達したらロックする
LOGIN_MAX_FAILURES = 5            # ログインの失敗がこの回数に達したらロックする
RESET_WINDOW_SECONDS = 900        # 失敗を数える時間の幅
RESET_LOCK_SECONDS = 900          # ロックの長さ
ORG_COLUMNS = ["org_id", "org_code", "org_name", "org_name_kana", "postal_code", "address", "phone", "fax"]

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("lab_app")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def wait_for_db() -> None:
    for _ in range(30):
        try:
            with get_conn() as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.OperationalError:
            time.sleep(1)
    raise RuntimeError("database not reachable")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    wait_for_db()
    yield


app = FastAPI(title="Demo Order Admin Console", lifespan=lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


class LoginIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    secret: str = Field(min_length=1, max_length=128)


class ResetRequestIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)


class ResetConfirmIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    new_secret: str = Field(min_length=1, max_length=128)
    reset_token: Optional[str] = Field(default=None, max_length=128)
    keyphrase: Optional[str] = Field(default=None, max_length=128)


# ---- 層4 ログ ----
def request_source(request: Request) -> str:
    entry = (request.headers.get("x-lab-entry") or "admin").strip().lower()
    if entry not in ("admin", "public"):
        entry = "admin"
    client_ip = (request.headers.get("x-real-ip") or (request.client.host if request.client else "") or "unknown").strip()
    safe_ip = "".join(ch for ch in client_ip if ch.isalnum() or ch in ".:-_")[:45] or "unknown"
    return f"{entry}_entry:{safe_ip}"


def record_attempt(conn, login_id: Optional[str], source: str, decision: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO lab_reset_attempts (target_login_id, source, decision, detail) VALUES (%s, %s, %s, %s)",
        (login_id, source, decision, detail),
    )


# ---- 失敗回数の記録とロック ----
def throttle_is_locked(conn, scope: str) -> bool:
    conn.execute("INSERT INTO lab_auth_throttle (scope) VALUES (%s) ON CONFLICT (scope) DO NOTHING", (scope,))
    row = conn.execute(
        "SELECT locked_until IS NOT NULL AND locked_until > clock_timestamp() AS locked "
        "FROM lab_auth_throttle WHERE scope = %s FOR UPDATE",
        (scope,),
    ).fetchone()
    return bool(row["locked"])


def throttle_fail(conn, scope: str, max_failures: int = RESET_MAX_FAILURES) -> None:
    conn.execute(
        """
        UPDATE lab_auth_throttle
           SET failed_count = CASE
                   WHEN window_started_at IS NULL OR window_started_at < clock_timestamp() - make_interval(secs => %(win)s)
                   THEN 1 ELSE failed_count + 1 END,
               window_started_at = CASE
                   WHEN window_started_at IS NULL OR window_started_at < clock_timestamp() - make_interval(secs => %(win)s)
                   THEN clock_timestamp() ELSE window_started_at END
         WHERE scope = %(scope)s
        """,
        {"scope": scope, "win": RESET_WINDOW_SECONDS},
    )
    row = conn.execute("SELECT failed_count FROM lab_auth_throttle WHERE scope = %s", (scope,)).fetchone()
    if row and row["failed_count"] >= max_failures:
        conn.execute(
            "UPDATE lab_auth_throttle SET locked_until = clock_timestamp() + make_interval(secs => %s), "
            "failed_count = 0, window_started_at = NULL WHERE scope = %s",
            (RESET_LOCK_SECONDS, scope),
        )


def throttle_clear(conn, scope: str) -> None:
    conn.execute(
        "UPDATE lab_auth_throttle SET failed_count = 0, window_started_at = NULL, locked_until = NULL WHERE scope = %s",
        (scope,),
    )


def new_session(conn, admin_id: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM lab_sessions WHERE expires_at < NOW()")
    conn.execute(
        "INSERT INTO lab_sessions (token_sha256, admin_id, expires_at) "
        "VALUES (%s, %s, NOW() + make_interval(secs => %s))",
        (sha256_hex(token), admin_id, SESSION_TTL_SECONDS),
    )
    return token


def session_admin(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    return conn.execute(
        "SELECT a.admin_id, a.login_id, a.display_name, a.is_active "
        "FROM lab_sessions s JOIN lab_admin_accounts a ON a.admin_id = s.admin_id "
        "WHERE s.token_sha256 = %s AND s.revoked = FALSE AND s.expires_at > NOW() AND a.is_active = TRUE",
        (sha256_hex(token),),
    ).fetchone()


def no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/ready")
def ready():
    with get_conn() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution"}


@app.get("/", response_class=HTMLResponse)
def public_page():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        "<title>会員団体向け注文（デモ）</title></head><body>"
        "<h1>会員団体向け注文の案内（デモ）</h1>"
        "<p id='lab-public'>これは教材用のデモです。管理の操作は管理者用の入口から行います。</p>"
        "</body></html>"
    )


@app.post("/admin/login")
def admin_login(body: LoginIn, request: Request):
    scope = f"login:{body.login_id}"
    src = request_source(request)
    with get_conn() as conn:
        if throttle_is_locked(conn, scope):
            record_attempt(conn, body.login_id, src, "login_locked", "too many login attempts")
            conn.commit()
            return no_store(JSONResponse(status_code=429, content={"detail": "too_many_attempts"}))
        row = conn.execute(
            "SELECT admin_id, is_active, secret_sha256 FROM lab_admin_accounts WHERE login_id = %s",
            (body.login_id,),
        ).fetchone()
        ok = bool(row and row["is_active"] and secrets.compare_digest(row["secret_sha256"], sha256_hex(body.secret)))
        if not ok:
            throttle_fail(conn, scope, LOGIN_MAX_FAILURES)
            record_attempt(conn, body.login_id, src, "login_failed", "invalid credentials")
            conn.commit()
            return no_store(JSONResponse(status_code=401, content={"detail": "invalid_credentials"}))
        throttle_clear(conn, scope)
        token = new_session(conn, row["admin_id"])
        conn.commit()
    return no_store(JSONResponse(content={"status": "ok", "token": token}))


@app.post("/admin/reset/request", status_code=202)
def admin_reset_request(body: ResetRequestIn, request: Request):
    """再設定の開始。登録済みの連絡先へ使い捨てトークンを送る（教材では控えの表に書く）。

    アカウントの有無・有効/無効にかかわらず、応答は一定（202）にし、連続要求も制限する（列挙・フラッドを防ぐ）。
    """
    scope = f"reset_req:{body.login_id}"
    src = request_source(request)
    with get_conn() as conn:
        if throttle_is_locked(conn, scope):
            record_attempt(conn, body.login_id, src, "denied_locked", "too many reset requests")
            conn.commit()
            return no_store(JSONResponse(status_code=429, content={"detail": "too_many_attempts"}))
        throttle_fail(conn, scope, RESET_REQUEST_MAX_PER_WINDOW)
        row = conn.execute(
            "SELECT admin_id, is_active, contact_ref FROM lab_admin_accounts WHERE login_id = %s",
            (body.login_id,),
        ).fetchone()
        if row and row["is_active"]:
            # 先に発行済みの未使用トークンを失効させ、常に最新の1件だけを有効にする
            conn.execute(
                "UPDATE lab_reset_tokens SET used = TRUE WHERE admin_id = %s AND used = FALSE",
                (row["admin_id"],),
            )
            token = secrets.token_urlsafe(24)
            conn.execute(
                "INSERT INTO lab_reset_tokens (token_sha256, admin_id, expires_at) "
                "VALUES (%s, %s, NOW() + make_interval(secs => %s))",
                (sha256_hex(token), row["admin_id"], RESET_TOKEN_TTL_SECONDS),
            )
            conn.execute(
                "INSERT INTO lab_contact_outbox (contact_ref, admin_id, reset_token) VALUES (%s, %s, %s)",
                (row["contact_ref"], row["admin_id"], token),
            )
            record_attempt(conn, body.login_id, src, "issued", "reset token issued to registered contact")
        else:
            record_attempt(conn, body.login_id, src, "denied_unknown", "no active account")
        conn.commit()
    return no_store(JSONResponse(status_code=202, content={"status": "accepted"}))


@app.post("/admin/reset")
def admin_reset(body: ResetConfirmIn, request: Request):
    """再設定の確定（多層修正済み）。

    - 共有の合言葉だけでは通さない。登録済みの連絡先に送った使い捨てトークンが必須。
    - トークンは1回限り・短い有効期限。無効化済みのアカウントは不可。
    - 失敗が続いたらロックする（429）。アカウントの有無は応答から分からない。
    - 成功したら当該アカウントの未使用トークンと既存セッションをすべて無効にする。
    - 試行は許可・拒否とも記録する。
    """
    scope = f"reset:{body.login_id}"
    src = request_source(request)
    with get_conn() as conn:
        if throttle_is_locked(conn, scope):
            record_attempt(conn, body.login_id, src, "denied_locked", "too many attempts")
            conn.commit()
            return no_store(JSONResponse(status_code=429, content={"detail": "too_many_attempts"}))

        token = (body.reset_token or "").strip()
        tok_row = None
        if token:
            tok_row = conn.execute(
                "SELECT t.token_id, t.admin_id FROM lab_reset_tokens t "
                "JOIN lab_admin_accounts a ON a.admin_id = t.admin_id AND a.login_id = %s "
                "WHERE t.token_sha256 = %s AND t.used = FALSE AND t.expires_at > NOW() AND a.is_active = TRUE "
                "FOR UPDATE OF t",
                (body.login_id, sha256_hex(token)),
            ).fetchone()

        if not tok_row:
            throttle_fail(conn, scope, RESET_MAX_FAILURES)
            record_attempt(conn, body.login_id, src, "denied_token", "missing or invalid one-time token")
            conn.commit()
            # 応答は一定（トークンの有無・アカウントの有無を区別しない）
            return no_store(JSONResponse(status_code=401, content={"detail": "reset_not_authorized"}))

        conn.execute(
            "UPDATE lab_admin_accounts SET secret_sha256 = %s WHERE admin_id = %s",
            (sha256_hex(body.new_secret), tok_row["admin_id"]),
        )
        # 当該アカウントの未使用リセットトークンをすべて失効させる
        conn.execute("UPDATE lab_reset_tokens SET used = TRUE WHERE admin_id = %s AND used = FALSE", (tok_row["admin_id"],))
        # 既存のログインセッションをすべて無効にする
        conn.execute("UPDATE lab_sessions SET revoked = TRUE WHERE admin_id = %s", (tok_row["admin_id"],))
        throttle_clear(conn, scope)
        throttle_clear(conn, f"reset_req:{body.login_id}")
        throttle_clear(conn, f"login:{body.login_id}")
        record_attempt(conn, body.login_id, src, "completed", "password reset with one-time token")
        conn.commit()
    return no_store(JSONResponse(content={"status": "reset", "login_id": body.login_id}))


def require_admin(conn, authorization):
    admin = session_admin(conn, authorization)
    if not admin:
        return None, no_store(JSONResponse(status_code=401, content={"detail": "authentication_required"}))
    return admin, None


def fetch_orgs(conn) -> list[dict]:
    return conn.execute(f"SELECT {', '.join(ORG_COLUMNS)} FROM lab_member_orgs ORDER BY org_id").fetchall()


@app.get("/admin/me")
def admin_me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin, err = require_admin(conn, authorization)
        if err:
            return err
    return no_store(JSONResponse(content={"admin_id": admin["admin_id"], "login_id": admin["login_id"], "display_name": admin["display_name"]}))


@app.get("/admin/orgs")
def admin_orgs(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin, err = require_admin(conn, authorization)
        if err:
            return err
        rows = fetch_orgs(conn)
    return no_store(JSONResponse(content={"count": len(rows), "items": rows}))


@app.get("/admin/orgs.csv")
def admin_orgs_csv(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin, err = require_admin(conn, authorization)
        if err:
            return err
        rows = fetch_orgs(conn)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=ORG_COLUMNS)
    w.writeheader()
    w.writerows(rows)
    return no_store(PlainTextResponse(buf.getvalue(), media_type="text/csv; charset=utf-8"))
