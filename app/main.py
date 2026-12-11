"""会員団体向け注文の管理コンソール（デモ）。

教材用に意図的な不備を含む、脆弱性のある構成（main ブランチ）。架空データのみを扱う。
サービス管理用サイトのパスワード再設定の弱さを題材にしている。

入口：
  /            公開側の案内ページ
  /admin/*     管理コンソール（ログイン・再設定・会員団体データの閲覧／出力）
"""
import csv
import hashlib
import io
import os
import secrets
import time
from contextlib import asynccontextmanager
from typing import Optional

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-order-admin-lab"
SESSION_TTL_SECONDS = 1800
ORG_COLUMNS = ["org_id", "org_code", "org_name", "org_name_kana", "postal_code", "address", "phone", "fax"]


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


def rotate_reset_attempts() -> None:
    # 設定の不備：容量節約のつもりで、再設定の試行の記録を7日より古いものから消している
    with get_conn() as conn:
        conn.execute("DELETE FROM lab_reset_attempts WHERE logged_at < NOW() - INTERVAL '7 days'")
        conn.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    wait_for_db()
    rotate_reset_attempts()
    yield


app = FastAPI(title="Demo Order Admin Console", lifespan=lifespan)


class LoginIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    secret: str = Field(min_length=1, max_length=128)


class ResetIn(BaseModel):
    login_id: str = Field(min_length=1, max_length=64)
    keyphrase: str = Field(min_length=1, max_length=128)
    new_secret: str = Field(min_length=1, max_length=128)


def new_session(conn: psycopg.Connection, admin_id: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM lab_sessions WHERE expires_at < NOW()")
    conn.execute(
        "INSERT INTO lab_sessions (token_sha256, admin_id, expires_at) "
        "VALUES (%s, %s, NOW() + make_interval(secs => %s))",
        (sha256_hex(token), admin_id, SESSION_TTL_SECONDS),
    )
    conn.commit()
    return token


def session_admin(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None
    row = conn.execute(
        "SELECT a.admin_id, a.login_id, a.display_name, a.is_active "
        "FROM lab_sessions s JOIN lab_admin_accounts a ON a.admin_id = s.admin_id "
        "WHERE s.token_sha256 = %s AND s.revoked = FALSE AND s.expires_at > NOW()",
        (sha256_hex(token),),
    ).fetchone()
    return row


@app.get("/ready")
def ready():
    with get_conn() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main"}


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
def admin_login(body: LoginIn):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT admin_id, is_active, secret_sha256 FROM lab_admin_accounts WHERE login_id = %s",
            (body.login_id,),
        ).fetchone()
        if not row or not row["is_active"] or row["secret_sha256"] != sha256_hex(body.secret):
            return JSONResponse(status_code=401, content={"detail": "invalid_credentials"})
        token = new_session(conn, row["admin_id"])
    return {"status": "ok", "token": token}


@app.post("/admin/reset")
def admin_reset(body: ResetIn):
    """パスワード再設定（教材用の脆弱な実装）。

    - 共有の合言葉（キーフレーズ）が合えば、誰の管理者アカウントでも新しい秘密に変えられる。
    - 試行回数の制限がない（何度でも試せる）。
    - 登録済みの連絡先に送る使い捨てトークンを使わない。
    - 存在しないアカウントかどうかが応答から分かる（列挙できる）。
    - 無効化済みのアカウントでも再設定できてしまう。
    - 再設定しても既存のログインセッションは無効にならない。
    - 試行を記録しない。
    """
    with get_conn() as conn:
        row = conn.execute(
            "SELECT admin_id FROM lab_admin_accounts WHERE login_id = %s",
            (body.login_id,),
        ).fetchone()
        if not row:
            return JSONResponse(status_code=404, content={"detail": "unknown_account"})
        keyphrase = conn.execute("SELECT shared_keyphrase FROM lab_recovery_config WHERE id = 1").fetchone()["shared_keyphrase"]
        if body.keyphrase != keyphrase:
            return JSONResponse(status_code=403, content={"detail": "keyphrase_mismatch"})
        conn.execute(
            "UPDATE lab_admin_accounts SET secret_sha256 = %s WHERE admin_id = %s",
            (sha256_hex(body.new_secret), row["admin_id"]),
        )
        conn.commit()
    return {"status": "reset", "login_id": body.login_id}


def require_admin(conn, authorization):
    admin = session_admin(conn, authorization)
    if not admin:
        return None, JSONResponse(status_code=401, content={"detail": "authentication_required"})
    return admin, None


def fetch_orgs(conn: psycopg.Connection) -> list[dict]:
    return conn.execute(f"SELECT {', '.join(ORG_COLUMNS)} FROM lab_member_orgs ORDER BY org_id").fetchall()


@app.get("/admin/me")
def admin_me(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin, err = require_admin(conn, authorization)
        if err:
            return err
    return {"admin_id": admin["admin_id"], "login_id": admin["login_id"], "display_name": admin["display_name"]}


@app.get("/admin/orgs")
def admin_orgs(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin, err = require_admin(conn, authorization)
        if err:
            return err
        rows = fetch_orgs(conn)
    return {"count": len(rows), "items": rows}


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
    return PlainTextResponse(buf.getvalue(), media_type="text/csv; charset=utf-8")
