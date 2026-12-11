-- 教材用の架空データのみ（実在の人物・組織・認証情報は含まない）
-- 会員団体向け注文の管理コンソール（デモ）を、1つのアプリで提供する構成。
-- サービス管理用サイトのパスワード再設定の弱さを題材にした、多層修正済みの構成（solution ブランチ）。

-- アプリ本体が使う接続ロール
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
-- 連携用の接続ロール（他システムとの通信回線で使う想定。実運用の委託先接続を模擬）
CREATE ROLE lab_integration LOGIN PASSWORD 'lab_integration_demo_pass';

-- 管理コンソールの利用者（運用担当）。教材用に、現在のパスワードは SHA-256 だけで保存する
CREATE TABLE lab_admin_accounts (
    admin_id INTEGER PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    secret_sha256 TEXT NOT NULL,
    contact_ref TEXT NOT NULL              -- 登録済みの連絡先（教材では識別子だけ。実運用はメール等の経路）
);

INSERT INTO lab_admin_accounts (admin_id, login_id, display_name, is_active, secret_sha256, contact_ref) VALUES
    (1, 'ops-admin',     '運用管理担当（デモ）',         TRUE,  encode(sha256('secret-ops-admin-demo'::bytea), 'hex'),    'contact-ops-1'),
    (2, 'orders-admin',  '受注管理担当（デモ）',         TRUE,  encode(sha256('secret-orders-admin-demo'::bytea), 'hex'), 'contact-orders-1'),
    (3, 'retired-admin', '旧担当者（デモ・無効化済み）', FALSE, encode(sha256('secret-retired-admin-demo'::bytea), 'hex'), 'contact-retired-1');

-- 再設定用の合言葉（キーフレーズ）。教材用に、すべての管理者で共有・使い回しされた1つの値にしてある
CREATE TABLE lab_recovery_config (
    id INTEGER PRIMARY KEY,
    shared_keyphrase TEXT NOT NULL
);
INSERT INTO lab_recovery_config (id, shared_keyphrase) VALUES (1, 'lab-shared-keyphrase-demo');

-- ログイン後のセッション（トークンはハッシュだけ保存する）
CREATE TABLE lab_sessions (
    session_id SERIAL PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    admin_id INTEGER NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

-- 使い捨ての再設定トークン（solution の再設定フローで使う。main では使わない）
CREATE TABLE lab_reset_tokens (
    token_id SERIAL PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE,
    admin_id INTEGER NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE
);

-- 登録済みの連絡先へ送った内容の控え（solution で使い捨てトークンの受け渡しを模擬する。main では使わない）
CREATE TABLE lab_contact_outbox (
    msg_id SERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    contact_ref TEXT NOT NULL,
    admin_id INTEGER NOT NULL,
    reset_token TEXT NOT NULL
);

-- 失敗回数を数えてロックするための記録（solution で使う。main では使わない）
CREATE TABLE lab_auth_throttle (
    scope TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    window_started_at TIMESTAMPTZ,
    locked_until TIMESTAMPTZ
);

-- 再設定の試行の記録（許可・拒否の両方）。個人情報やトークンそのものは入れない
CREATE TABLE lab_reset_attempts (
    attempt_id SERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    target_login_id TEXT,
    source TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail TEXT
);
-- 以前から残っている過去の記録（200日前・360日前）
INSERT INTO lab_reset_attempts (logged_at, target_login_id, source, decision, detail) VALUES
    (NOW() - INTERVAL '360 days', 'ops-admin',    'admin_entry', 'completed', 'seed'),
    (NOW() - INTERVAL '200 days', 'orders-admin', 'admin_entry', 'issued',    'seed');

-- 会員団体の連絡先情報（7項目）。管理コンソールで閲覧・出力する架空データ
CREATE TABLE lab_member_orgs (
    org_id SERIAL PRIMARY KEY,
    org_code TEXT NOT NULL,
    org_name TEXT NOT NULL,
    org_name_kana TEXT NOT NULL,
    postal_code TEXT NOT NULL,
    address TEXT NOT NULL,
    phone TEXT NOT NULL,
    fax TEXT NOT NULL
);
INSERT INTO lab_member_orgs (org_code, org_name, org_name_kana, postal_code, address, phone, fax) VALUES
    ('ORG-0001', 'サンプル第一団体', 'サンプルダイイチダンタイ', '100-0001', '東京都サンプル区見本町1-1-1', '090-0000-0001', '03-0000-0001'),
    ('ORG-0002', 'サンプル第二団体', 'サンプルダイニダンタイ',   '100-0002', '東京都サンプル区見本町2-2-2', '090-0000-0002', '03-0000-0002'),
    ('ORG-0003', 'サンプル第三団体', 'サンプルダイサンダンタイ', '100-0003', '東京都サンプル区見本町3-3-3', '090-0000-0003', '03-0000-0003'),
    ('ORG-0004', 'サンプル第四団体', 'サンプルダイヨンダンタイ', '100-0004', '東京都サンプル区見本町4-4-4', '090-0000-0004', '03-0000-0004'),
    ('ORG-0005', 'サンプル第五団体', 'サンプルダイゴダンタイ',   '100-0005', '東京都サンプル区見本町5-5-5', '090-0000-0005', '03-0000-0005'),
    ('ORG-0006', 'サンプル第六団体', 'サンプルダイロクダンタイ', '100-0006', '東京都サンプル区見本町6-6-6', '090-0000-0006', '03-0000-0006'),
    ('ORG-0007', 'サンプル第七団体', 'サンプルダイナナダンタイ', '100-0007', '東京都サンプル区見本町7-7-7', '090-0000-0007', '03-0000-0007'),
    ('ORG-0008', 'サンプル第八団体', 'サンプルダイハチダンタイ', '100-0008', '東京都サンプル区見本町8-8-8', '090-0000-0008', '03-0000-0008');

-- 最小権限：既定の権限を外してから、各ロールに必要な分だけを与える
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- lab_app（アプリ本体）：業務に必要な最小限
--   管理者：参照と、再設定での secret_sha256 の更新だけ（is_active などの更新は与えない）
GRANT SELECT (admin_id, login_id, display_name, is_active, secret_sha256, contact_ref) ON lab_admin_accounts TO lab_app;
GRANT UPDATE (secret_sha256) ON lab_admin_accounts TO lab_app;
--   セッション：発行・失効・掃除
GRANT SELECT, INSERT, UPDATE, DELETE ON lab_sessions TO lab_app;
GRANT USAGE ON SEQUENCE lab_sessions_session_id_seq TO lab_app;
--   使い捨てトークン：発行・検証・使用済み化
GRANT SELECT, INSERT, UPDATE ON lab_reset_tokens TO lab_app;
GRANT USAGE ON SEQUENCE lab_reset_tokens_token_id_seq TO lab_app;
--   連絡先への控え：追記のみ
GRANT INSERT (contact_ref, admin_id, reset_token) ON lab_contact_outbox TO lab_app;
GRANT USAGE ON SEQUENCE lab_contact_outbox_msg_id_seq TO lab_app;
--   失敗回数の記録：読み書き
GRANT SELECT, INSERT, UPDATE, DELETE ON lab_auth_throttle TO lab_app;
--   試行の記録：追記（INSERT）だけ。閲覧・更新・削除・TRUNCATE は拒否する
GRANT INSERT (target_login_id, source, decision, detail) ON lab_reset_attempts TO lab_app;
GRANT USAGE ON SEQUENCE lab_reset_attempts_attempt_id_seq TO lab_app;
--   会員団体データ：参照だけ
GRANT SELECT ON lab_member_orgs TO lab_app;
-- lab_app には lab_recovery_config（共有の合言葉）への権限を与えない（合言葉には頼らない）

-- lab_integration（連携用の接続ロール）：連携に要る会員団体データの参照だけに絞る
--   管理者の秘密・共有の合言葉の参照や、他テーブルの更新・削除は権限で拒否する
GRANT SELECT (org_id, org_code, org_name, org_name_kana, postal_code, address, phone, fax) ON lab_member_orgs TO lab_integration;
