-- 教材用の架空データのみ。実在の個人・組織・認証情報は含みません。
-- Directory（社内の人事・アカウント台帳）と VPN 機器ローカルのアカウント表、業務サーバの契約データ、VPN 認証の記録表。

CREATE TABLE directory_accounts (
    username      TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    department    TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    disabled_at   TIMESTAMPTZ
);

-- VPN 機器（ゲートウェイ）側に残るローカルアカウント。Directory の無効化とは同期されていない。
CREATE TABLE vpn_local_accounts (
    username       TEXT PRIMARY KEY,
    password_salt  TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE
);

-- 業務サーバに保存された保険契約データ（すべて架空）
CREATE TABLE contracts (
    policy_no        TEXT PRIMARY KEY,
    holder_name      TEXT NOT NULL,
    holder_address   TEXT NOT NULL,
    holder_phone     TEXT NOT NULL,
    holder_email     TEXT NOT NULL,
    product_type     TEXT NOT NULL,
    bank_name        TEXT NOT NULL,
    bank_account_no  TEXT NOT NULL
);

-- VPN 認証・トンネル利用の記録表（main ではゲートウェイが一切書き込まない）
CREATE TABLE vpn_auth_events (
    event_id     BIGSERIAL PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    username     TEXT,
    event_type   TEXT NOT NULL,
    decision     TEXT NOT NULL,
    alert        BOOLEAN NOT NULL DEFAULT FALSE,
    source_ip    TEXT,
    detail       TEXT
);

INSERT INTO directory_accounts (username, display_name, department, status, disabled_at) VALUES
    ('ex_staff01', '伊藤 美咲', 'サンプル営業部（退職済み）', 'disabled', '2026-01-31 18:00:00+09'),
    ('staff02',    '渡辺 健太', 'サンプル保険部',             'active',   NULL),
    ('staff03',    '中村 彩',   'サンプル総務部',             'active',   NULL);

-- パスワードは教材用の固定値（PBKDF2-SHA256, 100000 回）。README の演習手順を参照。
INSERT INTO vpn_local_accounts (username, password_salt, password_hash, enabled) VALUES
    ('ex_staff01', '5a1f0c3e9b7d2a46', '99ecedeea4a18726f4d16bac45dac26e1b6f2898adf6a2f140606d54b5c17841', TRUE),
    ('staff02',    '7c2e4b9d1f3a5c68', 'a822167020b32ee89932077d4fff7b6df6713cd7baee506eb2835f61bdfec295', TRUE),
    ('staff03',    '9e4d6a1b3c5f7e80', '18feb19b7ba0b182dfa9077a2ef180f6dbfac8d4802c01f6afa32eb8787a0a5a', TRUE);

INSERT INTO contracts VALUES
    ('LAB-P-0001', '山田 太郎', '東京都サンプル区1-1-1', '090-0000-0031', 'taro.yamada@example.invalid',   '自動車保険（架空）', 'サンプル銀行 本店', '7300011'),
    ('LAB-P-0002', '佐藤 花子', '東京都サンプル区2-2-2', '090-0000-0032', 'hanako.sato@example.invalid',   '火災保険（架空）',   'サンプル銀行 北支店', '7300012'),
    ('LAB-P-0003', '鈴木 一郎', '東京都サンプル区3-3-3', '090-0000-0033', 'ichiro.suzuki@example.invalid', '傷害保険（架空）',   'サンプル信用金庫 中央支店', '7300013'),
    ('LAB-P-0004', '高橋 由美', '東京都サンプル区4-4-4', '090-0000-0034', 'yumi.takahashi@example.invalid', '生命保険（架空）',  'サンプル銀行 南支店', '7300014');

-- アプリ接続ロール
CREATE ROLE vpn_gw  LOGIN PASSWORD 'vpn_gw_demo_pass';
CREATE ROLE biz_app LOGIN PASSWORD 'biz_app_demo_pass';

-- 最小権限（層2）：VPN ゲートウェイ用ロールは認証に要る表の SELECT と記録表への INSERT だけ。
-- 契約表 contracts は業務サーバ用ロールだけが読める。記録表の改ざん（UPDATE/DELETE）はどちらにも許さない。
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO vpn_gw, biz_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT ON directory_accounts, vpn_local_accounts TO vpn_gw;
GRANT INSERT ON vpn_auth_events TO vpn_gw;
GRANT USAGE ON SEQUENCE vpn_auth_events_event_id_seq TO vpn_gw;
GRANT SELECT ON contracts TO biz_app;
