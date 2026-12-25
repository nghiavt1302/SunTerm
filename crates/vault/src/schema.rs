use rusqlite::Connection;

use crate::error::VaultResult;

pub const SCHEMA_VERSION: u32 = 1;

pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS vault_meta (
    key         TEXT PRIMARY KEY,
    value       BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id          TEXT PRIMARY KEY,
    parent_id   TEXT REFERENCES groups(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,
    icon        TEXT,
    sort_order  INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    key_type        TEXT NOT NULL,
    public_key      TEXT NOT NULL,
    private_key_enc BLOB NOT NULL,
    passphrase_enc  BLOB,
    fingerprint     TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id              TEXT PRIMARY KEY,
    group_id        TEXT REFERENCES groups(id) ON DELETE SET NULL,
    label           TEXT NOT NULL,
    protocol        TEXT NOT NULL,
    hostname        TEXT,
    port            INTEGER,
    username        TEXT,
    auth_method     TEXT,
    password_enc    BLOB,
    ssh_key_id      TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
    jump_host_id    TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    extra_config    TEXT,
    last_connected  INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tags (
    id      TEXT PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    color   TEXT
);

CREATE TABLE IF NOT EXISTS host_tags (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    tag_id  TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, tag_id)
);

CREATE TABLE IF NOT EXISTS port_forwards (
    id              TEXT PRIMARY KEY,
    label           TEXT NOT NULL,
    host_id         TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    forward_type    TEXT NOT NULL,
    bind_address    TEXT NOT NULL DEFAULT '127.0.0.1',
    bind_port       INTEGER NOT NULL,
    target_host     TEXT,
    target_port     INTEGER,
    auto_start      INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snippets (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    category    TEXT,
    script      TEXT NOT NULL,
    description TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS known_hosts (
    id          TEXT PRIMARY KEY,
    hostname    TEXT NOT NULL,
    port        INTEGER NOT NULL,
    key_type    TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    trusted_at  INTEGER NOT NULL,
    UNIQUE(hostname, port, key_type)
);
"#;

pub fn configure_and_migrate(conn: &Connection) -> VaultResult<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.execute_batch(SCHEMA_SQL)?;
    conn.execute(
        "INSERT OR IGNORE INTO vault_meta (key, value) VALUES (?1, ?2)",
        ("schema_version", SCHEMA_VERSION.to_le_bytes().as_slice()),
    )?;
    Ok(())
}
