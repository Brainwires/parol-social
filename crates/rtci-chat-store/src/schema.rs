//! The schema: a version table and forward-only migrations.

use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior};

use crate::StoreError;

/// One migration step: SQL, or Rust where SQL cannot say it exactly (see step 4).
enum Step {
    Sql(&'static str),
    Rust(fn(&rusqlite::Transaction<'_>) -> Result<(), StoreError>),
}

impl Step {
    fn apply(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
        match self {
            Step::Sql(sql) => Ok(tx.execute_batch(sql)?),
            Step::Rust(f) => f(tx),
        }
    }
}

/// Each entry takes the schema from version `index` to `index + 1`. Append only: a shipped
/// migration is never edited.
const MIGRATIONS: &[Step] = &[
    // 0 → 1
    Step::Sql(
        "
    CREATE TABLE kv (
        key   TEXT PRIMARY KEY,
        value BLOB NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE contacts (
        peer_id      TEXT PRIMARY KEY,
        name         TEXT NOT NULL,
        identity_key TEXT,
        added_ms     INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE sessions (
        peer_id TEXT PRIMARY KEY,
        data    BLOB NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE messages (
        peer_id      TEXT NOT NULL,
        id           INTEGER NOT NULL,
        direction    INTEGER NOT NULL,
        state        INTEGER NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        text         TEXT NOT NULL,
        PRIMARY KEY (peer_id, id)
    ) WITHOUT ROWID;

    CREATE TABLE queue (
        seq        INTEGER PRIMARY KEY,
        peer_id    TEXT NOT NULL,
        envelope   BLOB NOT NULL,
        created_ms INTEGER NOT NULL,
        message_id INTEGER
    );
    CREATE INDEX queue_by_peer ON queue (peer_id, seq);
    ",
    ),
    // 1 → 2: what a pairing (RCP-003) leaves on a contact. `sas_verified`: both users
    // confirmed the verification code. `pairing`: a pairing is under way (1: it added the
    // contact, 2: the contact was there before); such a contact is cleaned up at the next
    // start, see `ContactRecord::pairing`.
    Step::Sql(
        "
    ALTER TABLE contacts ADD COLUMN sas_verified INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN pairing INTEGER NOT NULL DEFAULT 0;
    ",
    ),
    // 2 → 3: multi-device accounts (RCP-014). Sessions and the sender queue are keyed by
    // `(peer_id, device_id)` (RCP-014-MUST-066, MUST-069); a session or queue row of the
    // single-device layout becomes the contact's one unnamed device (`device_id = ''`,
    // RCP-014 §9.7). `device_lists` holds, per account (the own one and each contact), the
    // device lists accepted so far (§5.2, §5.6) as one opaque blob the client encodes.
    Step::Sql(
        "
    CREATE TABLE sessions_v3 (
        peer_id   TEXT NOT NULL,
        device_id TEXT NOT NULL DEFAULT '',
        data      BLOB NOT NULL,
        PRIMARY KEY (peer_id, device_id)
    ) WITHOUT ROWID;
    INSERT INTO sessions_v3 (peer_id, device_id, data) SELECT peer_id, '', data FROM sessions;
    DROP TABLE sessions;
    ALTER TABLE sessions_v3 RENAME TO sessions;

    ALTER TABLE queue ADD COLUMN device_id TEXT NOT NULL DEFAULT '';
    CREATE INDEX queue_by_device ON queue (peer_id, device_id, seq);

    CREATE TABLE device_lists (
        peer_id TEXT PRIMARY KEY,
        state   BLOB NOT NULL
    ) WITHOUT ROWID;
    ",
    ),
    // 3 → 4: post-quantum sessions (RCP-002 §11, RCP-015). A session's `data` is the client's
    // tagged export (`rtci_chat_core::session::Ratchet::export_bytes`): one byte for the kind of
    // session (0xA0 classical, 0xA1 post-quantum; RCP-002-MUST-060), then the kind's own state.
    // A post-quantum session's RCP-015 epoch state is inside the same blob as its Double
    // Ratchet state, so the two are always written together (RCP-015-MUST-024). Every row so far
    // is a classical session's untagged Double Ratchet export: the tag is put in front of it.
    Step::Rust(tag_sessions_classical),
    // 4 → 5: `carrier` marks a queued envelope that is the RCP-015 §5.7 carrier of the next
    // envelope queued for the same device; the client evicts the two together. Every row so
    // far is not one.
    Step::Sql(
        "
    ALTER TABLE queue ADD COLUMN carrier INTEGER NOT NULL DEFAULT 0;
    ",
    ),
    // 5 → 6: `pq_seen` on a contact: a post-quantum bundle or session of the contact's
    // was seen once, so a classical bundle of theirs is refused afterwards whatever the
    // policy says (security review L-8; RCP-002-MUST-061's rule for a listed device,
    // kept per peer). Every row so far: not yet.
    Step::Sql(
        "
    ALTER TABLE contacts ADD COLUMN pq_seen INTEGER NOT NULL DEFAULT 0;
    ",
    ),
    // 6 → 7: disappearing messages, replies, and emoji reactions (RCP-001 v0.27).
    // `wire_id`: 128-bit logical message id (32 lowercase hex chars) shared across peers
    // and devices for replies and reactions. `expires_at_ms`: Unix ms when the message
    // disappears. `reply_to_id`: logical wire id of the message replied to.
    // `conversation_ephemeral`: per-conversation disappearing timer in seconds.
    // `reactions`: emoji reactions keyed by `(message_id, sender_peer_id, emoji)`.
    Step::Sql(
        "
    ALTER TABLE messages ADD COLUMN wire_id TEXT;
    ALTER TABLE messages ADD COLUMN expires_at_ms INTEGER;
    ALTER TABLE messages ADD COLUMN reply_to_id TEXT;
    CREATE INDEX messages_by_wire_id ON messages (peer_id, wire_id);
    CREATE INDEX messages_by_expiry ON messages (expires_at_ms) WHERE expires_at_ms IS NOT NULL;

    CREATE TABLE conversation_ephemeral (
        peer_id                     TEXT PRIMARY KEY,
        conversation_ephemeral_secs INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE reactions (
        message_id     TEXT NOT NULL,
        sender_peer_id TEXT NOT NULL,
        emoji          TEXT NOT NULL,
        timestamp_ms   INTEGER NOT NULL,
        PRIMARY KEY (message_id, sender_peer_id, emoji)
    ) WITHOUT ROWID;
    ",
    ),
    // 7 → 8: RFC 9420 MLS groups (RCP-012): persisted group snapshots, verified member roster,
    // group message history, and unconsumed single-use KeyPackage init-key secrets.
    Step::Sql(
        "
    CREATE TABLE mls_groups (
        group_id   TEXT PRIMARY KEY,
        name       TEXT NOT NULL,
        epoch      INTEGER NOT NULL,
        state      BLOB NOT NULL,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
    ) WITHOUT ROWID;

    CREATE TABLE mls_group_members (
        group_id   TEXT NOT NULL,
        leaf_index INTEGER NOT NULL,
        peer_id    TEXT NOT NULL,
        device_id  TEXT NOT NULL,
        device_key TEXT NOT NULL,
        PRIMARY KEY (group_id, leaf_index)
    ) WITHOUT ROWID;
    CREATE INDEX mls_group_members_by_peer ON mls_group_members (group_id, peer_id);

    CREATE TABLE mls_messages (
        group_id         TEXT NOT NULL,
        id               INTEGER NOT NULL,
        epoch            INTEGER NOT NULL,
        sender_peer_id   TEXT NOT NULL,
        sender_device_id TEXT NOT NULL,
        direction        INTEGER NOT NULL,
        state            INTEGER NOT NULL,
        timestamp_ms     INTEGER NOT NULL,
        text             TEXT NOT NULL,
        wire_id          TEXT,
        expires_at_ms    INTEGER,
        reply_to_id      TEXT,
        PRIMARY KEY (group_id, id)
    ) WITHOUT ROWID;
    CREATE INDEX mls_messages_by_time ON mls_messages (group_id, timestamp_ms);

    CREATE TABLE mls_key_packages (
        kp_id        TEXT PRIMARY KEY,
        key_package  BLOB NOT NULL,
        secret       BLOB NOT NULL,
        created_secs INTEGER NOT NULL,
        expires_secs INTEGER NOT NULL,
        uploaded     INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID;
    ",
    ),
];

/// Step 4: `data = 0xA0 || data` for every session row, byte for byte, as a BLOB. Not done
/// in SQL: `X'A0' || data` is a string concatenation whose result is TEXT (SQLite converts
/// both operands to text), and a TEXT value is not what the column's readers accept
/// (`InvalidColumnType`); each row is read as bytes and written back as a blob parameter.
fn tag_sessions_classical(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    let rows: Vec<(String, String, Vec<u8>)> = {
        let mut stmt = tx.prepare("SELECT peer_id, device_id, data FROM sessions")?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?
    };
    let mut update =
        tx.prepare("UPDATE sessions SET data = ?3 WHERE peer_id = ?1 AND device_id = ?2")?;
    for (peer_id, device_id, data) in rows {
        let mut tagged = zeroize::Zeroizing::new(Vec::with_capacity(data.len() + 1));
        tagged.push(0xA0);
        tagged.extend_from_slice(&data);
        let mut data = data;
        zeroize::Zeroize::zeroize(&mut data);
        update.execute(rusqlite::params![peer_id, device_id, tagged.as_slice()])?;
    }
    Ok(())
}

/// The schema version this build reads and writes.
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// Bring the database to [`SCHEMA_VERSION`], one transaction per step. Also takes the
/// write lock once, so a second instance on the same files is noticed at open.
pub(crate) fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
            id      INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO schema_version (id, version) VALUES (1, 0);",
    )?;
    tx.commit()?;

    loop {
        let found = version(conn)?;
        if found > SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        if found == SCHEMA_VERSION {
            return Ok(());
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        MIGRATIONS[found as usize].apply(&tx)?;
        tx.execute(
            "UPDATE schema_version SET version = ?1 WHERE id = 1",
            [found + 1],
        )?;
        tx.commit()?;
        tracing::info!(version = found + 1, "store schema migrated");
    }
}

pub(crate) fn version(conn: &Connection) -> Result<u32, StoreError> {
    let v: Option<u32> = conn
        .query_row("SELECT version FROM schema_version WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    v.ok_or(StoreError::Corrupt("schema_version"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    /// A database at schema version `v`, as a build of that version left it.
    fn database_at(v: usize) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_version (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL);
             INSERT INTO schema_version (id, version) VALUES (1, 0);",
        )
        .unwrap();
        for m in &MIGRATIONS[..v] {
            let tx = conn.transaction().unwrap();
            m.apply(&tx).unwrap();
            tx.commit().unwrap();
        }
        conn.execute("UPDATE schema_version SET version = ?1", [v as i64])
            .unwrap();
        conn
    }

    /// RCP-014 §9.7: a single-device store's sessions and queue rows become the contact's
    /// one unnamed device, keyed by `(peer_id, '')`, and nothing is lost on the way.
    #[test]
    fn a_single_device_store_migrates_its_sessions_and_queue_to_the_unnamed_device() {
        let mut conn = database_at(2);
        conn.execute(
            "INSERT INTO sessions (peer_id, data) VALUES ('aa', x'0102'), ('bb', x'0304')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO queue (seq, peer_id, envelope, created_ms, message_id)
             VALUES (1, 'aa', x'ff', 5, 7), (2, 'bb', x'ee', 6, NULL)",
            [],
        )
        .unwrap();

        migrate(&mut conn).unwrap();
        assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);

        let mut stmt = conn
            .prepare("SELECT peer_id, device_id, data FROM sessions ORDER BY peer_id")
            .unwrap();
        let rows: Vec<(String, String, Vec<u8>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                // Step 4 tags each as classical (0xA0) in front of the bytes it held.
                ("aa".into(), String::new(), vec![0xA0, 1, 2]),
                ("bb".into(), String::new(), vec![0xA0, 3, 4]),
            ]
        );
        // The primary key is now the pair: a device session sits beside the unnamed one.
        conn.execute(
            "INSERT INTO sessions (peer_id, device_id, data) VALUES ('aa', 'd1', x'09')",
            [],
        )
        .unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sessions WHERE peer_id = 'aa'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 2);

        let mut stmt = conn
            .prepare("SELECT seq, peer_id, device_id, envelope, message_id FROM queue ORDER BY seq")
            .unwrap();
        type QueueRow = (i64, String, String, Vec<u8>, Option<i64>);
        let rows: Vec<QueueRow> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (1, "aa".into(), String::new(), vec![0xff], Some(7)),
                (2, "bb".into(), String::new(), vec![0xee], None),
            ]
        );
        conn.execute(
            "INSERT INTO device_lists (peer_id, state) VALUES (?1, ?2)",
            params!["aa", vec![1u8, 2, 3]],
        )
        .unwrap();
    }

    /// RCP-002-MUST-060, RCP-015-MUST-024: a session row of a store written before
    /// post-quantum sessions is a classical session; the migration tags it so, in front of
    /// the Double Ratchet export it held, and touches nothing else of the row.
    #[test]
    fn stored_sessions_are_tagged_classical() {
        let mut conn = database_at(3);
        conn.execute(
            "INSERT INTO sessions (peer_id, device_id, data) VALUES ('aa', '', x'01aabb'), ('aa', 'd1', x'01cc')",
            [],
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);
        let mut stmt = conn
            .prepare("SELECT peer_id, device_id, data FROM sessions ORDER BY device_id")
            .unwrap();
        let rows: Vec<(String, String, Vec<u8>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("aa".into(), String::new(), vec![0xA0, 0x01, 0xaa, 0xbb]),
                ("aa".into(), "d1".into(), vec![0xA0, 0x01, 0xcc]),
            ]
        );
        // Stored as BLOBs, not TEXT: what `X'A0' || data` would have made.
        let types: Vec<String> = conn
            .prepare("SELECT typeof(data) FROM sessions")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(types, ["blob", "blob"]);
    }

    /// Step 4 is byte-exact for any session bytes: NUL, bytes that are not UTF-8, empty.
    #[test]
    fn the_classical_tag_keeps_every_byte() {
        let mut conn = database_at(3);
        let all: Vec<u8> = (0..=255u8).collect();
        let cases: Vec<Vec<u8>> = vec![vec![], vec![0], vec![0xff, 0xfe, 0x00, 0xc3], all];
        for (i, data) in cases.iter().enumerate() {
            conn.execute(
                "INSERT INTO sessions (peer_id, device_id, data) VALUES (?1, '', ?2)",
                params![format!("p{i}"), data],
            )
            .unwrap();
        }
        migrate(&mut conn).unwrap();
        for (i, data) in cases.iter().enumerate() {
            let (kind, got): (String, Vec<u8>) = conn
                .query_row(
                    "SELECT typeof(data), data FROM sessions WHERE peer_id = ?1",
                    [format!("p{i}")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(kind, "blob");
            let mut want = vec![0xA0];
            want.extend_from_slice(data);
            assert_eq!(got, want, "case {i}");
        }
    }

    /// Migration 6 → 7 preserves existing messages and creates the ephemeral timer and
    /// reactions tables with the expected primary keys and nullable message columns.
    #[test]
    fn v6_to_v7_migration_preserves_messages_and_adds_messaging_tables() {
        let mut conn = database_at(6);
        conn.execute(
            "INSERT INTO messages (peer_id, id, direction, state, timestamp_ms, text)
             VALUES ('aa', 1, 0, 1, 1000, 'before migration')",
            [],
        )
        .unwrap();

        migrate(&mut conn).unwrap();
        assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);
        assert!(version(&conn).unwrap() >= 7);

        let (text, wire_id, expires_at_ms, reply_to_id): (
            String,
            Option<String>,
            Option<i64>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT text, wire_id, expires_at_ms, reply_to_id FROM messages WHERE peer_id = 'aa' AND id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(text, "before migration");
        assert_eq!(wire_id, None);
        assert_eq!(expires_at_ms, None);
        assert_eq!(reply_to_id, None);

        conn.execute(
            "INSERT INTO conversation_ephemeral (peer_id, conversation_ephemeral_secs) VALUES ('aa', 300)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO reactions (message_id, sender_peer_id, emoji, timestamp_ms)
             VALUES ('deadbeef', 'aa', '👍', 2000)",
            [],
        )
        .unwrap();
    }

    /// Migration 7 → 8 preserves existing messaging tables and adds the four RCP-012 MLS tables.
    #[test]
    fn v7_to_v8_migration_adds_mls_tables() {
        let mut conn = database_at(7);
        conn.execute(
            "INSERT INTO messages (peer_id, id, direction, state, timestamp_ms, text, wire_id)
             VALUES ('aa', 1, 0, 1, 1000, 'keep me', '00112233445566778899aabbccddeeff')",
            [],
        )
        .unwrap();

        migrate(&mut conn).unwrap();
        assert_eq!(version(&conn).unwrap(), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 8);

        let text: String = conn
            .query_row(
                "SELECT text FROM messages WHERE peer_id = 'aa' AND id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(text, "keep me");

        conn.execute(
            "INSERT INTO mls_groups (group_id, name, epoch, state, created_ms, updated_ms)
             VALUES ('g1', 'Team', 0, x'0102', 100, 100)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO mls_group_members (group_id, leaf_index, peer_id, device_id, device_key)
             VALUES ('g1', 0, 'aa', 'd1', 'dk1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO mls_messages
             (group_id, id, epoch, sender_peer_id, sender_device_id, direction, state, timestamp_ms, text)
             VALUES ('g1', 1, 0, 'aa', 'd1', 0, 1, 200, 'hello group')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO mls_key_packages (kp_id, key_package, secret, created_secs, expires_secs, uploaded)
             VALUES ('kp1', x'aa', x'bb', 1000, 2000, 0)",
            [],
        )
        .unwrap();
    }
}
