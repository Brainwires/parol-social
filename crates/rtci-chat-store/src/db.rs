//! The encrypted database: open (key, cipher, WAL, migrations, legacy import), typed reads,
//! transactional incremental writes, wipe.

use std::ffi::c_int;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngCore as _;
use rusqlite::{Connection, ErrorCode, OptionalExtension as _, Transaction, params};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::key::{KEY_FILE, KeyProvider, StoreKey};
use crate::model::{
    ContactRecord, DeliveryState, DeviceListsRecord, Direction, MessageRecord,
    MlsGroupMemberRecord, MlsGroupRecord, MlsKeyPackageRecord, MlsMessageRecord, Op,
    OwnDeviceRecord, QueuedRecord, ReactionRecord, SessionRecord,
};
use crate::{StoreError, fsutil, legacy, schema};

/// The database file's name in the data directory (SQLite adds `-wal` beside it).
pub const DB_FILE: &str = "store.db";
/// The plaintext metadata file: which key provider the store was created with, and the
/// key's id.
pub const META_FILE: &str = "store.json";

/// How long an open waits for another instance to let go of the files (a restart whose
/// previous instance is still flushing).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const KV_IDENTITY: &str = "identity";
const KV_NEXT_MESSAGE_ID: &str = "next_message_id";
/// RCP-014: this device's key secret, the account's public key, the certificate and the
/// pre-key secrets (`OwnDeviceRecord`).
const KV_DEVICE_SECRET: &str = "device_secret";
const KV_ACCOUNT_PUBLIC: &str = "account_public";
const KV_DEVICE_CERT: &str = "device_cert";
const KV_DEVICE_PREKEYS: &str = "device_prekeys";
const SETTING_PREFIX: &str = "setting:";

#[derive(Serialize, Deserialize)]
struct Meta {
    format: u32,
    key_provider: String,
    key_id: String,
}

const META_FORMAT: u32 = 1;

fn read_meta(dir: &Path) -> Result<Option<Meta>, StoreError> {
    let bytes = match std::fs::read(dir.join(META_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta: Meta = serde_json::from_slice(&bytes)
        .map_err(|e| StoreError::Metadata(format!("{META_FILE}: {e}")))?;
    if meta.format != META_FORMAT {
        return Err(StoreError::Metadata(format!(
            "{META_FILE}: unknown format {}",
            meta.format
        )));
    }
    Ok(Some(meta))
}

fn write_meta(dir: &Path, meta: &Meta) -> Result<(), StoreError> {
    let bytes =
        serde_json::to_vec(meta).map_err(|e| StoreError::Metadata(format!("{META_FILE}: {e}")))?;
    fsutil::write_private_atomic(&dir.join(META_FILE), &bytes)?;
    Ok(())
}

/// An open encrypted store. Synchronous; hand it to a [`crate::Writer`] to keep commits off
/// an async task.
pub struct Database {
    conn: Connection,
    dir: PathBuf,
    provider: Arc<dyn KeyProvider>,
    key_id: String,
    imported_legacy: bool,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("provider", &self.provider.kind())
            .finish_non_exhaustive()
    }
}

impl Database {
    /// Open the store in `dir`, creating it (and its key) on first use.
    ///
    /// - The key comes from `provider`. A store remembers the kind of provider it was created
    ///   with and refuses any other ([`StoreError::KeyProviderMismatch`]); a store whose key
    ///   has gone from the provider is not recreated ([`StoreError::KeyMissing`]).
    /// - A plaintext data directory from M1 slices 1-2 is imported, verified, and its files
    ///   are overwritten and removed.
    /// - Only one instance may have a store open ([`StoreError::Busy`] after a short wait).
    pub fn open(dir: &Path, provider: Arc<dyn KeyProvider>) -> Result<Database, StoreError> {
        Database::open_with(dir, provider, BUSY_TIMEOUT)
    }

    pub(crate) fn open_with(
        dir: &Path,
        provider: Arc<dyn KeyProvider>,
        busy_timeout: Duration,
    ) -> Result<Database, StoreError> {
        initialize_sqlite()?;
        fsutil::create_private_dir(dir)?;
        let db_path = dir.join(DB_FILE);
        let db_exists = db_path.exists();

        let (key, key_id) = match read_meta(dir)? {
            Some(meta) => {
                if meta.key_provider != provider.kind() {
                    return Err(StoreError::KeyProviderMismatch {
                        created_with: meta.key_provider,
                        configured: provider.kind().to_owned(),
                    });
                }
                match provider.load(&meta.key_id)? {
                    Some(key) => (key, meta.key_id),
                    None if db_exists => {
                        return Err(StoreError::KeyMissing {
                            provider: provider.kind().to_owned(),
                        });
                    }
                    // Metadata without a database: an earlier first run stopped early, or
                    // the database was removed by hand. Nothing can be lost.
                    None => {
                        let key = StoreKey::generate();
                        provider.store(&meta.key_id, &key)?;
                        (key, meta.key_id)
                    }
                }
            }
            None if db_exists => {
                return Err(StoreError::Metadata(format!(
                    "{META_FILE} is missing next to {DB_FILE}"
                )));
            }
            None => {
                let mut id = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut id);
                let meta = Meta {
                    format: META_FORMAT,
                    key_provider: provider.kind().to_owned(),
                    key_id: hex::encode(id),
                };
                // Metadata first: a crash before the key is stored leaves the case above,
                // not a key nobody can find again.
                write_meta(dir, &meta)?;
                let key = StoreKey::generate();
                provider.store(&meta.key_id, &key)?;
                (key, meta.key_id)
            }
        };

        let mut conn = Connection::open(&db_path)?;
        apply_key(&conn, &key)?;
        drop(key);
        conn.busy_timeout(busy_timeout)?;
        // Wipe SQLCipher's page buffers when it frees them.
        pragma(&conn, "PRAGMA cipher_memory_security = ON")?;
        // One instance per store: the file lock is held until this connection closes, and
        // no shared-memory file is created beside the WAL.
        pragma(&conn, "PRAGMA locking_mode = EXCLUSIVE")?;
        // The first read decrypts page 1: this is where a wrong key shows.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(open_error)?;
        pragma(&conn, "PRAGMA journal_mode = WAL").map_err(open_error)?;
        // Every commit is synced: a ratchet step must not be lost to a power cut.
        pragma(&conn, "PRAGMA synchronous = FULL")?;
        // Deleted rows (old messages, replaced session state) are zeroed in their pages.
        pragma(&conn, "PRAGMA secure_delete = ON")?;
        schema::migrate(&mut conn).map_err(|e| match e {
            StoreError::Sqlite(e) => open_error(e),
            other => other,
        })?;
        fsutil::restrict_file(&db_path);
        fsutil::restrict_file(&wal_path(&db_path));

        let mut db = Database {
            conn,
            dir: dir.to_owned(),
            provider,
            key_id,
            imported_legacy: false,
        };
        db.imported_legacy = legacy::import(&mut db)?;
        Ok(db)
    }

    /// The data directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether this open imported a plaintext data directory.
    pub fn imported_legacy(&self) -> bool {
        self.imported_legacy
    }

    /// The schema version this database is at (see [`crate::SCHEMA_VERSION`]).
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        schema::version(&self.conn)
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    // ── Identity ──────────────────────────────────────────────────

    /// The Ed25519 identity secret, if one is stored.
    pub fn identity_secret(&self) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError> {
        identity_secret(&self.conn)
    }

    /// Store the identity secret. Storing the same secret again is a no-op; a different one
    /// is refused ([`StoreError::IdentityExists`]): the identity is never overwritten.
    pub fn set_identity_secret(&mut self, secret: &[u8; 32]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        set_identity_secret(&tx, secret)?;
        tx.commit()?;
        Ok(())
    }

    /// This device's RCP-014 identity, if it was created (a store written before RCP-014, or
    /// a brand-new one, has none yet: the client creates it on first run, RCP-014-MUST-016).
    pub fn own_device(&self) -> Result<Option<OwnDeviceRecord>, StoreError> {
        let Some(secret) = kv_get(&self.conn, KV_DEVICE_SECRET)?.map(Zeroizing::new) else {
            return Ok(None);
        };
        let mut device_secret = Zeroizing::new([0u8; 32]);
        if secret.len() != 32 {
            return Err(StoreError::Corrupt("kv.device_secret"));
        }
        device_secret.copy_from_slice(&secret);
        let account_public: [u8; 32] = kv_get(&self.conn, KV_ACCOUNT_PUBLIC)?
            .ok_or(StoreError::Corrupt("kv.account_public"))?
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Corrupt("kv.account_public"))?;
        let certificate =
            kv_get(&self.conn, KV_DEVICE_CERT)?.ok_or(StoreError::Corrupt("kv.device_cert"))?;
        let prekeys = kv_get(&self.conn, KV_DEVICE_PREKEYS)?
            .map(Zeroizing::new)
            .ok_or(StoreError::Corrupt("kv.device_prekeys"))?;
        Ok(Some(OwnDeviceRecord {
            device_secret,
            account_public,
            certificate,
            prekeys,
        }))
    }

    // ── Reads ─────────────────────────────────────────────────────

    /// Every contact.
    pub fn contacts(&self) -> Result<Vec<ContactRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT peer_id, name, identity_key, added_ms, sas_verified, pairing, pq_seen
             FROM contacts ORDER BY added_ms, peer_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ContactRecord {
                peer_id: r.get(0)?,
                name: r.get(1)?,
                identity_key: r.get(2)?,
                added_ms: from_db(r.get(3)?),
                sas_verified: r.get(4)?,
                pairing: r.get(5)?,
                pq_seen: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every stored session, by peer and then by device (the unnamed device first).
    pub fn sessions(&self) -> Result<Vec<SessionRecord>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer_id, device_id, data FROM sessions ORDER BY peer_id, device_id")?;
        let rows = stmt.query_map([], |r| {
            Ok(SessionRecord {
                peer_id: r.get(0)?,
                device_id: device_from_db(r.get(1)?),
                data: Zeroizing::new(r.get(2)?),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The device lists held for every account.
    pub fn device_lists(&self) -> Result<Vec<DeviceListsRecord>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer_id, state FROM device_lists ORDER BY peer_id")?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceListsRecord {
                peer_id: r.get(0)?,
                state: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every message, by contact and then by id.
    pub fn messages(&self) -> Result<Vec<MessageRecord>, StoreError> {
        self.query_messages(
            "SELECT peer_id, id, direction, state, timestamp_ms, text, wire_id, expires_at_ms, reply_to_id
             FROM messages ORDER BY peer_id, id",
            params![],
        )
    }

    /// One contact's messages, by id.
    pub fn messages_for(&self, peer_id: &str) -> Result<Vec<MessageRecord>, StoreError> {
        self.query_messages(
            "SELECT peer_id, id, direction, state, timestamp_ms, text, wire_id, expires_at_ms, reply_to_id
             FROM messages WHERE peer_id = ?1 ORDER BY id",
            params![peer_id],
        )
    }

    fn query_messages(
        &self,
        sql: &str,
        params: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<MessageRecord>, StoreError> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(MessageRecord {
                peer_id: r.get(0)?,
                id: from_db(r.get(1)?),
                direction: Direction::from_code(r.get(2)?)
                    .ok_or(StoreError::Corrupt("messages.direction"))?,
                state: DeliveryState::from_code(r.get(3)?)
                    .ok_or(StoreError::Corrupt("messages.state"))?,
                timestamp_ms: from_db(r.get(4)?),
                text: r.get(5)?,
                wire_id: r.get(6)?,
                expires_at_ms: r.get::<_, Option<i64>>(7)?.map(from_db),
                reply_to_id: r.get(8)?,
            });
        }
        Ok(out)
    }

    /// Set or clear the disappearing-messages timer (in seconds) for a conversation.
    pub fn set_conversation_ephemeral_timer(
        &mut self,
        peer_id: &str,
        expires_in_secs: Option<u32>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        set_conversation_ephemeral_timer_tx(&tx, peer_id, expires_in_secs)?;
        tx.commit()?;
        Ok(())
    }

    /// Read the disappearing-messages timer (in seconds) for a conversation, if enabled.
    pub fn conversation_ephemeral_timer(&self, peer_id: &str) -> Result<Option<u32>, StoreError> {
        let v: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT conversation_ephemeral_secs FROM conversation_ephemeral WHERE peer_id = ?1",
            )?
            .query_row([peer_id], |r| r.get(0))
            .optional()?;
        match v {
            None => Ok(None),
            Some(secs) => u32::try_from(secs)
                .map(Some)
                .map_err(|_| StoreError::Corrupt("conversation_ephemeral.secs")),
        }
    }

    /// Read all per-conversation disappearing-messages timers as `(peer_id, secs)`.
    pub fn conversation_ephemeral_timers(&self) -> Result<Vec<(String, u32)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT peer_id, conversation_ephemeral_secs FROM conversation_ephemeral ORDER BY peer_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (peer_id, secs) = row?;
            let secs = u32::try_from(secs)
                .map_err(|_| StoreError::Corrupt("conversation_ephemeral.secs"))?;
            out.push((peer_id, secs));
        }
        Ok(out)
    }

    /// Insert or replace an emoji reaction on a message.
    pub fn add_reaction(&mut self, reaction: &ReactionRecord) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        add_reaction_tx(&tx, reaction)?;
        tx.commit()?;
        Ok(())
    }

    /// Remove an emoji reaction from a message. Returns `true` if a row was deleted.
    pub fn remove_reaction(
        &mut self,
        message_id: &str,
        sender_peer_id: &str,
        emoji: &str,
    ) -> Result<bool, StoreError> {
        let tx = self.conn.transaction()?;
        let changed = remove_reaction_tx(&tx, message_id, sender_peer_id, emoji)?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Fetch all reactions for the given logical message IDs, ordered by `(message_id, timestamp_ms, sender_peer_id, emoji)`.
    pub fn reactions_for_messages(
        &self,
        message_ids: &[&str],
    ) -> Result<Vec<ReactionRecord>, StoreError> {
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare_cached(
            "SELECT message_id, sender_peer_id, emoji, timestamp_ms
             FROM reactions
             WHERE message_id = ?1
             ORDER BY timestamp_ms, sender_peer_id, emoji",
        )?;
        for id in message_ids {
            let rows = stmt.query_map([id], |r| {
                Ok(ReactionRecord {
                    message_id: r.get(0)?,
                    sender_peer_id: r.get(1)?,
                    emoji: r.get(2)?,
                    timestamp_ms: from_db(r.get(3)?),
                })
            })?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// Fetch every stored reaction, ordered by `(message_id, timestamp_ms, sender_peer_id, emoji)`.
    pub fn all_reactions(&self) -> Result<Vec<ReactionRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT message_id, sender_peer_id, emoji, timestamp_ms
             FROM reactions
             ORDER BY message_id, timestamp_ms, sender_peer_id, emoji",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ReactionRecord {
                message_id: r.get(0)?,
                sender_peer_id: r.get(1)?,
                emoji: r.get(2)?,
                timestamp_ms: from_db(r.get(3)?),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Securely overwrite and delete all expired disappearing messages (`expires_at_ms <= now_ms`)
    /// along with their reactions, returning the number of purged messages.
    pub fn purge_expired_messages(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        let count = purge_expired_messages_tx(&tx, now_ms)?;
        tx.commit()?;
        Ok(count)
    }

    /// The sender queue in order: `(seq, record)`.
    pub fn queue(&self) -> Result<Vec<(i64, QueuedRecord)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, peer_id, envelope, created_ms, message_id, device_id, carrier FROM queue
             ORDER BY seq",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                QueuedRecord {
                    peer_id: r.get(1)?,
                    device_id: device_from_db(r.get(5)?),
                    envelope: r.get(2)?,
                    created_ms: from_db(r.get(3)?),
                    message_id: r.get::<_, Option<i64>>(4)?.map(from_db),
                    carrier: r.get::<_, i64>(6)? != 0,
                },
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// An application setting.
    pub fn setting(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        kv_get(&self.conn, &format!("{SETTING_PREFIX}{key}"))
    }

    /// The last allocated message id (0 on a new store).
    pub fn next_message_id(&self) -> Result<u64, StoreError> {
        match kv_get(&self.conn, KV_NEXT_MESSAGE_ID)? {
            None => Ok(0),
            Some(v) => {
                let bytes: [u8; 8] = v
                    .as_slice()
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("kv.next_message_id"))?;
                Ok(u64::from_be_bytes(bytes))
            }
        }
    }

    // ── MLS Groups (RCP-012) ──────────────────────────────────────

    /// Every stored MLS group, ordered by creation timestamp and group id.
    pub fn mls_groups(&self) -> Result<Vec<MlsGroupRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, epoch, state, created_ms, updated_ms
             FROM mls_groups ORDER BY created_ms, group_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(MlsGroupRecord {
                group_id: r.get(0)?,
                name: r.get(1)?,
                epoch: from_db(r.get(2)?),
                state: Zeroizing::new(r.get(3)?),
                created_ms: from_db(r.get(4)?),
                updated_ms: from_db(r.get(5)?),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Every stored MLS group member leaf across all groups, ordered by `(group_id, leaf_index)`.
    pub fn mls_group_members(&self) -> Result<Vec<MlsGroupMemberRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT group_id, leaf_index, peer_id, device_id, device_key
             FROM mls_group_members ORDER BY group_id, leaf_index",
        )?;
        let rows = stmt.query_map([], |r| {
            let leaf: i64 = r.get(1)?;
            Ok((
                r.get::<_, String>(0)?,
                leaf,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (group_id, leaf, peer_id, device_id, device_key) = row?;
            let leaf_index = u32::try_from(leaf)
                .map_err(|_| StoreError::Corrupt("mls_group_members.leaf_index"))?;
            out.push(MlsGroupMemberRecord {
                group_id,
                leaf_index,
                peer_id,
                device_id,
                device_key,
            });
        }
        Ok(out)
    }

    /// Stored member leaves for a single MLS group, ordered by `leaf_index`.
    pub fn mls_group_members_for(
        &self,
        group_id: &str,
    ) -> Result<Vec<MlsGroupMemberRecord>, StoreError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT group_id, leaf_index, peer_id, device_id, device_key
             FROM mls_group_members WHERE group_id = ?1 ORDER BY leaf_index",
        )?;
        let rows = stmt.query_map([group_id], |r| {
            let leaf: i64 = r.get(1)?;
            Ok((
                r.get::<_, String>(0)?,
                leaf,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (group_id, leaf, peer_id, device_id, device_key) = row?;
            let leaf_index = u32::try_from(leaf)
                .map_err(|_| StoreError::Corrupt("mls_group_members.leaf_index"))?;
            out.push(MlsGroupMemberRecord {
                group_id,
                leaf_index,
                peer_id,
                device_id,
                device_key,
            });
        }
        Ok(out)
    }

    /// Every stored MLS group message across all groups, ordered by `(group_id, id)`.
    pub fn mls_messages(&self) -> Result<Vec<MlsMessageRecord>, StoreError> {
        self.query_mls_messages(
            "SELECT group_id, id, epoch, sender_peer_id, sender_device_id, direction, state,
                    timestamp_ms, text, wire_id, expires_at_ms, reply_to_id
             FROM mls_messages ORDER BY group_id, id",
            params![],
        )
    }

    /// Stored MLS messages for a single group, ordered by `id`.
    pub fn mls_messages_for(&self, group_id: &str) -> Result<Vec<MlsMessageRecord>, StoreError> {
        self.query_mls_messages(
            "SELECT group_id, id, epoch, sender_peer_id, sender_device_id, direction, state,
                    timestamp_ms, text, wire_id, expires_at_ms, reply_to_id
             FROM mls_messages WHERE group_id = ?1 ORDER BY id",
            params![group_id],
        )
    }

    fn query_mls_messages(
        &self,
        sql: &str,
        params: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<MlsMessageRecord>, StoreError> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let mut rows = stmt.query(params)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(MlsMessageRecord {
                group_id: r.get(0)?,
                id: from_db(r.get(1)?),
                epoch: from_db(r.get(2)?),
                sender_peer_id: r.get(3)?,
                sender_device_id: r.get(4)?,
                direction: Direction::from_code(r.get(5)?)
                    .ok_or(StoreError::Corrupt("mls_messages.direction"))?,
                state: DeliveryState::from_code(r.get(6)?)
                    .ok_or(StoreError::Corrupt("mls_messages.state"))?,
                timestamp_ms: from_db(r.get(7)?),
                text: r.get(8)?,
                wire_id: r.get(9)?,
                expires_at_ms: r.get::<_, Option<i64>>(10)?.map(from_db),
                reply_to_id: r.get(11)?,
            });
        }
        Ok(out)
    }

    /// Every stored unconsumed MLS KeyPackage record, ordered by creation time.
    pub fn mls_key_packages(&self) -> Result<Vec<MlsKeyPackageRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT kp_id, key_package, secret, created_secs, expires_secs, uploaded
             FROM mls_key_packages ORDER BY created_secs, kp_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(MlsKeyPackageRecord {
                kp_id: r.get(0)?,
                key_package: r.get(1)?,
                secret: Zeroizing::new(r.get(2)?),
                created_secs: from_db(r.get(3)?),
                expires_secs: from_db(r.get(4)?),
                uploaded: r.get::<_, i64>(5)? != 0,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    // ── Writes ────────────────────────────────────────────────────

    /// Apply a batch of operations in one transaction: all of them or none.
    pub fn apply(&mut self, ops: &[Op]) -> Result<(), StoreError> {
        if ops.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        apply_ops(&tx, ops)?;
        tx.commit()?;
        Ok(())
    }

    /// Delete all data on this device: remove the key from its provider and delete the
    /// database files, the metadata and any leftover plaintext files.
    pub fn wipe(self) -> Result<(), StoreError> {
        let Database {
            conn,
            dir,
            provider,
            key_id,
            ..
        } = self;
        // Close first: the files are locked (and on Windows undeletable) while open.
        drop(conn);
        wipe_files(&dir, provider.as_ref(), Some(&key_id))
    }
}

/// Delete all data in `dir` without opening the store (a store whose key is lost, or one
/// that will not open): remove the key from `provider`, then the database files, the
/// metadata and any leftover plaintext files. The store must not be open.
///
/// When the store was created with another kind of provider the files are still deleted and
/// [`StoreError::KeyProviderMismatch`] reports that its key was left where it is.
pub fn wipe(dir: &Path, provider: &dyn KeyProvider) -> Result<(), StoreError> {
    match read_meta(dir) {
        Ok(Some(meta)) if meta.key_provider != provider.kind() => {
            wipe_files(dir, provider, None)?;
            Err(StoreError::KeyProviderMismatch {
                created_with: meta.key_provider,
                configured: provider.kind().to_owned(),
            })
        }
        Ok(Some(meta)) => wipe_files(dir, provider, Some(&meta.key_id)),
        // No (readable) metadata: the key id is unknown. Providers that keep one key per
        // directory (the key file) ignore the id.
        _ => wipe_files(dir, provider, (provider.kind() == "file").then_some("")),
    }
}

fn wipe_files(
    dir: &Path,
    provider: &dyn KeyProvider,
    key_id: Option<&str>,
) -> Result<(), StoreError> {
    // The key goes first: without it whatever survives of the database is noise.
    let key_result = match key_id {
        Some(id) => provider.delete(id),
        None => Ok(()),
    };
    let db = dir.join(DB_FILE);
    let mut first_error: Option<std::io::Error> = None;
    let mut note = |r: std::io::Result<()>| {
        if let Err(e) = r {
            first_error.get_or_insert(e);
        }
    };
    note(fsutil::remove_if_exists(&db));
    note(fsutil::remove_if_exists(&wal_path(&db)));
    note(fsutil::remove_if_exists(&suffixed(&db, "-shm")));
    note(fsutil::remove_if_exists(&suffixed(&db, "-journal")));
    note(fsutil::remove_if_exists(&dir.join(META_FILE)));
    note(fsutil::remove_if_exists(
        &dir.join(META_FILE).with_extension("tmp"),
    ));
    // A key file must not outlive the wipe whichever provider was configured.
    note(fsutil::secure_remove(&dir.join(KEY_FILE)));
    note(fsutil::remove_if_exists(
        &dir.join(KEY_FILE).with_extension("tmp"),
    ));
    for path in legacy::plaintext_files(dir) {
        note(fsutil::secure_remove(&path));
    }
    key_result?;
    match first_error {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn wal_path(db: &Path) -> PathBuf {
    suffixed(db, "-wal")
}

/// Give SQLCipher the raw key. The `x'<64 hex digits>'` form is used as the key itself (no
/// passphrase derivation); it goes through `sqlite3_key` rather than `PRAGMA key` so the
/// only copy outside SQLCipher is a buffer wiped here.
/// Held while this process initializes SQLite, see [`initialize_sqlite`].
static SQLITE_INIT: Mutex<()> = Mutex::new(());

/// Bring SQLite and SQLCipher up before any connection is opened, one thread at a time.
///
/// SQLite marks itself initialized and lets go of its own init mutex *before* it runs
/// SQLCipher's part (`SQLITE_EXTRA_INIT`, `sqlcipher_extra_init`), and every later
/// `sqlite3_initialize` returns at once on that mark. So when two threads open their first
/// store at the same moment, the second can open its connection and call `sqlite3_key`
/// while the first is still setting SQLCipher up: SQLCipher refuses the key with a bare
/// `SQLITE_ERROR` ("not initialized"), and the open fails with "SQL logic error". Holding a
/// lock of our own across `sqlite3_initialize` makes every other opener wait until the
/// thread doing the work has finished SQLCipher's part too. After that the call is SQLite's
/// fast path. It is per call rather than once, so a `sqlite3_shutdown` (tests) is covered.
fn initialize_sqlite() -> Result<(), StoreError> {
    let _guard = SQLITE_INIT.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: `sqlite3_initialize` takes no arguments and may be called any number of
    // times; SQLite and SQLCipher are built thread-safe.
    let rc = unsafe { rusqlite::ffi::sqlite3_initialize() };
    if rc != rusqlite::ffi::SQLITE_OK {
        return Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rc),
            Some("sqlite3_initialize failed".to_owned()),
        )));
    }
    Ok(())
}

fn apply_key(conn: &Connection, key: &StoreKey) -> Result<(), StoreError> {
    let mut spec = Zeroizing::new([0u8; 67]);
    spec[0] = b'x';
    spec[1] = b'\'';
    hex::encode_to_slice(key.as_bytes(), &mut spec[2..66])
        .map_err(|_| StoreError::Corrupt("key"))?;
    spec[66] = b'\'';
    // SAFETY: the handle belongs to `conn`, which is alive and not shared for the call;
    // SQLCipher copies the `spec.len()` bytes it is given before returning.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_key(conn.handle(), spec.as_ptr().cast(), spec.len() as c_int)
    };
    if rc != rusqlite::ffi::SQLITE_OK {
        return Err(StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rc),
            Some(format!("sqlite3_key failed ({rc})")),
        )));
    }
    Ok(())
}

/// Run a PRAGMA, discarding any row it returns.
fn pragma(conn: &Connection, sql: &str) -> Result<(), rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

fn open_error(e: rusqlite::Error) -> StoreError {
    match e.sqlite_error_code() {
        Some(ErrorCode::NotADatabase) => StoreError::WrongKey,
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => StoreError::Busy,
        _ => StoreError::Sqlite(e),
    }
}

/// `u64` values are stored as SQLite's signed 64-bit integers, bit for bit.
fn to_db(v: u64) -> i64 {
    v as i64
}

fn from_db(v: i64) -> u64 {
    v as u64
}

/// The `device_id` column: `''` is the contact's one unnamed device (RCP-014 §9.7).
fn device_to_db(id: &Option<String>) -> &str {
    id.as_deref().unwrap_or("")
}

fn device_from_db(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

fn kv_get(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .prepare_cached("SELECT value FROM kv WHERE key = ?1")?
        .query_row([key], |r| r.get(0))
        .optional()?)
}

pub(crate) fn kv_put(tx: &Transaction<'_>, key: &str, value: &[u8]) -> Result<(), StoreError> {
    tx.prepare_cached("INSERT OR REPLACE INTO kv (key, value) VALUES (?1, ?2)")?
        .execute(params![key, value])?;
    Ok(())
}

pub(crate) fn kv_exists(conn: &Connection, key: &str) -> Result<bool, StoreError> {
    Ok(conn
        .prepare_cached("SELECT 1 FROM kv WHERE key = ?1")?
        .exists([key])?)
}

pub(crate) fn identity_secret(
    conn: &Connection,
) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError> {
    let Some(value) = kv_get(conn, KV_IDENTITY)?.map(Zeroizing::new) else {
        return Ok(None);
    };
    let mut secret = Zeroizing::new([0u8; 32]);
    if value.len() != secret.len() {
        return Err(StoreError::Corrupt("kv.identity"));
    }
    secret.copy_from_slice(&value);
    Ok(Some(secret))
}

pub(crate) fn set_identity_secret(
    tx: &Transaction<'_>,
    secret: &[u8; 32],
) -> Result<(), StoreError> {
    match identity_secret(tx)? {
        Some(existing) if bool::from(existing.ct_eq(secret)) => Ok(()),
        Some(_) => Err(StoreError::IdentityExists),
        None => kv_put(tx, KV_IDENTITY, secret),
    }
}

pub(crate) fn apply_ops(tx: &Transaction<'_>, ops: &[Op]) -> Result<(), StoreError> {
    for op in ops {
        match op {
            Op::PutContact(c) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO contacts
                         (peer_id, name, identity_key, added_ms, sas_verified, pairing, pq_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?
                .execute(params![
                    c.peer_id,
                    c.name,
                    c.identity_key,
                    to_db(c.added_ms),
                    c.sas_verified,
                    c.pairing,
                    c.pq_seen
                ])?;
            }
            Op::DeleteContact { peer_id } => {
                tx.prepare_cached("DELETE FROM contacts WHERE peer_id = ?1")?
                    .execute([peer_id])?;
                tx.prepare_cached("DELETE FROM conversation_ephemeral WHERE peer_id = ?1")?
                    .execute([peer_id])?;
            }
            Op::PutSession(SessionRecord {
                peer_id,
                device_id,
                data,
            }) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO sessions (peer_id, device_id, data)
                     VALUES (?1, ?2, ?3)",
                )?
                .execute(params![
                    peer_id,
                    device_to_db(device_id),
                    data.as_slice()
                ])?;
            }
            Op::DeleteSession { peer_id, device_id } => {
                tx.prepare_cached("DELETE FROM sessions WHERE peer_id = ?1 AND device_id = ?2")?
                    .execute(params![peer_id, device_to_db(device_id)])?;
            }
            Op::DeleteSessionsFor { peer_id } => {
                tx.prepare_cached("DELETE FROM sessions WHERE peer_id = ?1")?
                    .execute([peer_id])?;
            }
            Op::PutMessage(m) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO messages
                     (peer_id, id, direction, state, timestamp_ms, text, wire_id, expires_at_ms, reply_to_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?
                .execute(params![
                    m.peer_id,
                    to_db(m.id),
                    m.direction.code(),
                    m.state.code(),
                    to_db(m.timestamp_ms),
                    m.text,
                    m.wire_id,
                    m.expires_at_ms.map(to_db),
                    m.reply_to_id,
                ])?;
            }
            Op::DeleteMessage { peer_id, id } => {
                tx.prepare_cached(
                    "DELETE FROM reactions WHERE message_id IN (
                         SELECT wire_id FROM messages WHERE peer_id = ?1 AND id = ?2 AND wire_id IS NOT NULL
                     )",
                )?
                .execute(params![peer_id, to_db(*id)])?;
                tx.prepare_cached(
                    "UPDATE messages SET text = '', reply_to_id = NULL WHERE peer_id = ?1 AND id = ?2",
                )?
                .execute(params![peer_id, to_db(*id)])?;
                tx.prepare_cached("DELETE FROM messages WHERE peer_id = ?1 AND id = ?2")?
                    .execute(params![peer_id, to_db(*id)])?;
            }
            Op::DeleteMessagesFor { peer_id } => {
                tx.prepare_cached(
                    "DELETE FROM reactions WHERE message_id IN (
                         SELECT wire_id FROM messages WHERE peer_id = ?1 AND wire_id IS NOT NULL
                     )",
                )?
                .execute([peer_id])?;
                tx.prepare_cached(
                    "UPDATE messages SET text = '', reply_to_id = NULL WHERE peer_id = ?1",
                )?
                .execute([peer_id])?;
                tx.prepare_cached("DELETE FROM messages WHERE peer_id = ?1")?
                    .execute([peer_id])?;
            }
            Op::QueueInsert { seq, record } => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO queue
                         (seq, peer_id, envelope, created_ms, message_id, device_id, carrier)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?
                .execute(params![
                    seq,
                    record.peer_id,
                    record.envelope,
                    to_db(record.created_ms),
                    record.message_id.map(to_db),
                    device_to_db(&record.device_id),
                    i64::from(record.carrier)
                ])?;
            }
            Op::QueueDelete { seq } => {
                tx.prepare_cached("DELETE FROM queue WHERE seq = ?1")?
                    .execute([seq])?;
            }
            Op::QueueDeleteFor { peer_id, device_id } => {
                tx.prepare_cached("DELETE FROM queue WHERE peer_id = ?1 AND device_id = ?2")?
                    .execute(params![peer_id, device_to_db(device_id)])?;
            }
            Op::QueueClear => {
                tx.execute("DELETE FROM queue", [])?;
            }
            Op::PutSetting { key, value } => {
                kv_put(tx, &format!("{SETTING_PREFIX}{key}"), value)?;
            }
            Op::DeleteSetting { key } => {
                tx.prepare_cached("DELETE FROM kv WHERE key = ?1")?
                    .execute([format!("{SETTING_PREFIX}{key}")])?;
            }
            Op::SetNextMessageId(id) => {
                kv_put(tx, KV_NEXT_MESSAGE_ID, &id.to_be_bytes())?;
            }
            Op::PutDeviceLists(DeviceListsRecord { peer_id, state }) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO device_lists (peer_id, state) VALUES (?1, ?2)",
                )?
                .execute(params![peer_id, state])?;
            }
            Op::DeleteDeviceLists { peer_id } => {
                tx.prepare_cached("DELETE FROM device_lists WHERE peer_id = ?1")?
                    .execute([peer_id])?;
            }
            Op::PutOwnDevice(d) => {
                kv_put(tx, KV_DEVICE_SECRET, d.device_secret.as_slice())?;
                kv_put(tx, KV_ACCOUNT_PUBLIC, &d.account_public)?;
                kv_put(tx, KV_DEVICE_CERT, &d.certificate)?;
                kv_put(tx, KV_DEVICE_PREKEYS, d.prekeys.as_slice())?;
            }
            Op::ReplaceIdentitySecret(secret) => kv_put(tx, KV_IDENTITY, secret.as_slice())?,
            Op::WipeKeys => {
                for key in [
                    KV_IDENTITY,
                    KV_DEVICE_SECRET,
                    KV_ACCOUNT_PUBLIC,
                    KV_DEVICE_CERT,
                    KV_DEVICE_PREKEYS,
                ] {
                    tx.prepare_cached("DELETE FROM kv WHERE key = ?1")?
                        .execute([key])?;
                }
                // Also wipe all MLS secret material and group tables (RCP-012-MUST-002).
                tx.execute("UPDATE mls_groups SET state = X''", [])?;
                tx.execute("DELETE FROM mls_groups", [])?;
                tx.execute("DELETE FROM mls_group_members", [])?;
                tx.execute("UPDATE mls_messages SET text = '', reply_to_id = NULL", [])?;
                tx.execute("DELETE FROM mls_messages", [])?;
                tx.execute("UPDATE mls_key_packages SET secret = X''", [])?;
                tx.execute("DELETE FROM mls_key_packages", [])?;
            }
            Op::SetConversationEphemeralTimer {
                peer_id,
                expires_in_secs,
            } => {
                set_conversation_ephemeral_timer_tx(tx, peer_id, *expires_in_secs)?;
            }
            Op::AddReaction(r) => {
                add_reaction_tx(tx, r)?;
            }
            Op::RemoveReaction {
                message_id,
                sender_peer_id,
                emoji,
            } => {
                remove_reaction_tx(tx, message_id, sender_peer_id, emoji)?;
            }
            Op::PurgeExpiredMessages { now_ms } => {
                let _ = purge_expired_messages_tx(tx, *now_ms)?;
            }
            Op::PutMlsGroup(g) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO mls_groups
                     (group_id, name, epoch, state, created_ms, updated_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?
                .execute(params![
                    g.group_id,
                    g.name,
                    to_db(g.epoch),
                    g.state.as_slice(),
                    to_db(g.created_ms),
                    to_db(g.updated_ms),
                ])?;
            }
            Op::DeleteMlsGroup { group_id } => {
                tx.prepare_cached("UPDATE mls_groups SET state = X'' WHERE group_id = ?1")?
                    .execute([group_id])?;
                tx.prepare_cached("DELETE FROM mls_groups WHERE group_id = ?1")?
                    .execute([group_id])?;
                tx.prepare_cached("DELETE FROM mls_group_members WHERE group_id = ?1")?
                    .execute([group_id])?;
                tx.prepare_cached(
                    "UPDATE mls_messages SET text = '', reply_to_id = NULL WHERE group_id = ?1",
                )?
                .execute([group_id])?;
                tx.prepare_cached("DELETE FROM mls_messages WHERE group_id = ?1")?
                    .execute([group_id])?;
            }
            Op::ReplaceMlsGroupMembers { group_id, members } => {
                tx.prepare_cached("DELETE FROM mls_group_members WHERE group_id = ?1")?
                    .execute([group_id])?;
                let mut stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO mls_group_members
                     (group_id, leaf_index, peer_id, device_id, device_key)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for m in members {
                    stmt.execute(params![
                        group_id,
                        i64::from(m.leaf_index),
                        m.peer_id,
                        m.device_id,
                        m.device_key,
                    ])?;
                }
            }
            Op::PutMlsMessage(m) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO mls_messages
                     (group_id, id, epoch, sender_peer_id, sender_device_id, direction, state,
                      timestamp_ms, text, wire_id, expires_at_ms, reply_to_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )?
                .execute(params![
                    m.group_id,
                    to_db(m.id),
                    to_db(m.epoch),
                    m.sender_peer_id,
                    m.sender_device_id,
                    m.direction.code(),
                    m.state.code(),
                    to_db(m.timestamp_ms),
                    m.text,
                    m.wire_id,
                    m.expires_at_ms.map(to_db),
                    m.reply_to_id,
                ])?;
            }
            Op::DeleteMlsMessagesFor { group_id } => {
                tx.prepare_cached(
                    "UPDATE mls_messages SET text = '', reply_to_id = NULL WHERE group_id = ?1",
                )?
                .execute([group_id])?;
                tx.prepare_cached("DELETE FROM mls_messages WHERE group_id = ?1")?
                    .execute([group_id])?;
            }
            Op::PutMlsKeyPackage(kp) => {
                tx.prepare_cached(
                    "INSERT OR REPLACE INTO mls_key_packages
                     (kp_id, key_package, secret, created_secs, expires_secs, uploaded)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?
                .execute(params![
                    kp.kp_id,
                    kp.key_package,
                    kp.secret.as_slice(),
                    to_db(kp.created_secs),
                    to_db(kp.expires_secs),
                    i64::from(kp.uploaded),
                ])?;
            }
            Op::MarkMlsKeyPackageUploaded { kp_id } => {
                tx.prepare_cached("UPDATE mls_key_packages SET uploaded = 1 WHERE kp_id = ?1")?
                    .execute([kp_id])?;
            }
            Op::DeleteMlsKeyPackage { kp_id } => {
                tx.prepare_cached("UPDATE mls_key_packages SET secret = X'' WHERE kp_id = ?1")?
                    .execute([kp_id])?;
                tx.prepare_cached("DELETE FROM mls_key_packages WHERE kp_id = ?1")?
                    .execute([kp_id])?;
            }
            Op::PruneExpiredMlsKeyPackages { now_secs } => {
                let cutoff = to_db(*now_secs);
                tx.prepare_cached(
                    "UPDATE mls_key_packages SET secret = X'' WHERE expires_secs <= ?1",
                )?
                .execute([cutoff])?;
                tx.prepare_cached("DELETE FROM mls_key_packages WHERE expires_secs <= ?1")?
                    .execute([cutoff])?;
            }
        }
    }
    Ok(())
}

fn set_conversation_ephemeral_timer_tx(
    tx: &Transaction<'_>,
    peer_id: &str,
    expires_in_secs: Option<u32>,
) -> Result<(), StoreError> {
    match expires_in_secs {
        Some(secs) => {
            tx.prepare_cached(
                "INSERT OR REPLACE INTO conversation_ephemeral (peer_id, conversation_ephemeral_secs)
                 VALUES (?1, ?2)",
            )?
            .execute(params![peer_id, i64::from(secs)])?;
        }
        None => {
            tx.prepare_cached("DELETE FROM conversation_ephemeral WHERE peer_id = ?1")?
                .execute([peer_id])?;
        }
    }
    Ok(())
}

fn add_reaction_tx(tx: &Transaction<'_>, reaction: &ReactionRecord) -> Result<(), StoreError> {
    tx.prepare_cached(
        "INSERT OR REPLACE INTO reactions (message_id, sender_peer_id, emoji, timestamp_ms)
         VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![
        reaction.message_id,
        reaction.sender_peer_id,
        reaction.emoji,
        to_db(reaction.timestamp_ms),
    ])?;
    Ok(())
}

fn remove_reaction_tx(
    tx: &Transaction<'_>,
    message_id: &str,
    sender_peer_id: &str,
    emoji: &str,
) -> Result<usize, StoreError> {
    Ok(tx
        .prepare_cached(
            "DELETE FROM reactions WHERE message_id = ?1 AND sender_peer_id = ?2 AND emoji = ?3",
        )?
        .execute(params![message_id, sender_peer_id, emoji])?)
}

/// Securely wipe and delete all expired messages (`expires_at_ms <= now_ms`) and their
/// reactions inside `tx`. Overwrites message text and reply references before deletion as
/// defense-in-depth alongside SQLite `PRAGMA secure_delete = ON`.
fn purge_expired_messages_tx(tx: &Transaction<'_>, now_ms: u64) -> Result<usize, StoreError> {
    let cutoff = to_db(now_ms);
    let wire_ids: Vec<String> = {
        let mut stmt = tx.prepare_cached(
            "SELECT wire_id FROM messages
             WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1 AND wire_id IS NOT NULL",
        )?;
        stmt.query_map([cutoff], |r| r.get(0))?
            .collect::<Result<_, _>>()?
    };
    if !wire_ids.is_empty() {
        let mut del_react = tx.prepare_cached("DELETE FROM reactions WHERE message_id = ?1")?;
        for wid in &wire_ids {
            del_react.execute([wid])?;
        }
    }
    // Overwrite sensitive columns in place before deleting (defense-in-depth with secure_delete).
    tx.prepare_cached(
        "UPDATE messages SET text = '', reply_to_id = NULL, wire_id = NULL
         WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
    )?
    .execute([cutoff])?;
    let purged = tx
        .prepare_cached(
            "DELETE FROM messages WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
        )?
        .execute([cutoff])?;
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryKeyProvider;

    fn tmp_dir(tag: &str) -> PathBuf {
        let mut id = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut id);
        std::env::temp_dir().join(format!("rtci-chat-store-unit-{tag}-{}", hex::encode(id)))
    }

    #[test]
    fn a_second_instance_is_refused_while_the_first_is_open() {
        let dir = tmp_dir("busy");
        let provider = Arc::new(MemoryKeyProvider::new());
        let first = Database::open(&dir, provider.clone()).unwrap();
        let second = Database::open_with(&dir, provider.clone(), Duration::from_millis(100));
        assert!(matches!(second, Err(StoreError::Busy)), "{second:?}");
        drop(first);
        Database::open_with(&dir, provider, Duration::from_millis(100)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_newer_schema_is_refused_and_left_alone() {
        let dir = tmp_dir("newer");
        let provider = Arc::new(MemoryKeyProvider::new());
        let db = Database::open(&dir, provider.clone()).unwrap();
        assert_eq!(db.schema_version().unwrap(), schema::SCHEMA_VERSION);
        db.conn
            .execute("UPDATE schema_version SET version = 99", [])
            .unwrap();
        drop(db);
        let err = Database::open(&dir, provider.clone()).unwrap_err();
        assert!(
            matches!(err, StoreError::SchemaTooNew { found: 99, .. }),
            "{err:?}"
        );
        // Opening again reports the same: nothing was migrated or reset.
        assert!(matches!(
            Database::open(&dir, provider),
            Err(StoreError::SchemaTooNew { found: 99, .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_waits_for_a_closing_instance() {
        let dir = tmp_dir("wait");
        let provider = Arc::new(MemoryKeyProvider::new());
        let first = Database::open(&dir, provider.clone()).unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(first);
        });
        Database::open_with(&dir, provider, Duration::from_secs(10)).unwrap();
        closer.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
