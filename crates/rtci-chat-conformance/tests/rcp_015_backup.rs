//! RCP-015-MUST-023 and RCP-014-MUST-084 where the backup lives: the web app's backup file
//! (`web/src/engine/backup.ts`, specified in `docs/web-port/backup.md`). The native client has
//! no backup (its store is not exported anywhere), so the web file is the only place a
//! session could leave a device in one.
//!
//! The behaviour is tested end to end by the web engine's tests
//! (`web/tests/engine/backup_test.ts`: "backup: RCP-015-MUST-023, RCP-014-MUST-084: no
//! session, classical or post-quantum, is in a backup file", "restore: RCP-015-MUST-023: …",
//! "restore: RCP-014-MUST-084: a format 1 file is read, and its sessions are dropped"), which
//! run the real wasm core: two contacts with post-quantum sessions are backed up and no byte
//! of any session's export is in the file or in what is read back, a restored device holds no
//! session and refuses to send until the contact is paired again, and a format 1 file's
//! sessions are dropped. Those tests run under Deno, which this crate cannot drive, so the
//! clause is pinned here on the module's source as well: what the format holds, what is
//! written, what a restore writes and what a reader does with an earlier format's sessions.

use rtci_chat_clause::clause;

const BACKUP_TS: &str = include_str!("../../../web/src/engine/backup.ts");
const BACKUP_DOC: &str = include_str!("../../../docs/web-port/backup.md");

/// The text of the block that starts at the line containing `start` and ends at the first
/// line after it that is exactly `end` (a closing brace at the block's indentation).
fn block<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
    let from = src
        .find(start)
        .unwrap_or_else(|| panic!("backup.ts has no `{start}`"));
    let rest = &src[from..];
    let to = rest
        .find(end)
        .unwrap_or_else(|| panic!("`{start}` is not closed by `{end:?}`"));
    &rest[..to + end.len()]
}

/// Lines that are code, not comments: a comment may name sessions to say they are left out.
fn code(text: &str) -> String {
    text.lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with("//") && !l.starts_with('*') && !l.starts_with("/*"))
        .collect::<Vec<_>>()
        .join("\n")
}

// Format 2 holds no session of either kind (MUST-023: epoch keys, decapsulation keys and
// pending ciphertexts are session state; RCP-014-MUST-084: no session at all): the contents
// type has no session field, the backup is collected without reading the sessions store, the
// file is written from the format's fields alone, and a restore writes no session.
#[clause("RCP-015-MUST-023", "RCP-014-MUST-084")]
#[test]
fn the_backup_format_holds_no_session() {
    assert!(
        BACKUP_TS.contains("export const BACKUP_VERSION = 2;"),
        "the format that leaves sessions out is version 2"
    );
    let contents = code(block(
        BACKUP_TS,
        "export interface BackupContents {",
        "\n}\n",
    ));
    assert!(
        !contents.contains("sessions"),
        "BackupContents has no session field:\n{contents}"
    );
    let collect = code(block(BACKUP_TS, "export function collectBackup(", "\n}\n"));
    assert!(
        !collect.contains("sessions"),
        "collectBackup does not read the sessions store:\n{collect}"
    );
    let encode = code(block(
        BACKUP_TS,
        "export async function encodeBackup(",
        "\n}\n",
    ));
    assert!(
        !encode.contains("sessions"),
        "encodeBackup writes the format's fields, no session:\n{encode}"
    );
    let restored = code(block(BACKUP_TS, "export function restoredRows(", "\n}\n"));
    assert!(
        restored.contains("sessions: [],"),
        "a restore writes no session (RCP-014-MUST-085):\n{restored}"
    );
    assert!(
        !restored.contains("contents.sessions"),
        "a restore takes nothing from a file's sessions"
    );
}

// A reader ignores the sessions of a backup of an earlier format (RCP-014-MUST-084): a format
// 1 file is still read, its `sessions` field checked for shape and dropped; a format 2 file
// that carries one is refused; and what a reader returns, whatever the format, has no
// sessions.
#[clause("RCP-014-MUST-084", "RCP-015-MUST-023")]
#[test]
fn a_reader_drops_the_sessions_of_an_earlier_format() {
    assert!(
        BACKUP_TS.contains("export const BACKUP_OLDEST_READ = 1;"),
        "format 1 files are still read"
    );
    let check = code(block(BACKUP_TS, "function checkContents(", "\n}\n"));
    assert!(
        check.contains("if (version === 1) {"),
        "format 1 has its own branch:\n{check}"
    );
    assert!(
        check.contains(r#"} else if ("sessions" in value) {"#),
        "a format 2 file with sessions is refused:\n{check}"
    );
    let built = code(block(
        &check,
        "const contents = (): BackupContents => ({",
        "\n});",
    ));
    assert!(
        !built.contains("sessions"),
        "what a reader returns has no sessions:\n{built}"
    );
    assert!(
        check.matches("return contents();").count() >= 2,
        "every path out of the check returns the format 2 shape"
    );
    let decode = code(block(
        BACKUP_TS,
        "export async function decodeBackup(",
        "\n}\n",
    ));
    assert!(
        decode.contains("return checkContents(contents, version);"),
        "decodeBackup returns the checked, session-free contents:\n{decode}"
    );
}

// The format's specification says the same.
#[clause("RCP-015-MUST-023", "RCP-014-MUST-084")]
#[test]
fn the_format_document_says_no_session_is_in_a_backup() {
    assert!(BACKUP_DOC.contains("**format\nversion 2**"));
    assert!(BACKUP_DOC.contains("### No session in a backup (format 2)"));
    assert!(BACKUP_DOC.contains("RCP-015-MUST-023"));
    assert!(BACKUP_DOC.contains("RCP-014-MUST-084"));
    let plaintext = block(BACKUP_DOC, "  \"version\": 2,", "\n}\n");
    assert!(
        !plaintext.contains("sessions"),
        "the plaintext of format 2 has no sessions field:\n{plaintext}"
    );
}
