# Web port: the backup file

"Back up this device" (Settings, You) writes one file that holds a person's identity, their
contacts and their settings, encrypted under a passphrase they type twice. "Restore from a
backup" (first run, and Settings) reads it back. This document specifies the file, **format
version 2**, says how a format 1 file is still read, and says what a restore does.

**Format 2 holds no session.** Format 1 held the ratchet sessions; format 2 holds none, of
either kind, and a reader drops the sessions of a format 1 file. Why, and what it costs, is
in "No session in a backup" below.

Code: `web/src/engine/backup.ts`. Tests: `web/tests/engine/backup_test.ts`; in real browsers,
`web/tests/e2e/real.flows.ts` ("back up this device, delete all data, restore…").

## The file

Name: `rtci-chat-backup-YYYY-MM-DD.rcbackup` (the device's own date). Media type
`application/octet-stream`.

```
offset  size  field
0       8     magic: the ASCII bytes "RCBACKUP"
8       1     format version: 2 (1 is still read)
9       4     header length H, unsigned, big-endian (at most 4096)
13      H     header: UTF-8 JSON
13+H    …     ciphertext: AES-256-GCM, the 16-byte tag last
```

### Header

```json
{"kdf":{"alg":"argon2id","version":19,"memoryKiB":65536,"passes":3,"lanes":1},
 "salt":"<32 hex digits>","nonce":"<24 hex digits>","cipher":"AES-256-GCM"}
```

The header says everything needed to derive the key and nothing about the contents: no date,
no peer id, no count. **The header is authenticated**: the associated data of the ciphertext
is every byte of the file before it (magic, version, length and the header exactly as
written). Changing any of them, including the cost parameters, makes decryption fail.

### Key

`key = Argon2id(passphrase, salt)`, 32 bytes, with the header's parameters: the same function,
defaults, passphrase handling (Unicode NFKC, UTF-8, at least 8 characters) and limits as the
passphrase lock ([at-rest.md](at-rest.md), "The passphrase's key"). The salt (16 bytes) and
the nonce (12 bytes) are random and new for every file. The backup's passphrase is its own:
it has nothing to do with a passphrase that locks the device, and the two may differ.

A reader refuses, before deriving anything: a file without the magic or shorter than a header,
or a version byte of 0 (`NotABackup`); a version byte above 2, or parameters beyond what
versions 1 and 2 allow (`Newer`: "made by a newer version of RTCI Chat"); a file over 256 MiB.

### Plaintext

UTF-8 JSON, padded with spaces to a multiple of 4096 bytes (so the file's size says little
about how many contacts it holds), not compressed:

```json
{
  "version": 2,
  "createdMs": 1795300000000,
  "peerId": "<64 hex: the identity's PeerId>",
  "identity": { "secretHex": "<64 hex: the Ed25519 secret>" },
  "contacts": [
    { "peerId": "…", "name": "…", "identityKey": "<hex> | null", "addedMs": 0,
      "verified": "in-person | compared | no", "verifiedMs": null }
  ],
  "settings": [ { "key": "turn", "value": { "uri": "…", "username": "…", "password": "…", "relayOnly": false } } ],
  "history": null
}
```

With "Include message history" ticked (off by default), `history` is

```json
{ "messages": [ <rows of the `messages` store> ],
  "outbox":   [ <rows of the `outbox` store: what was waiting to be sent> ],
  "contactState": [ { "peerId": "…", "lastActivityMs": 0, "unread": 0 } ] }
```

The rows are the engine's own ([engine.md](engine.md), "Storage schema").

`version` is the file's version byte again. Format 2 has no `sessions` field, and contents
that carry one are refused as `Invalid`. A **format 1** file has `"version": 1` and a
`"sessions"` field (the wasm core's `export_sessions()` JSON, or `""`); it is read as before,
except that `sessions` is checked to be a string and then dropped, unread (RCP-014-MUST-084).

**What is in a backup:** the identity; every contact with its name and verification state;
the person's own relay (TURN) server, password included; optionally the history and the
queue.

**What is not:** any session (the Double Ratchet state, and in a post-quantum session the
RCP-015 epoch keys, decapsulation key and pending ciphertext; see "No session in a backup");
file transfers and received files (see below); the pairing code on screen and its pending
secret; settings that belong to the device (the date of the last backup, the `pq_policy`
setting); the preferences kept outside the database (theme,
language, chosen devices, a custom address of the app's server); the storage keys and any
passphrase lock (a restored device is sealed under its own keys, and locked only if that
device has a passphrase).

**Files are not backed up.** A backup holds no file a contact sent, no part of one still
arriving, and no transfer's row (a transfer's rows are `settings` rows that are not on the
list of settings a backup takes). A backup is one file built in memory and capped at 256 MiB;
received files can be many times that, and they can be saved out of the app one by one, which
is what the app offers for keeping them. Consequently **a restore removes the received files
on the device it is done on**: it replaces every row, the transfers' rows and the files' keys
with them, and then deletes what the origin private file system held, which nothing could
open any more. A transfer that was under way is gone on the restored device; the other side
sees it wait and can cancel it, and the file can be offered again. "Save" what should be kept
before restoring.

After decryption the contents are checked (a version equal to the file's version byte, a
32-byte identity secret, well-formed contacts, history rows that belong to listed contacts,
no `sessions` in a format 2 file). Contents that fail are `Invalid`, and nothing is written.

### Errors a reader distinguishes

| Code | Meaning | What the app says |
|---|---|---|
| `NotABackup` | no magic, truncated before the ciphertext, a header that does not parse | "That file is not a RTCI Chat backup." |
| `Newer` | version byte above 2, or key-derivation settings outside versions 1 and 2 | "That backup was made by a newer version of RTCI Chat. Update the app, then try again." |
| `WrongPassphrase` | the tag does not verify | "The passphrase is wrong, or the file is damaged." (the two cannot be told apart) |
| `Invalid` | decrypted, but not a usable backup | "That backup cannot be used. What is inside it is incomplete." |

A later format gets a new version byte. A reader refuses a version above its own by that byte
alone (a format 1 reader refuses a format 2 file).

## Making one

The person types a passphrase twice and chooses whether to include the history. The rows are
read in one transaction, so the contacts and the history in a file belong to the same moment.
The file is built in memory and offered as a link ("Save the backup file", an `<a download>`
on a `blob:` URL) that the person presses: a user-initiated download, which Chromium, Firefox
and WebKit all allow under the app's Content-Security-Policy. Nothing is uploaded anywhere.

Settings shows the date of the last backup made on this device. Once there is a first contact
and no backup has been made, the conversation list suggests one in a line with "Back up" and
"Not now"; it blocks nothing and "Not now" puts it away on that device.

## Restoring

- **On first run** ("Restore from a backup" under Start): file, passphrase, Restore.
- **In Settings**: the same, and because it replaces the identity on the device, the person
  first types the word "replace".

The file is decrypted and checked in full before anything on the device is touched; a wrong
passphrase or a bad file changes nothing. Then **every row the engine keeps is replaced in one
transaction** (identity, contacts, contact state, messages, queue, settings; the sessions are
emptied, none being in the file), the
storage refuses any further write from an engine still running on the old state, the received
files kept on the device are deleted (their keys were in the rows that were replaced), and
the page reloads into the restored identity. The storage keys and a passphrase lock on the device stay
as they were.

### One identity, one device; a restore is a new device (RCP-014)

**Today (one device per identity).** A backup restored on a second device while the
first still runs gives two devices one identity. The relay registers one connection per
identity, so each device's registration takes the other's place and each sees itself
disconnected in turn (with format 1 the two also forked every ratchet). The app says so in one sentence
where a backup is made and where it is restored: "Use a backup on one device at a time: two
devices with the same identity keep cutting each other off." Nothing enforces it.

**Under RCP-014 (multi-device accounts, draft; `specs/RCP-014-multi-device.md` §12).** The
identity secret in the backup is the *account key*, and a backup carries it only when the device
that made it is link-capable (holds it). A restore is then not a second copy of the same device
but a **new device of the account**: the restored device generates its own device key and device
id, reuses no ratchet state (sessions are not restored at all; see below), opens new sessions with
every contact device, and registers at the relay as its own device, so a running first device is
not cut off. Because it holds the account key it is link-capable: before issuing anything it
obtains the newest device list it can (from its siblings and from contacts, for up to 30 s),
shows the user the devices that list names, and then issues the next list with itself added, so
that a backup made before a stolen device was unlinked does not bring that device back. A backup
made on a device that is **not** link-capable carries no account key and cannot restore an
account: the app offers to link the device instead, and may import the backup's history and
contact names once it is linked. Format 2 carries no sessions already; a later
format carries the account's newest device list.

### No session in a backup (format 2)

**Decision: a backup holds no session, and a restored device pairs again with each contact.**
Format 1 held the sessions. Format 2 does not, for two reasons:

- **Forward secrecy.** A Double Ratchet session deletes its message keys as it goes, so that
  someone who later takes the device cannot read what was sent before. A copy of the session
  in a file that outlives the conversation undoes that: whoever opens the file (the passphrase
  is its only lock, and the file may be kept for years) holds the chain and root keys of that
  moment, and with them what was recorded from then on, until the ratchet has stepped past
  them.
- **The post-quantum epoch keys.** In a post-quantum session (RCP-002 §11, RCP-015) the state
  also holds the epoch keys and, while an epoch is under way, an ML-KEM decapsulation key and a
  pending ciphertext. The epochs are what heals a session after a compromise against an
  attacker who can break X25519 later; a backup that keeps them hands that attacker a
  compromise that does not heal. And a restored copy that still holds a `pending_dk` would
  complete an epoch the live session completed differently, after which the two disagree on
  every later key (RCP-015 §7.4). RCP-015-MUST-023 and RCP-014-MUST-084 forbid sessions in a
  backup for these reasons; format 2 follows them.

What it costs: a restored device cannot write to anyone until each contact is added again.
Format 1's sessions seldom spared that anyway: a session moves on every time either side
sends, and every new connection sends a channel-binding envelope each way, so the sessions in
a backup matched the contact's device only if nothing at all had passed between the two since
the backup was made.

**A restore marks every contact as needing a new pairing** (`restoredMs` on the contact row;
nothing of a session is restored, RCP-014-MUST-085). For a marked contact:

- the conversation shows a panel under the header, "Add {name} again to keep talking.", which
  says why ("This device was restored from a backup. Backups hold no secure line to your
  contacts, so that a copy of a backup cannot be used to read your conversations. Add each
  other again: until then nothing can be sent to {name}.") and offers "Add again" (the screen
  with this device's code); the panels about a missing path or a failed check are not shown
  for it;
- sending a message or offering a file is refused (`EngineError("NeedsPairing")`, shown as
  "{name} came back from a backup. Add each other again before you write."), and the engine
  does not connect to the contact on its own (a pairing, or the person asking, still does);
- the mark is removed when a pairing with the contact completes; the contact keeps its name,
  its verification state and the history.

The other person's device, which restored nothing, still holds its old session, and its
connection attempts fail the security check: it shows the general "This connection did not
pass its security check" panel, whose explanation ends with "This also happens after one of
you restored a backup. If it keeps failing, add each other again."

**Format 1 files** are still read, and their sessions are dropped on import: the contacts
come back marked exactly as from a format 2 file. Pre-launch, there is no other migration.

Queued messages that came back with a history stay queued and go out once the contact has
been added again and a line opens.

## Not in this format

- No desktop reader or writer: the desktop app keeps its data in SQLCipher and has no import
  of this file yet. The format is specified so that it can.
- No partial restore (contacts only, say), and no merge: a restore replaces.
- No scheduled or automatic backups: making one is always the person's act.
