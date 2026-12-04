// The backup file (src/engine/backup.ts, docs/web-port/backup.md): what goes in, the
// round trip, every way a file can be wrong, and a restored device at work.
import { assert, assertEquals, assertRejects } from "@std/assert";
import {
  BACKUP_MAGIC,
  BACKUP_VERSION,
  type BackupContents,
  BackupError,
  backupHeader,
  collectBackup,
  decodeBackup,
  encodeBackup,
  restoredRows,
} from "../../src/engine/backup.ts";
import { toHex, utf8 } from "../../src/engine/bytes.ts";
import { SealedStorage } from "../../src/engine/sealed-storage.ts";
import { MemoryStorage } from "../../src/engine/storage.ts";
import { EngineError } from "../../src/engine/types.ts";
import { KDF_DEFAULT, passphraseKey, Vault, type VaultCrypto } from "../../src/engine/vault.ts";
import { type Device, withWorld, type World } from "./harness/world.ts";
import { FAST_KDF, testCrypto } from "./harness/vault.ts";

const PASS = "four random words here";

async function sealedDevice(w: World, name: string, raw = new MemoryStorage()) {
  const c = await testCrypto(w.clock);
  const storage = new SealedStorage(await Vault.open(raw, c));
  const device = await w.device(name, { storage: raw, engineStorage: storage });
  return { device, storage, c };
}

async function backupOf(
  w: World,
  device: Device,
  storage: SealedStorage,
  history: boolean,
): Promise<BackupContents> {
  return collectBackup(await storage.snapshot(), {
    history,
    peerId: device.id,
    now: w.clock.now(),
  });
}

/** Stop `device` and start a new one, on a new database, from `contents`. */
async function restoreOnNewDevice(w: World, device: Device, contents: BackupContents) {
  await device.engine.wipe();
  w.devices = w.devices.filter((d) => d !== device);
  await w.settle();
  const raw = new MemoryStorage();
  const c = await testCrypto(w.clock);
  const storage = new SealedStorage(await Vault.open(raw, c));
  await storage.replaceAll(restoredRows(contents, w.clock.now()));
  // The page reloads after a restore: a new storage object over the same database.
  const fresh = new SealedStorage(await Vault.open(raw, c));
  return await w.device(device.name, { storage: raw, engineStorage: fresh });
}

/**
 * A file around any `contents`, sealed exactly as the writer seals (the same header, key
 * derivation, padding and AEAD with the whole prefix as associated data) but with the version
 * byte and the plaintext given as they are. `encodeBackup` writes only the fields of format 2,
 * so the reader's checks of anything else (another version, a `sessions` field, a format 1
 * file) are reached only through this.
 */
async function sealRaw(
  crypto: VaultCrypto,
  passphrase: string,
  version: number,
  contents: unknown,
  kdf = KDF_DEFAULT,
): Promise<Uint8Array> {
  const salt = crypto.random(16);
  const nonce = crypto.random(12);
  const header = utf8(JSON.stringify({
    kdf: { ...kdf },
    salt: toHex(salt),
    nonce: toHex(nonce),
    cipher: "AES-256-GCM",
  }));
  const head = new Uint8Array(13 + header.length);
  head.set(utf8(BACKUP_MAGIC));
  head[8] = version;
  new DataView(head.buffer).setUint32(9, header.length);
  head.set(header, 13);
  const text = utf8(JSON.stringify(contents));
  const plain = new Uint8Array(Math.ceil((text.length + 1) / 4096) * 4096).fill(0x20);
  plain.set(text);
  const key = await passphraseKey(crypto, passphrase, salt, kdf);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce as Uint8Array<ArrayBuffer>, additionalData: head },
      key,
      plain,
    ),
  );
  const file = new Uint8Array(head.length + sealed.length);
  file.set(head);
  file.set(sealed, head.length);
  return file;
}

/**
 * A format 1 file, as the earlier code wrote it: the version byte 1 and contents of version
 * 1 with the wasm core's sessions.
 */
function encodeFormat1(
  crypto: VaultCrypto,
  passphrase: string,
  contents: BackupContents,
  sessions: string,
  kdf = KDF_DEFAULT,
): Promise<Uint8Array> {
  return sealRaw(crypto, passphrase, 1, { ...contents, version: 1, sessions }, kdf);
}

/** The session blobs the wasm core of `device` would export (hex, one per contact). */
function sessionBlobs(device: Device): string[] {
  const json = device.wasm.export_sessions();
  return json === "" ? [] : Object.values(JSON.parse(json) as Record<string, string>);
}

Deno.test(
  "backup: holds the identity, contacts with their verification and settings; history only when asked",
  withWorld(async (w) => {
    const { device: a, storage } = await sealedDevice(w, "a");
    const b = await w.device("b");
    await w.pair(a, b, "scan");
    await a.engine.renameContact(b.id, "Bo");
    await a.engine.setTurnSettings({
      uri: "turn:t.example:3478",
      username: "u",
      password: "p",
      relayOnly: false,
    });
    await a.engine.sendText(b.id, "kept only with history");
    await a.engine.createPairingCode();
    await storage.write([{
      op: "put",
      store: "settings",
      value: { key: "backup", value: { lastMs: 1 } },
    }]);
    await w.settle();

    const without = await backupOf(w, a, storage, false);
    assertEquals(without.version, 2);
    assertEquals(without.peerId, a.id);
    assertEquals(without.identity.secretHex, a.wasm.export_secret_key());
    assertEquals("sessions" in without, false, "no session (format 2)");
    assertEquals(without.contacts.length, 1);
    assertEquals(without.contacts[0].name, "Bo");
    // `b` scanned nothing: `a` showed the code, so `a` holds `b` as not verified yet.
    assertEquals(without.contacts[0].verified, "no");
    // The person's own relay server goes along; what belongs to the device does not.
    assertEquals(without.settings.map((s) => s.key), ["turn"]);
    assertEquals(without.history, null);
    assertEquals(JSON.stringify(without).includes("kept only with history"), false);
    // The code on screen is not part of a backup.
    assertEquals(JSON.stringify(without).includes("pendingHex"), false);

    const withHistory = await backupOf(w, a, storage, true);
    assertEquals(withHistory.history?.messages.map((m) => m.text), ["kept only with history"]);
    assertEquals(withHistory.history?.contactState.length, 1);
  }),
);

function sample(history: boolean): BackupContents {
  const peer = "b".repeat(64);
  return {
    version: 2,
    createdMs: 1_700_000_000_000,
    peerId: "a".repeat(64),
    identity: { secretHex: "11".repeat(32) },
    contacts: [{
      peerId: peer,
      name: "Bo Backup",
      identityKey: "22".repeat(32),
      addedMs: 5,
      verified: "compared",
      verifiedMs: 6,
    }],
    settings: [{
      key: "turn",
      value: { uri: "turn:x.example", username: "u", password: "p", relayOnly: true },
    }],
    history: history
      ? {
        messages: [{
          id: 1,
          peerId: peer,
          direction: "Received",
          text: "héllo ✓",
          timestampMs: 7,
          state: "Received",
        }],
        outbox: [],
        contactState: [{ peerId: peer, lastActivityMs: 7, unread: 1 }],
      }
      : null,
  };
}

Deno.test("backup file: round trip, with and without history", async () => {
  const c = await testCrypto();
  for (const history of [false, true]) {
    const contents = sample(history);
    const file = await encodeBackup(c, PASS, contents, FAST_KDF);
    assertEquals(new TextDecoder().decode(file.subarray(0, 8)), BACKUP_MAGIC);
    assertEquals(file[8], BACKUP_VERSION);
    const { header, head } = backupHeader(file);
    assertEquals(header.kdf, FAST_KDF);
    assertEquals(header.cipher, "AES-256-GCM");
    // The encrypted part comes in 4 KiB steps (plus the tag), whatever is inside.
    assertEquals((file.length - head.length - 16) % 4096, 0);
    assertEquals(await decodeBackup(c, PASS, file), contents);
    // Nothing of the contents is readable in the file.
    const text = new TextDecoder("latin1").decode(file);
    for (const secret of ["11".repeat(32), "Bo Backup", "turn:x.example", "b".repeat(64)]) {
      assertEquals(text.includes(secret), false, secret);
    }
  }
  // Two backups of the same thing share no salt, nonce or ciphertext.
  const one = await encodeBackup(c, PASS, sample(false), FAST_KDF);
  const two = await encodeBackup(c, PASS, sample(false), FAST_KDF);
  assert(backupHeader(one).header.salt !== backupHeader(two).header.salt);
  assert(backupHeader(one).header.nonce !== backupHeader(two).header.nonce);
});

Deno.test("backup file: a short passphrase makes no backup", async () => {
  const c = await testCrypto();
  const error = await assertRejects(
    () => encodeBackup(c, "seven77", sample(false), FAST_KDF),
    BackupError,
  );
  assertEquals(error.code, "Weak");
});

Deno.test("backup file: wrong passphrase", async () => {
  const c = await testCrypto();
  const file = await encodeBackup(c, PASS, sample(true), FAST_KDF);
  const error = await assertRejects(() => decodeBackup(c, PASS + " ", file), BackupError);
  assertEquals(error.code, "WrongPassphrase");
});

Deno.test("backup file: a change anywhere in the file is noticed", async () => {
  const c = await testCrypto();
  const file = await encodeBackup(c, PASS, sample(true), FAST_KDF);
  const { head } = backupHeader(file);
  const codeAfter = async (change: (bytes: Uint8Array) => Uint8Array) => {
    const error = await assertRejects(
      () => decodeBackup(c, PASS, change(file.slice())),
      BackupError,
    );
    return error.code;
  };
  const flip = (at: number) => (bytes: Uint8Array) => {
    bytes[at] ^= 1;
    return bytes;
  };
  // The encrypted part: first byte, a middle one, the tag.
  for (const at of [head.length, head.length + 2000, file.length - 1]) {
    assertEquals(await codeAfter(flip(at)), "WrongPassphrase", `byte ${at}`);
  }
  // The header is authenticated too: a weaker cost, another salt, another nonce.
  const rewriteHeader =
    (edit: (header: Record<string, unknown>) => void) => (bytes: Uint8Array) => {
      const header = JSON.parse(new TextDecoder().decode(bytes.subarray(13, head.length)));
      edit(header);
      const text = new TextEncoder().encode(JSON.stringify(header));
      const out = new Uint8Array(13 + text.length + bytes.length - head.length);
      out.set(bytes.subarray(0, 13));
      new DataView(out.buffer).setUint32(9, text.length);
      out.set(text, 13);
      out.set(bytes.subarray(head.length), 13 + text.length);
      return out;
    };
  assertEquals(
    await codeAfter(rewriteHeader((h) => ((h.kdf as { passes: number }).passes = 2))),
    "WrongPassphrase",
  );
  assertEquals(
    await codeAfter(rewriteHeader((h) => (h.salt = "00".repeat(16)))),
    "WrongPassphrase",
  );
  assertEquals(
    await codeAfter(rewriteHeader((h) => (h.nonce = "00".repeat(12)))),
    "WrongPassphrase",
  );
  // A header that decrypts the same but reads differently (an added field) still fails.
  assertEquals(await codeAfter(rewriteHeader((h) => (h.note = "x"))), "WrongPassphrase");
  // Cut short, or with something appended.
  assertEquals(await codeAfter((bytes) => bytes.subarray(0, bytes.length - 1)), "WrongPassphrase");
  assertEquals(
    await codeAfter((bytes) => {
      const longer = new Uint8Array(bytes.length + 1);
      longer.set(bytes);
      return longer;
    }),
    "WrongPassphrase",
  );
});

Deno.test("backup file: another version, and files that are not backups", async () => {
  const c = await testCrypto();
  const file = await encodeBackup(c, PASS, sample(false), FAST_KDF);
  const code = async (bytes: Uint8Array) =>
    (await assertRejects(() => decodeBackup(c, PASS, bytes), BackupError)).code;
  const newer = file.slice();
  newer[8] = BACKUP_VERSION + 1;
  assertEquals(await code(newer), "Newer");
  // The version byte is authenticated: a format 2 file relabelled as format 1 does not open.
  const relabelled = file.slice();
  relabelled[8] = 1;
  assertEquals(await code(relabelled), "WrongPassphrase");
  const older = file.slice();
  older[8] = 0;
  assertEquals(await code(older), "NotABackup");
  assertEquals(await code(new Uint8Array(0)), "NotABackup");
  assertEquals(await code(new TextEncoder().encode("PNBACKUP")), "NotABackup");
  assertEquals(
    await code(new TextEncoder().encode('{"version":1,"stores":{}} an old export')),
    "NotABackup",
  );
  const noMagic = file.slice();
  noMagic[0] = 0x51;
  assertEquals(await code(noMagic), "NotABackup");
  const hugeHeader = file.slice();
  new DataView(hugeHeader.buffer).setUint32(9, 0x7fffffff);
  assertEquals(await code(hugeHeader), "NotABackup");
  // A cost no version 1 writer uses is a newer file, and is refused before deriving.
  const text = new TextDecoder().decode(file.subarray(13, backupHeader(file).head.length));
  const costly = new TextEncoder().encode(text.replace('"memoryKiB":64', '"memoryKiB":9999999999'));
  const big = new Uint8Array(13 + costly.length + 32);
  big.set(file.subarray(0, 13));
  new DataView(big.buffer).setUint32(9, costly.length);
  big.set(costly, 13);
  assertEquals(await code(big), "Newer");
});

Deno.test("backup file: contents that are not a backup are refused after decrypting", async () => {
  const c = await testCrypto();
  const bad: ((contents: Record<string, unknown>) => void)[] = [
    (x) => (x.version = 1),
    (x) => (x.version = 3),
    (x) => (x.identity = { secretHex: "zz" }),
    (x) => delete x.identity,
    // Format 2 has no sessions: a file that carries any is not one (PNP-015-MUST-023).
    (x) => (x.sessions = ""),
    (x) => (x.sessions = JSON.stringify({ ["b".repeat(64)]: "00ff" })),
    (x) => (x.contacts = [{ peerId: "short" }]),
    (x) => (x.contacts = "none"),
    (
      x,
    ) => (x.history = {
      messages: [{ id: 1, peerId: "c".repeat(64), text: "x", timestampMs: 1 }],
      outbox: [],
      contactState: [],
    }),
    (x) => (x.history = { messages: "x" }),
  ];
  for (const [i, edit] of bad.entries()) {
    const contents = sample(false) as unknown as Record<string, unknown>;
    edit(contents);
    // Sealed as given: the writer would put the format's own fields back (it is tested to).
    const file = await sealRaw(c, PASS, BACKUP_VERSION, contents, FAST_KDF);
    const error = await assertRejects(() => decodeBackup(c, PASS, file), BackupError);
    assertEquals(error.code, "Invalid", `case ${i}`);
  }
  // The same contents as given, untouched, do open: the cases above fail for their edit.
  const fine = await sealRaw(c, PASS, BACKUP_VERSION, sample(true), FAST_KDF);
  assertEquals(await decodeBackup(c, PASS, fine), sample(true));
  // A format 1 file whose contents say 2 (or the reverse) is refused too.
  const mismatched = await sealRaw(c, PASS, 1, { ...sample(false), sessions: "" }, FAST_KDF);
  assertEquals(
    (await assertRejects(() => decodeBackup(c, PASS, mismatched), BackupError)).code,
    "Invalid",
  );
  // A format 1 file of the right shape opens, without its sessions (PNP-014-MUST-084).
  const one = await sealRaw(c, PASS, 1, {
    ...sample(true),
    version: 1,
    sessions: JSON.stringify({ ["b".repeat(64)]: "00ff" }),
  }, FAST_KDF);
  const read = await decodeBackup(c, PASS, one);
  assertEquals("sessions" in read, false);
  assertEquals(read, sample(true));
});

Deno.test("backup file: the writer writes the fields of format 2 alone, whatever it is given", async () => {
  const c = await testCrypto();
  const extra = {
    ...sample(false),
    version: 1,
    sessions: JSON.stringify({ ["b".repeat(64)]: "00ff" }),
  } as unknown as BackupContents;
  const file = await encodeBackup(c, PASS, extra, FAST_KDF);
  assertEquals(file[8], BACKUP_VERSION);
  const read = await decodeBackup(c, PASS, file);
  assertEquals(read, sample(false));
  assertEquals("sessions" in read, false, "no session goes into a file (PNP-015-MUST-023)");
});

Deno.test("restore: the rows a restored device starts with", () => {
  const rows = restoredRows(sample(true), 99);
  assertEquals(rows.identity, [{ id: "self", secretHex: "11".repeat(32) }]);
  assertEquals(rows.sessions, [], "no session is restored (PNP-014-MUST-085)");
  assertEquals((rows.contacts as { restoredMs: number }[])[0].restoredMs, 99);
  assertEquals((rows.contacts as { verified: string }[])[0].verified, "compared");
  assertEquals(rows.messages.length, 1);
  assertEquals(rows.contactState, [{ peerId: "b".repeat(64), lastActivityMs: 7, unread: 1 }]);
  const bare = restoredRows({
    ...sample(false),
    settings: [{ key: "backup", value: 1 }, ...sample(false).settings],
  }, 99);
  assertEquals(bare.messages, []);
  assertEquals(bare.outbox, []);
  // Every contact has its state row, and only the person's own settings come back.
  assertEquals(bare.contactState, [{ peerId: "b".repeat(64), lastActivityMs: 5, unread: 0 }]);
  assertEquals((bare.settings as { key: string }[]).map((s) => s.key), ["turn"]);
});

Deno.test(
  "backup: PNP-015-MUST-023, PNP-014-MUST-084: no session, classical or post-quantum, is in a backup file",
  withWorld(async (w) => {
    const { device: a, storage, c } = await sealedDevice(w, "a");
    const b = await w.device("b");
    const d = await w.device("d");
    await w.pair(a, b, "scan");
    await w.pair(a, d);
    // Messages each way, so the sessions hold ratchet state beyond the handshake's (and,
    // in a post-quantum session, PNP-015 epoch state).
    for (let i = 0; i < 6; i++) {
      await a.engine.sendText(b.id, `epoch ${i}`);
      await b.engine.sendText(a.id, `back ${i}`);
      await w.settle();
    }
    const blobs = sessionBlobs(a);
    assertEquals(blobs.length, 2, "a holds two sessions to leave out");
    if (a.wasm.session_kind) {
      assertEquals(
        [b, d].map((p) => a.wasm.session_kind?.(p.id)),
        ["post-quantum", "post-quantum"],
        "the sessions left out carry PNP-015 epoch keys",
      );
    }
    for (const history of [false, true]) {
      const contents = await backupOf(w, a, storage, history);
      assertEquals("sessions" in contents, false);
      const file = await encodeBackup(c, PASS, contents, FAST_KDF);
      const read = await decodeBackup(c, PASS, file);
      assertEquals("sessions" in read, false);
      // Not the export, not any session's state, in what is written or what is read back.
      for (const text of [JSON.stringify(contents), JSON.stringify(read)]) {
        for (const blob of blobs) {
          assertEquals(text.includes(blob), false, "a session blob is in the backup");
          const middle = blob.slice(blob.length / 2 - 32, blob.length / 2 + 32);
          assertEquals(text.includes(middle), false, "part of a session is in it");
        }
      }
      assertEquals(restoredRows(read, 1).sessions, []);
    }
  }),
);

Deno.test(
  "restore: PNP-015-MUST-023: a restored device holds no session; each contact is to be paired again, and nothing is sent until it is",
  withWorld(async (w) => {
    const { device: a, storage, c } = await sealedDevice(w, "a");
    const b = await w.device("b");
    await w.pair(a, b, "scan");
    await a.engine.renameContact(b.id, "Bo");
    await a.engine.sendText(b.id, "before the backup");
    await w.settle();
    const id = a.id;
    const file = await encodeBackup(c, PASS, await backupOf(w, a, storage, true), FAST_KDF);

    const restored = await restoreOnNewDevice(w, a, await decodeBackup(c, PASS, file));
    assertEquals(restored.id, id);
    assertEquals(restored.wasm.has_session(b.id), false, "no session came back");
    assertEquals(
      restored.wasm.export_sessions() === "" ||
        Object.keys(JSON.parse(restored.wasm.export_sessions())).length === 0,
      true,
    );
    const view = restored.engine.snapshot().contacts[0];
    assertEquals(view.contact.name, "Bo");
    assertEquals(typeof view.contact.restoredMs, "number", "marked: pair again");
    assertEquals((await restored.engine.messages(b.id)).map((m) => m.text), ["before the backup"]);

    // Writing to the contact is refused with the reason, and nothing reaches it.
    const error = await assertRejects(
      () => restored.engine.sendText(b.id, "too early"),
      EngineError,
    );
    assertEquals(error.code, "NeedsPairing");
    await w.advance(60_000);
    assert(restored.path(b) !== "Direct", `restored: ${restored.path(b)}`);
    assertEquals(
      (await b.engine.messages(id)).some((m) => m.text === "too early"),
      false,
    );
    assertEquals(typeof restored.engine.snapshot().contacts[0].contact.restoredMs, "number");

    // Adding each other again makes a new session: the line opens, the mark is gone, in
    // memory and in the database, and the two chat.
    await w.pair(restored, b);
    assertEquals(restored.path(b), "Direct");
    assertEquals(restored.engine.snapshot().contacts[0].contact.restoredMs, undefined);
    assertEquals(restored.eventsOf("ContactUpdated").at(-1)?.contact.restoredMs, undefined);
    await restored.engine.sendText(b.id, "from the restored device");
    await b.engine.sendText(id, "to the restored device");
    await w.settle();
    assertEquals((await b.engine.messages(id)).at(-1)?.text, "to the restored device");
    assertEquals((await b.engine.messages(id)).at(-2)?.text, "from the restored device");
    assertEquals((await restored.engine.messages(b.id)).at(-1)?.text, "to the restored device");
  }),
);

Deno.test(
  "restore: PNP-014-MUST-084: a format 1 file is read, and its sessions are dropped",
  withWorld(async (w) => {
    const { device: a, storage, c } = await sealedDevice(w, "a");
    const b = await w.device("b");
    await w.pair(a, b, "scan");
    await w.settle();
    const id = a.id;
    const sessions = a.wasm.export_sessions();
    assert(sessions !== "" && JSON.parse(sessions)[b.id] !== undefined);
    const file = await encodeFormat1(
      c,
      PASS,
      await backupOf(w, a, storage, false),
      sessions,
      FAST_KDF,
    );
    assertEquals(file[8], 1);
    const read = await decodeBackup(c, PASS, file);
    assertEquals(read.version, BACKUP_VERSION);
    assertEquals("sessions" in read, false, "the sessions are not read");
    assertEquals(JSON.stringify(read).includes(JSON.parse(sessions)[b.id]), false);

    const restored = await restoreOnNewDevice(w, a, read);
    assertEquals(restored.id, id);
    assertEquals(restored.wasm.has_session(b.id), false);
    assertEquals(typeof restored.engine.snapshot().contacts[0].contact.restoredMs, "number");
    const error = await assertRejects(
      () => restored.engine.sendText(b.id, "x"),
      EngineError,
    );
    assertEquals(error.code, "NeedsPairing");
    await w.pair(restored, b);
    assertEquals(restored.path(b), "Direct");
  }),
);

Deno.test(
  "pq_policy: stored on the device and given to the core at every start (PNP-002 §11.7)",
  withWorld(async (w) => {
    const raw = new MemoryStorage();
    const a = await w.device("a", { storage: raw });
    assertEquals(a.engine.snapshot().pqPolicy, "required", "the default");
    await a.engine.setPqPolicy("allowed");
    assertEquals(a.engine.snapshot().pqPolicy, "allowed");
    const again = await w.restart(a);
    assertEquals(again.engine.snapshot().pqPolicy, "allowed", "stored");
    await again.engine.setPqPolicy("required");
    const third = await w.restart(again);
    assertEquals(third.engine.snapshot().pqPolicy, "required");
    await assertRejects(
      () => third.engine.setPqPolicy("sometimes" as "required"),
      EngineError,
    );
  }),
);
