// An in-memory AppStore with made-up people: the state lab's fixture (#/lab, development and
// test builds only). It behaves like the engine where the screens can tell: a message sent on
// an open line is delivered, anything else waits; when a line opens, what waited is delivered.
import { batch, signal } from "denext/signals";
import { BackupError } from "../engine/backup.ts";
import { EngineError } from "../engine/types.ts";
import { VaultError } from "../engine/vault.ts";
import type {
  Attachment,
  CallInfo,
  ChatMessage,
  Contact,
  ContactView,
  GroupMessage,
  GroupView,
  PairingCode,
  PathState,
  Reaction,
  RelayState,
  SasCheck,
  TransferInfo,
  Verification,
} from "./model.ts";
import { transferOver } from "./model.ts";
import { saveFile } from "./save-file.ts";
import type { AppStore, CallMediaStreams, FakeControls, Notice, Phase, TurnView } from "./store.ts";

const MINUTE = 60_000;

function peerId(seed: string): string {
  return seed.repeat(32);
}

export const FAKE_PEERS = {
  mira: peerId("a1"),
  tomasz: peerId("b2"),
  readers: peerId("c3"),
  ines: peerId("d4"),
  kofi: peerId("e5"),
  sana: peerId("f6"),
  jun: peerId("07"),
} as const;

/** A fixed clock for the seed, so screenshots and tests do not depend on the time of day. */
const SEED_EPOCH_MS = Date.UTC(2026, 10, 20, 9, 0, 0);

const SEED_CONTACTS: Array<[string, string, PathState, Verification]> = [
  [FAKE_PEERS.mira, "Mira", "Direct", "in-person"],
  [FAKE_PEERS.tomasz, "Tomasz", "Offline", "compared"],
  [FAKE_PEERS.readers, "Reading group", "Direct", "in-person"],
  [FAKE_PEERS.ines, "Ines", "Connecting", "in-person"],
  [FAKE_PEERS.kofi, "Kofi", "NoDirectPath", "in-person"],
  [FAKE_PEERS.sana, "Sana", "BindingFailed", "compared"],
  [FAKE_PEERS.jun, "Jun", "Offline", "no"],
];

type Line = ["in" | "out" | "held", string | Attachment];

const SEED_MESSAGES: Record<string, Line[]> = {
  [FAKE_PEERS.mira]: [
    ["in", "Are you still coming on Saturday?"],
    ["out", "Yes. I can bring the projector."],
    ["in", "Perfect. Here is the route."],
    ["in", { kind: "file", name: "route-saturday.pdf", bytes: 184_320 }],
    ["out", "Got it, thank you."],
  ],
  [FAKE_PEERS.tomasz]: [
    ["in", "Landing in an hour. Talk tomorrow?"],
    ["out", "Safe flight."],
    ["held", "The keys are with the neighbour at number 4."],
    ["held", "Call me when you are back online."],
    ["held", { kind: "call", media: "voice" }],
  ],
  [FAKE_PEERS.readers]: [
    ["in", "Chapter six for Thursday."],
    ["out", "I will have read it by then."],
  ],
  [FAKE_PEERS.ines]: [
    ["in", "One moment, switching to the laptop."],
    ["held", "No rush."],
  ],
  [FAKE_PEERS.kofi]: [
    ["in", "Did the photos arrive?"],
    ["held", "Not yet. Sending mine now."],
    ["held", { kind: "file", name: "harbour.jpg", bytes: 2_411_724 }],
  ],
  [FAKE_PEERS.sana]: [
    ["in", "Trying again from the office network."],
    ["held", "I am here."],
  ],
};

function seedMessages(): Map<string, ChatMessage[]> {
  let id = 0;
  const all = new Map<string, ChatMessage[]>();
  for (const [peer, lines] of Object.entries(SEED_MESSAGES)) {
    all.set(
      peer,
      lines.map(([how, content], index): ChatMessage => {
        const msgId = ++id;
        return {
          id: msgId,
          peerId: peer,
          direction: how === "in" ? "Received" : "Sent",
          text: typeof content === "string" ? content : "",
          ...(typeof content === "string" ? {} : { attachment: content }),
          timestampMs: SEED_EPOCH_MS + index * 3 * MINUTE,
          state: how === "in" ? "Received" : how === "out" ? "Sent" : "Queued",
          wireId: msgId.toString(16).padStart(32, "0"),
        };
      }),
    );
  }
  return all;
}

type SeedTransfer = Pick<TransferInfo, "direction" | "name" | "size" | "mime" | "state"> & {
  bytesDone?: number;
  pending?: boolean;
  /** Minutes after the seed epoch: after the thread's last message. */
  at: number;
};

const SEED_TRANSFERS: Record<string, SeedTransfer[]> = {
  [FAKE_PEERS.mira]: [
    {
      direction: "Received",
      name: "minutes-march.pdf",
      size: 1_248_512,
      mime: "application/pdf",
      state: { kind: "Complete" },
      bytesDone: 1_248_512,
      at: 13,
    },
    {
      direction: "Sent",
      name: "projector-slides-for-saturday-with-the-long-name-final-version-2.pdf",
      size: 48_000_000,
      mime: "application/pdf",
      state: { kind: "Active" },
      bytesDone: 12_000_000,
      at: 14,
    },
    {
      direction: "Received",
      name: "harbour-photos.zip",
      size: 23_400_000,
      mime: "application/zip",
      state: { kind: "Offered" },
      at: 15,
    },
  ],
  [FAKE_PEERS.kofi]: [
    {
      direction: "Sent",
      name: "harbour-panorama.jpg",
      size: 5_200_000,
      mime: "image/jpeg",
      state: { kind: "Waiting" },
      at: 7,
    },
  ],
};

/** A transfer id: 32 hex digits. */
function transferId(n: number): string {
  return n.toString(16).padStart(32, "0");
}

function seedTransfers(): Map<string, TransferInfo[]> {
  let n = 0;
  const all = new Map<string, TransferInfo[]>();
  for (const [peer, list] of Object.entries(SEED_TRANSFERS)) {
    all.set(
      peer,
      list.map(({ at, bytesDone, pending, ...rest }): TransferInfo => ({
        ...rest,
        id: transferId(++n),
        peerId: peer,
        bytesDone: bytesDone ?? 0,
        pending: pending ?? false,
        createdMs: SEED_EPOCH_MS + at * MINUTE,
        available: rest.direction === "Received" && rest.state.kind === "Complete",
      })),
    );
  }
  return all;
}

/** What a made-up received file holds: never shown, only saved. */
const SAMPLE_FILE_TEXT = "A sample file from the RTCI Chat state lab.\n";

function seedContacts(): Contact[] {
  return SEED_CONTACTS.map(([id, name, , verified], index): Contact => ({
    peerId: id,
    name,
    identityKey: null,
    // Seeded in list order, newest activity first.
    addedMs: SEED_EPOCH_MS - index * MINUTE,
    verified,
    verifiedMs: verified === "no" ? null : SEED_EPOCH_MS,
  }));
}

// As long as the longest real code (about 170 bytes), so the lab shows the real layout.
const FAKE_CODE =
  "d606ec3b56b70ae22e4c0ebacc3d86fa6442c75a4e7ad57c4e3e5d7718cf89ecc77f4da6a8f4c05e" +
  "b26ddcdcd0b521c0e9c567b8ded3adbe28d64f0013f03b5f723a0bfac6e6505f05d16a809879611e" +
  "3cd756615268194fed484666e6e7f08ed09f7380b17d4c63881100ac75bec091ed2f637de928e906" +
  "987a4d604a365cc80d5832a3aaeaf85ddbb19af07196447e6b6134a0cda4f9ea5386f8a9c9c93391" +
  "d76b05bfa4fdae88d44083af";
/** Who "used this device's code" in the lab. */
export const USED_CODE_PEER = "c3".repeat(32);
const FAKE_SAFETY_NUMBER = "385729104466271839500471626839157203948561027384951620";

export interface FakeStoreOptions {
  /** How long a retried connection takes before it fails the same way again. */
  retryDelayMs?: number;
  /** Start with no contacts (the empty state). */
  empty?: boolean;
  /** How long "hashing" a file to offer takes. */
  hashDelayMs?: number;
}

export function createFakeStore(options: FakeStoreOptions = {}): AppStore & FakeControls {
  const retryDelayMs = options.retryDelayMs ?? 1500;
  const phase = signal<Phase>({ kind: "ready" });
  const passphraseSet = signal(false);
  const lastBackupMs = signal<number | null>(null);
  const relay = signal<RelayState>({ kind: "Registered", profile: "signaling-only" });
  const selfOnline = signal(true);
  const people = signal<readonly Contact[]>(options.empty ? [] : seedContacts());
  const paths = signal<ReadonlyMap<string, PathState>>(
    new Map(options.empty ? [] : SEED_CONTACTS.map(([id, , path]) => [id, path])),
  );
  const messages = signal<ReadonlyMap<string, readonly ChatMessage[]>>(
    options.empty ? new Map() : seedMessages(),
  );
  const reactions = signal<ReadonlyMap<string, readonly Reaction[]>>(new Map());
  const ephemeralTimers = signal<ReadonlyMap<string, number>>(new Map());
  const transfers = signal<ReadonlyMap<string, readonly TransferInfo[]>>(
    options.empty ? new Map() : seedTransfers(),
  );
  const filesPersist = signal(true);
  const contacts = signal<readonly ContactView[]>([]);
  const groups = signal<readonly GroupView[]>([]);
  const groupMessages = signal<ReadonlyMap<string, readonly GroupMessage[]>>(new Map());
  const call = signal<CallInfo | null>(null);
  const callMedia = signal<CallMediaStreams>({ local: null, remote: null });
  const pairing = signal<PairingCode | null>(null);
  const sas = signal<SasCheck | null>(null);
  const turn = signal<TurnView | null>(null);
  const notice = signal<Notice | null>(null);
  let nextId = 1000;
  let nextTransfer = 1000;
  const hashDelayMs = options.hashDelayMs ?? 600;

  const pathOf = (peer: string): PathState => paths.value.get(peer) ?? "Unknown";
  const lineOpen = (peer: string) => selfOnline.value && pathOf(peer) === "Direct";

  /** The contact views, derived the way the engine's snapshot derives them. */
  function publish(): void {
    contacts.value = people.value.map((contact): ContactView => {
      const list = messages.value.get(contact.peerId) ?? [];
      const ephemeralSecs = ephemeralTimers.value.get(contact.peerId);
      return {
        contact,
        path: pathOf(contact.peerId),
        queued: list.filter((m) => m.direction === "Sent" && m.state === "Queued").length,
        unread: 0,
        lastActivityMs: list.at(-1)?.timestampMs ?? contact.addedMs,
        ...(ephemeralSecs !== undefined ? { ephemeralSecs } : {}),
      };
    });
  }
  publish();

  function update(peer: string, change: (list: readonly ChatMessage[]) => ChatMessage[]): void {
    const next = new Map(messages.value);
    next.set(peer, change(next.get(peer) ?? []));
    messages.value = next;
    publish();
  }

  function find(messageId: number): ChatMessage {
    for (const list of messages.value.values()) {
      const message = list.find((m) => m.id === messageId);
      if (message) {
        if (message.state !== "Queued") break;
        return message;
      }
    }
    throw new EngineError("NotQueued", "that message has already left this device");
  }

  function findTransfer(id: string): TransferInfo {
    for (const list of transfers.value.values()) {
      const found = list.find((t) => t.id === id);
      if (found) return found;
    }
    throw new EngineError("UnknownTransfer", "no such transfer to act on");
  }

  function changeTransfer(id: string, change: (t: TransferInfo) => TransferInfo | null): void {
    const before = findTransfer(id);
    const next = new Map(transfers.value);
    const list = next.get(before.peerId) ?? [];
    const after = change(before);
    next.set(
      before.peerId,
      after ? list.map((t) => (t.id === id ? after : t)) : list.filter((t) => t.id !== id),
    );
    transfers.value = next;
  }

  /** A command about a transfer: the fake answers at once, or rejects the way the engine does. */
  function onTransfer(id: string, change: (t: TransferInfo) => TransferInfo | null) {
    try {
      changeTransfer(id, change);
      return Promise.resolve();
    } catch (error) {
      return Promise.reject(error);
    }
  }

  /** Deliver what waited for this contact. */
  function flush(peer: string): void {
    if (!lineOpen(peer)) return;
    update(peer, (list) => list.map((m) => (m.state === "Queued" ? { ...m, state: "Sent" } : m)));
    const files = transfers.value.get(peer);
    if (files?.some((t) => t.pending)) {
      transfers.value = new Map(transfers.value).set(
        peer,
        files.map((t) => (t.pending ? { ...t, pending: false } : t)),
      );
    }
  }

  function setPath(peer: string, path: PathState): void {
    batch(() => {
      paths.value = new Map(paths.value).set(peer, path);
      publish();
      flush(peer);
      if (path !== "Direct" && call.value?.peerId === peer) call.value = null;
    });
  }

  function person(change: (list: readonly Contact[]) => Contact[]): void {
    people.value = change(people.value);
    publish();
  }

  return {
    phase,
    relay,
    selfOnline,
    contacts,
    groups,
    groupMessages,
    messages,
    reactions,
    transfers,
    filesPersist,
    call,
    callMedia,
    pairing,
    sas,
    turn,
    notice,

    passphraseSet,
    lastBackupMs,
    begin: () => Promise.resolve(),
    // The lab's passphrase rules: "wrong" is the wrong one, anything else is right.
    unlock(passphrase) {
      if (passphrase === "wrong") {
        phase.value = { kind: "locked", retryAtMs: 0 };
        return Promise.reject(new VaultError("WrongPassphrase", "that is not the passphrase"));
      }
      phase.value = { kind: "ready" };
      return Promise.resolve();
    },
    forget() {
      this.clear();
      phase.value = { kind: "first-run" };
      return Promise.resolve();
    },
    lock() {
      if (passphraseSet.value) phase.value = { kind: "locked", retryAtMs: 0 };
    },
    setPassphrase() {
      passphraseSet.value = true;
      return Promise.resolve();
    },
    changePassphrase(current) {
      return current === "wrong"
        ? Promise.reject(new VaultError("WrongPassphrase", "that is not the passphrase"))
        : Promise.resolve();
    },
    removePassphrase(current) {
      if (current === "wrong") {
        return Promise.reject(new VaultError("WrongPassphrase", "that is not the passphrase"));
      }
      passphraseSet.value = false;
      return Promise.resolve();
    },
    makeBackup() {
      const madeMs = Date.now();
      lastBackupMs.value = madeMs;
      return Promise.resolve({ bytes: new TextEncoder().encode("a made-up backup"), madeMs });
    },
    restore(_file, passphrase) {
      if (passphrase === "wrong") {
        return Promise.reject(new BackupError("WrongPassphrase", "wrong passphrase"));
      }
      phase.value = { kind: "ready" };
      return Promise.resolve();
    },
    takeOver() {},

    send(peer, text, replyToId) {
      const id = ++nextId;
      const now = Date.now();
      const ttl = ephemeralTimers.value.get(peer);
      const message: ChatMessage = {
        id,
        peerId: peer,
        direction: "Sent",
        text,
        timestampMs: now,
        state: lineOpen(peer) ? "Sent" : "Queued",
        wireId: id.toString(16).padStart(32, "0"),
        ...(ttl !== undefined ? { expiresAtMs: now + ttl * 1000 } : {}),
        ...(replyToId ? { replyToId } : {}),
      };
      update(peer, (list) => [...list, message]);
      return Promise.resolve();
    },

    sendReaction(peer, targetMessageId, emoji, remove) {
      const next = new Map(reactions.value);
      const list = (next.get(peer) ?? []).filter(
        (r) => !(r.messageId === targetMessageId && r.senderPeerId === "self" && r.emoji === emoji),
      );
      if (!remove) {
        list.push({
          messageId: targetMessageId,
          senderPeerId: "self",
          emoji,
          timestampMs: Date.now(),
        });
      }
      next.set(peer, list);
      reactions.value = next;
      return Promise.resolve();
    },

    setEphemeralTimer(peer, expiresInSecs) {
      const next = new Map(ephemeralTimers.value);
      if (expiresInSecs === null) next.delete(peer);
      else next.set(peer, expiresInSecs);
      ephemeralTimers.value = next;
      publish();
      return Promise.resolve();
    },

    takeBack(messageId) {
      try {
        const message = find(messageId);
        update(message.peerId, (list) => list.filter((m) => m.id !== messageId));
        return Promise.resolve();
      } catch (error) {
        return Promise.reject(error);
      }
    },

    edit(messageId, text) {
      try {
        const message = find(messageId);
        update(
          message.peerId,
          (list) =>
            list.map((m) => (m.id === messageId ? { ...m, text, editedMs: Date.now() } : m)),
        );
        return Promise.resolve();
      } catch (error) {
        return Promise.reject(error);
      }
    },

    connect(peer) {
      const before = pathOf(peer);
      if (before !== "NoDirectPath" && before !== "BindingFailed") return;
      setPath(peer, "Connecting");
      // The fake network has not changed: the attempt ends the way the last one did.
      setTimeout(() => {
        if (pathOf(peer) === "Connecting") setPath(peer, before);
      }, retryDelayMs);
    },

    markRead() {},

    async offerFile(peer, file) {
      // The engine reads the whole file for its hash first; the lab takes a moment too.
      await new Promise((done) => setTimeout(done, hashDelayMs));
      const info: TransferInfo = {
        id: transferId(++nextTransfer),
        peerId: peer,
        direction: "Sent",
        name: file.name,
        size: file.size,
        mime: file.type,
        state: { kind: "Offered" },
        bytesDone: 0,
        pending: !lineOpen(peer),
        createdMs: Date.now(),
        available: false,
      };
      transfers.value = new Map(transfers.value).set(peer, [
        ...(transfers.value.get(peer) ?? []),
        info,
      ]);
      return info;
    },
    acceptTransfer(id) {
      return onTransfer(id, (t) => {
        if (t.direction !== "Received" || t.state.kind !== "Offered") {
          throw new EngineError("UnknownTransfer", "nothing to accept");
        }
        const open = lineOpen(t.peerId);
        return { ...t, state: { kind: open ? "Active" : "Waiting" }, pending: !open };
      });
    },
    declineTransfer(id) {
      return onTransfer(id, (t) => {
        if (t.direction !== "Received" || t.state.kind !== "Offered") {
          throw new EngineError("UnknownTransfer", "nothing to decline");
        }
        return { ...t, state: { kind: "Declined" }, pending: !lineOpen(t.peerId) };
      });
    },
    cancelTransfer(id) {
      return onTransfer(id, (t) => {
        if (transferOver(t)) throw new EngineError("UnknownTransfer", "it is already over");
        return {
          ...t,
          state: { kind: "Cancelled", byPeer: false, reason: "User" },
          bytesDone: t.direction === "Received" ? 0 : t.bytesDone,
          pending: !lineOpen(t.peerId),
        };
      });
    },
    async saveTransfer(id) {
      const t = findTransfer(id);
      const outcome = await saveFile(
        t.name,
        () =>
          Promise.resolve(
            t.available ? new Blob([SAMPLE_FILE_TEXT], { type: t.mime }) : null,
          ),
      );
      if (outcome === "missing") {
        throw new EngineError("UnknownTransfer", "the file is no longer on this device");
      }
    },
    removeTransfer(id) {
      return onTransfer(id, (t) => {
        if (!transferOver(t)) {
          throw new EngineError("UnknownTransfer", "only a finished transfer can be removed");
        }
        return null;
      });
    },

    createPairingCode() {
      const code: PairingCode = {
        code: FAKE_CODE,
        text: FAKE_CODE,
        expiresAtMs: Date.now() + 28 * MINUTE,
      };
      pairing.value = code;
      return Promise.resolve(code);
    },

    cancelPairing() {
      pairing.value = null;
      return Promise.resolve();
    },

    pair(code, via) {
      const clean = code.replace(/[^0-9a-f]/gi, "").toLowerCase();
      if (clean.length < 64) {
        return Promise.reject(new EngineError("InvalidCode", "not a pairing code"));
      }
      const contact: Contact = {
        peerId: clean.slice(0, 64),
        name: "",
        identityKey: null,
        addedMs: Date.now(),
        verified: via === "scan" ? "in-person" : "no",
        verifiedMs: via === "scan" ? Date.now() : null,
      };
      batch(() => {
        paths.value = new Map(paths.value).set(contact.peerId, "Offline");
        person((list) => [...list.filter((c) => c.peerId !== contact.peerId), contact]);
      });
      return Promise.resolve(contact);
    },

    // The fake adds a contact at once; the lab puts a verification code on screen (`setSas`).
    confirmSas(peer) {
      if (sas.value?.peerId === peer) sas.value = { ...sas.value, confirmed: true };
      return Promise.resolve();
    },

    rejectSas(peer) {
      if (sas.value?.peerId === peer) sas.value = null;
      return Promise.resolve();
    },

    stopPairing(peer) {
      if (sas.value?.peerId === peer) sas.value = null;
      return Promise.resolve();
    },

    rename(peer, name) {
      person((list) => list.map((c) => (c.peerId === peer ? { ...c, name: name.trim() } : c)));
      return Promise.resolve();
    },

    setCompared(peer, compared) {
      person((list) =>
        list.map((c) =>
          c.peerId === peer && c.verified !== "in-person"
            ? {
              ...c,
              verified: compared ? "compared" : "no",
              verifiedMs: compared ? Date.now() : null,
            }
            : c
        )
      );
      return Promise.resolve();
    },

    safetyNumber: () => FAKE_SAFETY_NUMBER.padEnd(60, "7"),

    removeContact(peer) {
      batch(() => {
        const next = new Map(messages.value);
        next.delete(peer);
        messages.value = next;
        const files = new Map(transfers.value);
        files.delete(peer);
        transfers.value = files;
        person((list) => list.filter((c) => c.peerId !== peer));
      });
      return Promise.resolve();
    },

    startCall(peer, video) {
      if (lineOpen(peer)) {
        call.value = {
          callId: "c0".repeat(16),
          peerId: peer,
          video,
          incoming: false,
          state: { kind: "Outgoing" },
          muted: false,
          cameraOff: false,
          cameraUnavailable: null,
        };
      }
      return Promise.resolve();
    },
    acceptCall() {
      if (call.value) call.value = { ...call.value, state: { kind: "Active" } };
      return Promise.resolve();
    },
    declineCall() {
      call.value = null;
      return Promise.resolve();
    },
    hangup() {
      call.value = null;
      return Promise.resolve();
    },
    setMuted(muted) {
      if (call.value) call.value = { ...call.value, muted };
    },
    setCameraOff(off) {
      if (call.value) call.value = { ...call.value, cameraOff: off };
    },
    replaceCamera(stream) {
      for (const track of stream.getTracks()) track.stop();
      return Promise.resolve();
    },
    dismissCall() {
      call.value = null;
    },

    setTurn(settings) {
      turn.value = settings
        ? { uri: settings.uri, username: settings.username, relayOnly: settings.relayOnly }
        : null;
      return Promise.resolve();
    },
    dismissNotice() {
      notice.value = null;
    },
    createGroup(name, memberPeerIds) {
      const trimmed = name.trim();
      if (!trimmed) return Promise.reject(new EngineError("Group", "group name cannot be empty"));
      const now = Date.now();
      const id = (++nextId).toString(16).padStart(64, "0");
      const ownPeer = "ee".repeat(32);
      const uniquePeers = [ownPeer, ...new Set(memberPeerIds.filter((p) => p !== ownPeer))];
      const group: GroupView = {
        groupId: id,
        name: trimmed,
        epoch: uniquePeers.length > 1 ? 1 : 0,
        members: uniquePeers.map((peerId, leafIndex) => ({
          leafIndex,
          peerId,
          deviceId: peerId,
          deviceKey: peerId,
        })),
        forkDetected: false,
        createdMs: now,
        updatedMs: now,
      };
      groups.value = [...groups.value, group];
      return Promise.resolve(group);
    },
    addGroupMember(groupId, peerId) {
      const found = groups.value.find((g) => g.groupId === groupId);
      if (!found) return Promise.reject(new EngineError("UnknownGroup", "unknown group"));
      if (found.forkDetected) {
        return Promise.reject(new EngineError("Group", "group halted due to fork"));
      }
      if (found.members.some((m) => m.peerId === peerId)) return Promise.resolve(found);
      const next: GroupView = {
        ...found,
        epoch: found.epoch + 1,
        updatedMs: Date.now(),
        members: [
          ...found.members,
          { leafIndex: found.members.length, peerId, deviceId: peerId, deviceKey: peerId },
        ],
      };
      groups.value = groups.value.map((g) => (g.groupId === groupId ? next : g));
      return Promise.resolve(next);
    },
    removeGroupMember(groupId, peerId) {
      const found = groups.value.find((g) => g.groupId === groupId);
      if (!found) return Promise.reject(new EngineError("UnknownGroup", "unknown group"));
      if (found.forkDetected) {
        return Promise.reject(new EngineError("Group", "group halted due to fork"));
      }
      const next: GroupView = {
        ...found,
        epoch: found.epoch + 1,
        updatedMs: Date.now(),
        members: found.members.filter((m) => m.peerId !== peerId),
      };
      groups.value = groups.value.map((g) => (g.groupId === groupId ? next : g));
      return Promise.resolve(next);
    },
    leaveGroup(groupId) {
      groups.value = groups.value.filter((g) => g.groupId !== groupId);
      const next = new Map(groupMessages.value);
      next.delete(groupId);
      groupMessages.value = next;
      return Promise.resolve();
    },
    sendGroupMessage(groupId, text) {
      const found = groups.value.find((g) => g.groupId === groupId);
      if (!found) return Promise.reject(new EngineError("UnknownGroup", "unknown group"));
      if (found.forkDetected) {
        return Promise.reject(new EngineError("Group", "group halted due to fork"));
      }
      const msg: GroupMessage = {
        id: ++nextId,
        groupId,
        epoch: found.epoch,
        senderPeerId: "ee".repeat(32),
        senderDeviceId: "ee".repeat(32),
        direction: "Sent",
        text,
        timestampMs: Date.now(),
        state: "Sent",
      };
      const next = new Map(groupMessages.value);
      next.set(groupId, [...(next.get(groupId) ?? []), msg]);
      groupMessages.value = next;
      return Promise.resolve(msg);
    },
    rotateGroupKeys(groupId) {
      const found = groups.value.find((g) => g.groupId === groupId);
      if (!found) return Promise.reject(new EngineError("UnknownGroup", "unknown group"));
      if (found.forkDetected) {
        return Promise.reject(new EngineError("Group", "group halted due to fork"));
      }
      const next: GroupView = {
        ...found,
        epoch: found.epoch + 1,
        updatedMs: Date.now(),
      };
      groups.value = groups.value.map((g) => (g.groupId === groupId ? next : g));
      return Promise.resolve(next);
    },
    wipe() {
      this.clear();
      return Promise.resolve();
    },

    setPath,

    setPhase(next) {
      phase.value = next;
    },

    setCall(next) {
      call.value = next;
    },

    setSelfOnline(online) {
      batch(() => {
        selfOnline.value = online;
        relay.value = online
          ? { kind: "Registered", profile: "signaling-only" }
          : { kind: "Disconnected", reason: "network" };
        if (online) { for (const c of people.value) flush(c.peerId); }
        else call.value = null;
      });
    },

    someoneUsedCode() {
      const contact: Contact = {
        peerId: USED_CODE_PEER,
        name: "",
        identityKey: null,
        addedMs: Date.now(),
        verified: "no",
        verifiedMs: null,
      };
      batch(() => {
        // The code is used up, as a real one is.
        pairing.value = null;
        paths.value = new Map(paths.value).set(contact.peerId, "Offline");
        person((list) => [...list.filter((c) => c.peerId !== contact.peerId), contact]);
      });
      return contact.peerId;
    },

    setSas(next) {
      sas.value = next;
    },

    clear() {
      batch(() => {
        sas.value = null;
        people.value = [];
        paths.value = new Map();
        messages.value = new Map();
        groups.value = [];
        groupMessages.value = new Map();
        reactions.value = new Map();
        ephemeralTimers.value = new Map();
        transfers.value = new Map();
        call.value = null;
        publish();
      });
    },

    reset() {
      batch(() => {
        relay.value = { kind: "Registered", profile: "signaling-only" };
        selfOnline.value = true;
        people.value = options.empty ? [] : seedContacts();
        paths.value = new Map(options.empty ? [] : SEED_CONTACTS.map(([id, , path]) => [id, path]));
        messages.value = options.empty ? new Map() : seedMessages();
        reactions.value = new Map();
        ephemeralTimers.value = new Map();
        transfers.value = options.empty ? new Map() : seedTransfers();
        call.value = null;
        pairing.value = null;
        sas.value = null;
        publish();
      });
    },
  };
}
