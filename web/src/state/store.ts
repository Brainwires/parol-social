// The store the screens read and act on. Screens only know this interface. The real one
// (./engine-store.ts) is an adapter over the engine; the state lab runs on a made-up one
// (./fake.ts). Everything readable is a signal; everything else is an intent. Intents that
// touch the engine are asynchronous and reject with an `EngineError` (its `code` says why).
import type { ReadonlySignal } from "denext/signals";
import type { FileSource } from "../engine/platform.ts";
import type {
  CallInfo,
  ChatMessage,
  Contact,
  ContactView,
  GroupMessage,
  GroupView,
  NoticeCode,
  PairingCode,
  PairingFailure,
  PathState,
  Reaction,
  RelayState,
  SasCheck,
  TransferInfo,
} from "./model.ts";
import { shownName } from "./names.ts";

/** Where the app is in its own life. Everything but `ready` is a full screen. */
export type Phase =
  /** Loading the encryption core and opening this device's storage. */
  | { kind: "loading" }
  /**
   * What is on this device is locked with a passphrase. `retryAtMs` is when the next try is
   * allowed after too many wrong ones (0: now).
   */
  | { kind: "locked"; retryAtMs: number }
  /** Nothing on this device yet: the first-run screen. */
  | { kind: "first-run" }
  /** Another tab runs RTCI Chat (`moved`: this tab ran it until the other took over). */
  | { kind: "other-tab"; moved: boolean }
  /** It could not start: the core did not load, or storage is unavailable. */
  | { kind: "failed"; reason: "core" | "storage" }
  | { kind: "ready" };

/** Something the app has to say on its own; shown as a panel until dismissed. */
export interface Notice {
  /** `Pairing`: adding a contact did not work out (`pairing` says why). */
  code: NoticeCode | "Pairing";
  /** The contact it is about, when there is one. */
  peerId?: string;
  pairing?: PairingFailure;
}

/** The streams of the current call, for the media elements. */
export interface CallMediaStreams {
  local: MediaStream | null;
  remote: MediaStream | null;
}

/** The person's own relay server, as the settings show it: never the password. */
export interface TurnView {
  uri: string;
  username: string;
  relayOnly: boolean;
}

export interface TurnInput {
  uri: string;
  username: string;
  /** Empty keeps the saved password. */
  password: string;
  relayOnly: boolean;
}

/** A backup file, ready to be saved. */
export interface BackupFile {
  bytes: Uint8Array;
  /** When it was made. */
  madeMs: number;
}

export interface AppStore {
  readonly phase: ReadonlySignal<Phase>;
  /** The home relay connection. */
  readonly relay: ReadonlySignal<RelayState>;
  /** False when this device has no network or no relay: "You are offline". */
  readonly selfOnline: ReadonlySignal<boolean>;
  /** People, in the order they were added, each with its live state. */
  readonly contacts: ReadonlySignal<readonly ContactView[]>;
  /** Active RFC 9420 MLS groups (RCP-012). */
  readonly groups: ReadonlySignal<readonly GroupView[]>;
  /** Messages by MLS group id, oldest first. */
  readonly groupMessages: ReadonlySignal<ReadonlyMap<string, readonly GroupMessage[]>>;
  /** Messages by contact, oldest first. */
  readonly messages: ReadonlySignal<ReadonlyMap<string, readonly ChatMessage[]>>;
  /** Emoji reactions by contact. */
  readonly reactions: ReadonlySignal<ReadonlyMap<string, readonly Reaction[]>>;
  /** File transfers by contact, oldest first (by `createdMs`), finished ones included. */
  readonly transfers: ReadonlySignal<ReadonlyMap<string, readonly TransferInfo[]>>;
  /**
   * Received files survive a reload of this page (kept in the browser's file storage). False
   * where they are kept only in memory, until the page is closed or reloaded.
   */
  readonly filesPersist: ReadonlySignal<boolean>;
  /** The current call; an ended one stays for a moment so the screen can say how it ended. */
  readonly call: ReadonlySignal<CallInfo | null>;
  readonly callMedia: ReadonlySignal<CallMediaStreams>;
  /** The code this device is showing, while it can still be used. */
  readonly pairing: ReadonlySignal<PairingCode | null>;
  /**
   * The verification code of a contact that is being added, while it waits to be compared
   * with the one on the contact's device. Null: nothing to compare.
   */
  readonly sas: ReadonlySignal<SasCheck | null>;
  /** The person's own relay server: null when none is set. */
  readonly turn: ReadonlySignal<TurnView | null>;
  readonly notice: ReadonlySignal<Notice | null>;

  /** A passphrase locks what is on this device (asked for at every start). */
  readonly passphraseSet: ReadonlySignal<boolean>;
  /** When this device last made a backup; null: never (or not known yet). */
  readonly lastBackupMs: ReadonlySignal<number | null>;

  /** First run: make this device's identity and start. */
  begin(): Promise<void>;
  /**
   * Locked: open with the passphrase. Rejects with a `VaultError` (`WrongPassphrase`,
   * `TooSoon`); the `locked` phase then says when the next try is allowed.
   */
  unlock(passphrase: string): Promise<void>;
  /** Locked, and the passphrase is forgotten: delete everything on this device. */
  forget(): Promise<void>;
  /** Close RTCI Chat until the passphrase is typed again. */
  lock(): void;
  /** Rejects with a `VaultError` (`Weak`; for a wrong current passphrase as `unlock` does). */
  setPassphrase(next: string): Promise<void>;
  changePassphrase(current: string, next: string): Promise<void>;
  removePassphrase(current: string): Promise<void>;
  /** A backup of this device under `passphrase`. Rejects with a `BackupError`. */
  makeBackup(passphrase: string, options: { history: boolean }): Promise<BackupFile>;
  /**
   * Replace what is on this device by what a backup file holds, then start over from it.
   * Rejects with a `BackupError`, and then nothing on this device has changed.
   */
  restore(file: Uint8Array, passphrase: string): Promise<void>;
  /** Another tab has RTCI Chat: run it in this one instead. */
  takeOver(): void;

  /** Send a text; it goes at once on an open line, otherwise it waits on this device. */
  send(peerId: string, text: string, replyToId?: string): Promise<void>;
  /** Add or remove an emoji reaction on a message (identified by its 32-hex wire id). */
  sendReaction(
    peerId: string,
    targetMessageId: string,
    emoji: string,
    remove: boolean,
  ): Promise<void>;
  /** Set or disable (`null`) the disappearing-messages timer for a conversation. */
  setEphemeralTimer(peerId: string, expiresInSecs: number | null): Promise<void>;
  /** Remove a message that is still on this device. */
  takeBack(messageId: number): Promise<void>;
  /** Change the text of a message that is still on this device. */
  edit(messageId: number, text: string): Promise<void>;
  /** Try to build the direct path now (the conversation was opened, or "Try again"). */
  connect(peerId: string): void;
  markRead(peerId: string): void;

  /**
   * Offer a file to a contact. It is read once for its hash first (a large file takes a
   * moment), then sent only directly between the two devices, whenever a direct path exists.
   */
  offerFile(peerId: string, file: FileSource): Promise<TransferInfo>;
  acceptTransfer(id: string): Promise<void>;
  declineTransfer(id: string): Promise<void>;
  /** Stop a transfer for good, as sender or receiver. */
  cancelTransfer(id: string): Promise<void>;
  /** Hand a received, complete file to the person (a save dialog, or a download). */
  saveTransfer(id: string): Promise<void>;
  /** Take a finished transfer out of the conversation; a received file is deleted. */
  removeTransfer(id: string): Promise<void>;

  /** A fresh code to show; the previous one stops working. */
  createPairingCode(): Promise<PairingCode>;
  /** The code being shown stops working (the person left the screen that shows it). */
  cancelPairing(): Promise<void>;
  /**
   * Add the contact whose code this is. `via` says whether it was scanned or pasted. The
   * contact comes back at once, still being added (`contact.pairing`): the two devices have
   * to reach each other, and the verification code has to be confirmed on both.
   */
  pair(code: string, via: "scan" | "paste"): Promise<Contact>;
  /** The verification code on screen is the one the contact's device shows. */
  confirmSas(peerId: string): Promise<void>;
  /** The codes differ: the contact is not added. */
  rejectSas(peerId: string): Promise<void>;
  /** Stop adding a contact that is still being added. */
  stopPairing(peerId: string): Promise<void>;
  rename(peerId: string, name: string): Promise<void>;
  /** The person compared safety numbers (`true`), or takes that back. */
  setCompared(peerId: string, compared: boolean): Promise<void>;
  /** 60 digits, or null when it cannot be computed. */
  safetyNumber(peerId: string): string | null;
  /** Remove a contact with its history and what was waiting for it. */
  removeContact(peerId: string): Promise<void>;

  startCall(peerId: string, video: boolean): Promise<void>;
  acceptCall(): Promise<void>;
  declineCall(): Promise<void>;
  hangup(): Promise<void>;
  setMuted(muted: boolean): void;
  setCameraOff(off: boolean): void;
  /** Send this capture's video instead; the call takes the stream over. */
  replaceCamera(stream: MediaStream): Promise<void>;
  /** Stop showing how the last call ended. */
  dismissCall(): void;

  setTurn(settings: TurnInput | null): Promise<void>;
  dismissNotice(): void;
  /** Create a new MLS group (RCP-012). */
  createGroup(name: string, memberPeerIds: readonly string[]): Promise<GroupView>;
  /** Add a contact account to an MLS group. */
  addGroupMember(groupId: string, peerId: string): Promise<GroupView>;
  /** Remove a contact account from an MLS group. */
  removeGroupMember(groupId: string, peerId: string): Promise<GroupView>;
  /** Leave an MLS group and clear local group state. */
  leaveGroup(groupId: string): Promise<void>;
  /** Send an encrypted text message to an MLS group. */
  sendGroupMessage(groupId: string, text: string): Promise<GroupMessage>;
  /** Perform a PCS key rotation commit on an MLS group. */
  rotateGroupKeys(groupId: string): Promise<GroupView>;
  /** Delete everything on this device and start over. */
  wipe(): Promise<void>;
}

/** What the state lab can flip on a fake store. The real store has no such controls. */
export interface FakeControls {
  /** Put the app in any phase (the locked screen, first run). */
  setPhase(phase: Phase): void;
  setPath(peerId: string, path: PathState): void;
  setSelfOnline(online: boolean): void;
  /** Put a call on screen in any state (null: no call). */
  setCall(call: CallInfo | null): void;
  /** Someone used this device's code: a contact with no name appears. Returns its id. */
  someoneUsedCode(): string;
  /** Put a verification code to compare on screen (null: none). */
  setSas(sas: SasCheck | null): void;
  /** Remove every contact and message: the empty state. */
  clear(): void;
  reset(): void;
}

export function messagesOf(store: AppStore, peerId: string): readonly ChatMessage[] {
  return store.messages.value.get(peerId) ?? [];
}

export function groupOf(store: AppStore, groupId: string): GroupView | undefined {
  return store.groups.value.find((g) => g.groupId === groupId);
}

export function groupMessagesOf(store: AppStore, groupId: string): readonly GroupMessage[] {
  return store.groupMessages.value.get(groupId) ?? [];
}

export function reactionsOf(store: AppStore, peerId: string): readonly Reaction[] {
  return store.reactions.value.get(peerId) ?? [];
}

export function transfersOf(store: AppStore, peerId: string): readonly TransferInfo[] {
  return store.transfers.value.get(peerId) ?? [];
}

export function contactOf(store: AppStore, peerId: string): ContactView | undefined {
  return store.contacts.value.find((c) => c.contact.peerId === peerId);
}

/** The name to show for a contact id ("New contact" until named; empty when unknown). */
export function nameOf(store: AppStore, peerId: string): string {
  const view = contactOf(store, peerId);
  return view ? shownName(view.contact) : "";
}
