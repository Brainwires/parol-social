// The engine's public vocabulary. The names and meanings mirror the native core
// (crates/rtci-chat-app/src/lib.rs and call.rs) so one UI vocabulary serves web and desktop.

/** The direct path to a contact (`PathState` in the native core). */
export type PathState =
  /** No presence information yet. */
  | "Unknown"
  /** The relay says the contact is offline (or does not watch us back yet). */
  | "Offline"
  /** Setting up the WebRTC connection. */
  | "Connecting"
  /** The data channel is open and its channel binding verified (RCP-001 §10.5.1). */
  | "Direct"
  /** The contact is online but no path could be built (either side can add a TURN server). */
  | "NoDirectPath"
  /** The last direct connection failed its end-to-end check. Retried with backoff. */
  | "BindingFailed";

/** Where a message is (`DeliveryState` in the native core). */
export type DeliveryState =
  /** Waiting on this device for the contact's verified data channel. */
  | "Queued"
  /** Handed to the contact's data channel. */
  | "Sent"
  /** A message we received. */
  | "Received"
  /** Dropped from the queue (limits, age, or it could not be encrypted) before it was sent. */
  | "Dropped";

export type Direction = "Sent" | "Received";

/** The home relay connection (`RelayState` in the native core). */
export type RelayState =
  | { kind: "Connecting" }
  /** Registered; `profile` is `signaling-only` or `relay`. */
  | { kind: "Registered"; profile: string }
  | { kind: "Disconnected"; reason: string };

/**
 * How far the user checked that a contact is who they think:
 * - `in-person`: we scanned their code with the camera;
 * - `compared`: the user compared safety numbers out of band;
 * - `no`: neither (a pasted code, or they scanned ours).
 */
export type Verification = "in-person" | "compared" | "no";

export interface Contact {
  /** SHA-256 of the contact's Ed25519 identity key, 64 lower-case hex characters. */
  readonly peerId: string;
  /** Local only; never sent anywhere. */
  readonly name: string;
  /** The contact's Ed25519 identity key (hex) at pairing time; the trust anchor. */
  readonly identityKey: string | null;
  readonly addedMs: number;
  readonly verified: Verification;
  readonly verifiedMs: number | null;
  /**
   * Both people confirmed the verification code (the SAS of RCP-003 §5.5) when they paired.
   * Kept across later pairings with the same identity.
   */
  readonly sasVerified?: boolean;
  /**
   * A pairing with this contact is under way: `new` when the pairing added the contact (it
   * goes again if the pairing does not complete), `again` when it was a contact before.
   * Until it completes nothing but the pairing itself is sent to it.
   */
  readonly pairing?: PairingMark;
  /**
   * Web-only: restored from a backup, which holds no session (format 2; RCP-015-MUST-023,
   * RCP-014-MUST-084), and not paired again since. Nothing can be sent to the contact until
   * the two add each other again (`EngineError("NeedsPairing")`); the mark goes when that
   * pairing completes.
   */
  readonly restoredMs?: number;
}

/** See `Contact.pairing` (`PairingMark` in the native core). */
export type PairingMark = "new" | "again";

/** Whether the person checked this contact one way or another. */
export function isVerified(contact: Contact): boolean {
  return contact.verified !== "no" || contact.sasVerified === true;
}

export interface ChatMessage {
  readonly id: number;
  readonly peerId: string;
  readonly direction: Direction;
  readonly text: string;
  readonly timestampMs: number;
  readonly state: DeliveryState;
  /** Set when the text of a still-queued message was changed. */
  readonly editedMs?: number;
  /** 16-byte wire message id (32 lower-case hex characters) for replies and reactions. */
  readonly wireId?: string;
  /** Unix epoch milliseconds when this disappearing message expires, if ephemeral. */
  readonly expiresAtMs?: number;
  /** Wire message id (32 lower-case hex characters) of the message being replied to. */
  readonly replyToId?: string;
}

/** An emoji reaction attached to a message (`Reaction` in the native core). */
export interface Reaction {
  readonly messageId: string;
  readonly senderPeerId: string;
  readonly emoji: string;
  readonly timestampMs: number;
}

/** One verified device leaf in an MLS group's ratchet tree (RCP-012 §4.1). */
export interface GroupMemberView {
  readonly leafIndex: number;
  readonly peerId: string;
  readonly deviceId: string;
  readonly deviceKey: string;
}

/** Summary view of an active RFC 9420 MLS group (RCP-012). */
export interface GroupView {
  readonly groupId: string;
  readonly name: string;
  readonly epoch: number;
  readonly members: readonly GroupMemberView[];
  readonly forkDetected: boolean;
  readonly createdMs: number;
  readonly updatedMs: number;
}

/** One encrypted chat message inside an MLS group (RCP-012). */
export interface GroupMessage {
  readonly id: number;
  readonly groupId: string;
  readonly epoch: number;
  readonly senderPeerId: string;
  readonly senderDeviceId: string;
  readonly direction: Direction;
  readonly text: string;
  readonly timestampMs: number;
  readonly state: DeliveryState;
  readonly wireId?: string;
  readonly expiresAtMs?: number;
  readonly replyToId?: string;
}

/**
 * How a `Direct` path runs (`PathRoute` in the native core), from the connection's selected
 * candidate pair: between the two devices, through this user's TURN server (a relay candidate
 * on our side), or through the contact's.
 */
export type PathRoute = "Direct" | "OwnTurn" | "PeerTurn";

/** A contact with its live state (`ContactView`). */
export interface ContactView {
  readonly contact: Contact;
  readonly path: PathState;
  /** How the path runs while it is `Direct`; absent until the connection reported it. */
  readonly route?: PathRoute;
  /** Messages for this contact still waiting on this device. */
  readonly queued: number;
  readonly unread: number;
  readonly lastActivityMs: number;
  /** Active disappearing-messages duration in seconds, if enabled for this conversation. */
  readonly ephemeralSecs?: number;
}

/** The pairing code this device is showing, while it can still be used. */
export interface PairingCode {
  /** What the QR code encodes: base45 of the RCP-003 payload (it has blanks in it). */
  readonly code: string;
  /** The same code for copying as text: no blanks. `pairWithCode` takes both forms. */
  readonly text: string;
  /** When a scanner stops accepting it (the code's own lifetime, 1800 s from its timestamp). */
  readonly expiresAtMs: number;
}

/**
 * The verification code of a pairing under way (the Short Authentication String of RCP-003
 * §5.5). Both devices show the same one unless someone sits between them; the two people
 * compare it by voice or in person and each says whether it matches.
 */
export interface SasCheck {
  readonly peerId: string;
  /** Six decimal digits. */
  readonly digits: string;
  /** The same value as five emoji. */
  readonly emoji: string;
  /** This device's user said it matches; the contact's answer is awaited. */
  readonly confirmed: boolean;
}

/**
 * Why a pairing ended without a contact:
 * - `SasRejected`: this device's user said the verification codes differ;
 * - `SasMismatch`: the contact's confirmation did not fit the code shown here;
 * - `Timeout`: the contact did not answer, or a code was not compared, in time;
 * - `ConnectionLost`: the connection was lost while pairing;
 * - `Cancelled`: this device's user stopped it (`stopPairing`, or the contact was removed);
 * - `Failed`: anything else (a proof that did not verify, a malformed message).
 */
export type PairingFailure =
  | "Cancelled"
  | "SasRejected"
  | "SasMismatch"
  | "Timeout"
  | "ConnectionLost"
  /** The contact's app offers no post-quantum key and this app requires one (RCP-002 §11.7). */
  | "NoPostQuantumKey"
  | "Failed";

/**
 * Why this device's microphone or camera could not be used for a call, sorted from the
 * browser's capture error:
 * - `Permission`: the browser or the person did not allow it (`NotAllowedError`);
 * - `Insecure`: the page is not a secure (https) page, or the site may not ask (`SecurityError`);
 * - `NoMicrophone` / `NoCamera`: there is none (`NotFoundError`);
 * - `MicrophoneBusy` / `CameraBusy`: it could not be started: another app holds it, or the
 *   system blocks the browser from it (`NotReadableError`, `AbortError`);
 * - `Other`: anything else (`OverconstrainedError` after its retry, say).
 */
export type CaptureFailure =
  | "Permission"
  | "Insecure"
  | "NoMicrophone"
  | "NoCamera"
  | "MicrophoneBusy"
  | "CameraBusy"
  | "Other";

/**
 * Why a call ended (`CallEnd`). Web-only: `capture` is set on a call that failed because the
 * microphone (or, on a call without a fallback, the camera) could not be used.
 */
export type CallEnd =
  | { kind: "HungUp" }
  | { kind: "RemoteHungUp" }
  | { kind: "Declined" }
  | { kind: "Rejected" }
  | { kind: "NoAnswer" }
  | { kind: "Failed"; reason: string; capture?: CaptureFailure };

/** Where a call is (`CallState`). */
export type CallState =
  | { kind: "Outgoing" }
  | { kind: "Incoming" }
  | { kind: "Connecting" }
  | { kind: "Active" }
  | { kind: "Ended"; end: CallEnd };

/** A call as the UI shows it (`CallInfo`). */
export interface CallInfo {
  /** 32 hex digits. */
  readonly callId: string;
  readonly peerId: string;
  /** Video was offered. */
  readonly video: boolean;
  readonly incoming: boolean;
  readonly state: CallState;
  /** Our microphone is muted. */
  readonly muted: boolean;
  /** Our camera is switched off (the track stays; no renegotiation). */
  readonly cameraOff: boolean;
  /**
   * Web-only: video was asked for but this device's camera could not be used (`NoCamera`,
   * `CameraBusy` or `Other`), so this side sends sound only; null otherwise.
   */
  readonly cameraUnavailable: CaptureFailure | null;
}

/** Why a transfer was cancelled (RCP-010 §4.4; `CancelReason` in the native core). */
export type CancelReason =
  /** The user cancelled. */
  | "User"
  /** The sender can no longer read the file. */
  | "Unavailable"
  /** A record or the final hash did not verify. */
  | "Integrity"
  /** The receiver could not store the file. */
  | "Storage"
  /** A limit of the side that cancelled. */
  | "Limit"
  | "Other";

/** Where a file transfer is (`TransferState`). */
export type TransferState =
  /** Offered; the receiver has not answered. */
  | { kind: "Offered" }
  /** Accepted, and waiting for a direct connection or for its turn. */
  | { kind: "Waiting" }
  /** Records are flowing. */
  | { kind: "Active" }
  /** The whole file arrived and verified. */
  | { kind: "Complete" }
  | { kind: "Declined" }
  | { kind: "Cancelled"; byPeer: boolean; reason: CancelReason };

/** A file transfer as the UI shows it (`TransferInfo`). */
export interface TransferInfo {
  /** 32 hex digits. */
  readonly id: string;
  readonly peerId: string;
  /** `Sent`: this device offers the file. `Received`: it was offered to us. */
  readonly direction: Direction;
  /** Safe to show and to use as a file name: never a path. */
  readonly name: string;
  readonly size: number;
  /** The sender's claim; may be empty. */
  readonly mime: string;
  readonly state: TransferState;
  readonly bytesDone: number;
  /** Our latest message about it (offer, answer, cancel) still waits on this device. */
  readonly pending: boolean;
  readonly createdMs: number;
  /** Web-only: a received, complete file is on this device and can be saved (`transferFile`). */
  readonly available: boolean;
}

export function transferOver(t: TransferInfo): boolean {
  return t.state.kind === "Complete" || t.state.kind === "Declined" ||
    t.state.kind === "Cancelled";
}

/** A consistent picture of the engine's state (`Snapshot`). Immutable. */
export interface Snapshot {
  readonly peerId: string;
  readonly publicKey: string;
  readonly relay: RelayState;
  readonly contacts: readonly ContactView[];
  readonly pairingOpen: boolean;
  /** The code being shown, if one is still valid. */
  readonly pairing: PairingCode | null;
  /** The verification code to compare, while a pairing waits for it (the oldest, if several). */
  readonly sas: SasCheck | null;
  /** The user configured their own TURN server (its credential is never in a snapshot). */
  readonly turnConfigured: boolean;
  /** Connections use that TURN server only. */
  readonly relayOnly: boolean;
  /** The current call, if any. */
  readonly call: CallInfo | null;
  /**
   * The `pq_policy` of RCP-002 §11.7 in force: `required` (the default) pairs with no
   * contact whose app offers no post-quantum key; `allowed` makes a classical session with
   * it. Stored on this device (`Engine.setPqPolicy`).
   */
  readonly pqPolicy: PqPolicy;
}

/** See `Snapshot.pqPolicy`. */
export type PqPolicy = "required" | "allowed";

/** What the engine reports to the UI (`AppEvent`, plus the web-only kinds marked below). */
export type AppEvent =
  | { kind: "Relay"; state: RelayState }
  | { kind: "ContactAdded"; contact: Contact }
  | { kind: "ContactUpdated"; contact: Contact }
  | { kind: "Path"; peerId: string; state: PathState; route?: PathRoute }
  | { kind: "Message"; message: ChatMessage }
  | { kind: "MessageState"; peerId: string; id: number; state: DeliveryState; wireId?: string }
  /** Web-only: a queued message's text was changed (`editQueued`). */
  | { kind: "MessageEdited"; message: ChatMessage }
  /** Web-only: a queued message was taken back (`takeBack`). */
  | { kind: "MessageRemoved"; peerId: string; id: number }
  /** An emoji reaction was added to or removed from a message. */
  | {
    kind: "ReactionUpdated";
    peerId: string;
    messageId: string;
    senderPeerId: string;
    emoji: string;
    removed: boolean;
  }
  /** The disappearing-messages timer changed for a conversation. */
  | { kind: "EphemeralTimerChanged"; peerId: string; expiresInSecs: number | null }
  /** One or more disappearing messages expired and were purged locally. */
  | { kind: "MessagesExpired"; peerId: string; ids: readonly number[] }
  /** Web-only: the pairing window opened or closed. */
  | { kind: "Pairing"; pairing: PairingCode | null }
  /** A pairing shows its verification code, or the user confirmed it (`SasVerification`). */
  | { kind: "Sas"; sas: SasCheck }
  /** The pairing with a contact completed; `sasVerified`: both confirmed the code. */
  | { kind: "PairingComplete"; peerId: string; sasVerified: boolean }
  /** A pairing was aborted. A contact it had added is gone (`ContactRemoved` came first). */
  | { kind: "PairingFailed"; peerId: string; reason: PairingFailure }
  /** Web-only: unread count or last activity of a contact changed. */
  | {
    kind: "ContactActivity";
    peerId: string;
    unread: number;
    lastActivityMs: number;
  }
  /** Web-only: a contact and everything kept about it was removed (`removeContact`). */
  | { kind: "ContactRemoved"; peerId: string }
  /**
   * Something the user should know. `code` says which, so a UI can use its own words;
   * `text` is the English sentence. `peerId` is set when it is about one contact.
   */
  | { kind: "Notice"; code: NoticeCode; text: string; peerId?: string }
  | { kind: "Call"; call: CallInfo }
  /** A file transfer appeared, changed state or moved on. */
  | { kind: "Transfer"; transfer: TransferInfo }
  /** Web-only: a finished transfer was removed from the conversation (`removeTransfer`). */
  | { kind: "TransferRemoved"; peerId: string; id: string }
  /** Web-only: the local or remote stream of a call changed (see `Engine.callMedia`). */
  | { kind: "CallMedia"; callId: string }
  /** An MLS group was created locally or joined via Welcome (RCP-012). */
  | { kind: "GroupCreated"; group: GroupView }
  /** An MLS group advanced epoch, changed membership, or updated metadata. */
  | { kind: "GroupUpdated"; group: GroupView }
  /** This device left or was removed from an MLS group. */
  | { kind: "GroupRemoved"; groupId: string }
  /** An encrypted MLS group message was sent or received. */
  | { kind: "GroupMessage"; message: GroupMessage }
  /** A conflicting Commit was detected for an already-committed epoch (RCP-012-MUST-015). */
  | { kind: "GroupForkDetected"; groupId: string; epoch: number };

/**
 * What a `Notice` is about:
 * - `Storage`: a write to this device's storage failed;
 * - `BindingFailed`: a direct connection failed its end-to-end check and was closed;
 * - `TurnUnusable`: relay-only is on and the user's TURN server gave no path;
 * - `Transfer`: a file transfer was stopped because what arrived did not verify.
 */
export type NoticeCode = "Storage" | "BindingFailed" | "TurnUnusable" | "Transfer";

/** The user's own TURN server. The only TURN server the engine ever uses. */
export interface TurnSettings {
  /** `turn:host[:port]`, optionally `?transport=udp` or `?transport=tcp`. */
  uri: string;
  username: string;
  password: string;
  /** Use the TURN server for every connection and nothing else. */
  relayOnly: boolean;
}

export type EngineErrorCode =
  | "Storage"
  | "InvalidCode"
  | "CodeExpired"
  | "OwnCode"
  | "NoSession"
  /** The contact came back from a backup, which holds no session: add each other again. */
  | "NeedsPairing"
  | "UnknownContact"
  | "NoPairing"
  | "Crypto"
  | "Config"
  | "NotConnected"
  | "Busy"
  | "UnknownCall"
  | "UnknownTransfer"
  | "Transfer"
  | "UnknownMessage"
  | "UnknownGroup"
  | "Group"
  | "NotQueued"
  | "TooLong"
  | "Media"
  | "Stopped";

/**
 * Every error the engine throws. Messages never contain key material, session state,
 * plaintext or a TURN credential; peer ids appear only in their 8-character short form.
 */
export class EngineError extends Error {
  readonly code: EngineErrorCode;
  constructor(code: EngineErrorCode, message: string) {
    super(message);
    this.name = "EngineError";
    this.code = code;
  }
}

/** Short display form of a peer id. */
export function shortId(peerId: string): string {
  return peerId.slice(0, 8);
}

export function isOver(call: CallInfo): boolean {
  return call.state.kind === "Ended";
}
