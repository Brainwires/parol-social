// Loads the wasm-bindgen module built from crates/rtci-chat-wasm (scripts/build-wasm.ts puts
// it in public/wasm/). The glue and the module are static files named by content hash;
// wasm/manifest.json names them, so nothing here goes through the bundler.
import { type ReadonlySignal, signal } from "denext/signals";
import { assetUrl } from "./base.ts";

/** Returned by `mls_init_device` (RCP-012). */
export interface MlsDeviceInfo {
  peer_id: string;
  device_id: string;
  device_key_hex: string;
  device_secret_hex: string;
}

/** Returned by `mls_generate_key_packages` (RCP-012). */
export interface MlsKeyPackageEntry {
  kp_id: string;
  key_package_hex: string;
  secret_hex: string;
}

/** One verified leaf in an MLS group's ratchet tree (RCP-012 §4.1). */
export interface MlsMember {
  leaf_index: number;
  peer_id: string;
  device_id: string;
  device_key: string;
}

/** Summary of an MLS group in WASM memory. */
export interface MlsGroupSummary {
  group_id: string;
  epoch: number | bigint;
  members: MlsMember[];
}

/** Result of staging & applying an MLS membership Commit in WASM. */
export interface MlsCommitResult {
  group_id: string;
  commit_hex: string;
  welcome_hex?: string | null;
  epoch_before: number | bigint;
  epoch_after: number | bigint;
  commit_digest_hex: string;
  members: MlsMember[];
}

/** Decrypted MLS application message returned by `mls_decrypt_app`. */
export interface MlsDecryptedMessage {
  epoch: number | bigint;
  sender_leaf_index: number;
  sender_peer_id: string;
  sender_device_id: string;
  plaintext_hex: string;
}

/** RFC 9605 SFrame group media cipher handle exported from `rtci-chat-wasm` (RCP-013). */
export interface WasmSFrameCipherHandle {
  advance_epoch(epoch: bigint, baseKey: Uint8Array): void;
  advance_epoch_from_mls(groupIdHex: string): bigint;
  retire_prior_epochs(): void;
  encrypt_frame(contextId: bigint, metadata: Uint8Array, plaintext: Uint8Array): Uint8Array;
  decrypt_frame(metadata: Uint8Array, ciphertext: Uint8Array): Uint8Array;
  active_epoch(): bigint | undefined;
  sender_leaf_index(): number;
  free(): void;
}

/** Static constructors for `WasmSFrameCipher`. */
export interface WasmSFrameCipherConstructor {
  new_from_mls_group(groupIdHex: string, suiteId?: number): WasmSFrameCipherHandle;
  new_with_base_key(
    suiteId: number,
    senderLeafIndex: number,
    epoch: bigint,
    baseKey: Uint8Array,
  ): WasmSFrameCipherHandle;
}

/** Returned by `sealed_generate_delivery_key` (RCP-016). */
export interface SealedDeliveryKeyInfo {
  delivery_key_id: number;
  x25519_secret_hex: string;
  ml_kem_seed_hex: string;
  public_key_hex: string;
  bundle_cbor_hex: string;
  mailbox_key_hex: string;
  auth_key_hex: string;
  blinded_id_hex: string;
  auth_token_hex: string;
  verifier_hex: string;
}

/** Returned by `sealed_unseal_envelope` (RCP-016). */
export interface UnsealedEnvelopeInfo {
  sender_peer_id: string;
  sender_device_id: string;
  delivery_key_id: number;
  mailbox_target: string;
  inner_envelope_hex: string;
}

/** The exports the app uses so far. The protocol port extends this (see the crate's lib.rs). */
export interface RtciChatWasm {
  version(): string;
  /** A fresh identity's PeerId (hex). Does not touch the module's own identity. */
  generate_identity(): string;
  /** The 60-digit safety number of two PeerIds (hex), the same in either order. */
  safety_number(peerA: string, peerB: string): string;
  /** Initialize the WASM MLS device from account & optional device secret (RCP-012). */
  mls_init_device?(
    accountSecretHex: string,
    deviceSecretHex: string | null | undefined,
    nowSecs: bigint,
  ): MlsDeviceInfo;
  /** Generate single-use RFC 9420 KeyPackages. */
  mls_generate_key_packages?(
    count: number,
    nowSecs: bigint,
    lifetimeSecs: bigint,
  ): MlsKeyPackageEntry[];
  /** Create a new MLS group in WASM memory. */
  mls_create_group?(nowSecs: bigint): MlsGroupSummary;
  /** Add members to an MLS group from hex-encoded KeyPackages. */
  mls_add_members?(
    groupIdHex: string,
    keyPackagesHex: string[],
    nowSecs: bigint,
  ): MlsCommitResult;
  /** Remove all leaves of a peer account from an MLS group. */
  mls_remove_peer?(groupIdHex: string, peerIdHex: string): MlsCommitResult;
  /** Join an MLS group from a hex-encoded Welcome message. */
  mls_join_welcome?(welcomeHex: string, nowSecs: bigint): MlsGroupSummary;
  /** Process an incoming hex-encoded MLS Commit. */
  mls_process_commit?(groupIdHex: string, commitHex: string, nowSecs: bigint): MlsGroupSummary;
  /** Encrypt a bucket-padded MLS application message (returns hex ciphertext). */
  mls_encrypt_app?(groupIdHex: string, plaintext: Uint8Array): string;
  /** Decrypt an incoming hex-encoded MLS application ciphertext. */
  mls_decrypt_app?(
    groupIdHex: string,
    ciphertextHex: string,
    nowSecs: bigint,
  ): MlsDecryptedMessage;
  /** Export serialized CBOR MLS group state (hex) for encrypted persistence. */
  mls_export_state?(groupIdHex: string): string;
  /** Restore a persisted hex-encoded CBOR MLS group state. */
  mls_restore_state?(stateHex: string): MlsGroupSummary;
  /** Export RFC 9605 §5.2 SFrame base key (hex). */
  mls_export_sframe_key?(groupIdHex: string, keyLen: number): string;
  /** RFC 9605 SFrame group media cipher constructor (RCP-013). */
  WasmSFrameCipher?: WasmSFrameCipherConstructor;
  /** Generate a hybrid-PQ DeliveryKeyPair, MailboxKey, DeliveryAuthKey, and signed bundle (RCP-016). */
  sealed_generate_delivery_key?(
    deliveryKeyId: number,
    accountSecretHex: string,
    notAfterMs: bigint,
  ): SealedDeliveryKeyInfo;
  /** Derive a 32-byte blinded mailbox target ID (hex) (RCP-016 §7.1). */
  sealed_derive_blinded_id?(mailboxKeyHex: string, destPeerIdHex: string): string;
  /** Seal an inner RCP-001 envelope inside a hybrid-PQ SealedEnvelope (RCP-016). */
  sealed_seal_envelope?(
    recipientPublicKeyHex: string,
    mailboxTargetHex: string,
    senderAccountSecretHex: string,
    senderDevicePubHex: string,
    innerEnvelope: Uint8Array,
    nowMs: bigint,
    lifetimeMs: bigint,
  ): Uint8Array;
  /** Unseal a raw SealedEnvelope using a recipient DeliveryKeyPair (RCP-016). */
  sealed_unseal_envelope?(
    deliveryKeyId: number,
    x25519SecretHex: string,
    mlKemSeedHex: string,
    expectedMailboxTargetHex: string,
    envelopeBytes: Uint8Array,
    nowMs: bigint,
  ): UnsealedEnvelopeInfo;
}

interface WasmGlue extends RtciChatWasm {
  default(input: { module_or_path: Response | Promise<Response> }): Promise<unknown>;
}

interface WasmManifest {
  glue: string;
  wasm: string;
  /** Size of the module, uncompressed: the total the progress counts toward. */
  wasmBytes: number;
}

export type WasmStatus =
  | { state: "idle" }
  | { state: "loading"; loaded: number; total: number }
  | { state: "ready"; api: RtciChatWasm; version: string }
  | { state: "failed"; reason: string };

const status = signal<WasmStatus>({ state: "idle" });

/** Where loading stands; components read it to show progress. */
export const wasmStatus: ReadonlySignal<WasmStatus> = status;

/** Counts the bytes of a response body as they arrive. */
function withProgress(response: Response, total: number): Response {
  if (!response.body) return response;
  let loaded = 0;
  const counter = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      loaded += chunk.byteLength;
      status.value = { state: "loading", loaded: Math.min(loaded, total), total };
      controller.enqueue(chunk);
    },
  });
  // instantiateStreaming needs the wasm media type; keep the original headers.
  return new Response(response.body.pipeThrough(counter), {
    status: response.status,
    headers: response.headers,
  });
}

let pending: Promise<RtciChatWasm> | null = null;

async function load(): Promise<RtciChatWasm> {
  const manifestResponse = await fetch(assetUrl("wasm/manifest.json"));
  if (!manifestResponse.ok) throw new Error(`wasm manifest: HTTP ${manifestResponse.status}`);
  const manifest = await manifestResponse.json() as WasmManifest;
  status.value = { state: "loading", loaded: 0, total: manifest.wasmBytes };

  // A URL only known at run time: the bundler leaves this import alone.
  const glueUrl = assetUrl(`wasm/${manifest.glue}`);
  const [glue, response] = await Promise.all([
    import(glueUrl) as Promise<WasmGlue>,
    fetch(assetUrl(`wasm/${manifest.wasm}`)),
  ]);
  if (!response.ok) throw new Error(`wasm module: HTTP ${response.status}`);
  await glue.default({ module_or_path: withProgress(response, manifest.wasmBytes) });
  return glue;
}

/** Loads the module once; later calls return the same promise. A failure can be retried. */
export function loadWasm(): Promise<RtciChatWasm> {
  pending ??= load().then(
    (api) => {
      status.value = { state: "ready", api, version: api.version() };
      return api;
    },
    (error: unknown) => {
      pending = null;
      status.value = {
        state: "failed",
        reason: error instanceof Error ? error.message : String(error),
      };
      throw error;
    },
  );
  return pending;
}
