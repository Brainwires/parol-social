// The RTCI Chat web engine: a headless client core with the same shape as the native one
// (crates/rtci-chat-app). Commands in, events and immutable snapshots out; no DOM and no
// framework. See docs/web-port/engine.md.
//
// `test-hooks.ts` is deliberately not re-exported: import it only in test builds.
export { Engine, type EngineConfig } from "./engine.ts";
export * from "./types.ts";
export type * from "./platform.ts";
export { DEFAULT_RECONNECT, type ReconnectConfig } from "./reconnect.ts";
export { DB_NAME, DB_VERSION, IdbStorage, MemoryStorage } from "./storage.ts";
export { clearStoredFiles, MemoryFileStore, OpfsFileStore } from "./files.ts";
export { type FileCrypto, FileSealError, SealedFiles } from "./sealed-files.ts";
export { SealedStorage } from "./sealed-storage.ts";
export {
  KDF_DEFAULT,
  type KdfParams,
  MIN_PASSPHRASE,
  Vault,
  type VaultCrypto,
  VaultError,
  type VaultErrorCode,
} from "./vault.ts";
export {
  BACKUP_EXTENSION,
  type BackupContents,
  BackupError,
  type BackupErrorCode,
  collectBackup,
  decodeBackup,
  encodeBackup,
  restoredRows,
} from "./backup.ts";
export {
  attachLifecycle,
  browserMedia,
  browserPlatform,
  type BrowserPlatformOptions,
  browserVaultCrypto,
  openBrowserVault,
  requestPersistentStorage,
  sameOriginRelayUrl,
  wasmApi,
} from "./browser.ts";
