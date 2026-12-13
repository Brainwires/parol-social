// CSP-compliant controller for the RCP-013 SFrame WebRTC Encoded Transform worker
// (`public/sframe-worker.js`). Uses standard `RTCRtpScriptTransform` when available and falls back
// to Chromium's `createEncodedStreams()` without any inline scripts or eval.
import { assetUrl } from "../platform/base.ts";

/** Canonical RCP-013 SFrame context IDs matching `crates/rtci-chat-sframe`. */
export const SFRAME_AUDIO_CONTEXT_ID = 0;
export const SFRAME_VIDEO_CONTEXT_ID = 1;
export const SFRAME_SCREEN_CONTEXT_ID = 2;
/** Default SFrame cipher suite (`AES_256_GCM_SHA512_128`). */
export const SFRAME_SUITE_AES256_GCM = 0x0005;

interface WasmManifest {
  glue: string;
  wasm: string;
}

interface EncodedStreamsPair {
  readable: ReadableStream;
  writable: WritableStream;
}

interface LegacyEncodedEndpoint {
  createEncodedStreams?: () => EncodedStreamsPair;
  transform?: unknown;
}

type RtcScriptTransformCtor = new (
  worker: Worker,
  options: { operation: "encrypt" | "decrypt"; contextId: number },
) => unknown;

/**
 * Manages a dedicated module Worker running `WasmSFrameCipher` over WebRTC RTP encoded frames.
 */
export class SFrameTransformSession {
  #worker: Worker;
  #disposed = false;

  private constructor(worker: Worker) {
    this.#worker = worker;
  }

  /**
   * Spawn the SFrame worker, load the content-hashed WASM bundle inside it, and key it with the
   * initial MLS-exported SFrame base key.
   */
  static async create(params: {
    senderLeafIndex: number;
    epoch: number;
    baseKey: Uint8Array;
    suiteId?: number;
  }): Promise<SFrameTransformSession> {
    const manifestResp = await fetch(assetUrl("wasm/manifest.json"));
    if (!manifestResp.ok) {
      throw new Error(`sframe wasm manifest: HTTP ${manifestResp.status}`);
    }
    const manifest = (await manifestResp.json()) as WasmManifest;
    const worker = new Worker(assetUrl("sframe-worker.js"), { type: "module" });

    const ready = new Promise<void>((resolve, reject) => {
      const onMessage = (event: MessageEvent) => {
        const msg = event.data as { type?: string; message?: string } | null;
        if (!msg) return;
        if (msg.type === "ready") {
          worker.removeEventListener("message", onMessage);
          resolve();
        } else if (msg.type === "error") {
          worker.removeEventListener("message", onMessage);
          reject(new Error(msg.message ?? "sframe worker init failed"));
        }
      };
      worker.addEventListener("message", onMessage);
    });

    const keyCopy = new Uint8Array(params.baseKey);
    worker.postMessage(
      {
        type: "init",
        wasmGlueUrl: assetUrl(`wasm/${manifest.glue}`),
        wasmModuleUrl: assetUrl(`wasm/${manifest.wasm}`),
        suiteId: params.suiteId ?? SFRAME_SUITE_AES256_GCM,
        senderLeafIndex: params.senderLeafIndex,
        epoch: params.epoch,
        baseKey: keyCopy,
      },
      [keyCopy.buffer],
    );
    await ready;
    return new SFrameTransformSession(worker);
  }

  /** Attach SFrame encryption to an outbound `RTCRtpSender`. */
  attachSender(sender: RTCRtpSender, contextId: number): boolean {
    return this.#attach(sender as unknown as LegacyEncodedEndpoint, "encrypt", contextId);
  }

  /** Attach SFrame decryption to an inbound `RTCRtpReceiver`. */
  attachReceiver(receiver: RTCRtpReceiver, contextId: number): boolean {
    return this.#attach(receiver as unknown as LegacyEncodedEndpoint, "decrypt", contextId);
  }

  #attach(
    endpoint: LegacyEncodedEndpoint,
    operation: "encrypt" | "decrypt",
    contextId: number,
  ): boolean {
    if (this.#disposed) return false;
    const ctor = (globalThis as unknown as { RTCRtpScriptTransform?: RtcScriptTransformCtor })
      .RTCRtpScriptTransform;
    if (typeof ctor === "function") {
      endpoint.transform = new ctor(this.#worker, { operation, contextId });
      return true;
    }
    if (typeof endpoint.createEncodedStreams === "function") {
      const { readable, writable } = endpoint.createEncodedStreams();
      this.#worker.postMessage(
        { type: "transform", operation, readable, writable, contextId },
        [readable as unknown as Transferable, writable as unknown as Transferable],
      );
      return true;
    }
    return false;
  }

  /** Rotate SFrame keys in place on an MLS epoch advance (retiring prior epochs on removal). */
  advanceEpoch(epoch: number, baseKey: Uint8Array, retirePrior = false): void {
    if (this.#disposed) return;
    const keyCopy = new Uint8Array(baseKey);
    this.#worker.postMessage(
      { type: "advance_epoch", epoch, baseKey: keyCopy, retirePrior },
      [keyCopy.buffer],
    );
  }

  /** Immediately wipe all prior retained SFrame epochs in the worker. */
  retirePriorEpochs(): void {
    if (this.#disposed) return;
    this.#worker.postMessage({ type: "retire_prior_epochs" });
  }

  /** Free the WASM SFrame cipher and terminate the worker. */
  dispose(): void {
    if (this.#disposed) return;
    this.#disposed = true;
    this.#worker.postMessage({ type: "dispose" });
    this.#worker.terminate();
  }
}
