// CSP-compliant WebRTC Encoded Transform worker for RCP-013 RFC 9605 SFrame media encryption.
// Supports both standard RTCRtpScriptTransform (`onrtctransform`) and Chromium's
// `createEncodedStreams()` message-transferred ReadableStream/WritableStream pipeline.
// Runs entirely inside `worker-src 'self'` with zero inline scripts or eval.

const EMPTY_AAD = new Uint8Array(0);
const DEFAULT_SUITE_ID = 0x0005; // AES_256_GCM_SHA512_128

let wasmApi = null;
let cipher = null;
let rejectedFrames = 0;

async function initCipher(msg) {
  if (!wasmApi) {
    const glue = await import(msg.wasmGlueUrl);
    const response = await fetch(msg.wasmModuleUrl);
    if (!response.ok) {
      throw new Error(`sframe worker wasm fetch HTTP ${response.status}`);
    }
    await glue.default({ module_or_path: response });
    wasmApi = glue;
  }
  if (cipher) {
    cipher.free();
    cipher = null;
  }
  const suiteId = typeof msg.suiteId === "number" ? msg.suiteId : DEFAULT_SUITE_ID;
  const keyBytes = msg.baseKey instanceof Uint8Array ? msg.baseKey : new Uint8Array(msg.baseKey);
  cipher = wasmApi.WasmSFrameCipher.new_with_base_key(
    suiteId,
    msg.senderLeafIndex >>> 0,
    BigInt(msg.epoch),
    keyBytes,
  );
  keyBytes.fill(0);
  rejectedFrames = 0;
  self.postMessage({ type: "ready", epoch: Number(msg.epoch) });
}

function advanceEpoch(msg) {
  if (!cipher) return;
  const keyBytes = msg.baseKey instanceof Uint8Array ? msg.baseKey : new Uint8Array(msg.baseKey);
  cipher.advance_epoch(BigInt(msg.epoch), keyBytes);
  keyBytes.fill(0);
  if (msg.retirePrior) {
    cipher.retire_prior_epochs();
  }
  self.postMessage({ type: "epoch_advanced", epoch: Number(msg.epoch) });
}

function pipeTransform(operation, readable, writable, contextId) {
  const ctx = BigInt(contextId ?? 0);
  const transform = new TransformStream({
    transform(encodedFrame, controller) {
      if (!cipher) {
        // Fail closed: never forward unencrypted or unverified media when no SFrame key is active.
        rejectedFrames += 1;
        return;
      }
      const input = new Uint8Array(encodedFrame.data);
      if (operation === "encrypt") {
        try {
          const out = cipher.encrypt_frame(ctx, EMPTY_AAD, input);
          encodedFrame.data = out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
          controller.enqueue(encodedFrame);
        } catch {
          rejectedFrames += 1;
        }
      } else {
        try {
          const out = cipher.decrypt_frame(EMPTY_AAD, input);
          encodedFrame.data = out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
          controller.enqueue(encodedFrame);
        } catch {
          // Silently drop tampered, replayed, or wrong-epoch SFrame frames (RCP-013).
          rejectedFrames += 1;
        }
      }
    },
  });
  readable.pipeThrough(transform).pipeTo(writable).catch(() => {
    // Stream closed when transceiver stops.
  });
}

// Standard WebRTC Encoded Transform API (Firefox, Safari, modern Chromium).
self.onrtctransform = (event) => {
  const transformer = event.transformer;
  const opts = transformer.options || {};
  pipeTransform(
    opts.operation === "encrypt" ? "encrypt" : "decrypt",
    transformer.readable,
    transformer.writable,
    opts.contextId ?? 0,
  );
};

// Control messages & legacy `createEncodedStreams()` stream handoff.
self.onmessage = async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  try {
    switch (msg.type) {
      case "init":
        await initCipher(msg);
        break;
      case "advance_epoch":
        advanceEpoch(msg);
        break;
      case "retire_prior_epochs":
        if (cipher) cipher.retire_prior_epochs();
        break;
      case "transform":
        pipeTransform(
          msg.operation === "encrypt" ? "encrypt" : "decrypt",
          msg.readable,
          msg.writable,
          msg.contextId ?? 0,
        );
        break;
      case "stats":
        self.postMessage({ type: "stats", rejectedFrames });
        break;
      case "dispose":
        if (cipher) {
          cipher.free();
          cipher = null;
        }
        break;
    }
  } catch (err) {
    self.postMessage({
      type: "error",
      message: err instanceof Error ? err.message : String(err),
    });
  }
};
