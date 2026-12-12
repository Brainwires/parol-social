// Why a call's microphone or camera could not be used: the capture error's name, the reason
// the engine gives, the words the call screen shows, and the size-free retry of capture.
import { assertEquals, assertRejects } from "@std/assert";
import { render } from "denext/testing";
import { captureDetail, captureFailure } from "../../src/engine/calls.ts";
import { browserMedia } from "../../src/engine/browser.ts";
import type { CaptureFailure } from "../../src/engine/types.ts";
import en from "../../src/i18n/locales/en.json" with { type: "json" };
import { setLocale } from "../../src/i18n/index.ts";
import { callMedia } from "../../src/platform/devices.ts";
import { CallLayer, endedText } from "../../src/screens/Call.tsx";
import { StoreProvider } from "../../src/state/context.ts";
import { createFakeStore } from "../../src/state/fake.ts";
import type { CallInfo } from "../../src/state/model.ts";

function domError(name: string, message = `fake ${name}`): Error {
  const error = new Error(message);
  error.name = name;
  return error;
}

Deno.test("capture: each error name says why, for sound only and with video", () => {
  const cases: Array<[string, CaptureFailure, CaptureFailure]> = [
    // name, sound only, with video
    ["NotAllowedError", "Permission", "Permission"],
    ["PermissionDeniedError", "Permission", "Permission"],
    ["SecurityError", "Insecure", "Insecure"],
    ["NotFoundError", "NoMicrophone", "NoCamera"],
    ["DevicesNotFoundError", "NoMicrophone", "NoCamera"],
    ["NotReadableError", "MicrophoneBusy", "CameraBusy"],
    ["TrackStartError", "MicrophoneBusy", "CameraBusy"],
    ["AbortError", "MicrophoneBusy", "CameraBusy"],
    ["OverconstrainedError", "Other", "Other"],
    ["TypeError", "Other", "Other"],
  ];
  for (const [name, audio, video] of cases) {
    assertEquals(captureFailure(domError(name), false), audio, name);
    assertEquals(captureFailure(domError(name), true), video, name);
  }
  assertEquals(captureFailure(undefined, false), "Other");
  assertEquals(captureFailure("no", true), "Other");
});

Deno.test("capture: the log detail is the error's name and a short, one-line message", () => {
  assertEquals(
    captureDetail(domError("NotFoundError", "Requested device\n not found")),
    "NotFoundError: Requested device not found",
  );
  assertEquals(captureDetail(domError("AbortError", "")), "AbortError");
  assertEquals(captureDetail(null), "Error");
  assertEquals(captureDetail(domError("X", "y".repeat(500))).length, "X: ".length + 120);
});

function ended(capture: CaptureFailure | undefined): CallInfo {
  return {
    callId: "c0".repeat(16),
    peerId: "ab".repeat(32),
    video: true,
    incoming: false,
    state: {
      kind: "Ended",
      end: capture
        ? { kind: "Failed", reason: "the microphone or camera could not be used", capture }
        : { kind: "Failed", reason: "media connection failed" },
    },
    muted: false,
    cameraOff: false,
    cameraUnavailable: null,
  };
}

Deno.test("capture: a call that failed for its microphone says which way, in plain words", async () => {
  await setLocale("en");
  const words: Record<CaptureFailure, string> = {
    Permission: en["call.error.media"],
    Insecure: en["call.error.insecure"],
    NoMicrophone: en["call.error.noMicrophone"],
    MicrophoneBusy: en["call.error.microphoneBusy"],
    NoCamera: en["call.error.mediaOther"],
    CameraBusy: en["call.error.mediaOther"],
    Other: en["call.error.mediaOther"],
  };
  for (const [capture, text] of Object.entries(words)) {
    assertEquals(endedText(ended(capture as CaptureFailure), "Mira"), text, capture);
  }
  // The permission words stay as they were; any other failure is "could not connect".
  assertEquals(
    words.Permission,
    "RTCI Chat cannot use the microphone or camera. Allow them for this site in your browser, then call again.",
  );
  assertEquals(
    endedText(ended(undefined), "Mira"),
    en["call.ended.failed"].replace("{name}", "Mira"),
  );
  assertEquals(en["call.error.noMicrophone"].includes("microphone"), true);
});

async function callScreen(info: Partial<CallInfo>) {
  const store = createFakeStore();
  const peer = store.contacts.value[0].contact.peerId;
  store.setCall({
    callId: "c0".repeat(16),
    peerId: peer,
    video: true,
    incoming: false,
    state: { kind: "Active" },
    muted: false,
    cameraOff: false,
    cameraUnavailable: null,
    ...info,
  });
  return await render(
    <StoreProvider value={store}>
      <CallLayer />
    </StoreProvider>,
  );
}

Deno.test("capture: a video call without its camera says so once and offers no camera button", async () => {
  await setLocale("en");
  const notes: Array<[CaptureFailure, string]> = [
    ["NoCamera", en["call.noCamera.none"]],
    ["CameraBusy", en["call.noCamera.busy"]],
    ["Other", en["call.noCamera.other"]],
  ];
  for (const [why, text] of notes) {
    const screen = await callScreen({ cameraUnavailable: why });
    const note = screen.getByTestId("call-no-camera");
    assertEquals(note.textContent, text, why);
    assertEquals(screen.queryByTestId("call-camera"), null);
    assertEquals(screen.queryByTestId("call-mute") !== null, true);
    await screen.unmount();
  }
  const normal = await callScreen({});
  assertEquals(normal.queryByTestId("call-no-camera"), null);
  assertEquals(normal.queryByTestId("call-camera") !== null, true);
  await normal.unmount();
  assertEquals(
    en["call.noCamera.none"],
    "No camera was found, so the call continues with sound only.",
  );
});

/** `navigator.mediaDevices` for one test: each capture is recorded and answered by `answer`. */
async function withDevices(
  answer: (c: MediaStreamConstraints) => Promise<MediaStream>,
  fn: (asked: MediaStreamConstraints[]) => Promise<void>,
): Promise<void> {
  const asked: MediaStreamConstraints[] = [];
  const devices = {
    getUserMedia: (c: MediaStreamConstraints) => {
      asked.push(c);
      return answer(c);
    },
  };
  Object.defineProperty(navigator, "mediaDevices", { value: devices, configurable: true });
  try {
    await fn(asked);
  } finally {
    delete (navigator as unknown as Record<string, unknown>).mediaDevices;
  }
}

const STREAM = {} as MediaStream;

Deno.test("capture: a camera that cannot give the size is asked again without one", async () => {
  // The app's capture (src/platform/devices.ts).
  await withDevices(
    (c) =>
      typeof c.video === "object"
        ? Promise.reject(domError("OverconstrainedError"))
        : Promise.resolve(STREAM),
    async (asked) => {
      assertEquals(await callMedia.getUserMedia({ audio: true, video: true }), STREAM);
      assertEquals(asked.length, 2);
      assertEquals(asked[1], { audio: true, video: true });
    },
  );
  // The engine's own browser capture.
  await withDevices(
    (c) =>
      typeof c.video === "object"
        ? Promise.reject(domError("OverconstrainedError"))
        : Promise.resolve(STREAM),
    async (asked) => {
      assertEquals(await browserMedia.getUserMedia({ audio: true, video: true }), STREAM);
      assertEquals(asked, [
        { audio: true, video: { width: 320, height: 240 } },
        { audio: true, video: true },
      ]);
    },
  );
});

Deno.test("capture: any other error reaches the engine as it was, after one try", async () => {
  for (const name of ["NotFoundError", "NotAllowedError", "NotReadableError", "AbortError"]) {
    await withDevices(() => Promise.reject(domError(name)), async (asked) => {
      const error = await assertRejects(() => callMedia.getUserMedia({ audio: true, video: true }));
      assertEquals((error as Error).name, name);
      // No device was chosen, so there is no default to fall back to.
      assertEquals(asked.length, 1, name);
    });
    await withDevices(() => Promise.reject(domError(name)), async (asked) => {
      await assertRejects(() => browserMedia.getUserMedia({ audio: true, video: false }));
      assertEquals(asked.length, 1, name);
    });
  }
});

Deno.test("capture: without media devices (not a secure page) it is a SecurityError", async () => {
  Object.defineProperty(navigator, "mediaDevices", { value: undefined, configurable: true });
  try {
    const error = await assertRejects(() => callMedia.getUserMedia({ audio: true, video: false }));
    assertEquals((error as DOMException).name, "SecurityError");
    assertEquals(captureFailure(error, false), "Insecure");
  } finally {
    delete (navigator as unknown as Record<string, unknown>).mediaDevices;
  }
});
