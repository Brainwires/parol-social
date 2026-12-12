// The conversation screen. Its header holds the line: the one status of this conversation.
// Under the thread, a panel appears only when something needs the person (no direct path, a
// failed security check); the composer is always there.
import { useEffect, useId, useRef, useState } from "denext";
import { Bubble, HeldBubble } from "../components/Bubble.tsx";
import { IconButton } from "../components/Button.tsx";
import { Composer, type ComposerState } from "../components/Composer.tsx";
import { FileBubble, type TransferAction } from "../components/FileBubble.tsx";
import { Avatar } from "../components/ConversationRow.tsx";
import { Icon } from "../components/Icon.tsx";
import { Line } from "../components/Line.tsx";
import { Panel } from "../components/Panel.tsx";
import { Sheet } from "../components/Sheet.tsx";
import { showToast } from "../components/Toast.tsx";
import { type MessageKey, t } from "../i18n/index.ts";
import { hrefOf, navigate } from "../router.ts";
import { useStore } from "../state/context.ts";
import {
  type ChatMessage,
  type ContactView,
  isVerified,
  type LineState,
  lineState,
  type Reaction,
  type TransferInfo,
} from "../state/model.ts";
import { asksForName, shownName } from "../state/names.ts";
import { type AppStore, contactOf, messagesOf, reactionsOf, transfersOf } from "../state/store.ts";
import { ContactDetailsSheet, RemoveContactSheet, VerifySheet } from "./ContactSheets.tsx";
import { errorText } from "./errors.ts";
import { NamePrompt } from "./NamePrompt.tsx";
import { type Caption, timelineCaption, timelineItems, useFillSequence } from "./thread.ts";

const CAPTION: Record<Caption, MessageKey> = {
  waiting: "caption.waiting",
  delivered: "caption.delivered",
  dropped: "caption.dropped",
};

const QUICK_REACTIONS = ["👍", "❤️", "😂", "😮", "😢", "🔥"] as const;

const EPHEMERAL_PRESETS: ReadonlyArray<{ secs: number | null; key: MessageKey; id: string }> = [
  { secs: null, key: "ephemeral.preset.off", id: "off" },
  { secs: 30, key: "ephemeral.preset.30s", id: "30s" },
  { secs: 300, key: "ephemeral.preset.5m", id: "5m" },
  { secs: 3600, key: "ephemeral.preset.1h", id: "1h" },
  { secs: 86400, key: "ephemeral.preset.24h", id: "24h" },
  { secs: 604800, key: "ephemeral.preset.7d", id: "7d" },
];

function formatEphemeralDuration(secs: number): string {
  const match = EPHEMERAL_PRESETS.find((p) => p.secs === secs);
  if (match) return t(match.key);
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.round(secs / 60)}m`;
  if (secs < 86400) return `${Math.round(secs / 3600)}h`;
  return `${Math.round(secs / 86400)}d`;
}

function summarizeReply(text: string): string {
  const oneLine = text.replace(/\s+/g, " ").trim();
  return oneLine.length > 60 ? `${oneLine.slice(0, 60)}…` : oneLine;
}

function groupReactions(
  list: readonly Reaction[],
  peerId: string,
): Array<{ emoji: string; count: number; mine: boolean }> {
  const map = new Map<string, { emoji: string; count: number; mine: boolean }>();
  for (const r of list) {
    const existing = map.get(r.emoji);
    const mine = r.senderPeerId !== peerId;
    if (existing) {
      existing.count += 1;
      if (mine) existing.mine = true;
    } else {
      map.set(r.emoji, { emoji: r.emoji, count: 1, mine });
    }
  }
  return [...map.values()];
}

/** Why calls are unavailable on this line, or null when they are available. */
function callBlocker(line: LineState): MessageKey | null {
  switch (line) {
    case "open":
      return null;
    case "self-offline":
      return "call.needsSelf";
    case "no-path":
    case "blocked":
      return "call.needsLine";
    case "waiting":
    case "connecting":
      return "call.needsOnline";
  }
}

/** What the composer's placeholder promises on this line. */
function composerState(line: LineState): ComposerState {
  if (line === "open") return "open";
  // "{name} is away" is only true while we wait for them to come online.
  return line === "waiting" ? "away" : "no-path";
}

/** Run what a file bubble's button asks for. */
export function runTransferAction(
  store: AppStore,
  transfer: TransferInfo,
  action: TransferAction,
): Promise<void> {
  switch (action) {
    case "accept":
      return store.acceptTransfer(transfer.id);
    case "decline":
      return store.declineTransfer(transfer.id);
    case "cancel":
      return store.cancelTransfer(transfer.id);
    case "save":
      return store.saveTransfer(transfer.id);
    case "remove":
      return store.removeTransfer(transfer.id);
  }
}

function Thread({ view, onEdit, onReply, onProblem }: {
  view: ContactView;
  onEdit: (id: number, text: string) => void;
  onReply: (wireId: string, preview: string) => void;
  onProblem: (error: unknown) => void;
}) {
  const store = useStore();
  const { contact } = view;
  const messages = messagesOf(store, contact.peerId);
  const reactions = reactionsOf(store, contact.peerId);
  const transfers = transfersOf(store, contact.peerId);
  const { stillOutlined, animated } = useFillSequence(messages);
  const items = timelineItems(messages, transfers, stillOutlined);
  const caption = timelineCaption(items);
  const scroller = useRef<HTMLDivElement>(null);
  const [pickerFor, setPickerFor] = useState<string | null>(null);

  const byWireId = new Map<string, ChatMessage>();
  for (const m of messages) {
    if (m.wireId) byWireId.set(m.wireId, m);
  }
  const reactionsByMessage = new Map<string, Reaction[]>();
  for (const r of reactions) {
    let list = reactionsByMessage.get(r.messageId);
    if (!list) reactionsByMessage.set(r.messageId, list = []);
    list.push(r);
  }

  // Keep the newest message in view.
  useEffect(() => {
    const el = scroller.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [items.length]);

  if (items.length === 0) {
    return (
      <div className="thread thread--empty" ref={scroller}>
        <p className="thread__empty">
          {t("conversation.noMessages", { name: shownName(contact) })}
        </p>
      </div>
    );
  }

  return (
    <div className="thread" ref={scroller} data-testid="thread">
      <ol className="thread__list">
        {items.map(({ entry, kind, groupStart, groupEnd }, index) => {
          if (entry.type === "transfer") {
            const transfer = entry.transfer;
            const sent = transfer.direction === "Sent";
            return (
              <li
                key={`t:${transfer.id}`}
                className={`thread__item thread__item--${sent ? "sent" : "received"}${
                  groupStart ? " thread__item--group-start" : ""
                }`}
                data-testid="transfer-item"
                data-direction={sent ? "sent" : "received"}
              >
                <FileBubble
                  transfer={transfer}
                  name={shownName(contact)}
                  filesPersist={store.filesPersist.value}
                  tail={groupEnd ? (sent ? "end" : "start") : null}
                  onAction={(action) => {
                    runTransferAction(store, transfer, action).catch(onProblem);
                  }}
                />
              </li>
            );
          }
          const message = entry.message;
          const sent = message.direction === "Sent";
          const tail = groupEnd ? (sent ? "end" : "start") : null;
          const testId = `bubble-${message.id}`;
          // Only a message that is really still here has actions; one that is delivered and
          // merely waiting for its turn in the fill animation does not.
          const actionable = kind === "held" && message.state === "Queued";
          const replyTarget = message.replyToId ? byWireId.get(message.replyToId) : undefined;
          const replyPreview = replyTarget
            ? summarizeReply(replyTarget.text)
            : message.replyToId
            ? `${message.replyToId.slice(0, 8)}…`
            : undefined;
          const wireId = message.wireId;
          const grouped = wireId
            ? groupReactions(reactionsByMessage.get(wireId) ?? [], contact.peerId)
            : [];
          const toggleReaction = (emoji: string, alreadyMine: boolean) => {
            if (!wireId) return;
            setPickerFor(null);
            store.sendReaction(contact.peerId, wireId, emoji, alreadyMine).catch(onProblem);
          };
          return (
            <li
              key={message.id}
              className={`thread__item thread__item--${sent ? "sent" : "received"}${
                groupStart ? " thread__item--group-start" : ""
              }`}
              data-testid="message-item"
              data-direction={sent ? "sent" : "received"}
            >
              {actionable
                ? (
                  <HeldBubble
                    content={message}
                    tail={tail}
                    replyPreview={replyPreview}
                    ephemeral={message.expiresAtMs !== undefined}
                    testId={testId}
                    onTakeBack={() => {
                      store.takeBack(message.id).then(
                        () => showToast(t("toast.takenBack")),
                        onProblem,
                      );
                    }}
                    onEdit={message.attachment ? undefined : () => onEdit(message.id, message.text)}
                  />
                )
                : (
                  <Bubble
                    kind={kind}
                    content={message}
                    tail={tail}
                    fill={animated.has(message.id)}
                    replyPreview={replyPreview}
                    ephemeral={message.expiresAtMs !== undefined}
                    testId={testId}
                  />
                )}
              {grouped.length > 0 && (
                <div
                  className="reactions"
                  role="group"
                  aria-label={t("message.reactionsLabel")}
                  data-testid={`reactions-${message.id}`}
                >
                  {grouped.map((g) => (
                    <button
                      key={g.emoji}
                      type="button"
                      className={g.mine ? "reaction-chip reaction-chip--mine" : "reaction-chip"}
                      aria-pressed={g.mine ? "true" : "false"}
                      onClick={() => toggleReaction(g.emoji, g.mine)}
                    >
                      <span>{g.emoji}</span>
                      {g.count > 1 && <span className="reaction-chip__count">{g.count}</span>}
                    </button>
                  ))}
                </div>
              )}
              {wireId && !message.attachment && (
                <div className="message-actions">
                  <button
                    type="button"
                    className="message-actions__btn"
                    data-testid={`reply-${message.id}`}
                    onClick={() => onReply(wireId, summarizeReply(message.text))}
                  >
                    {t("message.reply")}
                  </button>
                  <button
                    type="button"
                    className="message-actions__btn"
                    aria-expanded={pickerFor === wireId ? "true" : "false"}
                    data-testid={`react-${message.id}`}
                    onClick={() => setPickerFor(pickerFor === wireId ? null : wireId)}
                  >
                    {t("message.react")}
                  </button>
                  {pickerFor === wireId && (
                    <div
                      className="reaction-picker"
                      role="group"
                      aria-label={t("message.react")}
                      data-testid={`reaction-picker-${message.id}`}
                    >
                      {QUICK_REACTIONS.map((emoji) => {
                        const mine = grouped.some((g) => g.emoji === emoji && g.mine);
                        return (
                          <button
                            key={emoji}
                            type="button"
                            className="reaction-picker__btn"
                            aria-pressed={mine ? "true" : "false"}
                            onClick={() => toggleReaction(emoji, mine)}
                          >
                            {emoji}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}
              {caption?.after === index && (
                <p
                  className={`thread__caption thread__caption--${caption.caption}`}
                  data-testid="thread-caption"
                  data-caption={caption.caption}
                >
                  {t(CAPTION[caption.caption], { name: shownName(contact) })}
                </p>
              )}
            </li>
          );
        })}
      </ol>
    </div>
  );
}

type OpenSheet = "details" | "verify" | "remove" | "blocked" | null;

export function Conversation({ peerId, showBack = true }: { peerId: string; showBack?: boolean }) {
  const store = useStore();
  const view = contactOf(store, peerId);
  const [editing, setEditing] = useState<{ id: number; text: string } | null>(null);
  const [replying, setReplying] = useState<{ wireId: string; preview: string } | null>(null);
  const [ephemeralOpen, setEphemeralOpen] = useState(false);
  const [sheet, setSheet] = useState<OpenSheet>(null);
  const [callHint, setCallHint] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [preparing, setPreparing] = useState<string[]>([]);
  const [dropping, setDropping] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const offerRef = useRef<(files: readonly File[]) => void>(() => {});
  const hintId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const known = view !== undefined;
  const unread = view?.unread ?? 0;

  // Stack navigation: arriving on a conversation moves focus to its name, and asks for the
  // direct path now.
  useEffect(() => {
    heading.current?.focus();
    if (known) store.connect(peerId);
  }, [peerId, known]);

  // Dropping files on the conversation offers them, as the attach button does (the button is
  // the way that works for everyone; this is a shortcut for a pointer).
  useEffect(() => {
    const el = root.current;
    if (!el?.addEventListener) return;
    const carriesFiles = (event: DragEvent) => event.dataTransfer?.types.includes("Files") ?? false;
    const over = (event: DragEvent) => {
      if (!carriesFiles(event)) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "copy";
      setDropping(true);
    };
    const leave = (event: DragEvent) => {
      const to = event.relatedTarget as Node | null;
      if (!to || !el.contains(to)) setDropping(false);
    };
    const drop = (event: DragEvent) => {
      if (!carriesFiles(event)) return;
      event.preventDefault();
      setDropping(false);
      offerRef.current([...(event.dataTransfer?.files ?? [])]);
    };
    el.addEventListener("dragover", over);
    el.addEventListener("dragleave", leave);
    el.addEventListener("drop", drop);
    return () => {
      el.removeEventListener("dragover", over);
      el.removeEventListener("dragleave", leave);
      el.removeEventListener("drop", drop);
    };
  }, [known]);

  // What is on screen has been read, as long as the person can see it.
  useEffect(() => {
    const read = () => {
      if (unread > 0 && document.visibilityState === "visible") store.markRead(peerId);
    };
    read();
    document.addEventListener("visibilitychange", read);
    return () => document.removeEventListener("visibilitychange", read);
  }, [peerId, unread]);

  if (!view) {
    return (
      <div className="conversation conversation--placeholder" data-testid="conversation-missing">
        <p>{t("conversation.missing")}</p>
        <a className="btn btn--quiet" href={hrefOf({ name: "list" })} data-testid="missing-back">
          {t("action.back")}
        </a>
      </div>
    );
  }

  const { contact } = view;
  const name = shownName(contact);
  const line = lineState(view.path, store.selfOnline.value);
  const needsPairing = contact.restoredMs !== undefined;
  const blocker = callBlocker(line);
  const fail = (error: unknown) => setProblem(errorText(error, { name }));

  // Each file is read for its hash before it is offered; meanwhile it is "Preparing …" and
  // the composer stays usable.
  const offer = (files: readonly File[]) => {
    for (const file of files) {
      setPreparing((now) => [...now, file.name]);
      store.offerFile(peerId, file).then(
        () => setProblem(null),
        fail,
      ).finally(() =>
        setPreparing((now) => {
          const at = now.indexOf(file.name);
          return at < 0 ? now : [...now.slice(0, at), ...now.slice(at + 1)];
        })
      );
    }
  };

  offerRef.current = offer;

  const callButton = (video: boolean) => (
    <IconButton
      icon={video ? "video" : "phone"}
      label={t(video ? "call.video" : "call.voice", { name })}
      testId={video ? "call-video" : "call-voice"}
      unavailable={blocker !== null}
      describedBy={blocker && callHint ? hintId : undefined}
      onFocus={() => setCallHint(blocker !== null)}
      onBlur={() => setCallHint(false)}
      onClick={() => {
        if (blocker) {
          setCallHint(true);
          return;
        }
        setProblem(null);
        store.startCall(peerId, video).catch(fail);
      }}
    />
  );

  return (
    <div
      className={dropping ? "conversation conversation--dropping" : "conversation"}
      data-testid="conversation"
      data-line={line}
      ref={root}
    >
      <header className="conversation__header">
        {showBack && (
          <a
            className="icon-btn conversation__back"
            href={hrefOf({ name: "list" })}
            aria-label={t("action.back")}
            data-testid="conversation-back"
          >
            <Icon name="back" />
          </a>
        )}
        <button
          type="button"
          className="conversation__avatar"
          aria-label={t("conversation.details", { name })}
          data-testid="conversation-details"
          onClick={() => setSheet("details")}
        >
          <Avatar name={name} />
        </button>
        <h1
          className="conversation__name"
          tabIndex={-1}
          ref={heading}
          data-testid="conversation-name"
        >
          <bdi>{name}</bdi>
        </h1>
        <Line state={line} name={name} route={view.route} />
        {callButton(false)}
        {callButton(true)}
      </header>
      {/* Floats under the call buttons, so showing the reason moves nothing. */}
      <p className="hint conversation__hint" id={hintId} role="status" data-testid="call-hint">
        {blocker && callHint ? t(blocker, { name }) : ""}
      </p>
      {asksForName(contact) && <NamePrompt key={peerId} peerId={peerId} />}
      {!isVerified(contact) && (
        <div className="conversation__verify" data-testid="verify-prompt">
          <span>{t("verify.prompt")}</span>
          <button
            type="button"
            className="link-btn"
            data-testid="verify-open"
            onClick={() => setSheet("verify")}
          >
            {t("verify.open")}
          </button>
        </div>
      )}

      <div className="conversation__ephemeral-bar">
        <button
          type="button"
          className={view.ephemeralSecs !== undefined
            ? "ephemeral-toggle ephemeral-toggle--active"
            : "ephemeral-toggle"}
          aria-expanded={ephemeralOpen ? "true" : "false"}
          data-testid="ephemeral-toggle"
          onClick={() => setEphemeralOpen(!ephemeralOpen)}
        >
          {view.ephemeralSecs !== undefined
            ? t("ephemeral.active", { duration: formatEphemeralDuration(view.ephemeralSecs) })
            : `${t("ephemeral.label")}: ${t("ephemeral.off")}`}
        </button>
        {ephemeralOpen && (
          <div
            className="ephemeral-presets"
            role="group"
            aria-label={t("ephemeral.label")}
            data-testid="ephemeral-presets"
          >
            {EPHEMERAL_PRESETS.map((preset) => {
              const active = (view.ephemeralSecs ?? null) === preset.secs;
              return (
                <button
                  key={preset.id}
                  type="button"
                  className="ephemeral-presets__btn"
                  aria-pressed={active ? "true" : "false"}
                  data-testid={`ephemeral-preset-${preset.id}`}
                  onClick={() => {
                    setEphemeralOpen(false);
                    store.setEphemeralTimer(peerId, preset.secs).then(
                      () => setProblem(null),
                      fail,
                    );
                  }}
                >
                  {t(preset.key)}
                </button>
              );
            })}
          </div>
        )}
      </div>

      <Thread
        key={peerId}
        view={view}
        onEdit={(id, text) => {
          setReplying(null);
          setEditing({ id, text });
        }}
        onReply={(wireId, preview) => {
          setEditing(null);
          setReplying({ wireId, preview });
        }}
        onProblem={fail}
      />

      {needsPairing && (
        // Restored from a backup, which holds no secure session (backup.md, format 2): the
        // two have to add each other again before anything can be sent.
        <div className="conversation__panel">
          <Panel
            tone="amber"
            testId="panel-repair"
            title={t("panel.repair.title", { name })}
            actions={[
              {
                label: t("panel.repair.action"),
                testId: "panel-repair-add",
                primary: true,
                onClick: () => navigate({ name: "add" }),
              },
            ]}
          >
            {t("panel.repair.body", { name })}
          </Panel>
        </div>
      )}
      {line === "no-path" && !needsPairing && (
        <div className="conversation__panel">
          <Panel
            tone="amber"
            testId="panel-no-path"
            title={t("panel.noPath.title")}
            actions={[
              {
                label: t("action.tryAgain"),
                testId: "panel-try-again",
                primary: true,
                onClick: () => store.connect(peerId),
              },
              {
                label: t("action.useOwnRelay"),
                testId: "panel-own-relay",
                onClick: () => navigate({ name: "settings" }),
              },
            ]}
          >
            {t("panel.noPath.body")}
          </Panel>
        </div>
      )}
      {line === "blocked" && !needsPairing && (
        <div className="conversation__panel">
          <Panel
            tone="red"
            testId="panel-blocked"
            title={t("panel.blocked.title")}
            actions={[
              {
                label: t("action.tryAgain"),
                testId: "panel-try-again",
                primary: true,
                onClick: () => store.connect(peerId),
              },
              {
                label: t("action.whatThisMeans"),
                testId: "panel-what-this-means",
                onClick: () => setSheet("blocked"),
              },
            ]}
          >
            {t("panel.blocked.body", { name })}
          </Panel>
        </div>
      )}

      {dropping && (
        <p className="conversation__drop" aria-hidden="true">
          {t("transfer.dropHint", { name })}
        </p>
      )}
      <p className="conversation__problem" role="alert" data-testid="conversation-problem">
        {problem ?? ""}
      </p>
      <Composer
        name={name}
        state={composerState(line)}
        editingText={editing?.text ?? null}
        replyingText={replying?.preview ?? null}
        onSend={async (text) => {
          try {
            await store.send(peerId, text, replying?.wireId);
            setReplying(null);
            setProblem(null);
          } catch (error) {
            fail(error);
            throw error;
          }
        }}
        onSaveEdit={async (text) => {
          if (!editing) return;
          try {
            await store.edit(editing.id, text);
            setProblem(null);
            showToast(t("toast.edited"));
          } catch (error) {
            // It left this device while it was being edited: nothing to edit any more.
            fail(error);
          }
          setEditing(null);
        }}
        onCancelEdit={() => setEditing(null)}
        onCancelReply={() => setReplying(null)}
        onAttach={offer}
        preparing={preparing}
      />

      {sheet === "details" && (
        <ContactDetailsSheet
          view={view}
          onClose={() => setSheet(null)}
          onVerify={() => setSheet("verify")}
          onRemove={() => setSheet("remove")}
        />
      )}
      {sheet === "verify" && (
        <VerifySheet
          view={view}
          onClose={() => setSheet(null)}
          onRemoved={() => navigate({ name: "add" })}
        />
      )}
      {sheet === "remove" && (
        <RemoveContactSheet
          view={view}
          onClose={() => setSheet(null)}
          onRemoved={() => navigate({ name: "list" })}
        />
      )}
      {sheet === "blocked" && (
        <Sheet
          title={t("sheet.blocked.title")}
          testId="sheet-blocked"
          onClose={() => setSheet(null)}
        >
          <p>{t("sheet.blocked.body1")}</p>
          <p>{t("sheet.blocked.body2")}</p>
          <p>{t("sheet.blocked.body3")}</p>
        </Sheet>
      )}
    </div>
  );
}

/** Wide layout, nothing chosen yet. */
export function ConversationPlaceholder() {
  return (
    <div className="conversation conversation--placeholder" data-testid="conversation-placeholder">
      <h1 className="conversation__placeholder-title">{t("conversation.choose")}</h1>
      <p>{t("conversation.chooseBody")}</p>
    </div>
  );
}
