// MLS group creation and encrypted group conversation screens (RCP-012).
// Zero inline styles (strict CSP); every interactive control satisfies the 44px touch target.
import { useState } from "denext";
import { Icon } from "../components/Icon.tsx";
import { Panel } from "../components/Panel.tsx";
import { Screen } from "../components/Screen.tsx";
import { t } from "../i18n/index.ts";
import { hrefOf, navigate } from "../router.ts";
import { useStore } from "../state/context.ts";
import { groupMessagesOf, groupOf, nameOf } from "../state/store.ts";

export function NewGroup() {
  const store = useStore();
  const [name, setName] = useState("");
  const [selected, setSelected] = useState<readonly string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const toggle = (peerId: string) => {
    setSelected((prev) =>
      prev.includes(peerId) ? prev.filter((id) => id !== peerId) : [...prev, peerId]
    );
  };

  const submit = async (e: { preventDefault(): void }) => {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError(t("groups.nameRequired"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const created = await store.createGroup(trimmed, selected);
      navigate({ name: "group", groupId: created.groupId });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Screen title={t("groups.new")} testId="new-group-screen">
      <form className="group-form" onSubmit={(e) => void submit(e)}>
        <label className="group-form__label" htmlFor="group-name-input">
          {t("groups.nameLabel")}
        </label>
        <input
          id="group-name-input"
          className="field group-form__input"
          type="text"
          value={name}
          placeholder={t("groups.namePlaceholder")}
          data-testid="group-name-input"
          onInput={(e) => setName((e.currentTarget as HTMLInputElement).value)}
        />
        {store.contacts.value.length > 0 && (
          <div className="group-form__members">
            <p className="field__help">{t("groups.pickMembers")}</p>
            <ul className="group-form__member-list">
              {store.contacts.value.map((c) => {
                const pid = c.contact.peerId;
                const checked = selected.includes(pid);
                return (
                  <li key={pid}>
                    <button
                      type="button"
                      role="checkbox"
                      aria-checked={checked}
                      className="btn btn--quiet group-form__pick"
                      data-testid={`pick-member-${pid.slice(0, 8)}`}
                      onClick={() => toggle(pid)}
                    >
                      <span>{c.contact.name || pid.slice(0, 8)}</span>
                      {checked && <Icon name="check" />}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        )}
        {error && <p className="field__problem" role="alert">{error}</p>}
        <button
          type="submit"
          className="btn btn--primary group-form__submit"
          disabled={busy}
          data-testid="create-group-submit"
        >
          {t("groups.create")}
        </button>
      </form>
    </Screen>
  );
}

export function GroupScreen({ groupId }: { groupId: string }) {
  const store = useStore();
  const group = groupOf(store, groupId);
  const messages = groupMessagesOf(store, groupId);
  const [draft, setDraft] = useState("");
  const [showMembers, setShowMembers] = useState(false);
  const [addPeer, setAddPeer] = useState("");
  const [error, setError] = useState<string | null>(null);

  if (!group) {
    return (
      <Screen title={t("groups.section")} testId="group-missing">
        <div className="group-empty">
          <p>{t("groups.notFound")}</p>
        </div>
      </Screen>
    );
  }

  const send = async (e: { preventDefault(): void }) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || group.forkDetected) return;
    setDraft("");
    setError(null);
    try {
      await store.sendGroupMessage(groupId, text);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const onAddMember = async (e: { preventDefault(): void }) => {
    e.preventDefault();
    const pid = addPeer.trim();
    if (!pid) return;
    setAddPeer("");
    setError(null);
    try {
      await store.addGroupMember(groupId, pid);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const onRotate = async () => {
    setError(null);
    try {
      await store.rotateGroupKeys(groupId);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const onLeave = async () => {
    setError(null);
    try {
      await store.leaveGroup(groupId);
      navigate({ name: "list" });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const uniqueMembers = [...new Set(group.members.map((m) => m.peerId))];

  return (
    <div className="group-screen" data-testid="group-screen">
      <header className="group-screen__header">
        <a
          className="icon-btn conversation__back"
          href={hrefOf({ name: "list" })}
          aria-label={t("action.back")}
          data-testid="group-back"
        >
          <Icon name="back" />
        </a>
        <div className="group-screen__heading">
          <h1 className="group-screen__title" data-testid="group-title">{group.name}</h1>
          <p className="group-screen__meta" data-testid="group-meta">
            {t("groups.summary", { members: group.members.length, epoch: group.epoch })}
          </p>
        </div>
        <div className="group-screen__actions">
          <button
            type="button"
            className="btn btn--quiet"
            data-testid="group-toggle-members"
            onClick={() => setShowMembers((v) => !v)}
          >
            {t("groups.members")}
          </button>
          <button
            type="button"
            className="btn btn--quiet"
            data-testid="group-rotate-keys"
            disabled={group.forkDetected}
            onClick={() => void onRotate()}
          >
            {t("groups.rotateKeys")}
          </button>
          <button
            type="button"
            className="btn btn--quiet"
            data-testid="group-leave"
            onClick={() => void onLeave()}
          >
            {t("groups.leave")}
          </button>
        </div>
      </header>

      {group.forkDetected && (
        <div className="group-screen__banner">
          <Panel tone="red" testId="group-fork-banner" title={t("groups.forkTitle")}>
            {t("groups.forkBody", { epoch: group.epoch })}
          </Panel>
        </div>
      )}

      {showMembers && (
        <section className="group-screen__roster" data-testid="group-roster">
          <ul className="group-screen__roster-list">
            {uniqueMembers.map((pid) => {
              const label = nameOf(store, pid) || pid.slice(0, 8);
              return (
                <li key={pid} className="group-screen__roster-item">
                  <span>{label}</span>
                  <button
                    type="button"
                    className="btn btn--quiet"
                    disabled={group.forkDetected}
                    data-testid={`group-remove-${pid.slice(0, 8)}`}
                    onClick={() => void store.removeGroupMember(groupId, pid)}
                  >
                    {t("groups.removeMember")}
                  </button>
                </li>
              );
            })}
          </ul>
          <form className="group-screen__add-form" onSubmit={(e) => void onAddMember(e)}>
            <input
              className="field group-screen__add-input"
              type="text"
              value={addPeer}
              placeholder={t("groups.addMemberPlaceholder")}
              data-testid="group-add-member-input"
              onInput={(e) => setAddPeer((e.currentTarget as HTMLInputElement).value)}
            />
            <button
              type="submit"
              className="btn btn--quiet"
              disabled={group.forkDetected}
              data-testid="group-add-member-submit"
            >
              {t("groups.addMember")}
            </button>
          </form>
        </section>
      )}

      <div className="group-screen__thread" data-testid="group-thread">
        {messages.map((m) => {
          const isSent = m.direction === "Sent";
          const sender = isSent
            ? t("groups.you")
            : nameOf(store, m.senderPeerId) || m.senderPeerId.slice(0, 8);
          return (
            <div
              key={m.id}
              className={isSent ? "group-msg group-msg--sent" : "group-msg group-msg--recv"}
              data-testid="group-message"
            >
              <span className="group-msg__sender">{sender}</span>
              <p className="group-msg__text">{m.text}</p>
            </div>
          );
        })}
      </div>

      {error && <p className="field__problem group-screen__error" role="alert">{error}</p>}

      <form className="group-screen__composer" onSubmit={(e) => void send(e)}>
        <input
          className="field group-screen__composer-input"
          type="text"
          value={draft}
          disabled={group.forkDetected}
          placeholder={group.forkDetected ? t("groups.forkShort") : t("groups.composerPlaceholder")}
          data-testid="group-composer-input"
          onInput={(e) => setDraft((e.currentTarget as HTMLInputElement).value)}
        />
        <button
          type="submit"
          className="btn btn--primary group-screen__send"
          disabled={group.forkDetected || draft.trim().length === 0}
          data-testid="group-composer-send"
        >
          {t("composer.send")}
        </button>
      </form>
    </div>
  );
}
