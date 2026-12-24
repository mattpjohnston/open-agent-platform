import { For, Show, createMemo } from "solid-js";
import type { TriageBucket, UnifiedSessionRecord } from "../api";
import { formatSnoozeLabel, hasUnseenCompletion, shouldRecedeSessionRow } from "../store/attention";

export interface SessionRailProps {
  sessions: UnifiedSessionRecord[];
  counts: Record<TriageBucket, number>;
  selectedId: string;
  searchQuery: string;
  visitedMap?: Record<string, string>;
  showJumpHints?: boolean;
  tabletOpen?: boolean;
  onSearchChange: (q: string) => void;
  onSelectSession: (id: string) => void;
  onOpenNewSession: () => void;
  canMutate: boolean;
  mobileVisible: boolean;
}

const BUCKET_ORDER: ReadonlyArray<{ readonly key: TriageBucket; readonly label: string }> = [
  { key: "needs_approval", label: "Needs Approval" },
  { key: "working", label: "Working" },
  { key: "verified", label: "Verified" },
  { key: "snoozed", label: "Snoozed" },
  { key: "archived", label: "Archived" },
];

export function SessionRail(props: SessionRailProps) {
  const grouped = createMemo(() => {
    const q = props.searchQuery.trim().toLowerCase();
    const map: Record<TriageBucket, UnifiedSessionRecord[]> = {
      needs_approval: [],
      working: [],
      verified: [],
      snoozed: [],
      archived: [],
    };
    for (const sess of props.sessions) {
      if (q) {
        const hay =
          `${sess.id} ${sess.repo} ${sess.harness} ${sess.harness_alias ?? ""} ${sess.model ?? ""} ${sess.summary ?? ""} ${(sess.pinned_skills ?? []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) {
          continue;
        }
      }
      map[sess.triage_bucket].push(sess);
    }
    return map;
  });

  // Compute deterministic Mod+1..9 jump numbers across visible buckets in display order.
  const jumpIndexById = createMemo(() => {
    const g = grouped();
    const indexMap = new Map<string, number>();
    let n = 1;
    for (const bucket of BUCKET_ORDER) {
      for (const sess of g[bucket.key]) {
        if (n <= 9) {
          indexMap.set(sess.id, n);
          n++;
        }
      }
    }
    return indexMap;
  });

  return (
    <aside
      class={`rail-pane${props.mobileVisible ? "" : " pane-mobile-hidden"}${props.tabletOpen ? " tablet-rail-open" : ""}`}
      aria-label="Session triage rail"
      data-testid="session-rail"
    >
      <div class="rail-header">
        <div class="rail-header-row">
          <strong>Sessions</strong>
          <button
            type="button"
            class="btn btn-compact btn-primary"
            disabled={!props.canMutate}
            onClick={() => props.onOpenNewSession()}
          >
            New
          </button>
        </div>
        <label class="sr-only" for="session-rail-search">
          Filter sessions
        </label>
        <input
          id="session-rail-search"
          class="field-input"
          type="search"
          value={props.searchQuery}
          onInput={(ev) => props.onSearchChange(ev.currentTarget.value)}
          placeholder="Search sessions, repos, skills…"
        />
      </div>

      <div class="rail-scroll">
        <For each={BUCKET_ORDER}>
          {(bucket) => {
            const items = () => grouped()[bucket.key];
            const count = () => props.counts[bucket.key] ?? items().length;
            return (
              <section
                class="triage-group"
                aria-label={bucket.label}
                data-triage-bucket={bucket.key}
              >
                <div class="triage-heading">
                  <span>{bucket.label}</span>
                  <span class="mono">{count()}</span>
                </div>
                <Show
                  when={items().length > 0}
                  fallback={
                    <Show when={bucket.key === "needs_approval" && count() === 0}>
                      <p class="empty-note">Queue clear</p>
                    </Show>
                  }
                >
                  <For each={items()}>
                    {(sess) => {
                      const isSelected = () => props.selectedId === sess.id;
                      const unread = () =>
                        hasUnseenCompletion(sess, props.visitedMap ?? {}, props.selectedId);
                      const receded = () => shouldRecedeSessionRow(sess, isSelected(), unread());
                      const jumpNum = () => jumpIndexById().get(sess.id);
                      const harnessLabel = () => sess.harness_alias || sess.harness;
                      return (
                        <button
                          type="button"
                          class={`session-row${isSelected() ? " selected" : ""}${receded() ? " session-row-receded" : ""}`}
                          aria-current={isSelected() ? "true" : undefined}
                          onClick={() => props.onSelectSession(sess.id)}
                          data-session-id={sess.id}
                        >
                          <div class="session-row-top">
                            <span class="session-title-wrap">
                              <Show when={props.showJumpHints && jumpNum() !== undefined}>
                                <kbd class="jump-badge" data-testid={`jump-badge-${jumpNum()}`}>
                                  {jumpNum()}
                                </kbd>
                              </Show>
                              <Show when={unread()}>
                                <span
                                  class="unread-dot"
                                  title="Unseen completion"
                                  data-unread-dot="true"
                                />
                              </Show>
                              <span class="session-title">{sess.repo}</span>
                            </span>
                            <span class="pill pill-mono">{harnessLabel()}</span>
                          </div>
                          <div class="session-sub">{sess.summary || sess.id}</div>
                          <div class="meta-strip">
                            <span class="mono muted">{sess.id}</span>
                            <Show when={sess.interaction_mode === "plan"}>
                              <span class="pill pill-accent pill-mono">Plan</span>
                            </Show>
                            <Show when={sess.worktree_path}>
                              <span class="pill pill-mono" title={sess.worktree_path}>
                                WT
                              </span>
                            </Show>
                            <Show when={sess.snooze_until}>
                              <span class="pill pill-mono">
                                {formatSnoozeLabel(sess.snooze_until)}
                              </span>
                            </Show>
                            <Show when={sess.pending_approvals > 0}>
                              <span class="pill pill-warn pill-mono">
                                Perm {sess.pending_approvals}
                              </span>
                            </Show>
                            <Show when={sess.pending_secrets > 0}>
                              <span class="pill pill-accent pill-mono">
                                Secret {sess.pending_secrets}
                              </span>
                            </Show>
                            <Show when={sess.pending_gates > 0}>
                              <span class="pill pill-warn pill-mono">
                                Gate {sess.pending_gates}
                              </span>
                            </Show>
                          </div>
                        </button>
                      );
                    }}
                  </For>
                </Show>
              </section>
            );
          }}
        </For>
      </div>
    </aside>
  );
}
