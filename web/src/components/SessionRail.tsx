import { For, Show, createMemo } from "solid-js";
import type { TriageBucket, UnifiedSessionRecord } from "../api";

export interface SessionRailProps {
  sessions: UnifiedSessionRecord[];
  counts: Record<TriageBucket, number>;
  selectedId: string;
  searchQuery: string;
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
          `${sess.id} ${sess.repo} ${sess.harness} ${sess.model ?? ""} ${sess.summary ?? ""} ${(sess.pinned_skills ?? []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) {
          continue;
        }
      }
      map[sess.triage_bucket].push(sess);
    }
    return map;
  });

  return (
    <aside
      class={`rail-pane${props.mobileVisible ? "" : " pane-mobile-hidden"}`}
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
                    {(sess) => (
                      <button
                        type="button"
                        class={`session-row${props.selectedId === sess.id ? " selected" : ""}`}
                        aria-current={props.selectedId === sess.id ? "true" : undefined}
                        onClick={() => props.onSelectSession(sess.id)}
                        data-session-id={sess.id}
                      >
                        <div class="session-row-top">
                          <span class="session-title">{sess.repo}</span>
                          <span class="pill pill-mono">{sess.harness}</span>
                        </div>
                        <div class="session-sub">{sess.summary || sess.id}</div>
                        <div class="meta-strip">
                          <span class="mono muted">{sess.id}</span>
                          <Show when={sess.worktree_path}>
                            <span class="pill pill-mono" title={sess.worktree_path}>
                              WT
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
                            <span class="pill pill-warn pill-mono">Gate {sess.pending_gates}</span>
                          </Show>
                        </div>
                      </button>
                    )}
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
