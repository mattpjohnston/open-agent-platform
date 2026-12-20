import { cancelRun, fetchHealth, getAuthMe, getBenchmark, getBenchVariantDiff, getGateStats, getRun, getRunDiff, listBenchmarks, listGates, listRunEvents, listRunPublications, listAllPublications, listRuns, listSchedules, listWorkers, logoutSession, resolveGate, sendSteer, streamRunEvents, } from "./api.js";
import { createFallbackEngine, loadWasmViewer } from "./wasm.js";
let engine = createFallbackEngine();
let selectedRunId = "";
let selectedRunRecord;
let selectedBenchId = "";
let lastBenchRender;
let sessionCSRFToken = "";
const AUTH_REQUIRED_NOTICE = "Authentication required — sign in or enter a control API token";
function isHTTP401(err) {
    return String(err).includes("HTTP 401");
}
function handleUnauthorized() {
    sessionStorage.removeItem("oap_api_token");
    resetDashboardState();
    setStatusNotice(AUTH_REQUIRED_NOTICE);
}
let lastOIDCLoginEnabled = false;
let currentRole = "viewer";
let publicationScope = "run";
let lastRenderedGates = [];
let renderedPendingGateCards = new Map();
const gateNoteDrafts = new Map();
let lastRenderedRuns = [];
let events = [];
let streamAbort = null;
let selectGeneration = 0;
let benchGeneration = 0;
let refreshGeneration = 0;
let authGeneration = 0;
let credentialGeneration = 0;
let pubScopeGeneration = 0;
let selectLoadingRunId = "";
let selectLoadingKnownTerminal = false;
let hasConfirmedDetailsForRunId = "";
let terminalDetailsPendingRunId = "";
let lastRenderedPublicationsScope = "";
let lastRenderedPublicationsRunId = "";
let selectCompletedGeneration = 0;
const knownRunStates = new Map();
const knownGates = new Map();
const knownResolvedGates = new Map();
const steerInFlightKeys = new Set();
const cancelInFlightKeys = new Set();
function steerPendingKey(runId, credGen) {
    return `${credGen}:${runId}`;
}
let diffText = "";
function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
        node.className = className;
    }
    if (text !== undefined) {
        node.textContent = text;
    }
    return node;
}
function getToken() {
    return sessionStorage.getItem("oap_api_token") ?? "";
}
function parseRunRoute() {
    const match = /^\/runs\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/.exec(window.location.pathname);
    return match ? match[1] : "";
}
function parseBenchRoute() {
    const match = /^\/benchmarks\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/.exec(window.location.pathname);
    return match ? match[1] : "";
}
function setRunRoute(runId) {
    const target = runId ? `/runs/${encodeURIComponent(runId)}` : "/";
    if (window.location.pathname !== target) {
        window.history.pushState({ runId }, "", target);
    }
}
function setBenchRoute(benchId) {
    const target = benchId ? `/benchmarks/${encodeURIComponent(benchId)}` : "/";
    if (window.location.pathname !== target) {
        window.history.pushState({ benchId }, "", target);
    }
}
function setStatusNotice(text) {
    const banner = document.getElementById("status-notice");
    if (banner) {
        banner.textContent = text;
    }
}
function formatUsageSummary(usage) {
    if (!usage) {
        return "";
    }
    const inTok = usage.input_tokens ?? 0;
    const outTok = usage.output_tokens ?? 0;
    const usd = usage.estimated_usd ?? 0;
    const reqs = usage.requests ?? 0;
    if (inTok === 0 && outTok === 0 && usd === 0 && reqs === 0) {
        return "";
    }
    const parts = [];
    if (inTok > 0 || outTok > 0) {
        parts.push(`${inTok} in / ${outTok} out tok`);
    }
    else if (reqs > 0) {
        parts.push(`${reqs} req`);
    }
    if (usd > 0) {
        parts.push(`$${usd.toFixed(4)}`);
    }
    if (usage.last_model) {
        parts.push(usage.last_model);
    }
    return parts.join(" · ");
}
function renderRunList(runs) {
    lastRenderedRuns = [...runs];
    const list = document.getElementById("run-list");
    if (!list) {
        return;
    }
    list.replaceChildren();
    if (runs.length === 0) {
        list.appendChild(el("p", "muted", "No runs recorded yet."));
        return;
    }
    for (const r of runs) {
        const btn = el("button", `run-item${r.id === selectedRunId ? " active" : ""}`);
        btn.type = "button";
        btn.addEventListener("click", () => {
            void selectRun(r.id);
        });
        const top = el("div", "run-item-top");
        top.appendChild(el("span", "run-id", r.id));
        top.appendChild(el("span", `badge badge-${r.mode}`, r.mode));
        btn.appendChild(top);
        const meta = el("div", "run-item-meta");
        meta.appendChild(el("span", `status status-${r.status}`, r.status));
        meta.appendChild(el("span", "repo-label", r.repo));
        btn.appendChild(meta);
        list.appendChild(btn);
    }
}
function extractCancelRunRecord(res) {
    if (res.run) {
        return res.run;
    }
    if (res.id && res.status && res.mode && res.repo) {
        return {
            ...res,
            id: res.id,
            mode: res.mode,
            status: res.status,
            repo: res.repo,
            harness: res.harness ?? "",
            created_at: res.created_at ?? "",
            updated_at: res.updated_at ?? "",
        };
    }
    return undefined;
}
function enforceGateMonotonicity(gate) {
    const known = knownResolvedGates.get(gate.id);
    if (known) {
        if (gate.decision === "pending" || gate.decision !== known.decision) {
            knownGates.set(known.id, known);
            return known;
        }
        knownResolvedGates.set(gate.id, gate);
        knownGates.set(gate.id, gate);
        return gate;
    }
    if (gate.decision !== "pending") {
        knownResolvedGates.set(gate.id, gate);
    }
    knownGates.set(gate.id, gate);
    return gate;
}
function applyResolvedGate(gate) {
    const effective = enforceGateMonotonicity(gate);
    if (lastRenderedGates.some((existing) => existing.id === effective.id)) {
        renderGates(lastRenderedGates.map((existing) => (existing.id === effective.id ? effective : existing)));
    }
    syncBenchmarkGates([effective]);
}
function syncBenchmarkGates(gates) {
    const effectiveGates = gates.map(enforceGateMonotonicity);
    if (!lastBenchRender || lastBenchRender.rep.id !== selectedBenchId) {
        return;
    }
    const referencedGateIDs = new Set(lastBenchRender.rep.variants.map((v) => v.gate_id).filter((id) => Boolean(id)));
    let changed = false;
    for (const g of effectiveGates) {
        const existing = lastBenchRender.gatesByID.get(g.id);
        if (!existing && !referencedGateIDs.has(g.id)) {
            continue;
        }
        if (existing && existing.decision !== "pending" && g.decision === "pending") {
            continue;
        }
        lastBenchRender.gatesByID.set(g.id, g);
        changed = true;
    }
    if (changed) {
        renderBenchmarkComparison(lastBenchRender.rep, lastBenchRender.variantDiffs, lastBenchRender.variantDiffErrors, lastBenchRender.gatesByID);
    }
}
function formatRunTitle(run) {
    const usageText = formatUsageSummary(run.usage);
    return `${run.id} · ${run.mode} · ${run.status} (${run.repo})${usageText ? ` · ${usageText}` : ""}`;
}
function runStatusRank(status) {
    if (isTerminalRunStatus(status)) {
        return 2;
    }
    return status === "running" ? 1 : 0;
}
function enforceRunMonotonicity(run) {
    const known = knownRunStates.get(run.id);
    const nextRank = runStatusRank(run.status);
    if (known) {
        const knownRank = runStatusRank(known.status);
        if (knownRank > nextRank || (knownRank === 2 && run.status !== known.status)) {
            return known;
        }
    }
    if (nextRank > 0) {
        knownRunStates.set(run.id, run);
    }
    return run;
}
function syncRunInSidebar(run) {
    const effective = enforceRunMonotonicity(run);
    const idx = lastRenderedRuns.findIndex((r) => r.id === effective.id);
    if (idx < 0) {
        return;
    }
    const updated = [...lastRenderedRuns];
    updated[idx] = effective;
    renderRunList(updated);
}
function renderTranscript() {
    const logEl = document.getElementById("transcript-view");
    const filterInput = document.getElementById("search-input");
    const matchBadge = document.getElementById("search-matches");
    if (!logEl) {
        return;
    }
    const needle = (filterInput?.value ?? "").trim();
    const strippedLines = events.map((ev) => {
        const cleanSummary = engine.stripAnsi(ev.summary ?? "");
        return `[#${ev.seq}] ${ev.type}: ${cleanSummary}`.trim();
    });
    const combined = strippedLines.join("\n");
    if (matchBadge) {
        const count = needle ? engine.countMatches(combined, needle) : 0;
        matchBadge.textContent = needle ? `${count} matches` : `${events.length} events`;
    }
    logEl.replaceChildren();
    const lowerNeedle = needle.toLowerCase();
    for (const line of strippedLines) {
        if (lowerNeedle && !line.toLowerCase().includes(lowerNeedle)) {
            continue;
        }
        logEl.appendChild(el("div", "log-line", line));
    }
}
function appendClassifiedDiffLines(container, patch) {
    const classified = engine.classifyDiff(patch);
    const lines = patch.split("\n");
    const frag = document.createDocumentFragment();
    for (let i = 0; i < lines.length; i++) {
        const tag = classified.tags[i] ?? " ";
        let cls = "diff-ctx";
        if (tag === "H") {
            cls = "diff-hdr";
        }
        else if (tag === "@") {
            cls = "diff-hunk";
        }
        else if (tag === "+") {
            cls = "diff-add";
        }
        else if (tag === "-") {
            cls = "diff-del";
        }
        frag.appendChild(el("div", `diff-line ${cls}`, lines[i]));
    }
    container.appendChild(frag);
}
function renderDiff(patch) {
    diffText = patch;
    const container = document.getElementById("diff-view");
    const statsEl = document.getElementById("diff-stats");
    if (!container) {
        return;
    }
    container.replaceChildren();
    if (!patch) {
        if (statsEl) {
            statsEl.textContent = "No diff captured";
        }
        container.appendChild(el("p", "muted", "No diff artifact recorded for this run."));
        return;
    }
    const classified = engine.classifyDiff(patch);
    if (statsEl) {
        statsEl.textContent = `${classified.files} files · +${classified.added} / -${classified.removed} (${classified.hunks} hunks)`;
    }
    appendClassifiedDiffLines(container, patch);
}
function renderGates(gates) {
    const effectiveGates = gates.map(enforceGateMonotonicity);
    lastRenderedGates = [...effectiveGates];
    const container = document.getElementById("gates-list");
    if (!container) {
        return;
    }
    const prevPendingCards = renderedPendingGateCards;
    for (const [id, entry] of prevPendingCards) {
        if (entry.noteInput.value) {
            gateNoteDrafts.set(id, entry.noteInput.value);
        }
        else {
            gateNoteDrafts.delete(id);
        }
    }
    const nextPendingCards = new Map();
    const activeEl = typeof document !== "undefined" ? document.activeElement : null;
    let restoreFocus;
    container.replaceChildren();
    if (effectiveGates.length === 0) {
        renderedPendingGateCards = nextPendingCards;
        container.appendChild(el("p", "muted", "No gates for this scope."));
        return;
    }
    for (const g of effectiveGates) {
        const cardKey = JSON.stringify([
            g.id,
            g.kind,
            g.decision,
            g.run_id,
            g.assignee ?? "",
            g.reason ?? "",
            g.metadata ?? null,
            currentRole,
        ]);
        if (g.decision === "pending" && currentRole !== "viewer") {
            const reused = prevPendingCards.get(g.id);
            if (reused && reused.key === cardKey) {
                // Preserve unchanged pending gate card DOM nodes so unrelated gate updates
                // never discard an operator's typed resolution note or input focus.
                if (activeEl === reused.noteInput && typeof reused.noteInput.focus === "function") {
                    restoreFocus = {
                        el: reused.noteInput,
                        start: reused.noteInput.selectionStart ?? null,
                        end: reused.noteInput.selectionEnd ?? null,
                    };
                }
                nextPendingCards.set(g.id, reused);
                container.appendChild(reused.card);
                continue;
            }
        }
        const card = el("article", `gate-card gate-${g.decision}`);
        const hdr = el("div", "gate-header");
        const actionLabel = g.metadata?.action ? ` · ${g.metadata.action}` : "";
        hdr.appendChild(el("strong", undefined, `${g.id} · ${g.kind}${actionLabel}`));
        hdr.appendChild(el("span", `badge gate-badge-${g.decision}`, g.decision));
        card.appendChild(hdr);
        if (g.reason) {
            card.appendChild(el("p", "gate-reason", g.reason));
        }
        card.appendChild(el("div", "gate-meta", `Run: ${g.run_id}${g.assignee ? ` · Assignee: ${g.assignee}` : ""}`));
        if (g.metadata?.intent_digest) {
            const shortDigest = g.metadata.intent_digest.slice(0, 12);
            const shortBase = (g.metadata.base_commit ?? "").slice(0, 8);
            const shortPatch = (g.metadata.patch_sha256 ?? "").slice(0, 12);
            const branchSpec = g.metadata.head_branch
                ? `${g.metadata.head_branch}${g.metadata.base_branch ? ` -> ${g.metadata.base_branch}` : ""}`
                : "";
            const parts = [`Intent: ${shortDigest}`];
            if (branchSpec)
                parts.push(`Branch: ${branchSpec}`);
            if (shortBase)
                parts.push(`Base: ${shortBase}`);
            if (shortPatch)
                parts.push(`Patch: ${shortPatch}`);
            if (g.metadata.canonical_target)
                parts.push(`Target: ${g.metadata.canonical_target}`);
            card.appendChild(el("div", "gate-meta gate-intent", parts.join(" · ")));
        }
        if (g.decision === "pending") {
            if (currentRole === "viewer") {
                card.appendChild(el("div", "gate-meta muted", "Read-only viewer role"));
                container.appendChild(card);
                continue;
            }
            const noteInput = el("input", "gate-note-input");
            noteInput.type = "text";
            noteInput.placeholder = "Resolution note (optional)";
            noteInput.setAttribute("aria-label", `Resolution note for ${g.id}`);
            const savedDraft = gateNoteDrafts.get(g.id);
            if (savedDraft !== undefined) {
                noteInput.value = savedDraft;
            }
            noteInput.addEventListener("input", () => {
                if (noteInput.value) {
                    gateNoteDrafts.set(g.id, noteInput.value);
                }
                else {
                    gateNoteDrafts.delete(g.id);
                }
            });
            const actions = el("div", "gate-actions");
            const approveBtn = el("button", "btn btn-approve", "Approve");
            approveBtn.type = "button";
            approveBtn.addEventListener("click", async () => {
                const credGen = credentialGeneration;
                try {
                    const resolved = await resolveGate(g.id, "approve", "web-reviewer", noteInput.value.trim(), getToken(), sessionCSRFToken);
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    const updatedGate = resolved && resolved.id && resolved.decision ? { ...g, ...resolved } : { ...g, decision: "approved" };
                    applyResolvedGate(updatedGate);
                    gateNoteDrafts.delete(g.id);
                    setStatusNotice(`Approved gate ${g.id}`);
                    await refreshAll();
                }
                catch (err) {
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    if (isHTTP401(err)) {
                        handleUnauthorized();
                        return;
                    }
                    setStatusNotice(`Gate approval failed: ${String(err)}`);
                }
            });
            const rejectBtn = el("button", "btn btn-reject", "Reject");
            rejectBtn.type = "button";
            rejectBtn.addEventListener("click", async () => {
                const credGen = credentialGeneration;
                try {
                    const resolved = await resolveGate(g.id, "reject", "web-reviewer", noteInput.value.trim(), getToken(), sessionCSRFToken);
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    const updatedGate = resolved && resolved.id && resolved.decision ? { ...g, ...resolved } : { ...g, decision: "rejected" };
                    applyResolvedGate(updatedGate);
                    gateNoteDrafts.delete(g.id);
                    setStatusNotice(`Rejected gate ${g.id}`);
                    await refreshAll();
                }
                catch (err) {
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    if (isHTTP401(err)) {
                        handleUnauthorized();
                        return;
                    }
                    setStatusNotice(`Gate rejection failed: ${String(err)}`);
                }
            });
            actions.appendChild(approveBtn);
            actions.appendChild(rejectBtn);
            card.appendChild(noteInput);
            card.appendChild(actions);
            nextPendingCards.set(g.id, { key: cardKey, card, noteInput });
        }
        else {
            gateNoteDrafts.delete(g.id);
            if (g.resolved_by || g.resolution_note) {
                card.appendChild(el("div", "gate-meta", `Resolved by ${g.resolved_by ?? "operator"}: ${g.resolution_note ?? ""}`));
            }
        }
        container.appendChild(card);
    }
    renderedPendingGateCards = nextPendingCards;
    if (restoreFocus) {
        restoreFocus.el.focus();
        if (restoreFocus.start !== null &&
            restoreFocus.end !== null &&
            typeof restoreFocus.el.setSelectionRange === "function") {
            restoreFocus.el.setSelectionRange(restoreFocus.start, restoreFocus.end);
        }
    }
}
function isSafeExternalURL(raw) {
    if (!raw) {
        return false;
    }
    try {
        const parsed = new URL(raw);
        return parsed.protocol === "http:" || parsed.protocol === "https:";
    }
    catch {
        return false;
    }
}
function updateSteerForm(run) {
    const form = document.getElementById("steer-form");
    const input = document.getElementById("steer-input");
    const submitBtn = form?.querySelector('button[type="submit"]');
    const isViewer = currentRole === "viewer";
    if (form) {
        form.hidden = isViewer;
    }
    const canSteer = !isViewer && Boolean(run && (run.status === "pending" || run.status === "running"));
    if (input) {
        input.disabled = !canSteer;
        if (canSteer) {
            input.placeholder = "Send mid-run checkpoint guidance (steer)…";
        }
        else if (run) {
            input.placeholder = "Run is no longer active";
        }
        else {
            input.placeholder = "Select an active run to send steer…";
        }
    }
    const isSteerPending = Boolean(run && steerInFlightKeys.has(steerPendingKey(run.id, credentialGeneration)));
    if (submitBtn) {
        submitBtn.disabled = !canSteer || isSteerPending;
    }
}
function updateCancelRunButton(run) {
    const btn = document.getElementById("cancel-run-btn");
    if (!btn) {
        return;
    }
    const canCancel = currentRole !== "viewer" && Boolean(run && (run.status === "pending" || run.status === "running"));
    const inFlight = Boolean(run && cancelInFlightKeys.has(steerPendingKey(run.id, credentialGeneration)));
    btn.hidden = !canCancel;
    btn.disabled = !canCancel || inFlight;
    if (run && canCancel) {
        btn.setAttribute("aria-label", `Cancel run ${run.id}`);
    }
}
function updatePubScopeToggle() {
    const btn = document.getElementById("pub-scope-toggle");
    if (!btn) {
        return;
    }
    btn.textContent = publicationScope === "all" ? "Scope: All Runs" : "Scope: Selected Run";
}
function renderWorkers(workers) {
    const container = document.getElementById("workers-list");
    if (!container) {
        return;
    }
    container.replaceChildren();
    if (workers.length === 0) {
        container.appendChild(el("p", "muted", "No outbound workers connected."));
        return;
    }
    for (const w of workers) {
        const card = el("article", "worker-card");
        const hdr = el("div", "gate-header");
        hdr.appendChild(el("strong", "run-id", w.id));
        hdr.appendChild(el("span", `badge status-${w.status}`, w.status));
        card.appendChild(hdr);
        card.appendChild(el("div", "gate-meta", `Slots: ${w.active_runs}/${w.max_concurrent}`));
        const labels = Object.entries(w.labels ?? {});
        if (labels.length > 0) {
            card.appendChild(el("div", "gate-meta", `Labels: ${labels.map(([k, v]) => `${k}=${v}`).join(", ")}`));
        }
        card.appendChild(el("div", "gate-meta", `Heartbeat: ${w.last_heartbeat_at}`));
        container.appendChild(card);
    }
}
function renderSchedules(schedules, loadError) {
    const container = document.getElementById("schedules-list");
    if (!container) {
        return;
    }
    container.replaceChildren();
    if (loadError) {
        container.appendChild(el("p", "muted", `Failed to load schedules: ${loadError}`));
        return;
    }
    if (schedules.length === 0) {
        container.appendChild(el("p", "muted", "No recurring schedules configured."));
        return;
    }
    for (const s of schedules) {
        const card = el("article", "schedule-card");
        const hdr = el("div", "gate-header");
        hdr.appendChild(el("strong", "run-id", s.id));
        hdr.appendChild(el("span", `badge ${s.enabled ? "badge-craft" : "badge-chore"}`, s.enabled ? "enabled" : "disabled"));
        card.appendChild(hdr);
        card.appendChild(el("div", "gate-meta", `Cron: ${s.cron} · Harness: ${s.harness}`));
        card.appendChild(el("div", "gate-meta", `Repos: ${s.repos.join(", ")}`));
        if (s.last_run_at) {
            card.appendChild(el("div", "gate-meta", `Last run: ${s.last_run_at}`));
        }
        container.appendChild(card);
    }
}
function renderPublications(pubs, loadError, showRunID = publicationScope === "all") {
    const container = document.getElementById("publications-list");
    if (!container) {
        return;
    }
    container.replaceChildren();
    if (loadError) {
        lastRenderedPublicationsScope = "";
        lastRenderedPublicationsRunId = "";
        container.appendChild(el("p", "muted", `Failed to load publications: ${loadError}`));
        return;
    }
    lastRenderedPublicationsScope = showRunID ? "all" : "run";
    lastRenderedPublicationsRunId = showRunID ? "" : selectedRunId;
    if (pubs.length === 0) {
        container.appendChild(el("p", "muted", showRunID ? "No publications recorded yet." : "No publications recorded for this run."));
        return;
    }
    if (showRunID && pubs.length >= 100) {
        container.appendChild(el("p", "muted", "Showing the 100 most recently updated publications. Select a specific run or use oap publish status --run <id> to inspect older receipts."));
    }
    for (const pub of pubs) {
        const card = el("article", `gate-card pub-${pub.state}`);
        const hdr = el("div", "gate-header");
        hdr.appendChild(el("strong", undefined, `${pub.id} · ${pub.publisher}`));
        hdr.appendChild(el("span", `badge pub-state-${pub.state}`, pub.state));
        card.appendChild(hdr);
        const branchSpec = `${pub.head_branch} -> ${pub.base_branch}`;
        const shortCommit = (pub.commit_sha || pub.base_commit || "").slice(0, 8);
        const shortIntent = (pub.intent_digest || "").slice(0, 12);
        const metaParts = [];
        if (showRunID)
            metaParts.push(`Run: ${pub.run_id}`);
        if (pub.origin_publication_id && pub.origin_publication_id !== pub.id) {
            metaParts.push(`Origin ID: ${pub.origin_publication_id}`);
        }
        metaParts.push(`Branch: ${branchSpec}`);
        if (shortCommit)
            metaParts.push(`Commit: ${shortCommit}`);
        if (shortIntent)
            metaParts.push(`Intent: ${shortIntent}`);
        if (pub.last_error)
            metaParts.push(`Last error: ${pub.last_error}`);
        card.appendChild(el("div", "gate-meta", metaParts.join(" · ")));
        const isDraftPR = pub.pr_draft ?? pub.draft ?? false;
        if (pub.pr_url) {
            if (isSafeExternalURL(pub.pr_url)) {
                const link = el("a", "pub-link", `PR ${pub.pr_id || pub.pr_url}${isDraftPR ? " (draft)" : ""}`);
                link.href = pub.pr_url;
                link.target = "_blank";
                link.rel = "noopener noreferrer";
                card.appendChild(link);
            }
            else {
                card.appendChild(el("div", "gate-meta", `PR receipt: ${pub.pr_id || pub.pr_url}${isDraftPR ? " (draft)" : ""}`));
            }
        }
        else if (pub.pr_id) {
            card.appendChild(el("div", "gate-meta", `PR receipt: ${pub.pr_id}${isDraftPR ? " (draft)" : ""}`));
        }
        if (pub.state !== "published") {
            const resumePubID = pub.origin_publication_id || pub.id;
            const origin = typeof window !== "undefined" ? window.location?.origin || "" : "";
            const serverFlag = /^https?:\/\/[A-Za-z0-9._:[\]-]+$/.test(origin) ? ` --server ${origin}` : "";
            const tokenFlag = serverFlag ? " --token-env OAP_API_TOKEN" : "";
            const pubCmdFlag = pub.publisher.trim().toLowerCase() === "command" ? " --publisher-cmd <path>" : "";
            const verifyCmdFlag = (pub.verify_runner ?? "").trim().toLowerCase() === "command" ? " --verify-runner-cmd <path>" : "";
            card.appendChild(el("div", "gate-meta", `Resume on originating host: oap publish resume --publication ${resumePubID}${serverFlag}${tokenFlag}${pubCmdFlag}${verifyCmdFlag}`));
        }
        container.appendChild(card);
    }
}
function renderBenchList(reports) {
    const list = document.getElementById("bench-list");
    if (!list) {
        return;
    }
    list.replaceChildren();
    if (reports.length === 0) {
        list.appendChild(el("p", "muted", "No benchmarks recorded yet."));
        return;
    }
    for (const rep of reports) {
        const btn = el("button", `run-item${rep.id === selectedBenchId ? " active" : ""}`);
        btn.type = "button";
        btn.addEventListener("click", () => {
            void selectBenchmark(rep.id);
        });
        const top = el("div", "run-item-top");
        top.appendChild(el("span", "run-id", rep.id));
        top.appendChild(el("span", `badge verdict-${rep.overall_verdict}`, rep.overall_verdict));
        btn.appendChild(top);
        const meta = el("div", "run-item-meta");
        meta.appendChild(el("span", "muted", `src: ${rep.source_run_id}`));
        meta.appendChild(el("span", "muted", `${rep.variants.length} arms`));
        btn.appendChild(meta);
        list.appendChild(btn);
    }
}
function renderBenchmarkComparison(rep, variantDiffs, variantDiffErrors, gatesByID) {
    const titleEl = document.getElementById("bench-title");
    const summaryEl = document.getElementById("bench-summary");
    const container = document.getElementById("bench-compare");
    if (!container) {
        return;
    }
    if (titleEl) {
        titleEl.textContent = `A/B Benchmark ${rep.id}`;
    }
    if (summaryEl) {
        const commitShort = rep.base_commit ? rep.base_commit.slice(0, 12) : "unknown";
        summaryEl.textContent = `${rep.overall_verdict} · Source: ${rep.source_run_id} @ ${commitShort}${rep.summary ? ` — ${rep.summary}` : ""}`;
    }
    container.replaceChildren();
    for (const v of rep.variants) {
        const card = el("article", "bench-card");
        const hdr = el("div", "gate-header");
        hdr.appendChild(el("strong", undefined, v.variant));
        hdr.appendChild(el("span", `badge verdict-${v.verdict}`, v.verdict));
        card.appendChild(hdr);
        const modelLabel = [v.provider, v.model].filter(Boolean).join("/") || v.harness;
        const usageText = formatUsageSummary(v.usage);
        const metaParts = [`${modelLabel} · ${v.status} (exit=${v.exit_code}, ${v.duration_ms}ms, ${v.diff_bytes}B)`];
        if (usageText) {
            metaParts.push(usageText);
        }
        card.appendChild(el("div", "gate-meta", metaParts.join(" · ")));
        if (v.summary) {
            card.appendChild(el("div", "gate-reason", v.summary));
        }
        if (v.scorers && v.scorers.length > 0) {
            const scorersBox = el("div", "bench-scorers");
            for (const sc of v.scorers) {
                scorersBox.appendChild(el("div", "muted", `${sc.scorer}: ${sc.verdict} (${sc.score.toFixed(2)})${sc.summary ? ` — ${sc.summary}` : ""}`));
            }
            card.appendChild(scorersBox);
        }
        const diffBox = el("div", "code-box bench-diff");
        const diffErr = variantDiffErrors.get(v.variant);
        const patch = variantDiffs.get(v.variant) ?? "";
        if (diffErr) {
            diffBox.appendChild(el("span", "muted", `Failed to load variant diff (${diffErr}).`));
        }
        else if (patch) {
            appendClassifiedDiffLines(diffBox, patch);
        }
        else {
            diffBox.appendChild(el("span", "muted", "No diff recorded for variant."));
        }
        card.appendChild(diffBox);
        const actions = el("div", "gate-actions");
        const inspectBtn = el("button", "btn", `Inspect Source (${rep.source_run_id})`);
        inspectBtn.type = "button";
        inspectBtn.addEventListener("click", () => {
            void selectRun(rep.source_run_id);
        });
        actions.appendChild(inspectBtn);
        const linkedGate = v.gate_id ? gatesByID.get(v.gate_id) : undefined;
        if (linkedGate && linkedGate.decision === "pending") {
            if (currentRole === "viewer") {
                actions.appendChild(el("span", "muted", `Gate ${linkedGate.id}: pending (read-only)`));
            }
            else {
                const clickedBenchId = rep.id;
                const clickedBenchGen = benchGeneration;
                const approveBtn = el("button", "btn btn-approve", "Approve Gate");
                approveBtn.type = "button";
                approveBtn.addEventListener("click", async () => {
                    const credGen = credentialGeneration;
                    try {
                        const resolved = await resolveGate(linkedGate.id, "approve", "web-reviewer", `benchmark ${clickedBenchId} (${v.variant})`, getToken(), sessionCSRFToken);
                        if (credGen !== credentialGeneration) {
                            return;
                        }
                        const updatedGate = resolved && resolved.id && resolved.decision ? { ...linkedGate, ...resolved } : { ...linkedGate, decision: "approved" };
                        applyResolvedGate(updatedGate);
                        setStatusNotice(`Approved benchmark gate ${linkedGate.id}`);
                        await refreshAll(false);
                        if (selectedBenchId === clickedBenchId && benchGeneration === clickedBenchGen) {
                            await selectBenchmark(clickedBenchId, false);
                        }
                    }
                    catch (err) {
                        if (credGen !== credentialGeneration) {
                            return;
                        }
                        if (isHTTP401(err)) {
                            handleUnauthorized();
                            return;
                        }
                        setStatusNotice(`Gate approval failed: ${String(err)}`);
                    }
                });
                const rejectBtn = el("button", "btn btn-reject", "Reject Gate");
                rejectBtn.type = "button";
                rejectBtn.addEventListener("click", async () => {
                    const credGen = credentialGeneration;
                    try {
                        const resolved = await resolveGate(linkedGate.id, "reject", "web-reviewer", `benchmark ${clickedBenchId} (${v.variant})`, getToken(), sessionCSRFToken);
                        if (credGen !== credentialGeneration) {
                            return;
                        }
                        const updatedGate = resolved && resolved.id && resolved.decision ? { ...linkedGate, ...resolved } : { ...linkedGate, decision: "rejected" };
                        applyResolvedGate(updatedGate);
                        setStatusNotice(`Rejected benchmark gate ${linkedGate.id}`);
                        await refreshAll(false);
                        if (selectedBenchId === clickedBenchId && benchGeneration === clickedBenchGen) {
                            await selectBenchmark(clickedBenchId, false);
                        }
                    }
                    catch (err) {
                        if (credGen !== credentialGeneration) {
                            return;
                        }
                        if (isHTTP401(err)) {
                            handleUnauthorized();
                            return;
                        }
                        setStatusNotice(`Gate rejection failed: ${String(err)}`);
                    }
                });
                actions.appendChild(approveBtn);
                actions.appendChild(rejectBtn);
            }
        }
        else if (v.gate_id) {
            const statusLabel = linkedGate ? `Gate ${linkedGate.id}: ${linkedGate.decision}` : `Gate ${v.gate_id}`;
            actions.appendChild(el("span", "muted", statusLabel));
        }
        card.appendChild(actions);
        container.appendChild(card);
    }
}
function sameRenderedGates(next) {
    return (next.length > 0 &&
        next.length === lastRenderedGates.length &&
        next.every((g, idx) => {
            const prev = lastRenderedGates[idx];
            return prev !== undefined && prev.id === g.id && prev.decision === g.decision;
        }));
}
export async function selectBenchmark(benchId, updateRoute = true) {
    const gen = ++benchGeneration;
    const credGen = credentialGeneration;
    const startRefreshGen = refreshGeneration;
    selectedBenchId = benchId;
    lastBenchRender = undefined;
    if (updateRoute) {
        setBenchRoute(benchId);
    }
    const container = document.getElementById("bench-compare");
    const titleEl = document.getElementById("bench-title");
    const summaryEl = document.getElementById("bench-summary");
    // Immediately clear prior benchmark actions while loading so an auth failure mid-load
    // can never leave stale operator buttons rendered for the previous benchmark.
    if (container) {
        container.replaceChildren();
    }
    if (!benchId) {
        if (titleEl) {
            titleEl.textContent = "A/B Benchmarks";
        }
        if (summaryEl) {
            summaryEl.textContent = "Select a benchmark to compare variants";
        }
        return;
    }
    const token = getToken();
    const guardBench401 = (p) => p.catch((err) => {
        if (isHTTP401(err) && gen === benchGeneration && selectedBenchId === benchId) {
            handleUnauthorized();
        }
        throw err;
    });
    try {
        const [repRes, gatesRes] = await Promise.allSettled([
            guardBench401(getBenchmark(benchId, token)),
            guardBench401(listGates(undefined, token)),
        ]);
        if (credGen !== credentialGeneration) {
            return;
        }
        if (gatesRes.status === "fulfilled") {
            gatesRes.value.forEach(enforceGateMonotonicity);
        }
        if (gen !== benchGeneration || selectedBenchId !== benchId) {
            return;
        }
        if (repRes.status !== "fulfilled") {
            throw repRes.reason;
        }
        if (gatesRes.status !== "fulfilled") {
            throw gatesRes.reason;
        }
        const rep = repRes.value;
        const gates = gatesRes.value;
        const buildEffectiveGates = () => {
            const m = new Map();
            for (const g of gates) {
                const effective = enforceGateMonotonicity(g);
                m.set(effective.id, effective);
            }
            for (const v of rep.variants) {
                if (!v.gate_id || m.has(v.gate_id)) {
                    continue;
                }
                const known = knownGates.get(v.gate_id);
                if (known) {
                    m.set(v.gate_id, enforceGateMonotonicity(known));
                }
            }
            return m;
        };
        const initialGatesByID = buildEffectiveGates();
        const initialGates = Array.from(initialGatesByID.values());
        if (!selectedRunId) {
            if ((lastRenderedGates.length === 0 || startRefreshGen === refreshGeneration) && !sameRenderedGates(initialGates)) {
                renderGates(initialGates);
            }
        }
        else if (lastRenderedGates.some((existing) => {
            const updated = initialGatesByID.get(existing.id);
            return updated !== undefined && updated.decision !== existing.decision;
        })) {
            renderGates(lastRenderedGates);
        }
        const variantDiffs = new Map();
        const variantDiffErrors = new Map();
        await Promise.all(rep.variants.map(async (v) => {
            try {
                variantDiffs.set(v.variant, await guardBench401(getBenchVariantDiff(rep.id, v.variant, token)));
            }
            catch (diffErr) {
                if (isHTTP401(diffErr)) {
                    return;
                }
                variantDiffErrors.set(v.variant, diffErr instanceof Error ? diffErr.message : String(diffErr));
            }
        }));
        if (credGen !== credentialGeneration || gen !== benchGeneration || selectedBenchId !== benchId) {
            return;
        }
        const gatesByID = buildEffectiveGates();
        if (lastRenderedGates.some((existing) => {
            const updated = gatesByID.get(existing.id);
            return updated !== undefined && updated.decision !== existing.decision;
        })) {
            renderGates(lastRenderedGates);
        }
        lastBenchRender = { rep, variantDiffs, variantDiffErrors, gatesByID };
        renderBenchmarkComparison(rep, variantDiffs, variantDiffErrors, gatesByID);
    }
    catch (err) {
        if (gen !== benchGeneration || selectedBenchId !== benchId) {
            return;
        }
        if (isHTTP401(err)) {
            handleUnauthorized();
            return;
        }
        if (titleEl) {
            titleEl.textContent = `A/B Benchmark ${benchId}`;
        }
        if (summaryEl) {
            summaryEl.textContent = "Failed to load benchmark";
        }
        if (container) {
            container.replaceChildren();
        }
        setStatusNotice(`Failed to load benchmark ${benchId}: ${String(err)}`);
    }
}
function closeEventStream() {
    if (streamAbort) {
        streamAbort.abort();
        streamAbort = null;
    }
}
function isTerminalRunStatus(status) {
    return status === "succeeded" || status === "failed" || status === "cancelled" || status === "blocked";
}
function isTerminalEventType(evType) {
    return (evType === "run.succeeded" ||
        evType === "run.completed" ||
        evType === "run.failed" ||
        evType === "run.cancelled" ||
        evType === "run.blocked" ||
        evType === "security.blocked" ||
        evType === "job.completed" ||
        evType === "job.failed" ||
        evType === "job.cancelled");
}
async function syncSelectedRunStatus(runId, controller) {
    if (controller.signal.aborted || selectedRunId !== runId) {
        return true;
    }
    try {
        const rawRun = await getRun(runId, getToken());
        if (controller.signal.aborted || selectedRunId !== runId) {
            return true;
        }
        const run = enforceRunMonotonicity(rawRun);
        const isTerminal = isTerminalRunStatus(run.status);
        if (isTerminal || !selectedRunRecord || selectedRunRecord.id !== run.id || selectedRunRecord.status !== run.status) {
            const titleEl = document.getElementById("active-run-title");
            if (titleEl) {
                titleEl.textContent = formatRunTitle(run);
            }
            selectedRunRecord = run;
            syncRunInSidebar(run);
            updateCancelRunButton(run);
            updateSteerForm(run);
        }
        if (isTerminal) {
            controller.abort();
            void refreshAll(false);
            void selectRun(runId, false);
            return true;
        }
    }
    catch (err) {
        if (isHTTP401(err) && !controller.signal.aborted && selectedRunId === runId) {
            handleUnauthorized();
            return true;
        }
        // Transient network error while probing live run status; retry on next event/reconnect.
    }
    return false;
}
function connectEventStream(runId) {
    closeEventStream();
    if (!runId) {
        return;
    }
    const controller = new AbortController();
    streamAbort = controller;
    let afterSeq = events.length > 0 ? events[events.length - 1].seq : 0;
    let pendingStatusProbeInFlight = false;
    let pendingPollTimer;
    const stopPendingPoll = () => {
        if (pendingPollTimer !== undefined) {
            clearInterval(pendingPollTimer);
            pendingPollTimer = undefined;
        }
    };
    const probePendingStatus = () => {
        if (controller.signal.aborted ||
            selectedRunId !== runId ||
            pendingStatusProbeInFlight ||
            selectedRunRecord?.id !== runId ||
            selectedRunRecord.status !== "pending") {
            return;
        }
        pendingStatusProbeInFlight = true;
        void syncSelectedRunStatus(runId, controller).finally(() => {
            pendingStatusProbeInFlight = false;
            if (selectedRunRecord?.id !== runId || selectedRunRecord.status !== "pending") {
                stopPendingPoll();
            }
        });
    };
    if (selectedRunRecord?.id === runId && selectedRunRecord.status === "pending") {
        // Poll run status while pending because worker start wakes SSE without writing an event.
        pendingPollTimer = setInterval(() => {
            if (controller.signal.aborted ||
                selectedRunId !== runId ||
                selectedRunRecord?.id !== runId ||
                selectedRunRecord.status !== "pending") {
                stopPendingPoll();
                return;
            }
            probePendingStatus();
        }, 500);
        controller.signal.addEventListener("abort", stopPendingPoll, { once: true });
    }
    const runLoop = async () => {
        while (!controller.signal.aborted && selectedRunId === runId) {
            try {
                await streamRunEvents(runId, afterSeq, getToken(), (parsed) => {
                    if (controller.signal.aborted || selectedRunId !== runId) {
                        return;
                    }
                    if (parsed.seq > afterSeq) {
                        afterSeq = parsed.seq;
                    }
                    if (!events.some((existing) => existing.seq === parsed.seq)) {
                        events.push(parsed);
                        renderTranscript();
                    }
                    if (isTerminalEventType(parsed.type)) {
                        void syncSelectedRunStatus(runId, controller);
                    }
                    else {
                        probePendingStatus();
                    }
                }, controller.signal);
            }
            catch (err) {
                if (controller.signal.aborted) {
                    return;
                }
                const msg = String(err);
                if (isHTTP401(err)) {
                    if (selectedRunId === runId) {
                        handleUnauthorized();
                    }
                    return;
                }
                if (msg.includes("HTTP 403") || msg.includes("HTTP 404")) {
                    setStatusNotice(`Live stream stopped: ${msg}`);
                    return;
                }
            }
            if (controller.signal.aborted || selectedRunId !== runId) {
                return;
            }
            if (await syncSelectedRunStatus(runId, controller)) {
                return;
            }
            if (controller.signal.aborted || selectedRunId !== runId) {
                return;
            }
            await new Promise((resolve) => {
                const timer = setTimeout(resolve, 1000);
                controller.signal.addEventListener("abort", () => {
                    clearTimeout(timer);
                    resolve();
                }, { once: true });
            });
        }
    };
    void runLoop();
}
export function resetDashboardState() {
    resetDashboardDOMAndAuth(false);
}
function resetDashboardDOMAndAuth(preserveSelections) {
    closeEventStream();
    selectGeneration++;
    benchGeneration++;
    refreshGeneration++;
    authGeneration++;
    credentialGeneration++;
    pubScopeGeneration++;
    if (!preserveSelections) {
        selectedRunId = "";
        selectedBenchId = "";
        publicationScope = "run";
        setRunRoute("");
        updatePubScopeToggle();
    }
    selectedRunRecord = undefined;
    lastBenchRender = undefined;
    lastRenderedGates = [];
    renderedPendingGateCards.clear();
    gateNoteDrafts.clear();
    lastRenderedRuns = [];
    selectLoadingRunId = "";
    selectLoadingKnownTerminal = false;
    hasConfirmedDetailsForRunId = "";
    terminalDetailsPendingRunId = "";
    lastRenderedPublicationsScope = "";
    lastRenderedPublicationsRunId = "";
    selectCompletedGeneration++;
    knownRunStates.clear();
    knownGates.clear();
    knownResolvedGates.clear();
    sessionCSRFToken = "";
    currentRole = "viewer";
    steerInFlightKeys.clear();
    cancelInFlightKeys.clear();
    events = [];
    diffText = "";
    const steerInputReset = document.getElementById("steer-input");
    if (steerInputReset) {
        steerInputReset.value = "";
    }
    const searchInputReset = document.getElementById("search-input");
    if (searchInputReset) {
        searchInputReset.value = "";
    }
    const runList = document.getElementById("run-list");
    if (runList) {
        runList.replaceChildren();
    }
    const benchList = document.getElementById("bench-list");
    if (benchList) {
        benchList.replaceChildren();
    }
    const titleEl = document.getElementById("active-run-title");
    if (titleEl) {
        titleEl.textContent = "Select a run";
    }
    const logEl = document.getElementById("transcript-view");
    if (logEl) {
        logEl.replaceChildren();
    }
    const matchBadge = document.getElementById("search-matches");
    if (matchBadge) {
        matchBadge.textContent = "0 events";
    }
    const diffEl = document.getElementById("diff-view");
    if (diffEl) {
        diffEl.replaceChildren();
    }
    const diffStats = document.getElementById("diff-stats");
    if (diffStats) {
        diffStats.textContent = "No diff captured";
    }
    const gatesEl = document.getElementById("gates-list");
    if (gatesEl) {
        gatesEl.replaceChildren();
    }
    const pubsEl = document.getElementById("publications-list");
    if (pubsEl) {
        pubsEl.replaceChildren();
    }
    const workersEl = document.getElementById("workers-list");
    if (workersEl) {
        workersEl.replaceChildren();
    }
    const schedulesEl = document.getElementById("schedules-list");
    if (schedulesEl) {
        schedulesEl.replaceChildren();
    }
    updateCancelRunButton(undefined);
    updateSteerForm(undefined);
    const authForm = document.getElementById("auth-form");
    if (authForm) {
        authForm.hidden = false;
    }
    const oidcBar = document.getElementById("oidc-auth-bar");
    if (oidcBar) {
        oidcBar.hidden = !lastOIDCLoginEnabled;
    }
    const userPill = document.getElementById("oidc-user-pill");
    if (userPill) {
        userPill.hidden = true;
        userPill.textContent = "";
    }
    const loginLink = document.getElementById("oidc-login-link");
    if (loginLink) {
        loginLink.hidden = !lastOIDCLoginEnabled;
    }
    const logoutBtn = document.getElementById("oidc-logout-btn");
    if (logoutBtn) {
        logoutBtn.hidden = true;
    }
    const benchTitle = document.getElementById("bench-title");
    if (benchTitle) {
        benchTitle.textContent = "A/B Benchmarks";
    }
    const benchSummary = document.getElementById("bench-summary");
    if (benchSummary) {
        benchSummary.textContent = "Select a benchmark to compare variants";
    }
    const benchCompare = document.getElementById("bench-compare");
    if (benchCompare) {
        benchCompare.replaceChildren();
    }
    const queueBadge = document.getElementById("queue-pill");
    if (queueBadge) {
        queueBadge.textContent = "Craft: 0 · Chore: 0 · Workers: 0";
    }
    const meatBadge = document.getElementById("meat-proxy-pill");
    if (meatBadge) {
        meatBadge.textContent = "Pending Gates: 0";
    }
}
export async function selectRun(runId, updateRoute = true, allowStaleRetry = true) {
    const prevRunId = selectedRunId;
    const gen = ++selectGeneration;
    const credGen = credentialGeneration;
    const preKnown = runId ? knownRunStates.get(runId) : undefined;
    const preKnownTerminal = preKnown && isTerminalRunStatus(preKnown.status) ? preKnown : undefined;
    const startedKnownTerminal = Boolean(preKnownTerminal);
    const preserveExistingOnError = startedKnownTerminal && runId === prevRunId && hasConfirmedDetailsForRunId === runId;
    selectLoadingRunId = runId;
    selectLoadingKnownTerminal = startedKnownTerminal;
    const scopeAtStart = publicationScope;
    const pubGen = scopeAtStart === "run" ? ++pubScopeGeneration : pubScopeGeneration;
    selectedRunId = runId;
    selectedRunRecord = undefined;
    if (runId !== prevRunId) {
        hasConfirmedDetailsForRunId = "";
        terminalDetailsPendingRunId = "";
        lastRenderedPublicationsScope = "";
        lastRenderedPublicationsRunId = "";
        events = [];
        renderTranscript();
        renderDiff("");
        if (scopeAtStart === "run") {
            renderPublications([]);
        }
        const steerInput = document.getElementById("steer-input");
        if (steerInput) {
            steerInput.value = "";
        }
    }
    // Immediately hide/disable Cancel and Steer and clear gates while loading the newly selected run
    // so clicking mid-transition can never mutate a different run.
    if (runId !== prevRunId) {
        lastRenderedGates = [];
        renderedPendingGateCards.clear();
        renderGates([]);
    }
    updateCancelRunButton(undefined);
    updateSteerForm(undefined);
    if (updateRoute) {
        setRunRoute(runId);
    }
    const token = getToken();
    const titleEl = document.getElementById("active-run-title");
    if (titleEl) {
        titleEl.textContent =
            preKnownTerminal && runId === prevRunId
                ? formatRunTitle(preKnownTerminal)
                : runId
                    ? `Run ${runId}`
                    : "Select a run";
    }
    closeEventStream();
    if (!runId) {
        selectLoadingRunId = "";
        selectLoadingKnownTerminal = false;
        hasConfirmedDetailsForRunId = "";
        terminalDetailsPendingRunId = "";
        lastRenderedPublicationsScope = "";
        lastRenderedPublicationsRunId = "";
        events = [];
        renderTranscript();
        renderDiff("");
        renderGates([]);
        if (pubGen === pubScopeGeneration && publicationScope === scopeAtStart && scopeAtStart === "run") {
            renderPublications([]);
        }
        updateCancelRunButton(undefined);
        updateSteerForm(undefined);
        return;
    }
    const guardRun401 = (p) => p.catch((err) => {
        if (isHTTP401(err) && gen === selectGeneration && selectedRunId === runId) {
            handleUnauthorized();
        }
        throw err;
    });
    try {
        let pubsError = "";
        let diffBlocked = false;
        const pubsPromise = scopeAtStart === "run"
            ? guardRun401(listRunPublications(runId, token)).catch((perr) => {
                if (isHTTP401(perr)) {
                    throw perr;
                }
                pubsError = String(perr);
                return [];
            })
            : Promise.resolve([]);
        const [runRes, evsRes, patchRes, gatesRes, pubsRes] = await Promise.allSettled([
            guardRun401(getRun(runId, token)),
            guardRun401(listRunEvents(runId, 0, token)),
            guardRun401(getRunDiff(runId, token)).catch((derr) => {
                if (String(derr).includes("HTTP 403")) {
                    diffBlocked = true;
                    return "";
                }
                throw derr;
            }),
            guardRun401(listGates(runId, token)),
            pubsPromise,
        ]);
        if (credGen !== credentialGeneration) {
            return;
        }
        if (runRes.status === "fulfilled") {
            enforceRunMonotonicity(runRes.value);
        }
        if (gen !== selectGeneration || selectedRunId !== runId) {
            return;
        }
        const settledResults = [runRes, evsRes, patchRes, gatesRes, pubsRes];
        const firstRejected = settledResults.find((res) => res.status !== "fulfilled");
        if (firstRejected && firstRejected.status === "rejected") {
            throw firstRejected.reason;
        }
        if (runRes.status !== "fulfilled" ||
            evsRes.status !== "fulfilled" ||
            patchRes.status !== "fulfilled" ||
            gatesRes.status !== "fulfilled" ||
            pubsRes.status !== "fulfilled") {
            return;
        }
        selectLoadingRunId = "";
        selectLoadingKnownTerminal = false;
        selectCompletedGeneration++;
        const rawRun = runRes.value;
        const run = enforceRunMonotonicity(rawRun);
        const wasStaleActiveForTerminal = !isTerminalRunStatus(rawRun.status) && isTerminalRunStatus(run.status);
        const needsPostTerminalReload = isTerminalRunStatus(run.status) && (wasStaleActiveForTerminal || !startedKnownTerminal);
        const evs = evsRes.value;
        const patch = patchRes.value;
        const gates = gatesRes.value;
        const pubs = pubsRes.value;
        selectedRunRecord = run;
        syncRunInSidebar(run);
        if (titleEl) {
            titleEl.textContent = formatRunTitle(run);
        }
        updateCancelRunButton(run);
        updateSteerForm(run);
        events = evs;
        renderTranscript();
        renderDiff(patch);
        if (diffBlocked || (run.status === "blocked" && !patch)) {
            const diffStats = document.getElementById("diff-stats");
            if (diffStats) {
                diffStats.textContent = "Diff blocked by host security guard";
            }
        }
        renderGates(gates);
        syncBenchmarkGates(gates);
        if (scopeAtStart === "run" && pubGen === pubScopeGeneration && publicationScope === "run") {
            if (preserveExistingOnError &&
                pubsError &&
                lastRenderedPublicationsScope === "run" &&
                lastRenderedPublicationsRunId === runId) {
                setStatusNotice(`Failed to refresh publications for run ${runId}: ${pubsError}`);
            }
            else {
                renderPublications(pubs, pubsError || undefined, false);
            }
        }
        hasConfirmedDetailsForRunId = runId;
        if (needsPostTerminalReload) {
            terminalDetailsPendingRunId = runId;
            closeEventStream();
            if (allowStaleRetry) {
                await selectRun(run.id, false, false);
            }
        }
        else {
            if (terminalDetailsPendingRunId === runId && isTerminalRunStatus(run.status)) {
                terminalDetailsPendingRunId = "";
            }
            if (run.status === "pending" || run.status === "running") {
                connectEventStream(runId);
            }
        }
    }
    catch (err) {
        if (gen !== selectGeneration || selectedRunId !== runId) {
            return;
        }
        selectLoadingRunId = "";
        selectLoadingKnownTerminal = false;
        if (isHTTP401(err)) {
            handleUnauthorized();
            return;
        }
        if (preserveExistingOnError && preKnownTerminal) {
            terminalDetailsPendingRunId = runId;
            selectedRunRecord = preKnownTerminal;
            syncRunInSidebar(preKnownTerminal);
            if (titleEl) {
                titleEl.textContent = formatRunTitle(preKnownTerminal);
            }
            updateCancelRunButton(preKnownTerminal);
            updateSteerForm(preKnownTerminal);
            if (publicationScope === "run" &&
                (lastRenderedPublicationsScope !== "run" || lastRenderedPublicationsRunId !== runId)) {
                renderPublications([], String(err), false);
            }
            setStatusNotice(`Failed to refresh run ${runId}: ${String(err)}`);
            return;
        }
        hasConfirmedDetailsForRunId = "";
        lastRenderedPublicationsScope = "";
        lastRenderedPublicationsRunId = "";
        selectedRunRecord = undefined;
        const known = knownRunStates.get(runId);
        const knownTerminal = known && isTerminalRunStatus(known.status) ? known : undefined;
        if (knownTerminal) {
            syncRunInSidebar(knownTerminal);
            if (titleEl) {
                titleEl.textContent = formatRunTitle(knownTerminal);
            }
        }
        events = [];
        renderTranscript();
        renderDiff("");
        if (!(runId && runId === prevRunId && renderedPendingGateCards.size > 0)) {
            renderGates([]);
        }
        if (pubGen === pubScopeGeneration && publicationScope === scopeAtStart && scopeAtStart === "run") {
            renderPublications([]);
        }
        updateCancelRunButton(undefined);
        updateSteerForm(undefined);
        setStatusNotice(`Failed to load run ${runId}: ${String(err)}`);
    }
}
function rerenderRoleGatedControls() {
    updateCancelRunButton(selectedRunRecord);
    updateSteerForm(selectedRunRecord);
    if (lastRenderedGates.length > 0) {
        renderGates(lastRenderedGates);
    }
    if (lastBenchRender && lastBenchRender.rep.id === selectedBenchId) {
        renderBenchmarkComparison(lastBenchRender.rep, lastBenchRender.variantDiffs, lastBenchRender.variantDiffErrors, lastBenchRender.gatesByID);
    }
}
async function syncAuthState() {
    const gen = ++authGeneration;
    const oidcBar = document.getElementById("oidc-auth-bar");
    const userPill = document.getElementById("oidc-user-pill");
    const loginLink = document.getElementById("oidc-login-link");
    const logoutBtn = document.getElementById("oidc-logout-btn");
    const authForm = document.getElementById("auth-form");
    try {
        const me = await getAuthMe(getToken());
        if (gen !== authGeneration) {
            return;
        }
        const prevRole = currentRole;
        sessionCSRFToken = me.auth_method === "session" ? (me.csrf_token ?? "") : "";
        lastOIDCLoginEnabled = Boolean(me.oidc_login_enabled);
        currentRole = me.authenticated && me.role !== "viewer" ? "operator" : "viewer";
        if (oidcBar) {
            oidcBar.hidden = !me.oidc_login_enabled && me.auth_method !== "session";
        }
        if (userPill) {
            const signedIn = me.authenticated && Boolean(me.subject);
            userPill.hidden = !signedIn;
            userPill.textContent = signedIn ? `${me.subject} (${me.auth_method} · ${currentRole})` : "";
        }
        if (loginLink) {
            loginLink.hidden = !me.oidc_login_enabled || me.authenticated;
        }
        if (logoutBtn) {
            logoutBtn.hidden = me.auth_method !== "session";
        }
        if (authForm) {
            authForm.hidden = me.auth_method === "session";
        }
        if (currentRole !== prevRole) {
            rerenderRoleGatedControls();
        }
    }
    catch {
        if (gen !== authGeneration) {
            return;
        }
        const prevRole = currentRole;
        sessionCSRFToken = "";
        currentRole = "viewer";
        if (oidcBar) {
            oidcBar.hidden = !lastOIDCLoginEnabled;
        }
        if (userPill) {
            userPill.hidden = true;
            userPill.textContent = "";
        }
        if (loginLink) {
            loginLink.hidden = !lastOIDCLoginEnabled;
        }
        if (logoutBtn) {
            logoutBtn.hidden = true;
        }
        if (authForm) {
            authForm.hidden = false;
        }
        if (currentRole !== prevRole) {
            rerenderRoleGatedControls();
        }
    }
}
export async function refreshAll(autoSelect = true) {
    const rGen = ++refreshGeneration;
    const startRunGen = selectGeneration;
    const startSelectCompletedGen = selectCompletedGeneration;
    const startRunId = selectedRunId;
    const startBenchGen = benchGeneration;
    const startBenchId = selectedBenchId;
    await syncAuthState();
    if (rGen !== refreshGeneration) {
        return;
    }
    const token = getToken();
    const scopeAtStart = publicationScope;
    let pubsPromise = Promise.resolve();
    if (scopeAtStart === "all") {
        const pubGen = ++pubScopeGeneration;
        pubsPromise = listAllPublications(token)
            .then((allPubs) => {
            if (rGen !== refreshGeneration || pubGen !== pubScopeGeneration || publicationScope !== "all") {
                return;
            }
            renderPublications(allPubs, undefined, true);
        })
            .catch((perr) => {
            if (rGen !== refreshGeneration) {
                return;
            }
            if (isHTTP401(perr)) {
                handleUnauthorized();
                return;
            }
            if (pubGen !== pubScopeGeneration || publicationScope !== "all") {
                return;
            }
            renderPublications([], String(perr), true);
        });
    }
    else if (selectedRunId &&
        selectedRunId === startRunId &&
        selectGeneration === startRunGen &&
        !selectLoadingRunId) {
        const pubGen = ++pubScopeGeneration;
        pubsPromise = listRunPublications(startRunId, token)
            .then((runPubs) => {
            if (rGen !== refreshGeneration ||
                pubGen !== pubScopeGeneration ||
                publicationScope !== "run" ||
                selectedRunId !== startRunId) {
                return;
            }
            renderPublications(runPubs, undefined, false);
        })
            .catch((perr) => {
            if (rGen !== refreshGeneration) {
                return;
            }
            if (isHTTP401(perr)) {
                handleUnauthorized();
                return;
            }
            if (pubGen !== pubScopeGeneration ||
                publicationScope !== "run" ||
                selectedRunId !== startRunId) {
                return;
            }
            if (lastRenderedPublicationsScope === "run" &&
                lastRenderedPublicationsRunId === startRunId) {
                setStatusNotice(`Failed to refresh publications for run ${startRunId}: ${String(perr)}`);
            }
            else {
                renderPublications([], String(perr), false);
            }
        });
    }
    const guardRefresh401 = (p) => p.catch((err) => {
        if (isHTTP401(err) && rGen === refreshGeneration) {
            handleUnauthorized();
        }
        throw err;
    });
    let schedulesError = "";
    const schedulesPromise = guardRefresh401(listSchedules(token)).catch((serr) => {
        if (isHTTP401(serr)) {
            throw serr;
        }
        schedulesError = String(serr);
        return [];
    });
    const benchGatesPromise = startRunId && (startBenchId || lastBenchRender)
        ? guardRefresh401(listGates(undefined, token))
        : Promise.resolve(undefined);
    const [healthRes, runsRes, workersRes, schedulesRes, gateStatsRes, allGatesRes, benchGatesRes, benchmarksRes] = await Promise.allSettled([
        guardRefresh401(fetchHealth(token)),
        guardRefresh401(listRuns(50, token)),
        guardRefresh401(listWorkers(token)),
        schedulesPromise,
        guardRefresh401(getGateStats(token)),
        guardRefresh401(listGates(startRunId || undefined, token)),
        benchGatesPromise,
        guardRefresh401(listBenchmarks(undefined, 25, token)),
    ]);
    if (rGen !== refreshGeneration) {
        return;
    }
    await pubsPromise;
    if (rGen !== refreshGeneration) {
        return;
    }
    const allResults = [healthRes, runsRes, workersRes, schedulesRes, gateStatsRes, allGatesRes, benchGatesRes, benchmarksRes];
    const firstFailed = allResults.find((res) => res.status !== "fulfilled");
    if (firstFailed && firstFailed.status === "rejected") {
        if (isHTTP401(firstFailed.reason)) {
            handleUnauthorized();
            return;
        }
        setStatusNotice(`Control plane sync warning: ${String(firstFailed.reason)}`);
        return;
    }
    if (healthRes.status !== "fulfilled" ||
        runsRes.status !== "fulfilled" ||
        workersRes.status !== "fulfilled" ||
        schedulesRes.status !== "fulfilled" ||
        gateStatsRes.status !== "fulfilled" ||
        allGatesRes.status !== "fulfilled" ||
        benchGatesRes.status !== "fulfilled" ||
        benchmarksRes.status !== "fulfilled") {
        return;
    }
    const health = healthRes.value;
    const runs = runsRes.value;
    const workers = workersRes.value;
    const schedules = schedulesRes.value;
    const gateStats = gateStatsRes.value;
    const allGates = allGatesRes.value;
    const benchGates = benchGatesRes.value;
    const benchmarks = benchmarksRes.value;
    const queueBadge = document.getElementById("queue-pill");
    if (queueBadge) {
        queueBadge.textContent = `Craft: ${health.queue.craft_queued} · Chore: ${health.queue.chore_queued} · Workers: ${workers.length}`;
    }
    const meatBadge = document.getElementById("meat-proxy-pill");
    if (meatBadge) {
        const pct = Math.round(gateStats.meat_proxy_ratio * 100);
        meatBadge.textContent = `Pending Gates: ${gateStats.pending} · meat_proxy: ${gateStats.meat_proxy_count}/${gateStats.total} (${pct}%)`;
    }
    renderWorkers(workers);
    renderSchedules(schedules, schedulesError || undefined);
    const mergedRuns = runs.map(enforceRunMonotonicity);
    if (autoSelect && !selectedRunId && !selectedBenchId && mergedRuns.length > 0) {
        await selectRun(mergedRuns[0].id);
        if (rGen !== refreshGeneration) {
            return;
        }
    }
    else {
        const selectionStable = selectLoadingRunId === "" &&
            startRunGen === selectGeneration &&
            startSelectCompletedGen === selectCompletedGeneration &&
            selectedRunId === startRunId &&
            startBenchGen === benchGeneration &&
            selectedBenchId === startBenchId;
        allGates.forEach(enforceGateMonotonicity);
        const effectiveBenchGates = (benchGates ?? allGates).map(enforceGateMonotonicity);
        if (startBenchGen === benchGeneration && selectedBenchId === startBenchId) {
            syncBenchmarkGates(effectiveBenchGates);
        }
        if (selectionStable) {
            const reconciledAllGates = allGates.map(enforceGateMonotonicity);
            if (!sameRenderedGates(reconciledAllGates)) {
                renderGates(reconciledAllGates);
            }
        }
        else if (lastRenderedGates.some((existing) => {
            const updated = knownResolvedGates.get(existing.id);
            return updated !== undefined && updated.decision !== existing.decision;
        })) {
            renderGates(lastRenderedGates);
        }
        if (selectedRunId) {
            const refreshed = mergedRuns.find((run) => run.id === selectedRunId);
            if (refreshed) {
                if (isTerminalRunStatus(refreshed.status)) {
                    const wasSelectedTerminal = selectedRunRecord !== undefined &&
                        selectedRunRecord.id === refreshed.id &&
                        isTerminalRunStatus(selectedRunRecord.status);
                    const loadingPreTerminal = selectLoadingRunId === refreshed.id && !selectLoadingKnownTerminal;
                    selectedRunRecord = refreshed;
                    const titleEl = document.getElementById("active-run-title");
                    if (titleEl) {
                        titleEl.textContent = formatRunTitle(refreshed);
                    }
                    updateCancelRunButton(refreshed);
                    updateSteerForm(refreshed);
                    closeEventStream();
                    if ((!wasSelectedTerminal && selectLoadingRunId !== refreshed.id) ||
                        loadingPreTerminal ||
                        terminalDetailsPendingRunId === refreshed.id) {
                        renderRunList(mergedRuns);
                        await selectRun(refreshed.id, false);
                        if (rGen !== refreshGeneration) {
                            return;
                        }
                    }
                }
                else if (selectionStable) {
                    selectedRunRecord = refreshed;
                    const titleEl = document.getElementById("active-run-title");
                    if (titleEl) {
                        titleEl.textContent = formatRunTitle(refreshed);
                    }
                    updateCancelRunButton(refreshed);
                    updateSteerForm(refreshed);
                }
            }
        }
    }
    renderRunList(runs.map(enforceRunMonotonicity));
    let autoPickedBench = false;
    if (autoSelect && !selectedBenchId && benchmarks.length > 0) {
        selectedBenchId = benchmarks[0].id;
        autoPickedBench = true;
    }
    renderBenchList(benchmarks);
    if (autoPickedBench && selectedBenchId) {
        await selectBenchmark(selectedBenchId, false);
    }
}
export async function init() {
    try {
        const wasmResp = await fetch("/assets/viewer.wasm");
        if (wasmResp.ok) {
            const buf = await wasmResp.arrayBuffer();
            engine = await loadWasmViewer(buf);
        }
    }
    catch {
        engine = createFallbackEngine();
    }
    const wasmPill = document.getElementById("wasm-pill");
    if (wasmPill) {
        wasmPill.textContent = engine.isWasmBacked ? "WASM Accelerated" : "JS Fallback";
    }
    const initialRunId = parseRunRoute();
    const initialBenchId = parseBenchRoute();
    selectedRunId = initialRunId;
    selectedBenchId = initialBenchId;
    const tokenInput = document.getElementById("token-input");
    if (tokenInput && getToken()) {
        tokenInput.value = getToken();
    }
    const authForm = document.getElementById("auth-form");
    authForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const tok = tokenInput?.value.trim() ?? "";
        if (tok) {
            const currentRun = selectedRunId;
            const currentBench = selectedBenchId;
            // Synchronously clear all account-scoped state and bump every generation before
            // awaiting the new credential's /auth/me and data refresh so stale panels or delayed
            // HTTP 401s from the prior credential can never remain visible or reset the new session.
            resetDashboardDOMAndAuth(true);
            sessionStorage.setItem("oap_api_token", tok);
            setStatusNotice("API token saved for session");
            await refreshAll(!currentRun && !currentBench);
            if (currentRun && selectedRunId === currentRun) {
                await selectRun(currentRun, false);
            }
            if (currentBench && selectedBenchId === currentBench) {
                await selectBenchmark(currentBench, false);
            }
        }
        else {
            sessionStorage.removeItem("oap_api_token");
            resetDashboardState();
            setStatusNotice("API token cleared");
            await refreshAll(true);
        }
    });
    const tokenClearBtn = document.getElementById("token-clear-btn");
    tokenClearBtn?.addEventListener("click", async () => {
        sessionStorage.removeItem("oap_api_token");
        if (tokenInput) {
            tokenInput.value = "";
        }
        resetDashboardState();
        setStatusNotice("API token cleared");
        await refreshAll(true);
    });
    const oidcLogoutBtn = document.getElementById("oidc-logout-btn");
    oidcLogoutBtn?.addEventListener("click", async () => {
        try {
            await logoutSession(sessionCSRFToken, getToken());
            resetDashboardState();
            setStatusNotice("Signed out cleanly");
        }
        catch (err) {
            // Preserve CSRF token and Sign Out button so the user can retry durable revocation.
            setStatusNotice(`Sign out failed: ${String(err)}`);
            return;
        }
        await refreshAll(true);
    });
    const searchInput = document.getElementById("search-input");
    searchInput?.addEventListener("input", () => renderTranscript());
    const cancelRunBtn = document.getElementById("cancel-run-btn");
    cancelRunBtn?.addEventListener("click", async () => {
        const targetRunId = selectedRunId;
        const clickGen = selectGeneration;
        const credGen = credentialGeneration;
        if (!targetRunId) {
            return;
        }
        const cancelKey = steerPendingKey(targetRunId, credGen);
        if (cancelInFlightKeys.has(cancelKey)) {
            return;
        }
        cancelInFlightKeys.add(cancelKey);
        cancelRunBtn.disabled = true;
        try {
            const res = await cancelRun(targetRunId, getToken(), sessionCSRFToken);
            if (credGen !== credentialGeneration || selectGeneration !== clickGen || selectedRunId !== targetRunId) {
                return;
            }
            const returnedRun = extractCancelRunRecord(res);
            if (returnedRun) {
                const effectiveRun = enforceRunMonotonicity(returnedRun);
                if (isTerminalRunStatus(effectiveRun.status)) {
                    selectedRunRecord = effectiveRun;
                    syncRunInSidebar(effectiveRun);
                    const titleEl = document.getElementById("active-run-title");
                    if (titleEl) {
                        titleEl.textContent = formatRunTitle(effectiveRun);
                    }
                    updateCancelRunButton(effectiveRun);
                    updateSteerForm(effectiveRun);
                    closeEventStream();
                }
            }
            const finalStatus = res.status ?? res.run?.status ?? "";
            if (res.cancel_requested || res.http_status === 202) {
                setStatusNotice(`Cancellation requested for run ${targetRunId}`);
            }
            else if (finalStatus === "cancelled") {
                setStatusNotice(`Cancelled run ${targetRunId}`);
            }
            else if (finalStatus) {
                setStatusNotice(`Run ${targetRunId} already finished (${finalStatus})`);
            }
            else {
                setStatusNotice(`Run ${targetRunId} is already in a terminal state`);
            }
            await refreshAll(false);
            if (selectedRunId === targetRunId) {
                await selectRun(targetRunId, false);
            }
        }
        catch (err) {
            if (credGen !== credentialGeneration) {
                return;
            }
            if (isHTTP401(err)) {
                handleUnauthorized();
                return;
            }
            if (selectGeneration === clickGen && selectedRunId === targetRunId) {
                setStatusNotice(`Cancel failed: ${String(err)}`);
            }
        }
        finally {
            cancelInFlightKeys.delete(cancelKey);
            if (credGen === credentialGeneration && selectedRunId === targetRunId) {
                updateCancelRunButton(selectedRunRecord);
            }
        }
    });
    const pubScopeToggle = document.getElementById("pub-scope-toggle");
    updatePubScopeToggle();
    pubScopeToggle?.addEventListener("click", async () => {
        publicationScope = publicationScope === "run" ? "all" : "run";
        const pubGen = ++pubScopeGeneration;
        const targetScope = publicationScope;
        const targetRunId = selectedRunId;
        updatePubScopeToggle();
        // Clear receipts from the previous scope immediately so unrelated runs' receipts
        // and resume commands never appear under the new scope label while loading.
        const pubList = document.getElementById("publications-list");
        if (pubList) {
            lastRenderedPublicationsScope = "";
            lastRenderedPublicationsRunId = "";
            pubList.replaceChildren(el("p", "muted", targetScope === "all" ? "Loading publications…" : "Loading run publications…"));
        }
        const tok = getToken();
        try {
            if (targetScope === "all") {
                const pubs = await listAllPublications(tok);
                if (pubGen !== pubScopeGeneration || publicationScope !== targetScope) {
                    return;
                }
                renderPublications(pubs, undefined, true);
            }
            else if (targetRunId) {
                const pubs = await listRunPublications(targetRunId, tok);
                if (pubGen !== pubScopeGeneration || publicationScope !== targetScope || selectedRunId !== targetRunId) {
                    return;
                }
                renderPublications(pubs, undefined, false);
            }
            else if (pubGen === pubScopeGeneration && publicationScope === targetScope) {
                renderPublications([], undefined, false);
            }
        }
        catch (err) {
            if (pubGen !== pubScopeGeneration || publicationScope !== targetScope || (targetScope === "run" && selectedRunId !== targetRunId)) {
                return;
            }
            const msg = String(err);
            if (isHTTP401(err)) {
                handleUnauthorized();
                return;
            }
            renderPublications([], msg, targetScope === "all");
        }
    });
    const shareBtn = document.getElementById("copy-link-btn");
    shareBtn?.addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(window.location.href);
            setStatusNotice("Copied shareable run URL");
        }
        catch {
            setStatusNotice(`Shareable URL: ${window.location.href}`);
        }
    });
    const steerForm = document.getElementById("steer-form");
    steerForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const input = document.getElementById("steer-input");
        const msg = input?.value.trim() ?? "";
        if (currentRole === "viewer" ||
            !selectedRunId ||
            !selectedRunRecord ||
            (selectedRunRecord.status !== "pending" && selectedRunRecord.status !== "running") ||
            !msg) {
            return;
        }
        const targetRunId = selectedRunId;
        const credGen = credentialGeneration;
        const submittedMsg = msg;
        const pendingKey = steerPendingKey(targetRunId, credGen);
        if (steerInFlightKeys.has(pendingKey)) {
            return;
        }
        steerInFlightKeys.add(pendingKey);
        updateSteerForm(selectedRunRecord);
        try {
            await sendSteer(targetRunId, "operator", submittedMsg, getToken(), sessionCSRFToken);
            if (credGen !== credentialGeneration || selectedRunId !== targetRunId) {
                return;
            }
            if (input && input.value.trim() === submittedMsg) {
                input.value = "";
            }
            setStatusNotice(`Steer message sent to ${targetRunId}`);
        }
        catch (err) {
            if (credGen !== credentialGeneration) {
                return;
            }
            if (isHTTP401(err)) {
                handleUnauthorized();
                return;
            }
            if (selectedRunId === targetRunId) {
                setStatusNotice(`Steer failed: ${String(err)}`);
            }
        }
        finally {
            steerInFlightKeys.delete(pendingKey);
            if (selectedRunId === targetRunId && credentialGeneration === credGen) {
                updateSteerForm(selectedRunRecord);
            }
        }
    });
    window.addEventListener("popstate", () => {
        const benchRoute = parseBenchRoute();
        const runRoute = parseRunRoute();
        if (benchRoute) {
            void selectRun("", false);
            void selectBenchmark(benchRoute, false);
        }
        else {
            void selectRun(runRoute, false);
        }
    });
    await refreshAll(true);
    if (initialRunId && selectedRunId === initialRunId) {
        await selectRun(initialRunId, false);
    }
    else if (initialBenchId && selectedBenchId === initialBenchId) {
        await selectBenchmark(initialBenchId, false);
    }
    else if (diffText) {
        renderDiff(diffText);
    }
}
if (typeof document !== "undefined") {
    void init();
}
