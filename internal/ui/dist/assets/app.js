import { cancelRun, fetchHealth, getAuthMe, getBenchmark, getBenchVariantDiff, getGateStats, getRun, getRunDiff, listBenchmarks, listGates, listRunEvents, listRunPublications, listRuns, listWorkers, logoutSession, resolveGate, sendSteer, streamRunEvents, } from "./api.js";
import { createFallbackEngine, loadWasmViewer } from "./wasm.js";
let engine = createFallbackEngine();
let selectedRunId = "";
let selectedBenchId = "";
let sessionCSRFToken = "";
let events = [];
let streamAbort = null;
let selectGeneration = 0;
let benchGeneration = 0;
let refreshGeneration = 0;
let authGeneration = 0;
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
    const container = document.getElementById("gates-list");
    if (!container) {
        return;
    }
    container.replaceChildren();
    if (gates.length === 0) {
        container.appendChild(el("p", "muted", "No gates for this scope."));
        return;
    }
    for (const g of gates) {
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
            const noteInput = el("input", "gate-note-input");
            noteInput.type = "text";
            noteInput.placeholder = "Resolution note (optional)";
            noteInput.setAttribute("aria-label", `Resolution note for ${g.id}`);
            const actions = el("div", "gate-actions");
            const approveBtn = el("button", "btn btn-approve", "Approve");
            approveBtn.type = "button";
            approveBtn.addEventListener("click", async () => {
                try {
                    await resolveGate(g.id, "approve", "web-reviewer", noteInput.value.trim(), getToken(), sessionCSRFToken);
                    setStatusNotice(`Approved gate ${g.id}`);
                    await refreshAll();
                }
                catch (err) {
                    setStatusNotice(`Gate approval failed: ${String(err)}`);
                }
            });
            const rejectBtn = el("button", "btn btn-reject", "Reject");
            rejectBtn.type = "button";
            rejectBtn.addEventListener("click", async () => {
                try {
                    await resolveGate(g.id, "reject", "web-reviewer", noteInput.value.trim(), getToken(), sessionCSRFToken);
                    setStatusNotice(`Rejected gate ${g.id}`);
                    await refreshAll();
                }
                catch (err) {
                    setStatusNotice(`Gate rejection failed: ${String(err)}`);
                }
            });
            actions.appendChild(approveBtn);
            actions.appendChild(rejectBtn);
            card.appendChild(noteInput);
            card.appendChild(actions);
        }
        else if (g.resolved_by || g.resolution_note) {
            card.appendChild(el("div", "gate-meta", `Resolved by ${g.resolved_by ?? "operator"}: ${g.resolution_note ?? ""}`));
        }
        container.appendChild(card);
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
function updateCancelRunButton(run) {
    const btn = document.getElementById("cancel-run-btn");
    if (!btn) {
        return;
    }
    const canCancel = Boolean(run && (run.status === "pending" || run.status === "running"));
    btn.hidden = !canCancel;
    btn.disabled = !canCancel;
    if (run && canCancel) {
        btn.setAttribute("aria-label", `Cancel run ${run.id}`);
    }
}
function renderPublications(pubs, loadError) {
    const container = document.getElementById("publications-list");
    if (!container) {
        return;
    }
    container.replaceChildren();
    if (loadError) {
        container.appendChild(el("p", "muted", `Failed to load publications: ${loadError}`));
        return;
    }
    if (pubs.length === 0) {
        container.appendChild(el("p", "muted", "No publications recorded for this run."));
        return;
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
        const metaParts = [`Branch: ${branchSpec}`];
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
        if (pub.state !== "published" && pub.state !== "failed") {
            card.appendChild(el("div", "gate-meta", `Resume on host: oap publish resume --publication ${pub.id}`));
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
            const approveBtn = el("button", "btn btn-approve", "Approve Gate");
            approveBtn.type = "button";
            approveBtn.addEventListener("click", async () => {
                try {
                    await resolveGate(linkedGate.id, "approve", "web-reviewer", `benchmark ${rep.id} (${v.variant})`, getToken(), sessionCSRFToken);
                    setStatusNotice(`Approved benchmark gate ${linkedGate.id}`);
                    await refreshAll(false);
                    await selectBenchmark(rep.id, false);
                }
                catch (err) {
                    setStatusNotice(`Gate approval failed: ${String(err)}`);
                }
            });
            const rejectBtn = el("button", "btn btn-reject", "Reject Gate");
            rejectBtn.type = "button";
            rejectBtn.addEventListener("click", async () => {
                try {
                    await resolveGate(linkedGate.id, "reject", "web-reviewer", `benchmark ${rep.id} (${v.variant})`, getToken(), sessionCSRFToken);
                    setStatusNotice(`Rejected benchmark gate ${linkedGate.id}`);
                    await refreshAll(false);
                    await selectBenchmark(rep.id, false);
                }
                catch (err) {
                    setStatusNotice(`Gate rejection failed: ${String(err)}`);
                }
            });
            actions.appendChild(approveBtn);
            actions.appendChild(rejectBtn);
        }
        else if (v.gate_id) {
            const statusLabel = linkedGate ? `Gate ${linkedGate.id}: ${linkedGate.decision}` : `Gate ${v.gate_id}`;
            actions.appendChild(el("span", "muted", statusLabel));
        }
        card.appendChild(actions);
        container.appendChild(card);
    }
}
export async function selectBenchmark(benchId, updateRoute = true) {
    const gen = ++benchGeneration;
    selectedBenchId = benchId;
    if (updateRoute) {
        setBenchRoute(benchId);
    }
    const container = document.getElementById("bench-compare");
    const titleEl = document.getElementById("bench-title");
    const summaryEl = document.getElementById("bench-summary");
    if (!benchId) {
        if (titleEl) {
            titleEl.textContent = "A/B Benchmarks";
        }
        if (summaryEl) {
            summaryEl.textContent = "Select a benchmark to compare variants";
        }
        if (container) {
            container.replaceChildren();
        }
        return;
    }
    const token = getToken();
    try {
        const [rep, gates] = await Promise.all([
            getBenchmark(benchId, token),
            listGates(undefined, token),
        ]);
        const variantDiffs = new Map();
        const variantDiffErrors = new Map();
        await Promise.all(rep.variants.map(async (v) => {
            try {
                variantDiffs.set(v.variant, await getBenchVariantDiff(rep.id, v.variant, token));
            }
            catch (diffErr) {
                variantDiffErrors.set(v.variant, diffErr instanceof Error ? diffErr.message : String(diffErr));
            }
        }));
        if (gen !== benchGeneration || selectedBenchId !== benchId) {
            return;
        }
        const gatesByID = new Map();
        for (const g of gates) {
            gatesByID.set(g.id, g);
        }
        renderBenchmarkComparison(rep, variantDiffs, variantDiffErrors, gatesByID);
    }
    catch (err) {
        if (gen !== benchGeneration || selectedBenchId !== benchId) {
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
        const run = await getRun(runId, getToken());
        if (controller.signal.aborted || selectedRunId !== runId) {
            return true;
        }
        if (isTerminalRunStatus(run.status)) {
            const titleEl = document.getElementById("active-run-title");
            if (titleEl) {
                const usageText = formatUsageSummary(run.usage);
                titleEl.textContent = `${run.id} · ${run.mode} · ${run.status} (${run.repo})${usageText ? ` · ${usageText}` : ""}`;
            }
            updateCancelRunButton(run);
            controller.abort();
            void refreshAll(false);
            void selectRun(runId, false);
            return true;
        }
    }
    catch {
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
                }, controller.signal);
            }
            catch (err) {
                if (controller.signal.aborted) {
                    return;
                }
                const msg = String(err);
                if (msg.includes("HTTP 401") || msg.includes("HTTP 403") || msg.includes("HTTP 404")) {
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
    closeEventStream();
    selectGeneration++;
    benchGeneration++;
    refreshGeneration++;
    authGeneration++;
    selectedRunId = "";
    selectedBenchId = "";
    sessionCSRFToken = "";
    events = [];
    diffText = "";
    setRunRoute("");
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
    updateCancelRunButton(undefined);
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
export async function selectRun(runId, updateRoute = true) {
    const gen = ++selectGeneration;
    selectedRunId = runId;
    // Immediately hide/disable Cancel while loading the newly selected run so clicking
    // mid-transition can never cancel a different run.
    updateCancelRunButton(undefined);
    if (updateRoute) {
        setRunRoute(runId);
    }
    const token = getToken();
    const titleEl = document.getElementById("active-run-title");
    if (titleEl) {
        titleEl.textContent = runId ? `Run ${runId}` : "Select a run";
    }
    closeEventStream();
    if (!runId) {
        events = [];
        renderTranscript();
        renderDiff("");
        renderGates([]);
        renderPublications([]);
        updateCancelRunButton(undefined);
        return;
    }
    try {
        let pubsError = "";
        let diffBlocked = false;
        const [run, evs, patch, gates, pubs] = await Promise.all([
            getRun(runId, token),
            listRunEvents(runId, 0, token),
            getRunDiff(runId, token).catch((derr) => {
                if (String(derr).includes("HTTP 403")) {
                    diffBlocked = true;
                    return "";
                }
                throw derr;
            }),
            listGates(runId, token),
            listRunPublications(runId, token).catch((perr) => {
                pubsError = String(perr);
                return [];
            }),
        ]);
        if (gen !== selectGeneration || selectedRunId !== runId) {
            return;
        }
        if (titleEl) {
            const usageText = formatUsageSummary(run.usage);
            titleEl.textContent = `${run.id} · ${run.mode} · ${run.status} (${run.repo})${usageText ? ` · ${usageText}` : ""}`;
        }
        updateCancelRunButton(run);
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
        renderPublications(pubs, pubsError || undefined);
        if (run.status === "pending" || run.status === "running") {
            connectEventStream(runId);
        }
    }
    catch (err) {
        if (gen !== selectGeneration || selectedRunId !== runId) {
            return;
        }
        events = [];
        renderTranscript();
        renderDiff("");
        renderGates([]);
        renderPublications([]);
        updateCancelRunButton(undefined);
        setStatusNotice(`Failed to load run ${runId}: ${String(err)}`);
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
        sessionCSRFToken = me.auth_method === "session" ? (me.csrf_token ?? "") : "";
        if (oidcBar) {
            oidcBar.hidden = !me.oidc_login_enabled && me.auth_method !== "session";
        }
        if (userPill) {
            const signedIn = me.authenticated && Boolean(me.subject);
            userPill.hidden = !signedIn;
            userPill.textContent = signedIn ? `${me.subject} (${me.auth_method})` : "";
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
    }
    catch {
        if (gen !== authGeneration) {
            return;
        }
        sessionCSRFToken = "";
    }
}
export async function refreshAll(autoSelect = true) {
    const rGen = ++refreshGeneration;
    await syncAuthState();
    if (rGen !== refreshGeneration) {
        return;
    }
    const token = getToken();
    const startRunGen = selectGeneration;
    const startRunId = selectedRunId;
    try {
        const [health, runs, workers, gateStats, allGates, benchmarks] = await Promise.all([
            fetchHealth(token),
            listRuns(50, token),
            listWorkers(token),
            getGateStats(token),
            listGates(startRunId || undefined, token),
            listBenchmarks(undefined, 25, token),
        ]);
        if (rGen !== refreshGeneration) {
            return;
        }
        const queueBadge = document.getElementById("queue-pill");
        if (queueBadge) {
            queueBadge.textContent = `Craft: ${health.queue.craft_queued} · Chore: ${health.queue.chore_queued} · Workers: ${workers.length}`;
        }
        const meatBadge = document.getElementById("meat-proxy-pill");
        if (meatBadge) {
            const pct = Math.round(gateStats.meat_proxy_ratio * 100);
            meatBadge.textContent = `Pending Gates: ${gateStats.pending} · meat_proxy: ${gateStats.meat_proxy_count}/${gateStats.total} (${pct}%)`;
        }
        if (autoSelect && !selectedRunId && !selectedBenchId && runs.length > 0) {
            await selectRun(runs[0].id);
            if (rGen !== refreshGeneration) {
                return;
            }
        }
        else if (startRunGen === selectGeneration && selectedRunId === startRunId) {
            renderGates(allGates);
        }
        renderRunList(runs);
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
    catch (err) {
        if (rGen !== refreshGeneration) {
            return;
        }
        const msg = String(err);
        if (msg.includes("HTTP 401")) {
            resetDashboardState();
            setStatusNotice("Authentication required — sign in or enter a control API token");
            return;
        }
        setStatusNotice(`Control plane sync warning: ${msg}`);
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
            sessionStorage.setItem("oap_api_token", tok);
            setStatusNotice("API token saved for session");
            const currentRun = selectedRunId;
            const currentBench = selectedBenchId;
            await refreshAll(!currentRun && !currentBench);
            if (currentRun && selectedRunId === currentRun) {
                await selectRun(currentRun, false);
            }
            else if (currentBench && selectedBenchId === currentBench) {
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
        if (!targetRunId) {
            return;
        }
        cancelRunBtn.disabled = true;
        try {
            const res = await cancelRun(targetRunId, getToken(), sessionCSRFToken);
            if (selectGeneration !== clickGen || selectedRunId !== targetRunId) {
                return;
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
            if (selectGeneration === clickGen && selectedRunId === targetRunId) {
                cancelRunBtn.disabled = false;
                setStatusNotice(`Cancel failed: ${String(err)}`);
            }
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
        if (!selectedRunId || !msg) {
            return;
        }
        try {
            await sendSteer(selectedRunId, "operator", msg, getToken(), sessionCSRFToken);
            if (input) {
                input.value = "";
            }
            setStatusNotice(`Steer message sent to ${selectedRunId}`);
        }
        catch (err) {
            setStatusNotice(`Steer failed: ${String(err)}`);
        }
    });
    window.addEventListener("popstate", () => {
        const benchRoute = parseBenchRoute();
        const runRoute = parseRunRoute();
        if (benchRoute) {
            closeEventStream();
            selectedRunId = "";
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
