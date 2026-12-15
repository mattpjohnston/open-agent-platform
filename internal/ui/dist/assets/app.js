import { fetchHealth, getGateStats, getRun, getRunDiff, listGates, listRunEvents, listRuns, listWorkers, resolveGate, sendSteer, streamRunEvents, } from "./api.js";
import { createFallbackEngine, loadWasmViewer } from "./wasm.js";
let engine = createFallbackEngine();
let selectedRunId = "";
let events = [];
let streamAbort = null;
let selectGeneration = 0;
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
function setRunRoute(runId) {
    const target = runId ? `/runs/${encodeURIComponent(runId)}` : "/";
    if (window.location.pathname !== target) {
        window.history.pushState({ runId }, "", target);
    }
}
function setStatusNotice(text) {
    const banner = document.getElementById("status-notice");
    if (banner) {
        banner.textContent = text;
    }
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
        hdr.appendChild(el("strong", undefined, `${g.id} · ${g.kind}`));
        hdr.appendChild(el("span", `badge gate-badge-${g.decision}`, g.decision));
        card.appendChild(hdr);
        if (g.reason) {
            card.appendChild(el("p", "gate-reason", g.reason));
        }
        card.appendChild(el("div", "gate-meta", `Run: ${g.run_id}${g.assignee ? ` · Assignee: ${g.assignee}` : ""}`));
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
                    await resolveGate(g.id, "approve", "web-reviewer", noteInput.value.trim(), getToken());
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
                    await resolveGate(g.id, "reject", "web-reviewer", noteInput.value.trim(), getToken());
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
function closeEventStream() {
    if (streamAbort) {
        streamAbort.abort();
        streamAbort = null;
    }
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
export async function selectRun(runId) {
    const gen = ++selectGeneration;
    selectedRunId = runId;
    setRunRoute(runId);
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
        return;
    }
    try {
        const [run, evs, patch, gates] = await Promise.all([
            getRun(runId, token),
            listRunEvents(runId, 0, token),
            getRunDiff(runId, token),
            listGates(runId, token),
        ]);
        if (gen !== selectGeneration || selectedRunId !== runId) {
            return;
        }
        if (titleEl) {
            titleEl.textContent = `${run.id} · ${run.mode} · ${run.status} (${run.repo})`;
        }
        events = evs;
        renderTranscript();
        renderDiff(patch);
        renderGates(gates);
        connectEventStream(runId);
    }
    catch (err) {
        if (gen !== selectGeneration || selectedRunId !== runId) {
            return;
        }
        setStatusNotice(`Failed to load run ${runId}: ${String(err)}`);
    }
}
async function refreshAll() {
    const token = getToken();
    try {
        const [health, runs, workers, gateStats, allGates] = await Promise.all([
            fetchHealth(token),
            listRuns(50, token),
            listWorkers(token),
            getGateStats(token),
            listGates(selectedRunId || undefined, token),
        ]);
        const queueBadge = document.getElementById("queue-pill");
        if (queueBadge) {
            queueBadge.textContent = `Craft: ${health.queue.craft_queued} · Chore: ${health.queue.chore_queued} · Workers: ${workers.length}`;
        }
        const meatBadge = document.getElementById("meat-proxy-pill");
        if (meatBadge) {
            const pct = Math.round(gateStats.meat_proxy_ratio * 100);
            meatBadge.textContent = `Pending Gates: ${gateStats.pending} · meat_proxy: ${gateStats.meat_proxy_count}/${gateStats.total} (${pct}%)`;
        }
        if (!selectedRunId && runs.length > 0) {
            selectedRunId = runs[0].id;
            setRunRoute(selectedRunId);
            await selectRun(selectedRunId);
        }
        else if (selectedRunId) {
            renderGates(allGates);
        }
        renderRunList(runs);
    }
    catch (err) {
        setStatusNotice(`Control plane sync warning: ${String(err)}`);
    }
}
async function init() {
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
    selectedRunId = parseRunRoute();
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
        }
        else {
            sessionStorage.removeItem("oap_api_token");
            setStatusNotice("API token cleared");
        }
        const hadSelected = Boolean(selectedRunId);
        await refreshAll();
        if (hadSelected && selectedRunId) {
            await selectRun(selectedRunId);
        }
    });
    const tokenClearBtn = document.getElementById("token-clear-btn");
    tokenClearBtn?.addEventListener("click", async () => {
        sessionStorage.removeItem("oap_api_token");
        if (tokenInput) {
            tokenInput.value = "";
        }
        setStatusNotice("API token cleared");
        await refreshAll();
    });
    const searchInput = document.getElementById("search-input");
    searchInput?.addEventListener("input", () => renderTranscript());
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
            await sendSteer(selectedRunId, "operator", msg, getToken());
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
        void selectRun(parseRunRoute());
    });
    await refreshAll();
    if (selectedRunId) {
        await selectRun(selectedRunId);
    }
    else if (diffText) {
        renderDiff(diffText);
    }
}
if (typeof document !== "undefined") {
    void init();
}
