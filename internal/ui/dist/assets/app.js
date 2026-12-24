import { cancelRun, createRuns, deleteSchedule, fetchHealth, getAuthMe, getBenchmark, getBenchVariantDiff, getGateStats, getRun, getRunDiff, listAllPublicationsPage, listBenchmarks, listGates, listRunEvents, listRunPublicationsPage, listRunsPage, listSchedules, listWorkers, logoutSession, resolveGate, sendSteer, setScheduleEnabled, setWorkerDraining, streamRunEvents, upsertSchedule, } from "./api.js";
import { extractAndStripPairInviteFromLocation, loadPairWasm, PairReplayCursor, } from "./pair.js";
import { createViewerTextEngine } from "./text.js";
let engine = createViewerTextEngine();
let pendingPairInvite;
const pairReplayCursor = new PairReplayCursor();
let selectedRunId = "";
let selectedRunRecord;
let selectedBenchId = "";
let lastBenchRender;
let sessionCSRFToken = "";
const AUTH_REQUIRED_NOTICE = "Authentication required — sign in or enter a control API token";
const MAX_ANCHOR_SEQ = 1_000_000_000;
const FLEET_REFRESH_INTERVAL_MS = 8000;
const RUNS_PAGE_SIZE = 50;
const PUBS_PAGE_SIZE = 20;
function isHTTP401(err) {
    return String(err).includes("HTTP 401");
}
function handleUnauthorized() {
    const needsAuthDiscovery = authSyncPending;
    sessionStorage.removeItem("oap_api_token");
    // Preserve deep-linked route and event cursor across auth failures while clearing all
    // account-scoped data, tokens, role, scope, and controls.
    publicationScope = "run";
    updatePubScopeToggle();
    resetDashboardDOMAndAuth(true);
    updateOIDCLoginLinkHref();
    setStatusNotice(AUTH_REQUIRED_NOTICE);
    if (needsAuthDiscovery) {
        authSyncPending = true;
        authOnlyRetry = true;
        startFleetPolling();
    }
}
let lastOIDCLoginEnabled = false;
let currentRole = "viewer";
let publicationScope = "run";
let lastRenderedGates = [];
let renderedPendingGateCards = new Map();
const gateNoteDrafts = new Map();
let lastRenderedRuns = [];
let lastRenderedWorkers = [];
let lastRenderedSchedules = [];
let lastRenderedSchedulesError = "";
let runFilterStatus = "";
let runFilterMode = "";
let runFilterRepo = "";
let runCursorStack = [""];
let runCurrentPageIndex = 0;
let runNextCursor = "";
let runHasMore = false;
let runListGeneration = 0;
let pubCursorStack = [""];
let pubCurrentPageIndex = 0;
let pubNextCursor = "";
let pubHasMore = false;
let pubPageNavSeq = 0;
const activePubPageNavTokens = new Set();
let launchRunReqSeq = 0;
let activeLaunchRunReq = 0;
let scheduleSubmitReqSeq = 0;
let activeScheduleSubmitReq = 0;
const workerDrainInFlight = new Set();
const scheduleActionInFlight = new Set();
let events = [];
const knownEventSeqs = new Set();
let lastVerifyEvent;
function isVerifyEventType(evType) {
    return (evType === "verify.failed" ||
        evType === "verify.finished" ||
        evType === "verify.started" ||
        evType === "verify.output");
}
export function getPendingPairInvite() {
    return pendingPairInvite;
}
export function getPairReplayCursor() {
    return pairReplayCursor;
}
function setEvents(next) {
    events = next;
    knownEventSeqs.clear();
    lastVerifyEvent = undefined;
    for (const ev of next) {
        knownEventSeqs.add(ev.seq);
        pairReplayCursor.advance(ev.seq, ev.run_id);
        if (isVerifyEventType(ev.type) && (!lastVerifyEvent || ev.seq >= lastVerifyEvent.seq)) {
            lastVerifyEvent = ev;
        }
    }
}
function appendEventIfNew(ev) {
    if (knownEventSeqs.has(ev.seq)) {
        return false;
    }
    knownEventSeqs.add(ev.seq);
    events.push(ev);
    pairReplayCursor.advance(ev.seq, ev.run_id);
    if (isVerifyEventType(ev.type) && (!lastVerifyEvent || ev.seq >= lastVerifyEvent.seq)) {
        lastVerifyEvent = ev;
    }
    return true;
}
let streamAbort = null;
let fleetPollTimer;
let fleetPollAbort = null;
let fleetPollInFlight = false;
let fleetPollGeneration = 0;
let lastRenderedMetaKey = "";
let initialRefreshPending = false;
let authSyncPending = false;
let authOnlyRetry = false;
let selectGeneration = 0;
let benchGeneration = 0;
let refreshGeneration = 0;
let authGeneration = 0;
let credentialGeneration = 0;
let pubScopeGeneration = 0;
let selectLoadingRunId = "";
let selectLoadingKnownTerminal = false;
let benchLoadingId = "";
let benchStaleRetryId = "";
let hasConfirmedDetailsForRunId = "";
let terminalDetailsPendingRunId = "";
let lastRenderedPublicationsScope = "";
let lastRenderedPublicationsRunId = "";
let selectCompletedGeneration = 0;
let targetEventSeq = 0;
let anchoredSeq = 0;
let renderedTranscriptRunId = "";
let renderedTranscriptFilter = "";
let renderedEventCount = 0;
let renderedLastEventSeq = 0;
let renderedTranscriptMatchCount = 0;
const renderedEventNodes = new Map();
let followingTail = true;
let unseenTailCount = 0;
let lastGapAfterSeq = -1;
let fleetSyncedAt;
let selectedRunSyncedAt;
let streamSyncedAt;
let fleetStale = false;
let fleetStaleReason = "";
let selectedRunStale = false;
let selectedRunRetryable = false;
let selectedRunStaleReason = "";
let streamStale = false;
let streamStaleReason = "";
let streamStopped = false;
let runNoticeActive = false;
let selectedRunStaleLabel = "";
function isConnectionStale() {
    return fleetStale || selectedRunStale || streamStale;
}
function displaySyncedAt() {
    if (selectedRunStale) {
        return selectedRunSyncedAt;
    }
    if (streamStale) {
        return streamSyncedAt ?? selectedRunSyncedAt;
    }
    if (fleetStale) {
        return fleetSyncedAt;
    }
    const stamps = [fleetSyncedAt, selectedRunSyncedAt, streamSyncedAt].filter((d) => d !== undefined);
    if (stamps.length === 0) {
        return undefined;
    }
    stamps.sort((a, b) => b.getTime() - a.getTime());
    return stamps[0];
}
function currentStaleReason() {
    const parts = [];
    if (selectedRunStale && selectedRunStaleReason) {
        parts.push(selectedRunStaleReason);
    }
    if (streamStale && streamStaleReason) {
        parts.push(streamStaleReason);
    }
    if (fleetStale && fleetStaleReason) {
        parts.push(fleetStaleReason);
    }
    return parts.join("; ") || "disconnected";
}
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
function parseEventSeqHash() {
    const hash = typeof window !== "undefined" ? (window.location?.hash ?? "") : "";
    const match = /^#seq=([1-9][0-9]{0,9})$/.exec(hash);
    if (!match) {
        return 0;
    }
    const seq = Number(match[1]);
    return Number.isSafeInteger(seq) && seq > 0 && seq <= MAX_ANCHOR_SEQ ? seq : 0;
}
function canonicalRunURL(runId, seq = 0) {
    const origin = typeof window !== "undefined" ? (window.location?.origin ?? "") : "";
    const hash = seq > 0 && seq <= MAX_ANCHOR_SEQ ? `#seq=${seq}` : "";
    return `${origin}/runs/${encodeURIComponent(runId)}${hash}`;
}
function canonicalCurrentURL() {
    const origin = typeof window !== "undefined" ? (window.location?.origin ?? "") : "";
    if (selectedRunId) {
        return canonicalRunURL(selectedRunId, anchoredSeq || targetEventSeq);
    }
    if (selectedBenchId) {
        return `${origin}/benchmarks/${encodeURIComponent(selectedBenchId)}`;
    }
    return `${origin}/`;
}
function formatClockTime(raw) {
    if (!raw) {
        return "";
    }
    const d = raw instanceof Date ? raw : new Date(raw);
    if (Number.isNaN(d.getTime())) {
        return "";
    }
    return d.toISOString().slice(11, 19);
}
function updateOIDCLoginLinkHref() {
    const loginLink = document.getElementById("oidc-login-link");
    if (!loginLink) {
        return;
    }
    const routeBench = typeof window !== "undefined" ? parseBenchRoute() : "";
    const routeRun = typeof window !== "undefined" ? parseRunRoute() : "";
    const activeBench = routeBench || (!routeRun ? selectedBenchId : "");
    const activeRun = routeRun || (!routeBench ? selectedRunId : "");
    if (activeBench) {
        loginLink.href = `/auth/login?next=${encodeURIComponent(`/benchmarks/${activeBench}`)}`;
        return;
    }
    if (activeRun) {
        const params = new URLSearchParams();
        params.set("next", `/runs/${activeRun}`);
        const seq = anchoredSeq || targetEventSeq;
        if (seq > 0) {
            params.set("seq", String(seq));
        }
        loginLink.href = `/auth/login?${params.toString()}`;
        return;
    }
    loginLink.href = "/auth/login";
}
function setRunRoute(runId, seq = 0) {
    const hash = runId && seq > 0 && seq <= MAX_ANCHOR_SEQ ? `#seq=${seq}` : "";
    const target = runId ? `/runs/${encodeURIComponent(runId)}${hash}` : "/";
    const current = `${window.location.pathname}${window.location.hash ?? ""}`;
    if (current !== target) {
        window.history.pushState({ runId, seq }, "", target);
    }
    updateOIDCLoginLinkHref();
}
function setBenchRoute(benchId) {
    const target = benchId ? `/benchmarks/${encodeURIComponent(benchId)}` : "/";
    if (window.location.pathname !== target) {
        window.history.pushState({ benchId }, "", target);
    }
    updateOIDCLoginLinkHref();
}
function setStatusNotice(text, stale = false, isRunNotice = false) {
    runNoticeActive = isRunNotice;
    const banner = document.getElementById("status-notice");
    if (banner) {
        banner.textContent = text;
        banner.className = stale ? "notice stale-banner" : "notice";
    }
}
function startFleetPolling() {
    if (fleetPollTimer !== undefined || typeof window === "undefined" || typeof window.setInterval !== "function") {
        return;
    }
    fleetPollTimer = window.setInterval(() => {
        void pollFleetTick();
    }, FLEET_REFRESH_INTERVAL_MS);
}
async function pollFleetTick() {
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        return;
    }
    if (fleetPollInFlight) {
        return;
    }
    const tok = getToken();
    const credGen = credentialGeneration;
    const refreshGenAtStart = refreshGeneration;
    const startRunListGen = runListGeneration;
    const startRunsQuery = currentRunsQuery();
    const startRunsQueryKey = runsQueryKey(startRunsQuery);
    const startRunId = selectedRunId;
    const startRunGen = selectGeneration;
    const startSelectCompletedGen = selectCompletedGeneration;
    const startBenchId = selectedBenchId;
    const startBenchGen = benchGeneration;
    const pollGen = ++fleetPollGeneration;
    const pollAbort = new AbortController();
    fleetPollAbort = pollAbort;
    fleetPollInFlight = true;
    try {
        if (authOnlyRetry) {
            await syncAuthState(pollAbort.signal);
            if (credGen === credentialGeneration && pollGen === fleetPollGeneration && !authSyncPending) {
                authOnlyRetry = false;
                stopFleetPolling();
            }
            return;
        }
        if (initialRefreshPending) {
            await refreshAll(!selectedRunId && !selectedBenchId, pollAbort.signal);
            return;
        }
        const guardPoll401 = (p) => p.catch((err) => {
            if (isHTTP401(err) &&
                credGen === credentialGeneration &&
                pollGen === fleetPollGeneration &&
                refreshGenAtStart === refreshGeneration) {
                handleUnauthorized();
            }
            throw err;
        });
        const authRetryPromise = authSyncPending ? syncAuthState(pollAbort.signal) : Promise.resolve();
        const benchGatesPromise = startRunId && (startBenchId || lastBenchRender)
            ? guardPoll401(listGates(undefined, tok, pollAbort.signal))
            : Promise.resolve(undefined);
        const [healthRes, runsRes, workersRes, gateStatsRes, gatesRes, benchGatesRes] = await Promise.allSettled([
            guardPoll401(fetchHealth(tok, pollAbort.signal)),
            guardPoll401(listRunsPage(startRunsQuery, tok, pollAbort.signal)),
            guardPoll401(listWorkers(tok, pollAbort.signal)),
            guardPoll401(getGateStats(tok, pollAbort.signal)),
            guardPoll401(listGates(startRunId || undefined, tok, pollAbort.signal)),
            benchGatesPromise,
        ]);
        if (credGen !== credentialGeneration || pollGen !== fleetPollGeneration || refreshGenAtStart !== refreshGeneration) {
            return;
        }
        if ((healthRes.status === "rejected" && isHTTP401(healthRes.reason)) ||
            (runsRes.status === "rejected" && isHTTP401(runsRes.reason)) ||
            (workersRes.status === "rejected" && isHTTP401(workersRes.reason)) ||
            (gateStatsRes.status === "rejected" && isHTTP401(gateStatsRes.reason)) ||
            (gatesRes.status === "rejected" && isHTTP401(gatesRes.reason)) ||
            (benchGatesRes.status === "rejected" && isHTTP401(benchGatesRes.reason))) {
            handleUnauthorized();
            return;
        }
        await authRetryPromise;
        if (credGen !== credentialGeneration || pollGen !== fleetPollGeneration || refreshGenAtStart !== refreshGeneration) {
            return;
        }
        if (healthRes.status === "fulfilled" && workersRes.status === "fulfilled") {
            const queueBadge = document.getElementById("queue-pill");
            if (queueBadge) {
                const drainingCount = workersRes.value.filter((w) => w.draining || w.status === "draining").length;
                const drainingSuffix = drainingCount > 0 ? ` (${drainingCount} draining)` : "";
                queueBadge.textContent = `Craft: ${healthRes.value.queue.craft_queued} · Chore: ${healthRes.value.queue.chore_queued} · Workers: ${workersRes.value.length}${drainingSuffix}`;
            }
            renderWorkers(workersRes.value);
        }
        if (gateStatsRes.status === "fulfilled") {
            const meatBadge = document.getElementById("meat-proxy-pill");
            if (meatBadge) {
                const pct = Math.round(gateStatsRes.value.meat_proxy_ratio * 100);
                meatBadge.textContent = `Pending Gates: ${gateStatsRes.value.pending} · meat_proxy: ${gateStatsRes.value.meat_proxy_count}/${gateStatsRes.value.total} (${pct}%)`;
            }
        }
        const allSettled = [healthRes, runsRes, workersRes, gateStatsRes, gatesRes, benchGatesRes];
        const firstFailed = allSettled.find((res) => res.status === "rejected");
        if (!firstFailed) {
            markFleetFresh();
        }
        else if (firstFailed.status === "rejected") {
            markFleetStale(String(firstFailed.reason));
        }
        if (gatesRes.status === "fulfilled") {
            const reconciledGates = gatesRes.value.map(enforceGateMonotonicity);
            const effectiveBenchGates = benchGatesRes.status === "fulfilled" && benchGatesRes.value !== undefined
                ? benchGatesRes.value.map(enforceGateMonotonicity)
                : reconciledGates;
            if (startBenchGen === benchGeneration && selectedBenchId === startBenchId) {
                syncBenchmarkGates(effectiveBenchGates);
            }
            const selectionStable = selectLoadingRunId === "" &&
                startRunGen === selectGeneration &&
                startSelectCompletedGen === selectCompletedGeneration &&
                selectedRunId === startRunId &&
                startBenchGen === benchGeneration &&
                selectedBenchId === startBenchId;
            if (selectionStable) {
                if (!sameRenderedGates(reconciledGates)) {
                    renderGates(reconciledGates);
                }
            }
            else if (lastRenderedGates.some((existing) => {
                const updated = knownResolvedGates.get(existing.id);
                return updated !== undefined && updated.decision !== existing.decision;
            })) {
                renderGates(lastRenderedGates);
            }
        }
        if (runsRes.status === "fulfilled") {
            const merged = runsRes.value.runs.map(enforceRunMonotonicity);
            if (startRunListGen === runListGeneration && startRunsQueryKey === currentRunsQueryKey()) {
                runNextCursor = runsRes.value.next_cursor;
                runHasMore = runsRes.value.has_more;
                renderRunList(merged);
                updateRunPaginationControls();
            }
            if (selectedRunId) {
                const cur = merged.find((r) => r.id === selectedRunId);
                if (cur) {
                    const prevStatus = selectedRunRecord?.status;
                    selectedRunRecord = cur;
                    const titleEl = document.getElementById("active-run-title");
                    if (titleEl) {
                        titleEl.textContent = formatRunTitle(cur);
                    }
                    renderSyncAndMeta();
                    renderVerifyBadge(cur);
                    updateCancelRunButton(cur);
                    updateSteerForm(cur);
                    const transitionedTerminal = (prevStatus !== undefined && !isTerminalRunStatus(prevStatus)) ||
                        (selectLoadingRunId === cur.id && !selectLoadingKnownTerminal);
                    if (transitionedTerminal && isTerminalRunStatus(cur.status) && (!selectedRunStale || selectedRunRetryable)) {
                        terminalDetailsPendingRunId = cur.id;
                        closeEventStream();
                        void selectRun(cur.id, false);
                    }
                }
            }
        }
        if (selectedRunId &&
            selectLoadingRunId === "" &&
            ((selectedRunStale && selectedRunRetryable) ||
                (terminalDetailsPendingRunId === selectedRunId && (!selectedRunStale || selectedRunRetryable)))) {
            void selectRun(selectedRunId, false);
        }
        if (selectedBenchId && benchStaleRetryId === selectedBenchId && !lastBenchRender && benchLoadingId === "") {
            void selectBenchmark(selectedBenchId, false);
        }
    }
    finally {
        if (fleetPollAbort === pollAbort) {
            fleetPollAbort = null;
        }
        if (pollGen === fleetPollGeneration) {
            fleetPollInFlight = false;
        }
    }
}
function syncConnectionBanner(wasStale) {
    const staleNow = isConnectionStale();
    const stamp = displaySyncedAt();
    if (staleNow) {
        const ageText = stamp ? ` from ${formatClockTime(stamp)}Z` : "";
        if (streamStopped && !selectedRunStale && !fleetStale) {
            setStatusNotice(`${streamStaleReason}${ageText}`, true);
        }
        else {
            const prefix = selectedRunStale && selectedRunStaleLabel
                ? `Disconnected — ${selectedRunStaleLabel}; showing stale data`
                : "Disconnected — showing stale data";
            const suffix = streamStopped || (selectedRunStale && !selectedRunRetryable) ? "" : "; reconnecting…";
            setStatusNotice(`${prefix}${ageText} (${currentStaleReason()}${suffix})`, true, selectedRunStale || streamStopped);
        }
    }
    else if (wasStale && stamp) {
        setStatusNotice(`Reconnected — synced ${formatClockTime(stamp)}Z`);
    }
    renderSyncAndMeta();
    updateCancelRunButton(selectedRunRecord);
    updateSteerForm(selectedRunRecord);
    updateOperatorManagementControls();
    if (wasStale !== staleNow && currentRole !== "viewer") {
        if (lastRenderedWorkers.length > 0) {
            renderWorkers(lastRenderedWorkers);
        }
        if (lastRenderedSchedules.length > 0 || lastRenderedSchedulesError) {
            renderSchedules(lastRenderedSchedules, lastRenderedSchedulesError || undefined);
        }
    }
}
function markFleetFresh() {
    const wasStale = isConnectionStale();
    fleetSyncedAt = new Date();
    fleetStale = false;
    fleetStaleReason = "";
    syncConnectionBanner(wasStale);
    startFleetPolling();
}
function markFleetStale(reason) {
    const wasStale = isConnectionStale();
    fleetStale = true;
    fleetStaleReason = reason;
    syncConnectionBanner(wasStale);
}
function markSelectedRunFresh(forceWasStale = false) {
    const wasStale = forceWasStale || isConnectionStale();
    selectedRunSyncedAt = new Date();
    selectedRunStale = false;
    selectedRunRetryable = false;
    selectedRunStaleReason = "";
    selectedRunStaleLabel = "";
    syncConnectionBanner(wasStale);
    startFleetPolling();
}
function markSelectedRunStale(reason, contextLabel = "", retryable = true) {
    const wasStale = isConnectionStale();
    selectedRunStale = true;
    selectedRunRetryable = retryable;
    selectedRunStaleReason = reason;
    selectedRunStaleLabel = contextLabel;
    syncConnectionBanner(wasStale);
}
function markStreamFresh(resetGap = false) {
    const wasStale = isConnectionStale();
    streamSyncedAt = new Date();
    streamStale = false;
    streamStaleReason = "";
    streamStopped = false;
    if (resetGap) {
        lastGapAfterSeq = -1;
    }
    syncConnectionBanner(wasStale);
    startFleetPolling();
}
function markStreamStale(reason, stopped = false) {
    const wasStale = isConnectionStale();
    streamStale = true;
    streamStaleReason = reason;
    streamStopped = stopped;
    syncConnectionBanner(wasStale);
}
async function copyTextLiteral(text, okNotice) {
    try {
        await navigator.clipboard.writeText(text);
        setStatusNotice(okNotice);
    }
    catch {
        setStatusNotice(`Copy failed — select manually (${text.length} chars)`);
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
    const activeRunId = typeof document !== "undefined" && document.activeElement
        ? document.activeElement.getAttribute?.("data-run-id") ?? ""
        : "";
    list.replaceChildren();
    if (runs.length === 0) {
        list.appendChild(el("p", "muted", "No runs recorded yet."));
        return;
    }
    let restoreBtn;
    for (const r of runs) {
        const isActive = r.id === selectedRunId;
        const btn = el("button", `run-item${isActive ? " active" : ""}`);
        btn.type = "button";
        btn.setAttribute("data-run-id", r.id);
        if (isActive) {
            btn.setAttribute("aria-current", "true");
        }
        if (activeRunId && activeRunId === r.id) {
            restoreBtn = btn;
        }
        btn.addEventListener("click", () => {
            void selectRun(r.id);
        });
        const top = el("div", "run-item-top");
        top.appendChild(el("span", "run-id", r.id));
        top.appendChild(el("span", `badge badge-${r.mode}`, r.mode));
        btn.appendChild(top);
        const meta = el("div", "run-item-meta");
        const workerTag = r.worker_id ? ` · ${r.worker_id}` : "";
        meta.appendChild(el("span", `status status-${r.status}`, `${r.status}${workerTag}`));
        meta.appendChild(el("span", "repo-label", r.repo));
        btn.appendChild(meta);
        list.appendChild(btn);
    }
    if (restoreBtn && typeof restoreBtn.focus === "function") {
        restoreBtn.focus({ preventScroll: true });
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
        if (existing && sameGateRecord(existing, g)) {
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
function deriveVerificationLabel(run, evs = events) {
    if (!run) {
        return { label: "", cls: "badge" };
    }
    if (run.status === "blocked") {
        return { label: "Blocked by host policy", cls: "badge verdict-FAIL" };
    }
    if (run.status === "failed" &&
        (run.summary === "verification failed" ||
            run.summary === "verification modified tracked files" ||
            run.summary === "verification violated workspace security policy")) {
        return { label: "Verification failed", cls: "badge verdict-FAIL" };
    }
    for (let i = evs.length - 1; i >= 0; i--) {
        const ev = evs[i];
        if (ev.type === "verify.failed") {
            return { label: "Verification failed", cls: "badge verdict-FAIL" };
        }
        if (ev.type === "verify.finished") {
            const code = (ev.metadata?.exit_code ?? "").trim();
            if (code === "0" || (!code && (ev.summary ?? "").includes("exited with code 0"))) {
                return { label: "Verification passed", cls: "badge verdict-PASS" };
            }
            return { label: "Verification failed", cls: "badge verdict-FAIL" };
        }
        if (ev.type === "verify.started" || ev.type === "verify.output") {
            return isTerminalRunStatus(run.status)
                ? { label: "Verification incomplete", cls: "badge verdict-AMBIGUOUS" }
                : { label: "Verification running", cls: "badge badge-chore" };
        }
    }
    return isTerminalRunStatus(run.status)
        ? { label: "Not recorded", cls: "badge" }
        : { label: "Not run", cls: "badge" };
}
function renderVerifyBadge(run) {
    const badge = document.getElementById("verify-status");
    if (!badge) {
        return;
    }
    if (!run) {
        badge.hidden = true;
        badge.textContent = "";
        return;
    }
    const info = deriveVerificationLabel(run, lastVerifyEvent ? [lastVerifyEvent] : []);
    badge.hidden = !info.label;
    badge.className = info.cls;
    badge.textContent = info.label;
}
function renderSyncAndMeta() {
    const metaEl = document.getElementById("run-meta");
    const syncEl = document.getElementById("sync-status");
    const stamp = displaySyncedAt();
    const syncedClock = stamp ? `${formatClockTime(stamp)}Z` : "";
    if (syncEl) {
        if (isConnectionStale()) {
            syncEl.textContent = syncedClock
                ? `Stale — last synced ${syncedClock} (${currentStaleReason()})`
                : "Stale — disconnected";
            syncEl.className = "muted status-stale";
        }
        else if (syncedClock) {
            syncEl.textContent = `Synced ${syncedClock}`;
            syncEl.className = "muted";
        }
        else {
            syncEl.textContent = "";
        }
    }
    if (!metaEl) {
        return;
    }
    const run = selectedRunRecord;
    if (!run) {
        lastRenderedMetaKey = "";
        metaEl.replaceChildren();
        return;
    }
    const worker = run.worker_id ? run.worker_id : "unassigned";
    const runner = run.runner ? run.runner : "—";
    const exitText = run.status === "succeeded"
        ? String(run.exit_code ?? 0)
        : isTerminalRunStatus(run.status) && typeof run.exit_code === "number" && run.exit_code !== 0
            ? String(run.exit_code)
            : "—";
    const usageStr = run.usage && (run.usage.requests || run.usage.input_tokens || run.usage.output_tokens || run.usage.estimated_usd)
        ? formatUsageSummary(run.usage)
        : "";
    const metaKey = JSON.stringify([run.id, worker, run.harness || "—", runner, exitText, run.parent_run_id ?? "", usageStr]);
    if (metaKey === lastRenderedMetaKey && metaEl.children && metaEl.children.length > 0) {
        return;
    }
    const focusedParentId = typeof document !== "undefined" && document.activeElement
        ? document.activeElement.getAttribute?.("data-parent-run-id") ?? ""
        : "";
    lastRenderedMetaKey = metaKey;
    metaEl.replaceChildren();
    metaEl.appendChild(el("span", undefined, `Worker: ${worker}`));
    metaEl.appendChild(el("span", undefined, `Harness: ${run.harness || "—"}`));
    metaEl.appendChild(el("span", undefined, `Runner: ${runner}`));
    metaEl.appendChild(el("span", undefined, `Exit: ${exitText}`));
    if (run.parent_run_id) {
        const parentBtn = el("button", "run-meta-link", `Parent: ${run.parent_run_id}`);
        parentBtn.type = "button";
        parentBtn.setAttribute("data-parent-run-id", run.parent_run_id);
        parentBtn.addEventListener("click", () => {
            void selectRun(run.parent_run_id);
        });
        metaEl.appendChild(parentBtn);
        if (focusedParentId && focusedParentId === run.parent_run_id && typeof parentBtn.focus === "function") {
            parentBtn.focus({ preventScroll: true });
        }
    }
    if (usageStr) {
        metaEl.appendChild(el("span", undefined, `Observed proxy usage: ${usageStr}`));
    }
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
function formatEventLinePlain(ev) {
    const cleanSummary = engine.stripAnsi(ev.summary ?? "");
    const ts = formatClockTime(ev.timestamp);
    const tsPrefix = ts ? `${ts} ` : "";
    return `${tsPrefix}[#${ev.seq}] ${ev.type}: ${cleanSummary}`;
}
function updateJumpLatestButton() {
    const btn = document.getElementById("jump-latest-btn");
    if (!btn) {
        return;
    }
    if (followingTail || unseenTailCount <= 0) {
        btn.hidden = true;
        btn.textContent = "Jump to latest";
    }
    else {
        btn.hidden = false;
        btn.textContent = `${unseenTailCount} new event${unseenTailCount === 1 ? "" : "s"} — Jump to latest`;
    }
}
function isScrolledNearBottom(box) {
    const sh = typeof box.scrollHeight === "number" ? box.scrollHeight : 0;
    const ch = typeof box.clientHeight === "number" ? box.clientHeight : 0;
    const st = typeof box.scrollTop === "number" ? box.scrollTop : 0;
    if (sh <= ch) {
        return true;
    }
    return sh - ch - st <= 8;
}
function buildTranscriptRow(ev) {
    const cleanSummary = engine.stripAnsi(ev.summary ?? "");
    const row = el("div", `log-line${anchoredSeq === ev.seq ? " anchored" : ""}`);
    row.setAttribute("data-seq", String(ev.seq));
    const ts = formatClockTime(ev.timestamp);
    if (ts) {
        const tsSpan = el("span", "log-ts", ts);
        tsSpan.setAttribute("title", ev.timestamp);
        row.appendChild(tsSpan);
    }
    const seqBtn = el("button", "log-seq", `[#${ev.seq}]`);
    seqBtn.type = "button";
    seqBtn.setAttribute("aria-label", `Link to event sequence ${ev.seq}`);
    seqBtn.addEventListener("click", () => {
        const prev = renderedEventNodes.get(anchoredSeq);
        if (prev) {
            prev.className = "log-line";
        }
        anchoredSeq = ev.seq;
        targetEventSeq = ev.seq;
        followingTail = false;
        row.className = "log-line anchored";
        if (selectedRunId) {
            setRunRoute(selectedRunId, ev.seq);
        }
    });
    row.appendChild(seqBtn);
    row.appendChild(el("span", "log-text", ` ${ev.type}: ${cleanSummary}`));
    return row;
}
function insertTranscriptGap(afterSeq) {
    if (lastGapAfterSeq === afterSeq) {
        return;
    }
    const logEl = document.getElementById("transcript-view");
    if (!logEl) {
        return;
    }
    const wasAtTail = followingTail && isScrolledNearBottom(logEl);
    lastGapAfterSeq = afterSeq;
    const gap = el("div", "transcript-gap", `--- connection lost; reconnecting from seq #${afterSeq} ---`);
    gap.setAttribute("role", "status");
    logEl.appendChild(gap);
    if (wasAtTail && typeof logEl.scrollHeight === "number") {
        logEl.scrollTop = logEl.scrollHeight;
    }
}
function jumpTranscriptToLatest(updateRoute) {
    const prev = renderedEventNodes.get(anchoredSeq);
    if (prev) {
        prev.className = "log-line";
    }
    anchoredSeq = 0;
    targetEventSeq = 0;
    followingTail = true;
    unseenTailCount = 0;
    if (updateRoute && selectedRunId) {
        setRunRoute(selectedRunId, 0);
    }
    const box = document.getElementById("transcript-view");
    if (box && typeof box.scrollHeight === "number") {
        box.scrollTop = box.scrollHeight;
    }
    updateJumpLatestButton();
}
function applyTranscriptAnchor(seq) {
    if (seq <= 0) {
        jumpTranscriptToLatest(false);
        return;
    }
    const prev = renderedEventNodes.get(anchoredSeq);
    if (prev) {
        prev.className = "log-line";
    }
    targetEventSeq = seq;
    anchoredSeq = 0;
    const targetRow = renderedEventNodes.get(seq);
    if (targetRow) {
        anchoredSeq = seq;
        targetRow.className = "log-line anchored";
        followingTail = false;
        if (typeof targetRow.scrollIntoView === "function") {
            targetRow.scrollIntoView({ block: "center" });
        }
    }
    updateJumpLatestButton();
}
function setTranscriptMatchBadge(needle) {
    const matchBadge = document.getElementById("search-matches");
    if (!matchBadge) {
        return;
    }
    matchBadge.textContent = needle ? `${renderedTranscriptMatchCount} matches` : `${events.length} events`;
}
function renderTranscript(forceRebuild = false) {
    const logEl = document.getElementById("transcript-view");
    const filterInput = document.getElementById("search-input");
    if (!logEl) {
        return;
    }
    const needle = (filterInput?.value ?? "").trim();
    const canAppend = !forceRebuild &&
        renderedTranscriptRunId === selectedRunId &&
        renderedTranscriptFilter === needle &&
        renderedEventCount <= events.length &&
        (renderedEventCount === 0 || events[renderedEventCount - 1]?.seq === renderedLastEventSeq);
    if (!canAppend) {
        renderedTranscriptRunId = selectedRunId;
        renderedTranscriptFilter = needle;
        renderedTranscriptMatchCount = 0;
        renderedEventNodes.clear();
        logEl.replaceChildren();
        for (const ev of events) {
            const matchText = `[#${ev.seq}] ${ev.type}: ${engine.stripAnsi(ev.summary ?? "")}`;
            const matchCount = needle ? engine.countMatches(matchText, needle) : 0;
            renderedTranscriptMatchCount += matchCount;
            if (needle && matchCount === 0) {
                continue;
            }
            const row = buildTranscriptRow(ev);
            renderedEventNodes.set(ev.seq, row);
            logEl.appendChild(row);
        }
        renderedEventCount = events.length;
        renderedLastEventSeq = events.length > 0 ? events[events.length - 1].seq : 0;
        setTranscriptMatchBadge(needle);
        if (targetEventSeq > 0) {
            const targetRow = renderedEventNodes.get(targetEventSeq);
            if (targetRow) {
                anchoredSeq = targetEventSeq;
                targetRow.className = "log-line anchored";
                followingTail = false;
                if (typeof targetRow.scrollIntoView === "function") {
                    targetRow.scrollIntoView({ block: "center" });
                }
            }
        }
        else if (followingTail && typeof logEl.scrollHeight === "number") {
            logEl.scrollTop = logEl.scrollHeight;
            unseenTailCount = 0;
        }
        updateJumpLatestButton();
        renderVerifyBadge(selectedRunRecord);
        return;
    }
    const wasAtTail = followingTail && isScrolledNearBottom(logEl);
    let appended = 0;
    for (let i = renderedEventCount; i < events.length; i++) {
        const ev = events[i];
        if (renderedEventNodes.has(ev.seq)) {
            continue;
        }
        const matchText = `[#${ev.seq}] ${ev.type}: ${engine.stripAnsi(ev.summary ?? "")}`;
        const matchCount = needle ? engine.countMatches(matchText, needle) : 0;
        renderedTranscriptMatchCount += matchCount;
        if (needle && matchCount === 0) {
            continue;
        }
        const row = buildTranscriptRow(ev);
        renderedEventNodes.set(ev.seq, row);
        logEl.appendChild(row);
        appended++;
    }
    renderedEventCount = events.length;
    renderedLastEventSeq = events.length > 0 ? events[events.length - 1].seq : 0;
    setTranscriptMatchBadge(needle);
    if (appended > 0) {
        if (targetEventSeq > 0 && anchoredSeq !== targetEventSeq) {
            const targetRow = renderedEventNodes.get(targetEventSeq);
            if (targetRow) {
                const prev = renderedEventNodes.get(anchoredSeq);
                if (prev) {
                    prev.className = "log-line";
                }
                anchoredSeq = targetEventSeq;
                targetRow.className = "log-line anchored";
                followingTail = false;
                if (typeof targetRow.scrollIntoView === "function") {
                    targetRow.scrollIntoView({ block: "center" });
                }
            }
            else if (wasAtTail && typeof logEl.scrollHeight === "number") {
                logEl.scrollTop = logEl.scrollHeight;
                unseenTailCount = 0;
            }
            else {
                followingTail = false;
                unseenTailCount += appended;
            }
        }
        else if (wasAtTail && typeof logEl.scrollHeight === "number") {
            logEl.scrollTop = logEl.scrollHeight;
            unseenTailCount = 0;
        }
        else {
            followingTail = false;
            unseenTailCount += appended;
        }
    }
    updateJumpLatestButton();
    renderVerifyBadge(selectedRunRecord);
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
            const gateAction = (g.metadata?.action ?? "").trim();
            if (gateAction === "publish") {
                card.appendChild(el("div", "gate-meta", "Authority: control server · operator (host-local publish gates remain on the publishing host)"));
            }
            else if (gateAction === "spawn") {
                const child = g.metadata?.child_run_id ? ` child=${g.metadata.child_run_id}` : "";
                card.appendChild(el("div", "gate-meta", `Authority: control server · operator${child}`));
            }
            const approveLabel = gateAction === "spawn"
                ? "Approve child execution"
                : gateAction === "publish"
                    ? "Approve publication intent"
                    : "Approve";
            const rejectLabel = gateAction === "spawn"
                ? "Reject child execution"
                : gateAction === "publish"
                    ? "Reject publication intent"
                    : "Reject";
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
            const approveBtn = el("button", "btn btn-approve", approveLabel);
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
            const rejectBtn = el("button", "btn btn-reject", rejectLabel);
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
        restoreFocus.el.focus({ preventScroll: true });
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
    const canSteer = !isConnectionStale() && !isViewer && Boolean(run && (run.status === "pending" || run.status === "running"));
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
    const canCancel = !isConnectionStale() && currentRole !== "viewer" && Boolean(run && (run.status === "pending" || run.status === "running"));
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
function currentRunsQuery() {
    return {
        limit: RUNS_PAGE_SIZE,
        cursor: runCursorStack[runCurrentPageIndex] || undefined,
        status: runFilterStatus || undefined,
        mode: runFilterMode || undefined,
        repo: runFilterRepo || undefined,
    };
}
function runsQueryKey(q) {
    return JSON.stringify([q.limit ?? RUNS_PAGE_SIZE, q.cursor ?? "", q.status ?? "", q.mode ?? "", q.repo ?? ""]);
}
function currentRunsQueryKey() {
    return runsQueryKey(currentRunsQuery());
}
function resetManagementForms() {
    const clearInput = (id) => {
        const elNode = document.getElementById(id);
        if (elNode) {
            elNode.value = "";
        }
    };
    clearInput("launch-run-repo");
    clearInput("launch-run-command");
    clearInput("launch-run-prompt");
    clearInput("launch-run-required-labels");
    const launchMode = document.getElementById("launch-run-mode");
    if (launchMode) {
        launchMode.value = "craft";
    }
    const launchHarness = document.getElementById("launch-run-harness");
    if (launchHarness) {
        launchHarness.value = "exec";
    }
    clearInput("schedule-id");
    clearInput("schedule-cron");
    clearInput("schedule-repos");
    clearInput("schedule-command");
    clearInput("schedule-labels");
    const schedHarness = document.getElementById("schedule-harness");
    if (schedHarness) {
        schedHarness.value = "exec";
    }
    const schedEnabled = document.getElementById("schedule-enabled");
    if (schedEnabled) {
        schedEnabled.checked = true;
    }
}
function resetRunPagination() {
    runCursorStack = [""];
    runCurrentPageIndex = 0;
    runNextCursor = "";
    runHasMore = false;
    updateRunPaginationControls();
}
function resetPubPagination() {
    pubCursorStack = [""];
    pubCurrentPageIndex = 0;
    pubNextCursor = "";
    pubHasMore = false;
    updatePubPaginationControls();
}
function updateRunPaginationControls() {
    const prevBtn = document.getElementById("runs-prev-btn");
    const nextBtn = document.getElementById("runs-next-btn");
    const info = document.getElementById("runs-page-info");
    if (prevBtn) {
        prevBtn.disabled = runCurrentPageIndex <= 0;
    }
    if (nextBtn) {
        nextBtn.disabled = !runHasMore || !runNextCursor;
    }
    if (info) {
        info.textContent = `Page ${runCurrentPageIndex + 1}`;
    }
}
function updatePubPaginationControls() {
    const prevBtn = document.getElementById("pubs-prev-btn");
    const nextBtn = document.getElementById("pubs-next-btn");
    const info = document.getElementById("pubs-page-info");
    if (prevBtn) {
        prevBtn.disabled = pubCurrentPageIndex <= 0;
    }
    if (nextBtn) {
        nextBtn.disabled = !pubHasMore || !pubNextCursor;
    }
    if (info) {
        info.textContent = `Page ${pubCurrentPageIndex + 1}`;
    }
}
function updateOperatorManagementControls() {
    const isViewer = currentRole === "viewer";
    const launchPanel = document.getElementById("launch-run-panel");
    if (launchPanel) {
        launchPanel.hidden = isViewer;
    }
    const launchSubmit = document.getElementById("launch-run-submit-btn");
    if (launchSubmit) {
        launchSubmit.disabled = isViewer || isConnectionStale() || activeLaunchRunReq !== 0;
    }
    const scheduleForm = document.getElementById("schedule-form");
    if (scheduleForm) {
        scheduleForm.hidden = isViewer;
    }
    const scheduleSubmit = document.getElementById("schedule-submit-btn");
    if (scheduleSubmit) {
        scheduleSubmit.disabled = isViewer || isConnectionStale() || activeScheduleSubmitReq !== 0;
    }
}
export function parseCommandArgs(raw) {
    const args = [];
    let cur = "";
    let inToken = false;
    let quote = "";
    for (let i = 0; i < raw.length; i++) {
        const ch = raw[i];
        if (quote !== "") {
            if (ch === "\\" && quote === '"' && i + 1 < raw.length) {
                const next = raw[i + 1];
                if (next === '"' || next === "\\") {
                    i++;
                    cur += next;
                    inToken = true;
                    continue;
                }
            }
            if (ch === quote) {
                quote = "";
            }
            else {
                cur += ch;
                inToken = true;
            }
            continue;
        }
        if (ch === "'" || ch === '"') {
            quote = ch;
            inToken = true;
        }
        else if (ch === "\\" && i + 1 < raw.length) {
            i++;
            cur += raw[i];
            inToken = true;
        }
        else if (/\s/.test(ch)) {
            if (inToken) {
                args.push(cur);
                cur = "";
                inToken = false;
            }
        }
        else {
            cur += ch;
            inToken = true;
        }
    }
    if (quote !== "") {
        return { args: [], error: "unclosed quote in command" };
    }
    if (inToken) {
        args.push(cur);
    }
    return { args };
}
function parseRepoList(raw) {
    return raw
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
}
function parseKeyValueList(raw) {
    const trimmed = raw.trim();
    if (!trimmed) {
        return {};
    }
    const out = {};
    for (const entry of trimmed.split(",")) {
        const part = entry.trim();
        if (!part) {
            continue;
        }
        const eq = part.indexOf("=");
        if (eq <= 0 || eq === part.length - 1) {
            return { error: `invalid label "${part}" (expected key=value)` };
        }
        const k = part.slice(0, eq).trim();
        const v = part.slice(eq + 1).trim();
        if (!k || !v) {
            return { error: `invalid label "${part}" (expected key=value)` };
        }
        out[k] = v;
    }
    return { map: Object.keys(out).length > 0 ? out : undefined };
}
async function loadRunsPage(pageIndex, cursorForPage) {
    const gen = ++runListGeneration;
    const credGen = credentialGeneration;
    const targetIndex = Math.max(0, pageIndex);
    const nextStack = runCursorStack.slice(0, targetIndex + 1);
    if (targetIndex === 0) {
        nextStack[0] = "";
    }
    else if (cursorForPage !== undefined) {
        nextStack[targetIndex] = cursorForPage;
    }
    const cursor = nextStack[targetIndex] ?? "";
    try {
        const page = await listRunsPage({
            limit: RUNS_PAGE_SIZE,
            cursor: cursor || undefined,
            status: runFilterStatus || undefined,
            mode: runFilterMode || undefined,
            repo: runFilterRepo || undefined,
        }, getToken());
        if (gen !== runListGeneration || credGen !== credentialGeneration) {
            return;
        }
        // Bump generation on commit as well so any fleet poll or refresh started mid-navigation
        // with the previous page's cursor is deterministically discarded.
        runListGeneration++;
        runCursorStack = nextStack;
        runCurrentPageIndex = targetIndex;
        runNextCursor = page.next_cursor;
        runHasMore = page.has_more;
        renderRunList(page.runs.map(enforceRunMonotonicity));
        updateRunPaginationControls();
    }
    catch (err) {
        if (gen !== runListGeneration || credGen !== credentialGeneration) {
            return;
        }
        if (isHTTP401(err)) {
            handleUnauthorized();
            return;
        }
        setStatusNotice(`Failed to load runs: ${String(err)}`);
    }
}
async function loadPublicationsPage(pageIndex, cursorForPage, isExplicitPageNav = false) {
    const pubGen = ++pubScopeGeneration;
    const credGen = credentialGeneration;
    const targetScope = publicationScope;
    const targetRunId = selectedRunId;
    const targetIndex = Math.max(0, pageIndex);
    const nextStack = pubCursorStack.slice(0, targetIndex + 1);
    if (targetIndex === 0) {
        nextStack[0] = "";
    }
    else if (cursorForPage !== undefined) {
        nextStack[targetIndex] = cursorForPage;
    }
    const cursor = nextStack[targetIndex] ?? "";
    const pubList = document.getElementById("publications-list");
    if (pubList) {
        lastRenderedPublicationsScope = "";
        lastRenderedPublicationsRunId = "";
        pubList.replaceChildren(el("p", "muted", targetScope === "all" ? "Loading publications…" : "Loading run publications…"));
    }
    const tok = getToken();
    const navToken = isExplicitPageNav ? ++pubPageNavSeq : 0;
    if (navToken !== 0) {
        activePubPageNavTokens.add(navToken);
    }
    try {
        let page;
        if (targetScope === "all") {
            page = await listAllPublicationsPage({ limit: PUBS_PAGE_SIZE, cursor: cursor || undefined }, tok);
            if (pubGen !== pubScopeGeneration || credGen !== credentialGeneration || publicationScope !== targetScope) {
                return;
            }
        }
        else if (targetRunId) {
            page = await listRunPublicationsPage(targetRunId, { limit: PUBS_PAGE_SIZE, cursor: cursor || undefined }, tok);
            if (pubGen !== pubScopeGeneration ||
                credGen !== credentialGeneration ||
                publicationScope !== targetScope ||
                selectedRunId !== targetRunId) {
                return;
            }
        }
        else {
            page = { publications: [], next_cursor: "", has_more: false };
        }
        // Bump generation on commit so any refresh started mid-navigation with the prior cursor
        // cannot overwrite the explicitly navigated publication page.
        pubScopeGeneration++;
        pubCursorStack = nextStack;
        pubCurrentPageIndex = targetIndex;
        pubNextCursor = page.next_cursor;
        pubHasMore = page.has_more;
        renderPublications(page.publications, undefined, targetScope === "all");
        updatePubPaginationControls();
    }
    catch (err) {
        if (pubGen !== pubScopeGeneration ||
            credGen !== credentialGeneration ||
            publicationScope !== targetScope ||
            (targetScope === "run" && selectedRunId !== targetRunId)) {
            return;
        }
        if (isHTTP401(err)) {
            handleUnauthorized();
            return;
        }
        renderPublications([], String(err), targetScope === "all");
        updatePubPaginationControls();
    }
    finally {
        if (navToken !== 0) {
            activePubPageNavTokens.delete(navToken);
        }
    }
}
function renderWorkers(workers) {
    lastRenderedWorkers = [...workers];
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
        const isDraining = Boolean(w.draining || w.status === "draining");
        const statusLabel = isDraining ? "draining" : w.status;
        const card = el("article", "worker-card");
        const hdr = el("div", "gate-header");
        hdr.appendChild(el("strong", "run-id", w.id));
        hdr.appendChild(el("span", `badge status-${statusLabel}`, statusLabel));
        card.appendChild(hdr);
        card.appendChild(el("div", "gate-meta", `Slots: ${w.active_runs}/${w.max_concurrent}`));
        const labels = Object.entries(w.labels ?? {});
        if (labels.length > 0) {
            card.appendChild(el("div", "gate-meta", `Labels: ${labels.map(([k, v]) => `${k}=${v}`).join(", ")}`));
        }
        card.appendChild(el("div", "gate-meta", `Heartbeat: ${w.last_heartbeat_at}`));
        if (currentRole !== "viewer") {
            const actions = el("div", "gate-actions");
            const drainBtn = el("button", `btn ${isDraining ? "btn-approve" : "btn-reject"}`, isDraining ? "Undrain" : "Drain");
            drainBtn.type = "button";
            drainBtn.setAttribute("data-worker-drain-id", w.id);
            const pendingKey = steerPendingKey(w.id, credentialGeneration);
            drainBtn.disabled = isConnectionStale() || workerDrainInFlight.has(pendingKey);
            drainBtn.addEventListener("click", async () => {
                const credGen = credentialGeneration;
                const key = steerPendingKey(w.id, credGen);
                if (workerDrainInFlight.has(key) || currentRole === "viewer") {
                    return;
                }
                workerDrainInFlight.add(key);
                drainBtn.disabled = true;
                try {
                    const updated = await setWorkerDraining(w.id, !isDraining, getToken(), sessionCSRFToken);
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    setStatusNotice(`${updated.draining ? "Draining" : "Undrained"} worker ${updated.id}`);
                    await refreshAll(false);
                }
                catch (err) {
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    if (isHTTP401(err)) {
                        handleUnauthorized();
                        return;
                    }
                    setStatusNotice(`Worker ${isDraining ? "undrain" : "drain"} failed: ${String(err)}`);
                }
                finally {
                    workerDrainInFlight.delete(key);
                    if (credGen === credentialGeneration) {
                        renderWorkers(lastRenderedWorkers);
                    }
                }
            });
            actions.appendChild(drainBtn);
            card.appendChild(actions);
        }
        container.appendChild(card);
    }
}
function renderSchedules(schedules, loadError) {
    lastRenderedSchedules = [...schedules];
    lastRenderedSchedulesError = loadError ?? "";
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
        if (Array.isArray(s.command) && s.command.length > 0) {
            card.appendChild(el("div", "gate-meta", `Command: ${s.command.join(" ")}`));
        }
        if (s.last_run_at) {
            card.appendChild(el("div", "gate-meta", `Last run: ${s.last_run_at}`));
        }
        if (currentRole !== "viewer") {
            const actions = el("div", "gate-actions");
            const key = steerPendingKey(s.id, credentialGeneration);
            const toggleBtn = el("button", `btn ${s.enabled ? "btn-accent" : "btn-approve"}`, s.enabled ? "Pause" : "Resume");
            toggleBtn.type = "button";
            toggleBtn.setAttribute("data-schedule-toggle-id", s.id);
            toggleBtn.disabled = isConnectionStale() || scheduleActionInFlight.has(key);
            toggleBtn.addEventListener("click", async () => {
                const credGen = credentialGeneration;
                const actionKey = steerPendingKey(s.id, credGen);
                if (scheduleActionInFlight.has(actionKey) || currentRole === "viewer") {
                    return;
                }
                scheduleActionInFlight.add(actionKey);
                toggleBtn.disabled = true;
                try {
                    const nextEnabled = !s.enabled;
                    await setScheduleEnabled(s.id, nextEnabled, getToken(), sessionCSRFToken);
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    setStatusNotice(`${nextEnabled ? "Resumed" : "Paused"} schedule ${s.id}`);
                    await refreshAll(false);
                }
                catch (err) {
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    if (isHTTP401(err)) {
                        handleUnauthorized();
                        return;
                    }
                    setStatusNotice(`Schedule update failed: ${String(err)}`);
                    if (String(err).includes("HTTP 404")) {
                        await refreshAll(false);
                    }
                }
                finally {
                    scheduleActionInFlight.delete(actionKey);
                    if (credGen === credentialGeneration) {
                        renderSchedules(lastRenderedSchedules, lastRenderedSchedulesError || undefined);
                    }
                }
            });
            const deleteBtn = el("button", "btn btn-reject", "Delete");
            deleteBtn.type = "button";
            deleteBtn.setAttribute("data-schedule-delete-id", s.id);
            deleteBtn.disabled = isConnectionStale() || scheduleActionInFlight.has(key);
            deleteBtn.addEventListener("click", async () => {
                const credGen = credentialGeneration;
                const actionKey = steerPendingKey(s.id, credGen);
                if (scheduleActionInFlight.has(actionKey) || currentRole === "viewer") {
                    return;
                }
                scheduleActionInFlight.add(actionKey);
                deleteBtn.disabled = true;
                try {
                    await deleteSchedule(s.id, getToken(), sessionCSRFToken);
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    setStatusNotice(`Deleted schedule ${s.id}`);
                    await refreshAll(false);
                }
                catch (err) {
                    if (credGen !== credentialGeneration) {
                        return;
                    }
                    if (isHTTP401(err)) {
                        handleUnauthorized();
                        return;
                    }
                    setStatusNotice(`Schedule delete failed: ${String(err)}`);
                }
                finally {
                    scheduleActionInFlight.delete(actionKey);
                    if (credGen === credentialGeneration) {
                        renderSchedules(lastRenderedSchedules, lastRenderedSchedulesError || undefined);
                    }
                }
            });
            actions.appendChild(toggleBtn);
            actions.appendChild(deleteBtn);
            card.appendChild(actions);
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
            const resumeCmd = `oap publish resume --publication ${resumePubID}${serverFlag}${tokenFlag}${pubCmdFlag}${verifyCmdFlag}`;
            card.appendChild(el("div", "gate-meta resume-cmd", `Resume on originating host: ${resumeCmd}`));
            const copyActions = el("div", "gate-actions");
            const copyCmdBtn = el("button", "btn", "Copy command");
            copyCmdBtn.type = "button";
            copyCmdBtn.addEventListener("click", () => {
                void copyTextLiteral(resumeCmd, "Copied publish resume command");
            });
            copyActions.appendChild(copyCmdBtn);
            card.appendChild(copyActions);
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
    const savedDiffScroll = new Map();
    if (container.children) {
        for (const cardNode of Array.from(container.children)) {
            const existingDiff = cardNode.querySelector?.("[data-bench-variant]");
            const variantName = existingDiff?.getAttribute?.("data-bench-variant");
            if (existingDiff && variantName) {
                savedDiffScroll.set(variantName, {
                    top: existingDiff.scrollTop ?? 0,
                    left: existingDiff.scrollLeft ?? 0,
                });
            }
        }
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
        diffBox.setAttribute("data-bench-variant", v.variant);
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
        const prevScroll = savedDiffScroll.get(v.variant);
        if (prevScroll) {
            diffBox.scrollTop = prevScroll.top;
            diffBox.scrollLeft = prevScroll.left;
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
function sameGateRecord(a, b) {
    return (a.id === b.id &&
        a.decision === b.decision &&
        (a.assignee ?? "") === (b.assignee ?? "") &&
        (a.reason ?? "") === (b.reason ?? "") &&
        (a.resolved_by ?? "") === (b.resolved_by ?? "") &&
        (a.resolution_note ?? "") === (b.resolution_note ?? ""));
}
function sameRenderedGates(next) {
    return (next.length > 0 &&
        next.length === lastRenderedGates.length &&
        next.every((g, idx) => {
            const prev = lastRenderedGates[idx];
            return prev !== undefined && sameGateRecord(prev, g);
        }));
}
export async function selectBenchmark(benchId, updateRoute = true, signal) {
    const gen = ++benchGeneration;
    const credGen = credentialGeneration;
    const startRefreshGen = refreshGeneration;
    selectedBenchId = benchId;
    benchLoadingId = benchId;
    if (benchStaleRetryId === benchId) {
        benchStaleRetryId = "";
    }
    lastBenchRender = undefined;
    if (updateRoute) {
        setBenchRoute(benchId);
    }
    else {
        updateOIDCLoginLinkHref();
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
        if (isHTTP401(err) && gen === benchGeneration && selectedBenchId === benchId && !signal?.aborted) {
            handleUnauthorized();
        }
        throw err;
    });
    try {
        const [repRes, gatesRes] = await Promise.allSettled([
            guardBench401(getBenchmark(benchId, token, signal)),
            guardBench401(listGates(undefined, token, signal)),
        ]);
        if (credGen !== credentialGeneration || signal?.aborted) {
            return;
        }
        if (gatesRes.status === "fulfilled") {
            gatesRes.value.forEach(enforceGateMonotonicity);
        }
        if (gen !== benchGeneration || selectedBenchId !== benchId || signal?.aborted) {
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
                variantDiffs.set(v.variant, await guardBench401(getBenchVariantDiff(rep.id, v.variant, token, signal)));
            }
            catch (diffErr) {
                if (isHTTP401(diffErr) || signal?.aborted) {
                    return;
                }
                variantDiffErrors.set(v.variant, diffErr instanceof Error ? diffErr.message : String(diffErr));
            }
        }));
        if (credGen !== credentialGeneration || gen !== benchGeneration || selectedBenchId !== benchId || signal?.aborted) {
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
        const banner = document.getElementById("status-notice");
        if (banner?.textContent?.startsWith(`Failed to load benchmark ${benchId}: `)) {
            setStatusNotice("");
        }
    }
    catch (err) {
        if (gen !== benchGeneration || selectedBenchId !== benchId || signal?.aborted) {
            return;
        }
        if (isHTTP401(err)) {
            handleUnauthorized();
            return;
        }
        const msg = String(err);
        if (!msg.includes("HTTP 403") && !msg.includes("HTTP 404")) {
            benchStaleRetryId = benchId;
            startFleetPolling();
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
        setStatusNotice(`Failed to load benchmark ${benchId}: ${msg}`);
    }
    finally {
        if (gen === benchGeneration) {
            benchLoadingId = "";
        }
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
        const workerChanged = (selectedRunRecord?.worker_id ?? "") !== (run.worker_id ?? "");
        const updatedChanged = (selectedRunRecord?.updated_at ?? "") !== (run.updated_at ?? "");
        if (isTerminal || !selectedRunRecord || selectedRunRecord.id !== run.id || selectedRunRecord.status !== run.status || workerChanged || updatedChanged) {
            const titleEl = document.getElementById("active-run-title");
            if (titleEl) {
                titleEl.textContent = formatRunTitle(run);
            }
            selectedRunRecord = run;
            syncRunInSidebar(run);
            updateCancelRunButton(run);
            updateSteerForm(run);
            renderVerifyBadge(run);
        }
        markSelectedRunFresh();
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
            let threw = false;
            try {
                await streamRunEvents(runId, afterSeq, getToken(), (parsed) => {
                    if (controller.signal.aborted || selectedRunId !== runId) {
                        return;
                    }
                    const cursorAdvanced = parsed.seq > afterSeq;
                    if (cursorAdvanced) {
                        afterSeq = parsed.seq;
                    }
                    if (appendEventIfNew(parsed)) {
                        renderTranscript();
                    }
                    markStreamFresh(cursorAdvanced);
                    if (isTerminalEventType(parsed.type)) {
                        void syncSelectedRunStatus(runId, controller);
                    }
                    else {
                        probePendingStatus();
                    }
                }, controller.signal, "", () => {
                    if (!controller.signal.aborted && selectedRunId === runId) {
                        markStreamFresh();
                    }
                });
            }
            catch (err) {
                threw = true;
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
                    const code = msg.includes("HTTP 403") ? "HTTP 403" : "HTTP 404";
                    markStreamStale(`Live stream stopped (${code}); reselect run to retry`, true);
                    return;
                }
                markStreamStale(msg);
                insertTranscriptGap(afterSeq);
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
            if (!threw) {
                markStreamStale("Live stream ended");
                insertTranscriptGap(afterSeq);
            }
            await new Promise((resolve) => {
                const onAbort = () => {
                    clearTimeout(timer);
                    resolve();
                };
                const timer = setTimeout(() => {
                    controller.signal.removeEventListener("abort", onAbort);
                    resolve();
                }, 1000);
                controller.signal.addEventListener("abort", onAbort, { once: true });
            });
        }
    };
    void runLoop();
}
export function resetDashboardState() {
    resetDashboardDOMAndAuth(false);
}
function stopFleetPolling() {
    if (fleetPollTimer !== undefined) {
        clearInterval(fleetPollTimer);
        fleetPollTimer = undefined;
    }
    if (fleetPollAbort) {
        fleetPollAbort.abort();
        fleetPollAbort = null;
    }
}
function resetDashboardDOMAndAuth(preserveSelections) {
    closeEventStream();
    stopFleetPolling();
    fleetPollInFlight = false;
    fleetPollGeneration++;
    lastRenderedMetaKey = "";
    selectGeneration++;
    benchGeneration++;
    refreshGeneration++;
    authGeneration++;
    credentialGeneration++;
    pubScopeGeneration++;
    runListGeneration++;
    if (!preserveSelections) {
        selectedRunId = "";
        selectedBenchId = "";
        targetEventSeq = 0;
        anchoredSeq = 0;
        publicationScope = "run";
        runFilterStatus = "";
        runFilterMode = "";
        runFilterRepo = "";
        const statusSel = document.getElementById("run-filter-status");
        if (statusSel) {
            statusSel.value = "";
        }
        const modeSel = document.getElementById("run-filter-mode");
        if (modeSel) {
            modeSel.value = "";
        }
        const repoInput = document.getElementById("run-filter-repo");
        if (repoInput) {
            repoInput.value = "";
        }
        setRunRoute("");
        updatePubScopeToggle();
    }
    resetRunPagination();
    resetPubPagination();
    resetManagementForms();
    selectedRunRecord = undefined;
    renderedTranscriptRunId = "";
    renderedTranscriptFilter = "";
    renderedEventCount = 0;
    renderedLastEventSeq = 0;
    renderedTranscriptMatchCount = 0;
    renderedEventNodes.clear();
    followingTail = true;
    unseenTailCount = 0;
    lastGapAfterSeq = -1;
    initialRefreshPending = false;
    authSyncPending = false;
    authOnlyRetry = false;
    fleetSyncedAt = undefined;
    selectedRunSyncedAt = undefined;
    streamSyncedAt = undefined;
    fleetStale = false;
    fleetStaleReason = "";
    selectedRunStale = false;
    selectedRunRetryable = false;
    selectedRunStaleReason = "";
    selectedRunStaleLabel = "";
    streamStale = false;
    streamStaleReason = "";
    streamStopped = false;
    runNoticeActive = false;
    updateJumpLatestButton();
    renderSyncAndMeta();
    renderVerifyBadge(undefined);
    lastBenchRender = undefined;
    lastRenderedGates = [];
    renderedPendingGateCards.clear();
    gateNoteDrafts.clear();
    lastRenderedRuns = [];
    lastRenderedWorkers = [];
    lastRenderedSchedules = [];
    lastRenderedSchedulesError = "";
    activePubPageNavTokens.clear();
    activeLaunchRunReq = 0;
    activeScheduleSubmitReq = 0;
    workerDrainInFlight.clear();
    scheduleActionInFlight.clear();
    selectLoadingRunId = "";
    selectLoadingKnownTerminal = false;
    benchLoadingId = "";
    benchStaleRetryId = "";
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
    setEvents([]);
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
    updateOperatorManagementControls();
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
export async function selectRun(runId, updateRoute = true, allowStaleRetry = true, signal) {
    const prevRunId = selectedRunId;
    const gen = ++selectGeneration;
    const credGen = credentialGeneration;
    const preKnown = runId ? knownRunStates.get(runId) : undefined;
    const preKnownTerminal = preKnown && isTerminalRunStatus(preKnown.status) ? preKnown : undefined;
    const startedKnownTerminal = Boolean(preKnownTerminal);
    const preserveExistingOnError = runId === prevRunId && (hasConfirmedDetailsForRunId === runId || terminalDetailsPendingRunId === runId);
    selectLoadingRunId = runId;
    selectLoadingKnownTerminal = startedKnownTerminal;
    const scopeAtStart = publicationScope;
    const pubGen = scopeAtStart === "run" ? ++pubScopeGeneration : pubScopeGeneration;
    selectedRunId = runId;
    selectedRunRecord = undefined;
    if (runId !== prevRunId) {
        const wasStale = isConnectionStale();
        const hadRunNotice = runNoticeActive;
        targetEventSeq = updateRoute ? 0 : parseEventSeqHash();
        anchoredSeq = 0;
        followingTail = targetEventSeq === 0;
        unseenTailCount = 0;
        lastGapAfterSeq = -1;
        selectedRunSyncedAt = undefined;
        streamSyncedAt = undefined;
        streamStale = false;
        streamStaleReason = "";
        streamStopped = false;
        selectedRunStale = false;
        selectedRunRetryable = false;
        selectedRunStaleReason = "";
        selectedRunStaleLabel = "";
        if ((wasStale || hadRunNotice) && !isConnectionStale()) {
            setStatusNotice("");
        }
        else if (wasStale) {
            syncConnectionBanner(false);
        }
        renderedTranscriptRunId = "";
        renderedTranscriptFilter = "";
        renderedEventCount = 0;
        renderedLastEventSeq = 0;
        renderedTranscriptMatchCount = 0;
        renderedEventNodes.clear();
        hasConfirmedDetailsForRunId = "";
        terminalDetailsPendingRunId = "";
        lastRenderedPublicationsScope = "";
        lastRenderedPublicationsRunId = "";
        if (scopeAtStart === "run") {
            resetPubPagination();
        }
        setEvents([]);
        renderTranscript(true);
        renderDiff("");
        renderVerifyBadge(undefined);
        renderSyncAndMeta();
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
    updateOperatorManagementControls();
    if (updateRoute) {
        setRunRoute(runId, runId === prevRunId ? anchoredSeq : targetEventSeq);
    }
    else {
        updateOIDCLoginLinkHref();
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
        setEvents([]);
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
        if (isHTTP401(err) && gen === selectGeneration && selectedRunId === runId && !signal?.aborted) {
            handleUnauthorized();
        }
        throw err;
    });
    try {
        let pubsError = "";
        let diffBlocked = false;
        const pubCursor = scopeAtStart === "run" ? pubCursorStack[pubCurrentPageIndex] || undefined : undefined;
        const pubsPromise = scopeAtStart === "run"
            ? guardRun401(listRunPublicationsPage(runId, { limit: PUBS_PAGE_SIZE, cursor: pubCursor }, token, signal)).catch((perr) => {
                if (isHTTP401(perr)) {
                    throw perr;
                }
                pubsError = String(perr);
                return { publications: [], next_cursor: "", has_more: false };
            })
            : Promise.resolve({ publications: [], next_cursor: "", has_more: false });
        const [runRes, evsRes, patchRes, gatesRes, pubsRes] = await Promise.allSettled([
            guardRun401(getRun(runId, token, signal)),
            guardRun401(listRunEvents(runId, 0, token, signal)),
            guardRun401(getRunDiff(runId, token, signal)).catch((derr) => {
                if (String(derr).includes("HTTP 403")) {
                    diffBlocked = true;
                    return "";
                }
                throw derr;
            }),
            guardRun401(listGates(runId, token, signal)),
            pubsPromise,
        ]);
        if (credGen !== credentialGeneration || signal?.aborted) {
            return;
        }
        if (runRes.status === "fulfilled") {
            enforceRunMonotonicity(runRes.value);
        }
        if (gen !== selectGeneration || selectedRunId !== runId || signal?.aborted) {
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
        const pubsPage = pubsRes.value;
        const pubs = pubsPage.publications;
        selectedRunRecord = run;
        syncRunInSidebar(run);
        if (titleEl) {
            titleEl.textContent = formatRunTitle(run);
        }
        updateCancelRunButton(run);
        updateSteerForm(run);
        setEvents(evs);
        renderTranscript(renderedEventNodes.size === 0 && evs.length > 0);
        renderDiff(patch);
        renderVerifyBadge(run);
        if (diffBlocked || (run.status === "blocked" && !patch)) {
            const diffStats = document.getElementById("diff-stats");
            if (diffStats) {
                diffStats.textContent = "Diff blocked by host security guard";
            }
        }
        const wasStaleBeforeTerminal = isConnectionStale();
        if (isTerminalRunStatus(run.status)) {
            streamStale = false;
            streamStaleReason = "";
            streamStopped = false;
            lastGapAfterSeq = -1;
        }
        markSelectedRunFresh(isTerminalRunStatus(run.status) && wasStaleBeforeTerminal);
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
                pubNextCursor = pubsPage.next_cursor;
                pubHasMore = pubsPage.has_more;
                renderPublications(pubs, pubsError || undefined, false);
                updatePubPaginationControls();
            }
        }
        if (needsPostTerminalReload) {
            terminalDetailsPendingRunId = runId;
            closeEventStream();
            if (allowStaleRetry) {
                await selectRun(run.id, false, false, signal);
            }
        }
        else {
            hasConfirmedDetailsForRunId = runId;
            if (terminalDetailsPendingRunId === runId && isTerminalRunStatus(run.status)) {
                terminalDetailsPendingRunId = "";
            }
            if (run.status === "pending" || run.status === "running") {
                connectEventStream(runId);
            }
        }
    }
    catch (err) {
        if (gen !== selectGeneration || selectedRunId !== runId || signal?.aborted) {
            return;
        }
        selectLoadingRunId = "";
        selectLoadingKnownTerminal = false;
        if (isHTTP401(err)) {
            handleUnauthorized();
            return;
        }
        if (preserveExistingOnError) {
            const msg = String(err);
            if (preKnownTerminal) {
                terminalDetailsPendingRunId = runId;
                selectedRunRecord = preKnownTerminal;
                syncRunInSidebar(preKnownTerminal);
                if (titleEl) {
                    titleEl.textContent = formatRunTitle(preKnownTerminal);
                }
            }
            else if (preKnown) {
                selectedRunRecord = preKnown;
            }
            if (publicationScope === "run" &&
                (lastRenderedPublicationsScope !== "run" || lastRenderedPublicationsRunId !== runId)) {
                renderPublications([], msg, false);
            }
            if (msg.includes("HTTP 403") || msg.includes("HTTP 404")) {
                markSelectedRunStale(msg, `Failed to refresh run ${runId}`, false);
                return;
            }
            markSelectedRunStale(msg, `Failed to refresh run ${runId}`, true);
            startFleetPolling();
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
        setEvents([]);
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
        const msg = String(err);
        if (msg.includes("HTTP 403") || msg.includes("HTTP 404")) {
            selectedRunStale = false;
            selectedRunRetryable = false;
            selectedRunStaleReason = "";
            selectedRunStaleLabel = "";
            renderSyncAndMeta();
            setStatusNotice(`Failed to load run ${runId}: ${msg}`, false, true);
        }
        else {
            markSelectedRunStale(msg, `Failed to load run ${runId}`);
            startFleetPolling();
        }
    }
}
function rerenderRoleGatedControls() {
    updateCancelRunButton(selectedRunRecord);
    updateSteerForm(selectedRunRecord);
    updateOperatorManagementControls();
    if (lastRenderedWorkers.length > 0) {
        renderWorkers(lastRenderedWorkers);
    }
    if (lastRenderedSchedules.length > 0 || lastRenderedSchedulesError) {
        renderSchedules(lastRenderedSchedules, lastRenderedSchedulesError || undefined);
    }
    if (lastRenderedGates.length > 0) {
        renderGates(lastRenderedGates);
    }
    if (lastBenchRender && lastBenchRender.rep.id === selectedBenchId) {
        renderBenchmarkComparison(lastBenchRender.rep, lastBenchRender.variantDiffs, lastBenchRender.variantDiffErrors, lastBenchRender.gatesByID);
    }
}
async function syncAuthState(signal) {
    const gen = ++authGeneration;
    const oidcBar = document.getElementById("oidc-auth-bar");
    const userPill = document.getElementById("oidc-user-pill");
    const loginLink = document.getElementById("oidc-login-link");
    const logoutBtn = document.getElementById("oidc-logout-btn");
    const authForm = document.getElementById("auth-form");
    try {
        const me = await getAuthMe(getToken(), signal);
        if (gen !== authGeneration || signal?.aborted) {
            return;
        }
        authSyncPending = false;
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
            updateOIDCLoginLinkHref();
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
        else {
            updateOperatorManagementControls();
        }
    }
    catch {
        if (gen !== authGeneration || signal?.aborted) {
            return;
        }
        authSyncPending = true;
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
        else {
            updateOperatorManagementControls();
        }
    }
}
export async function refreshAll(autoSelect = true, signal) {
    const rGen = ++refreshGeneration;
    const startRunListGen = runListGeneration;
    const startRunGen = selectGeneration;
    const startSelectCompletedGen = selectCompletedGeneration;
    const startRunId = selectedRunId;
    const startBenchGen = benchGeneration;
    const startBenchId = selectedBenchId;
    const willRefreshPubsAtStart = activePubPageNavTokens.size === 0 && (publicationScope === "all" || (startRunId !== "" && selectLoadingRunId === ""));
    const startPubGen = willRefreshPubsAtStart ? ++pubScopeGeneration : pubScopeGeneration;
    await syncAuthState(signal);
    if (rGen !== refreshGeneration || signal?.aborted) {
        return;
    }
    const token = getToken();
    const startRunsQuery = currentRunsQuery();
    const startRunsQueryKey = runsQueryKey(startRunsQuery);
    const scopeAtStart = publicationScope;
    const pubCursorAtStart = pubCursorStack[pubCurrentPageIndex] || undefined;
    let pubsPromise = Promise.resolve();
    // Explicit publication pagination or scope toggles increment pubScopeGeneration and take
    // precedence over background refreshAll runs (never clobber an explicit Next/Prev click).
    if (willRefreshPubsAtStart && startPubGen === pubScopeGeneration) {
        if (scopeAtStart === "all") {
            pubsPromise = listAllPublicationsPage({ limit: PUBS_PAGE_SIZE, cursor: pubCursorAtStart }, token, signal)
                .then((allPubsPage) => {
                if (rGen !== refreshGeneration ||
                    startPubGen !== pubScopeGeneration ||
                    publicationScope !== "all" ||
                    pubCursorAtStart !== (pubCursorStack[pubCurrentPageIndex] || undefined) ||
                    signal?.aborted) {
                    return;
                }
                pubNextCursor = allPubsPage.next_cursor;
                pubHasMore = allPubsPage.has_more;
                renderPublications(allPubsPage.publications, undefined, true);
                updatePubPaginationControls();
            })
                .catch((perr) => {
                if (rGen !== refreshGeneration || signal?.aborted) {
                    return;
                }
                if (isHTTP401(perr)) {
                    handleUnauthorized();
                    return;
                }
                if (startPubGen !== pubScopeGeneration || publicationScope !== "all") {
                    return;
                }
                renderPublications([], String(perr), true);
                updatePubPaginationControls();
            });
        }
        else if (selectedRunId &&
            selectedRunId === startRunId &&
            selectGeneration === startRunGen &&
            !selectLoadingRunId) {
            pubsPromise = listRunPublicationsPage(startRunId, { limit: PUBS_PAGE_SIZE, cursor: pubCursorAtStart }, token, signal)
                .then((runPubsPage) => {
                if (rGen !== refreshGeneration ||
                    startPubGen !== pubScopeGeneration ||
                    publicationScope !== "run" ||
                    selectedRunId !== startRunId ||
                    pubCursorAtStart !== (pubCursorStack[pubCurrentPageIndex] || undefined) ||
                    signal?.aborted) {
                    return;
                }
                pubNextCursor = runPubsPage.next_cursor;
                pubHasMore = runPubsPage.has_more;
                renderPublications(runPubsPage.publications, undefined, false);
                updatePubPaginationControls();
            })
                .catch((perr) => {
                if (rGen !== refreshGeneration || signal?.aborted) {
                    return;
                }
                if (isHTTP401(perr)) {
                    handleUnauthorized();
                    return;
                }
                if (startPubGen !== pubScopeGeneration ||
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
                    updatePubPaginationControls();
                }
            });
        }
    }
    const guardRefresh401 = (p) => p.catch((err) => {
        if (isHTTP401(err) && rGen === refreshGeneration && !signal?.aborted) {
            handleUnauthorized();
        }
        throw err;
    });
    let schedulesError = "";
    const schedulesPromise = guardRefresh401(listSchedules(token, signal)).catch((serr) => {
        if (isHTTP401(serr)) {
            throw serr;
        }
        schedulesError = String(serr);
        return [];
    });
    const benchGatesPromise = startRunId && (startBenchId || lastBenchRender)
        ? guardRefresh401(listGates(undefined, token, signal))
        : Promise.resolve(undefined);
    const [healthRes, runsRes, workersRes, schedulesRes, gateStatsRes, allGatesRes, benchGatesRes, benchmarksRes] = await Promise.allSettled([
        guardRefresh401(fetchHealth(token, signal)),
        guardRefresh401(listRunsPage(startRunsQuery, token, signal)),
        guardRefresh401(listWorkers(token, signal)),
        schedulesPromise,
        guardRefresh401(getGateStats(token, signal)),
        guardRefresh401(listGates(startRunId || undefined, token, signal)),
        benchGatesPromise,
        guardRefresh401(listBenchmarks(undefined, 25, token, signal)),
    ]);
    if (rGen !== refreshGeneration || signal?.aborted) {
        return;
    }
    await pubsPromise;
    if (rGen !== refreshGeneration || signal?.aborted) {
        return;
    }
    const allResults = [healthRes, runsRes, workersRes, schedulesRes, gateStatsRes, allGatesRes, benchGatesRes, benchmarksRes];
    const firstFailed = allResults.find((res) => res.status !== "fulfilled");
    if (firstFailed && firstFailed.status === "rejected") {
        if (isHTTP401(firstFailed.reason)) {
            handleUnauthorized();
            return;
        }
        const msg = String(firstFailed.reason);
        if (!msg.includes("HTTP 403") && !msg.includes("HTTP 404")) {
            initialRefreshPending = true;
            markFleetStale(msg);
            startFleetPolling();
        }
        else {
            initialRefreshPending = false;
            fleetStale = false;
            fleetStaleReason = "";
            renderSyncAndMeta();
            setStatusNotice(`Control plane sync warning: ${msg}`);
        }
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
    const runsPage = runsRes.value;
    const runs = runsPage.runs;
    const workers = workersRes.value;
    const schedules = schedulesRes.value;
    const gateStats = gateStatsRes.value;
    const allGates = allGatesRes.value;
    const benchGates = benchGatesRes.value;
    const benchmarks = benchmarksRes.value;
    const queueBadge = document.getElementById("queue-pill");
    if (queueBadge) {
        const drainingCount = workers.filter((w) => w.draining || w.status === "draining").length;
        const drainingSuffix = drainingCount > 0 ? ` (${drainingCount} draining)` : "";
        queueBadge.textContent = `Craft: ${health.queue.craft_queued} · Chore: ${health.queue.chore_queued} · Workers: ${workers.length}${drainingSuffix}`;
    }
    const meatBadge = document.getElementById("meat-proxy-pill");
    if (meatBadge) {
        const pct = Math.round(gateStats.meat_proxy_ratio * 100);
        meatBadge.textContent = `Pending Gates: ${gateStats.pending} · meat_proxy: ${gateStats.meat_proxy_count}/${gateStats.total} (${pct}%)`;
    }
    initialRefreshPending = false;
    renderWorkers(workers);
    renderSchedules(schedules, schedulesError || undefined);
    markFleetFresh();
    const mergedRuns = runs.map(enforceRunMonotonicity);
    if (autoSelect && !selectedRunId && !selectedBenchId && mergedRuns.length > 0) {
        await selectRun(mergedRuns[0].id, true, true, signal);
        if (rGen !== refreshGeneration || signal?.aborted) {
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
        let retriedSelectedRun = false;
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
                    renderSyncAndMeta();
                    updateCancelRunButton(refreshed);
                    updateSteerForm(refreshed);
                    closeEventStream();
                    if ((!wasSelectedTerminal && selectLoadingRunId !== refreshed.id) ||
                        loadingPreTerminal ||
                        terminalDetailsPendingRunId === refreshed.id) {
                        retriedSelectedRun = true;
                        if (startRunListGen === runListGeneration && startRunsQueryKey === currentRunsQueryKey()) {
                            renderRunList(mergedRuns);
                        }
                        await selectRun(refreshed.id, false, true, signal);
                        if (rGen !== refreshGeneration || signal?.aborted) {
                            return;
                        }
                    }
                }
                else if (selectedRunStale && selectedRunRetryable && selectLoadingRunId === "") {
                    retriedSelectedRun = true;
                    if (startRunListGen === runListGeneration && startRunsQueryKey === currentRunsQueryKey()) {
                        renderRunList(mergedRuns);
                    }
                    await selectRun(refreshed.id, false, true, signal);
                    if (rGen !== refreshGeneration || signal?.aborted) {
                        return;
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
            if (!retriedSelectedRun &&
                selectedRunId &&
                selectLoadingRunId === "" &&
                ((selectedRunStale && selectedRunRetryable) ||
                    (terminalDetailsPendingRunId === selectedRunId && (!selectedRunStale || selectedRunRetryable)))) {
                if (startRunListGen === runListGeneration && startRunsQueryKey === currentRunsQueryKey()) {
                    renderRunList(mergedRuns);
                }
                await selectRun(selectedRunId, false, true, signal);
                if (rGen !== refreshGeneration || signal?.aborted) {
                    return;
                }
            }
        }
    }
    if (startRunListGen === runListGeneration && startRunsQueryKey === currentRunsQueryKey()) {
        runNextCursor = runsPage.next_cursor;
        runHasMore = runsPage.has_more;
        renderRunList(runs.map(enforceRunMonotonicity));
        updateRunPaginationControls();
    }
    let autoPickedBench = false;
    if (autoSelect && !selectedBenchId && !selectedRunId && benchmarks.length > 0) {
        selectedBenchId = benchmarks[0].id;
        autoPickedBench = true;
    }
    renderBenchList(benchmarks);
    if (autoPickedBench && selectedBenchId) {
        await selectBenchmark(selectedBenchId, false, signal);
    }
    else if (selectedBenchId && benchStaleRetryId === selectedBenchId && !lastBenchRender && benchLoadingId === "") {
        await selectBenchmark(selectedBenchId, false, signal);
    }
}
export async function init() {
    // Strip any #fragment pairing invite from window.location synchronously BEFORE any fetch()
    // so the single-use join_token never leaves browser memory or leaks in HTTP requests/history.
    const extractedPair = extractAndStripPairInviteFromLocation();
    if (extractedPair.found) {
        pendingPairInvite = extractedPair.invite;
        if (extractedPair.invite) {
            pairReplayCursor.reset();
            const loaded = await loadPairWasm();
            if (loaded.status === "not_supported") {
                setStatusNotice("Pairing invite captured (fragment stripped); optional pair-wasm runtime unavailable on this origin (not_supported)");
            }
            else {
                setStatusNotice(`Pairing invite ready for host ${extractedPair.invite.hostEid.slice(0, 12)} (${extractedPair.invite.scope})`);
            }
        }
        else if (extractedPair.error) {
            setStatusNotice(`Ignored invalid pairing invite fragment: ${extractedPair.error}`);
        }
    }
    const initialRunId = parseRunRoute();
    const initialBenchId = parseBenchRoute();
    selectedRunId = initialRunId;
    selectedBenchId = initialBenchId;
    targetEventSeq = initialRunId ? parseEventSeqHash() : 0;
    updateOIDCLoginLinkHref();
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
            const postResetCredGen = credentialGeneration;
            sessionStorage.setItem("oap_api_token", tok);
            setStatusNotice("API token saved for session");
            await refreshAll(!currentRun && !currentBench);
            if (postResetCredGen !== credentialGeneration) {
                return;
            }
            if (currentRun &&
                selectedRunId === currentRun &&
                (hasConfirmedDetailsForRunId !== currentRun || terminalDetailsPendingRunId === currentRun) &&
                selectLoadingRunId === "" &&
                !runNoticeActive) {
                await selectRun(currentRun, false);
            }
            if (currentBench && selectedBenchId === currentBench && !lastBenchRender) {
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
    searchInput?.addEventListener("input", () => renderTranscript(true));
    const transcriptBox = document.getElementById("transcript-view");
    transcriptBox?.addEventListener?.("scroll", () => {
        if (isScrolledNearBottom(transcriptBox)) {
            followingTail = true;
            unseenTailCount = 0;
        }
        else {
            followingTail = false;
        }
        updateJumpLatestButton();
    });
    const jumpLatestBtn = document.getElementById("jump-latest-btn");
    jumpLatestBtn?.addEventListener?.("click", () => {
        jumpTranscriptToLatest(true);
    });
    const copyTranscriptBtn = document.getElementById("copy-transcript-btn");
    copyTranscriptBtn?.addEventListener?.("click", () => {
        const filterVal = (document.getElementById("search-input")?.value ?? "").trim();
        const lines = events
            .filter((ev) => !filterVal || engine.matchesQuery(`[#${ev.seq}] ${ev.type}: ${engine.stripAnsi(ev.summary ?? "")}`, filterVal))
            .map(formatEventLinePlain);
        if (lines.length === 0) {
            setStatusNotice("No transcript lines to copy");
            return;
        }
        void copyTextLiteral(lines.join("\n"), `Copied ${lines.length} transcript lines`);
    });
    const copyDiffBtn = document.getElementById("copy-diff-btn");
    copyDiffBtn?.addEventListener?.("click", () => {
        if (!diffText) {
            setStatusNotice("No patch to copy");
            return;
        }
        void copyTextLiteral(diffText, "Copied patch");
    });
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
        updatePubScopeToggle();
        resetPubPagination();
        await loadPublicationsPage(0, "");
    });
    const runFilterForm = document.getElementById("run-filter-form");
    const runFilterStatusEl = document.getElementById("run-filter-status");
    const runFilterModeEl = document.getElementById("run-filter-mode");
    const runFilterRepoEl = document.getElementById("run-filter-repo");
    const applyRunFilters = async () => {
        runFilterStatus = runFilterStatusEl?.value.trim() ?? "";
        runFilterMode = runFilterModeEl?.value.trim() ?? "";
        runFilterRepo = runFilterRepoEl?.value.trim() ?? "";
        resetRunPagination();
        await loadRunsPage(0, "");
    };
    runFilterForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        await applyRunFilters();
    });
    runFilterStatusEl?.addEventListener("change", () => {
        void applyRunFilters();
    });
    runFilterModeEl?.addEventListener("change", () => {
        void applyRunFilters();
    });
    const runFilterClearBtn = document.getElementById("run-filter-clear-btn");
    runFilterClearBtn?.addEventListener("click", () => {
        if (runFilterStatusEl) {
            runFilterStatusEl.value = "";
        }
        if (runFilterModeEl) {
            runFilterModeEl.value = "";
        }
        if (runFilterRepoEl) {
            runFilterRepoEl.value = "";
        }
        void applyRunFilters();
    });
    const runsPrevBtn = document.getElementById("runs-prev-btn");
    runsPrevBtn?.addEventListener("click", () => {
        if (runCurrentPageIndex > 0) {
            void loadRunsPage(runCurrentPageIndex - 1);
        }
    });
    const runsNextBtn = document.getElementById("runs-next-btn");
    runsNextBtn?.addEventListener("click", () => {
        if (runHasMore && runNextCursor) {
            void loadRunsPage(runCurrentPageIndex + 1, runNextCursor);
        }
    });
    const pubsPrevBtn = document.getElementById("pubs-prev-btn");
    pubsPrevBtn?.addEventListener("click", () => {
        if (pubCurrentPageIndex > 0) {
            void loadPublicationsPage(pubCurrentPageIndex - 1, undefined, true);
        }
    });
    const pubsNextBtn = document.getElementById("pubs-next-btn");
    pubsNextBtn?.addEventListener("click", () => {
        if (pubHasMore && pubNextCursor) {
            void loadPublicationsPage(pubCurrentPageIndex + 1, pubNextCursor, true);
        }
    });
    const launchRunForm = document.getElementById("launch-run-form");
    launchRunForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (currentRole === "viewer" || activeLaunchRunReq !== 0) {
            return;
        }
        const repoInput = document.getElementById("launch-run-repo");
        const modeSelect = document.getElementById("launch-run-mode");
        const harnessSelect = document.getElementById("launch-run-harness");
        const cmdInput = document.getElementById("launch-run-command");
        const promptInput = document.getElementById("launch-run-prompt");
        const reqLabelsInput = document.getElementById("launch-run-required-labels");
        const repos = parseRepoList(repoInput?.value ?? "");
        if (repos.length === 0) {
            setStatusNotice("Launch run requires at least one repository");
            return;
        }
        const parsedCmd = parseCommandArgs(cmdInput?.value ?? "");
        if (parsedCmd.error || parsedCmd.args.length === 0) {
            setStatusNotice(`Invalid launch command: ${parsedCmd.error ?? "command must not be empty"}`);
            return;
        }
        const parsedLabels = parseKeyValueList(reqLabelsInput?.value ?? "");
        if (parsedLabels.error) {
            setStatusNotice(`Invalid required labels: ${parsedLabels.error}`);
            return;
        }
        const modeVal = modeSelect?.value === "chore" ? "chore" : "craft";
        const harnessVal = harnessSelect?.value === "acp" ? "acp" : "exec";
        const submittedPromptRaw = promptInput?.value ?? "";
        const promptVal = submittedPromptRaw.trim();
        const credGen = credentialGeneration;
        const startRunGen = selectGeneration;
        const startBenchGen = benchGeneration;
        const reqSeq = ++launchRunReqSeq;
        activeLaunchRunReq = reqSeq;
        updateOperatorManagementControls();
        try {
            const res = await createRuns({
                repos,
                mode: modeVal,
                harness: harnessVal,
                command: parsedCmd.args,
                prompt: promptVal || undefined,
                required_labels: parsedLabels.map,
                trigger_source: "web-ui",
            }, getToken(), sessionCSRFToken);
            if (credGen !== credentialGeneration) {
                return;
            }
            if (promptInput && promptInput.value === submittedPromptRaw) {
                promptInput.value = "";
            }
            const createdRuns = Array.isArray(res.runs) ? res.runs : res.run ? [res.run] : [];
            const firstId = res.run?.id ?? createdRuns[0]?.id ?? "";
            if (res.batch_id) {
                setStatusNotice(`Launched fleet batch ${res.batch_id} (${createdRuns.length} runs)`);
            }
            else if (firstId) {
                setStatusNotice(`Launched run ${firstId}`);
            }
            else {
                setStatusNotice("Run submitted");
            }
            resetRunPagination();
            await refreshAll(false);
            if (credGen === credentialGeneration &&
                firstId &&
                selectGeneration === startRunGen &&
                benchGeneration === startBenchGen) {
                await selectRun(firstId, true);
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
            setStatusNotice(`Launch run failed: ${String(err)}`);
        }
        finally {
            if (activeLaunchRunReq === reqSeq) {
                activeLaunchRunReq = 0;
                if (credGen === credentialGeneration) {
                    updateOperatorManagementControls();
                }
            }
        }
    });
    const scheduleForm = document.getElementById("schedule-form");
    scheduleForm?.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (currentRole === "viewer" || activeScheduleSubmitReq !== 0) {
            return;
        }
        const idInput = document.getElementById("schedule-id");
        const cronInput = document.getElementById("schedule-cron");
        const reposInput = document.getElementById("schedule-repos");
        const harnessSelect = document.getElementById("schedule-harness");
        const cmdInput = document.getElementById("schedule-command");
        const labelsInput = document.getElementById("schedule-labels");
        const enabledInput = document.getElementById("schedule-enabled");
        const submittedIdRaw = idInput?.value ?? "";
        const submittedCronRaw = cronInput?.value ?? "";
        const submittedReposRaw = reposInput?.value ?? "";
        const submittedCmdRaw = cmdInput?.value ?? "";
        const submittedLabelsRaw = labelsInput?.value ?? "";
        const id = submittedIdRaw.trim();
        const cron = submittedCronRaw.trim();
        const repos = parseRepoList(submittedReposRaw);
        const parsedCmd = parseCommandArgs(submittedCmdRaw);
        const parsedLabels = parseKeyValueList(submittedLabelsRaw);
        if (!id || !cron || repos.length === 0) {
            setStatusNotice("Schedule requires id, 5-field UTC cron, and at least one repository");
            return;
        }
        if (parsedCmd.error || parsedCmd.args.length === 0) {
            setStatusNotice(`Invalid schedule command: ${parsedCmd.error ?? "command must not be empty"}`);
            return;
        }
        if (parsedLabels.error) {
            setStatusNotice(`Invalid schedule labels: ${parsedLabels.error}`);
            return;
        }
        const harnessVal = harnessSelect?.value === "acp" ? "acp" : "exec";
        const enabledVal = enabledInput ? Boolean(enabledInput.checked) : true;
        const credGen = credentialGeneration;
        const reqSeq = ++scheduleSubmitReqSeq;
        activeScheduleSubmitReq = reqSeq;
        updateOperatorManagementControls();
        try {
            const saved = await upsertSchedule({
                id,
                cron,
                repos,
                mode: "chore",
                harness: harnessVal,
                command: parsedCmd.args,
                labels: parsedLabels.map,
                enabled: enabledVal,
            }, getToken(), sessionCSRFToken);
            if (credGen !== credentialGeneration) {
                return;
            }
            const unchangedDraft = (idInput?.value ?? "") === submittedIdRaw &&
                (cronInput?.value ?? "") === submittedCronRaw &&
                (reposInput?.value ?? "") === submittedReposRaw &&
                (cmdInput?.value ?? "") === submittedCmdRaw &&
                (labelsInput?.value ?? "") === submittedLabelsRaw &&
                (enabledInput ? Boolean(enabledInput.checked) : true) === enabledVal;
            if (unchangedDraft) {
                if (idInput) {
                    idInput.value = "";
                }
                if (cronInput) {
                    cronInput.value = "";
                }
                if (reposInput) {
                    reposInput.value = "";
                }
                if (cmdInput) {
                    cmdInput.value = "";
                }
                if (labelsInput) {
                    labelsInput.value = "";
                }
                if (enabledInput) {
                    enabledInput.checked = true;
                }
            }
            setStatusNotice(`Saved schedule ${saved.id}`);
            await refreshAll(false);
        }
        catch (err) {
            if (credGen !== credentialGeneration) {
                return;
            }
            if (isHTTP401(err)) {
                handleUnauthorized();
                return;
            }
            setStatusNotice(`Save schedule failed: ${String(err)}`);
        }
        finally {
            if (activeScheduleSubmitReq === reqSeq) {
                activeScheduleSubmitReq = 0;
                if (credGen === credentialGeneration) {
                    updateOperatorManagementControls();
                }
            }
        }
    });
    const shareBtn = document.getElementById("copy-link-btn");
    shareBtn?.addEventListener("click", async () => {
        const shareURL = canonicalCurrentURL();
        await copyTextLiteral(shareURL, "Copied shareable run URL");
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
            setStatusNotice(`Steer accepted for ${targetRunId} (queued/sent to worker)`);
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
        const hashSeq = parseEventSeqHash();
        if (benchRoute) {
            void selectRun("", false);
            void selectBenchmark(benchRoute, false);
        }
        else if (runRoute && runRoute === selectedRunId && hasConfirmedDetailsForRunId === runRoute) {
            applyTranscriptAnchor(hashSeq);
            updateOIDCLoginLinkHref();
        }
        else {
            targetEventSeq = runRoute ? hashSeq : 0;
            void selectRun(runRoute, false);
        }
    });
    const initCredGen = credentialGeneration;
    await refreshAll(true);
    if (initCredGen !== credentialGeneration) {
        return;
    }
    if (initialRunId &&
        selectedRunId === initialRunId &&
        (hasConfirmedDetailsForRunId !== initialRunId || terminalDetailsPendingRunId === initialRunId) &&
        selectLoadingRunId === "" &&
        !runNoticeActive) {
        await selectRun(initialRunId, false);
    }
    else if (initialBenchId && selectedBenchId === initialBenchId && !lastBenchRender) {
        await selectBenchmark(initialBenchId, false);
    }
    else if (diffText) {
        renderDiff(diffText);
    }
}
if (typeof document !== "undefined") {
    void init();
}
