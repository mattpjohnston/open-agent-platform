const API_READ_TIMEOUT_MS = 7000;
async function fetchReadWithIdleTimeout(path, init, outerSignal, parse, notFoundFallback, timeoutMs = API_READ_TIMEOUT_MS) {
    const ctrl = new AbortController();
    const onOuterAbort = () => {
        ctrl.abort();
    };
    if (outerSignal) {
        if (outerSignal.aborted) {
            ctrl.abort();
        }
        else {
            outerSignal.addEventListener("abort", onOuterAbort, { once: true });
        }
    }
    let timedOut = false;
    let timer;
    let rejectTimeout;
    const timeoutPromise = new Promise((_resolve, reject) => {
        rejectTimeout = reject;
    });
    timeoutPromise.catch(() => { });
    const resetTimer = () => {
        if (timer !== undefined) {
            clearTimeout(timer);
        }
        timer = setTimeout(() => {
            timedOut = true;
            ctrl.abort();
            rejectTimeout?.(new Error(`request timed out after ${timeoutMs}ms`));
        }, timeoutMs);
    };
    const raceTimeout = (p) => {
        // Prevent unhandled rejections if the underlying fetch/read rejects after timeout wins.
        p.catch(() => { });
        return Promise.race([p, timeoutPromise]);
    };
    try {
        resetTimer();
        const resp = await raceTimeout(fetch(path, { ...init, signal: ctrl.signal }));
        if (notFoundFallback !== undefined && resp.status === 404) {
            void resp.body?.cancel?.().catch(() => { });
            return notFoundFallback.value;
        }
        if (!resp.ok) {
            void resp.body?.cancel?.().catch(() => { });
            throw new Error(`HTTP ${resp.status}`);
        }
        if (resp.body && typeof resp.body.getReader === "function") {
            const reader = resp.body.getReader();
            const decoder = new TextDecoder();
            let text = "";
            try {
                resetTimer();
                let chunk = await raceTimeout(reader.read());
                while (!chunk.done) {
                    if (chunk.value && chunk.value.byteLength > 0) {
                        resetTimer();
                        text += decoder.decode(chunk.value, { stream: true });
                    }
                    chunk = await raceTimeout(reader.read());
                }
                text += decoder.decode();
            }
            catch (readErr) {
                void reader.cancel().catch(() => { });
                throw readErr;
            }
            finally {
                reader.releaseLock();
            }
            return (parse === "json" ? JSON.parse(text) : text);
        }
        resetTimer();
        return (await raceTimeout(parse === "json" ? resp.json() : resp.text()));
    }
    catch (err) {
        if (timedOut) {
            throw new Error(`request timed out after ${timeoutMs}ms`);
        }
        throw err;
    }
    finally {
        if (timer !== undefined) {
            clearTimeout(timer);
        }
        outerSignal?.removeEventListener("abort", onOuterAbort);
    }
}
async function apiFetch(path, init, authToken, csrfToken, signal) {
    const headers = new Headers(init?.headers ?? {});
    if (authToken) {
        headers.set("Authorization", `Bearer ${authToken}`);
    }
    if (csrfToken) {
        headers.set("X-OAP-CSRF", csrfToken);
    }
    if (init?.body && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
    }
    const isRead = !init?.method || init.method.toUpperCase() === "GET";
    if (!isRead) {
        const resp = await fetch(path, { ...init, credentials: "same-origin", headers, signal });
        if (!resp.ok) {
            throw new Error(`HTTP ${resp.status}`);
        }
        return (await resp.json());
    }
    return fetchReadWithIdleTimeout(path, { ...init, credentials: "same-origin", headers }, signal, "json");
}
export function getAuthMe(token, signal) {
    return apiFetch("/api/v1/auth/me", undefined, token, undefined, signal);
}
export function logoutSession(csrfToken, token) {
    return apiFetch("/auth/logout", {
        method: "POST",
    }, token, csrfToken);
}
export function fetchHealth(token, signal) {
    return apiFetch("/api/v1/health", undefined, token, undefined, signal);
}
export function listRuns(limit = 50, token, signal) {
    return apiFetch(`/api/v1/runs?limit=${encodeURIComponent(String(limit))}`, undefined, token, undefined, signal);
}
export async function listRunsPage(query = {}, token, signal) {
    const params = new URLSearchParams();
    params.set("limit", String(query.limit ?? 50));
    params.set("paginated", "1");
    if (query.status) {
        params.set("status", query.status);
    }
    if (query.mode) {
        params.set("mode", query.mode);
    }
    if (query.repo) {
        params.set("repo", query.repo);
    }
    if (query.cursor) {
        params.set("cursor", query.cursor);
    }
    const raw = await apiFetch(`/api/v1/runs?${params.toString()}`, undefined, token, undefined, signal);
    if (Array.isArray(raw)) {
        if (query.status || query.mode || query.repo || query.cursor) {
            throw new Error("control server does not support run filtering or keyset pagination");
        }
        return { runs: raw, next_cursor: "", has_more: false };
    }
    return {
        runs: Array.isArray(raw?.runs) ? raw.runs : [],
        next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
        has_more: Boolean(raw?.has_more),
    };
}
export function createRuns(req, token, csrfToken) {
    return apiFetch("/api/v1/runs", {
        method: "POST",
        body: JSON.stringify(req),
    }, token, csrfToken);
}
export function getRun(runId, token, signal) {
    return apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}`, undefined, token, undefined, signal);
}
export function listRunEvents(runId, afterSeq = 0, token, signal) {
    return apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}/events?after_seq=${encodeURIComponent(String(afterSeq))}`, undefined, token, undefined, signal);
}
export async function getRunDiff(runId, token, signal) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    return fetchReadWithIdleTimeout(`/api/v1/runs/${encodeURIComponent(runId)}/diff`, { credentials: "same-origin", headers }, signal, "text", { value: "" });
}
export function sendSteer(runId, author, content, token, csrfToken) {
    return apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}/steer`, {
        method: "POST",
        body: JSON.stringify({ author, content }),
    }, token, csrfToken);
}
export async function cancelRun(runId, token, csrfToken) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    if (csrfToken) {
        headers.set("X-OAP-CSRF", csrfToken);
    }
    const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/cancel`, {
        method: "POST",
        credentials: "same-origin",
        headers,
    });
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    const body = (await resp.json());
    return {
        ...body,
        http_status: resp.status,
        cancel_requested: resp.status === 202,
    };
}
export async function listRunPublications(runId, token, signal) {
    const page = await listRunPublicationsPage(runId, {}, token, signal);
    return page.publications;
}
export async function listRunPublicationsPage(runId, query = {}, token, signal) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    const params = new URLSearchParams();
    params.set("limit", String(query.limit ?? 20));
    params.set("paginated", "1");
    if (query.cursor) {
        params.set("cursor", query.cursor);
    }
    const raw = await fetchReadWithIdleTimeout(`/api/v1/runs/${encodeURIComponent(runId)}/publications?${params.toString()}`, { credentials: "same-origin", headers }, signal, "json", { value: [] });
    if (Array.isArray(raw)) {
        if (query.cursor) {
            throw new Error("control server does not support keyset publication pagination");
        }
        return { publications: raw, next_cursor: "", has_more: false };
    }
    return {
        publications: Array.isArray(raw?.publications) ? raw.publications : [],
        next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
        has_more: Boolean(raw?.has_more),
    };
}
export function listGates(runId, token, signal) {
    const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
    return apiFetch(`/api/v1/gates${query}`, undefined, token, undefined, signal);
}
export function getGateStats(token, signal) {
    return apiFetch("/api/v1/gates/stats", undefined, token, undefined, signal);
}
export function resolveGate(gateId, action, actor, note, token, csrfToken) {
    return apiFetch(`/api/v1/gates/${encodeURIComponent(gateId)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ actor, note }),
    }, token, csrfToken);
}
export async function listAllPublications(token, signal) {
    const page = await listAllPublicationsPage({}, token, signal);
    return page.publications;
}
export async function listAllPublicationsPage(query = {}, token, signal) {
    const params = new URLSearchParams();
    params.set("limit", String(query.limit ?? 20));
    params.set("paginated", "1");
    if (query.cursor) {
        params.set("cursor", query.cursor);
    }
    const raw = await apiFetch(`/api/v1/publications?${params.toString()}`, undefined, token, undefined, signal);
    if (Array.isArray(raw)) {
        if (query.cursor) {
            throw new Error("control server does not support keyset publication pagination");
        }
        return { publications: raw, next_cursor: "", has_more: false };
    }
    return {
        publications: Array.isArray(raw?.publications) ? raw.publications : [],
        next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
        has_more: Boolean(raw?.has_more),
    };
}
export function listSchedules(token, signal) {
    return apiFetch("/api/v1/schedules", undefined, token, undefined, signal);
}
export function upsertSchedule(sched, token, csrfToken) {
    return apiFetch("/api/v1/schedules", {
        method: "POST",
        body: JSON.stringify(sched),
    }, token, csrfToken);
}
export function deleteSchedule(scheduleId, token, csrfToken) {
    return apiFetch(`/api/v1/schedules/${encodeURIComponent(scheduleId)}`, {
        method: "DELETE",
    }, token, csrfToken);
}
export function setScheduleEnabled(scheduleId, enabled, token, csrfToken) {
    return apiFetch(`/api/v1/schedules/${encodeURIComponent(scheduleId)}/enabled`, {
        method: "POST",
        body: JSON.stringify({ enabled }),
    }, token, csrfToken);
}
export function listWorkers(token, signal) {
    return apiFetch("/api/v1/workers", undefined, token, undefined, signal);
}
export function setWorkerDraining(workerId, draining, token, csrfToken) {
    const action = draining ? "drain" : "undrain";
    return apiFetch(`/api/v1/workers/${encodeURIComponent(workerId)}/${action}`, {
        method: "POST",
    }, token, csrfToken);
}
export function listBenchmarks(runId, limit = 50, token, signal) {
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    if (runId) {
        params.set("run_id", runId);
    }
    return apiFetch(`/api/v1/benchmarks?${params.toString()}`, undefined, token, undefined, signal);
}
export function getBenchmark(benchId, token, signal) {
    return apiFetch(`/api/v1/benchmarks/${encodeURIComponent(benchId)}`, undefined, token, undefined, signal);
}
export async function getBenchVariantDiff(benchId, variant, token, signal) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    return fetchReadWithIdleTimeout(`/api/v1/benchmarks/${encodeURIComponent(benchId)}/variants/${encodeURIComponent(variant)}/diff`, { credentials: "same-origin", headers }, signal, "text", { value: "" });
}
export async function streamRunEvents(runId, afterSeq, token, onEvent, signal, baseUrl = "", onOpen) {
    const headers = new Headers();
    headers.set("Accept", "text/event-stream");
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    const url = `${baseUrl}/api/v1/runs/${encodeURIComponent(runId)}/events?stream=1&after_seq=${encodeURIComponent(String(afterSeq))}`;
    const connectCtrl = new AbortController();
    const onOuterAbort = () => {
        connectCtrl.abort();
    };
    if (signal.aborted) {
        connectCtrl.abort();
    }
    else {
        signal.addEventListener("abort", onOuterAbort, { once: true });
    }
    let connectTimedOut = false;
    let connectTimer = setTimeout(() => {
        connectTimedOut = true;
        connectCtrl.abort();
    }, API_READ_TIMEOUT_MS);
    try {
        let resp;
        try {
            resp = await fetch(url, { credentials: "same-origin", headers, signal: connectCtrl.signal });
        }
        catch (err) {
            if (connectTimedOut) {
                throw new Error(`request timed out after ${API_READ_TIMEOUT_MS}ms`);
            }
            throw err;
        }
        finally {
            if (connectTimer !== undefined) {
                clearTimeout(connectTimer);
                connectTimer = undefined;
            }
        }
        if (!resp.ok) {
            throw new Error(`HTTP ${resp.status}`);
        }
        if (!resp.body) {
            throw new Error("missing response body for event stream");
        }
        onOpen?.();
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        const processBlock = (rawBlock) => {
            const lines = rawBlock.split(/\r?\n/);
            let eventName = "message";
            const dataLines = [];
            for (const line of lines) {
                if (line === "" || line.startsWith(":")) {
                    continue;
                }
                if (line.startsWith("event:")) {
                    eventName = line.slice("event:".length).trim();
                }
                else if (line.startsWith("data:")) {
                    dataLines.push(line.slice("data:".length).trimStart());
                }
            }
            if (eventName !== "oap-event" || dataLines.length === 0) {
                return;
            }
            const parsed = JSON.parse(dataLines.join("\n"));
            onEvent(parsed);
        };
        let chunk = await reader.read();
        while (!chunk.done) {
            buffer += decoder.decode(chunk.value, { stream: true });
            let splitMatch = /\r?\n\r?\n/.exec(buffer);
            while (splitMatch !== null) {
                const block = buffer.slice(0, splitMatch.index);
                buffer = buffer.slice(splitMatch.index + splitMatch[0].length);
                if (block.trim() !== "") {
                    processBlock(block);
                }
                splitMatch = /\r?\n\r?\n/.exec(buffer);
            }
            chunk = await reader.read();
        }
        buffer += decoder.decode();
        if (buffer.trim() !== "") {
            processBlock(buffer);
        }
    }
    finally {
        if (connectTimer !== undefined) {
            clearTimeout(connectTimer);
        }
        signal.removeEventListener("abort", onOuterAbort);
    }
}
