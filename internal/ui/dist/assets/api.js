async function apiFetch(path, init, authToken) {
    const headers = new Headers(init?.headers ?? {});
    if (authToken) {
        headers.set("Authorization", `Bearer ${authToken}`);
    }
    if (init?.body && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(path, { ...init, headers });
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    return (await resp.json());
}
export function fetchHealth(token) {
    return apiFetch("/api/v1/health", undefined, token);
}
export function listRuns(limit = 50, token) {
    return apiFetch(`/api/v1/runs?limit=${encodeURIComponent(String(limit))}`, undefined, token);
}
export function getRun(runId, token) {
    return apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}`, undefined, token);
}
export function listRunEvents(runId, afterSeq = 0, token) {
    return apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}/events?after_seq=${encodeURIComponent(String(afterSeq))}`, undefined, token);
}
export async function getRunDiff(runId, token) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/diff`, { headers });
    if (resp.status === 404) {
        return "";
    }
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    return resp.text();
}
export function sendSteer(runId, author, content, token) {
    return apiFetch(`/api/v1/runs/${encodeURIComponent(runId)}/steer`, {
        method: "POST",
        body: JSON.stringify({ author, content }),
    }, token);
}
export function listGates(runId, token) {
    const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
    return apiFetch(`/api/v1/gates${query}`, undefined, token);
}
export function getGateStats(token) {
    return apiFetch("/api/v1/gates/stats", undefined, token);
}
export function resolveGate(gateId, action, actor, note, token) {
    return apiFetch(`/api/v1/gates/${encodeURIComponent(gateId)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ actor, note }),
    }, token);
}
export function listWorkers(token) {
    return apiFetch("/api/v1/workers", undefined, token);
}
