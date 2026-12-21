async function apiFetch(path, init, authToken, csrfToken) {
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
    const resp = await fetch(path, { ...init, credentials: "same-origin", headers });
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    return (await resp.json());
}
export function getAuthMe(token) {
    return apiFetch("/api/v1/auth/me", undefined, token);
}
export function logoutSession(csrfToken, token) {
    return apiFetch("/auth/logout", {
        method: "POST",
    }, token, csrfToken);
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
    const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/diff`, { credentials: "same-origin", headers });
    if (resp.status === 404) {
        return "";
    }
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    return resp.text();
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
export async function listRunPublications(runId, token) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/publications`, {
        credentials: "same-origin",
        headers,
    });
    if (resp.status === 404) {
        return [];
    }
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    return (await resp.json());
}
export function listGates(runId, token) {
    const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
    return apiFetch(`/api/v1/gates${query}`, undefined, token);
}
export function getGateStats(token) {
    return apiFetch("/api/v1/gates/stats", undefined, token);
}
export function resolveGate(gateId, action, actor, note, token, csrfToken) {
    return apiFetch(`/api/v1/gates/${encodeURIComponent(gateId)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ actor, note }),
    }, token, csrfToken);
}
export function listAllPublications(token) {
    return apiFetch("/api/v1/publications", undefined, token);
}
export function listSchedules(token) {
    return apiFetch("/api/v1/schedules", undefined, token);
}
export function listWorkers(token) {
    return apiFetch("/api/v1/workers", undefined, token);
}
export function listBenchmarks(runId, limit = 50, token) {
    const params = new URLSearchParams();
    params.set("limit", String(limit));
    if (runId) {
        params.set("run_id", runId);
    }
    return apiFetch(`/api/v1/benchmarks?${params.toString()}`, undefined, token);
}
export function getBenchmark(benchId, token) {
    return apiFetch(`/api/v1/benchmarks/${encodeURIComponent(benchId)}`, undefined, token);
}
export async function getBenchVariantDiff(benchId, variant, token) {
    const headers = new Headers();
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    const resp = await fetch(`/api/v1/benchmarks/${encodeURIComponent(benchId)}/variants/${encodeURIComponent(variant)}/diff`, { credentials: "same-origin", headers });
    if (resp.status === 404) {
        return "";
    }
    if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
    }
    return resp.text();
}
export async function streamRunEvents(runId, afterSeq, token, onEvent, signal, baseUrl = "", onOpen) {
    const headers = new Headers();
    headers.set("Accept", "text/event-stream");
    if (token) {
        headers.set("Authorization", `Bearer ${token}`);
    }
    const url = `${baseUrl}/api/v1/runs/${encodeURIComponent(runId)}/events?stream=1&after_seq=${encodeURIComponent(String(afterSeq))}`;
    const resp = await fetch(url, { credentials: "same-origin", headers, signal });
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
