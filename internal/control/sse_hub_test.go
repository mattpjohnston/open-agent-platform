package control

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type countingMarshaler struct {
	calls *int
	Value string
}

func (c countingMarshaler) MarshalJSON() ([]byte, error) {
	*c.calls++
	return json.Marshal(map[string]string{"value": c.Value})
}

func TestSSEHubSingleEncodeAndSlowClientIsolation(t *testing.T) {
	t.Parallel()

	hub := newSSEHub(time.Second, 4)
	defer hub.close()

	// Zero subscribers -> zero JSON marshaling work!
	encodeCalls := 0
	if n := hub.publishGlobal(countingMarshaler{calls: &encodeCalls, Value: "idle"}); n != 0 || encodeCalls != 0 {
		t.Fatalf("expected 0 deliveries and 0 encodes with no subscribers, got delivered=%d encodes=%d", n, encodeCalls)
	}

	// 25 fast subscribers + 1 slow subscriber that never drains its queue.
	const fastCount = 25
	fastSubs := make([]*sseSubscriber, fastCount)
	for i := range fastCount {
		sub, ok := hub.subscribeGlobal()
		if !ok {
			t.Fatalf("subscribeGlobal %d failed", i)
		}
		fastSubs[i] = sub
		defer hub.unsubscribeGlobal(sub)
	}
	slowSub, ok := hub.subscribeGlobal()
	if !ok {
		t.Fatal("subscribeGlobal slow failed")
	}
	defer hub.unsubscribeGlobal(slowSub)

	// Publish 10 frames while draining all fast subscribers; slow subscriber fills queue (cap=4) and gets evicted on frame 5.
	for msgIdx := 1; msgIdx <= 10; msgIdx++ {
		encodeCalls = 0
		hub.publishGlobal(countingMarshaler{
			calls: &encodeCalls,
			Value: fmt.Sprintf("msg-%d", msgIdx),
		})
		if encodeCalls != 1 {
			t.Fatalf("message %d encoded %d times; expected single-encode (1)", msgIdx, encodeCalls)
		}
		for fi, fs := range fastSubs {
			select {
			case frame := <-fs.ch:
				if !strings.Contains(frame.raw, fmt.Sprintf(`"msg-%d"`, msgIdx)) {
					t.Fatalf("fast sub %d got unexpected frame: %q", fi, frame.raw)
				}
			case <-time.After(time.Second):
				t.Fatalf("fast sub %d stalled waiting for msg-%d", fi, msgIdx)
			}
		}
	}

	select {
	case <-slowSub.done:
		if !slowSub.evicted.Load() {
			t.Fatal("expected slow subscriber to be flagged as evicted")
		}
	case <-time.After(time.Second):
		t.Fatal("slow subscriber was not disconnected after exceeding queue cap")
	}
}

func TestGlobalSSEStreamHandshakeAndServerRequestResolved(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	opToken := "sse-op-" + t.Name()
	srv, err := NewServer(ServerConfig{
		Store:     st,
		AuthToken: opToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.sseHub.keepaliveInterval = 100 * time.Millisecond

	ts := httptest.NewServer(srv)
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		ts.Close()
	}()

	// Unauthenticated request to /api/v1/events/stream fails closed with 401.
	unauthReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/api/v1/events/stream", nil)
	unauthResp, err := ts.Client().Do(unauthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated global stream, got %d", unauthResp.StatusCode)
	}

	// Open two concurrent global SSE subscribers (simulating Desktop + Phone).
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer streamCancel()

	openStream := func() (*http.Response, *bufio.Scanner) {
		req, rerr := http.NewRequestWithContext(streamCtx, http.MethodGet, ts.URL+"/api/v1/events/stream", nil)
		if rerr != nil {
			t.Fatal(rerr)
		}
		req.Header.Set("Authorization", "Bearer "+opToken)
		resp, derr := ts.Client().Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on global SSE stream, got %d", resp.StatusCode)
		}
		return resp, bufio.NewScanner(resp.Body)
	}

	respA, scanA := openStream()
	defer func() { _ = respA.Body.Close() }()
	respB, scanB := openStream()
	defer func() { _ = respB.Body.Close() }()

	readNextData := func(sc *bufio.Scanner, wantType string) map[string]any {
		t.Helper()
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var msg map[string]any
			if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &msg); err != nil {
				t.Fatalf("malformed SSE JSON: %v (%s)", err, line)
			}
			if wantType == "" || msg["type"] == wantType {
				return msg
			}
		}
		t.Fatalf("stream closed before receiving type=%q (err=%v)", wantType, sc.Err())
		return nil
	}

	// Both clients immediately receive server.connected handshake.
	if m := readNextData(scanA, "server.connected"); m["type"] != "server.connected" {
		t.Fatalf("unexpected handshake A: %+v", m)
	}
	if m := readNextData(scanB, "server.connected"); m["type"] != "server.connected" {
		t.Fatalf("unexpected handshake B: %+v", m)
	}

	// Create session + permission + approve permission via HTTP API -> both SSE clients receive serverRequest/resolved!
	postJSON := func(path string, body any) map[string]any {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+opToken)
		req.Header.Set("Content-Type", "application/json")
		resp, derr := ts.Client().Do(req)
		if derr != nil {
			t.Fatal(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 300 {
			t.Fatalf("POST %s returned %d", path, resp.StatusCode)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	created := postJSON("/api/v1/sessions", map[string]any{
		"repo":    "org/sse-repo",
		"prompt":  "Test global SSE",
		"harness": "native",
	})
	sid := fmt.Sprint(created["id"])
	perm := postJSON("/api/v1/sessions/"+sid+"/permissions", map[string]any{
		"tool_name": "deploy",
		"summary":   "Approve deploy",
	})
	pid := fmt.Sprint(perm["id"])
	postJSON("/api/v1/sessions/"+sid+"/permissions/"+pid+"/approve", map[string]any{})

	resolvedA := readNextData(scanA, "serverRequest/resolved")
	resolvedB := readNextData(scanB, "serverRequest/resolved")
	for _, ev := range []map[string]any{resolvedA, resolvedB} {
		if ev["session_id"] != sid || ev["request_id"] != pid || ev["request_kind"] != "permission" || ev["decision"] != string(domain.ToolPermissionApproved) {
			t.Fatalf("unexpected serverRequest/resolved payload: %+v", ev)
		}
	}
}

type blockingCoalesceStore struct {
	store.Store
	entered       chan struct{}
	release       chan struct{}
	enterOnce     sync.Once
	afterShutdown atomic.Bool
	postShutCalls atomic.Int64
}

func (b *blockingCoalesceStore) ListCraftSessions(ctx context.Context, limit int) ([]domain.CraftSession, error) {
	if b.afterShutdown.Load() {
		b.postShutCalls.Add(1)
	}
	b.enterOnce.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.Store.ListCraftSessions(ctx, limit)
}

// TestRound2Finding8SSECoalescerStopWaitsForInFlightFlush verifies that ssePublishCoalescer.stop()
// blocks until any in-flight flushCoalescedSessionUpdated finishes so Server.Shutdown() completes
// with zero post-shutdown store calls.
func TestRound2Finding8SSECoalescerStopWaitsForInFlightFlush(t *testing.T) {
	t.Parallel()

	baseStore, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseStore.Close() }()

	blocking := &blockingCoalesceStore{
		Store:   baseStore,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	srv, err := NewServer(ServerConfig{
		Store:     blocking,
		AuthToken: "r2-f8-" + t.Name(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.sseCoalescer.window = 5 * time.Millisecond

	sub, ok := srv.sseHub.subscribeGlobal()
	if !ok {
		t.Fatal("subscribeGlobal failed")
	}
	defer srv.sseHub.unsubscribeGlobal(sub)

	srv.publishSessionUpdated("craft-coalesce-1", "test")
	select {
	case <-blocking.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight coalesced flush to start")
	}

	shutDone := make(chan error, 1)
	go func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutDone <- srv.Shutdown(shutCtx)
	}()

	// Shutdown MUST remain blocked while the coalesced flush is still in flight.
	select {
	case serr := <-shutDone:
		t.Fatalf("Shutdown returned prematurely while coalesced flush was still in flight (err=%v)", serr)
	case <-time.After(50 * time.Millisecond):
	}

	close(blocking.release)
	select {
	case serr := <-shutDone:
		if serr != nil {
			t.Fatalf("Shutdown returned error: %v", serr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not finish after releasing in-flight flush")
	}

	blocking.afterShutdown.Store(true)
	// Publish attempts after shutdown must be ignored with zero store calls.
	srv.publishSessionUpdated("craft-coalesce-2", "post-shutdown")
	time.Sleep(30 * time.Millisecond)
	if calls := blocking.postShutCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 post-shutdown store calls, got %d", calls)
	}
}

// TestRound2Finding8ReleaseDispatchedLeasePublishesSSE verifies that releaseDispatchedLease
// emits a global SSE session/updated event with reason="lease.released" when rok == true
// (re-queuing a leased run back to pending).
func TestRound2Finding8ReleaseDispatchedLeasePublishesSSE(t *testing.T) {
	t.Parallel()

	st, err := store.OpenSQLite(t.TempDir(), security.NewSecretBackstop())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	srv, err := NewServer(ServerConfig{
		Store:     st,
		AuthToken: "r2-f8-lease-" + t.Name(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.sseCoalescer.window = 10 * time.Millisecond
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	now := time.Now().UTC()
	runID := "run-r2f8-lease"
	runRec := domain.Run{
		ID:        runID,
		Mode:      domain.RunModeCraft,
		Status:    domain.RunStatusPending,
		Repo:      "org/lease-sse",
		Harness:   "exec",
		CreatedAt: now,
		UpdatedAt: now,
	}
	jobRec := store.QueuedJobRecord{
		RunID:      runID,
		Mode:       domain.RunModeCraft,
		Repo:       "org/lease-sse",
		Harness:    "exec",
		Command:    []string{"true"},
		State:      "queued",
		EnqueuedAt: now,
	}
	if err := st.CreateQueuedRuns(context.Background(), []domain.Run{runRec}, []store.QueuedJobRecord{jobRec}); err != nil {
		t.Fatal(err)
	}
	claimed, ok, err := st.LeaseQueuedJob(context.Background(), runID, "worker-a", "lease-1", now)
	if err != nil || !ok || claimed.RunID != runID {
		t.Fatalf("LeaseQueuedJob failed: ok=%v err=%v", ok, err)
	}

	sub, ok := srv.sseHub.subscribeGlobal()
	if !ok {
		t.Fatal("subscribeGlobal failed")
	}
	defer srv.sseHub.unsubscribeGlobal(sub)

	if err := srv.releaseDispatchedLease(runID, "worker-a", "lease-1"); err != nil {
		t.Fatalf("releaseDispatchedLease failed: %v", err)
	}

	select {
	case frame := <-sub.ch:
		if !strings.Contains(frame.raw, `"type":"session/updated"`) ||
			!strings.Contains(frame.raw, `"reason":"lease.released"`) ||
			!strings.Contains(frame.raw, `"`+runID+`"`) {
			t.Fatalf("unexpected SSE frame on lease release: %s", frame.raw)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for lease.released global SSE event")
	}
}
