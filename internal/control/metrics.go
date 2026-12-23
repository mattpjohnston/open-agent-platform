package control

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

var (
	metricsModes = []domain.RunMode{domain.RunModeCraft, domain.RunModeChore}
	metricsRunSt = []domain.RunStatus{
		domain.RunStatusPending,
		domain.RunStatusRunning,
		domain.RunStatusSucceeded,
		domain.RunStatusFailed,
		domain.RunStatusCancelled,
		domain.RunStatusBlocked,
	}
	metricsGateDecisions = []domain.GateDecision{
		domain.GateDecisionPending,
		domain.GateDecisionApproved,
		domain.GateDecisionRejected,
	}
	metricsGateKinds = []domain.GateKind{
		domain.GateKindTaste,
		domain.GateKindAccountability,
		domain.GateKindMeatProxy,
	}
	metricsPubStates = []domain.PublicationState{
		domain.PublicationStatePrepared,
		domain.PublicationStateReserved,
		domain.PublicationStatePushPending,
		domain.PublicationStatePushed,
		domain.PublicationStatePRPending,
		domain.PublicationStatePublished,
		domain.PublicationStateReconciliationRequired,
		domain.PublicationStateFailed,
	}
	metricsJobStates = []string{"queued", "leased", "paused", "done"}
)

// withMetricsAuth grants read-only access to /metrics for either the dedicated
// MetricsAuthToken (isolated strictly to /metrics) or any authenticated operator/viewer.
func (s *Server) withMetricsAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if expected := strings.TrimSpace(s.cfg.MetricsAuthToken); expected != "" && hdr != "" {
			if tok, ok := extractBearerToken(hdr); ok &&
				len(tok) == len(expected) &&
				subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
				next(w, r)
				return
			}
		}
		if _, _, _, ok := s.authenticateAPIRequest(r); ok {
			next(w, r)
			return
		}
		writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing metrics token")
	}
}

func addInt64Metric(acc, delta int64) (int64, bool) {
	if (delta > 0 && acc > math.MaxInt64-delta) || (delta < 0 && acc < math.MinInt64-delta) {
		return 0, false
	}
	return acc + delta, true
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	snap, err := s.store.GetMetricsSnapshot(r.Context())
	if err != nil {
		writeControlError(w, http.StatusInternalServerError, "metrics_store_failed", "cannot collect metrics snapshot")
		return
	}
	qStats := s.queue.Stats()

	s.mu.Lock()
	workersOnline := len(s.workers)
	workersDraining := 0
	var workersActive, workersMax int64
	workerOverflow := false
	for _, wc := range s.workers {
		if wc.info.Draining {
			workersDraining++
		}
		var ok bool
		var leased int64
		for _, leaseID := range wc.assignedRuns {
			if leaseID != "reserving" {
				leased++
			}
		}
		if workersActive, ok = addInt64Metric(workersActive, leased); !ok {
			workerOverflow = true
			break
		}
		if workersMax, ok = addInt64Metric(workersMax, int64(wc.info.MaxConcurrent)); !ok {
			workerOverflow = true
			break
		}
	}
	s.mu.Unlock()
	if workerOverflow {
		writeControlError(w, http.StatusInternalServerError, "metrics_overflow", "worker capacity metric aggregation overflow")
		return
	}

	uptime := s.now().Sub(s.startedAt).Seconds()
	if uptime < 0 {
		uptime = 0
	}

	var buf bytes.Buffer
	writeMetricHeader(&buf, "oap_up", "Control server liveness indicator.", "gauge")
	buf.WriteString("oap_up 1\n")

	writeMetricHeader(&buf, "oap_server_uptime_seconds", "Seconds since control server start.", "gauge")
	buf.WriteString("oap_server_uptime_seconds " + strconv.FormatFloat(uptime, 'f', 3, 64) + "\n")

	writeMetricHeader(&buf, "oap_queue_depth", "In-memory dispatch queue depth by governance mode.", "gauge")
	fmt.Fprintf(&buf, "oap_queue_depth{mode=\"craft\"} %d\n", qStats.CraftQueued)
	fmt.Fprintf(&buf, "oap_queue_depth{mode=\"chore\"} %d\n", qStats.ChoreQueued)

	writeMetricHeader(&buf, "oap_workers_online", "Number of connected outbound workers.", "gauge")
	fmt.Fprintf(&buf, "oap_workers_online %d\n", workersOnline)
	writeMetricHeader(&buf, "oap_workers_draining", "Number of connected outbound workers currently draining.", "gauge")
	fmt.Fprintf(&buf, "oap_workers_draining %d\n", workersDraining)
	writeMetricHeader(&buf, "oap_workers_active_runs", "Sum of active leased runs assigned to connected workers.", "gauge")
	fmt.Fprintf(&buf, "oap_workers_active_runs %d\n", workersActive)
	writeMetricHeader(&buf, "oap_workers_max_concurrent", "Sum of declared concurrency slots across connected workers.", "gauge")
	fmt.Fprintf(&buf, "oap_workers_max_concurrent %d\n", workersMax)

	writeMetricHeader(&buf, "oap_runs_total", "Persisted runs partitioned by mode and status.", "gauge")
	for _, mode := range metricsModes {
		for _, status := range metricsRunSt {
			var count int
			if snap.RunsByModeStatus[mode] != nil {
				count = snap.RunsByModeStatus[mode][status]
			}
			fmt.Fprintf(&buf, "oap_runs_total{mode=%q,status=%q} %d\n", string(mode), string(status), count)
		}
	}

	writeMetricHeader(&buf, "oap_usage_requests_total", "Total model requests recorded across persisted runs.", "gauge")
	fmt.Fprintf(&buf, "oap_usage_requests_total %d\n", snap.UsageRequests)
	writeMetricHeader(&buf, "oap_usage_input_tokens_total", "Total input tokens recorded across persisted runs.", "gauge")
	fmt.Fprintf(&buf, "oap_usage_input_tokens_total %d\n", snap.UsageInputTokens)
	writeMetricHeader(&buf, "oap_usage_output_tokens_total", "Total output tokens recorded across persisted runs.", "gauge")
	fmt.Fprintf(&buf, "oap_usage_output_tokens_total %d\n", snap.UsageOutputTokens)
	writeMetricHeader(&buf, "oap_usage_estimated_usd_total", "Total estimated model spend in USD across persisted runs.", "gauge")
	buf.WriteString("oap_usage_estimated_usd_total " + strconv.FormatFloat(snap.UsageEstimatedUSD, 'f', 6, 64) + "\n")

	writeMetricHeader(&buf, "oap_gates_total", "Persisted governance gates partitioned by decision.", "gauge")
	gateDecisionCounts := map[domain.GateDecision]int{
		domain.GateDecisionPending:  snap.GateStats.Pending,
		domain.GateDecisionApproved: snap.GateStats.Approved,
		domain.GateDecisionRejected: snap.GateStats.Rejected,
	}
	for _, dec := range metricsGateDecisions {
		fmt.Fprintf(&buf, "oap_gates_total{decision=%q} %d\n", string(dec), gateDecisionCounts[dec])
	}

	writeMetricHeader(&buf, "oap_gates_by_kind", "Persisted governance gates partitioned by kind.", "gauge")
	for _, kind := range metricsGateKinds {
		fmt.Fprintf(&buf, "oap_gates_by_kind{kind=%q} %d\n", string(kind), snap.GateStats.ByKind[kind])
	}

	writeMetricHeader(&buf, "oap_gates_meat_proxy_ratio", "Fraction of governance gates classified as meat_proxy.", "gauge")
	buf.WriteString("oap_gates_meat_proxy_ratio " + strconv.FormatFloat(snap.GateStats.MeatProxyRatio, 'f', 6, 64) + "\n")

	writeMetricHeader(&buf, "oap_publications_total", "Persisted publications partitioned by lifecycle state.", "gauge")
	for _, state := range metricsPubStates {
		fmt.Fprintf(&buf, "oap_publications_total{state=%q} %d\n", string(state), snap.PublicationsByState[state])
	}

	writeMetricHeader(&buf, "oap_schedules_total", "Persisted recurring cron schedules partitioned by enabled state.", "gauge")
	fmt.Fprintf(&buf, "oap_schedules_total{enabled=\"true\"} %d\n", snap.SchedulesEnabled)
	fmt.Fprintf(&buf, "oap_schedules_total{enabled=\"false\"} %d\n", snap.SchedulesDisabled)

	writeMetricHeader(&buf, "oap_queued_jobs_total", "Persisted queued job records partitioned by state.", "gauge")
	for _, st := range metricsJobStates {
		fmt.Fprintf(&buf, "oap_queued_jobs_total{state=%q} %d\n", st, snap.QueuedJobsByState[st])
	}

	writeMetricHeader(&buf, "oap_store_db_bytes", "Size in bytes of the SQLite database file.", "gauge")
	fmt.Fprintf(&buf, "oap_store_db_bytes %d\n", snap.DBBytes)
	writeMetricHeader(&buf, "oap_store_wal_bytes", "Size in bytes of the SQLite WAL file.", "gauge")
	fmt.Fprintf(&buf, "oap_store_wal_bytes %d\n", snap.WALBytes)
	writeMetricHeader(&buf, "oap_store_schema_version", "Current SQLite schema user_version.", "gauge")
	fmt.Fprintf(&buf, "oap_store_schema_version %d\n", snap.SchemaVersion)

	if s.backstop != nil {
		if berr := s.backstop.Check(buf.Bytes()); berr != nil {
			writeBoundaryError(w, berr)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func writeMetricHeader(buf *bytes.Buffer, name, help, kind string) {
	fmt.Fprintf(buf, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}
