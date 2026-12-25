package craft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/guidance"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultMaxParallelChecks = 3
	defaultCheckTimeout      = 90 * time.Second
)

// CheckFinding represents one structured, security-scanned finding emitted by a scoped
// .agents/checks/*.md read-only cross-family review check.
type CheckFinding struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	Severity   string `json:"severity"`
	Summary    string `json:"summary"`
	Suggestion string `json:"suggestion,omitempty"`
}

// CheckOutcome summarizes the execution and persisted review chips of one scoped check.
type CheckOutcome struct {
	CheckName       string         `json:"check_name"`
	CheckPath       string         `json:"check_path"`
	Severity        string         `json:"severity"`
	ReviewerHarness string         `json:"reviewer_harness,omitempty"`
	ReviewerModel   string         `json:"reviewer_model,omitempty"`
	Clean           bool           `json:"clean"`
	Findings        []CheckFinding `json:"findings,omitempty"`
	CommentIDs      []string       `json:"comment_ids,omitempty"`
	Skipped         bool           `json:"skipped,omitempty"`
	SkipReason      string         `json:"skip_reason,omitempty"`
	Error           string         `json:"error,omitempty"`
}

type resolvedCheckReviewer struct {
	harness   harness.CraftHarness
	name      string
	model     string
	provider  string
	command   []string
	env       []string
	claimID   string
	router    *routing.Router
	available bool
}

func (r resolvedCheckReviewer) release() {
	if r.router != nil && r.claimID != "" {
		_ = r.router.ReleaseClaim(context.Background(), r.claimID)
	}
}

// activeCheckHandle serializes Interrupt and Close on each in-flight check handle so an
// operator interrupt can never race with handle closure or signal a reaped child PID.
type activeCheckHandle struct {
	mu     sync.Mutex
	handle harness.CraftSessionHandle
	closed bool
}

func (a *activeCheckHandle) interrupt(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.handle == nil {
		return
	}
	_ = a.handle.Interrupt(ctx)
}

func (a *activeCheckHandle) close(ctx context.Context) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	h := a.handle
	a.handle = nil
	a.mu.Unlock()
	if h != nil {
		_ = h.Close(ctx)
	}
}

func (e *Engine) runParallelChecks(
	ctx context.Context,
	sessMu *sync.Mutex,
	sess *domain.CraftSession,
	p sessionLoopParams,
	patch []byte,
) ([]CheckOutcome, error) {
	if len(patch) == 0 {
		return nil, nil
	}
	backstop := e.backstop()
	changedFiles, err := security.ExtractSafeDiffFiles(string(patch))
	if err != nil {
		return nil, err
	}
	if len(changedFiles) == 0 {
		return nil, nil
	}

	sessMu.Lock()
	repoRoot := sess.RepoRoot
	sessionID := sess.ID
	sessionMode := sess.Mode
	authorModel := sess.Model
	authorDecision := sess.RoutingDecision
	sessMu.Unlock()

	// Discover checks strictly from host-trusted repoRoot so an untrusted agent cannot
	// weaken or delete .agents/checks/*.md inside its mutable worktree.
	checks, err := guidance.DiscoverChecks(repoRoot, backstop, e.Canary)
	if err != nil {
		return nil, err
	}
	matched := guidance.MatchChecks(checks, changedFiles)
	if len(matched) == 0 {
		return nil, nil
	}

	var authorFamily domain.ModelFamily
	if authorDecision != nil {
		authorFamily = authorDecision.Selected.EffectiveModelFamily()
	} else {
		authorFamily = domain.InferModelFamily(p.h.Name(), p.provider, authorModel)
	}

	maxConc := e.MaxParallelChecks
	if maxConc <= 0 {
		maxConc = defaultMaxParallelChecks
	}
	checkTimeout := e.CheckTimeout
	if checkTimeout <= 0 {
		checkTimeout = defaultCheckTimeout
	}

	diffText := string(patch)
	if len(diffText) > maxReviewDiffBytes {
		diffText = diffText[:maxReviewDiffBytes] + "\n...[diff truncated]"
	}

	checkCtx, checkCancel := context.WithCancel(ctx)
	defer checkCancel()

	var (
		activeMu      sync.Mutex
		activeHandles = make(map[int]*activeCheckHandle)
		interruptDone = make(chan struct{})
	)
	stopWatch := context.AfterFunc(checkCtx, func() {
		defer close(interruptDone)
		activeMu.Lock()
		handles := make([]*activeCheckHandle, 0, len(activeHandles))
		for _, h := range activeHandles {
			handles = append(handles, h)
		}
		activeMu.Unlock()

		var iwg sync.WaitGroup
		for _, ah := range handles {
			iwg.Add(1)
			go func(target *activeCheckHandle) {
				defer iwg.Done()
				ic, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				target.interrupt(ic)
			}(ah)
		}
		iwg.Wait()
	})
	defer func() {
		if !stopWatch() {
			<-interruptDone
		}
	}()

	sem := make(chan struct{}, maxConc)
	outcomes := make([]CheckOutcome, len(matched))
	var (
		wg       sync.WaitGroup
		fatalMu  sync.Mutex
		fatalErr error
	)
	recordFatal := func(ferr error) {
		if ferr == nil {
			return
		}
		fatalMu.Lock()
		if fatalErr == nil || (errors.Is(ferr, security.ErrCanaryLeak) && !errors.Is(fatalErr, security.ErrCanaryLeak)) {
			fatalErr = ferr
		}
		fatalMu.Unlock()
		checkCancel()
	}

	for idx, chk := range matched {
		if checkCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i int, check guidance.CheckDoc) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-checkCtx.Done():
				return
			}

			perCtx, perCancel := context.WithTimeout(checkCtx, checkTimeout)
			defer perCancel()

			out, ferr := e.runSingleCheck(
				perCtx, i, check, sessionID, repoRoot, sessionMode, authorFamily, p, changedFiles, diffText,
				&activeMu, activeHandles,
			)
			outcomes[i] = out
			if ferr != nil {
				recordFatal(ferr)
			}
		}(idx, chk)
	}
	wg.Wait()

	if fatalErr != nil {
		return outcomes, fatalErr
	}
	if ctx.Err() != nil {
		return outcomes, ctx.Err()
	}

	// Persist findings (and NOT RUN audit records for skipped checks) deterministically
	// in check order so craft_entries and inline SessionReviewComment chips are reproducible
	// and free of concurrent interleaving.
	var skipBlockErr error
	for i := range outcomes {
		out := &outcomes[i]
		if out.Skipped {
			skipPayload := map[string]any{
				"control_meta": true,
				"check_review": true,
				"check_name":   out.CheckName,
				"check_path":   out.CheckPath,
				"severity":     out.Severity,
				"clean":        false,
				"skipped":      true,
				"status":       "NOT RUN",
				"skip_reason":  firstNonEmptyStr(out.SkipReason, "no cross-family reviewer available"),
				"text":         formatCheckEntrySummary(*out),
			}
			if aerr := e.appendJSONEntry(ctx, sessMu, sess, domain.CraftEntryReview, skipPayload); aerr != nil {
				return outcomes, aerr
			}
			if skipBlockErr == nil && (out.Severity == "critical" || out.Severity == "high") {
				skipBlockErr = security.GateBlockedError("high/critical scoped check was NOT RUN: cross-family reviewer unavailable")
			}
			continue
		}

		// Pre-build and validate every SessionReviewComment before inserting any of them
		// so a malformed header/body can never leave half-written review chips.
		comments := make([]domain.SessionReviewComment, 0, len(out.Findings))
		commentIDs := make([]string, 0, len(out.Findings))
		for _, f := range out.Findings {
			cid, idErr := newCraftID("rc")
			if idErr != nil {
				return outcomes, idErr
			}
			hunkHeader := sanitizeHunkHeader(fmt.Sprintf("check:%s [%s]", out.CheckName, f.Severity))
			comment := domain.SessionReviewComment{
				ID:         cid,
				SessionID:  sessionID,
				DiffScope:  domain.DiffScopeTurn,
				FilePath:   f.File,
				LineStart:  f.Line,
				LineEnd:    f.Line,
				HunkHeader: hunkHeader,
				Body:       formatCheckCommentBody(out.CheckName, f),
				CreatedAt:  e.now(),
			}
			if verr := comment.Validate(); verr != nil {
				return outcomes, security.InvalidInputError("invalid scoped check review comment")
			}
			comments = append(comments, comment)
			commentIDs = append(commentIDs, cid)
		}

		for _, comment := range comments {
			if cerr := e.Store.CreateSessionReviewComment(ctx, comment); cerr != nil {
				return outcomes, cerr
			}
		}
		out.CommentIDs = commentIDs

		entryPayload := map[string]any{
			"control_meta":       true,
			"check_review":       true,
			"check_name":         out.CheckName,
			"check_path":         out.CheckPath,
			"severity":           out.Severity,
			"reviewer_harness":   out.ReviewerHarness,
			"reviewer_model":     out.ReviewerModel,
			"clean":              out.Clean,
			"findings":           out.Findings,
			"review_comment_ids": commentIDs,
			"review_comments":    comments,
			"text":               formatCheckEntrySummary(*out),
		}
		if out.Error != "" {
			entryPayload["error"] = out.Error
		}
		if aerr := e.appendJSONEntry(ctx, sessMu, sess, domain.CraftEntryReview, entryPayload); aerr != nil {
			return outcomes, aerr
		}
	}

	return outcomes, skipBlockErr
}

func violatesCheckCrossFamily(authorFamily, revFamily domain.ModelFamily) bool {
	if authorFamily == domain.ModelFamilyUnknown || revFamily == domain.ModelFamilyUnknown {
		return true
	}
	return revFamily == authorFamily
}

func (e *Engine) resolveCheckReviewer(
	ctx context.Context,
	check guidance.CheckDoc,
	authorFamily domain.ModelFamily,
	sessionMode domain.CraftTrustMode,
	sessionID string,
	p sessionLoopParams,
) (resolvedCheckReviewer, error) {
	explicitHarness := strings.ToLower(strings.TrimSpace(check.Harness))
	explicitModel := strings.TrimSpace(check.Model)
	explicitProvider := ""
	explicitCmd := []string(nil)
	explicitEnv := []string(nil)
	inheritedSessionReviewer := false

	// Only inherit the session reviewer when the check declares neither a custom harness
	// nor a custom model so a check-level model cannot be misrouted to an incompatible
	// harness/provider or have an unknown family masked by p.reviewHarness.
	if explicitHarness == "" && explicitModel == "" && strings.TrimSpace(p.reviewHarness) != "" {
		explicitHarness = strings.ToLower(strings.TrimSpace(p.reviewHarness))
		explicitModel = strings.TrimSpace(p.reviewModel)
		explicitProvider = strings.TrimSpace(p.reviewProvider)
		explicitCmd = p.reviewCommand
		explicitEnv = p.reviewEnv
		inheritedSessionReviewer = true
	}

	if explicitHarness != "" {
		baseProvider := explicitProvider
		if inheritedSessionReviewer && baseProvider == "" {
			baseProvider = p.provider
		}
		revProvider, revModel := resolveReviewProviderAndModel(baseProvider, explicitModel)
		revFamily := domain.InferModelFamily(explicitHarness, revProvider, revModel)
		if violatesCheckCrossFamily(authorFamily, revFamily) {
			// Enforce fail-closed cross-family separation: try router fallback excluding authorFamily.
			if fallback := e.resolveAutoCheckReviewer(ctx, authorFamily, sessionMode, sessionID, p.reviewRole, ""); fallback.available {
				return fallback, nil
			}
			return resolvedCheckReviewer{}, security.GateBlockedError("scoped check requires cross-family reviewer distinct from author family")
		}
		rh, err := ResolveHarness(ctx, explicitHarness, e.registry())
		if err != nil {
			return resolvedCheckReviewer{}, err
		}
		return resolvedCheckReviewer{
			harness:   rh,
			name:      rh.Name(),
			model:     revModel,
			provider:  revProvider,
			command:   explicitCmd,
			env:       explicitEnv,
			available: true,
		}, nil
	}

	// Automatic cross-family selection via routing.Router when no explicit harness was set.
	if explicitModel != "" {
		// Fail closed on unrecognized or same-family check models before passing ManualModel
		// into the router (which could otherwise attach it to a single-vendor base entry).
		modFam := domain.InferModelFamily("", "", explicitModel)
		if !violatesCheckCrossFamily(authorFamily, modFam) {
			if rev := e.resolveAutoCheckReviewer(ctx, authorFamily, sessionMode, sessionID, p.reviewRole, explicitModel); rev.available {
				return rev, nil
			}
		}
		// Check specified a model that violated cross-family or was unavailable; try router
		// without manual model override, and fail closed if no cross-family reviewer exists.
		if fallback := e.resolveAutoCheckReviewer(ctx, authorFamily, sessionMode, sessionID, p.reviewRole, ""); fallback.available {
			return fallback, nil
		}
		return resolvedCheckReviewer{}, security.GateBlockedError("scoped check model requires cross-family reviewer distinct from author family")
	}

	return e.resolveAutoCheckReviewer(ctx, authorFamily, sessionMode, sessionID, p.reviewRole, ""), nil
}

func (e *Engine) resolveAutoCheckReviewer(
	ctx context.Context,
	authorFamily domain.ModelFamily,
	sessionMode domain.CraftTrustMode,
	sessionID, reviewRole, explicitModel string,
) resolvedCheckReviewer {
	if authorFamily == domain.ModelFamilyUnknown {
		return resolvedCheckReviewer{available: false}
	}
	rtr, rerr := e.effectiveRouter()
	if rerr != nil || rtr == nil {
		return resolvedCheckReviewer{available: false}
	}
	dec, derr := rtr.Resolve(ctx, routing.ResolveRequest{
		Role:          firstNonEmptyStr(reviewRole, "reviewer"),
		Mode:          domain.RunModeCraft,
		TrustMode:     sessionMode,
		RunID:         sessionID,
		ExcludeFamily: authorFamily,
		ManualModel:   explicitModel,
	})
	if derr != nil {
		return resolvedCheckReviewer{available: false}
	}
	if violatesCheckCrossFamily(authorFamily, dec.Selected.EffectiveModelFamily()) {
		_ = rtr.ReleaseClaim(context.Background(), dec.ClaimID)
		return resolvedCheckReviewer{available: false}
	}
	rh, herr := ResolveHarness(ctx, dec.Selected.Harness, e.registry())
	if herr != nil {
		_ = rtr.ReleaseClaim(context.Background(), dec.ClaimID)
		return resolvedCheckReviewer{available: false}
	}
	return resolvedCheckReviewer{
		harness:   rh,
		name:      rh.Name(),
		model:     dec.Selected.Model,
		provider:  dec.Selected.Provider,
		claimID:   dec.ClaimID,
		router:    rtr,
		available: true,
	}
}

func (e *Engine) runSingleCheck(
	ctx context.Context,
	idx int,
	check guidance.CheckDoc,
	sessionID string,
	repoRoot string,
	sessionMode domain.CraftTrustMode,
	authorFamily domain.ModelFamily,
	p sessionLoopParams,
	changedFiles []string,
	diffText string,
	activeMu *sync.Mutex,
	activeHandles map[int]*activeCheckHandle,
) (CheckOutcome, error) {
	out := CheckOutcome{
		CheckName: check.Name,
		CheckPath: check.Path,
		Severity:  check.Severity,
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}

	backstop := e.backstop()
	rev, err := e.resolveCheckReviewer(ctx, check, authorFamily, sessionMode, sessionID, p)
	if err != nil {
		cleanErr, serr := scrubCheckField(err.Error(), backstop, e.Canary)
		if serr != nil {
			return out, serr
		}
		out.Error = cleanErr
		return out, err
	}
	if !rev.available || rev.harness == nil {
		out.Skipped = true
		if authorFamily == domain.ModelFamilyUnknown {
			out.SkipReason = "author model family is unknown; cross-family reviewer cannot be verified"
		} else {
			out.SkipReason = "no cross-family reviewer available"
		}
		return out, nil
	}
	defer rev.release()

	if sessionMode == domain.CraftTrustModeVaultSandbox && (p.sbRunner == nil || p.sbInst == nil) {
		return out, security.InvalidInputError("vault sandbox check review requires sandbox runner and instance")
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}

	out.ReviewerHarness = rev.name
	out.ReviewerModel = rev.model

	revSess, err := rev.harness.Open(ctx, harness.CraftOpenConfig{
		SessionID:          fmt.Sprintf("%s-chk-%d", sessionID, idx),
		Mode:               sessionMode,
		WorkDir:            p.snap.WorkDir,
		Model:              rev.model,
		Profile:            p.profile,
		Provider:           rev.provider,
		ProviderConfigPath: p.configPath,
		ProxySocket:        p.proxySocket,
		ShimBinary:         p.shimBinary,
		Placeholder:        p.placeholder,
		Command:            rev.command,
		Env:                withGuidanceEnv(rev.env, repoRoot, nil),
		Runner:             p.sbRunner,
		Instance:           p.sbInst,
		Backstop:           backstop,
		Canary:             e.Canary,
		ReadOnly:           true,
		OnPermission: func(_ context.Context, req harness.PermissionRequest) (harness.PermissionDecision, error) {
			if strings.EqualFold(strings.TrimSpace(req.Tool), "read") {
				return harness.PermissionDecision{Allow: true, Scope: "once"}, nil
			}
			return harness.PermissionDecision{Allow: false, Reason: "read-only scoped check denies mutations", Scope: "deny"}, nil
		},
	})
	if err != nil {
		if isCraftSecurityErr(err) || errors.Is(err, context.Canceled) {
			return out, err
		}
		cleanErr, serr := scrubCheckField(err.Error(), backstop, e.Canary)
		if serr != nil {
			return out, serr
		}
		out.Error = cleanErr
		return out, nil
	}
	if ns, ok := revSess.(*nativeagent.NativeSession); ok {
		ns.SetGuidanceContext(repoRoot, nil, e.AllowedMCPServers, e.UserSkillsDir)
		// Do not attach the author's shared MCPProxy to read-only check sessions:
		// checks have no MCP tools, and refreshing without the author's pinned skills
		// would widen or overwrite the author session's skill MCP allowlist on the broker.
		ns.SetMCPUnenforceable(e.MCPUnenforceable)
	}

	ah := &activeCheckHandle{handle: revSess}
	activeMu.Lock()
	activeHandles[idx] = ah
	activeMu.Unlock()

	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for ev := range revSess.Events() {
			e.emitEvent(ev)
		}
	}()
	defer func() {
		activeMu.Lock()
		delete(activeHandles, idx)
		activeMu.Unlock()
		ah.close(context.Background())
		<-evDone
	}()

	if ctx.Err() != nil {
		return out, ctx.Err()
	}

	checkPrompt := fmt.Sprintf(
		"Perform a strict read-only scoped review check.\nCheck: %s (severity: %s)\nInvariant:\n%s\n\nChanged files: %s\n\nHost-extracted diff:\n```diff\n%s\n```\n\nIf the invariant holds with zero defects, reply with 'VERDICT: CLEAN'. Otherwise output ONLY a JSON array of findings with fields {\"file\",\"line\",\"severity\",\"summary\",\"suggestion\"} (or lines prefixed with 'FINDING: file:line [severity] summary | suggestion').",
		check.Name, check.Severity, check.Prompt, strings.Join(changedFiles, ", "), diffText,
	)

	res, rerr := revSess.RunTurn(ctx, harness.TurnInput{
		Prompt: checkPrompt,
		Role:   "check_review",
	})
	if rerr != nil {
		if isCraftSecurityErr(rerr) || errors.Is(rerr, context.Canceled) {
			return out, rerr
		}
		cleanErr, serr := scrubCheckField(rerr.Error(), backstop, e.Canary)
		if serr != nil {
			return out, serr
		}
		out.Error = cleanErr
		return out, nil
	}
	if res.IsError {
		out.Error = "read-only check reviewer returned error"
		return out, nil
	}

	if e.Canary != nil {
		if cerr := e.Canary.Scan([]byte(res.AssistantText)); cerr != nil {
			return out, cerr
		}
	}

	findings, clean, serr := parseAndScrubCheckFindings(res.AssistantText, changedFiles[0], check.Severity, backstop, e.Canary)
	if serr != nil {
		return out, serr
	}
	out.Clean = clean
	out.Findings = findings
	if !clean && len(findings) == 0 {
		out.Error = "check reviewer did not emit explicit VERDICT: CLEAN or structured findings"
	}
	return out, nil
}

func parseAndScrubCheckFindings(
	rawText, defaultFile, defaultSeverity string,
	backstop *security.SecretBackstop,
	canary *security.Canary,
) ([]CheckFinding, bool, error) {
	if canary != nil {
		if err := canary.Scan([]byte(rawText)); err != nil {
			return nil, false, err
		}
	}
	trimmed := strings.TrimSpace(rawText)
	if trimmed == "" {
		return nil, false, nil
	}

	rawFindings, explicitClean, perr := parseRawCheckFindings(trimmed, defaultFile, defaultSeverity, canary)
	if perr != nil {
		return nil, false, perr
	}
	if explicitClean && len(rawFindings) == 0 {
		return nil, true, nil
	}

	scrubbed := make([]CheckFinding, 0, len(rawFindings))
	for _, f := range rawFindings {
		// Scan every JSON-decoded field for runtime canaries BEFORE path/severity
		// normalization or fallback filtering so escaped canaries ("\u006fap_canary_...")
		// in invalid fields always abort fail-closed.
		if canary != nil {
			if cerr := canary.Scan([]byte(f.File)); cerr != nil {
				return nil, false, cerr
			}
			if cerr := canary.Scan([]byte(f.Severity)); cerr != nil {
				return nil, false, cerr
			}
			if cerr := canary.Scan([]byte(f.Summary)); cerr != nil {
				return nil, false, cerr
			}
			if cerr := canary.Scan([]byte(f.Suggestion)); cerr != nil {
				return nil, false, cerr
			}
		}
		cleanFile := defaultFile
		if safe, err := domain.NewSafeRelPath(strings.TrimSpace(f.File)); err == nil {
			cand := safe.String()
			if canary != nil {
				if cerr := canary.Scan([]byte(cand)); cerr != nil {
					return nil, false, cerr
				}
			}
			if !backstop.HasSecret([]byte(cand)) {
				cleanFile = cand
			}
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		sev := normalizeFindingSeverity(f.Severity, defaultSeverity)

		sumClean, err := scrubCheckField(f.Summary, backstop, canary)
		if err != nil {
			return nil, false, err
		}
		sugClean, err := scrubCheckField(f.Suggestion, backstop, canary)
		if err != nil {
			return nil, false, err
		}
		if strings.TrimSpace(sumClean) == "" {
			continue
		}
		scrubbed = append(scrubbed, CheckFinding{
			File:       cleanFile,
			Line:       line,
			Severity:   sev,
			Summary:    sumClean,
			Suggestion: sugClean,
		})
	}
	return scrubbed, explicitClean && len(scrubbed) == 0, nil
}

func scrubCheckField(raw string, backstop *security.SecretBackstop, canary *security.Canary) (string, error) {
	if canary != nil {
		if err := canary.Scan([]byte(raw)); err != nil {
			return "", err
		}
	}
	clean, _, err := backstop.Redact(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if canary != nil {
		if err := canary.Scan([]byte(clean)); err != nil {
			return "", err
		}
	}
	clean = strings.ReplaceAll(clean, "\x00", "")
	return clean, nil
}

func parseRawCheckFindings(text, defaultFile, defaultSeverity string, canary *security.Canary) ([]CheckFinding, bool, error) {
	// 1. Check structured JSON (raw or inside ```json code fence).
	candidate := extractJSONCandidate(text)
	if candidate != "" {
		var list []CheckFinding
		if json.Unmarshal([]byte(candidate), &list) == nil {
			if len(list) == 0 {
				return nil, true, nil
			}
			return list, false, nil
		}
		var wrapper struct {
			Verdict  string         `json:"verdict"`
			Clean    bool           `json:"clean"`
			Findings []CheckFinding `json:"findings"`
		}
		if json.Unmarshal([]byte(candidate), &wrapper) == nil {
			if canary != nil {
				if cerr := canary.Scan([]byte(wrapper.Verdict)); cerr != nil {
					return nil, false, cerr
				}
			}
			if len(wrapper.Findings) > 0 {
				return wrapper.Findings, false, nil
			}
			if wrapper.Clean || strings.EqualFold(strings.TrimSpace(wrapper.Verdict), "clean") {
				return nil, true, nil
			}
		}
	}

	// 2. Fallback to line-oriented FINDING: / VERDICT: CLEAN protocol.
	explicitClean := false
	var out []CheckFinding
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		upper := strings.ToUpper(line)
		if upper == "VERDICT: CLEAN" || strings.HasPrefix(upper, "VERDICT: CLEAN ") || strings.HasPrefix(upper, "VERDICT: CLEAN.") {
			explicitClean = true
			continue
		}
		if strings.HasPrefix(upper, "FINDING:") {
			rest := strings.TrimSpace(line[len("FINDING:"):])
			if rest == "" {
				continue
			}
			out = append(out, parseLineFinding(rest, defaultFile, defaultSeverity))
		}
	}
	if len(out) == 0 && explicitClean {
		return nil, true, nil
	}
	if len(out) == 0 && !explicitClean {
		return []CheckFinding{{
			File:     defaultFile,
			Line:     1,
			Severity: defaultSeverity,
			Summary:  text,
		}}, false, nil
	}
	return out, false, nil
}

func extractJSONCandidate(text string) string {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		return trimmed
	}
	startFence := strings.Index(trimmed, "```json")
	if startFence >= 0 {
		rest := trimmed[startFence+len("```json"):]
		if endFence := strings.Index(rest, "```"); endFence >= 0 {
			return strings.TrimSpace(rest[:endFence])
		}
	}
	startFence = strings.Index(trimmed, "```")
	if startFence >= 0 {
		rest := trimmed[startFence+len("```"):]
		if endFence := strings.Index(rest, "```"); endFence >= 0 {
			inner := strings.TrimSpace(rest[:endFence])
			if strings.HasPrefix(inner, "[") || strings.HasPrefix(inner, "{") {
				return inner
			}
		}
	}
	return ""
}

func parseLineFinding(rest, defaultFile, defaultSeverity string) CheckFinding {
	f := CheckFinding{
		File:     defaultFile,
		Line:     1,
		Severity: defaultSeverity,
	}
	mainPart := rest
	if before, after, ok := strings.Cut(rest, "|"); ok {
		mainPart = strings.TrimSpace(before)
		f.Suggestion = strings.TrimSpace(after)
	}
	fields := strings.Fields(mainPart)
	if len(fields) > 0 {
		if pathPart, linePart, ok := strings.Cut(fields[0], ":"); ok {
			if ln, err := strconv.Atoi(strings.TrimRight(linePart, ":,")); err == nil && ln >= 1 {
				if _, perr := domain.NewSafeRelPath(pathPart); perr == nil {
					f.File = pathPart
					f.Line = ln
					mainPart = strings.TrimSpace(strings.TrimPrefix(mainPart, fields[0]))
				}
			}
		}
	}
	if strings.HasPrefix(mainPart, "[") {
		if closeIdx := strings.IndexByte(mainPart, ']'); closeIdx > 1 {
			candSev := strings.TrimSpace(mainPart[1:closeIdx])
			f.Severity = normalizeFindingSeverity(candSev, defaultSeverity)
			mainPart = strings.TrimSpace(mainPart[closeIdx+1:])
		}
	}
	f.Summary = strings.TrimSpace(mainPart)
	return f
}

func normalizeFindingSeverity(raw, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low", "medium", "high", "critical":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		if fallback != "" {
			return fallback
		}
		return "medium"
	}
}

func sanitizeHunkHeader(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return guidance.TruncateUTF8(strings.TrimSpace(b.String()), 256)
}

func formatCheckCommentBody(checkName string, f CheckFinding) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "[%s/%s] %s", checkName, f.Severity, f.Summary)
	if strings.TrimSpace(f.Suggestion) != "" {
		_, _ = fmt.Fprintf(&b, "\nSuggestion: %s", strings.TrimSpace(f.Suggestion))
	}
	return guidance.TruncateUTF8(b.String(), 8000)
}

func formatCheckEntrySummary(out CheckOutcome) string {
	if out.Skipped {
		return fmt.Sprintf("Scoped check %s [%s]: NOT RUN (%s)", out.CheckName, out.Severity, firstNonEmptyStr(out.SkipReason, "no cross-family reviewer available"))
	}
	if out.Error != "" {
		return fmt.Sprintf("Scoped check %s (%s): ERROR (%s)", out.CheckName, out.ReviewerHarness, out.Error)
	}
	if out.Clean {
		return fmt.Sprintf("Scoped check %s (%s): CLEAN", out.CheckName, out.ReviewerHarness)
	}
	return fmt.Sprintf("Scoped check %s (%s): %d finding(s)", out.CheckName, out.ReviewerHarness, len(out.Findings))
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func validatePinnedSkillsInput(raw []string, backstop *security.SecretBackstop, canary *security.Canary) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	cleaned := mergePinnedSkillLists(raw)
	if len(cleaned) > 32 {
		return nil, security.InvalidInputError("pinned_skills exceeds maximum count")
	}
	for _, sk := range cleaned {
		if len(sk) > 64 || security.HasASCIIControlBytes(sk) {
			return nil, security.InvalidInputError("invalid pinned_skills identifier")
		}
		if canary != nil {
			if cerr := canary.Scan([]byte(sk)); cerr != nil {
				return nil, cerr
			}
		}
		if err := backstop.Check([]byte(sk)); err != nil {
			return nil, err
		}
	}
	return cleaned, nil
}

func extractPinnedSkillsFromEntries(entries []domain.CraftEntry) []string {
	var out []string
	seen := make(map[string]bool)
	for _, entry := range entries {
		var payload map[string]any
		if err := json.Unmarshal([]byte(entry.PayloadJSON), &payload); err != nil || payload == nil {
			continue
		}
		isControlMeta, _ := payload["control_meta"].(bool)
		if !isControlMeta && entry.Kind != domain.CraftEntryHandoff {
			continue
		}
		rawList, ok := payload["pinned_skills"].([]any)
		if !ok {
			continue
		}
		for _, item := range rawList {
			if s, ok := item.(string); ok {
				trimmed := strings.TrimSpace(s)
				key := strings.ToLower(trimmed)
				if trimmed != "" && !seen[key] {
					seen[key] = true
					out = append(out, trimmed)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func mergePinnedSkillLists(lists ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range lists {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			key := strings.ToLower(trimmed)
			if trimmed == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

func withGuidanceEnv(env []string, repoRoot string, pinnedSkills []string) []string {
	trimmedRepo := strings.TrimSpace(repoRoot)
	out := make([]string, 0, len(env)+2)
	for _, kv := range env {
		// Always replace any caller-supplied OAP_REPO_ROOT with host-trusted repoRoot
		// so read-only reviewers and native sessions cannot be redirected to mutable worktrees.
		if trimmedRepo != "" && strings.HasPrefix(kv, "OAP_REPO_ROOT=") {
			continue
		}
		// Always strip existing OAP_PINNED_SKILLS entries so updating or clearing pinnedSkills
		// (including read-only reviews and checks) never inherits stale pins from env.
		if strings.HasPrefix(kv, "OAP_PINNED_SKILLS=") {
			continue
		}
		out = append(out, kv)
	}
	if trimmedRepo != "" {
		out = append(out, "OAP_REPO_ROOT="+trimmedRepo)
	}
	if len(pinnedSkills) > 0 {
		out = append(out, "OAP_PINNED_SKILLS="+strings.Join(pinnedSkills, ","))
	}
	return out
}
