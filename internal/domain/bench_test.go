package domain

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestBenchRefinementsAndVerdictAggregation(t *testing.T) {
	if _, err := NewBenchID("../bad"); err == nil {
		t.Fatal("expected NewBenchID to reject traversal")
	}
	id, err := NewBenchID("bench-1.ab")
	if err != nil || id.String() != "bench-1.ab" {
		t.Fatalf("unexpected NewBenchID result: %q err=%v", id.String(), err)
	}

	if Verdict("UNKNOWN").Valid() || !VerdictPass.Valid() || !VerdictAmbiguous.Valid() || !VerdictFail.Valid() {
		t.Fatal("Verdict.Valid mismatch")
	}

	// Principal and PrincipalRole validation
	if !PrincipalRoleOperator.Valid() || !PrincipalRoleViewer.Valid() || PrincipalRole("admin").Valid() {
		t.Fatal("PrincipalRole.Valid mismatch")
	}
	if !PrincipalRoleOperator.CanMutate() || PrincipalRoleViewer.CanMutate() || PrincipalRole("").CanMutate() {
		t.Fatal("PrincipalRole.CanMutate mismatch")
	}
	if err := (Principal{Subject: "alice@example.com", Groups: []string{"eng"}}).Validate(); err != nil {
		t.Fatalf("valid principal rejected: %v", err)
	}
	if err := (Principal{Subject: "alice@example.com", Role: PrincipalRoleOperator}).Validate(); err != nil {
		t.Fatalf("operator principal rejected: %v", err)
	}
	if err := (Principal{Subject: "bob@example.com", Role: PrincipalRoleViewer}).Validate(); err != nil {
		t.Fatalf("viewer principal rejected: %v", err)
	}
	if err := (Principal{Subject: "eve@example.com", Role: PrincipalRole("admin")}).Validate(); err == nil {
		t.Fatal("invalid principal role should fail")
	}
	if err := (Principal{Subject: ""}).Validate(); err == nil {
		t.Fatal("empty subject should fail")
	}
	if err := (Principal{Subject: "alice\n"}).Validate(); err == nil {
		t.Fatal("control char in subject should fail")
	}
	if err := (Principal{Subject: "alice", Groups: []string{""}}).Validate(); err == nil {
		t.Fatal("empty group should fail")
	}

	// RunSnapshot validation pins hex base commit cleanly.
	now := time.Now().UTC()
	snap := RunSnapshot{
		RunID:      "run-src-1",
		Repo:       "/repo",
		BaseCommit: "0123456789abcdef0123456789abcdef01234567",
		Mode:       RunModeCraft,
		Harness:    "exec",
		Prompt:     "fix\nnewlines\x1b[32mok\x1b[0m",
		RepoConfig: RepoConfig{Image: "golang:1.24", Setup: []string{"echo setup"}},
		VerifyCmd:  "grep\t-q ok file.txt",
		Command:    []string{"sh", "-c", "printf '\x1b[1mok\x1b[0m'"},
		RecordedAt: now,
	}
	if err := snap.Validate(); err != nil {
		t.Fatalf("valid snapshot failed: %v", err)
	}
	badCfgSnap := snap
	badCfgSnap.RepoConfig = RepoConfig{Image: "golang:1.24", Dockerfile: "Dockerfile"}
	if err := badCfgSnap.Validate(); err == nil {
		t.Fatal("expected snapshot with conflicting RepoConfig image+dockerfile to fail")
	}
	for _, badCommit := range []string{"", "abc", "--upload-pack=x", "zzzzzzz", "012345\n67"} {
		bad := snap
		bad.BaseCommit = badCommit
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid base_commit %q to fail", badCommit)
		}
	}

	// BenchVariant allows multiline repo patches while blocking NUL/control bytes and invalid profiles.
	vOK := BenchVariant{
		Name:      "arm-a",
		Harness:   "exec",
		Profile:   "frontier",
		Provider:  "openai",
		Model:     "gpt-mock",
		Command:   []string{"echo", "hi"},
		Env:       map[string]string{"FOO": "bar"},
		RepoPatch: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n",
	}
	if err := vOK.Validate(); err != nil {
		t.Fatalf("valid variant failed: %v", err)
	}
	vBadProfileCtrl := vOK
	vBadProfileCtrl.Profile = "frontier\n"
	if err := vBadProfileCtrl.Validate(); err == nil {
		t.Fatal("expected control char in Profile to fail")
	}
	vBadProfile := vOK
	vBadProfile.Profile = "unknown-profile"
	if err := vBadProfile.Validate(); err == nil {
		t.Fatal("expected unknown Profile to fail")
	}
	vBadPatch := vOK
	vBadPatch.RepoPatch = "bad\x00patch"
	if err := vBadPatch.Validate(); err == nil {
		t.Fatal("expected NUL byte in RepoPatch to fail")
	}

	// Three-way verdict aggregation truth table & permutation invariance.
	if v, gate := AggregateVerdicts(nil); v != VerdictAmbiguous || !gate {
		t.Fatalf("empty scorer results must fail-closed to AMBIGUOUS+gate, got %s gate=%v", v, gate)
	}
	passOnly := []ScorerResult{
		{Scorer: "s1", Verdict: VerdictPass, Score: 1.0},
		{Scorer: "s2", Verdict: VerdictPass, Score: 0.9},
	}
	if v, gate := AggregateVerdicts(passOnly); v != VerdictPass || gate {
		t.Fatalf("expected PASS+!gate, got %s gate=%v", v, gate)
	}
	passHumanGate := []ScorerResult{
		{Scorer: "s1", Verdict: VerdictPass, Score: 1.0},
		{Scorer: "s2", Verdict: VerdictPass, Score: 0.8, NeedsHumanGate: true},
	}
	if v, gate := AggregateVerdicts(passHumanGate); v != VerdictAmbiguous || !gate {
		t.Fatalf("expected NeedsHumanGate to yield AMBIGUOUS+gate, got %s gate=%v", v, gate)
	}
	failDominatesAmbig := []ScorerResult{
		{Scorer: "s1", Verdict: VerdictAmbiguous, Score: 0.5, NeedsHumanGate: true},
		{Scorer: "s2", Verdict: VerdictFail, Score: 0.0},
	}
	if v, gate := AggregateVerdicts(failDominatesAmbig); v != VerdictFail || gate {
		t.Fatalf("expected FAIL to dominate AMBIGUOUS without human gate, got %s gate=%v", v, gate)
	}
	failFirst := []ScorerResult{failDominatesAmbig[1], failDominatesAmbig[0]}
	if v, gate := AggregateVerdicts(failFirst); v != VerdictFail || gate {
		t.Fatalf("expected permutation invariance for FAIL, got %s gate=%v", v, gate)
	}

	rep := BenchReport{
		ID:             "bench-1",
		SourceRunID:    "run-src-1",
		Repo:           "/repo",
		BaseCommit:     snap.BaseCommit,
		CreatedAt:      now,
		OverallVerdict: VerdictAmbiguous,
		Variants: []BenchVariantResult{
			{
				Variant: "arm-a",
				RunID:   "run-a",
				Harness: "exec",
				Status:  RunStatusSucceeded,
				Verdict: VerdictPass,
				Scorers: passOnly,
			},
			{
				Variant: "arm-b",
				RunID:   "run-b",
				Harness: "acp",
				Status:  RunStatusSucceeded,
				Verdict: VerdictAmbiguous,
				GateID:  "gate-b",
				Scorers: passHumanGate,
			},
		},
	}
	if err := rep.Validate(); err != nil {
		t.Fatalf("valid BenchReport failed: %v", err)
	}

	// Comprehensive boundary & invalid-field checks for mutation kill assurance.
	if err := (Principal{Subject: strings.Repeat("a", 256)}).Validate(); err != nil {
		t.Fatalf("expected 256-char subject to be valid, got %v", err)
	}
	for _, badP := range []Principal{
		{Subject: strings.Repeat("a", 257)},
		{Subject: "alice", Email: "a\nb"},
		{Subject: "alice", Issuer: "iss\r"},
		{Subject: "alice", Groups: []string{"g\tbad"}},
	} {
		if err := badP.Validate(); err == nil {
			t.Fatalf("expected invalid principal %+v to fail", badP)
		}
	}

	// Exact hex commit length (7..64) and character-class bounds.
	for _, goodCommit := range []string{"09afAF0", strings.Repeat("a", 64)} {
		s := snap
		s.BaseCommit = goodCommit
		if err := s.Validate(); err != nil {
			t.Fatalf("expected valid commit boundary %q to pass: %v", goodCommit, err)
		}
	}
	for _, badCommit := range []string{"012345", strings.Repeat("a", 65), "012345/", "012345:", "012345@", "012345[", "012345`", "012345g", "012345G"} {
		s := snap
		s.BaseCommit = badCommit
		if err := s.Validate(); err == nil {
			t.Fatalf("expected invalid commit boundary %q to fail", badCommit)
		}
	}

	for _, mutateSnap := range []func(*RunSnapshot){
		func(s *RunSnapshot) { s.RunID = "../bad" },
		func(s *RunSnapshot) { s.Repo = "  " },
		func(s *RunSnapshot) { s.Repo = "/repo\n" },
		func(s *RunSnapshot) { s.Mode = RunMode("bad") },
		func(s *RunSnapshot) { s.Harness = "" },
		func(s *RunSnapshot) { s.Harness = "exec\n" },
		func(s *RunSnapshot) { s.Runner = "dir\t" },
		func(s *RunSnapshot) { s.VerifyCmd = "v\n" },
		func(s *RunSnapshot) { s.Prompt = "p\x00" },
		func(s *RunSnapshot) { s.Command = nil },
		func(s *RunSnapshot) { s.Command = []string{" "} },
		func(s *RunSnapshot) { s.Command = []string{"echo", "ok\x00"} },
		func(s *RunSnapshot) { s.RecordedAt = time.Time{} },
	} {
		bad := snap
		bad.Command = append([]string(nil), snap.Command...)
		mutateSnap(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid RunSnapshot %+v to fail", bad)
		}
	}

	for _, goodSc := range []ScorerResult{
		{Scorer: "s", Verdict: VerdictPass, Score: 0.0, Summary: "ok\t1\n", Metadata: map[string]string{"k": "v"}},
		{Scorer: "s", Verdict: VerdictFail, Score: 1.0},
	} {
		if err := goodSc.Validate(); err != nil {
			t.Fatalf("expected valid ScorerResult boundary %+v to pass: %v", goodSc, err)
		}
	}
	for _, badSc := range []ScorerResult{
		{Scorer: "", Verdict: VerdictPass, Score: 1},
		{Scorer: "s\n", Verdict: VerdictPass, Score: 1},
		{Scorer: "s", Verdict: Verdict("BAD"), Score: 1},
		{Scorer: "s", Verdict: VerdictPass, Score: -0.01},
		{Scorer: "s", Verdict: VerdictPass, Score: 1.01},
		{Scorer: "s", Verdict: VerdictPass, Score: math.NaN()},
		{Scorer: "s", Verdict: VerdictPass, Score: math.Inf(1)},
		{Scorer: "s", Verdict: VerdictPass, Score: math.Inf(-1)},
		{Scorer: "s", Verdict: VerdictPass, Score: 0.5, Summary: "bad\x00"},
		{Scorer: "s", Verdict: VerdictPass, Score: 0.5, Metadata: map[string]string{"": "v"}},
		{Scorer: "s", Verdict: VerdictPass, Score: 0.5, Metadata: map[string]string{"k\n": "v"}},
		{Scorer: "s", Verdict: VerdictPass, Score: 0.5, Metadata: map[string]string{"k": "v\n"}},
	} {
		if err := badSc.Validate(); err == nil {
			t.Fatalf("expected invalid ScorerResult %+v to fail", badSc)
		}
	}

	if v, gate := AggregateVerdicts([]ScorerResult{{Scorer: "s", Verdict: Verdict("INVALID")}}); v != VerdictFail || gate {
		t.Fatalf("expected invalid scorer verdict to aggregate as FAIL without human gate, got %s gate=%v", v, gate)
	}

	for _, mutateVar := range []func(*BenchVariant){
		func(v *BenchVariant) { v.Name = "../bad" },
		func(v *BenchVariant) { v.Harness = "h\n" },
		func(v *BenchVariant) { v.Provider = "p\r" },
		func(v *BenchVariant) { v.Model = "m\x7f" },
		func(v *BenchVariant) { v.ConfigPath = "c\t" },
		func(v *BenchVariant) { v.Command = []string{" "} },
		func(v *BenchVariant) { v.Command = []string{"ok", "bad\x00"} },
		func(v *BenchVariant) { v.Env = map[string]string{"": "1"} },
		func(v *BenchVariant) { v.Env = map[string]string{"K\n": "1"} },
		func(v *BenchVariant) { v.Env = map[string]string{"K": "1\t"} },
		func(v *BenchVariant) { v.Env = map[string]string{"K=1": "1"} },
	} {
		bad := vOK
		bad.Command = append([]string(nil), vOK.Command...)
		bad.Env = map[string]string{"FOO": "bar"}
		mutateVar(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid BenchVariant %+v to fail", bad)
		}
	}

	for _, mutateVR := range []func(*BenchVariantResult){
		func(r *BenchVariantResult) { r.Variant = "../bad" },
		func(r *BenchVariantResult) { r.RunID = "../bad" },
		func(r *BenchVariantResult) { r.Harness = "" },
		func(r *BenchVariantResult) { r.Harness = "exec\n" },
		func(r *BenchVariantResult) { r.Provider = "p\t" },
		func(r *BenchVariantResult) { r.Model = "m\r" },
		func(r *BenchVariantResult) { r.Status = RunStatus("bad") },
		func(r *BenchVariantResult) { r.DurationMS = -1 },
		func(r *BenchVariantResult) { r.DiffBytes = -1 },
		func(r *BenchVariantResult) { r.Verdict = Verdict("BAD") },
		func(r *BenchVariantResult) { r.GateID = "../bad" },
		func(r *BenchVariantResult) { r.Scorers = []ScorerResult{{Scorer: ""}} },
		func(r *BenchVariantResult) { r.Summary = "bad\x00" },
	} {
		bad := rep.Variants[0]
		mutateVR(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid BenchVariantResult %+v to fail", bad)
		}
	}

	for _, mutateRep := range []func(*BenchReport){
		func(r *BenchReport) { r.ID = "../bad" },
		func(r *BenchReport) { r.SourceRunID = "../bad" },
		func(r *BenchReport) { r.Repo = "  " },
		func(r *BenchReport) { r.Repo = "/repo\n" },
		func(r *BenchReport) { r.BaseCommit = "bad" },
		func(r *BenchReport) { r.CreatedAt = time.Time{} },
		func(r *BenchReport) { r.Variants = nil },
		func(r *BenchReport) {
			dup := r.Variants[0]
			r.Variants = []BenchVariantResult{dup, dup}
		},
		func(r *BenchReport) {
			badV := r.Variants[0]
			badV.Variant = "../bad"
			r.Variants = []BenchVariantResult{badV}
		},
		func(r *BenchReport) { r.OverallVerdict = Verdict("BAD") },
		func(r *BenchReport) { r.Summary = "bad\x00" },
	} {
		bad := rep
		bad.Variants = append([]BenchVariantResult(nil), rep.Variants...)
		mutateRep(&bad)
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected invalid BenchReport %+v to fail", bad)
		}
	}
}

func TestPublicationValidateReceiptTargets(t *testing.T) {
	now := time.Now().UTC()
	base := Publication{
		ID:           "pub-val-1",
		RunID:        "run-val-1",
		IntentDigest: strings.Repeat("a", 64),
		State:        PublicationStatePublished,
		Mode:         RunModeCraft,
		Publisher:    "git-local",
		HeadBranch:   "oap/run-val-1",
		BaseBranch:   "main",
		BaseCommit:   "abc1234",
		PatchSHA256:  strings.Repeat("b", 64),
		CommitSHA:    "def5678",
		PRURL:        "https://github.com/org/repo/pull/42",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid base publication: %v", err)
	}
	badOrigin := base
	badOrigin.OriginPublicationID = "../bad"
	if err := badOrigin.Validate(); err == nil {
		t.Fatal("expected invalid OriginPublicationID to fail Validate")
	}
	goodOrigin := base
	goodOrigin.OriginPublicationID = "pub-origin-2"
	if err := goodOrigin.Validate(); err != nil {
		t.Fatalf("expected valid OriginPublicationID to pass Validate: %v", err)
	}

	for _, okCase := range []struct {
		name string
		edit func(*Publication)
	}{
		{"local-pr", func(p *Publication) { p.PRURL = "local://pr/1" }},
		{"local-plugin-pr", func(p *Publication) { p.PRURL = "local://plugin-pr/7" }},
		{"loopback-http-pr", func(p *Publication) { p.PRURL = "http://127.0.0.1:8080/pr/1" }},
		{"http-api-base", func(p *Publication) { p.APIBaseURL = "http://127.0.0.1:8080/api" }},
		{"file-remote", func(p *Publication) { p.Remote = "file:///tmp/repo.git" }},
		{"local-path-hash", func(p *Publication) { p.Remote = "/tmp/repo#1.git"; p.Repo = "/tmp/repo#1.git" }},
		{"local-path-query", func(p *Publication) { p.Remote = "./repo?1.git" }},
		{"parent-local-path-helper-chars", func(p *Publication) { p.Remote = "../dir::repo?1.git" }},
		{"rel-subdir-helper-after-slash", func(p *Publication) { p.Remote = "org/repo::tag.git" }},
		{"scp-remote", func(p *Publication) { p.Remote = "git@github.com:org/repo.git" }},
		{"slash-before-at-colon", func(p *Publication) { p.Remote = "dir/a:b@c.git" }},
		{"at-zero-no-colon-before", func(p *Publication) { p.Remote = "@host:org/repo.git" }},
		{"colon-at-zero-allowed-in-path", func(p *Publication) { p.Remote = "org/repo@v1:2" }},
		{"valid-canon", func(p *Publication) {
			p.CanonicalTarget = "api=https://api.github.com| |remote=https://github.com/org/repo.git|repo=org/repo|https://github.com/org/repo.git"
		}},
		{"canon-local-path-hash", func(p *Publication) {
			p.CanonicalTarget = "remote=/tmp/repo#1.git|repo=/tmp/repo#1.git"
		}},
	} {
		p := base
		okCase.edit(&p)
		if err := p.ValidateReceiptTargets(); err != nil {
			t.Fatalf("case %s unexpectedly rejected: %v", okCase.name, err)
		}
	}

	for _, badCase := range []struct {
		name string
		edit func(*Publication)
	}{
		{"local-empty-host", func(p *Publication) { p.PRURL = "local://:123/1" }},
		{"https-empty-host-pr", func(p *Publication) { p.PRURL = "https://:443/pr/1" }},
		{"cred-pr-url", func(p *Publication) { p.PRURL = "https://user:abc@host/pr/1" }},
		{"empty-host-api", func(p *Publication) { p.APIBaseURL = "https://:443/api" }},
		{"ftp-api-scheme", func(p *Publication) { p.APIBaseURL = "ftp://api.example.com" }},
		{"empty-host-ssh", func(p *Publication) { p.Remote = "ssh://:22/repo.git" }},
		{"empty-host-file", func(p *Publication) { p.Remote = "file://:123/tmp/repo.git" }},
		{"scp-embedded-cred", func(p *Publication) { p.Remote = "user:pass@github.com:org/repo.git" }},
		{"scp-leading-colon-cred", func(p *Publication) { p.Remote = ":pass@github.com/org/repo.git" }},
		{"helper-remote", func(p *Publication) { p.Remote = "ext::sh -c id" }},
		{"helper-remote-at-zero", func(p *Publication) { p.Remote = "::sh -c id" }},
		{"helper-before-slash", func(p *Publication) { p.Remote = "ext::sh/foo" }},
		{"canon-empty-host-api", func(p *Publication) {
			p.CanonicalTarget = "api=https://:443/api|remote=https://github.com/org/repo.git"
		}},
		{"canon-bad-remote", func(p *Publication) {
			p.CanonicalTarget = "remote=ext::sh -c id"
		}},
		{"canon-bad-bare", func(p *Publication) {
			p.CanonicalTarget = "https://user:pass@github.com/org/repo.git"
		}},
		{"pr-query-sig", func(p *Publication) { p.PRURL = "https://host/pr/1?sig=abc" }},
		{"pr-force-query", func(p *Publication) { p.PRURL = "https://host/pr/1?" }},
		{"pr-fragment-token", func(p *Publication) { p.PRURL = "https://host/pr/1#token=abc" }},
		{"api-query-sig", func(p *Publication) { p.APIBaseURL = "https://api.github.com?sig=abc" }},
		{"remote-query-token", func(p *Publication) { p.Remote = "https://github.com/org/repo.git?token=abc" }},
		{"canon-api-frag", func(p *Publication) { p.CanonicalTarget = "api=https://api.github.com#frag" }},
		{"canon-repo-query", func(p *Publication) { p.CanonicalTarget = "repo=org/repo?sig=abc" }},
		{"pr-bare-fragment", func(p *Publication) { p.PRURL = "https://host/pr/1#" }},
		{"api-bare-fragment", func(p *Publication) { p.APIBaseURL = "https://api.github.com#" }},
		{"remote-bare-fragment", func(p *Publication) { p.Remote = "https://github.com/org/repo.git#" }},
		{"canon-bare-fragment", func(p *Publication) { p.CanonicalTarget = "api=https://api.github.com#" }},
	} {
		p := base
		badCase.edit(&p)
		if err := p.ValidateReceiptTargets(); err == nil {
			t.Fatalf("case %s unexpectedly accepted", badCase.name)
		}
	}

	dirty := base
	dirty.PRURL = "https://user:abc@host/pr/1"
	dirty.APIBaseURL = "https://api.github.com?sig=xyz"
	dirty.Remote = "https://github.com/org/repo.git#"
	dirty.Repo = "org/repo?sig=1"
	dirty.CanonicalTarget = "api=https://api.github.com#"
	dirty.RedactUnsafeReceiptTargets()
	if dirty.PRURL != "" || dirty.APIBaseURL != "" || dirty.Remote != "" || dirty.Repo != "" || dirty.CanonicalTarget != "" {
		t.Fatalf("expected all unsafe receipt target fields redacted, got %+v", dirty)
	}
}
