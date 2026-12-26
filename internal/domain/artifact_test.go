package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

func TestThreeWayMergeLinesAutoMergeAndConflictMarkers(t *testing.T) {
	t.Parallel()
	base := "line1\nline2\nline3\nline4\nline5"
	ours := "line1-ours\nline2\nline3\nline4\nline5"
	theirs := "line1\nline2\nline3\nline4\nline5-server"

	clean := domain.ThreeWayMergeLines(base, ours, theirs)
	if clean.HasConflict || clean.ConflictBlocks != 0 {
		t.Fatalf("expected clean auto-merge for non-overlapping edits, got %+v", clean)
	}
	wantClean := "line1-ours\nline2\nline3\nline4\nline5-server"
	if clean.MergedContent != wantClean {
		t.Fatalf("unexpected auto-merged content:\ngot:  %q\nwant: %q", clean.MergedContent, wantClean)
	}

	conflictOurs := "line1\nline2-ours\nline3\nline4\nline5"
	conflictTheirs := "line1\nline2-server\nline3\nline4\nline5"
	conf := domain.ThreeWayMergeLines(base, conflictOurs, conflictTheirs)
	if !conf.HasConflict || conf.ConflictBlocks != 1 {
		t.Fatalf("expected 1 conflict block, got %+v", conf)
	}
	if !strings.Contains(conf.MergedContent, "<<<<<<< yours") ||
		!strings.Contains(conf.MergedContent, "line2-ours") ||
		!strings.Contains(conf.MergedContent, "=======") ||
		!strings.Contains(conf.MergedContent, "line2-server") ||
		!strings.Contains(conf.MergedContent, ">>>>>>> server") {
		t.Fatalf("missing expected conflict markers in %q", conf.MergedContent)
	}
}

func TestPortalServiceSpecStrictLoopbackValidation(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		spec domain.PortalServiceSpec
		want string
	}{
		{spec: domain.PortalServiceSpec{Name: "web", Port: 3000}, want: "http://127.0.0.1:3000"},
		{spec: domain.PortalServiceSpec{Name: "api", URL: "http://127.0.0.1:8081"}, want: "http://127.0.0.1:8081"},
		{spec: domain.PortalServiceSpec{Name: "ipv6", URL: "http://[::1]:5173"}, want: "http://[::1]:5173"},
		{spec: domain.PortalServiceSpec{Name: "local", URL: "http://localhost:4173", HealthPath: "/health"}, want: "http://localhost:4173"},
	}
	for _, tc := range validCases {
		got, err := tc.spec.ResolvedLoopbackURL()
		if err != nil || got != tc.want {
			t.Fatalf("valid case %+v: got (%q, %v), want %q", tc.spec, got, err, tc.want)
		}
	}

	rejected := []domain.PortalServiceSpec{
		{Name: "meta", URL: "http://169.254.169.254/latest/meta-data"},
		{Name: "lan", URL: "http://192.168.1.10:3000"},
		{Name: "private10", URL: "http://10.0.0.5:8080"},
		{Name: "zero", URL: "http://0.0.0.0:3000"},
		{Name: "public", URL: "https://example.com"},
		{Name: "rebind", URL: "http://127.0.0.1.nip.io:3000"},
		{Name: "octal", URL: "http://127.00.00.01:3000"},
		{Name: "creds", URL: "http://user:" + "testval@127.0.0.1:3000"},
		{Name: "scheme", URL: "file:///etc/passwd"},
		{Name: "badport", Port: 70000},
		{Name: "badhealth", Port: 3000, HealthPath: "/../secret"},
	}
	for _, spec := range rejected {
		if got, err := spec.ResolvedLoopbackURL(); err == nil {
			t.Fatalf("expected non-loopback/unsafe portal %+v to fail, got %q", spec, got)
		}
	}
}

func TestArtifactAndToolboxApprovalValidation(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	art := domain.SessionArtifact{
		ID:        "art-1",
		SessionID: "craft-1",
		Title:     "Design Spec",
		Kind:      domain.ArtifactKindMarkdown,
		Content:   "# Spec\n",
		Revision:  1,
		UpdatedBy: "operator",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := art.Validate(); err != nil {
		t.Fatalf("expected valid artifact, got %v", err)
	}
	comment := domain.ArtifactComment{
		ID:         "ac-1",
		ArtifactID: "art-1",
		SessionID:  "craft-1",
		StartLine:  1,
		EndLine:    2,
		Quote:      "# Spec",
		Body:       "Clarify invariants",
		Author:     "operator",
		CreatedAt:  now,
	}
	if err := comment.Validate(); err != nil {
		t.Fatalf("expected valid artifact comment, got %v", err)
	}

	goodSHA := strings.Repeat("a", 64)
	app := domain.ToolboxApproval{
		Name:       "deploy-check",
		ScriptPath: "/home/user/.oap/toolboxes/deploy-check",
		SHA256:     goodSHA,
		ApprovedBy: "operator",
		ApprovedAt: now,
	}
	if err := app.Validate(); err != nil {
		t.Fatalf("expected valid toolbox approval, got %v", err)
	}
	app.SHA256 = "not-a-sha"
	if err := app.Validate(); err == nil {
		t.Fatal("expected invalid sha256 to fail")
	}
}
