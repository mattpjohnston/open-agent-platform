package domain

import (
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestControlRefinementIDs(t *testing.T) {
	if id, err := NewWorkerID("worker-us-east.1"); err != nil || id.String() != "worker-us-east.1" {
		t.Fatalf("valid WorkerID failed: id=%v err=%v", id, err)
	}
	if id, err := NewScheduleID("nightly_lint"); err != nil || id.String() != "nightly_lint" {
		t.Fatalf("valid ScheduleID failed: id=%v err=%v", id, err)
	}
	if id, err := NewTriggerID("gh-delivery-1"); err != nil || id.String() != "gh-delivery-1" {
		t.Fatalf("valid TriggerID failed: id=%v err=%v", id, err)
	}
	for _, bad := range []string{"", " ", "../x", "a/b", ".hidden"} {
		if _, err := NewWorkerID(bad); err == nil {
			t.Fatalf("expected invalid WorkerID %q to fail", bad)
		}
		if _, err := NewScheduleID(bad); err == nil {
			t.Fatalf("expected invalid ScheduleID %q to fail", bad)
		}
		if _, err := NewTriggerID(bad); err == nil {
			t.Fatalf("expected invalid TriggerID %q to fail", bad)
		}
	}
}

func TestSpawnPolicyAndWorkerInfo(t *testing.T) {
	pol := DefaultSpawnPolicy()
	if pol.MaxDepth != 2 || pol.MaxChildren != 4 || !pol.RequireApproval {
		t.Fatalf("unexpected default spawn policy: %+v", pol)
	}
	if err := pol.CanSpawn(0, 0, true); err != nil {
		t.Fatalf("expected root spawn with gate approval to pass: %v", err)
	}
	if err := pol.CanSpawn(0, 0, false); err == nil {
		t.Fatal("expected unapproved spawn to fail when RequireApproval is true")
	}
	if err := pol.CanSpawn(2, 0, true); err == nil {
		t.Fatal("expected spawn exceeding MaxDepth to fail")
	}
	if err := pol.CanSpawn(0, 4, true); err == nil {
		t.Fatal("expected spawn reaching MaxChildren to fail")
	}
	if err := (SpawnPolicy{MaxDepth: -1}).Validate(); err == nil {
		t.Fatal("expected negative MaxDepth to fail")
	}
	if err := (SpawnPolicy{MaxChildren: -1}).Validate(); err == nil {
		t.Fatal("expected negative MaxChildren to fail")
	}

	now := time.Now().UTC()
	w := WorkerInfo{
		ID:            "worker-1",
		Labels:        map[string]string{"os": "linux", "gpu": "rocm"},
		Status:        "online",
		ActiveRuns:    1,
		MaxConcurrent: 4,
		ConnectedAt:   now,
	}
	if err := w.Validate(); err != nil {
		t.Fatalf("valid WorkerInfo rejected: %v", err)
	}
	if !w.MatchesLabels(nil) || !w.MatchesLabels(map[string]string{"os": "linux"}) || !w.MatchesLabels(map[string]string{"os": "linux", "gpu": "rocm"}) {
		t.Fatal("expected matching labels to succeed")
	}
	if w.MatchesLabels(map[string]string{"os": "darwin"}) || w.MatchesLabels(map[string]string{"missing": "x"}) {
		t.Fatal("expected mismatched labels to fail")
	}
	badW := w
	badW.ID = "../bad"
	if badW.Validate() == nil {
		t.Fatal("expected invalid worker ID to fail")
	}
	badLabel := w
	badLabel.Labels = map[string]string{"": "v"}
	if badLabel.Validate() == nil {
		t.Fatal("expected empty label key to fail")
	}
}

func TestSteerMessageValidate(t *testing.T) {
	now := time.Now().UTC()
	msg := SteerMessage{
		ID:        "steer-1",
		RunID:     "run-1",
		Seq:       1,
		Author:    "alice",
		Content:   "focus on edge cases",
		CreatedAt: now,
	}
	if err := msg.Validate(); err != nil {
		t.Fatalf("valid SteerMessage rejected: %v", err)
	}
	badCases := []func(*SteerMessage){
		func(m *SteerMessage) { m.ID = "../bad" },
		func(m *SteerMessage) { m.RunID = "../bad" },
		func(m *SteerMessage) { m.Seq = -1 },
		func(m *SteerMessage) { m.Author = " " },
		func(m *SteerMessage) { m.Content = "ok\x00" },
		func(m *SteerMessage) { m.CreatedAt = time.Time{} },
	}
	for i, mutate := range badCases {
		cp := msg
		mutate(&cp)
		if cp.Validate() == nil {
			t.Fatalf("case %d: expected SteerMessage.Validate() to fail", i)
		}
	}
}

func TestCronSpecAndSchedule(t *testing.T) {
	c, err := ParseCron("*/15 9-17 * 1,6,12 1-5")
	if err != nil {
		t.Fatalf("ParseCron failed: %v", err)
	}
	monMorning := time.Date(2026, 6, 1, 9, 30, 0, 0, time.UTC) // Monday
	if !c.Matches(monMorning) {
		t.Fatalf("expected cron match for %s", monMorning)
	}
	satMorning := time.Date(2026, 6, 6, 9, 30, 0, 0, time.UTC) // Saturday
	if c.Matches(satMorning) {
		t.Fatalf("unexpected cron match on Saturday %s", satMorning)
	}
	next, ok := c.Next(time.Date(2026, 6, 1, 9, 31, 0, 0, time.UTC))
	if !ok || !next.Equal(time.Date(2026, 6, 1, 9, 45, 0, 0, time.UTC)) {
		t.Fatalf("unexpected next fire time: ok=%v next=%s", ok, next)
	}

	// Standard cron OR semantics when both DOM and DOW are explicitly restricted,
	// while */N wildcards retain AND semantics (matching Vixie cron / cronie).
	bothRestricted, err := ParseCron("0 12 15 * 0")
	if err != nil {
		t.Fatal(err)
	}
	stepWildDow, err := ParseCron("0 9 */2 * 1")
	if err != nil {
		t.Fatal(err)
	}
	stepWildDom, err := ParseCron("0 9 15 * */2")
	if err != nil {
		t.Fatal(err)
	}
	monOdd := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)  // Monday June 1 (odd day)
	wedOdd := time.Date(2026, 6, 3, 9, 0, 0, 0, time.UTC)  // Wednesday June 3 (odd day, not Monday)
	monEven := time.Date(2026, 6, 8, 9, 0, 0, 0, time.UTC) // Monday June 8 (even day)
	if !stepWildDow.Matches(monOdd) || stepWildDow.Matches(wedOdd) || stepWildDow.Matches(monEven) {
		t.Fatalf("expected 0 9 */2 * 1 to use AND wildcard semantics (only Monday on odd days)")
	}
	satFifteenth := time.Date(2026, 8, 15, 9, 0, 0, 0, time.UTC) // Saturday Aug 15 (DOW=6, matches */2 & day 15)
	friFifteenth := time.Date(2026, 5, 15, 9, 0, 0, 0, time.UTC) // Friday May 15 (DOW=5, skips */2 despite day 15)
	if !stepWildDom.Matches(satFifteenth) || stepWildDom.Matches(friFifteenth) {
		t.Fatalf("expected 0 9 15 * */2 to use AND wildcard semantics")
	}
	// Sunday not the 15th should match via DOW=7->0.
	sunSpec, err := ParseCron("0 12 * * 7")
	if err != nil {
		t.Fatal(err)
	}
	sunNoon := time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC)
	if !bothRestricted.Matches(sunNoon) || !sunSpec.Matches(sunNoon) {
		t.Fatalf("expected Sunday match on %s", sunNoon)
	}
	range17, err := ParseCron("0 12 * * 1-7")
	if err != nil {
		t.Fatalf("expected 1-7 dow cron to parse: %v", err)
	}
	range07, err := ParseCron("0 12 * * 0-7")
	if err != nil {
		t.Fatalf("expected 0-7 dow cron to parse: %v", err)
	}
	range57, err := ParseCron("0 12 * * 5-7")
	if err != nil {
		t.Fatalf("expected 5-7 dow cron to parse: %v", err)
	}
	monNoon := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	friNoon := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	if !range17.Matches(sunNoon) || !range17.Matches(monNoon) || !range07.Matches(sunNoon) || !range07.Matches(monNoon) || !range57.Matches(friNoon) || !range57.Matches(sunNoon) || range57.Matches(monNoon) {
		t.Fatal("Sunday range matching failed for 1-7 / 0-7 / 5-7")
	}

	// Leap day schedule succeeds via Next, impossible Feb 31 returns false.
	leapCron, err := ParseCron("0 0 29 2 *")
	if err != nil {
		t.Fatal(err)
	}
	leapNext, ok := leapCron.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !ok || leapNext.Year() != 2028 || leapNext.Month() != time.February || leapNext.Day() != 29 {
		t.Fatalf("unexpected leap next: ok=%v next=%s", ok, leapNext)
	}
	feb31, err := ParseCron("0 0 31 2 *")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := feb31.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); ok {
		t.Fatal("expected Feb 31 cron to have no next match")
	}

	for _, bad := range []string{"", "* * *", "60 * * * *", "* 25 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-2 * * * *", "* * * * *\n"} {
		if _, err := ParseCron(bad); err == nil {
			t.Fatalf("expected malformed cron %q to fail", bad)
		}
	}

	maxStepExpr := "*/" + strconv.Itoa(math.MaxInt) + " * * * *"
	maxStepCron, err := ParseCron(maxStepExpr)
	if err != nil {
		t.Fatalf("expected huge cron step %q to parse without overflow: %v", maxStepExpr, err)
	}
	if !maxStepCron.Matches(time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC)) || maxStepCron.Matches(time.Date(2026, 6, 7, 12, 1, 0, 0, time.UTC)) {
		t.Fatalf("expected */MaxInt minute cron to match minute 0 only")
	}

	sched := Schedule{
		ID:        "sched-nightly",
		Cron:      "0 3 * * 1-5",
		Repos:     []string{"org/repo-a", "org/repo-b"},
		Mode:      RunModeChore,
		Harness:   "exec",
		Command:   []string{"echo", "audit"},
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}
	if err := sched.Validate(); err != nil {
		t.Fatalf("valid Schedule rejected: %v", err)
	}
	craftSched := sched
	craftSched.Mode = RunModeCraft
	if craftSched.Validate() == nil {
		t.Fatal("expected Schedule with Craft Mode to be rejected")
	}
	dupRepos := sched
	dupRepos.Repos = []string{"org/repo-a", "org/repo-a"}
	if dupRepos.Validate() == nil {
		t.Fatal("expected Schedule with duplicate repos to fail")
	}
	tooManyRepos := sched
	tooManyRepos.Repos = make([]string, MaxScheduleRepos+1)
	for i := range tooManyRepos.Repos {
		tooManyRepos.Repos[i] = "org/repo-" + strconv.Itoa(i)
	}
	if tooManyRepos.Validate() == nil {
		t.Fatal("expected Schedule exceeding MaxScheduleRepos to fail")
	}
}

func TestMCPServerSpecValidate(t *testing.T) {
	testEnvVar := strings.Join([]string{"DOCS", "MCP", "ENV"}, "_")
	stdioSpec := MCPServerSpec{
		Name:         "docs-mcp",
		Transport:    "stdio",
		Command:      []string{"/usr/local/bin/mcp-docs"},
		AllowedTools: []string{"search_docs"},
		APIKeyEnv:    testEnvVar,
		EnvAllowlist: []string{testEnvVar},
	}
	if err := stdioSpec.Validate(); err != nil {
		t.Fatalf("valid stdio MCPServerSpec rejected: %v", err)
	}
	httpSpec := MCPServerSpec{
		Name:         "tracker-mcp",
		Transport:    "http",
		BaseURL:      "https://mcp.internal/rpc",
		AllowedTools: []string{"list_issues"},
		AuthHeader:   "Authorization",
		APIKeyEnv:    "TRACKER_TOKEN",
	}
	if err := httpSpec.Validate(); err != nil {
		t.Fatalf("valid http MCPServerSpec rejected: %v", err)
	}

	badHTTP := httpSpec
	badHTTP.BaseURL = "https://user:pass@mcp.internal/rpc"
	if badHTTP.Validate() == nil {
		t.Fatal("expected userinfo in http MCP URL to fail")
	}
	noTools := stdioSpec
	noTools.AllowedTools = nil
	if noTools.Validate() == nil {
		t.Fatal("expected empty allowed_tools to fail")
	}
	wildTool := stdioSpec
	wildTool.AllowedTools = []string{"*"}
	if wildTool.Validate() == nil {
		t.Fatal("expected wildcard tool pattern to fail")
	}
}
