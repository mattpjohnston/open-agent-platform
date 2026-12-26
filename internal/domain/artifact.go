package domain

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ArtifactKind identifies the authoring format of a revisioned session artifact.
type ArtifactKind string

const (
	ArtifactKindMarkdown      ArtifactKind = "markdown"
	ArtifactKindHTMLPrototype ArtifactKind = "html_prototype"
	ArtifactKindMermaid       ArtifactKind = "mermaid"
)

// Valid reports whether k is a recognized ArtifactKind.
func (k ArtifactKind) Valid() bool {
	switch k {
	case ArtifactKindMarkdown, ArtifactKindHTMLPrototype, ArtifactKindMermaid:
		return true
	default:
		return false
	}
}

// ParseArtifactKind parses and validates an ArtifactKind (defaulting empty to markdown).
func ParseArtifactKind(raw string) (ArtifactKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ArtifactKindMarkdown):
		return ArtifactKindMarkdown, nil
	case string(ArtifactKindHTMLPrototype):
		return ArtifactKindHTMLPrototype, nil
	case string(ArtifactKindMermaid):
		return ArtifactKindMermaid, nil
	default:
		return "", errors.New("invalid artifact kind")
	}
}

// MaxArtifactContentBytes bounds a single collaborative session artifact at 1 MiB.
const MaxArtifactContentBytes = 1 << 20

// SessionArtifact represents a collaborative revisioned document scoped to a session.
type SessionArtifact struct {
	ID        string       `json:"id"`
	SessionID string       `json:"session_id"`
	Title     string       `json:"title"`
	Kind      ArtifactKind `json:"kind"`
	Content   string       `json:"content"`
	Revision  int64        `json:"revision"`
	UpdatedBy string       `json:"updated_by,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// Validate checks structural invariants for a SessionArtifact.
func (a SessionArtifact) Validate() error {
	if !isValidEntityID(a.ID) {
		return errors.New("invalid artifact id")
	}
	if !isValidEntityID(a.SessionID) {
		return errors.New("invalid artifact session_id")
	}
	title := strings.TrimSpace(a.Title)
	if title == "" || len(title) > 256 || hasASCIIControlChars(title) {
		return errors.New("artifact title must be non-empty, <=256 bytes, and printable")
	}
	if !a.Kind.Valid() {
		return errors.New("invalid artifact kind")
	}
	if len(a.Content) > MaxArtifactContentBytes {
		return errors.New("artifact content exceeds 1 MiB limit")
	}
	if a.Revision < 1 {
		return errors.New("artifact revision must be >= 1")
	}
	if len(a.UpdatedBy) > 128 || hasASCIIControlChars(a.UpdatedBy) {
		return errors.New("artifact updated_by is invalid")
	}
	if a.CreatedAt.IsZero() || a.UpdatedAt.IsZero() {
		return errors.New("artifact timestamps must not be zero")
	}
	return nil
}

// ArtifactComment stores a line-anchored selection comment attached to a SessionArtifact.
type ArtifactComment struct {
	ID         string    `json:"id"`
	ArtifactID string    `json:"artifact_id"`
	SessionID  string    `json:"session_id"`
	StartLine  int       `json:"start_line"`
	EndLine    int       `json:"end_line"`
	Quote      string    `json:"quote,omitempty"`
	Body       string    `json:"body"`
	Author     string    `json:"author,omitempty"`
	Resolved   bool      `json:"resolved"`
	CreatedAt  time.Time `json:"created_at"`
}

// Validate checks structural invariants for an ArtifactComment.
func (c ArtifactComment) Validate() error {
	if !isValidEntityID(c.ID) || !isValidEntityID(c.ArtifactID) || !isValidEntityID(c.SessionID) {
		return errors.New("invalid artifact comment identifiers")
	}
	if c.StartLine < 1 || c.EndLine < c.StartLine || c.EndLine > 1_000_000 {
		return errors.New("invalid artifact comment line range")
	}
	if len(c.Quote) > 2048 {
		return errors.New("artifact comment quote exceeds 2048 bytes")
	}
	body := strings.TrimSpace(c.Body)
	if body == "" || len(body) > 4096 {
		return errors.New("artifact comment body must be non-empty and <=4096 bytes")
	}
	if len(c.Author) > 128 || hasASCIIControlChars(c.Author) {
		return errors.New("artifact comment author is invalid")
	}
	if c.CreatedAt.IsZero() {
		return errors.New("artifact comment created_at must not be zero")
	}
	return nil
}

// ArtifactMergeResult reports the outcome of a deterministic 3-way line merge.
type ArtifactMergeResult struct {
	MergedContent  string `json:"merged_content"`
	HasConflict    bool   `json:"has_conflict"`
	ConflictBlocks int    `json:"conflict_blocks"`
}

// ThreeWayMergeLines performs a deterministic line-oriented 3-way merge of base -> ours
// and base -> theirs. Non-overlapping edits auto-merge cleanly; overlapping divergent edits
// emit standard conflict markers and report HasConflict = true.
func ThreeWayMergeLines(base, ours, theirs string) ArtifactMergeResult {
	if ours == theirs {
		return ArtifactMergeResult{MergedContent: ours}
	}
	if base == ours {
		return ArtifactMergeResult{MergedContent: theirs}
	}
	if base == theirs {
		return ArtifactMergeResult{MergedContent: ours}
	}

	baseLines := splitNormalizedLines(base)
	ourLines := splitNormalizedLines(ours)
	theirLines := splitNormalizedLines(theirs)

	ourEdits := diffLineHunks(baseLines, ourLines)
	theirEdits := diffLineHunks(baseLines, theirLines)

	var out []string
	baseIdx := 0
	oi, ti := 0, 0
	conflicts := 0

	for oi < len(ourEdits) || ti < len(theirEdits) {
		var hasO = oi < len(ourEdits)
		var hasT = ti < len(theirEdits)

		if hasO && (!hasT || ourEdits[oi].baseEnd < theirEdits[ti].baseStart ||
			(ourEdits[oi].baseEnd == theirEdits[ti].baseStart && ourEdits[oi].baseStart < ourEdits[oi].baseEnd)) {
			h := ourEdits[oi]
			out = append(out, baseLines[baseIdx:h.baseStart]...)
			out = append(out, h.replacement...)
			baseIdx = h.baseEnd
			oi++
			continue
		}
		if hasT && (!hasO || theirEdits[ti].baseEnd < ourEdits[oi].baseStart ||
			(theirEdits[ti].baseEnd == ourEdits[oi].baseStart && theirEdits[ti].baseStart < theirEdits[ti].baseEnd)) {
			h := theirEdits[ti]
			out = append(out, baseLines[baseIdx:h.baseStart]...)
			out = append(out, h.replacement...)
			baseIdx = h.baseEnd
			ti++
			continue
		}

		// Overlapping or adjacent-insertion conflict region: expand span until both sides disengage.
		spanStart := min(ourEdits[oi].baseStart, theirEdits[ti].baseStart)
		spanEnd := max(ourEdits[oi].baseEnd, theirEdits[ti].baseEnd)
		oStart, tStart := oi, ti
		oi++
		ti++
		for {
			extended := false
			for oi < len(ourEdits) && ourEdits[oi].baseStart <= spanEnd {
				if ourEdits[oi].baseEnd > spanEnd {
					spanEnd = ourEdits[oi].baseEnd
				}
				oi++
				extended = true
			}
			for ti < len(theirEdits) && theirEdits[ti].baseStart <= spanEnd {
				if theirEdits[ti].baseEnd > spanEnd {
					spanEnd = theirEdits[ti].baseEnd
				}
				ti++
				extended = true
			}
			if !extended {
				break
			}
		}

		out = append(out, baseLines[baseIdx:spanStart]...)
		ourChunk := applyHunksToSpan(baseLines, spanStart, spanEnd, ourEdits[oStart:oi])
		theirChunk := applyHunksToSpan(baseLines, spanStart, spanEnd, theirEdits[tStart:ti])

		sameChunk := len(ourChunk) == len(theirChunk)
		for idx := 0; sameChunk && idx < len(ourChunk); idx++ {
			sameChunk = ourChunk[idx] == theirChunk[idx]
		}
		if sameChunk {
			out = append(out, ourChunk...)
		} else {
			conflicts++
			out = append(out, "<<<<<<< yours")
			out = append(out, ourChunk...)
			out = append(out, "=======")
			out = append(out, theirChunk...)
			out = append(out, ">>>>>>> server")
		}
		baseIdx = spanEnd
	}

	if baseIdx < len(baseLines) {
		out = append(out, baseLines[baseIdx:]...)
	}

	return ArtifactMergeResult{
		MergedContent:  strings.Join(out, "\n"),
		HasConflict:    conflicts > 0,
		ConflictBlocks: conflicts,
	}
}

type lineHunk struct {
	baseStart   int
	baseEnd     int
	replacement []string
}

func splitNormalizedLines(raw string) []string {
	if raw == "" {
		return nil
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	return strings.Split(norm, "\n")
}

func applyHunksToSpan(base []string, start, end int, hunks []lineHunk) []string {
	var out []string
	pos := start
	for _, h := range hunks {
		if h.baseStart > pos {
			out = append(out, base[pos:h.baseStart]...)
		}
		out = append(out, h.replacement...)
		pos = h.baseEnd
	}
	if pos < end {
		out = append(out, base[pos:end]...)
	}
	return out
}

// diffLineHunks computes minimal changed spans between base and target via LCS anchors.
// Falls back to single-span replacement if matrix budget would exceed 2_000_000 cells.
func diffLineHunks(base, target []string) []lineHunk {
	// Trim matching prefix & suffix first to keep DP matrix small for typical edits.
	prefix := 0
	for prefix < len(base) && prefix < len(target) && base[prefix] == target[prefix] {
		prefix++
	}
	bEnd := len(base)
	tEnd := len(target)
	for bEnd > prefix && tEnd > prefix && base[bEnd-1] == target[tEnd-1] {
		bEnd--
		tEnd--
	}
	bMid := base[prefix:bEnd]
	tMid := target[prefix:tEnd]
	if len(bMid) == 0 && len(tMid) == 0 {
		return nil
	}
	m, n := len(bMid), len(tMid)
	if m == 0 || n == 0 || m*n > 2_000_000 {
		rep := make([]string, len(tMid))
		copy(rep, tMid)
		return []lineHunk{{baseStart: prefix, baseEnd: bEnd, replacement: rep}}
	}

	dp := make([]int, (m+1)*(n+1))
	stride := n + 1
	for i := m - 1; i >= 0; i-- {
		row := i * stride
		nextRow := (i + 1) * stride
		for j := n - 1; j >= 0; j-- {
			switch {
			case bMid[i] == tMid[j]:
				dp[row+j] = dp[nextRow+j+1] + 1
			case dp[nextRow+j] >= dp[row+j+1]:
				dp[row+j] = dp[nextRow+j]
			default:
				dp[row+j] = dp[row+j+1]
			}
		}
	}

	var hunks []lineHunk
	i, j := 0, 0
	inHunk := false
	var cur lineHunk
	for i < m || j < n {
		if i < m && j < n && bMid[i] == tMid[j] {
			if inHunk {
				hunks = append(hunks, cur)
				inHunk = false
			}
			i++
			j++
			continue
		}
		if !inHunk {
			inHunk = true
			cur = lineHunk{baseStart: prefix + i, baseEnd: prefix + i}
		}
		if i < m && (j == n || dp[(i+1)*stride+j] >= dp[i*stride+j+1]) {
			i++
			cur.baseEnd = prefix + i
		} else {
			cur.replacement = append(cur.replacement, tMid[j])
			j++
		}
	}
	if inHunk {
		hunks = append(hunks, cur)
	}
	return hunks
}

// ToolboxApproval records an operator's SHA-256 hash-pinned approval of a host toolbox script.
type ToolboxApproval struct {
	Name       string    `json:"name"`
	ScriptPath string    `json:"script_path"`
	SHA256     string    `json:"sha256"`
	ApprovedBy string    `json:"approved_by"`
	ApprovedAt time.Time `json:"approved_at"`
}

// Validate checks structural invariants for a SHA-256 pinned ToolboxApproval.
func (t ToolboxApproval) Validate() error {
	if !isValidEntityID(t.Name) {
		return errors.New("invalid toolbox script name")
	}
	if strings.TrimSpace(t.ScriptPath) == "" || len(t.ScriptPath) > 1024 || hasASCIIControlChars(t.ScriptPath) {
		return errors.New("invalid toolbox script path")
	}
	if !isValidHexSHA256(t.SHA256) {
		return errors.New("toolbox approval sha256 must be 64 lowercase hex characters")
	}
	if len(t.ApprovedBy) > 128 || hasASCIIControlChars(t.ApprovedBy) {
		return errors.New("invalid toolbox approver")
	}
	if t.ApprovedAt.IsZero() {
		return errors.New("toolbox approved_at must not be zero")
	}
	return nil
}

func isValidHexSHA256(raw string) bool {
	if len(raw) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := raw[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}

// MCPToolPolicyDecision controls per-(server, tool) host execution policy for oap-mcp batch.
type MCPToolPolicyDecision string

const (
	MCPToolPolicyAllow MCPToolPolicyDecision = "allow"
	MCPToolPolicyAsk   MCPToolPolicyDecision = "ask"
	MCPToolPolicyDeny  MCPToolPolicyDecision = "deny"
)

// Valid reports whether d is a recognized MCPToolPolicyDecision.
func (d MCPToolPolicyDecision) Valid() bool {
	switch d {
	case MCPToolPolicyAllow, MCPToolPolicyAsk, MCPToolPolicyDeny:
		return true
	default:
		return false
	}
}

// PortalServiceSpec declares one loopback-only preview service from .oap/services.yaml.
type PortalServiceSpec struct {
	Name        string `json:"name" yaml:"name"`
	URL         string `json:"url,omitempty" yaml:"url,omitempty"`
	Port        int    `json:"port,omitempty" yaml:"port,omitempty"`
	HealthPath  string `json:"health_path,omitempty" yaml:"health_path,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// ResolvedLoopbackURL validates that s targets strictly a loopback upstream (127.0.0.1, ::1,
// or localhost) with no userinfo, non-loopback IP, metadata address, or private LAN host.
func (s PortalServiceSpec) ResolvedLoopbackURL() (string, error) {
	if !isValidEntityID(s.Name) {
		return "", errors.New("invalid portal service name")
	}
	if len(s.Description) > 512 || hasASCIIControlChars(s.Description) {
		return "", errors.New("invalid portal service description")
	}
	hp := strings.TrimSpace(s.HealthPath)
	if hp != "" {
		if !strings.HasPrefix(hp, "/") || strings.Contains(hp, "..") || hasASCIIControlChars(hp) {
			return "", errors.New("portal health_path must be a clean slash path")
		}
	}

	rawURL := strings.TrimSpace(s.URL)
	if rawURL == "" {
		if s.Port < 1 || s.Port > 65535 {
			return "", errors.New("portal service requires either loopback url or port 1..65535")
		}
		return "http://127.0.0.1:" + strconv.Itoa(s.Port), nil
	}
	if hasASCIIControlChars(rawURL) {
		return "", errors.New("portal url contains control characters")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", errors.New("invalid portal url")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("portal url scheme must be http or https")
	}
	if parsed.User != nil {
		return "", errors.New("portal url must not contain userinfo credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("portal url must not contain query or fragment")
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if !isStrictLoopbackHost(host) {
		return "", errors.New("portal upstream host must be strictly loopback (127.0.0.1, ::1, or localhost)")
	}
	portStr := parsed.Port()
	if portStr == "" {
		switch {
		case s.Port >= 1 && s.Port <= 65535:
			portStr = strconv.Itoa(s.Port)
		case scheme == "https":
			portStr = "443"
		default:
			portStr = "80"
		}
	} else {
		pNum, perr := strconv.Atoi(portStr)
		if perr != nil || pNum < 1 || pNum > 65535 {
			return "", errors.New("portal url port must be 1..65535")
		}
	}
	hostPort := host + ":" + portStr
	if host == "::1" {
		hostPort = "[::1]:" + portStr
	}
	basePath := strings.TrimRight(parsed.Path, "/")
	if strings.Contains(basePath, "..") {
		return "", errors.New("portal url path must not contain traversal segments")
	}
	return scheme + "://" + hostPort + basePath, nil
}

func isStrictLoopbackHost(host string) bool {
	if host == "localhost" || host == "::1" || host == "127.0.0.1" {
		return true
	}
	// Accept canonical IPv4 127.x.y.z loopback addresses only (strict 4 decimal octets, no octal/hex).
	parts := strings.Split(host, ".")
	if len(parts) != 4 || parts[0] != "127" {
		return false
	}
	for i := 1; i < 4; i++ {
		if len(parts[i]) == 0 || (len(parts[i]) > 1 && parts[i][0] == '0') {
			return false
		}
		v, err := strconv.Atoi(parts[i])
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}
