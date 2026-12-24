package proxy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math/bits"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	hashlineMaxPaths         = 256
	hashlineMaxVersions      = 4
	hashlineMaxStoreBytes    = 64 << 20
	hashlineMyersMaxEdits    = 1024
	maxConfinedImageBytes    = 2_500_000 // <= 3.34 MiB base64, safely inside 4 MiB exec RPC frame limit
	utf8BOM                  = "\xef\xbb\xbf"
	maxMismatchContextWindow = 3
)

// ExecEditItem specifies one exact-or-fuzzy text replacement for Pi-style multi-edit fallback,
// accepting both snake_case (old_text/new_text) and camelCase (oldText/newText) fields.
type ExecEditItem struct {
	OldText      string `json:"old_text,omitempty"`
	NewText      string `json:"new_text,omitempty"`
	OldTextCamel string `json:"oldText,omitempty"`
	NewTextCamel string `json:"newText,omitempty"`
}

func (e ExecEditItem) effectiveOldNew() (oldText, newText string) {
	oldText = e.OldText
	if oldText == "" {
		oldText = e.OldTextCamel
	}
	newText = e.NewText
	if newText == "" {
		newText = e.NewTextCamel
	}
	return oldText, newText
}

// ExecEditParams invokes either Hashline v2 DSL (Script) or Pi-style multi-edit fallback (Path + Edits).
type ExecEditParams struct {
	Script string         `json:"script,omitempty"`
	Path   string         `json:"path,omitempty"`
	Edits  []ExecEditItem `json:"edits,omitempty"`
}

// ExecEditResult reports edited files, updated Hashline v2 tags, relocation info, or actionable mismatch diagnostics.
type ExecEditResult struct {
	Applied     bool              `json:"applied"`
	FilesEdited []string          `json:"files_edited,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	Relocated   bool              `json:"relocated,omitempty"`
	Fuzzy       bool              `json:"fuzzy,omitempty"`
	Diagnostics string            `json:"diagnostics,omitempty"`
	Redacted    bool              `json:"redacted,omitempty"`
}

// ExecReadImageParams specifies a workdir-confined image read request validated by binary framing.
type ExecReadImageParams struct {
	Path string `json:"path"`
}

// ExecReadImageResult returns a framing-verified workdir image as base64 without decoding untrusted pixels.
type ExecReadImageResult struct {
	Path       string `json:"path"`
	MediaType  string `json:"media_type"`
	DataBase64 string `json:"data_base64"`
	SizeBytes  int    `json:"size_bytes"`
	Width      int    `json:"width,omitempty"`
	Height     int    `json:"height,omitempty"`
}

// xxh32 implements the standard 32-bit xxHash algorithm in pure Go with zero external dependencies.
func xxh32(data []byte, seed uint32) uint32 {
	const (
		prime1 uint32 = 2654435761
		prime2 uint32 = 2246822519
		prime3 uint32 = 3266489917
		prime4 uint32 = 668265263
		prime5 uint32 = 374761393
	)
	n := len(data)
	var h uint32
	i := 0
	if n >= 16 {
		v1 := seed + prime1 + prime2
		v2 := seed + prime2
		v3 := seed
		v4 := seed - prime1
		limit := n - 16
		for i <= limit {
			v1 = bits.RotateLeft32(v1+binary.LittleEndian.Uint32(data[i:])*prime2, 13) * prime1
			v2 = bits.RotateLeft32(v2+binary.LittleEndian.Uint32(data[i+4:])*prime2, 13) * prime1
			v3 = bits.RotateLeft32(v3+binary.LittleEndian.Uint32(data[i+8:])*prime2, 13) * prime1
			v4 = bits.RotateLeft32(v4+binary.LittleEndian.Uint32(data[i+12:])*prime2, 13) * prime1
			i += 16
		}
		h = bits.RotateLeft32(v1, 1) + bits.RotateLeft32(v2, 7) + bits.RotateLeft32(v3, 12) + bits.RotateLeft32(v4, 18)
	} else {
		h = seed + prime5
	}
	h += uint32(n) //nolint:gosec // bounded file size <= 16 MiB fits in uint32 (2026-12-24)
	for i+4 <= n {
		h += binary.LittleEndian.Uint32(data[i:]) * prime3
		h = bits.RotateLeft32(h, 17) * prime4
		i += 4
	}
	for i < n {
		h += uint32(data[i]) * prime5
		h = bits.RotateLeft32(h, 11) * prime1
		i++
	}
	h ^= h >> 15
	h *= prime2
	h ^= h >> 13
	h *= prime3
	h ^= h >> 16
	return h
}

// ComputeHashlineTag computes the 4-hex uppercase Hashline v2 file tag (xxh32 seed=0
// over BOM-stripped, LF-normalized, per-line trailing-[ \t\r]-stripped file contents).
func ComputeHashlineTag(raw []byte) string {
	text := strings.TrimPrefix(string(raw), utf8BOM)
	lines, _ := splitFileLines(strings.ReplaceAll(text, "\r\n", "\n"))
	var norm strings.Builder
	for i, ln := range lines {
		if i > 0 {
			norm.WriteByte('\n')
		}
		norm.WriteString(strings.TrimRight(ln, " \t\r"))
	}
	digest := xxh32([]byte(norm.String()), 0) & 0xffff
	return fmt.Sprintf("%04X", digest)
}

type fileEncodingMeta struct {
	hasBOM         bool
	dominantEnding string
	hasTrailingNL  bool
}

func decodeFileForEdit(raw []byte) (lines []string, endings []string, meta fileEncodingMeta) {
	text := string(raw)
	if strings.HasPrefix(text, utf8BOM) {
		meta.hasBOM = true
		text = strings.TrimPrefix(text, utf8BOM)
	}
	if text == "" {
		meta.dominantEnding = "\n"
		meta.hasTrailingNL = false
		return nil, nil, meta
	}

	crlfCount := 0
	lfCount := 0
	start := 0
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			if i > start && text[i-1] == '\r' {
				lines = append(lines, text[start:i-1])
				endings = append(endings, "\r\n")
				crlfCount++
			} else {
				lines = append(lines, text[start:i])
				endings = append(endings, "\n")
				lfCount++
			}
			start = i + 1
		}
	}
	if start < len(text) {
		lines = append(lines, text[start:])
		endings = append(endings, "")
		meta.hasTrailingNL = false
	} else {
		meta.hasTrailingNL = true
	}
	if crlfCount > 0 && crlfCount >= lfCount {
		meta.dominantEnding = "\r\n"
	} else {
		meta.dominantEnding = "\n"
	}
	return lines, endings, meta
}

func encodeFileAfterEdit(lines []string, endings []string, meta fileEncodingMeta) []byte {
	var b strings.Builder
	if meta.hasBOM {
		b.WriteString(utf8BOM)
	}
	for i, ln := range lines {
		b.WriteString(ln)
		end := meta.dominantEnding
		if i < len(endings) && endings[i] != "" {
			end = endings[i]
		}
		if i == len(lines)-1 && !meta.hasTrailingNL {
			if i < len(endings) && endings[i] != "" {
				b.WriteString(endings[i])
			}
			continue
		}
		b.WriteString(end)
	}
	return []byte(b.String())
}

type hashlineSnapshot struct {
	tag       string
	lines     []string
	seenLines map[int]bool
	approxMem int
	touchSeq  uint64
}

type hashlineStore struct {
	mu           sync.Mutex
	seq          uint64
	totalMem     int
	clipboardMem int
	byPath       map[string][]*hashlineSnapshot
	tagOrigins   map[string]map[string]bool
	clipboard    map[string][]string
	clipOrder    []string
}

const hashlineMaxClipboardBytes = 16 << 20

func newHashlineStore() *hashlineStore {
	return &hashlineStore{
		byPath:     make(map[string][]*hashlineSnapshot),
		tagOrigins: make(map[string]map[string]bool),
		clipboard:  make(map[string][]string),
	}
}

func (s *hashlineStore) recordRead(cleanRel, tag string, lines []string, startLine, endLine int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, changed := s.upsertLocked(cleanRel, tag, lines)
	if changed {
		snap.seenLines = make(map[int]bool)
	}
	for ln := startLine; ln <= endLine; ln++ {
		if ln >= 1 && ln <= len(lines) {
			snap.seenLines[ln] = true
		}
	}
}

func (s *hashlineStore) recordFullSeen(cleanRel, tag string, lines []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nextSeen := make(map[int]bool, len(lines))
	for ln := 1; ln <= len(lines); ln++ {
		nextSeen[ln] = true
	}
	snap, _ := s.upsertLocked(cleanRel, tag, lines)
	snap.seenLines = nextSeen
}

func (s *hashlineStore) commitSnapshot(cleanRel, tag string, lines []string, seen map[int]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nextSeen := make(map[int]bool, len(seen))
	for ln, ok := range seen {
		if ok && ln >= 1 && ln <= len(lines) {
			nextSeen[ln] = true
		}
	}
	snap, _ := s.upsertLocked(cleanRel, tag, lines)
	snap.seenLines = nextSeen
}

// propagateSeenLines transforms prevSeen through 0-based non-overlapping lineSpanEdits
// into a brand-new 1-based seenLines map for a file with newLineCount lines.
func propagateSeenLines(prevSeen map[int]bool, newLineCount int, edits []lineSpanEdit) map[int]bool {
	nextSeen := make(map[int]bool, len(prevSeen)+len(edits))
	if len(prevSeen) == 0 && len(edits) == 0 {
		return nextSeen
	}
	sortedEdits := append([]lineSpanEdit(nil), edits...)
	sort.Slice(sortedEdits, func(i, j int) bool {
		if sortedEdits[i].startLine != sortedEdits[j].startLine {
			return sortedEdits[i].startLine < sortedEdits[j].startLine
		}
		return sortedEdits[i].endLine < sortedEdits[j].endLine
	})
	oldPos := 0
	newPos := 0
	for _, ed := range sortedEdits {
		for oldPos < ed.startLine {
			if prevSeen[oldPos+1] && newPos+1 <= newLineCount {
				nextSeen[newPos+1] = true
			}
			oldPos++
			newPos++
		}
		for k := 0; k < len(ed.repLines); k++ {
			if newPos+1 <= newLineCount {
				nextSeen[newPos+1] = true
			}
			newPos++
		}
		oldPos = max(oldPos, ed.endLine)
	}
	for newPos < newLineCount {
		if prevSeen[oldPos+1] {
			nextSeen[newPos+1] = true
		}
		oldPos++
		newPos++
	}
	return nextSeen
}

// recordEditedSeen propagates seenLines from exact prevTag (never falling back to an unrelated
// older cached version!) through sorted non-overlapping 0-based lineSpanEdits into newTag.
func (s *hashlineStore) recordEditedSeen(cleanRel, prevTag, newTag string, newLines []string, edits []lineSpanEdit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var prevSeen map[int]bool
	if prevTag != "" {
		if vers := s.byPath[cleanRel]; len(vers) > 0 {
			for i := len(vers) - 1; i >= 0; i-- {
				if vers[i].tag == prevTag {
					prevSeen = vers[i].seenLines
					break
				}
			}
		}
	}
	nextSeen := propagateSeenLines(prevSeen, len(newLines), edits)
	snap, _ := s.upsertLocked(cleanRel, newTag, newLines)
	snap.seenLines = nextSeen
}

func (s *hashlineStore) removeTagOriginLocked(tag, cleanRel string) {
	// Only delete tagOrigins[tag][cleanRel] if no remaining version on cleanRel carries tag.
	for _, v := range s.byPath[cleanRel] {
		if v.tag == tag {
			return
		}
	}
	if m := s.tagOrigins[tag]; m != nil {
		delete(m, cleanRel)
		if len(m) == 0 {
			delete(s.tagOrigins, tag)
		}
	}
}

func linesSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *hashlineStore) upsertLocked(cleanRel, tag string, lines []string) (*hashlineSnapshot, bool) {
	s.seq++
	versions := s.byPath[cleanRel]
	for idx, v := range versions {
		if v.tag == tag {
			v.touchSeq = s.seq
			changed := !linesSliceEqual(v.lines, lines)
			if changed {
				mem := len(cleanRel) + 64
				cpLines := make([]string, len(lines))
				for i, ln := range lines {
					cpLines[i] = ln
					mem += len(ln) + 16
				}
				s.totalMem += mem - v.approxMem
				v.lines = cpLines
				v.approxMem = mem
			}
			if idx != len(versions)-1 {
				copy(versions[idx:], versions[idx+1:])
				versions[len(versions)-1] = v
				s.byPath[cleanRel] = versions
			}
			s.evictIfNeededLocked(cleanRel)
			return v, changed
		}
	}
	mem := len(cleanRel) + 64
	cpLines := make([]string, len(lines))
	for i, ln := range lines {
		cpLines[i] = ln
		mem += len(ln) + 16
	}
	snap := &hashlineSnapshot{
		tag:       tag,
		lines:     cpLines,
		seenLines: make(map[int]bool),
		approxMem: mem,
		touchSeq:  s.seq,
	}
	versions = append(versions, snap)
	var droppedTag string
	if len(versions) > hashlineMaxVersions {
		dropped := versions[0]
		s.totalMem -= dropped.approxMem
		droppedTag = dropped.tag
		versions = versions[1:]
	}
	s.byPath[cleanRel] = versions
	if droppedTag != "" {
		s.removeTagOriginLocked(droppedTag, cleanRel)
	}
	s.totalMem += mem
	if s.tagOrigins[tag] == nil {
		s.tagOrigins[tag] = make(map[string]bool)
	}
	s.tagOrigins[tag][cleanRel] = true
	s.evictIfNeededLocked(cleanRel)
	return snap, true
}

func (s *hashlineStore) evictIfNeededLocked(keepPath string) {
	for len(s.byPath) > hashlineMaxPaths || s.totalMem > hashlineMaxStoreBytes {
		var oldestPath string
		var oldestSeq uint64
		for p, vers := range s.byPath {
			if p == keepPath || len(vers) == 0 {
				continue
			}
			newestForPath := vers[len(vers)-1].touchSeq
			if oldestPath == "" || newestForPath < oldestSeq {
				oldestPath = p
				oldestSeq = newestForPath
			}
		}
		if oldestPath == "" {
			break
		}
		evicted := s.byPath[oldestPath]
		delete(s.byPath, oldestPath)
		for _, v := range evicted {
			s.totalMem -= v.approxMem
			s.removeTagOriginLocked(v.tag, oldestPath)
		}
	}
}

func (s *hashlineStore) lookup(cleanRel, tag string) (*hashlineSnapshot, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.byPath[cleanRel] {
		if v.tag == tag {
			seenCopy := make(map[int]bool, len(v.seenLines))
			for k, ok := range v.seenLines {
				seenCopy[k] = ok
			}
			return &hashlineSnapshot{
				tag:       v.tag,
				lines:     append([]string(nil), v.lines...),
				seenLines: seenCopy,
			}, nil
		}
	}
	var origins []string
	for p := range s.tagOrigins[tag] {
		if p != cleanRel {
			origins = append(origins, p)
		}
	}
	sort.Strings(origins)
	return nil, origins
}

func sliceLinesMem(lines []string) int {
	n := 32
	for _, ln := range lines {
		n += len(ln) + 16
	}
	return n
}

func (s *hashlineStore) setRegister(name string, lines []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]string(nil), lines...)
	newMem := sliceLinesMem(cp)
	if newMem > hashlineMaxClipboardBytes {
		return
	}
	if old, exists := s.clipboard[name]; exists {
		s.clipboardMem -= sliceLinesMem(old)
		for i, k := range s.clipOrder {
			if k == name {
				s.clipOrder = append(s.clipOrder[:i], s.clipOrder[i+1:]...)
				break
			}
		}
	}
	s.clipboard[name] = cp
	s.clipboardMem += newMem
	s.clipOrder = append(s.clipOrder, name)
	for s.clipboardMem > hashlineMaxClipboardBytes && len(s.clipOrder) > 1 {
		evictName := s.clipOrder[0]
		s.clipOrder = s.clipOrder[1:]
		if old, ok := s.clipboard[evictName]; ok {
			s.clipboardMem -= sliceLinesMem(old)
			delete(s.clipboard, evictName)
		}
	}
}

func (s *hashlineStore) getRegister(name string) ([]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.clipboard[name]
	if !ok {
		return nil, false
	}
	return append([]string(nil), v...), true
}

// --- Hashline v2 DSL Parser ---

type hashlineOpKind string

const (
	hlOpPutRange  hashlineOpKind = "put_range"
	hlOpPutBefore hashlineOpKind = "put_before"
	hlOpPutAfter  hashlineOpKind = "put_after"
	hlOpPutEOF    hashlineOpKind = "put_eof"
	hlOpCut       hashlineOpKind = "cut"
	hlOpRem       hashlineOpKind = "rem"
)

type hashlineOp struct {
	kind     hashlineOpKind
	start    int
	end      int
	register string // "@name" for CUT target or PUT paste source
	body     []string
}

type hashlineSection struct {
	rawPath string
	tag     string // 4-hex uppercase or "NEW"
	ops     []hashlineOp
}

func parseHashlineScript(script string) ([]hashlineSection, error) {
	rawLines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	var sections []hashlineSection
	var cur *hashlineSection

	i := 0
	for i < len(rawLines) {
		ln := rawLines[i]
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			i++
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			hashIdx := strings.LastIndexByte(inner, '#')
			if hashIdx <= 0 || hashIdx == len(inner)-1 {
				return nil, fmt.Errorf("invalid section header %q: expected [PATH#TAG]", trimmed)
			}
			pathPart := strings.TrimSpace(inner[:hashIdx])
			tagPart := strings.ToUpper(strings.TrimSpace(inner[hashIdx+1:]))
			if !isValidHashlineTag(tagPart) {
				return nil, fmt.Errorf("invalid tag %q in section %q: expected 4 hex chars or NEW", tagPart, trimmed)
			}
			sections = append(sections, hashlineSection{rawPath: pathPart, tag: tagPart})
			cur = &sections[len(sections)-1]
			i++
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("hashline operation before [PATH#TAG] header: %q", trimmed)
		}

		op, needsBody, err := parseHashlineOpHeader(trimmed)
		if err != nil {
			return nil, err
		}
		i++
		if needsBody {
			for i < len(rawLines) {
				if strings.HasPrefix(rawLines[i], "+") {
					op.body = append(op.body, rawLines[i][1:])
					i++
					continue
				}
				break
			}
		}
		cur.ops = append(cur.ops, op)
	}
	if len(sections) == 0 {
		return nil, fmt.Errorf("hashline script contains zero [PATH#TAG] sections")
	}
	for _, sec := range sections {
		if len(sec.ops) == 0 {
			return nil, fmt.Errorf("section [%s#%s] contains zero operations", sec.rawPath, sec.tag)
		}
	}
	return sections, nil
}

func isValidHashlineTag(tag string) bool {
	if tag == "NEW" {
		return true
	}
	if len(tag) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		c := tag[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func parseLineRange(spec string) (int, int, error) {
	if a, b, ok := strings.Cut(spec, ".="); ok {
		start, err1 := strconv.Atoi(a)
		end, err2 := strconv.Atoi(b)
		if err1 != nil || err2 != nil || start < 1 || end < start {
			return 0, 0, fmt.Errorf("invalid line range %q", spec)
		}
		return start, end, nil
	}
	n, err := strconv.Atoi(spec)
	if err != nil || n < 1 {
		return 0, 0, fmt.Errorf("invalid line number %q", spec)
	}
	return n, n, nil
}

func isValidRegisterName(reg string) bool {
	if len(reg) < 2 || reg[0] != '@' {
		return false
	}
	for i := 1; i < len(reg); i++ {
		c := reg[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func parseHashlineOpHeader(header string) (op hashlineOp, needsBody bool, err error) {
	fields := strings.Fields(header)
	if len(fields) < 2 {
		return hashlineOp{}, false, fmt.Errorf("malformed hashline operation: %q", header)
	}
	verb := strings.ToUpper(fields[0])
	switch verb {
	case "PUT":
		if len(fields) == 2 && strings.HasPrefix(fields[1], "@") {
			if !isValidRegisterName(fields[1]) {
				return hashlineOp{}, false, fmt.Errorf("invalid register name %q", fields[1])
			}
			return hashlineOp{kind: hlOpPutEOF, register: fields[1]}, false, nil
		}
		target := fields[1]
		hasColon := strings.HasSuffix(target, ":")
		if hasColon {
			target = strings.TrimSuffix(target, ":")
		}
		reg := ""
		if len(fields) == 3 {
			if !isValidRegisterName(fields[2]) {
				return hashlineOp{}, false, fmt.Errorf("invalid register name %q", fields[2])
			}
			reg = fields[2]
		} else if len(fields) > 3 {
			return hashlineOp{}, false, fmt.Errorf("unexpected extra tokens in PUT: %q", header)
		}
		if reg == "" && !hasColon {
			return hashlineOp{}, false, fmt.Errorf("PUT with inline body must end with ':' (or specify @register): %q", header)
		}
		if reg != "" && hasColon {
			return hashlineOp{}, false, fmt.Errorf("PUT with @register must not take inline ':' body: %q", header)
		}
		switch {
		case target == ">$":
			return hashlineOp{kind: hlOpPutEOF, register: reg}, reg == "", nil
		case strings.HasPrefix(target, "<"):
			n, perr := strconv.Atoi(strings.TrimPrefix(target, "<"))
			if perr != nil || n < 1 {
				return hashlineOp{}, false, fmt.Errorf("invalid PUT before-line target %q", target)
			}
			return hashlineOp{kind: hlOpPutBefore, start: n, end: n, register: reg}, reg == "", nil
		case strings.HasPrefix(target, ">"):
			n, perr := strconv.Atoi(strings.TrimPrefix(target, ">"))
			if perr != nil || n < 1 {
				return hashlineOp{}, false, fmt.Errorf("invalid PUT after-line target %q", target)
			}
			return hashlineOp{kind: hlOpPutAfter, start: n, end: n, register: reg}, reg == "", nil
		default:
			start, end, perr := parseLineRange(target)
			if perr != nil {
				return hashlineOp{}, false, perr
			}
			return hashlineOp{kind: hlOpPutRange, start: start, end: end, register: reg}, reg == "", nil
		}

	case "CUT":
		start, end, perr := parseLineRange(fields[1])
		if perr != nil {
			return hashlineOp{}, false, perr
		}
		reg := "@_"
		if len(fields) == 3 {
			if !isValidRegisterName(fields[2]) {
				return hashlineOp{}, false, fmt.Errorf("invalid register name %q", fields[2])
			}
			reg = fields[2]
		} else if len(fields) > 3 {
			return hashlineOp{}, false, fmt.Errorf("unexpected extra tokens in CUT: %q", header)
		}
		return hashlineOp{kind: hlOpCut, start: start, end: end, register: reg}, false, nil

	case "REM":
		if len(fields) != 2 {
			return hashlineOp{}, false, fmt.Errorf("REM expects a single line or range (REM N.=M): %q", header)
		}
		start, end, perr := parseLineRange(fields[1])
		if perr != nil {
			return hashlineOp{}, false, perr
		}
		return hashlineOp{kind: hlOpRem, start: start, end: end}, false, nil

	default:
		return hashlineOp{}, false, fmt.Errorf("unsupported hashline operation %q", verb)
	}
}

// --- Pure-Go Bounded Myers Diff for Stale-Tag Relocation ---

type unchangedLineRun struct {
	oldStart int // 1-indexed
	newStart int // 1-indexed
	length   int
}

func myersUnchangedRuns(oldLines, newLines []string) ([]unchangedLineRun, map[int]int, bool) {
	n, m := len(oldLines), len(newLines)
	maxD := min(n+m, hashlineMyersMaxEdits)
	offset := maxD
	v := make([]int, 2*maxD+1)
	trace := make([][]int, 0, min(maxD+1, 64))

	foundD := -1
	for d := 0; d <= maxD; d++ {
		snapV := make([]int, len(v))
		copy(snapV, v)
		trace = append(trace, snapV)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && oldLines[x] == newLines[y] {
				x++
				y++
			}
			v[offset+k] = x
			if x >= n && y >= m {
				foundD = d
				break
			}
		}
		if foundD >= 0 {
			break
		}
	}
	if foundD < 0 {
		return nil, nil, false
	}

	// Backtrack to collect matched (oldIdx, newIdx) pairs (0-indexed).
	type pair struct{ ox, ny int }
	var matches []pair
	x, y := n, m
	for d := foundD; d > 0; d-- {
		prevV := trace[d]
		k := x - y
		var prevK int
		if k == -d || (k != d && prevV[offset+k-1] < prevV[offset+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := prevV[offset+prevK]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			matches = append(matches, pair{x - 1, y - 1})
			x--
			y--
		}
		x, y = prevX, prevY
	}
	for x > 0 && y > 0 {
		matches = append(matches, pair{x - 1, y - 1})
		x--
		y--
	}

	// Reverse matches into ascending order and group into contiguous runs.
	for i, j := 0, len(matches)-1; i < j; i, j = i+1, j-1 {
		matches[i], matches[j] = matches[j], matches[i]
	}
	oldToNew := make(map[int]int, len(matches))
	var runs []unchangedLineRun
	for _, mp := range matches {
		o1, n1 := mp.ox+1, mp.ny+1
		oldToNew[o1] = n1
		if len(runs) > 0 {
			last := &runs[len(runs)-1]
			if o1 == last.oldStart+last.length && n1 == last.newStart+last.length {
				last.length++
				continue
			}
		}
		runs = append(runs, unchangedLineRun{oldStart: o1, newStart: n1, length: 1})
	}
	return runs, oldToNew, true
}

func relocateHashlineOps(cleanRel, reqTag, curTag string, snap *hashlineSnapshot, curLines []string, ops []hashlineOp) ([]hashlineOp, map[int]bool, string, bool) {
	runs, oldToNew, ok := myersUnchangedRuns(snap.lines, curLines)
	if !ok {
		return nil, nil, formatHashlineMismatch(cleanRel, reqTag, curTag, nil, nil, curLines, ops), false
	}

	lineFreq := make(map[string]int, len(snap.lines))
	for _, ln := range snap.lines {
		lineFreq[ln]++
	}

	checkAnchor := func(lineNo int) (int, bool) {
		newNo, exists := oldToNew[lineNo]
		if !exists {
			return 0, false
		}
		delta := newNo - lineNo
		hasPrev := lineNo > 1
		hasNext := lineNo < len(snap.lines)
		prevOK := !hasPrev
		if hasPrev {
			if pNew, ok := oldToNew[lineNo-1]; ok && pNew-(lineNo-1) == delta {
				prevOK = true
			}
		}
		nextOK := !hasNext
		if hasNext {
			if nNew, ok := oldToNew[lineNo+1]; ok && nNew-(lineNo+1) == delta {
				nextOK = true
			}
		}
		dupText := lineNo >= 1 && lineNo <= len(snap.lines) && lineFreq[snap.lines[lineNo-1]] > 1
		if dupText {
			if !prevOK || !nextOK {
				return 0, false
			}
			return newNo, true
		}
		if !prevOK && !nextOK {
			return 0, false
		}
		return newNo, true
	}

	relocated := make([]hashlineOp, len(ops))
	var failedAnchors []int
	var shifts []string
	for idx, op := range ops {
		cp := op
		if op.kind == hlOpPutEOF {
			relocated[idx] = cp
			continue
		}
		newStart, okStart := checkAnchor(op.start)
		if !okStart {
			failedAnchors = append(failedAnchors, op.start)
			continue
		}
		delta := newStart - op.start
		rangeOK := true
		for ln := op.start; ln <= op.end; ln++ {
			mapped, exists := oldToNew[ln]
			if !exists || mapped-ln != delta {
				failedAnchors = append(failedAnchors, ln)
				rangeOK = false
				break
			}
		}
		if !rangeOK {
			continue
		}
		if op.end > op.start {
			if _, okEnd := checkAnchor(op.end); !okEnd {
				failedAnchors = append(failedAnchors, op.end)
				continue
			}
		}
		cp.start = op.start + delta
		cp.end = op.end + delta
		relocated[idx] = cp
		if delta != 0 {
			shifts = append(shifts, fmt.Sprintf("%d->%d", op.start, cp.start))
		}
	}

	if len(failedAnchors) > 0 {
		return nil, nil, formatHashlineMismatch(cleanRel, reqTag, curTag, runs, failedAnchors, curLines, ops), false
	}
	// Map previously seen lines into curLines coordinates so externally inserted unread lines remain UNSEEN!
	relocSeen := make(map[int]bool, len(snap.seenLines))
	for oldNo, seen := range snap.seenLines {
		if seen {
			if newNo, exists := oldToNew[oldNo]; exists {
				relocSeen[newNo] = true
			}
		}
	}
	note := fmt.Sprintf("relocated stale tag [%s#%s -> #%s]", cleanRel, reqTag, curTag)
	if len(shifts) > 0 {
		note += " (" + strings.Join(shifts, ", ") + ")"
	}
	return relocated, relocSeen, note, true
}

func formatHashlineMismatch(cleanRel, reqTag, curTag string, runs []unchangedLineRun, failedAnchors []int, curLines []string, ops []hashlineOp) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "stale tag mismatch for %s: expected #%s, current is [%s#%s].\n", cleanRel, reqTag, cleanRel, curTag)
	if len(runs) > 0 {
		var moved []string
		for _, r := range runs {
			if r.oldStart == r.newStart {
				continue
			}
			if r.length == 1 {
				moved = append(moved, fmt.Sprintf("%d->%d", r.oldStart, r.newStart))
			} else {
				moved = append(moved, fmt.Sprintf("%d-%d->%d-%d", r.oldStart, r.oldStart+r.length-1, r.newStart, r.newStart+r.length-1))
			}
		}
		if len(moved) > 0 {
			_, _ = fmt.Fprintf(&b, "moved unchanged runs: %s\n", strings.Join(moved, ", "))
		}
	}
	focus := failedAnchors
	if len(focus) == 0 {
		for _, op := range ops {
			if op.start > 0 {
				focus = append(focus, op.start)
			}
		}
	}
	if len(focus) > 0 && len(curLines) > 0 {
		_, _ = fmt.Fprintf(&b, "changed/unrelocatable anchor lines: %v\n", focus)
		b.WriteString("current context:\n")
		printed := make(map[int]bool)
		for _, ln := range focus {
			lo := max(ln-maxMismatchContextWindow, 1)
			hi := min(ln+maxMismatchContextWindow, len(curLines))
			for cur := lo; cur <= hi; cur++ {
				if printed[cur] {
					continue
				}
				printed[cur] = true
				_, _ = fmt.Fprintf(&b, "%d: %s\n", cur, curLines[cur-1])
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// --- Edit Execution (Hashline v2 + Pi-Style Multi-Edit Fallback) ---

func (rt *execAgentRuntime) execEdit(p ExecEditParams) (ExecEditResult, error) {
	if strings.TrimSpace(p.Script) != "" {
		return rt.execHashlineEdit(p.Script)
	}
	if strings.TrimSpace(p.Path) != "" && len(p.Edits) > 0 {
		return rt.execMultiEditFallback(p.Path, p.Edits)
	}
	return ExecEditResult{}, security.InvalidInputError("edit requires either hashline script or path with non-empty edits")
}

func (rt *execAgentRuntime) execHashlineEdit(script string) (ExecEditResult, error) {
	sections, err := parseHashlineScript(script)
	if err != nil {
		return ExecEditResult{Applied: false, Diagnostics: "hashline parse error: " + err.Error()}, nil
	}

	type resolvedSec struct {
		sec      hashlineSection
		absPath  string
		cleanRel string
	}
	resolved := make([]resolvedSec, 0, len(sections))
	lockPaths := make([]string, 0, len(sections))
	for _, sec := range sections {
		absPath, cleanRel, perr := resolveConfinedPath(rt.canonicalWorkDir, sec.rawPath, true, true)
		if perr != nil {
			return ExecEditResult{}, perr
		}
		resolved = append(resolved, resolvedSec{sec: sec, absPath: absPath, cleanRel: cleanRel})
		lockPaths = append(lockPaths, cleanRel)
	}

	unlock := rt.lockFiles(lockPaths...)
	defer unlock()

	type stagedFile struct {
		cleanRel  string
		content   []byte
		newLines  []string
		newTag    string
		seenLines map[int]bool
	}
	stagedByPath := make(map[string]*stagedFile)
	var stagedOrder []string
	var diagNotes []string
	anyRelocated := false
	totalStagedBytes := 0

	// Track per-request clipboard overlay with cumulative byte bound so multi-section CUT -> PUT
	// works atomically, never exceeds hashlineMaxClipboardBytes, and commits in deterministic order!
	pendingRegs := make(map[string][]string)
	var pendingRegOrder []string
	pendingRegBytes := 0
	lookupReg := func(name string) ([]string, bool) {
		if v, ok := pendingRegs[name]; ok {
			return append([]string(nil), v...), true
		}
		return rt.editStore.getRegister(name)
	}
	storeReg := func(name string, captured []string) error {
		cp := append([]string(nil), captured...)
		newMem := sliceLinesMem(cp)
		oldMem := 0
		if prev, exists := pendingRegs[name]; exists {
			oldMem = sliceLinesMem(prev)
		}
		if pendingRegBytes-oldMem+newMem > hashlineMaxClipboardBytes {
			return fmt.Errorf("cumulative CUT clipboard registers exceed %d byte limit", hashlineMaxClipboardBytes)
		}
		if _, exists := pendingRegs[name]; !exists {
			pendingRegOrder = append(pendingRegOrder, name)
		}
		pendingRegs[name] = cp
		pendingRegBytes += newMem - oldMem
		return nil
	}

	for _, rs := range resolved {
		var (
			lines     []string
			endings   []string
			meta      fileEncodingMeta
			curTag    string
			exists    bool
			prevStage *stagedFile
		)
		if prev, ok := stagedByPath[rs.cleanRel]; ok {
			lines, endings, meta = decodeFileForEdit(prev.content)
			curTag = prev.newTag
			exists = true
			prevStage = prev
		} else {
			raw, rerr := readConfinedRegularFile(rs.absPath, execSpillMaxBytes)
			switch {
			case rerr == nil:
				lines, endings, meta = decodeFileForEdit(raw)
				curTag = ComputeHashlineTag(raw)
				exists = true
			case os.IsNotExist(rerr):
				meta = fileEncodingMeta{dominantEnding: "\n", hasTrailingNL: true}
			default:
				return ExecEditResult{}, rerr
			}
		}

		ops := rs.sec.ops
		isNewSection := rs.sec.tag == "NEW"
		var baseSeen map[int]bool
		if isNewSection {
			if exists {
				return ExecEditResult{
					Applied:     false,
					Diagnostics: fmt.Sprintf("file %s already exists (current tag [%s#%s]); use its tag instead of #NEW", rs.cleanRel, rs.cleanRel, curTag),
				}, nil
			}
		} else {
			if !exists {
				return ExecEditResult{
					Applied:     false,
					Diagnostics: fmt.Sprintf("file %s does not exist; use [%s#NEW] with PUT >$: to create it", rs.cleanRel, rs.cleanRel),
				}, nil
			}
			var snap *hashlineSnapshot
			var origins []string
			if prevStage != nil && rs.sec.tag == prevStage.newTag {
				snap = &hashlineSnapshot{tag: prevStage.newTag, lines: prevStage.newLines, seenLines: prevStage.seenLines}
			} else {
				snap, origins = rt.editStore.lookup(rs.cleanRel, rs.sec.tag)
			}
			if rs.sec.tag != curTag {
				if snap == nil {
					msg := fmt.Sprintf("stale or unknown tag #%s for %s; current tag is [%s#%s]. Re-read the file before editing.",
						rs.sec.tag, rs.cleanRel, rs.cleanRel, curTag)
					if len(origins) > 0 {
						msg += fmt.Sprintf(" (note: tag #%s was observed on other path(s): %s)", rs.sec.tag, strings.Join(origins, ", "))
					}
					return ExecEditResult{Applied: false, Diagnostics: msg}, nil
				}
				if unseenMsg := checkSeenLines(rs.cleanRel, snap, ops); unseenMsg != "" {
					return ExecEditResult{Applied: false, Diagnostics: unseenMsg}, nil
				}
				relocOps, relocSeen, relocNote, ok := relocateHashlineOps(rs.cleanRel, rs.sec.tag, curTag, snap, lines, ops)
				if !ok {
					return ExecEditResult{Applied: false, Diagnostics: relocNote}, nil
				}
				ops = relocOps
				if prevStage != nil {
					// Preserve exact seen lines from prior staged section in this same script.
					baseSeen = prevStage.seenLines
				} else {
					baseSeen = relocSeen
				}
				anyRelocated = true
				diagNotes = append(diagNotes, relocNote)
			} else {
				// Enforce seen-line guard on exact matching tag too!
				if snap == nil {
					return ExecEditResult{
						Applied:     false,
						Diagnostics: fmt.Sprintf("unseen file %s: call read(%q) before anchoring edits against #%s", rs.cleanRel, rs.cleanRel, curTag),
					}, nil
				}
				if unseenMsg := checkSeenLines(rs.cleanRel, snap, ops); unseenMsg != "" {
					return ExecEditResult{Applied: false, Diagnostics: unseenMsg}, nil
				}
				baseSeen = snap.seenLines
			}
		}

		nextLines, nextEndings, nextMeta, appliedSpans, aerr := applyHashlineOps(lines, endings, meta, ops, lookupReg, storeReg)
		if aerr != nil {
			return ExecEditResult{Applied: false, Diagnostics: aerr.Error()}, nil
		}
		outBytes := encodeFileAfterEdit(nextLines, nextEndings, nextMeta)
		if len(outBytes) > execSpillMaxBytes {
			return ExecEditResult{}, security.InvalidInputError("edited file exceeds size limit")
		}
		if prevStage != nil {
			totalStagedBytes -= len(prevStage.content)
		}
		totalStagedBytes += len(outBytes)
		if totalStagedBytes > hashlineMaxStoreBytes {
			return ExecEditResult{}, security.InvalidInputError("cumulative staged edit payload exceeds memory limit")
		}
		newTag := ComputeHashlineTag(outBytes)
		var nextSeen map[int]bool
		if isNewSection {
			nextSeen = make(map[int]bool, len(nextLines))
			for ln := 1; ln <= len(nextLines); ln++ {
				nextSeen[ln] = true
			}
		} else {
			nextSeen = propagateSeenLines(baseSeen, len(nextLines), appliedSpans)
		}
		if _, seen := stagedByPath[rs.cleanRel]; !seen {
			stagedOrder = append(stagedOrder, rs.cleanRel)
		}
		stagedByPath[rs.cleanRel] = &stagedFile{
			cleanRel:  rs.cleanRel,
			content:   outBytes,
			newLines:  nextLines,
			newTag:    newTag,
			seenLines: nextSeen,
		}
	}

	// Commit all staged files atomically.
	tags := make(map[string]string, len(stagedOrder))
	for _, rel := range stagedOrder {
		sf := stagedByPath[rel]
		if _, err := atomicWriteConfinedFile(rt.canonicalWorkDir, sf.cleanRel, sf.content); err != nil {
			return ExecEditResult{}, err
		}
		rt.editStore.commitSnapshot(sf.cleanRel, sf.newTag, sf.newLines, sf.seenLines)
		tags[sf.cleanRel] = sf.newTag
	}
	for _, name := range pendingRegOrder {
		rt.editStore.setRegister(name, pendingRegs[name])
	}

	return ExecEditResult{
		Applied:     true,
		FilesEdited: stagedOrder,
		Tags:        tags,
		Relocated:   anyRelocated,
		Diagnostics: strings.Join(diagNotes, "; "),
	}, nil
}

func checkSeenLines(cleanRel string, snap *hashlineSnapshot, ops []hashlineOp) string {
	const maxReportedUnseen = 16
	var unseen []int
	extraUnseen := 0
	for _, op := range ops {
		if op.kind == hlOpPutEOF {
			continue
		}
		if op.start < 1 || op.end < op.start || op.end > len(snap.lines) {
			return fmt.Sprintf("line range %d..=%d out of bounds for %s#%s (file has %d lines)",
				op.start, op.end, cleanRel, snap.tag, len(snap.lines))
		}
		for ln := op.start; ln <= op.end; ln++ {
			if !snap.seenLines[ln] {
				if len(unseen) < maxReportedUnseen {
					unseen = append(unseen, ln)
				} else {
					extraUnseen++
				}
			}
		}
	}
	if len(unseen) == 0 {
		return ""
	}
	sort.Ints(unseen)
	suffix := ""
	if extraUnseen > 0 {
		suffix = fmt.Sprintf(" (+%d more)", extraUnseen)
	}
	return fmt.Sprintf("unseen line(s) %v%s in %s#%s; call read(%q, offset=%d) before editing unseen lines",
		unseen, suffix, cleanRel, snap.tag, cleanRel, unseen[0])
}

func applyHashlineOps(
	lines []string,
	endings []string,
	meta fileEncodingMeta,
	ops []hashlineOp,
	lookupReg func(string) ([]string, bool),
	storeReg func(string, []string) error,
) ([]string, []string, fileEncodingMeta, []lineSpanEdit, error) {
	// Validate bounds and resolve any CUT captures + @register pastes first against original indices.
	type resolvedOp struct {
		idx   int
		op    hashlineOp
		paste []string
	}
	resOps := make([]resolvedOp, 0, len(ops))
	totalPasteBytes := 0
	for i, op := range ops {
		switch op.kind {
		case hlOpPutRange, hlOpCut, hlOpRem:
			if op.start < 1 || op.end > len(lines) {
				return nil, nil, meta, nil, fmt.Errorf("line range %d..=%d out of bounds (file has %d lines)", op.start, op.end, len(lines))
			}
		case hlOpPutBefore, hlOpPutAfter:
			if op.start < 1 || op.start > len(lines) {
				return nil, nil, meta, nil, fmt.Errorf("anchor line %d out of bounds (file has %d lines)", op.start, len(lines))
			}
		case hlOpPutEOF:
			// valid even on empty file
		}

		if op.kind == hlOpCut {
			captured := lines[op.start-1 : op.end]
			if sliceLinesMem(captured) > hashlineMaxClipboardBytes {
				return nil, nil, meta, nil, fmt.Errorf("CUT %d..=%d exceeds clipboard register size limit", op.start, op.end)
			}
			if serr := storeReg(op.register, captured); serr != nil {
				return nil, nil, meta, nil, serr
			}
		}
		var paste []string
		if op.register != "" && op.kind != hlOpCut {
			val, ok := lookupReg(op.register)
			if !ok {
				return nil, nil, meta, nil, fmt.Errorf("unknown clipboard register %s", op.register)
			}
			paste = val
		} else {
			paste = op.body
		}
		for _, ln := range paste {
			totalPasteBytes += len(ln) + 2
			if totalPasteBytes > execSpillMaxBytes {
				return nil, nil, meta, nil, fmt.Errorf("hashline edit expansion exceeds %d byte limit", execSpillMaxBytes)
			}
		}
		resOps = append(resOps, resolvedOp{idx: i, op: op, paste: paste})
	}

	// Check for overlapping destructive ranges AND insertions anchored strictly inside a destructive span.
	type span struct{ start, end int }
	var spans []span
	for _, r := range resOps {
		if r.op.kind == hlOpPutRange || r.op.kind == hlOpCut || r.op.kind == hlOpRem {
			spans = append(spans, span{r.op.start, r.op.end})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	for i := 1; i < len(spans); i++ {
		if spans[i].start <= spans[i-1].end {
			return nil, nil, meta, nil, fmt.Errorf("overlapping line ranges %d..=%d and %d..=%d in single edit",
				spans[i-1].start, spans[i-1].end, spans[i].start, spans[i].end)
		}
	}
	for _, r := range resOps {
		switch r.op.kind {
		case hlOpPutBefore:
			for _, sp := range spans {
				if sp.start < r.op.start && r.op.start <= sp.end {
					return nil, nil, meta, nil, fmt.Errorf("PUT <%d conflicts with range %d..=%d in single edit", r.op.start, sp.start, sp.end)
				}
			}
		case hlOpPutAfter:
			for _, sp := range spans {
				if sp.start <= r.op.start && r.op.start < sp.end {
					return nil, nil, meta, nil, fmt.Errorf("PUT >%d conflicts with range %d..=%d in single edit", r.op.start, sp.start, sp.end)
				}
			}
		case hlOpPutRange, hlOpPutEOF, hlOpCut, hlOpRem:
			// Already validated for range overlap above.
		}
	}

	// Sort operations from bottom to top so earlier indices remain valid during reverse splice.
	// Multiple PUT >$: (EOF append) ops preserve declaration order so appends don't reverse!
	anchorSortKey := func(op hashlineOp) (int, int) {
		switch op.kind {
		case hlOpPutEOF:
			return len(lines) + 2, 3
		case hlOpPutAfter:
			return op.start, 2
		case hlOpPutRange, hlOpCut, hlOpRem:
			return op.start, 1
		case hlOpPutBefore:
			return op.start, 0
		default:
			return op.start, 1
		}
	}
	sort.SliceStable(resOps, func(i, j int) bool {
		li, pi := anchorSortKey(resOps[i].op)
		lj, pj := anchorSortKey(resOps[j].op)
		if li != lj {
			return li > lj
		}
		if pi != pj {
			return pi > pj
		}
		if resOps[i].op.kind == hlOpPutEOF && resOps[j].op.kind == hlOpPutEOF {
			return resOps[i].idx < resOps[j].idx
		}
		return resOps[i].idx > resOps[j].idx
	})

	curLines := append([]string(nil), lines...)
	curEnds := append([]string(nil), endings...)
	appliedSpans := make([]lineSpanEdit, 0, len(resOps))

	makeEndings := func(n int, ending string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = ending
		}
		return out
	}

	for _, r := range resOps {
		localEnd := meta.dominantEnding
		if r.op.start >= 1 && r.op.start <= len(curEnds) && curEnds[r.op.start-1] != "" {
			localEnd = curEnds[r.op.start-1]
		}
		switch r.op.kind {
		case hlOpPutRange:
			lo, hi := r.op.start-1, r.op.end
			newEnds := makeEndings(len(r.paste), localEnd)
			if hi == len(curLines) && !meta.hasTrailingNL && len(newEnds) > 0 {
				newEnds[len(newEnds)-1] = ""
			}
			curLines = append(append(append([]string(nil), curLines[:lo]...), r.paste...), curLines[hi:]...)
			curEnds = append(append(append([]string(nil), curEnds[:lo]...), newEnds...), curEnds[hi:]...)
			appliedSpans = append(appliedSpans, lineSpanEdit{startLine: lo, endLine: hi, repLines: append([]string(nil), r.paste...)})
		case hlOpCut, hlOpRem:
			lo, hi := r.op.start-1, r.op.end
			curLines = append(append([]string(nil), curLines[:lo]...), curLines[hi:]...)
			curEnds = append(append([]string(nil), curEnds[:lo]...), curEnds[hi:]...)
			appliedSpans = append(appliedSpans, lineSpanEdit{startLine: lo, endLine: hi})
		case hlOpPutBefore:
			idx := r.op.start - 1
			newEnds := makeEndings(len(r.paste), localEnd)
			curLines = append(append(append([]string(nil), curLines[:idx]...), r.paste...), curLines[idx:]...)
			curEnds = append(append(append([]string(nil), curEnds[:idx]...), newEnds...), curEnds[idx:]...)
			appliedSpans = append(appliedSpans, lineSpanEdit{startLine: idx, endLine: idx, repLines: append([]string(nil), r.paste...)})
		case hlOpPutAfter:
			idx := r.op.start
			if idx == len(curLines) && len(curEnds) > 0 && curEnds[idx-1] == "" {
				curEnds[idx-1] = localEnd
			}
			newEnds := makeEndings(len(r.paste), localEnd)
			if idx == len(curLines) && !meta.hasTrailingNL && len(newEnds) > 0 {
				newEnds[len(newEnds)-1] = ""
			}
			curLines = append(append(append([]string(nil), curLines[:idx]...), r.paste...), curLines[idx:]...)
			curEnds = append(append(append([]string(nil), curEnds[:idx]...), newEnds...), curEnds[idx:]...)
			appliedSpans = append(appliedSpans, lineSpanEdit{startLine: idx, endLine: idx, repLines: append([]string(nil), r.paste...)})
		case hlOpPutEOF:
			if len(curEnds) > 0 && curEnds[len(curEnds)-1] == "" {
				curEnds[len(curEnds)-1] = meta.dominantEnding
			}
			newEnds := makeEndings(len(r.paste), meta.dominantEnding)
			curLines = append(curLines, r.paste...)
			curEnds = append(curEnds, newEnds...)
			meta.hasTrailingNL = true
			appliedSpans = append(appliedSpans, lineSpanEdit{startLine: len(lines), endLine: len(lines), repLines: append([]string(nil), r.paste...)})
		}
	}
	return curLines, curEnds, meta, appliedSpans, nil
}

// --- Pi-Style Multi-Edit Exact -> Fuzzy Line-Widening Fallback ---

func normalizeLineForFuzzy(s string) string {
	trimmed := strings.TrimRight(s, " \t\r")
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		switch r {
		case '\u2018', '\u2019', '\u201A', '\u201B':
			b.WriteByte('\'')
		case '\u201C', '\u201D', '\u201E', '\u201F':
			b.WriteByte('"')
		case '\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2212':
			b.WriteByte('-')
		case '\u00A0', '\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006',
			'\u2007', '\u2008', '\u2009', '\u200A', '\u202F', '\u205F', '\u3000':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

type lineSpanEdit struct {
	startLine int // 0-indexed inclusive
	endLine   int // 0-indexed exclusive
	repLines  []string
	fuzzy     bool
}

func (rt *execAgentRuntime) execMultiEditFallback(rawPath string, edits []ExecEditItem) (ExecEditResult, error) {
	absPath, cleanRel, err := resolveConfinedPath(rt.canonicalWorkDir, rawPath, true, true)
	if err != nil {
		return ExecEditResult{}, err
	}
	unlock := rt.lockFiles(cleanRel)
	defer unlock()

	raw, rerr := readConfinedRegularFile(absPath, execSpillMaxBytes)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return ExecEditResult{}, security.PathDeniedError("edit target file does not exist")
		}
		return ExecEditResult{}, rerr
	}
	prevTag := ComputeHashlineTag(raw)
	lines, endings, meta := decodeFileForEdit(raw)
	lfFull := strings.Join(lines, "\n")
	if meta.hasTrailingNL && len(lines) > 0 {
		lfFull += "\n"
	}

	type byteSpanEdit struct {
		start int
		end   int
		rep   string
	}

	// First try exact byte-span matching across all edits on full LF-normalized text
	// (including trailing '\n' when present) so trailing-newline edits & blank lines work cleanly.
	exactEdits := make([]byteSpanEdit, 0, len(edits))
	allExact := true
	for idx, ed := range edits {
		oldTxt, newTxt := ed.effectiveOldNew()
		if oldTxt == "" {
			return ExecEditResult{Applied: false, Diagnostics: fmt.Sprintf("edit[%d] old_text must not be empty", idx)}, nil
		}
		oldLF := strings.ReplaceAll(oldTxt, "\r\n", "\n")
		newLF := strings.ReplaceAll(newTxt, "\r\n", "\n")
		first := strings.Index(lfFull, oldLF)
		if first < 0 {
			allExact = false
			break
		}
		if strings.Contains(lfFull[first+len(oldLF):], oldLF) {
			return ExecEditResult{
				Applied:     false,
				Diagnostics: fmt.Sprintf("edit[%d] matched multiple locations in %s; provide more surrounding context", idx, cleanRel),
			}, nil
		}
		exactEdits = append(exactEdits, byteSpanEdit{start: first, end: first + len(oldLF), rep: newLF})
	}

	if allExact {
		sort.Slice(exactEdits, func(i, j int) bool { return exactEdits[i].start < exactEdits[j].start })
		for i := 1; i < len(exactEdits); i++ {
			if exactEdits[i].start < exactEdits[i-1].end {
				return ExecEditResult{Applied: false, Diagnostics: "overlapping edits in multi-edit request"}, nil
			}
		}
		// lineOffsets[i]..lineOffsets[i+1] covers line i PLUS its own trailing '\n' (except the
		// final line when !meta.hasTrailingNL), preventing slice-bounds panics and blank-line loss.
		lineOffsets := make([]int, len(lines)+1)
		pos := 0
		for i, ln := range lines {
			lineOffsets[i] = pos
			pos += len(ln)
			if i < len(lines)-1 || meta.hasTrailingNL {
				pos++ // include trailing '\n' owned by line i
			}
		}
		lineOffsets[len(lines)] = len(lfFull)
		findLine := func(bytePos int) int {
			if len(lines) == 0 {
				return 0
			}
			idx := sort.Search(len(lines), func(i int) bool { return lineOffsets[i+1] > bytePos })
			return min(idx, len(lines)-1)
		}
		type lineGroup struct {
			sLn   int
			eLn   int
			edits []byteSpanEdit
		}
		var groups []lineGroup
		for _, ex := range exactEdits {
			sLn := findLine(ex.start)
			ePos := ex.end
			if ePos > ex.start {
				ePos--
			}
			eLn := findLine(ePos) + 1
			// If replacement removes line eLn-1's trailing '\n' and joins into the following line
			// (whether via non-empty replacement, leftover prefix bytes on sLn, or merging into an
			// already-widened group), widen eLn to include that following line!
			if eLn < len(lines) && ex.end == lineOffsets[eLn] && !strings.HasSuffix(ex.rep, "\n") &&
				(ex.rep != "" || ex.start > lineOffsets[sLn] || (len(groups) > 0 && sLn < groups[len(groups)-1].eLn)) {
				eLn++
			}
			if eLn > len(lines) {
				eLn = len(lines)
			}
			if len(groups) > 0 && sLn < groups[len(groups)-1].eLn {
				g := &groups[len(groups)-1]
				if eLn > g.eLn {
					g.eLn = eLn
				}
				g.edits = append(g.edits, ex)
			} else {
				groups = append(groups, lineGroup{sLn: sLn, eLn: eLn, edits: []byteSpanEdit{ex}})
			}
		}
		var widened []lineSpanEdit
		nextMeta := meta
		for _, g := range groups {
			blockStart := lineOffsets[g.sLn]
			blockEnd := lineOffsets[g.eLn]
			patchedBlock := lfFull[blockStart:blockEnd]
			for i := len(g.edits) - 1; i >= 0; i-- {
				ex := g.edits[i]
				relStart := ex.start - blockStart
				relEnd := ex.end - blockStart
				patchedBlock = patchedBlock[:relStart] + ex.rep + patchedBlock[relEnd:]
			}
			var repLines []string
			switch {
			case patchedBlock == "":
				repLines = nil
			case strings.HasSuffix(patchedBlock, "\n"):
				repLines = strings.Split(strings.TrimSuffix(patchedBlock, "\n"), "\n")
				if g.eLn == len(lines) {
					nextMeta.hasTrailingNL = true
				}
			default:
				repLines = strings.Split(patchedBlock, "\n")
				if g.eLn == len(lines) {
					nextMeta.hasTrailingNL = false
				}
			}
			widened = append(widened, lineSpanEdit{
				startLine: g.sLn,
				endLine:   g.eLn,
				repLines:  repLines,
			})
		}
		return rt.commitLineSpanEdits(cleanRel, prevTag, lines, endings, nextMeta, widened, false)
	}

	// Fuzzy line-widening fallback (Pi-style normalizeForFuzzyMatch + widenReplacementsToLines).
	normFile := make([]string, len(lines))
	for i, ln := range lines {
		normFile[i] = normalizeLineForFuzzy(ln)
	}

	fuzzyEdits := make([]lineSpanEdit, 0, len(edits))
	for idx, ed := range edits {
		oldTxt, newTxt := ed.effectiveOldNew()
		oldLF := strings.ReplaceAll(oldTxt, "\r\n", "\n")
		newLF := strings.ReplaceAll(newTxt, "\r\n", "\n")
		oldLines := strings.Split(strings.TrimSuffix(oldLF, "\n"), "\n")
		var newLines []string
		if newLF != "" {
			newLines = strings.Split(strings.TrimSuffix(newLF, "\n"), "\n")
		}
		if oldLF == "" {
			return ExecEditResult{Applied: false, Diagnostics: fmt.Sprintf("edit[%d] old_text must not be empty", idx)}, nil
		}
		normNeedle := make([]string, len(oldLines))
		for i, ln := range oldLines {
			normNeedle[i] = normalizeLineForFuzzy(ln)
		}
		var matches []int
		for i := 0; i+len(normNeedle) <= len(normFile); i++ {
			ok := true
			for j := range normNeedle {
				if normFile[i+j] != normNeedle[j] {
					ok = false
					break
				}
			}
			if ok {
				matches = append(matches, i)
			}
		}
		if len(matches) == 0 {
			return ExecEditResult{
				Applied:     false,
				Diagnostics: fmt.Sprintf("edit[%d] old_text not found in %s (exact and fuzzy line match failed)", idx, cleanRel),
			}, nil
		}
		if len(matches) > 1 {
			lineNums := make([]string, len(matches))
			for i, m := range matches {
				lineNums[i] = strconv.Itoa(m + 1)
			}
			return ExecEditResult{
				Applied:     false,
				Diagnostics: fmt.Sprintf("edit[%d] fuzzy match is ambiguous in %s (lines %s); include more context", idx, cleanRel, strings.Join(lineNums, ",")),
			}, nil
		}
		fuzzyEdits = append(fuzzyEdits, lineSpanEdit{
			startLine: matches[0],
			endLine:   matches[0] + len(normNeedle),
			repLines:  newLines,
			fuzzy:     true,
		})
	}
	return rt.commitLineSpanEdits(cleanRel, prevTag, lines, endings, meta, fuzzyEdits, true)
}

func (rt *execAgentRuntime) commitLineSpanEdits(
	cleanRel, prevTag string,
	lines, endings []string,
	meta fileEncodingMeta,
	edits []lineSpanEdit,
	usedFuzzy bool,
) (ExecEditResult, error) {
	sort.Slice(edits, func(i, j int) bool { return edits[i].startLine < edits[j].startLine })
	for i := 1; i < len(edits); i++ {
		if edits[i].startLine < edits[i-1].endLine {
			return ExecEditResult{Applied: false, Diagnostics: "overlapping line spans in multi-edit request"}, nil
		}
	}

	curLines := append([]string(nil), lines...)
	curEnds := append([]string(nil), endings...)
	for i := len(edits) - 1; i >= 0; i-- {
		ed := edits[i]
		localEnd := meta.dominantEnding
		if ed.startLine < len(curEnds) && curEnds[ed.startLine] != "" {
			localEnd = curEnds[ed.startLine]
		}
		newEnds := make([]string, len(ed.repLines))
		for k := range newEnds {
			newEnds[k] = localEnd
		}
		if ed.endLine == len(lines) && !meta.hasTrailingNL && len(newEnds) > 0 {
			newEnds[len(newEnds)-1] = ""
		}
		curLines = append(append(append([]string(nil), curLines[:ed.startLine]...), ed.repLines...), curLines[ed.endLine:]...)
		curEnds = append(append(append([]string(nil), curEnds[:ed.startLine]...), newEnds...), curEnds[ed.endLine:]...)
	}

	outBytes := encodeFileAfterEdit(curLines, curEnds, meta)
	if len(outBytes) > execSpillMaxBytes {
		return ExecEditResult{}, security.InvalidInputError("edited file exceeds size limit")
	}
	if _, err := atomicWriteConfinedFile(rt.canonicalWorkDir, cleanRel, outBytes); err != nil {
		return ExecEditResult{}, err
	}
	newTag := ComputeHashlineTag(outBytes)
	rt.editStore.recordEditedSeen(cleanRel, prevTag, newTag, curLines, edits)
	return ExecEditResult{
		Applied:     true,
		FilesEdited: []string{cleanRel},
		Tags:        map[string]string{cleanRel: newTag},
		Fuzzy:       usedFuzzy,
	}, nil
}

// --- Pure Binary Image Framing Validator (Zero Untrusted Pixel Decoding) ---

// ValidateImageFraming verifies PNG, JPEG, or WebP container framing bytes strictly
// without invoking an image pixel decoder, rejecting malformed or spoofed files fail-closed.
func ValidateImageFraming(raw []byte) (mediaType string, width, height int, err error) {
	if len(raw) == 0 || len(raw) > maxConfinedImageBytes {
		return "", 0, 0, security.InvalidInputError("image payload is empty or exceeds 4 MiB limit")
	}
	switch {
	case len(raw) >= 8 && bytes.Equal(raw[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		w, h, perr := validatePNGFraming(raw)
		if perr != nil {
			return "", 0, 0, perr
		}
		return "image/png", w, h, nil
	case len(raw) >= 4 && raw[0] == 0xff && raw[1] == 0xd8:
		w, h, jerr := validateJPEGFraming(raw)
		if jerr != nil {
			return "", 0, 0, jerr
		}
		return "image/jpeg", w, h, nil
	case len(raw) >= 12 && bytes.Equal(raw[:4], []byte("RIFF")) && bytes.Equal(raw[8:12], []byte("WEBP")):
		w, h, werr := validateWebPFraming(raw)
		if werr != nil {
			return "", 0, 0, werr
		}
		return "image/webp", w, h, nil
	default:
		return "", 0, 0, security.InvalidInputError("unsupported image format: only PNG, JPEG, and WebP framing are allowed")
	}
}

func validatePNGFraming(raw []byte) (int, int, error) {
	pos := 8
	sawIHDR := false
	sawIDAT := false
	var width, height int

	for pos < len(raw) {
		if len(raw)-pos < 12 {
			return 0, 0, security.InvalidInputError("truncated png chunk header")
		}
		chunkLenU := binary.BigEndian.Uint32(raw[pos : pos+4])
		if chunkLenU > maxConfinedImageBytes {
			return 0, 0, security.InvalidInputError("invalid png chunk length")
		}
		chunkLen := int(chunkLenU)
		if chunkLen > len(raw)-pos-12 {
			return 0, 0, security.InvalidInputError("invalid png chunk length")
		}
		chunkType := string(raw[pos+4 : pos+8])
		chunkData := raw[pos+8 : pos+8+chunkLen]
		wantCRC := binary.BigEndian.Uint32(raw[pos+8+chunkLen : pos+12+chunkLen])
		gotCRC := crc32.ChecksumIEEE(raw[pos+4 : pos+8+chunkLen])
		if gotCRC != wantCRC {
			return 0, 0, security.InvalidInputError("png chunk crc32 mismatch")
		}
		switch chunkType {
		case "IHDR":
			if sawIHDR || pos != 8 || chunkLen != 13 {
				return 0, 0, security.InvalidInputError("malformed png IHDR chunk")
			}
			wU := binary.BigEndian.Uint32(chunkData[0:4])
			hU := binary.BigEndian.Uint32(chunkData[4:8])
			if wU == 0 || hU == 0 || wU > 1<<24 || hU > 1<<24 {
				return 0, 0, security.InvalidInputError("png IHDR dimensions out of bounds")
			}
			width, height = int(wU), int(hU)
			sawIHDR = true
		case "IDAT":
			if !sawIHDR {
				return 0, 0, security.InvalidInputError("png IDAT appeared before IHDR")
			}
			sawIDAT = true
		case "IEND":
			if chunkLen != 0 {
				return 0, 0, security.InvalidInputError("png IEND chunk must be empty")
			}
			pos += 12 + chunkLen
			if pos != len(raw) {
				return 0, 0, security.InvalidInputError("png has trailing bytes after IEND")
			}
			if !sawIHDR || !sawIDAT {
				return 0, 0, security.InvalidInputError("incomplete png framing (requires IHDR, IDAT, IEND)")
			}
			return width, height, nil
		}
		pos += 12 + chunkLen
	}
	return 0, 0, security.InvalidInputError("incomplete png framing (requires IHDR, IDAT, IEND)")
}

func validateJPEGFraming(raw []byte) (int, int, error) {
	if len(raw) < 4 || raw[len(raw)-2] != 0xff || raw[len(raw)-1] != 0xd9 {
		return 0, 0, security.InvalidInputError("jpeg missing EOI trailer")
	}
	pos := 2
	endBeforeEOI := len(raw) - 2
	sawSOF := false
	sawSOS := false
	var width, height int

	for pos < endBeforeEOI {
		if raw[pos] != 0xff {
			return 0, 0, security.InvalidInputError("jpeg marker alignment error")
		}
		for pos < endBeforeEOI && raw[pos] == 0xff {
			pos++
		}
		if pos >= endBeforeEOI {
			return 0, 0, security.InvalidInputError("truncated jpeg marker")
		}
		marker := raw[pos]
		pos++
		if marker == 0xd9 { // EOI before end of file
			break
		}
		if marker == 0x00 || (marker >= 0xd0 && marker <= 0xd8) || marker == 0x01 {
			continue
		}
		if endBeforeEOI-pos < 2 {
			return 0, 0, security.InvalidInputError("truncated jpeg segment length")
		}
		segLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		if segLen < 2 || segLen > endBeforeEOI-pos {
			return 0, 0, security.InvalidInputError("invalid jpeg segment length")
		}
		if marker >= 0xc0 && marker <= 0xcf && marker != 0xc4 && marker != 0xc8 && marker != 0xcc {
			if segLen >= 7 {
				height = int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
				width = int(binary.BigEndian.Uint16(raw[pos+5 : pos+7]))
				if width > 0 && height > 0 {
					sawSOF = true
				}
			}
		}
		pos += segLen
		if marker == 0xda { // SOS: require at least 1 entropy byte before trailing EOI
			if pos >= endBeforeEOI {
				return 0, 0, security.InvalidInputError("jpeg SOS missing scan payload before EOI")
			}
			sawSOS = true
			break
		}
	}
	if !sawSOF || !sawSOS {
		return 0, 0, security.InvalidInputError("incomplete jpeg framing (requires SOF, SOS, EOI)")
	}
	return width, height, nil
}

func validateWebPFraming(raw []byte) (int, int, error) {
	if len(raw) < 20 {
		return 0, 0, security.InvalidInputError("truncated webp container")
	}
	riffSizeU := binary.LittleEndian.Uint32(raw[4:8])
	if riffSizeU > maxConfinedImageBytes || int(riffSizeU)+8 != len(raw) {
		return 0, 0, security.InvalidInputError("webp RIFF size does not match file length")
	}
	pos := 12
	var (
		width, height int
		sawBitstream  bool
		firstChunk    = true
	)
	for pos < len(raw) {
		if len(raw)-pos < 8 {
			return 0, 0, security.InvalidInputError("truncated webp chunk header")
		}
		fourCC := string(raw[pos : pos+4])
		chunkSizeU := binary.LittleEndian.Uint32(raw[pos+4 : pos+8])
		if chunkSizeU > maxConfinedImageBytes {
			return 0, 0, security.InvalidInputError("webp chunk length out of bounds")
		}
		chunkSize := int(chunkSizeU)
		padded := chunkSize + (chunkSize & 1)
		if chunkSize > len(raw)-pos-8 || padded > len(raw)-pos-8 {
			return 0, 0, security.InvalidInputError("webp chunk length out of bounds")
		}
		payload := raw[pos+8 : pos+8+chunkSize]
		if firstChunk && fourCC != "VP8 " && fourCC != "VP8L" && fourCC != "VP8X" {
			return 0, 0, security.InvalidInputError("unsupported webp chunk header")
		}
		firstChunk = false
		switch fourCC {
		case "VP8X":
			if chunkSize != 10 {
				return 0, 0, security.InvalidInputError("malformed webp VP8X chunk size")
			}
			width = 1 + (int(payload[4]) | (int(payload[5]) << 8) | (int(payload[6]) << 16))
			height = 1 + (int(payload[7]) | (int(payload[8]) << 8) | (int(payload[9]) << 16))
		case "VP8 ", "VP8L", "ANMF":
			if chunkSize == 0 {
				return 0, 0, security.InvalidInputError("empty webp image bitstream chunk")
			}
			sawBitstream = true
		case "ALPH", "ANIM", "ICCP", "EXIF", "XMP ":
			// valid auxiliary WebP chunks
		default:
			return 0, 0, security.InvalidInputError("unsupported webp chunk header")
		}
		pos += 8 + padded
	}
	if !sawBitstream {
		return 0, 0, security.InvalidInputError("webp missing image bitstream chunk")
	}
	return width, height, nil
}
