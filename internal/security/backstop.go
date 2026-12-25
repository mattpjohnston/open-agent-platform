package security

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"sort"
	"strings"
)

const minBase64RunLen = 20

// Match describes a detected secret span without storing the secret value.
type Match struct {
	Rule     string
	Encoding string
	Offset   int
	Length   int
}

type literalMatcher struct {
	name           string
	ruleID         uint8
	hints          [][]byte
	requireSubstr  []byte
	spaceSensitive bool
	scanAt         func(buf []byte, hintPos int, hint []byte) (start int, length int, ok bool)
}

const (
	ruleGithubClassic uint8 = iota
	ruleGithubFine
	ruleAPISK
	ruleStripeLive
	ruleAWSAccess
	ruleGoogleAPI
	ruleGoogleOAuth
	ruleSlackToken
	ruleJWT
	rulePEMPrivateKey
	ruleBearerToken
	ruleBasicAuth
	ruleURLUserinfo
	ruleKVSecret
)

func encodingBitOffset(encoding string) uint8 {
	switch encoding {
	case "raw":
		return 0
	case "percent":
		return 16
	case "base64":
		return 32
	default:
		return 48
	}
}

func ruleBit(ruleID uint8, encoding string) uint64 {
	return uint64(1) << (encodingBitOffset(encoding) + ruleID)
}

// SecretBackstop scans byte buffers in guaranteed linear O(n) time using pure-Go RE2
// across raw, percent-encoded, and base64-encoded representations.
type SecretBackstop struct {
	literalMatchers []literalMatcher
	githubClassicRe *regexp.Regexp
	githubFineRe    *regexp.Regexp
	apiSKRe         *regexp.Regexp
	stripeLiveRe    *regexp.Regexp
	awsAccessRe     *regexp.Regexp
	googleAPIRe     *regexp.Regexp
	googleOAuthRe   *regexp.Regexp
	slackTokenRe    *regexp.Regexp
}

// NewSecretBackstop compiles all RE2 detection rules once for repeated linear scans.
func NewSecretBackstop() *SecretBackstop {
	s := &SecretBackstop{
		githubClassicRe: regexp.MustCompile(`^gh[pousr]_[A-Za-z0-9]{20,}`),
		githubFineRe:    regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{22,}\b`),
		apiSKRe:         regexp.MustCompile(`^sk-(?:(ant-api[0-9]{2}-|proj-|svcacct-))?([A-Za-z0-9_-]{20,})`),
		stripeLiveRe:    regexp.MustCompile(`^[sr]k_live_[A-Za-z0-9]{16,}`),
		awsAccessRe:     regexp.MustCompile(`^(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		googleAPIRe:     regexp.MustCompile(`^AIza[0-9A-Za-z_-]{35}`),
		googleOAuthRe:   regexp.MustCompile(`^ya29\.[0-9A-Za-z_-]{20,}`),
		slackTokenRe:    regexp.MustCompile(`^xox[baprs]-[0-9A-Za-z-]{10,}`),
	}
	s.literalMatchers = []literalMatcher{
		{
			name:          "github_pat_classic",
			ruleID:        ruleGithubClassic,
			requireSubstr: []byte("gh"),
			hints:         [][]byte{[]byte("ghp_"), []byte("gho_"), []byte("ghu_"), []byte("ghs_"), []byte("ghr_")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+24 > len(buf) || !hasNClassBytes(buf[pos+4:], 20, ccAlphaNum) {
					return 0, 0, false
				}
				loc := s.githubClassicRe.FindIndex(buf[pos:min(len(buf), pos+256)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "github_pat_fine_grained",
			ruleID: ruleGithubFine,
			hints:  [][]byte{[]byte("github_pat_")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+33 > len(buf) || !hasNClassBytes(buf[pos+11:], 22, ccWord) {
					return 0, 0, false
				}
				loc := s.githubFineRe.FindIndex(buf[pos:min(len(buf), pos+256)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "api_sk_key",
			ruleID: ruleAPISK,
			hints:  [][]byte{[]byte("sk-")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+23 > len(buf) || !hasNClassBytes(buf[pos+3:], 20, ccURLSafeB64) {
					return 0, 0, false
				}
				win := buf[pos:min(len(buf), pos+256)]
				sub := s.apiSKRe.FindSubmatchIndex(win)
				if sub == nil {
					return 0, 0, false
				}
				hasKnownPrefix := sub[2] >= 0
				rest := win[sub[4]:sub[5]]
				if !hasKnownPrefix && !acceptGenericSKRest(rest) {
					return 0, 0, false
				}
				return pos, sub[1], true
			},
		},
		{
			name:   "stripe_live_key",
			ruleID: ruleStripeLive,
			hints:  [][]byte{[]byte("_live_")},
			scanAt: func(buf []byte, hit int, _ []byte) (int, int, bool) {
				if hit < 2 || buf[hit-1] != 'k' || (buf[hit-2] != 's' && buf[hit-2] != 'r') {
					return 0, 0, false
				}
				pos := hit - 2
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+24 > len(buf) || !hasNClassBytes(buf[pos+8:], 16, ccAlphaNum) {
					return 0, 0, false
				}
				loc := s.stripeLiveRe.FindIndex(buf[pos:min(len(buf), pos+256)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "aws_access_key",
			ruleID: ruleAWSAccess,
			hints:  [][]byte{[]byte("AKIA"), []byte("ASIA")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+20 > len(buf) || !hasNClassBytes(buf[pos+4:], 16, ccUpperNum) {
					return 0, 0, false
				}
				if pos+20 < len(buf) && isWordByte(buf[pos+20]) {
					return 0, 0, false
				}
				loc := s.awsAccessRe.FindIndex(buf[pos:min(len(buf), pos+24)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "google_api_key",
			ruleID: ruleGoogleAPI,
			hints:  [][]byte{[]byte("AIza")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+39 > len(buf) || !hasNClassBytes(buf[pos+4:], 35, ccURLSafeB64) {
					return 0, 0, false
				}
				loc := s.googleAPIRe.FindIndex(buf[pos:min(len(buf), pos+64)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "google_oauth_token",
			ruleID: ruleGoogleOAuth,
			hints:  [][]byte{[]byte("ya29.")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if pos+25 > len(buf) || !hasNClassBytes(buf[pos+5:], 20, ccURLSafeB64) {
					return 0, 0, false
				}
				loc := s.googleOAuthRe.FindIndex(buf[pos:min(len(buf), pos+512)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "slack_token",
			ruleID: ruleSlackToken,
			hints:  [][]byte{[]byte("xox")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos+15 > len(buf) || buf[pos+4] != '-' {
					return 0, 0, false
				}
				switch buf[pos+3] {
				case 'b', 'a', 'p', 'r', 's':
				default:
					return 0, 0, false
				}
				if !isTokenStartBoundary(buf, pos) {
					return 0, 0, false
				}
				if !hasNClassBytes(buf[pos+5:], 10, ccSlackBody) {
					return 0, 0, false
				}
				loc := s.slackTokenRe.FindIndex(buf[pos:min(len(buf), pos+256)])
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:   "jwt",
			ruleID: ruleJWT,
			// Anchor on ".eyJ" between JWT header and payload so backward seg1 and forward
			// seg2/seg3 scans are strictly disjoint across dots (guaranteed O(n) for arbitrary
			// JWT lengths with zero fixed-window truncation).
			hints: [][]byte{[]byte(".eyJ")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos < 13 || pos+25 > len(buf) {
					return 0, 0, false
				}
				if !hasNClassBytes(buf[pos+4:], 10, ccURLSafeB64) {
					return 0, 0, false
				}
				// Walk backward across segment 1 (disjoint from all other ".eyJ" anchors).
				seg1Floor := pos
				for seg1Floor > 0 && isURLSafeB64Byte(buf[seg1Floor-1]) {
					seg1Floor--
				}
				if pos-seg1Floor < 13 {
					return 0, 0, false
				}
				seg1Start := -1
				if buf[seg1Floor] == 'e' && buf[seg1Floor+1] == 'y' && buf[seg1Floor+2] == 'J' {
					seg1Start = seg1Floor
				} else if seg1Floor+1 < pos &&
					(buf[seg1Floor] == 'n' || buf[seg1Floor] == 'r' || buf[seg1Floor] == 't') &&
					buf[seg1Floor+1] == 'e' && buf[seg1Floor+2] == 'y' && buf[seg1Floor+3] == 'J' &&
					isTokenStartBoundary(buf, seg1Floor+1) && pos-(seg1Floor+1) >= 13 {
					seg1Start = seg1Floor + 1
				} else if seg1Floor+5 < pos &&
					buf[seg1Floor+5] == 'e' && buf[seg1Floor+6] == 'y' && buf[seg1Floor+7] == 'J' &&
					isTokenStartBoundary(buf, seg1Floor+5) && pos-(seg1Floor+5) >= 13 {
					seg1Start = seg1Floor + 5
				} else if rel := bytes.Index(buf[seg1Floor:pos], []byte("-eyJ")); rel >= 0 {
					cand := seg1Floor + rel + 1
					if pos-cand >= 13 {
						seg1Start = cand
					}
				}
				if seg1Start < 0 {
					return 0, 0, false
				}
				// Walk forward across segment 2 (disjoint across ".eyJ" anchors).
				seg2End := pos + 4
				for seg2End < len(buf) && isURLSafeB64Byte(buf[seg2End]) {
					seg2End++
				}
				if seg2End-(pos+1) < 13 || seg2End+11 > len(buf) || buf[seg2End] != '.' {
					return 0, 0, false
				}
				// Walk forward across segment 3 (disjoint across dots).
				seg3Start := seg2End + 1
				seg3End := seg3Start
				for seg3End < len(buf) && isURLSafeB64Byte(buf[seg3End]) {
					seg3End++
				}
				if seg3End-seg3Start < 10 {
					return 0, 0, false
				}
				return seg1Start, seg3End - seg1Start, true
			},
		},
		{
			name:           "pem_private_key",
			ruleID:         rulePEMPrivateKey,
			requireSubstr:  []byte("-----BEGIN "),
			hints:          [][]byte{[]byte("PRIVATE KEY-----")},
			spaceSensitive: true,
			scanAt: func(buf []byte, pos int, hint []byte) (int, int, bool) {
				searchStart := max(0, pos-48)
				beginRel := bytes.LastIndex(buf[searchStart:pos], []byte("-----BEGIN "))
				if beginRel < 0 {
					return 0, 0, false
				}
				start := searchStart + beginRel
				labelStart := start + len("-----BEGIN ")
				if labelStart < pos {
					if buf[pos-1] != ' ' || pos-1 == labelStart {
						return 0, 0, false
					}
					for i := labelStart; i < pos-1; i++ {
						if !isUpperNumSpaceByte(buf[i]) {
							return 0, 0, false
						}
					}
				}
				end := min(len(buf), pos+len(hint))
				return start, end - start, true
			},
		},
	}
	return s
}

func acceptGenericSKRest(rest []byte) bool {
	var hasUpper, hasLower bool
	var digitCount, hyphenCount int
	var segStart int
	var hasLongNumericSeg bool
	checkSeg := func(seg []byte) {
		if len(seg) < 16 {
			return
		}
		segDigits := 0
		for _, c := range seg {
			if c >= '0' && c <= '9' {
				segDigits++
			}
		}
		if segDigits >= 4 {
			hasLongNumericSeg = true
		}
	}
	for i, b := range rest {
		switch {
		case b >= 'A' && b <= 'Z':
			hasUpper = true
		case b >= 'a' && b <= 'z':
			hasLower = true
		case b >= '0' && b <= '9':
			digitCount++
		case b == '-':
			hyphenCount++
			checkSeg(rest[segStart:i])
			segStart = i + 1
		}
	}
	checkSeg(rest[segStart:])
	if hasUpper && (hasLower || digitCount > 0) {
		return true
	}
	if hyphenCount == 0 && digitCount >= 4 {
		return true
	}
	return hasLongNumericSeg
}

var placeholderMarkers = [][]byte{
	[]byte("REDACTED"),
	[]byte("PLACEHOLDER"),
	[]byte("CHANGEME"),
	[]byte("EXAMPLE"),
	[]byte("YOUR"),
	[]byte("API"),
	[]byte("KEY"),
	[]byte("TOKEN"),
	[]byte("SECRET"),
	[]byte("PASSWORD"),
	[]byte("PASSWD"),
	[]byte("VALUE"),
	[]byte("HERE"),
	[]byte("TEST"),
	[]byte("DUMMY"),
	[]byte("NONE"),
	[]byte("NULL"),
	[]byte("OPENAI"),
	[]byte("ANTHROPIC"),
	[]byte("GEMINI"),
	[]byte("SAMPLE"),
	[]byte("FAKE"),
	[]byte("MOCK"),
}

func equalFoldASCII(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ca := a[i]
		if ca >= 'a' && ca <= 'z' {
			ca -= 'a' - 'A'
		}
		cb := b[i]
		if cb >= 'a' && cb <= 'z' {
			cb -= 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func isPlaceholderMarker(seg []byte) bool {
	for _, marker := range placeholderMarkers {
		if equalFoldASCII(seg, marker) {
			return true
		}
	}
	return false
}

var oapPlaceholderBytes = []byte("oap-placeholder-token")

func isKnownPlaceholder(val []byte) bool {
	if len(val) == 0 {
		return false
	}
	if equalFoldASCII(val, oapPlaceholderBytes) {
		return true
	}
	// Any digit inside a token disqualifies it as a placeholder word marker
	// (prevents attacks like "RealSecret123Example" or "Secret_9_Example").
	segStart := 0
	parts := 0
	for i, b := range val {
		if b >= '0' && b <= '9' {
			return false
		}
		if b == '_' || b == '-' || b == '.' || b == '/' {
			if i > segStart {
				if !isPlaceholderMarker(val[segStart:i]) {
					return false
				}
				parts++
			}
			segStart = i + 1
		}
	}
	if segStart < len(val) {
		if !isPlaceholderMarker(val[segStart:]) {
			return false
		}
		parts++
	}
	return parts > 0
}

// hasTwoAlnumClasses filters constant-style identifiers (such as SOME_CONST_NAME)
// while keeping mixed-case tokens, alphanumeric secrets, and lowercase+digit hex values.
func hasTwoAlnumClasses(val []byte) bool {
	var seen byte
	for _, b := range val {
		switch {
		case b >= 'A' && b <= 'Z':
			seen |= 1
		case b >= 'a' && b <= 'z':
			seen |= 2
		case b >= '0' && b <= '9':
			seen |= 4
		}
		if seen == 3 || seen >= 5 {
			return true
		}
	}
	return false
}

// Scan inspects data in raw, percent-encoded, and base64-encoded forms in O(n) time.
func (s *SecretBackstop) Scan(data []byte) []Match {
	return s.scan(data, false)
}

func (s *SecretBackstop) scan(data []byte, firstOnly bool) []Match {
	if len(data) == 0 {
		return nil
	}

	var matches []Match
	var seen uint64
	matches = s.scanPass(matches, &seen, data, "raw", 0, false, false, firstOnly)
	if firstOnly && len(matches) > 0 {
		return matches
	}

	if bytes.IndexByte(data, '%') >= 0 {
		wins := extractPercentWindows(data)
		for _, w := range wins {
			decoded, changed := decodePercentLinear(data[w.start:w.end], 2)
			if !changed {
				continue
			}
			matches = s.scanPass(matches, &seen, decoded, "percent", w.start, false, false, firstOnly)
			if firstOnly && len(matches) > 0 {
				return matches
			}
			if bytes.IndexByte(decoded, '+') >= 0 {
				matches = s.scanFormPlusWindows(matches, &seen, decoded, w.start, "percent", firstOnly)
				if firstOnly && len(matches) > 0 {
					return matches
				}
			}
		}
	}

	if bytes.IndexByte(data, '+') >= 0 {
		matches = s.scanFormPlusWindows(matches, &seen, data, 0, "percent", firstOnly)
		if firstOnly && len(matches) > 0 {
			return matches
		}
	}

	if decoded, offsets := decodeBase64RunsLinear(data); len(decoded) > 0 {
		startLen := len(matches)
		matches = s.scanPass(matches, &seen, decoded, "base64", 0, false, false, firstOnly)
		mapDecodedOffsetsLinear(offsets, matches[startLen:])
	}

	return matches
}

type byteWindow struct {
	start int
	end   int
}

func appendMergedWindow(wins []byteWindow, start, end int) []byteWindow {
	if start >= end {
		return wins
	}
	if n := len(wins); n > 0 && start <= wins[n-1].end {
		if end > wins[n-1].end {
			wins[n-1].end = end
		}
		return wins
	}
	return append(wins, byteWindow{start: start, end: end})
}

func isValidPercentAt(data []byte, pos int) bool {
	return pos+2 < len(data) && data[pos] == '%' && hexValTable[data[pos+1]] != 0xFF && hexValTable[data[pos+2]] != 0xFF
}

func isHorizSpace(b byte) bool {
	return b == ' ' || b == '\t'
}

func skipPercentSepAndQuote(data []byte, r, maxRight int) (int, bool) {
	for r < maxRight && isHorizSpace(data[r]) {
		r++
	}
	if r < maxRight && data[r] == '%' && isValidPercentAt(data, r) {
		return r, true
	}
	if r < maxRight && (data[r] == '"' || data[r] == '\'') {
		r++
		for r < maxRight && isHorizSpace(data[r]) {
			r++
		}
	} else if r+1 < maxRight && data[r] == '\\' && data[r+1] == '"' {
		r += 2
		for r < maxRight && isHorizSpace(data[r]) {
			r++
		}
	}
	if r < maxRight && data[r] == '%' && isValidPercentAt(data, r) {
		return r, true
	}
	if r < maxRight && (data[r] == ':' || data[r] == '=') {
		r++
		for r < maxRight && isHorizSpace(data[r]) {
			r++
		}
	}
	if r < maxRight && data[r] == '%' && isValidPercentAt(data, r) {
		return r, true
	}
	if r+1 < maxRight && data[r] == '\\' && data[r+1] == '"' {
		r += 2
	} else if r < maxRight && (data[r] == '"' || data[r] == '\'') {
		r++
	}
	if r < maxRight && data[r] == '%' && isValidPercentAt(data, r) {
		return r, true
	}
	return r, false
}

// extractPercentWindows computes delimiter-aware O(n) windows around valid %XX
// escapes so sparse escapes (for example, periodic %20 separators) do not merge
// unrelated megabyte regions while still capturing full 4 KiB tokens, spaced
// Bearer/Basic/KV values, quoted JSON pairs, and multi-space PEM headers.
func extractPercentWindows(data []byte) []byteWindow {
	const (
		maxExpand  = 4096
		minLeft    = 96
		minRight   = 64
		maxKeyWalk = 96
	)
	var wins []byteWindow
	n := len(data)
	for i := 0; i < n; {
		rel := bytes.IndexByte(data[i:], '%')
		if rel < 0 {
			break
		}
		pos := i + rel
		if !isValidPercentAt(data, pos) {
			i = pos + 1
			continue
		}

		prevEnd := 0
		if len(wins) > 0 {
			prevEnd = wins[len(wins)-1].end
		}

		// Left expansion stops at prevEnd so every byte is visited at most once
		// across all left walks.
		floorLeft := max(prevEnd, max(0, pos-maxExpand))
		l := pos
		for l > floorLeft && !isURLHostDelim(data[l-1]) {
			l--
		}
		if l > floorLeft && (isHorizSpace(data[l-1]) || data[l-1] == '"' || data[l-1] == '\'') {
			for l > floorLeft && isHorizSpace(data[l-1]) {
				l--
			}
			// Cross optional KV quote/separator + spaces before the key.
			if l > floorLeft && (data[l-1] == '"' || data[l-1] == '\'') {
				q := data[l-1]
				l--
				if q == '"' && l > floorLeft && data[l-1] == '\\' {
					l--
				}
				for l > floorLeft && isHorizSpace(data[l-1]) {
					l--
				}
			}
			if l > floorLeft && (data[l-1] == ':' || data[l-1] == '=') {
				l--
				for l > floorLeft && isHorizSpace(data[l-1]) {
					l--
				}
				if l > floorLeft && (data[l-1] == '"' || data[l-1] == '\'') {
					q := data[l-1]
					l--
					if q == '"' && l > floorLeft && data[l-1] == '\\' {
						l--
					}
				}
			}
			keyFloor := max(floorLeft, max(0, l-maxKeyWalk))
			for l > keyFloor && !isURLHostDelim(data[l-1]) {
				l--
			}
		}
		wStart := min(l, max(0, pos-minLeft))

		// Right expansion stops at the next valid %XX (which merges cleanly with
		// this window), so every byte is visited at most once across all right walks.
		maxRight := min(n, pos+3+maxExpand)
		r := pos + 3
		if r < maxRight && data[r] == '%' && isValidPercentAt(data, r) {
			wins = appendMergedWindow(wins, wStart, max(r, min(n, pos+3+minRight)))
			i = pos + 3
			continue
		}
		r, hitNextPct := skipPercentSepAndQuote(data, r, maxRight)
		if !hitNextPct {
			for r < maxRight && !isURLHostDelim(data[r]) {
				if data[r] == '%' && isValidPercentAt(data, r) {
					hitNextPct = true
					break
				}
				r++
			}
		}
		// If the escape sat inside a short prefix (e.g. Be%61rer or "api_%6bey"),
		// allow crossing one horizontal-whitespace/quote/separator boundary into its value.
		if !hitNextPct && r < maxRight && r-(pos+3) <= maxKeyWalk &&
			(isHorizSpace(data[r]) || data[r] == '"' || data[r] == '\'' || data[r] == '\\') {
			r, hitNextPct = skipPercentSepAndQuote(data, r, maxRight)
			if !hitNextPct {
				for r < maxRight && !isURLHostDelim(data[r]) {
					if data[r] == '%' && isValidPercentAt(data, r) {
						break
					}
					r++
				}
			}
		}
		wEnd := max(r, min(n, pos+3+minRight))

		wins = appendMergedWindow(wins, wStart, wEnd)
		i = pos + 3
	}
	return wins
}

func replacePlusWithSpace(src []byte) []byte {
	out := make([]byte, len(src))
	for i, b := range src {
		if b == '+' {
			out[i] = ' '
		} else {
			out[i] = b
		}
	}
	return out
}

func (s *SecretBackstop) scanFormPlusWindows(dst []Match, seen *uint64, buf []byte, baseOffset int, encoding string, firstOnly bool) []Match {
	wins := extractFormPlusWindows(buf)
	if bytes.Contains(buf, []byte("-----BEGIN")) && bytes.Contains(buf, []byte("KEY-----")) {
		wins = append(wins, extractFormPEMWindows(buf)...)
	}
	if len(wins) == 0 {
		return dst
	}
	for _, w := range wins {
		span := buf[w.start:w.end]
		if bytes.IndexByte(span, '+') < 0 {
			continue
		}
		replaced := replacePlusWithSpace(span)
		dst = s.scanPass(dst, seen, replaced, encoding, baseOffset+w.start, true, true, firstOnly)
		if firstOnly && len(dst) > 0 {
			return dst
		}
	}
	return dst
}

func extractFormPEMWindows(buf []byte) []byteWindow {
	var wins []byteWindow
	n := len(buf)
	for i := 0; i < n; {
		rel := bytes.Index(buf[i:], []byte("KEY-----"))
		if rel < 0 {
			break
		}
		k := i + rel
		lookStart := max(0, k-56)
		span := buf[lookStart:k]
		if bytes.Contains(span, []byte("-----BEGIN")) && bytes.IndexByte(span, '+') >= 0 {
			wins = appendMergedWindow(wins, lookStart, min(n, k+8))
		}
		i = k + len("KEY-----")
	}
	return wins
}

func kvKeyEndsBeforeSeparator(buf []byte, sep int) bool {
	k := sep
	for k > 0 && (buf[k-1] == ' ' || buf[k-1] == '\t' || buf[k-1] == '+') {
		k--
	}
	if k > 0 && (buf[k-1] == '"' || buf[k-1] == '\'') {
		q := buf[k-1]
		k--
		if q == '"' && k > 0 && buf[k-1] == '\\' {
			k--
		}
	}
	return hasKVKeySuffix(buf[:k])
}

func extractFormPlusWindows(buf []byte) []byteWindow {
	hasKV := bytes.IndexByte(buf, ':') >= 0 || bytes.IndexByte(buf, '=') >= 0
	hasAuth := bytes.IndexByte(buf, 'b') >= 0 || bytes.IndexByte(buf, 'B') >= 0
	if !hasKV && !hasAuth {
		return nil
	}
	var wins []byteWindow
	n := len(buf)
	for i := 0; i < n; {
		rel := bytes.IndexByte(buf[i:], '+')
		if rel < 0 {
			break
		}
		p := i + rel
		if p > 0 {
			prev := buf[p-1]
			switch {
			case hasAuth && (prev|0x20) == 'r' && p >= 6 && equalFoldASCII(buf[p-6:p], []byte("bearer")) && isTokenStartBoundary(buf, p-6):
				// Case 1: "Bearer+" (handles query strings with '+' instead of ' ').
				wins = appendMergedWindow(wins, max(0, p-6), min(n, p+4104))
				i = p + 1
				continue
			case hasAuth && (prev|0x20) == 'c' && p >= 5 && equalFoldASCII(buf[p-5:p], []byte("basic")) && isTokenStartBoundary(buf, p-5):
				// Case 1b: "Basic+".
				wins = appendMergedWindow(wins, max(0, p-5), min(n, p+1032))
				i = p + 1
				continue
			case hasKV && (prev == ':' || prev == '='):
				// Case 2: KV separator followed by '+' (e.g. "secret%3A+<secret>" or JSON/escaped spaced KV).
				if kvKeyEndsBeforeSeparator(buf, p-1) {
					wins = appendMergedWindow(wins, max(0, p-96), min(n, p+544))
				}
				i = p + 1
				continue
			}
		}
		if !hasKV {
			i = p + 1
			continue
		}
		// Case 3: '+' immediately before KV separator (e.g. "api_key = <secret>" form-encoded).
		sep := p
		for sep < n && buf[sep] == '+' {
			sep++
		}
		if sep < n && (buf[sep] == ':' || buf[sep] == '=') && kvKeyEndsBeforeSeparator(buf, p) {
			wins = appendMergedWindow(wins, max(0, p-96), min(n, sep+544))
		}
		i = sep
	}
	return wins
}

// HasSecret reports whether data contains any secret match.
func (s *SecretBackstop) HasSecret(data []byte) bool {
	return len(s.scan(data, true)) > 0
}

// Check returns a value-free BoundaryError if data contains a secret.
func (s *SecretBackstop) Check(data []byte) error {
	matches := s.scan(data, true)
	if len(matches) == 0 {
		return nil
	}
	return SecretBlockedError(matches[0].Rule, matches[0].Encoding)
}

// Redact replaces detected secret patterns in raw with "[REDACTED]" and verifies
// fail-closed via Check that no raw, percent-encoded, or base64-encoded secret survives.
func (s *SecretBackstop) Redact(raw string) (string, bool, error) {
	if raw == "" || !s.HasSecret([]byte(raw)) {
		return raw, false, nil
	}

	out := redactRawMatches(raw, s.Scan([]byte(raw)))
	if s.HasSecret([]byte(out)) {
		lines := strings.Split(out, "\n")
		for i, line := range lines {
			if s.HasSecret([]byte(line)) {
				lines[i] = "[REDACTED]"
			}
		}
		out = strings.Join(lines, "\n")
	}
	if err := s.Check([]byte(out)); err != nil {
		return "", true, err
	}
	return out, true, nil
}

func redactRawMatches(raw string, matches []Match) string {
	type span struct{ start, end int }
	var spans []span
	for _, m := range matches {
		if m.Encoding != "raw" || m.Length <= 0 || m.Offset < 0 || m.Offset >= len(raw) {
			continue
		}
		end := min(len(raw), m.Offset+m.Length)
		if m.Rule == "pem_private_key" {
			// Redact the entire PEM private key block through its END footer (or EOF if truncated)
			// so the Base64 key body never leaks after stripping the BEGIN header.
			if footerIdx := strings.Index(raw[end:], "PRIVATE KEY-----"); footerIdx >= 0 {
				end = min(len(raw), end+footerIdx+len("PRIVATE KEY-----"))
			} else {
				end = len(raw)
			}
		}
		if end > m.Offset {
			spans = append(spans, span{start: m.Offset, end: end})
		}
	}
	if len(spans) == 0 {
		return raw
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	merged := spans[:0]
	for _, sp := range spans {
		if len(merged) == 0 || sp.start > merged[len(merged)-1].end {
			merged = append(merged, sp)
		} else if sp.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = sp.end
		}
	}
	var b strings.Builder
	b.Grow(len(raw))
	cursor := 0
	for _, sp := range merged {
		b.WriteString(raw[cursor:sp.start])
		b.WriteString("[REDACTED]")
		cursor = sp.end
	}
	b.WriteString(raw[cursor:])
	return b.String()
}

func (s *SecretBackstop) scanPass(dst []Match, seen *uint64, buf []byte, encoding string, offsetShift int, spaceSensitiveOnly, uniqueByRule, firstOnly bool) []Match {
	for _, rule := range s.literalMatchers {
		if spaceSensitiveOnly && !rule.spaceSensitive {
			continue
		}
		bit := ruleBit(rule.ruleID, encoding)
		if uniqueByRule && (*seen&bit) != 0 {
			continue
		}
		if len(rule.requireSubstr) > 0 && !bytes.Contains(buf, rule.requireSubstr) {
			continue
		}
		for _, hint := range rule.hints {
			pos := 0
			for pos < len(buf) {
				rel := bytes.Index(buf[pos:], hint)
				if rel < 0 {
					break
				}
				hit := pos + rel
				start, length, ok := rule.scanAt(buf, hit, hint)
				if ok {
					*seen |= bit
					dst = append(dst, Match{
						Rule:     rule.name,
						Encoding: encoding,
						Offset:   start + offsetShift,
						Length:   length,
					})
					if firstOnly || uniqueByRule {
						if firstOnly {
							return dst
						}
						break
					}
					pos = start + length
					continue
				}
				pos = hit + len(hint)
			}
			if uniqueByRule && (*seen&bit) != 0 {
				break
			}
		}
	}
	dst = s.scanAuthHeaderLinear(dst, seen, buf, encoding, offsetShift, uniqueByRule, firstOnly)
	if firstOnly && len(dst) > 0 {
		return dst
	}
	if !spaceSensitiveOnly {
		dst = s.scanURLUserinfoLinear(dst, seen, buf, encoding, offsetShift, uniqueByRule, firstOnly)
		if firstOnly && len(dst) > 0 {
			return dst
		}
	}
	dst = s.scanKVLinear(dst, seen, buf, encoding, offsetShift, uniqueByRule, firstOnly)
	return dst
}

func (s *SecretBackstop) scanAuthHeaderLinear(dst []Match, seen *uint64, buf []byte, encoding string, offsetShift int, uniqueByRule, firstOnly bool) []Match {
	bearerBit := ruleBit(ruleBearerToken, encoding)
	basicBit := ruleBit(ruleBasicAuth, encoding)
	if uniqueByRule && (*seen&(bearerBit|basicBit)) == (bearerBit|basicBit) {
		return dst
	}
	n := len(buf)
	limit := n - 17
	nextLower := -1
	nextUpper := -1
	for i := 0; i < limit; {
		pos := findNextEitherByte(buf, i, limit, 'b', 'B', &nextLower, &nextUpper)
		if pos < 0 {
			break
		}
		i = pos
		if !isTokenStartBoundary(buf, i) {
			i++
			continue
		}
		// Match "bearer" (len 6) or "basic" (len 5) in ASCII without case-fold tables or regex.
		if i+26 < n &&
			(buf[i+1]|0x20) == 'e' && (buf[i+2]|0x20) == 'a' &&
			(buf[i+3]|0x20) == 'r' && (buf[i+4]|0x20) == 'e' && (buf[i+5]|0x20) == 'r' {
			if uniqueByRule && (*seen&bearerBit) != 0 {
				i += 6
				continue
			}
			j := i + 6
			if buf[j] != ' ' && buf[j] != '\t' {
				i += 6
				continue
			}
			for j < n && (buf[j] == ' ' || buf[j] == '\t') {
				j++
			}
			tokEnd := j
			tokLimit := min(n, i+6+4096)
			for tokEnd < tokLimit && isTokenByte(buf[tokEnd]) {
				tokEnd++
			}
			if tokEnd-j < 20 {
				i = j
				continue
			}
			tok := buf[j:tokEnd]
			if isKnownPlaceholder(tok) {
				i = tokEnd
				continue
			}
			*seen |= bearerBit
			dst = append(dst, Match{
				Rule:     "bearer_token",
				Encoding: encoding,
				Offset:   i + offsetShift,
				Length:   tokEnd - i,
			})
			if firstOnly || (uniqueByRule && (*seen&basicBit) != 0) {
				return dst
			}
			i = tokEnd
			continue
		}

		if (buf[i+1]|0x20) == 'a' && (buf[i+2]|0x20) == 's' &&
			(buf[i+3]|0x20) == 'i' && (buf[i+4]|0x20) == 'c' {
			if uniqueByRule && (*seen&basicBit) != 0 {
				i += 5
				continue
			}
			j := i + 5
			if buf[j] != ' ' && buf[j] != '\t' {
				i += 5
				continue
			}
			for j < n && (buf[j] == ' ' || buf[j] == '\t') {
				j++
			}
			tokEnd := j
			tokLimit := min(n, i+5+1024)
			for tokEnd < tokLimit && isBasicB64Byte(buf[tokEnd]) {
				tokEnd++
			}
			if tokEnd-j < 12 {
				i = j
				continue
			}
			tok := buf[j:tokEnd]
			if isValidBasicCredential(tok) {
				*seen |= basicBit
				dst = append(dst, Match{
					Rule:     "basic_auth",
					Encoding: encoding,
					Offset:   i + offsetShift,
					Length:   tokEnd - i,
				})
				if firstOnly || (uniqueByRule && (*seen&bearerBit) != 0) {
					return dst
				}
				i = tokEnd
				continue
			}
			i = j
			continue
		}
		i++
	}
	return dst
}

func isValidBasicCredential(b64 []byte) bool {
	if len(b64) == 0 || len(b64)%4 == 1 {
		return false
	}
	hasPad := b64[len(b64)-1] == '='
	var enc *base64.Encoding
	switch {
	case hasPad || len(b64)%4 == 0:
		enc = base64.StdEncoding
	default:
		enc = base64.RawStdEncoding
	}
	decLen := enc.DecodedLen(len(b64))
	if decLen < 5 {
		return false
	}
	var scratch [768]byte
	var dst []byte
	if decLen <= len(scratch) {
		dst = scratch[:decLen]
	} else {
		dst = make([]byte, decLen)
	}
	n, err := enc.Decode(dst, b64)
	if err != nil || n < 5 {
		return false
	}
	decoded := dst[:n]
	for _, b := range decoded {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	user, pass, hasColon := bytes.Cut(decoded, []byte(":"))
	if !hasColon || len(user) == 0 || len(pass) < 4 {
		return false
	}
	return !isKnownPlaceholder(pass)
}

func findNextEitherByte(buf []byte, start, end int, a, b byte, nextA, nextB *int) int {
	if *nextA < start {
		if idx := bytes.IndexByte(buf[start:end], a); idx >= 0 {
			*nextA = start + idx
		} else {
			*nextA = end
		}
	}
	if *nextB < start {
		if idx := bytes.IndexByte(buf[start:end], b); idx >= 0 {
			*nextB = start + idx
		} else {
			*nextB = end
		}
	}
	pos := min(*nextA, *nextB)
	if pos >= end {
		return -1
	}
	return pos
}

func (s *SecretBackstop) scanURLUserinfoLinear(dst []Match, seen *uint64, buf []byte, encoding string, offsetShift int, uniqueByRule, firstOnly bool) []Match {
	bit := ruleBit(ruleURLUserinfo, encoding)
	if uniqueByRule && (*seen&bit) != 0 {
		return dst
	}
	if !bytes.Contains(buf, []byte("://")) || bytes.IndexByte(buf, '@') < 0 {
		return dst
	}
	offset := 0
	for offset < len(buf) {
		rel := bytes.Index(buf[offset:], []byte("://"))
		if rel < 0 {
			break
		}
		sep := offset + rel
		start := sep
		for start > 0 && sep-start < 16 {
			if !isSchemeByte(buf[start-1]) {
				break
			}
			start--
		}
		if sep-start >= 2 && isAlphaByte(buf[start]) && isTokenStartBoundary(buf, start) {
			matchEnd, pass, atPos, ok := parseURLUserinfoAt(buf, sep)
			if ok {
				if isKnownPlaceholder(pass) {
					offset = atPos + 1
					continue
				}
				*seen |= bit
				dst = append(dst, Match{
					Rule:     "url_userinfo",
					Encoding: encoding,
					Offset:   start + offsetShift,
					Length:   matchEnd - start,
				})
				if firstOnly || uniqueByRule {
					return dst
				}
				offset = matchEnd
				continue
			}
		}
		offset = sep + 3
	}
	return dst
}

func (s *SecretBackstop) scanKVLinear(dst []Match, seen *uint64, buf []byte, encoding string, offsetShift int, uniqueByRule, firstOnly bool) []Match {
	bit := ruleBit(ruleKVSecret, encoding)
	if uniqueByRule && (*seen&bit) != 0 {
		return dst
	}
	n := len(buf)
	nextColon := -1
	nextEq := -1
	for i := 0; i < n; {
		pos := findNextEitherByte(buf, i, n, ':', '=', &nextColon, &nextEq)
		if pos < 0 {
			break
		}
		i = pos
		keyEnd := i
		for keyEnd > 0 && (buf[keyEnd-1] == ' ' || buf[keyEnd-1] == '\t') {
			keyEnd--
		}
		if keyEnd == 0 {
			i++
			continue
		}
		var quote byte
		escapedQuote := false
		if buf[keyEnd-1] == '"' || buf[keyEnd-1] == '\'' {
			quote = buf[keyEnd-1]
			keyEnd--
			if quote == '"' && keyEnd > 0 && buf[keyEnd-1] == '\\' {
				escapedQuote = true
				keyEnd--
			}
		}
		if !hasKVKeySuffix(buf[:keyEnd]) {
			i++
			continue
		}

		// Validate the key (<=64 bytes backwards) before scanning the value so
		// rejected *key prefixes (monkey=, key:, cache_key=) advance to pos+1
		// instead of jumping over '='-joined secrets inside the rejected span.
		keyStart := keyEnd
		for keyStart > 0 && keyEnd-keyStart < 64 && isKVKeyByte(buf[keyStart-1]) {
			keyStart--
		}
		switch {
		case escapedQuote:
			if keyStart < 2 || buf[keyStart-2] != '\\' || buf[keyStart-1] != '"' {
				i = pos + 1
				continue
			}
		case quote != 0:
			if keyStart == 0 || buf[keyStart-1] != quote {
				i = pos + 1
				continue
			}
		case !isTokenStartBoundary(buf, keyStart):
			i = pos + 1
			continue
		}

		if !isSecretKVKeyASCII(buf[keyStart:keyEnd]) {
			i = pos + 1
			continue
		}

		v := pos + 1
		for v < n && (buf[v] == ' ' || buf[v] == '\t') {
			v++
		}
		if v+1 < n && buf[v] == '\\' && buf[v+1] == '"' {
			v += 2
		} else if v < n && (buf[v] == '"' || buf[v] == '\'') {
			v++
		}
		valSlice, valEnd, ok := scanKVTokenCandidate(buf, v, n)
		if !ok || isKnownPlaceholder(valSlice) || !hasTwoAlnumClasses(valSlice) {
			// Always step to pos+1 on rejected values so '=' inside quoted or spaced
			// nested KV secrets (e.g. token: api_key="<secret>") is never skipped.
			i = pos + 1
			continue
		}

		matchEnd := valEnd
		if matchEnd+1 < n && buf[matchEnd] == '\\' && buf[matchEnd+1] == '"' {
			matchEnd += 2
		} else if matchEnd < n && (buf[matchEnd] == '"' || buf[matchEnd] == '\'') {
			matchEnd++
		}
		*seen |= bit
		dst = append(dst, Match{
			Rule:     "kv_secret",
			Encoding: encoding,
			Offset:   keyStart + offsetShift,
			Length:   matchEnd - keyStart,
		})
		if firstOnly || uniqueByRule {
			return dst
		}
		i = matchEnd
	}
	return dst
}

// hasKVKeySuffix verifies key ends with one of key/secret/token/password/passwd
// in ASCII without regex or backwards loops.
func hasKVKeySuffix(b []byte) bool {
	n := len(b)
	if n < 3 {
		return false
	}
	switch b[n-1] | 0x20 {
	case 'y':
		return (b[n-3]|0x20) == 'k' && (b[n-2]|0x20) == 'e'
	case 't':
		return n >= 6 &&
			(b[n-6]|0x20) == 's' && (b[n-5]|0x20) == 'e' && (b[n-4]|0x20) == 'c' &&
			(b[n-3]|0x20) == 'r' && (b[n-2]|0x20) == 'e'
	case 'n':
		return n >= 5 &&
			(b[n-5]|0x20) == 't' && (b[n-4]|0x20) == 'o' &&
			(b[n-3]|0x20) == 'k' && (b[n-2]|0x20) == 'e'
	case 'd':
		if n >= 8 &&
			(b[n-8]|0x20) == 'p' && (b[n-7]|0x20) == 'a' && (b[n-6]|0x20) == 's' &&
			(b[n-5]|0x20) == 's' && (b[n-4]|0x20) == 'w' && (b[n-3]|0x20) == 'o' && (b[n-2]|0x20) == 'r' {
			return true
		}
		return n >= 6 &&
			(b[n-6]|0x20) == 'p' && (b[n-5]|0x20) == 'a' && (b[n-4]|0x20) == 's' &&
			(b[n-3]|0x20) == 's' && (b[n-2]|0x20) == 'w'
	default:
		return false
	}
}

var nonSecretTokenSuffixes = [][]byte{
	[]byte("page_token"),
	[]byte("page-token"),
	[]byte("pagetoken"),
	[]byte("next_token"),
	[]byte("next-token"),
	[]byte("nexttoken"),
	[]byte("prev_token"),
	[]byte("prev-token"),
	[]byte("prevtoken"),
	[]byte("previous_token"),
	[]byte("previous-token"),
	[]byte("previoustoken"),
	[]byte("continuation_token"),
	[]byte("continuation-token"),
	[]byte("continuationtoken"),
	[]byte("pagination_token"),
	[]byte("pagination-token"),
	[]byte("paginationtoken"),
	[]byte("cancellation_token"),
	[]byte("cancellation-token"),
	[]byte("cancellationtoken"),
	[]byte("cancel_token"),
	[]byte("cancel-token"),
	[]byte("canceltoken"),
	[]byte("resume_token"),
	[]byte("resume-token"),
	[]byte("resumetoken"),
	[]byte("sync_token"),
	[]byte("sync-token"),
	[]byte("synctoken"),
	[]byte("cursor_token"),
	[]byte("cursor-token"),
	[]byte("cursortoken"),
}

func isSecretKVKeyASCII(key []byte) bool {
	n := len(key)
	if n < 5 {
		return false
	}
	switch key[n-1] | 0x20 {
	case 't', 'd':
		return true
	case 'n':
		for _, suffix := range nonSecretTokenSuffixes {
			if len(key) >= len(suffix) && equalFoldASCII(key[len(key)-len(suffix):], suffix) {
				if len(key) == len(suffix) {
					return false
				}
				idx := len(key) - len(suffix)
				prev := key[idx-1]
				first := key[idx]
				if prev == '_' || prev == '-' || (first >= 'A' && first <= 'Z') {
					return false
				}
			}
		}
		return true
	case 'y':
		base := key[:n-3] // strip "key"
		if len(base) > 0 && (base[len(base)-1] == '_' || base[len(base)-1] == '-') {
			base = base[:len(base)-1]
		}
		return hasASCIISuffix(base, "api") ||
			hasASCIISuffix(base, "access") ||
			hasASCIISuffix(base, "secret") ||
			hasASCIISuffix(base, "private") ||
			hasASCIISuffix(base, "signing")
	default:
		return false
	}
}

func hasASCIISuffix(b []byte, suffix string) bool {
	if len(b) < len(suffix) {
		return false
	}
	start := len(b) - len(suffix)
	for i := 0; i < len(suffix); i++ {
		c := b[start+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	return true
}

func scanKVTokenCandidate(buf []byte, start, n int) ([]byte, int, bool) {
	end := min(n, start+512)
	i := start
	for i < end && isTokenByteNoEq(buf[i]) {
		i++
	}
	// Accept trailing Base64 '=' or '==' padding only once the candidate has
	// token length >=16, without swallowing '=' separators for subsequent KV pairs.
	padEnd := i
	for padEnd < end && buf[padEnd] == '=' && padEnd-i < 2 {
		padEnd++
	}
	if padEnd > i && padEnd-start >= 16 && (padEnd == n || (!isTokenByteNoEq(buf[padEnd]) && buf[padEnd] != '=')) {
		i = padEnd
	}
	if i-start < 16 {
		return nil, i, false
	}
	return buf[start:i], i, true
}

const (
	ccUpper uint16 = 1 << iota
	ccLower
	ccDigit
	ccUnderscore
	ccHyphen
	ccDot
	ccPlus
	ccSlash
	ccEq
	ccTilde
	ccSpace
	ccURLSpaceExtra
	ccURLQuoteAngle
	ccURLPassExtra

	ccAlpha         = ccUpper | ccLower
	ccAlphaNum      = ccUpper | ccLower | ccDigit
	ccUpperNum      = ccUpper | ccDigit
	ccUpperNumSpace = ccUpper | ccDigit | ccSpace
	ccWord          = ccAlphaNum | ccUnderscore
	ccURLSafeB64    = ccAlphaNum | ccUnderscore | ccHyphen
	ccSlackBody     = ccAlphaNum | ccHyphen
	ccBasicB64      = ccAlphaNum | ccPlus | ccSlash | ccEq | ccHyphen
	ccTokenNoEq     = ccAlphaNum | ccDot | ccUnderscore | ccTilde | ccPlus | ccSlash | ccHyphen
	ccToken         = ccTokenNoEq | ccEq
	ccScheme        = ccAlphaNum | ccPlus | ccDot | ccHyphen
	ccKVKey         = ccWord | ccHyphen
	ccURLSpace      = ccSpace | ccURLSpaceExtra
	ccURLHostDelim  = ccURLSpace | ccURLQuoteAngle
)

var (
	charClass   [256]uint16
	hexValTable [256]uint8
)

func hasNClassBytes(b []byte, minLen int, mask uint16) bool {
	if len(b) < minLen {
		return false
	}
	for i := 0; i < minLen; i++ {
		if charClass[b[i]]&mask == 0 {
			return false
		}
	}
	return true
}

func isUpperNumSpaceByte(b byte) bool { return charClass[b]&ccUpperNumSpace != 0 }
func isURLSafeB64Byte(b byte) bool    { return charClass[b]&ccURLSafeB64 != 0 }
func isBasicB64Byte(b byte) bool      { return charClass[b]&ccBasicB64 != 0 }
func isTokenByteNoEq(b byte) bool     { return charClass[b]&ccTokenNoEq != 0 }
func isTokenByte(b byte) bool         { return charClass[b]&ccToken != 0 }
func isWordByte(b byte) bool          { return charClass[b]&ccWord != 0 }

func hasOddLeadingBackslashes(buf []byte, backslashPos int) bool {
	count := 0
	for i := backslashPos; i >= 0 && buf[i] == '\\'; i-- {
		count++
	}
	return count&1 == 1
}

// isTokenStartBoundary treats start-of-buffer, non-word bytes, and literal \n, \r, \t,
// or \uXXXX escape sequences (odd preceding backslash count) as token boundaries so
// escaped secrets inside non-pure-JSON logs, JSONL, curl args, or fenced blocks match.
func isTokenStartBoundary(buf []byte, pos int) bool {
	if pos <= 0 || !isWordByte(buf[pos-1]) {
		return true
	}
	prev := buf[pos-1]
	if pos >= 2 && (prev == 'n' || prev == 'r' || prev == 't') && buf[pos-2] == '\\' {
		if hasOddLeadingBackslashes(buf, pos-2) {
			return true
		}
	}
	if pos >= 6 && buf[pos-6] == '\\' && buf[pos-5] == 'u' &&
		hexValTable[buf[pos-4]] != 0xFF &&
		hexValTable[buf[pos-3]] != 0xFF &&
		hexValTable[buf[pos-2]] != 0xFF &&
		hexValTable[buf[pos-1]] != 0xFF {
		return hasOddLeadingBackslashes(buf, pos-6)
	}
	return false
}
func isSchemeByte(b byte) bool   { return charClass[b]&ccScheme != 0 }
func isKVKeyByte(b byte) bool    { return charClass[b]&ccKVKey != 0 }
func isAlphaByte(b byte) bool    { return charClass[b]&ccAlpha != 0 }
func isURLHostDelim(b byte) bool { return charClass[b]&ccURLHostDelim != 0 }

func isURLUserDisallowed(b byte) bool {
	return charClass[b]&(ccURLHostDelim|ccSlash) != 0 || b == ':' || b == '@'
}

func isURLPassDisallowed(b byte) bool {
	return charClass[b]&(ccURLHostDelim|ccSlash|ccURLPassExtra) != 0 || b == '@'
}

func parseURLUserinfoAt(buf []byte, sep int) (matchEnd int, pass []byte, atPos int, ok bool) {
	limit := min(len(buf), sep+3+512)
	uStart := sep + 3
	i := uStart
	uLimit := min(limit, uStart+64)
	for i < uLimit && !isURLUserDisallowed(buf[i]) {
		i++
	}
	if i == uStart || i >= limit || buf[i] != ':' {
		return 0, nil, 0, false
	}

	pStart := i + 1
	pLimit := min(limit, pStart+128)
	j := pStart
	for j < pLimit && !isURLPassDisallowed(buf[j]) {
		j++
	}
	if j-pStart < 6 || j >= limit || buf[j] != '@' {
		return 0, nil, 0, false
	}

	hStart := j + 1
	h := hStart
	for h < limit && !isURLHostDelim(buf[h]) {
		h++
	}
	if h == hStart {
		return 0, nil, 0, false
	}
	return h, buf[pStart:j], j, true
}

func decodePercentLinear(src []byte, maxPasses int) ([]byte, bool) {
	cur := src
	anyChanged := false
	for pass := 0; pass < maxPasses; pass++ {
		first := bytes.IndexByte(cur, '%')
		if first < 0 {
			break
		}
		out := make([]byte, 0, len(cur))
		changed := false
		i := 0
		for i < len(cur) {
			rel := bytes.IndexByte(cur[i:], '%')
			if rel < 0 {
				out = append(out, cur[i:]...)
				break
			}
			if rel > 0 {
				out = append(out, cur[i:i+rel]...)
				i += rel
			}
			for i < len(cur) && cur[i] == '%' {
				if i+2 < len(cur) {
					hi, ok1 := hexNibble(cur[i+1])
					lo, ok2 := hexNibble(cur[i+2])
					if ok1 && ok2 {
						out = append(out, (hi<<4)|lo)
						i += 3
						changed = true
						continue
					}
				}
				out = append(out, cur[i])
				i++
			}
		}
		if !changed {
			break
		}
		anyChanged = true
		cur = out
	}
	return cur, anyChanged
}

func hexNibble(b byte) (byte, bool) {
	v := hexValTable[b]
	return v, v != 0xFF
}

type decodedSpan struct {
	decodedStart int
	decodedEnd   int
	sourceOffset int
}

func hasURLSafeB64Sep(b []byte) bool {
	return bytes.IndexByte(b, '-') >= 0 || bytes.IndexByte(b, '_') >= 0
}

// decodeBase64RunsLinear scans standard and URL-safe base64 runs in two O(n) passes
// so hyphenated prefixes (for example, "id-Z2hw...") do not misalign standard runs.
func decodeBase64RunsLinear(src []byte) ([]byte, []decodedSpan) {
	var out []byte
	var spans []decodedSpan

	appendRun := func(run []byte, srcOffset int, urlSafe bool) {
		if len(run) < minBase64RunLen {
			return
		}
		// Trim unseparated 1-byte prefixes (len%4 == 1) and 2/3-byte prefixes before
		// padded base64 (run ends with '=' while len%4 != 0).
		if rem := len(run) % 4; rem == 1 || (rem != 0 && run[len(run)-1] == '=') {
			if len(run)-rem < minBase64RunLen {
				return
			}
			run = run[rem:]
			srcOffset += rem
		}
		start := len(out)
		var ok bool
		out, ok = appendDecodedBase64Run(out, run, urlSafe)
		if !ok || len(out) == start {
			return
		}
		spans = append(spans, decodedSpan{
			decodedStart: start,
			decodedEnd:   len(out),
			sourceOffset: srcOffset,
		})
		out = append(out, '\n')
	}

	collectRuns(src, false, func(run []byte, offset int) {
		appendRun(run, offset, false)
	})

	if hasURLSafeB64Sep(src) {
		collectRuns(src, true, func(run []byte, offset int) {
			if !hasURLSafeB64Sep(run) {
				return
			}
			appendRun(run, offset, true)
		})
	}

	return out, spans
}

var (
	stdB64Table [256]bool
	urlB64Table [256]bool
)

func init() {
	for i := range hexValTable {
		hexValTable[i] = 0xFF
	}
	for c := byte('A'); c <= 'Z'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
		charClass[c] |= ccUpper
	}
	for c := byte('a'); c <= 'z'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
		charClass[c] |= ccLower
	}
	for c := byte('0'); c <= '9'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
		charClass[c] |= ccDigit
		hexValTable[c] = c - '0'
	}
	for c := byte('a'); c <= 'f'; c++ {
		hexValTable[c] = c - 'a' + 10
	}
	for c := byte('A'); c <= 'F'; c++ {
		hexValTable[c] = c - 'A' + 10
	}
	stdB64Table['+'] = true
	stdB64Table['/'] = true
	urlB64Table['-'] = true
	urlB64Table['_'] = true

	charClass['_'] |= ccUnderscore
	charClass['-'] |= ccHyphen
	charClass['.'] |= ccDot
	charClass['+'] |= ccPlus
	charClass['/'] |= ccSlash
	charClass['='] |= ccEq
	charClass['~'] |= ccTilde
	charClass[' '] |= ccSpace
	for _, b := range []byte{'\t', '\n', '\r', '\f'} {
		charClass[b] |= ccURLSpaceExtra
	}
	for _, b := range []byte{'"', '\'', '<', '>'} {
		charClass[b] |= ccURLQuoteAngle
	}
	for _, b := range []byte{'{', '}', '$', '*'} {
		charClass[b] |= ccURLPassExtra
	}
}

func collectRuns(src []byte, urlSafe bool, fn func(run []byte, offset int)) {
	table := &stdB64Table
	if urlSafe {
		table = &urlB64Table
	}
	n := len(src)
	i := 0
	for i+minBase64RunLen <= n {
		// Stride skip by minBase64RunLen: if byte at probe is non-base64 (and not '='),
		// no >=minBase64RunLen base64 run can span that probe position.
		probe := i + minBase64RunLen - 1
		if !table[src[probe]] && src[probe] != '=' {
			i = probe + 1
			continue
		}
		if !table[src[i]] {
			i++
			continue
		}
		start := i
		for i < n && table[src[i]] {
			i++
		}
		pad := 0
		for pad < 2 && i < n && src[i] == '=' {
			pad++
			i++
		}
		if i-start >= minBase64RunLen {
			fn(src[start:i], start)
		}
	}
}

func appendDecodedBase64Run(out, run []byte, urlSafe bool) ([]byte, bool) {
	if len(run) == 0 || len(run)%4 == 1 {
		return out, false
	}
	hasPad := run[len(run)-1] == '='
	var enc *base64.Encoding
	switch {
	case urlSafe && (hasPad || len(run)%4 == 0):
		enc = base64.URLEncoding
	case urlSafe:
		enc = base64.RawURLEncoding
	case hasPad || len(run)%4 == 0:
		enc = base64.StdEncoding
	default:
		enc = base64.RawStdEncoding
	}
	decLen := enc.DecodedLen(len(run))
	start := len(out)
	if cap(out)-start < decLen+1 {
		newCap := max(cap(out)*2, start+decLen+1)
		grown := make([]byte, start, newCap)
		copy(grown, out)
		out = grown
	}
	out = out[:start+decLen]
	n, err := enc.Decode(out[start:], run)
	if err != nil {
		return out[:start], false
	}
	return out[:start+n], true
}

// mapDecodedOffsetsLinear translates decoded-buffer match offsets back to source offsets
// in strictly O(|spans| + |matches|) time per monotonic matcher pass (O(1) passes in scanPass),
// avoiding Theta(N log N) per-match binary search when an input contains many short Base64 runs.
func mapDecodedOffsetsLinear(spans []decodedSpan, matches []Match) {
	if len(spans) == 0 || len(matches) == 0 {
		return
	}
	cursor := 0
	prevOff := -1
	for i := range matches {
		off := matches[i].Offset
		if off < prevOff {
			// Transition to the next matcher/hint pass in scanPass (O(1) passes total).
			cursor = 0
		}
		prevOff = off
		for cursor < len(spans) && off >= spans[cursor].decodedEnd {
			cursor++
		}
		if cursor < len(spans) && off >= spans[cursor].decodedStart && off < spans[cursor].decodedEnd {
			matches[i].Offset = spans[cursor].sourceOffset
		} else {
			matches[i].Offset = 0
		}
	}
}
