package security

import (
	"bytes"
	"encoding/base64"
	"regexp"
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
	hints          [][]byte
	spaceSensitive bool
	scanAt         func(buf []byte, hintPos int, hint []byte) (start int, length int, ok bool)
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
	jwtRe           *regexp.Regexp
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
		jwtRe:           regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	}
	s.literalMatchers = []literalMatcher{
		{
			name:  "github_pat_classic",
			hints: [][]byte{[]byte("ghp_"), []byte("gho_"), []byte("ghu_"), []byte("ghs_"), []byte("ghr_")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+24 > len(buf) || !hasNBytes(buf[pos+4:], 20, isAlphaNumByte) {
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
			name:  "github_pat_fine_grained",
			hints: [][]byte{[]byte("github_pat_")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+33 > len(buf) || !hasNBytes(buf[pos+11:], 22, isWordByte) {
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
			name:  "api_sk_key",
			hints: [][]byte{[]byte("sk-")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+23 > len(buf) || !hasNBytes(buf[pos+3:], 20, isURLSafeB64Byte) {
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
			name:  "stripe_live_key",
			hints: [][]byte{[]byte("sk_live_"), []byte("rk_live_")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+24 > len(buf) || !hasNBytes(buf[pos+8:], 16, isAlphaNumByte) {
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
			name:  "aws_access_key",
			hints: [][]byte{[]byte("AKIA"), []byte("ASIA")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+20 > len(buf) || !hasNBytes(buf[pos+4:], 16, isUpperNumByte) {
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
			name:  "google_api_key",
			hints: [][]byte{[]byte("AIza")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+39 > len(buf) || !hasNBytes(buf[pos+4:], 35, isURLSafeB64Byte) {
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
			name:  "google_oauth_token",
			hints: [][]byte{[]byte("ya29.")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+25 > len(buf) || !hasNBytes(buf[pos+5:], 20, isURLSafeB64Byte) {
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
			name:  "slack_token",
			hints: [][]byte{[]byte("xoxb-"), []byte("xoxa-"), []byte("xoxp-"), []byte("xoxr-"), []byte("xoxs-")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+15 > len(buf) || !hasNBytes(buf[pos+5:], 10, isSlackBodyByte) {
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
			name:  "jwt",
			hints: [][]byte{[]byte("eyJ")},
			scanAt: func(buf []byte, pos int, _ []byte) (int, int, bool) {
				if pos > 0 && isWordByte(buf[pos-1]) {
					return 0, 0, false
				}
				if pos+37 > len(buf) || !hasNBytes(buf[pos+3:], 10, isURLSafeB64Byte) {
					return 0, 0, false
				}
				win := buf[pos:min(len(buf), pos+4096)]
				dot1 := bytes.IndexByte(win, '.')
				if dot1 < 13 || dot1+4 >= len(win) || win[dot1+1] != 'e' || win[dot1+2] != 'y' || win[dot1+3] != 'J' {
					return 0, 0, false
				}
				// Verify segment 2 length (>=10 chars after eyJ), second '.', and segment 3 >= 10 chars
				// before calling RE2 so non-JWT two-part "eyJ...eyJ..." strings fail in O(1).
				seg2End := dot1 + 4
				for seg2End < len(win) && isURLSafeB64Byte(win[seg2End]) {
					seg2End++
				}
				if seg2End-(dot1+1) < 13 || seg2End+1 >= len(win) || win[seg2End] != '.' || !hasNBytes(win[seg2End+1:], 10, isURLSafeB64Byte) {
					return 0, 0, false
				}
				loc := s.jwtRe.FindIndex(win)
				if loc == nil {
					return 0, 0, false
				}
				return pos, loc[1], true
			},
		},
		{
			name:           "pem_private_key",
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
	matches = s.scanPass(matches, data, "raw", false, firstOnly)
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
			pctStart := len(matches)
			matches = s.scanPass(matches, decoded, "percent", false, firstOnly)
			if w.start != 0 {
				for i := pctStart; i < len(matches); i++ {
					matches[i].Offset += w.start
				}
			}
			if firstOnly && len(matches) > 0 {
				return matches
			}
			if bytes.IndexByte(decoded, '+') >= 0 {
				formMatches := s.scanFormPlusWindows(decoded, w.start, "percent", firstOnly)
				matches = appendUniqueRuleMatches(matches, formMatches)
				if firstOnly && len(matches) > 0 {
					return matches
				}
			}
		}
	}

	if bytes.IndexByte(data, '+') >= 0 {
		formMatches := s.scanFormPlusWindows(data, 0, "percent", firstOnly)
		matches = appendUniqueRuleMatches(matches, formMatches)
		if firstOnly && len(matches) > 0 {
			return matches
		}
	}

	if decoded, offsets := decodeBase64RunsLinear(data); len(decoded) > 0 {
		b64Start := len(matches)
		matches = s.scanPass(matches, decoded, "base64", false, firstOnly)
		for i := b64Start; i < len(matches); i++ {
			matches[i].Offset = mapDecodedOffset(offsets, matches[i].Offset)
		}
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

func extractPercentWindows(data []byte) []byteWindow {
	const (
		leftPad  = 512
		rightPad = 4096
	)
	var wins []byteWindow
	n := len(data)
	for i := 0; i < n; {
		rel := bytes.IndexByte(data[i:], '%')
		if rel < 0 {
			break
		}
		pos := i + rel
		if pos+2 < n {
			if _, ok1 := hexNibble(data[pos+1]); ok1 {
				if _, ok2 := hexNibble(data[pos+2]); ok2 {
					wStart := max(0, pos-leftPad)
					wEnd := min(n, pos+3+rightPad)
					wins = appendMergedWindow(wins, wStart, wEnd)
					i = pos + 3
					continue
				}
			}
		}
		i = pos + 1
	}
	return wins
}

func (s *SecretBackstop) scanFormPlusWindows(buf []byte, baseOffset int, encoding string, firstOnly bool) []Match {
	wins := extractFormPlusWindows(buf)
	if bytes.Contains(buf, []byte("KEY-----")) {
		wins = append(wins, extractFormPEMWindows(buf)...)
	}
	if len(wins) == 0 {
		return nil
	}
	var matches []Match
	for _, w := range wins {
		if !bytes.ContainsAny(buf[w.start:w.end], "+") {
			continue
		}
		replaced := bytes.ReplaceAll(buf[w.start:w.end], []byte("+"), []byte(" "))
		winMatches := s.scanPass(nil, replaced, encoding, true, firstOnly)
		for i := range winMatches {
			winMatches[i].Offset += baseOffset + w.start
		}
		matches = appendUniqueRuleMatches(matches, winMatches)
		if firstOnly && len(matches) > 0 {
			return matches
		}
	}
	return matches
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
	var wins []byteWindow
	n := len(buf)
	for i := 0; i < n; {
		rel := bytes.IndexByte(buf[i:], '+')
		if rel < 0 {
			break
		}
		p := i + rel
		switch {
		case p >= 6 && equalFoldASCII(buf[p-6:p], []byte("bearer")) && (p == 6 || !isWordByte(buf[p-7])):
			// Case 1: "Bearer+" or "Basic+" (handles query strings with '+' instead of ' ').
			wins = appendMergedWindow(wins, max(0, p-6), min(n, p+4104))
		case p >= 5 && equalFoldASCII(buf[p-5:p], []byte("basic")) && (p == 5 || !isWordByte(buf[p-6])):
			wins = appendMergedWindow(wins, max(0, p-5), min(n, p+1032))
		case p > 0 && (buf[p-1] == ':' || buf[p-1] == '='):
			// Case 2: KV separator followed by '+' (e.g. "secret%3A+<secret>" or JSON/escaped spaced KV).
			if kvKeyEndsBeforeSeparator(buf, p-1) {
				wins = appendMergedWindow(wins, max(0, p-96), min(n, p+544))
			}
		default:
			// Case 3: '+' immediately before KV separator (e.g. "api_key = <secret>" form-encoded).
			sep := p
			for sep < n && buf[sep] == '+' {
				sep++
			}
			if sep < n && (buf[sep] == ':' || buf[sep] == '=') && kvKeyEndsBeforeSeparator(buf, p) {
				wins = appendMergedWindow(wins, max(0, p-96), min(n, sep+544))
			}
			i = sep
			continue
		}
		i = p + 1
	}
	return wins
}

func appendUniqueRuleMatches(dst, extra []Match) []Match {
	if len(extra) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst))
	for _, m := range dst {
		seen[m.Rule+"|"+m.Encoding] = struct{}{}
	}
	for _, m := range extra {
		key := m.Rule + "|" + m.Encoding
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		dst = append(dst, m)
	}
	return dst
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

// appendMatch appends a match while doubling slice capacity once full,
// avoiding Go's 1.25x large-slice growth thrash on dense multi-match scans.
func appendMatch(dst []Match, m Match) []Match {
	if len(dst) == cap(dst) {
		newCap := cap(dst) * 2
		if newCap < 8 {
			newCap = 8
		}
		grown := make([]Match, len(dst), newCap)
		copy(grown, dst)
		dst = grown
	}
	return append(dst, m)
}

func (s *SecretBackstop) scanPass(dst []Match, buf []byte, encoding string, spaceSensitiveOnly, firstOnly bool) []Match {
	startLen := len(dst)
	for _, rule := range s.literalMatchers {
		if spaceSensitiveOnly && !rule.spaceSensitive {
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
					dst = appendMatch(dst, Match{
						Rule:     rule.name,
						Encoding: encoding,
						Offset:   start,
						Length:   length,
					})
					if firstOnly {
						return dst
					}
					pos = start + length
					continue
				}
				pos = hit + len(hint)
			}
		}
	}
	dst = s.scanAuthHeaderLinear(dst, buf, encoding, firstOnly)
	if firstOnly && len(dst) > startLen {
		return dst
	}
	if !spaceSensitiveOnly {
		dst = s.scanURLUserinfoLinear(dst, buf, encoding, firstOnly)
		if firstOnly && len(dst) > startLen {
			return dst
		}
	}
	return s.scanKVLinear(dst, buf, encoding, firstOnly)
}

func (s *SecretBackstop) scanAuthHeaderLinear(dst []Match, buf []byte, encoding string, firstOnly bool) []Match {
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
		if i > 0 && isWordByte(buf[i-1]) {
			i++
			continue
		}
		// Match "bearer" (len 6) or "basic" (len 5) in ASCII without case-fold tables or regex.
		if i+26 < n &&
			(buf[i+1]|0x20) == 'e' && (buf[i+2]|0x20) == 'a' &&
			(buf[i+3]|0x20) == 'r' && (buf[i+4]|0x20) == 'e' && (buf[i+5]|0x20) == 'r' {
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
			dst = appendMatch(dst, Match{
				Rule:     "bearer_token",
				Encoding: encoding,
				Offset:   i,
				Length:   tokEnd - i,
			})
			if firstOnly {
				return dst
			}
			i = tokEnd
			continue
		}

		if (buf[i+1]|0x20) == 'a' && (buf[i+2]|0x20) == 's' &&
			(buf[i+3]|0x20) == 'i' && (buf[i+4]|0x20) == 'c' {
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
				dst = appendMatch(dst, Match{
					Rule:     "basic_auth",
					Encoding: encoding,
					Offset:   i,
					Length:   tokEnd - i,
				})
				if firstOnly {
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

func (s *SecretBackstop) scanURLUserinfoLinear(dst []Match, buf []byte, encoding string, firstOnly bool) []Match {
	sep := bytes.Index(buf, []byte("://"))
	if sep < 0 || bytes.IndexByte(buf[sep+3:], '@') < 0 {
		return dst
	}
	for {
		nextOffset := sep + 3
		start := sep
		for start > 0 && sep-start < 16 {
			if !isSchemeByte(buf[start-1]) {
				break
			}
			start--
		}
		if sep-start >= 2 && isAlphaByte(buf[start]) && (start == 0 || !isWordByte(buf[start-1])) {
			matchEnd, pass, atPos, ok := parseURLUserinfoAt(buf, sep)
			if ok {
				if isKnownPlaceholder(pass) {
					nextOffset = atPos + 1
				} else {
					dst = appendMatch(dst, Match{
						Rule:     "url_userinfo",
						Encoding: encoding,
						Offset:   start,
						Length:   matchEnd - start,
					})
					if firstOnly {
						return dst
					}
					nextOffset = matchEnd
				}
			}
		}
		if nextOffset >= len(buf) {
			break
		}
		rel := bytes.Index(buf[nextOffset:], []byte("://"))
		if rel < 0 {
			break
		}
		sep = nextOffset + rel
	}
	return dst
}

func (s *SecretBackstop) scanKVLinear(dst []Match, buf []byte, encoding string, firstOnly bool) []Match {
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
		case keyStart > 0 && isWordByte(buf[keyStart-1]):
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
		dst = appendMatch(dst, Match{
			Rule:     "kv_secret",
			Encoding: encoding,
			Offset:   keyStart,
			Length:   matchEnd - keyStart,
		})
		if firstOnly {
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

func hasNBytes(b []byte, minLen int, pred func(byte) bool) bool {
	if len(b) < minLen {
		return false
	}
	for i := 0; i < minLen; i++ {
		if !pred(b[i]) {
			return false
		}
	}
	return true
}

func isAlphaNumByte(b byte) bool {
	return charClassTable[b]&charAlphaNum != 0
}

func isUpperNumByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isUpperNumSpaceByte(b byte) bool {
	return isUpperNumByte(b) || b == ' '
}

func isURLSafeB64Byte(b byte) bool {
	return charClassTable[b]&charWord != 0 || b == '-'
}

func isSlackBodyByte(b byte) bool {
	return charClassTable[b]&charAlphaNum != 0 || b == '-'
}

func isBasicB64Byte(b byte) bool {
	return charClassTable[b]&charAlphaNum != 0 || b == '+' || b == '/' || b == '=' || b == '-'
}

func isTokenByteNoEq(b byte) bool {
	return charClassTable[b]&charTokenNoEq != 0
}

func isTokenByte(b byte) bool {
	return charClassTable[b]&charTokenNoEq != 0 || b == '='
}

func isWordByte(b byte) bool {
	return charClassTable[b]&charWord != 0
}

func isSchemeByte(b byte) bool {
	return charClassTable[b]&charScheme != 0
}

func isKVKeyByte(b byte) bool {
	return charClassTable[b]&charWord != 0 || b == '-'
}

func isAlphaByte(b byte) bool {
	return charClassTable[b]&charAlpha != 0
}

func isURLHostDelim(b byte) bool {
	return charClassTable[b]&charURLHostDelim != 0
}

func isURLUserDisallowed(b byte) bool {
	return charClassTable[b]&charURLUserDisallowed != 0
}

func isURLPassDisallowed(b byte) bool {
	return charClassTable[b]&charURLPassDisallowed != 0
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
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

type decodedSpan struct {
	decodedStart int
	decodedEnd   int
	sourceOffset int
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
		decoded, ok := decodeSingleBase64Run(run, urlSafe)
		if !ok || len(decoded) == 0 {
			return
		}
		start := len(out)
		out = append(out, decoded...)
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

	if bytes.ContainsAny(src, "-_") {
		collectRuns(src, true, func(run []byte, offset int) {
			if !bytes.ContainsAny(run, "-_") {
				return
			}
			appendRun(run, offset, true)
		})
	}

	return out, spans
}

const (
	charAlpha uint8 = 1 << iota
	charAlphaNum
	charWord
	charScheme
	charTokenNoEq
	charURLHostDelim
	charURLUserDisallowed
	charURLPassDisallowed
)

var (
	stdB64Table    [256]bool
	urlB64Table    [256]bool
	charClassTable [256]uint8
)

func init() {
	for c := byte('A'); c <= 'Z'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
		charClassTable[c] |= charAlpha | charAlphaNum | charWord | charScheme | charTokenNoEq
	}
	for c := byte('a'); c <= 'z'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
		charClassTable[c] |= charAlpha | charAlphaNum | charWord | charScheme | charTokenNoEq
	}
	for c := byte('0'); c <= '9'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
		charClassTable[c] |= charAlphaNum | charWord | charScheme | charTokenNoEq
	}
	stdB64Table['+'] = true
	stdB64Table['/'] = true
	urlB64Table['-'] = true
	urlB64Table['_'] = true

	charClassTable['_'] |= charWord | charTokenNoEq
	for _, c := range []byte{'+', '.', '-'} {
		charClassTable[c] |= charScheme | charTokenNoEq
	}
	for _, c := range []byte{'~', '/'} {
		charClassTable[c] |= charTokenNoEq
	}
	for _, c := range []byte{' ', '\t', '\n', '\r', '\f', '"', '\'', '<', '>'} {
		charClassTable[c] |= charURLHostDelim | charURLUserDisallowed | charURLPassDisallowed
	}
	for _, c := range []byte{'/', '@'} {
		charClassTable[c] |= charURLUserDisallowed | charURLPassDisallowed
	}
	charClassTable[':'] |= charURLUserDisallowed
	for _, c := range []byte{'{', '}', '$', '*'} {
		charClassTable[c] |= charURLPassDisallowed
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

func decodeSingleBase64Run(run []byte, urlSafe bool) ([]byte, bool) {
	if len(run) == 0 || len(run)%4 == 1 {
		return nil, false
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
	dst := make([]byte, enc.DecodedLen(len(run)))
	n, err := enc.Decode(dst, run)
	if err != nil {
		return nil, false
	}
	return dst[:n], true
}

func mapDecodedOffset(spans []decodedSpan, decodedOffset int) int {
	// Binary search keeps offset mapping O(log k) even on large inputs.
	lo, hi := 0, len(spans)-1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		sp := spans[mid]
		switch {
		case decodedOffset < sp.decodedStart:
			hi = mid - 1
		case decodedOffset >= sp.decodedEnd:
			lo = mid + 1
		default:
			return sp.sourceOffset
		}
	}
	return 0
}
