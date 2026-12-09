package security

import (
	"bytes"
	"encoding/base64"
	"regexp"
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
	name          string
	hints         [][]byte
	spaceSensitive bool
	scanAt        func(buf []byte, hintPos int, hint []byte) (start int, length int, ok bool)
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
	pemPrivateRe    *regexp.Regexp
	bearerValRe     *regexp.Regexp
	basicValRe      *regexp.Regexp
	urlUserRe       *regexp.Regexp
	kvKeyRe         *regexp.Regexp
	kvValRe         *regexp.Regexp
}

// NewSecretBackstop compiles all RE2 detection rules once for repeated linear scans.
func NewSecretBackstop() *SecretBackstop {
	s := &SecretBackstop{
		githubClassicRe: regexp.MustCompile(`^gh[pousr]_[A-Za-z0-9]{20,}`),
		githubFineRe:    regexp.MustCompile(`^github_pat_[A-Za-z0-9_]{22,}\b`),
		apiSKRe:         regexp.MustCompile(`^sk-(?:(ant-api[0-9]{2}-|proj-|svcacct-))?([A-Za-z0-9_-]{20,})`),
		stripeLiveRe:    regexp.MustCompile(`^[sr]k_live_[A-Za-z0-9]{16,}\b`),
		awsAccessRe:     regexp.MustCompile(`^(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		googleAPIRe:     regexp.MustCompile(`^AIza[0-9A-Za-z_-]{35}`),
		googleOAuthRe:   regexp.MustCompile(`^ya29\.[0-9A-Za-z_-]{20,}`),
		slackTokenRe:    regexp.MustCompile(`^xox[baprs]-[0-9A-Za-z-]{10,}`),
		jwtRe:           regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		pemPrivateRe:    regexp.MustCompile(`^-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		bearerValRe:     regexp.MustCompile(`^[ \t]+([A-Za-z0-9._~+/=-]{20,})`),
		basicValRe:      regexp.MustCompile(`^[ \t]+([A-Za-z0-9+/=-]{12,})`),
		urlUserRe:       regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]{1,15}://[^/\s:@"'<>]{1,64}:([^/\s@"'<>{}$*]{6,128})@[^\s"'<>]+`),
		kvKeyRe:         regexp.MustCompile(`^(?:[a-z0-9_-]*)(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?key|secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key|secret[_-]?key|db[_-]?password|database[_-]?password|password|passwd|token|secret)$`),
		kvValRe:         regexp.MustCompile(`^[ \t]*["']?([A-Za-z0-9._~+/=-]{16,})["']?`),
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
				dot := bytes.IndexByte(win, '.')
				if dot < 13 || dot+4 >= len(win) || win[dot+1] != 'e' || win[dot+2] != 'y' || win[dot+3] != 'J' {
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
				end := min(len(buf), pos+len(hint))
				loc := s.pemPrivateRe.FindIndex(buf[start:end])
				if loc == nil {
					return 0, 0, false
				}
				return start, loc[1], true
			},
		},
	}
	return s
}

func acceptGenericSKRest(rest []byte) bool {
	var hasUpper, hasLower bool
	var digitCount, hyphenCount int
	for _, b := range rest {
		switch {
		case b >= 'A' && b <= 'Z':
			hasUpper = true
		case b >= 'a' && b <= 'z':
			hasLower = true
		case b >= '0' && b <= '9':
			digitCount++
		case b == '-':
			hyphenCount++
		}
	}
	if hasUpper && (hasLower || digitCount > 0) {
		return true
	}
	return hyphenCount == 0 && digitCount >= 4
}

func isKnownPlaceholder(val []byte) bool {
	if len(val) == 0 {
		return false
	}
	if strings.EqualFold(string(val), "oap-placeholder-token") {
		return true
	}
	// Any digit inside a token disqualifies it as a placeholder word marker
	// (prevents attacks like "RealSecret123Example" or "Secret_9_Example").
	for _, b := range val {
		if b >= '0' && b <= '9' {
			return false
		}
	}
	parts := strings.FieldsFunc(string(val), func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/'
	})
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		switch strings.ToUpper(part) {
		case "REDACTED", "PLACEHOLDER", "CHANGEME", "EXAMPLE",
			"YOUR", "API", "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
			"VALUE", "HERE", "TEST", "DUMMY", "NONE", "NULL",
			"OPENAI", "ANTHROPIC", "GEMINI", "SAMPLE", "FAKE", "MOCK":
			continue
		default:
			return false
		}
	}
	return true
}

// hasTwoAlnumClasses filters constant-style identifiers (such as SOME_CONST_NAME)
// while keeping mixed-case tokens, alphanumeric secrets, and lowercase+digit hex values.
func hasTwoAlnumClasses(val []byte) bool {
	var hasUpper, hasLower, hasDigit bool
	for _, b := range val {
		switch {
		case b >= 'A' && b <= 'Z':
			hasUpper = true
		case b >= 'a' && b <= 'z':
			hasLower = true
		case b >= '0' && b <= '9':
			hasDigit = true
		}
		count := 0
		if hasUpper {
			count++
		}
		if hasLower {
			count++
		}
		if hasDigit {
			count++
		}
		if count >= 2 {
			return true
		}
	}
	return false
}

// Scan inspects data in raw, percent-encoded, and base64-encoded forms in O(n) time.
func (s *SecretBackstop) Scan(data []byte) []Match {
	if len(data) == 0 {
		return nil
	}

	var matches []Match
	matches = append(matches, s.scanPass(data, "raw", false)...)

	if bytes.IndexByte(data, '%') >= 0 {
		if decoded, changed := decodePercentLinear(data, 2); changed {
			pctMatches := s.scanPass(decoded, "percent", false)
			matches = append(matches, pctMatches...)
			// Handle application/x-www-form-urlencoded spaces encoded as '+'.
			if bytes.IndexByte(decoded, '+') >= 0 {
				formDecoded := bytes.ReplaceAll(decoded, []byte("+"), []byte(" "))
				formMatches := s.scanPass(formDecoded, "percent", true)
				matches = appendUniqueRuleMatches(matches, formMatches)
			}
		}
	}

	if decoded, offsets := decodeBase64RunsLinear(data); len(decoded) > 0 {
		b64Matches := s.scanPass(decoded, "base64", false)
		for i := range b64Matches {
			b64Matches[i].Offset = mapDecodedOffset(offsets, b64Matches[i].Offset)
		}
		matches = append(matches, b64Matches...)
	}

	return matches
}

func appendUniqueRuleMatches(dst, extra []Match) []Match {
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
	return len(s.Scan(data)) > 0
}

// Check returns a value-free BoundaryError if data contains a secret.
func (s *SecretBackstop) Check(data []byte) error {
	matches := s.Scan(data)
	if len(matches) == 0 {
		return nil
	}
	return SecretBlockedError(matches[0].Rule, matches[0].Encoding)
}

func (s *SecretBackstop) scanPass(buf []byte, encoding string, spaceSensitiveOnly bool) []Match {
	var matches []Match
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
					matches = append(matches, Match{
						Rule:     rule.name,
						Encoding: encoding,
						Offset:   start,
						Length:   length,
					})
					pos = start + length
					continue
				}
				pos = hit + len(hint)
			}
		}
	}
	matches = append(matches, s.scanAuthHeaderLinear(buf, encoding)...)
	if !spaceSensitiveOnly {
		matches = append(matches, s.scanURLUserinfoLinear(buf, encoding)...)
	}
	matches = append(matches, s.scanKVLinear(buf, encoding)...)
	return matches
}

func (s *SecretBackstop) scanAuthHeaderLinear(buf []byte, encoding string) []Match {
	var matches []Match
	n := len(buf)
	limit := n - 18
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
		// Match "bearer" (len 6) or "basic" (len 5) in ASCII without case-fold tables.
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
			if !hasNBytes(buf[j:], 20, isTokenByte) {
				i = j
				continue
			}
			end := min(n, i+6+4096)
			loc := s.bearerValRe.FindSubmatchIndex(buf[i+6 : end])
			if loc == nil {
				i = j
				continue
			}
			tok := buf[i+6+loc[2] : i+6+loc[3]]
			if isKnownPlaceholder(tok) {
				i += 6 + loc[1]
				continue
			}
			matches = append(matches, Match{
				Rule:     "bearer_token",
				Encoding: encoding,
				Offset:   i,
				Length:   6 + loc[1],
			})
			i += 6 + loc[1]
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
			if !hasNBytes(buf[j:], 12, isBasicB64Byte) {
				i = j
				continue
			}
			end := min(n, i+5+1024)
			loc := s.basicValRe.FindSubmatchIndex(buf[i+5 : end])
			if loc == nil {
				i = j
				continue
			}
			tok := buf[i+5+loc[2] : i+5+loc[3]]
			if isValidBasicCredential(tok) {
				matches = append(matches, Match{
					Rule:     "basic_auth",
					Encoding: encoding,
					Offset:   i,
					Length:   5 + loc[1],
				})
				i += 5 + loc[1]
				continue
			}
			i = j
			continue
		}
		i++
	}
	return matches
}

func isValidBasicCredential(b64 []byte) bool {
	decoded, ok := decodeSingleBase64Run(b64, false)
	if !ok || len(decoded) < 5 {
		return false
	}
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

func (s *SecretBackstop) scanURLUserinfoLinear(buf []byte, encoding string) []Match {
	if !bytes.Contains(buf, []byte("://")) || bytes.IndexByte(buf, '@') < 0 {
		return nil
	}
	var matches []Match
	offset := 0
	for offset < len(buf) {
		rel := bytes.Index(buf[offset:], []byte("://"))
		if rel < 0 {
			break
		}
		sep := offset + rel
		start := sep
		for start > 0 && sep-start < 16 {
			b := buf[start-1]
			if !isSchemeByte(b) {
				break
			}
			start--
		}
		if start < sep && (start == 0 || !isWordByte(buf[start-1])) && hasUserinfoDelimiter(buf[sep+3:min(len(buf), sep+3+200)]) {
			end := min(len(buf), sep+3+512)
			if loc := s.urlUserRe.FindSubmatchIndex(buf[start:end]); loc != nil {
				pass := buf[start+loc[2] : start+loc[3]]
				if !isKnownPlaceholder(pass) {
					matches = append(matches, Match{
						Rule:     "url_userinfo",
						Encoding: encoding,
						Offset:   start,
						Length:   loc[1],
					})
					offset = start + loc[1]
					continue
				}
			}
		}
		offset = sep + 3
	}
	return matches
}

func (s *SecretBackstop) scanKVLinear(buf []byte, encoding string) []Match {
	var matches []Match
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
		if buf[keyEnd-1] == '"' || buf[keyEnd-1] == '\'' {
			quote = buf[keyEnd-1]
			keyEnd--
		}
		if !hasKVKeySuffix(buf[:keyEnd]) {
			i++
			continue
		}

		// Fast value scan before walking key backwards or calling regexp:
		// rejects both short values (<16) and single-class noise ("aaaaaaaaaaaa...") in one pass.
		v := i + 1
		for v < n && (buf[v] == ' ' || buf[v] == '\t') {
			v++
		}
		if v < n && (buf[v] == '"' || buf[v] == '\'') {
			v++
		}
		valSlice, valEnd, ok := scanKVTokenCandidate(buf, v, n)
		if !ok {
			if valEnd > i {
				i = valEnd
			} else {
				i = v
			}
			continue
		}
		if isKnownPlaceholder(valSlice) || !hasTwoAlnumClasses(valSlice) {
			i = valEnd
			continue
		}

		keyStart := keyEnd
		for keyStart > 0 && keyEnd-keyStart < 64 && isKVKeyByte(buf[keyStart-1]) {
			keyStart--
		}
		if quote != 0 {
			if keyStart == 0 || buf[keyStart-1] != quote {
				i = valEnd
				continue
			}
		} else if keyStart > 0 && isWordByte(buf[keyStart-1]) {
			i = valEnd
			continue
		}
		var lowerKey [64]byte
		keyLen := keyEnd - keyStart
		for k := 0; k < keyLen; k++ {
			b := buf[keyStart+k]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			lowerKey[k] = b
		}
		if !s.kvKeyRe.Match(lowerKey[:keyLen]) {
			i = valEnd
			continue
		}

		end := min(n, i+1+512)
		loc := s.kvValRe.FindSubmatchIndex(buf[i+1 : end])
		if loc == nil {
			i = valEnd
			continue
		}
		val := buf[i+1+loc[2] : i+1+loc[3]]
		if isKnownPlaceholder(val) || !hasTwoAlnumClasses(val) {
			i += 1 + loc[1]
			continue
		}
		matches = append(matches, Match{
			Rule:     "kv_secret",
			Encoding: encoding,
			Offset:   keyStart,
			Length:   (i + 1 + loc[1]) - keyStart,
		})
		i += 1 + loc[1]
	}
	return matches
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

func scanKVTokenCandidate(buf []byte, start, n int) ([]byte, int, bool) {
	end := min(n, start+512)
	i := start
	for i < end && isTokenByte(buf[i]) {
		i++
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
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isUpperNumByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isURLSafeB64Byte(b byte) bool {
	return isAlphaNumByte(b) || b == '_' || b == '-'
}

func isSlackBodyByte(b byte) bool {
	return isAlphaNumByte(b) || b == '-'
}

func isBasicB64Byte(b byte) bool {
	return isAlphaNumByte(b) || b == '+' || b == '/' || b == '=' || b == '-'
}

func isTokenByte(b byte) bool {
	if isAlphaNumByte(b) {
		return true
	}
	switch b {
	case '.', '_', '~', '+', '/', '=', '-':
		return true
	default:
		return false
	}
}

func isWordByte(b byte) bool {
	return isAlphaNumByte(b) || b == '_'
}

func isSchemeByte(b byte) bool {
	return isAlphaNumByte(b) || b == '+' || b == '.' || b == '-'
}

func isKVKeyByte(b byte) bool {
	return isWordByte(b) || b == '-'
}

func hasUserinfoDelimiter(authority []byte) bool {
	colonPos := -1
	for i, b := range authority {
		switch b {
		case '/', ' ', '\t', '\r', '\n', '"', '\'', '<', '>':
			return false
		case ':':
			if colonPos < 0 {
				colonPos = i
			}
		case '@':
			return colonPos > 0 && i-colonPos-1 >= 6
		}
	}
	return false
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
		// If a run has len%4 == 1 (such as a 1-byte prefix prepended onto valid base64),
		// skip the single leading byte rather than discarding the entire run.
		if len(run)%4 == 1 {
			if len(run)-1 < minBase64RunLen {
				return
			}
			run = run[1:]
			srcOffset++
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

var (
	stdB64Table [256]bool
	urlB64Table [256]bool
)

func init() {
	for c := byte('A'); c <= 'Z'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
	}
	for c := byte('a'); c <= 'z'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		stdB64Table[c] = true
		urlB64Table[c] = true
	}
	stdB64Table['+'] = true
	stdB64Table['/'] = true
	urlB64Table['-'] = true
	urlB64Table['_'] = true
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
