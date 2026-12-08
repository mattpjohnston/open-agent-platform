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

type secretRule struct {
	name      string
	re        *regexp.Regexp
	quickHint []byte
}

// SecretBackstop scans byte buffers in guaranteed linear O(n) time using pure-Go RE2
// across raw, percent-encoded, and base64-encoded representations.
type SecretBackstop struct {
	literalRules []secretRule
	bearerValRe  *regexp.Regexp
	urlUserRe    *regexp.Regexp
	kvKeyRe      *regexp.Regexp
	kvValRe      *regexp.Regexp
}

// NewSecretBackstop compiles all RE2 detection rules once for repeated linear scans.
func NewSecretBackstop() *SecretBackstop {
	return &SecretBackstop{
		literalRules: []secretRule{
			{
				name:      "github_pat_classic",
				re:        regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
				quickHint: []byte("gh"),
			},
			{
				name:      "github_pat_fine_grained",
				re:        regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
				quickHint: []byte("github_pat_"),
			},
			{
				name:      "api_sk_key",
				re:        regexp.MustCompile(`\bsk-(?:ant-api[0-9]{2}-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`),
				quickHint: []byte("sk-"),
			},
			{
				name:      "stripe_live_key",
				re:        regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{16,}\b`),
				quickHint: []byte("k_live_"),
			},
			{
				name:      "aws_access_key",
				re:        regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
				quickHint: []byte("IA"),
			},
			{
				name:      "google_api_key",
				re:        regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
				quickHint: []byte("AIza"),
			},
			{
				name:      "google_oauth_token",
				re:        regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]{20,}\b`),
				quickHint: []byte("ya29."),
			},
			{
				name:      "slack_token",
				re:        regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
				quickHint: []byte("xox"),
			},
			{
				name:      "jwt",
				re:        regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
				quickHint: []byte("eyJ"),
			},
			{
				name:      "pem_private_key",
				re:        regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
				quickHint: []byte("PRIVATE KEY-----"),
			},
		},
		bearerValRe: regexp.MustCompile(`^[ \t]+([A-Za-z0-9._~+/=-]{20,})`),
		urlUserRe:   regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]{1,15}://[^/\s:@"'<>]{1,64}:([^/\s@"'<>{}$*]{6,128})@[^\s"'<>]+`),
		kvKeyRe:     regexp.MustCompile(`^(?:[a-z0-9_]*)(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key|secret[_-]?key|db[_-]?password|database[_-]?password|password|passwd)$`),
		kvValRe:     regexp.MustCompile(`^[ \t]*["']?([A-Za-z0-9._~+/=-]{16,})["']?`),
	}
}

func isKnownPlaceholder(val []byte) bool {
	upper := strings.ToUpper(string(val))
	for _, marker := range []string{"REDACTED", "PLACEHOLDER", "CHANGEME", "EXAMPLE"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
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
	matches = append(matches, s.scanPass(data, "raw")...)

	if bytes.IndexByte(data, '%') >= 0 {
		if decoded, changed := decodePercentLinear(data, 2); changed {
			pctMatches := s.scanPass(decoded, "percent")
			matches = append(matches, pctMatches...)
			// Handle application/x-www-form-urlencoded spaces encoded as '+'.
			if bytes.IndexByte(decoded, '+') >= 0 {
				formDecoded := bytes.ReplaceAll(decoded, []byte("+"), []byte(" "))
				formMatches := s.scanPass(formDecoded, "percent")
				matches = appendUniqueRuleMatches(matches, formMatches)
			}
		}
	}

	if decoded, offsets := decodeBase64RunsLinear(data); len(decoded) > 0 {
		b64Matches := s.scanPass(decoded, "base64")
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

func (s *SecretBackstop) scanPass(buf []byte, encoding string) []Match {
	var matches []Match
	for _, rule := range s.literalRules {
		if len(rule.quickHint) > 0 && !bytes.Contains(buf, rule.quickHint) {
			continue
		}
		locs := rule.re.FindAllIndex(buf, -1)
		for _, loc := range locs {
			matches = append(matches, Match{
				Rule:     rule.name,
				Encoding: encoding,
				Offset:   loc[0],
				Length:   loc[1] - loc[0],
			})
		}
	}
	matches = append(matches, s.scanBearerLinear(buf, encoding)...)
	matches = append(matches, s.scanURLUserinfoLinear(buf, encoding)...)
	matches = append(matches, s.scanKVLinear(buf, encoding)...)
	return matches
}

func (s *SecretBackstop) scanBearerLinear(buf []byte, encoding string) []Match {
	var matches []Match
	n := len(buf)
	limit := n - 26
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
		if (buf[i+1]|0x20) != 'e' || (buf[i+2]|0x20) != 'a' ||
			(buf[i+3]|0x20) != 'r' || (buf[i+4]|0x20) != 'e' || (buf[i+5]|0x20) != 'r' {
			i++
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
		if !hasMinTokenRun(buf[j:], 20) {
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
	}
	return matches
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
		if keyEnd == 0 {
			i++
			continue
		}
		last := buf[keyEnd-1] | 0x20
		if last != 'y' && last != 't' && last != 'n' && last != 'd' {
			i++
			continue
		}

		// Fast precheck on value length before running key/value regexes.
		v := i + 1
		for v < n && (buf[v] == ' ' || buf[v] == '\t') {
			v++
		}
		if v < n && (buf[v] == '"' || buf[v] == '\'') {
			v++
		}
		if !hasMinTokenRun(buf[v:], 16) {
			i = v
			continue
		}

		keyStart := keyEnd
		for keyStart > 0 && keyEnd-keyStart < 64 && isKVKeyByte(buf[keyStart-1]) {
			keyStart--
		}
		if quote != 0 {
			if keyStart == 0 || buf[keyStart-1] != quote {
				i = v
				continue
			}
		} else if keyStart > 0 && isWordByte(buf[keyStart-1]) {
			i = v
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
			i = v
			continue
		}

		end := min(n, i+1+512)
		loc := s.kvValRe.FindSubmatchIndex(buf[i+1 : end])
		if loc == nil {
			i = v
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

func hasMinTokenRun(b []byte, minLen int) bool {
	if len(b) < minLen {
		return false
	}
	for i := 0; i < minLen; i++ {
		if !isTokenByte(b[i]) {
			return false
		}
	}
	return true
}

func isTokenByte(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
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
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isSchemeByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '.' || b == '-'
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
	if len(run)%4 == 1 {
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
