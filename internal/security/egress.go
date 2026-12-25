package security

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const maxSymlinkHops = 40

// VerifyWorkspaceNoSymlinkEscape walks root and fails closed if any symlink escapes root,
// traverses outside root at an intermediate hop, is broken, or forms a loop.
func VerifyWorkspaceNoSymlinkEscape(root string) error {
	canonicalRoot, err := canonicalizeRoot(root)
	if err != nil {
		return err
	}
	return filepath.WalkDir(canonicalRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return SymlinkBlockedError("unreadable_entry")
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		return resolveSymlinkChain(canonicalRoot, path)
	})
}

// VerifyPathWithinRoot verifies relPath resolves cleanly inside root without escaping
// through ".." segments or symlinks (broken, looping, or intermediate-escaping).
func VerifyPathWithinRoot(root, relPath string) error {
	if strings.TrimSpace(relPath) == "" || filepath.IsAbs(relPath) {
		return SymlinkBlockedError("invalid_relative_path")
	}
	canonicalRoot, err := canonicalizeRoot(root)
	if err != nil {
		return err
	}
	parts := splitSlashParts(filepath.ToSlash(relPath))
	return walkSegmentsWithinRoot(canonicalRoot, nil, parts, 0, make(map[string]struct{}))
}

func canonicalizeRoot(root string) (string, error) {
	if strings.TrimSpace(root) == "" {
		return "", InvalidInputError("workspace root must not be empty")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", SymlinkBlockedError("invalid_root")
	}
	canonicalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", SymlinkBlockedError("missing_root")
	}
	info, err := os.Stat(canonicalRoot)
	if err != nil || !info.IsDir() {
		return "", SymlinkBlockedError("non_directory_root")
	}
	return canonicalRoot, nil
}

func resolveSymlinkChain(canonicalRoot, linkPath string) error {
	rel, err := filepath.Rel(canonicalRoot, linkPath)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return SymlinkBlockedError("escaping_symlink")
	}
	parts := splitSlashParts(filepath.ToSlash(rel))
	if len(parts) == 0 {
		return SymlinkBlockedError("invalid_symlink")
	}
	return walkSegmentsWithinRoot(canonicalRoot, nil, parts, 0, make(map[string]struct{}))
}

func walkSegmentsWithinRoot(canonicalRoot string, relSegs, remaining []string, hops int, visited map[string]struct{}) error {
	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]

		switch seg {
		case "", ".":
			continue
		case "..":
			if len(relSegs) == 0 {
				return SymlinkBlockedError("intermediate_escape")
			}
			relSegs = relSegs[:len(relSegs)-1]
			continue
		}

		relSegs = append(relSegs, seg)
		candidate := filepath.Join(append([]string{canonicalRoot}, relSegs...)...)
		info, err := os.Lstat(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				if hops > 0 {
					return SymlinkBlockedError("broken_symlink")
				}
				return SymlinkBlockedError("missing_path")
			}
			return SymlinkBlockedError("unreadable_target")
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}

		hops++
		if hops > maxSymlinkHops {
			return SymlinkBlockedError("symlink_loop")
		}
		visitKey := candidate + "\x00" + strings.Join(remaining, "/")
		if _, seen := visited[visitKey]; seen {
			return SymlinkBlockedError("symlink_loop")
		}
		visited[visitKey] = struct{}{}

		target, err := os.Readlink(candidate)
		if err != nil || target == "" {
			return SymlinkBlockedError("broken_symlink")
		}

		if filepath.IsAbs(target) {
			suffix, ok := stripRootPrefix(canonicalRoot, target)
			if !ok {
				return SymlinkBlockedError("escaping_symlink")
			}
			relSegs = nil
			remaining = append(splitSlashParts(filepath.ToSlash(suffix)), remaining...)
			continue
		}

		// Step back to the symlink's parent directory before evaluating its relative target.
		relSegs = relSegs[:len(relSegs)-1]
		remaining = append(splitSlashParts(filepath.ToSlash(target)), remaining...)
	}
	return nil
}

func stripRootPrefix(canonicalRoot, absTarget string) (string, bool) {
	if absTarget == canonicalRoot {
		return "", true
	}
	prefix := canonicalRoot + string(filepath.Separator)
	if strings.HasPrefix(absTarget, prefix) {
		return strings.TrimPrefix(absTarget, prefix), true
	}
	return "", false
}

func splitSlashParts(s string) []string {
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Canary holds a runtime-generated honey-token used to detect credential exfiltration.
type Canary struct {
	token    string
	variants []canaryVariant
}

type canaryVariant struct {
	encoding string
	value    []byte
}

// GenerateCanary creates a fresh cryptographic honey-token canary at runtime.
func GenerateCanary() (*Canary, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return nil, NewBoundaryError(ErrInvalidInput, "canary_generation_failed", "unable to generate canary entropy")
	}
	return buildCanaryFromToken("oap_canary_" + hex.EncodeToString(buf)), nil
}

// CanaryFromToken reconstructs a Canary guard from a previously generated runtime token.
func CanaryFromToken(tok string) (*Canary, error) {
	trimmed := strings.TrimSpace(tok)
	if !strings.HasPrefix(trimmed, "oap_canary_") || len(trimmed) < 32 || strings.ContainsAny(trimmed, " \t\r\n\x00") {
		return nil, InvalidInputError("invalid canary token")
	}
	return buildCanaryFromToken(trimmed), nil
}

func buildCanaryFromToken(tok string) *Canary {
	raw := []byte(tok)
	return &Canary{
		token: tok,
		variants: []canaryVariant{
			{encoding: "raw", value: raw},
			{encoding: "base64_std", value: []byte(base64.StdEncoding.EncodeToString(raw))},
			{encoding: "base64_raw_std", value: []byte(base64.RawStdEncoding.EncodeToString(raw))},
			{encoding: "base64_url", value: []byte(base64.URLEncoding.EncodeToString(raw))},
			{encoding: "base64_raw_url", value: []byte(base64.RawURLEncoding.EncodeToString(raw))},
			{encoding: "percent", value: []byte(url.QueryEscape(tok))},
		},
	}
}

// EnvEntry formats an envVar=token pair for internal subprocess proxy propagation.
func (c *Canary) EnvEntry(envVar string) string {
	key := strings.TrimSpace(envVar)
	if c == nil || key == "" {
		return ""
	}
	return key + "=" + c.token
}

// Token returns the canary token value for injection into controlled test fixtures.
func (c *Canary) Token() string {
	return c.token
}

// String redacts the canary when printed via fmt verbs.
func (c *Canary) String() string {
	return "[REDACTED_CANARY]"
}

// GoString redacts the canary when formatted with %#v.
func (c *Canary) GoString() string {
	return "[REDACTED_CANARY]"
}

// Scan inspects data for raw, base64 (standard/URL-safe, padded/unpadded),
// embedded base64, and percent-encoded occurrences of the canary token.
func (c *Canary) Scan(data []byte) error {
	if c == nil || len(data) == 0 {
		return nil
	}
	for _, v := range c.variants {
		if bytes.Contains(data, v.value) {
			return CanaryBlockedError(v.encoding)
		}
	}
	if bytes.IndexByte(data, '%') >= 0 {
		if decoded, changed := decodePercentLinear(data, 2); changed && bytes.Contains(decoded, []byte(c.token)) {
			return CanaryBlockedError("percent")
		}
	}
	if decoded, changed := decodeUnicodeEscapesLinear(data); changed && bytes.Contains(decoded, []byte(c.token)) {
		return CanaryBlockedError("unicode_escape")
	}
	if decoded, _ := decodeBase64RunsLinear(data); len(decoded) > 0 && bytes.Contains(decoded, []byte(c.token)) {
		return CanaryBlockedError("base64_embedded")
	}
	return nil
}

func decodeUnicodeEscapesLinear(src []byte) ([]byte, bool) {
	if !bytes.Contains(src, []byte(`\u`)) {
		return nil, false
	}
	var out []byte
	changed := false
	n := len(src)
	for i := 0; i < n; {
		if src[i] == '\\' && i+1 < n {
			if src[i+1] == '\\' {
				if changed {
					out = append(out, '\\', '\\')
				}
				i += 2
				continue
			}
			if src[i+1] == 'u' && i+6 <= n {
				h0, ok0 := hexNibble(src[i+2])
				h1, ok1 := hexNibble(src[i+3])
				h2, ok2 := hexNibble(src[i+4])
				h3, ok3 := hexNibble(src[i+5])
				if ok0 && ok1 && ok2 && ok3 {
					r := rune(h0)<<12 | rune(h1)<<8 | rune(h2)<<4 | rune(h3)
					if r < 0xD800 || r > 0xDFFF {
						if !changed {
							out = make([]byte, 0, len(src))
							out = append(out, src[:i]...)
							changed = true
						}
						out = utf8.AppendRune(out, r)
						i += 6
						continue
					}
				}
			}
		}
		if changed {
			out = append(out, src[i])
		}
		i++
	}
	return out, changed
}
