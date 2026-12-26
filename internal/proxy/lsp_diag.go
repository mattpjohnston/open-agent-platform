package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultLSPTimeout    = 8 * time.Second
	maxLSPMessageBytes   = 2 << 20
	maxLSPFileReadBytes  = 512 << 10
	maxLSPDiagnosticsOut = 100
)

// LSPServerConfig declares one optional host-configured deferred language server used
// strictly on-demand after file edits (zero system-prompt prefix bloat).
type LSPServerConfig struct {
	Language   string        `json:"language" yaml:"language"`
	Binary     string        `json:"binary" yaml:"binary"`
	Args       []string      `json:"args,omitempty" yaml:"args,omitempty"`
	Extensions []string      `json:"extensions,omitempty" yaml:"extensions,omitempty"`
	Timeout    time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// LSPDiagnostic represents one scrubbed post-edit diagnostic reported by a language server.
type LSPDiagnostic struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Severity string `json:"severity"`
	Code     string `json:"code,omitempty"`
	Source   string `json:"source,omitempty"`
	Message  string `json:"message"`
}

// LSPDiagnosticsReport summarizes one deferred oap-lsp post-edit diagnostic pass.
type LSPDiagnosticsReport struct {
	Configured    bool            `json:"configured"`
	Server        string          `json:"server,omitempty"`
	SkippedReason string          `json:"skipped_reason,omitempty"`
	Diagnostics   []LSPDiagnostic `json:"diagnostics"`
	DurationMS    int64           `json:"duration_ms"`
}

// RunLSPDiagnostics runs optional post-edit JSON-RPC LSP diagnostics against a matching
// host-configured language server with bounded timeout, PGID teardown, minimal sanitized env,
// and SecretBackstop + Canary scanning. Cleanly skips when no server matches editedFiles.
func RunLSPDiagnostics(
	ctx context.Context,
	servers []LSPServerConfig,
	workDir string,
	editedFiles []string,
	backstop *security.SecretBackstop,
	canary *security.Canary,
) (LSPDiagnosticsReport, error) {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if len(servers) == 0 || len(editedFiles) == 0 {
		return LSPDiagnosticsReport{
			Configured:    false,
			SkippedReason: "no matching lsp server configured",
			Diagnostics:   []LSPDiagnostic{},
		}, nil
	}

	absWorkDir, err := filepath.Abs(strings.TrimSpace(workDir))
	if err != nil {
		return LSPDiagnosticsReport{}, security.InvalidInputError("cannot resolve lsp workdir")
	}
	root, err := os.OpenRoot(absWorkDir)
	if err != nil {
		return LSPDiagnosticsReport{}, security.PathDeniedError("cannot confine lsp workdir")
	}
	defer func() { _ = root.Close() }()

	selected, matchedFiles := matchLSPServer(servers, editedFiles)
	if selected == nil || len(matchedFiles) == 0 {
		return LSPDiagnosticsReport{
			Configured:    false,
			SkippedReason: "no configured lsp server matches edited file extensions",
			Diagnostics:   []LSPDiagnostic{},
		}, nil
	}

	if strings.TrimSpace(selected.Binary) == "" {
		return LSPDiagnosticsReport{
			Configured:    false,
			SkippedReason: "configured lsp binary is empty",
			Diagnostics:   []LSPDiagnostic{},
		}, nil
	}
	if _, err := exec.LookPath(selected.Binary); err != nil {
		return LSPDiagnosticsReport{
			Configured:    false,
			Server:        selected.Binary,
			SkippedReason: "configured lsp binary is not installed",
			Diagnostics:   []LSPDiagnostic{},
		}, nil
	}

	type openedDoc struct {
		rel  string
		uri  string
		lang string
		text string
	}
	docs := make([]openedDoc, 0, len(matchedFiles))
	for _, rel := range matchedFiles {
		cleanRel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(rel)))
		if cleanRel == "" || strings.HasPrefix(cleanRel, "/") || strings.Contains(cleanRel, "..") {
			continue
		}
		info, lerr := root.Lstat(cleanRel)
		if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		f, oerr := root.Open(cleanRel)
		if oerr != nil {
			continue
		}
		raw, rerr := io.ReadAll(io.LimitReader(f, maxLSPFileReadBytes+1))
		_ = f.Close()
		if rerr != nil || len(raw) > maxLSPFileReadBytes {
			continue
		}
		lang := strings.TrimSpace(selected.Language)
		if lang == "" {
			lang = strings.TrimPrefix(strings.ToLower(filepath.Ext(cleanRel)), ".")
		}
		docs = append(docs, openedDoc{
			rel:  cleanRel,
			uri:  pathToFileURI(filepath.Join(absWorkDir, filepath.FromSlash(cleanRel))),
			lang: lang,
			text: string(raw),
		})
	}
	if len(docs) == 0 {
		return LSPDiagnosticsReport{
			Configured:    true,
			Server:        selected.Binary,
			SkippedReason: "no readable regular edited files matched lsp server",
			Diagnostics:   []LSPDiagnostic{},
		}, nil
	}

	timeout := selected.Timeout
	if timeout <= 0 {
		timeout = defaultLSPTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(runCtx, selected.Binary, selected.Args...) //nolint:gosec // intentional host-configured LSP binary (2026-12-24)
	configureSignerProcessGroup(cmd)
	cmd.Dir = absWorkDir
	pathVal := os.Getenv("PATH")
	if strings.TrimSpace(pathVal) == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	cmd.Env = []string{
		"PATH=" + pathVal,
		"HOME=" + os.TempDir(),
		"TMPDIR=" + os.TempDir(),
	}

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return LSPDiagnosticsReport{}, security.PluginFailedError("cannot open lsp stdin pipe")
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return LSPDiagnosticsReport{}, security.PluginFailedError("cannot open lsp stdout pipe")
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderrBuf, max: 16 << 10}

	if err := cmd.Start(); err != nil {
		return LSPDiagnosticsReport{}, security.PluginFailedError("lsp server failed to start")
	}
	defer func() {
		_ = stdinPipe.Close()
		killSignerProcessGroup(cmd)
		_ = cmd.Wait()
	}()

	reader := bufio.NewReader(stdoutPipe)
	uriToRel := make(map[string]string, len(docs))
	for _, d := range docs {
		uriToRel[d.uri] = d.rel
	}
	collected := make([]LSPDiagnostic, 0)

	// 1. initialize
	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"processId": nil,
			"rootUri":   pathToFileURI(absWorkDir),
			"capabilities": map[string]any{
				"textDocument": map[string]any{
					"publishDiagnostics": map[string]any{},
					"diagnostic":         map[string]any{},
				},
			},
		},
	}
	if err := writeLSPMessage(stdinPipe, initReq); err != nil {
		return LSPDiagnosticsReport{}, security.PluginFailedError("failed to send lsp initialize")
	}
	if _, err := readLSPUntilResponse(reader, stdinPipe, 1, uriToRel, &collected); err != nil {
		return LSPDiagnosticsReport{}, security.PluginFailedError("failed to read lsp initialize response")
	}

	// 2. initialized notification
	if err := writeLSPMessage(stdinPipe, map[string]any{
		"jsonrpc": "2.0",
		"method":  "initialized",
		"params":  map[string]any{},
	}); err != nil {
		return LSPDiagnosticsReport{}, security.PluginFailedError("failed to send lsp initialized")
	}

	// 3. textDocument/didOpen + textDocument/diagnostic (capturing both pull & publishDiagnostics)
	nextID := 2
	for _, d := range docs {
		if err := writeLSPMessage(stdinPipe, map[string]any{
			"jsonrpc": "2.0",
			"method":  "textDocument/didOpen",
			"params": map[string]any{
				"textDocument": map[string]any{
					"uri":        d.uri,
					"languageId": d.lang,
					"version":    1,
					"text":       d.text,
				},
			},
		}); err != nil {
			break
		}
		diagID := nextID
		nextID++
		if err := writeLSPMessage(stdinPipe, map[string]any{
			"jsonrpc": "2.0",
			"id":      diagID,
			"method":  "textDocument/diagnostic",
			"params": map[string]any{
				"textDocument": map[string]any{"uri": d.uri},
			},
		}); err != nil {
			break
		}
		respMsg, rerr := readLSPUntilResponse(reader, stdinPipe, diagID, uriToRel, &collected)
		if rerr == nil && len(respMsg.Result) > 0 {
			appendPullDiagnostics(d.rel, respMsg.Result, &collected)
		}
	}

	// 4. shutdown + exit
	shutID := nextID
	_ = writeLSPMessage(stdinPipe, map[string]any{"jsonrpc": "2.0", "id": shutID, "method": "shutdown", "params": nil})
	_, _ = readLSPUntilResponse(reader, stdinPipe, shutID, uriToRel, &collected)
	_ = writeLSPMessage(stdinPipe, map[string]any{"jsonrpc": "2.0", "method": "exit", "params": nil})

	// Deduplicate, sort deterministically, and scan through SecretBackstop + Canary.
	scrubbed, err := sanitizeLSPDiagnostics(collected, backstop, canary)
	if err != nil {
		return LSPDiagnosticsReport{}, err
	}
	return LSPDiagnosticsReport{
		Configured:  true,
		Server:      selected.Binary,
		Diagnostics: scrubbed,
		DurationMS:  time.Since(start).Milliseconds(),
	}, nil
}

func matchLSPServer(servers []LSPServerConfig, editedFiles []string) (*LSPServerConfig, []string) {
	for i := range servers {
		srv := &servers[i]
		extSet := make(map[string]bool, len(srv.Extensions))
		for _, ext := range srv.Extensions {
			norm := strings.ToLower(strings.TrimSpace(ext))
			if norm != "" && !strings.HasPrefix(norm, ".") {
				norm = "." + norm
			}
			if norm != "" {
				extSet[norm] = true
			}
		}
		var matched []string
		for _, f := range editedFiles {
			if len(extSet) == 0 || extSet[strings.ToLower(filepath.Ext(strings.TrimSpace(f)))] {
				matched = append(matched, f)
			}
		}
		if len(matched) > 0 {
			return srv, matched
		}
	}
	return nil, nil
}

func pathToFileURI(absPath string) string {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}
	return u.String()
}

func writeLSPMessage(w io.Writer, msg any) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	hdr := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(body))
	if _, err := io.WriteString(w, hdr); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

type lspWireMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
}

func readLSPMessage(r *bufio.Reader) (lspWireMessage, error) {
	contentLen := -1
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return lspWireMessage{}, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if k, v, ok := strings.Cut(trimmed, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			n, perr := strconv.Atoi(strings.TrimSpace(v))
			if perr != nil || n < 0 || n > maxLSPMessageBytes {
				return lspWireMessage{}, errors.New("invalid lsp content-length")
			}
			contentLen = n
		}
	}
	if contentLen <= 0 {
		return lspWireMessage{}, errors.New("missing lsp content-length")
	}
	body := make([]byte, contentLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return lspWireMessage{}, err
	}
	var msg lspWireMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		return lspWireMessage{}, err
	}
	return msg, nil
}

func readLSPUntilResponse(r *bufio.Reader, w io.Writer, expectedID int, uriToRel map[string]string, collected *[]LSPDiagnostic) (lspWireMessage, error) {
	want := strconv.Itoa(expectedID)
	for attempts := 0; attempts < 64; attempts++ {
		msg, err := readLSPMessage(r)
		if err != nil {
			return lspWireMessage{}, err
		}
		if msg.Method == "textDocument/publishDiagnostics" && len(msg.Params) > 0 {
			appendPublishDiagnostics(msg.Params, uriToRel, collected)
			continue
		}
		// Handle server-to-client requests (e.g. client/registerCapability, workspace/configuration)
		// without confusing their numeric IDs with our own client request IDs!
		if msg.Method != "" && len(msg.ID) > 0 && w != nil {
			var parsedID any
			if uerr := json.Unmarshal(msg.ID, &parsedID); uerr == nil {
				_ = writeLSPMessage(w, map[string]any{
					"jsonrpc": "2.0",
					"id":      parsedID,
					"result":  nil,
				})
			}
			continue
		}
		if msg.Method == "" && len(msg.ID) > 0 && strings.Trim(strings.TrimSpace(string(msg.ID)), `"`) == want {
			return msg, nil
		}
	}
	return lspWireMessage{}, errors.New("lsp response id not observed within message bound")
}

type lspRawDiagnostic struct {
	Range struct {
		Start struct {
			Line      int `json:"line"`
			Character int `json:"character"`
		} `json:"start"`
	} `json:"range"`
	Severity int    `json:"severity"`
	Code     any    `json:"code"`
	Source   string `json:"source"`
	Message  string `json:"message"`
}

func appendPublishDiagnostics(params json.RawMessage, uriToRel map[string]string, out *[]LSPDiagnostic) {
	var p struct {
		URI         string             `json:"uri"`
		Diagnostics []lspRawDiagnostic `json:"diagnostics"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return
	}
	rel, ok := uriToRel[p.URI]
	if !ok || rel == "" {
		// Drop diagnostics targeting URIs outside the confined workspace editedFiles set.
		return
	}
	for _, d := range p.Diagnostics {
		*out = append(*out, mapRawLSPDiagnostic(rel, d))
	}
}

func appendPullDiagnostics(rel string, result json.RawMessage, out *[]LSPDiagnostic) {
	var r struct {
		Items []lspRawDiagnostic `json:"items"`
	}
	if err := json.Unmarshal(result, &r); err != nil {
		return
	}
	for _, d := range r.Items {
		*out = append(*out, mapRawLSPDiagnostic(rel, d))
	}
}

func mapRawLSPDiagnostic(rel string, d lspRawDiagnostic) LSPDiagnostic {
	sev := "info"
	switch d.Severity {
	case 1:
		sev = "error"
	case 2:
		sev = "warning"
	case 3:
		sev = "info"
	case 4:
		sev = "hint"
	}
	codeStr := ""
	if d.Code != nil {
		codeStr = fmt.Sprint(d.Code)
	}
	return LSPDiagnostic{
		File:     rel,
		Line:     d.Range.Start.Line + 1,
		Column:   d.Range.Start.Character + 1,
		Severity: sev,
		Code:     codeStr,
		Source:   strings.TrimSpace(d.Source),
		Message:  strings.TrimSpace(d.Message),
	}
}

func sanitizeLSPDiagnostics(in []LSPDiagnostic, backstop *security.SecretBackstop, canary *security.Canary) ([]LSPDiagnostic, error) {
	seen := make(map[string]bool, len(in))
	out := make([]LSPDiagnostic, 0, len(in))
	for _, d := range in {
		if len(out) >= maxLSPDiagnosticsOut {
			break
		}
		if canary != nil {
			if err := canary.Scan([]byte(d.File + " " + d.Source + " " + d.Code + " " + d.Message)); err != nil {
				return nil, err
			}
		}
		if backstop != nil {
			if err := backstop.Check([]byte(d.Message)); err != nil {
				d.Message = "[REDACTED_BY_SECRET_BACKSTOP]"
			}
			if err := backstop.Check([]byte(d.Code)); err != nil {
				d.Code = "[REDACTED]"
			}
			if err := backstop.Check([]byte(d.Source)); err != nil {
				d.Source = "[REDACTED]"
			}
			if err := backstop.Check([]byte(d.File)); err != nil {
				d.File = "[REDACTED]"
			}
		}
		key := fmt.Sprintf("%s:%d:%d:%s:%s", d.File, d.Line, d.Column, d.Severity, d.Message)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Column < out[j].Column
	})
	return out, nil
}
