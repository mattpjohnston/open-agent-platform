package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	os.Exit(runHarnessHelper(os.Getenv("OAP_TEST_HARNESS_HELPER")))
}

func runHarnessHelper(mode string) int {
	switch mode {
	case "exec-stream":
		fmt.Println("line-1-ok")
		fmt.Fprintln(os.Stderr, "stderr-warn-1")
		if s := os.Getenv("INJECT_SECRET"); s != "" {
			fmt.Println("secret=" + s)
		}
		if c := os.Getenv("INJECT_CANARY"); c != "" {
			fmt.Println("canary=" + c)
		}
		if p := os.Getenv("OAP_PROMPT"); p != "" {
			fmt.Println("prompt=" + p)
		}
		return 0
	case "exec-interactive":
		fmt.Println("ready")
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			txt := sc.Text()
			fmt.Println("echo:" + txt)
			if txt == "quit" {
				return 0
			}
		}
		return 0
	case "exec-sleep":
		fmt.Println("sleeping")
		time.Sleep(30 * time.Second)
		return 0
	case "exec-flood":
		for i := range 320 {
			fmt.Printf("flood-line-%d\n", i)
		}
		time.Sleep(15 * time.Second)
		return 0
	case "acp-agent":
		return runMockACPAgent(os.Getenv("OAP_ACP_MODE"))
	default:
		return 2
	}
}

func runMockACPAgent(behavior string) int {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	writeMsg := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}

	turn := 0
	for sc.Scan() {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      any            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
			Error   *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		switch req.Method {
		case "":
			if behavior == "agent-request" && fmt.Sprintf("%v", req.ID) == "99" && req.Error != nil && req.Error.Code == -32601 {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "handled-32601"},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": float64(3), "result": map[string]any{"stopReason": "end_turn"}})
			}
		case "initialize":
			if behavior == "flood-stderr-init-fail" {
				for i := range 320 {
					fmt.Fprintf(os.Stderr, "hs-flood-%d\n", i)
				}
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "init denied"},
				})
				return 0
			}
			if behavior == "flood-stderr-then-succeed" {
				for i := range 300 {
					fmt.Fprintf(os.Stderr, "hs-ok-flood-%d\n", i)
				}
			}
			if behavior == "oversized-init" {
				_, _ = os.Stdout.WriteString(strings.Repeat("x", 1200*1024))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "oversized-init-canary-boundary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				tok := strings.TrimSpace(string(canaryRaw))
				_, _ = os.Stdout.WriteString(strings.Repeat("x", 1024*1024-8) + tok + strings.Repeat("y", 64))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "handshake-stderr-canary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				fmt.Fprintln(os.Stderr, "leaked: "+strings.TrimSpace(string(canaryRaw)))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "handshake-escaped-notif-canary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				tok := strings.TrimSpace(string(canaryRaw))
				escaped := `\u006f` + tok[1:]
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-pre","update":{"sessionUpdate":"%s","status":"ok"}}}`+"\n", escaped)
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "handshake-flood-stderr-and-stdout-canary" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				for i := range 300 {
					fmt.Fprintf(os.Stderr, "hs-canary-flood-%d\n", i)
				}
				_, _ = fmt.Fprintln(os.Stdout, strings.TrimSpace(string(canaryRaw)))
				time.Sleep(10 * time.Second)
				return 0
			}
			if behavior == "bad-json" {
				fmt.Println("not-valid-json")
				return 0
			}
			if behavior == "init-error" {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32001, "message": "init denied"},
				})
				return 0
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": 1},
			})
		case "session/new":
			if behavior == "missing-session" {
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  map[string]any{},
				})
				return 0
			}
			if behavior == "leak-escaped-canary-session" {
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				tok := strings.TrimSpace(string(canaryRaw))
				escaped := `\u006f` + tok[1:]
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","id":%v,"result":{"sessionId":"%s"}}`+"\n", req.ID, escaped)
				return 0
			}
			writeMsg(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"sessionId": "sess-123"},
			})
			if behavior == "ignore-stdin" {
				time.Sleep(15 * time.Second)
				return 0
			}
		case "session/prompt":
			turn++
			fmt.Fprintf(os.Stderr, "acp-stderr-turn-%d\n", turn)
			switch behavior {
			case "leak-escaped-canary-update":
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				tok := strings.TrimSpace(string(canaryRaw))
				escaped := `\u006f` + tok[1:]
				_, _ = fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-123","update":{"sessionUpdate":"%s","status":"ok","content":{"type":"text","text":"innocent"}}}}`+"\n", escaped)
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "agent-request":
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"id":      99,
					"method":  "session/request_permission",
					"params":  map[string]any{"tool": "bash"},
				})
			case "leak-canary":
				canaryRaw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "oops " + strings.TrimSpace(string(canaryRaw))},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "leak-secret":
				sec := "ghp_" + "ABCDEF1234567890" + "abcdefghijklmnopqr"
				if part := os.Getenv("OAP_ACP_SECRET_PART"); part != "" {
					sec = "ghp_" + part
				}
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "key=" + sec},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "wait-cancel":
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "working..."},
						},
					},
				})
			default:
				text := "prompt"
				if items, ok := req.Params["prompt"].([]any); ok && len(items) > 0 {
					if m, ok := items[0].(map[string]any); ok {
						if s, ok := m["text"].(string); ok {
							text = s
						}
					}
				}
				writeMsg(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "sess-123",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": fmt.Sprintf("turn-%d:%s", turn, text)},
						},
					},
				})
				writeMsg(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			}
		case "session/cancel":
			if marker := os.Getenv("CANCEL_MARKER"); marker != "" {
				_ = os.WriteFile(marker, []byte("cancelled"), 0o600)
			}
			return 0
		}
	}
	return 0
}
