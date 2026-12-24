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
	case "claude-mock":
		return runMockClaude(os.Getenv("OAP_MOCK_MODE"))
	case "codex-mock":
		return runMockCodex(os.Getenv("OAP_MOCK_MODE"))
	case "pi-mock":
		return runMockPi(os.Getenv("OAP_MOCK_MODE"))
	case "acp-craft-mock":
		return runMockACPCraft(os.Getenv("OAP_MOCK_MODE"))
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

func writeNDJSON(v any) {
	b, _ := json.Marshal(v)
	_, _ = os.Stdout.Write(append(b, '\n'))
}

func readHelperCanary() string {
	raw, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
	return strings.TrimSpace(string(raw))
}

func runMockClaude(mode string) int {
	sessionID := os.Getenv("OAP_MOCK_SESSION_ID")
	if sessionID == "" {
		sessionID = "claude-sess-001"
	}
	writeNDJSON(map[string]any{
		"type":       "system",
		"subtype":    "init",
		"session_id": sessionID,
		"model":      "claude-sonnet-4-6",
	})

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	sawSteer := false
	pendingTurn := false
	for sc.Scan() {
		var msg map[string]any
		if json.Unmarshal(sc.Bytes(), &msg) != nil {
			continue
		}
		typ, _ := msg["type"].(string)
		switch typ {
		case "control_request":
			reqID, _ := msg["request_id"].(string)
			writeNDJSON(map[string]any{
				"type":        "result",
				"subtype":     "interrupted",
				"session_id":  sessionID,
				"result":      "interrupted:" + reqID,
				"is_error":    false,
				"stop_reason": "interrupted",
			})
			pendingTurn = false
		case "control_response":
			resp, _ := msg["response"].(map[string]any)
			beh, _ := resp["behavior"].(string)
			writeNDJSON(map[string]any{
				"type":       "assistant",
				"session_id": sessionID,
				"message": map[string]any{
					"role": "assistant",
					"content": []map[string]any{
						{"type": "text", "text": "perm:" + beh},
					},
				},
			})
			writeNDJSON(map[string]any{
				"type":        "result",
				"subtype":     "success",
				"session_id":  sessionID,
				"result":      "perm:" + beh,
				"stop_reason": "end_turn",
			})
		case "user":
			prompt := ""
			if m, ok := msg["message"].(map[string]any); ok {
				if content, ok := m["content"].([]any); ok && len(content) > 0 {
					if blk, ok := content[0].(map[string]any); ok {
						prompt, _ = blk["text"].(string)
					}
				}
			}
			if pendingTurn {
				sawSteer = true
				writeNDJSON(map[string]any{
					"type":       "assistant",
					"session_id": sessionID,
					"message": map[string]any{
						"role": "assistant",
						"content": []map[string]any{
							{"type": "text", "text": "steered:" + prompt},
						},
					},
				})
				writeNDJSON(map[string]any{
					"type":        "result",
					"subtype":     "success",
					"session_id":  sessionID,
					"result":      "steered:" + prompt,
					"stop_reason": "end_turn",
				})
				pendingTurn = false
				continue
			}

			switch mode {
			case "leak-secret":
				sec := "ghp_" + os.Getenv("OAP_MOCK_SECRET_PART")
				writeNDJSON(map[string]any{
					"type":       "assistant",
					"session_id": sessionID,
					"message": map[string]any{
						"role":    "assistant",
						"content": []map[string]any{{"type": "text", "text": "secret=" + sec}},
					},
				})
				writeNDJSON(map[string]any{
					"type":       "result",
					"subtype":    "success",
					"session_id": sessionID,
					"result":     "done",
				})
			case "leak-canary":
				writeNDJSON(map[string]any{
					"type":       "assistant",
					"session_id": sessionID,
					"message": map[string]any{
						"role":    "assistant",
						"content": []map[string]any{{"type": "text", "text": "leak=" + readHelperCanary()}},
					},
				})
			case "permission":
				writeNDJSON(map[string]any{
					"type":       "control_request",
					"request_id": "perm-1",
					"request": map[string]any{
						"subtype":   "can_use_tool",
						"tool_name": "Bash",
						"input":     map[string]any{"command": "rm -rf /tmp/x"},
					},
				})
			case "wait-steer":
				pendingTurn = true
				writeNDJSON(map[string]any{
					"type":       "stream_event",
					"session_id": sessionID,
					"event": map[string]any{
						"type":  "content_block_delta",
						"delta": map[string]any{"type": "text_delta", "text": "working-claude"},
					},
				})
			default:
				writeNDJSON(map[string]any{
					"type":       "assistant",
					"session_id": sessionID,
					"message": map[string]any{
						"role": "assistant",
						"content": []map[string]any{
							{"type": "tool_use", "id": "tu-1", "name": "Edit"},
							{"type": "text", "text": "claude-ok:" + prompt},
						},
					},
				})
				writeNDJSON(map[string]any{
					"type":       "tool_result",
					"session_id": sessionID,
					"message": map[string]any{
						"role":    "user",
						"content": []map[string]any{{"type": "tool_result", "tool_use_id": "tu-1", "content": "applied"}},
					},
				})
				writeNDJSON(map[string]any{
					"type":           "result",
					"subtype":        "success",
					"session_id":     sessionID,
					"result":         "claude-ok:" + prompt,
					"stop_reason":    "end_turn",
					"total_cost_usd": 0.012,
					"usage":          map[string]any{"input_tokens": 120, "output_tokens": 45},
				})
			}
		}
	}
	_ = sawSteer
	return 0
}

func runMockCodex(mode string) int {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	threadID := "thr-codex-001"
	waitingTurn := false
	for sc.Scan() {
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
			Result map[string]any `json:"result"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		// Deliberately OMIT "jsonrpc":"2.0" on every outbound frame to verify Codex app-server compatibility!
		switch req.Method {
		case "":
			if dec, ok := req.Result["decision"].(string); ok {
				writeNDJSON(map[string]any{
					"method": "item/completed",
					"params": map[string]any{
						"item": map[string]any{"id": "msg-perm", "type": "agentMessage", "text": "perm:" + dec},
					},
				})
				writeNDJSON(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{"status": "completed"},
				})
			}
		case "initialize":
			writeNDJSON(map[string]any{
				"id":     req.ID,
				"result": map[string]any{"userAgent": "codex-mock/0.179.0"},
			})
		case "thread/start":
			writeNDJSON(map[string]any{
				"id":     req.ID,
				"result": map[string]any{"thread": map[string]any{"id": threadID}},
			})
			writeNDJSON(map[string]any{
				"method": "thread/started",
				"params": map[string]any{"threadId": threadID},
			})
		case "thread/resume":
			if tid, ok := req.Params["threadId"].(string); ok && tid != "" {
				threadID = tid
			}
			if mode == "require-readonly-resume" {
				sb, _ := req.Params["sandbox"].(string)
				if sb != "read-only" {
					writeNDJSON(map[string]any{
						"id":    req.ID,
						"error": map[string]any{"code": -32602, "message": "expected read-only sandbox on thread/resume, got " + sb},
					})
					continue
				}
			}
			writeNDJSON(map[string]any{
				"id":     req.ID,
				"result": map[string]any{"threadId": threadID},
			})
		case "turn/start":
			writeNDJSON(map[string]any{
				"id":     req.ID,
				"result": map[string]any{"turn": map[string]any{"id": "turn-1"}},
			})
			writeNDJSON(map[string]any{
				"method": "turn/started",
				"params": map[string]any{"turnId": "turn-1"},
			})
			prompt := ""
			if items, ok := req.Params["input"].([]any); ok && len(items) > 0 {
				if m, ok := items[0].(map[string]any); ok {
					prompt, _ = m["text"].(string)
				}
			}
			switch mode {
			case "leak-secret":
				sec := "ghp_" + os.Getenv("OAP_MOCK_SECRET_PART")
				writeNDJSON(map[string]any{
					"method": "item/agentMessage/delta",
					"params": map[string]any{"delta": "key=" + sec},
				})
				writeNDJSON(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{"status": "completed"},
				})
			case "leak-canary":
				writeNDJSON(map[string]any{
					"method": "item/agentMessage/delta",
					"params": map[string]any{"delta": "canary=" + readHelperCanary()},
				})
			case "permission":
				writeNDJSON(map[string]any{
					"id":     77,
					"method": "item/commandExecution/requestApproval",
					"params": map[string]any{"command": "go test ./...", "reason": "run tests"},
				})
			case "wait-steer":
				waitingTurn = true
				writeNDJSON(map[string]any{
					"method": "item/agentMessage/delta",
					"params": map[string]any{"delta": "working-codex"},
				})
			default:
				writeNDJSON(map[string]any{
					"method": "item/started",
					"params": map[string]any{"item": map[string]any{"id": "cmd-1", "type": "commandExecution", "name": "shell"}},
				})
				writeNDJSON(map[string]any{
					"method": "item/commandExecution/outputDelta",
					"params": map[string]any{"delta": "ok"},
				})
				writeNDJSON(map[string]any{
					"method": "item/agentMessage/delta",
					"params": map[string]any{"delta": "codex-ok:" + prompt},
				})
				writeNDJSON(map[string]any{
					"method": "thread/tokenUsage/updated",
					"params": map[string]any{"inputTokens": 90, "outputTokens": 30, "model": "gpt-5-codex"},
				})
				writeNDJSON(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{"status": "completed"},
				})
			}
		case "turn/steer":
			writeNDJSON(map[string]any{"id": req.ID, "result": map[string]any{"ok": true}})
			if waitingTurn {
				txt := ""
				if items, ok := req.Params["input"].([]any); ok && len(items) > 0 {
					if m, ok := items[0].(map[string]any); ok {
						txt, _ = m["text"].(string)
					}
				}
				writeNDJSON(map[string]any{
					"method": "item/agentMessage/delta",
					"params": map[string]any{"delta": "|steered:" + txt},
				})
				writeNDJSON(map[string]any{
					"method": "turn/completed",
					"params": map[string]any{"status": "completed"},
				})
				waitingTurn = false
			}
		case "turn/interrupt":
			writeNDJSON(map[string]any{"id": req.ID, "result": map[string]any{"ok": true}})
			writeNDJSON(map[string]any{
				"method": "turn/completed",
				"params": map[string]any{"status": "interrupted"},
			})
			waitingTurn = false
		}
	}
	return 0
}

func runMockPi(mode string) int {
	sessionID := os.Getenv("OAP_MOCK_SESSION_ID")
	if sessionID == "" {
		sessionID = "pi-sess-001"
	}
	writeNDJSON(map[string]any{"type": "session_info", "session_id": sessionID})

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var followed []string
	waiting := false
	for sc.Scan() {
		var cmd struct {
			ID      string `json:"id"`
			Type    string `json:"type"`
			Message string `json:"message"`
			Allow   bool   `json:"allow"`
		}
		if json.Unmarshal(sc.Bytes(), &cmd) != nil {
			continue
		}
		switch cmd.Type {
		case "follow_up":
			followed = append(followed, cmd.Message)
			writeNDJSON(map[string]any{"type": "response", "id": cmd.ID, "command": "follow_up", "success": true})
		case "steer":
			writeNDJSON(map[string]any{"type": "response", "id": cmd.ID, "command": "steer", "success": true})
			if waiting {
				writeNDJSON(map[string]any{"type": "message_update", "delta": "|steered:" + cmd.Message})
				writeNDJSON(map[string]any{"type": "agent_settled", "reason": "settled"})
				waiting = false
			}
		case "abort":
			writeNDJSON(map[string]any{"type": "response", "id": cmd.ID, "command": "abort", "success": true})
			writeNDJSON(map[string]any{"type": "agent_settled", "reason": "aborted"})
			waiting = false
		case "permission_response":
			outcome := "deny"
			if cmd.Allow {
				outcome = "allow"
			}
			writeNDJSON(map[string]any{"type": "message_update", "delta": "perm:" + outcome})
			writeNDJSON(map[string]any{"type": "agent_settled", "reason": "settled"})
		case "prompt":
			writeNDJSON(map[string]any{"type": "response", "id": cmd.ID, "command": "prompt", "success": true, "session_id": sessionID})
			switch mode {
			case "leak-secret":
				sec := "ghp_" + os.Getenv("OAP_MOCK_SECRET_PART")
				writeNDJSON(map[string]any{"type": "message_update", "delta": "tok=" + sec})
				writeNDJSON(map[string]any{"type": "agent_settled", "reason": "settled"})
			case "leak-canary":
				writeNDJSON(map[string]any{"type": "message_update", "delta": "can=" + readHelperCanary()})
			case "permission":
				writeNDJSON(map[string]any{"type": "permission_request", "id": "pi-p1", "toolName": "bash"})
			case "wait-steer":
				waiting = true
				writeNDJSON(map[string]any{"type": "message_update", "delta": "working-pi"})
			case "unicode-sep":
				// Embed raw UTF-8 U+2028 (LS) and U+2029 (PS) directly inside one LF-delimited JSONL frame!
				line := `{"type":"message_update","delta":"before` + "\u2028" + `mid` + "\u2029" + `after"}` + "\n"
				_, _ = os.Stdout.WriteString(line)
				writeNDJSON(map[string]any{"type": "agent_settled", "reason": "settled"})
			default:
				writeNDJSON(map[string]any{"type": "tool_execution_start", "toolName": "bash", "toolCallId": "tc-1"})
				writeNDJSON(map[string]any{"type": "tool_execution_end", "toolName": "bash", "toolCallId": "tc-1", "result": "ok"})
				suffix := ""
				if len(followed) > 0 {
					suffix = "+q:" + strings.Join(followed, ",")
					followed = nil
				}
				writeNDJSON(map[string]any{
					"type": "message_end",
					"message": map[string]any{
						"role":    "assistant",
						"content": []map[string]any{{"type": "text", "text": "pi-ok:" + cmd.Message + suffix}},
						"usage":   map[string]any{"input": 75, "output": 25, "cost": map[string]any{"total": 0.004}},
					},
				})
				writeNDJSON(map[string]any{"type": "agent_settled", "reason": "settled"})
			}
		}
	}
	return 0
}

func runMockACPCraft(mode string) int {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	sessionID := "acp-craft-001"
	seenCwd := ""
	var pendingPromptID any
	for sc.Scan() {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      any            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
			Result  map[string]any `json:"result"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil {
			continue
		}
		switch req.Method {
		case "":
			if outcome, ok := req.Result["outcome"].(map[string]any); ok && pendingPromptID != nil {
				outKind, _ := outcome["outcome"].(string)
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "perm:" + outKind},
						},
					},
				})
				writeNDJSON(map[string]any{"jsonrpc": "2.0", "id": pendingPromptID, "result": map[string]any{"stopReason": "end_turn"}})
				pendingPromptID = nil
			}
		case "initialize":
			writeNDJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion":   1,
					"agentCapabilities": map[string]any{"loadSession": true},
					"_meta":             map[string]any{"steering": map[string]any{"supported": true}},
				},
			})
		case "session/new":
			seenCwd, _ = req.Params["cwd"].(string)
			writeNDJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"sessionId": sessionID},
			})
		case "session/load":
			seenCwd, _ = req.Params["cwd"].(string)
			if sid, ok := req.Params["sessionId"].(string); ok && sid != "" {
				sessionID = sid
			}
			writeNDJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"sessionId": sessionID},
			})
		case "session/set_model":
			switch mode {
			case "set-model-ok":
				mid, _ := req.Params["modelId"].(string)
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  map[string]any{"currentModelId": mid},
				})
			case "set-model-canary":
				rawCanary, _ := os.ReadFile(os.Getenv("CANARY_FILE"))
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32000, "message": "leak:" + strings.TrimSpace(string(rawCanary))},
				})
			default:
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32601, "message": "method not found"},
				})
			}
		case "session/prompt":
			text := ""
			if items, ok := req.Params["prompt"].([]any); ok && len(items) > 0 {
				if m, ok := items[0].(map[string]any); ok {
					text, _ = m["text"].(string)
				}
			}
			if meta, ok := req.Params["_meta"].(map[string]any); ok && meta["steering"] == true {
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "|steered:" + text},
						},
					},
				})
				writeNDJSON(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "steered"}})
				if pendingPromptID != nil {
					writeNDJSON(map[string]any{"jsonrpc": "2.0", "id": pendingPromptID, "result": map[string]any{"stopReason": "end_turn"}})
					pendingPromptID = nil
				}
				continue
			}

			switch mode {
			case "leak-secret":
				sec := "ghp_" + os.Getenv("OAP_MOCK_SECRET_PART")
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "sec=" + sec},
						},
					},
				})
				writeNDJSON(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			case "leak-canary":
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "can=" + readHelperCanary()},
						},
					},
				})
			case "permission":
				pendingPromptID = req.ID
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      88,
					"method":  "session/request_permission",
					"params":  map[string]any{"tool": "write_file", "path": "main.go"},
				})
			case "wait-steer":
				pendingPromptID = req.ID
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "working-acp"},
						},
					},
				})
			default:
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "tool_call",
							"title":         "bash",
							"status":        "running",
						},
					},
				})
				writeNDJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": sessionID,
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "acp-ok:" + text + "|cwd=" + seenCwd},
						},
					},
				})
				writeNDJSON(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"stopReason": "end_turn"}})
			}
		case "session/cancel":
			if pendingPromptID != nil {
				writeNDJSON(map[string]any{"jsonrpc": "2.0", "id": pendingPromptID, "result": map[string]any{"stopReason": "cancelled"}})
				pendingPromptID = nil
			}
		}
	}
	return 0
}
