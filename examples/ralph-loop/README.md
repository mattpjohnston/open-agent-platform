# Minimal Ralph Loop Example

`ralph.py` is a self-contained coding loop written solely with Python 3 standard library modules (zero OAP imports, zero third-party packages). It proves any off-the-shelf HTTP client runs unmodified inside an offline `oap` sandbox through the `oap shim` loopback proxy.

## Usage inside `oap run`

```bash
oap run --image python:3.13-slim --prompt "Create hello.txt with greeting" \
  -- python3 examples/ralph-loop/ralph.py --verify "test -s hello.txt"
```

## Contract

1. Reads `OPENAI_BASE_URL` and placeholder `OPENAI_API_KEY` injected by `oap shim`.
2. Reads `OAP_PROMPT` or `--task` and sends iterative chat completions to `$OPENAI_BASE_URL/chat/completions`.
3. Writes returned relative file edits strictly inside the workspace root (rejecting `..`, `.git/`, `.mcp.json`, and symlinks).
4. Optionally executes `--verify` after each iteration until verification succeeds and `done` is `true`, or fails cleanly at `--max-iters`.
