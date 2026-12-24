# Reference `oap.plugin.v1` Plugins

Stdlib-only Python 3 examples demonstrating all three host-controlled out-of-process JSON-over-stdio plugin contracts without adding cloud SDKs to core `oap`.

## 1. Three-way benchmark scorer (`verify-scorer/oap-verify.py`)

Evaluates clean-room replay diffs and returns `PASS`, `AMBIGUOUS` (routing to an `accountability` gate), or `FAIL`:

```bash
oap bench replay \
  --run <run-id> \
  --variants variants.yaml \
  --scorer-cmd python3 \
  --scorer-cmd ./examples/plugins/verify-scorer/oap-verify.py \
  --scorer-pass-env OAP_VERIFY_MAX_DIFF_LINES
```

## 2. External sandbox runner (`command-runner/runner.py`)

Template for MicroVM or remote job schedulers implementing `prepare`, `start`, `exec`, `extract_diff`, and `destroy`. `extract_diff` validates `work_dir` and intentionally returns `""` so the host `CommandRunner` extracts diffs from host-owned `.git` metadata instead of trusting agent-writable `.git` files inside `work_dir`:

```bash
oap run \
  --repo . \
  --runner command \
  --runner-cmd python3 \
  --runner-cmd ./examples/plugins/command-runner/runner.py \
  -- python3 agent.py
```

## 3. External proxy auth-signer (`auth-signer/signer.py`)

Computes host-side HMAC-SHA256 signatures from `OAP_SIGNER_SECRET` (never exposed inside containers) for custom provider gateways configured in `oap.yaml`:

```yaml
providers:
  signed-gateway:
    kind: openai-compat
    base_url: https://gateway.example.com
    allowed_paths:
      - POST /v1/chat/completions
    signer:
      command: ["python3", "./examples/plugins/auth-signer/signer.py"]
      timeout: 5s
```

## 4. ProofRig `PR-01..03` held-out fault scorer (`oap-score-proofrig/oap-score-proofrig.py`)

Invokes `proofrig eval` strictly offline (`--network=none --pull=never`) against withheld fault-schedule packs (`PR-01..03`), validates the emitted `run-record/v1` schema, and maps results fail-closed to `PASS`, `AMBIGUOUS` (routing to an accountability gate), or `FAIL`:

```bash
oap bench replay \
  --run <run-id> \
  --variants variants.yaml \
  --scorer-cmd python3 \
  --scorer-cmd ./examples/plugins/oap-score-proofrig/oap-score-proofrig.py \
  --scorer-pass-env PROOFRIG_BIN,PROOFRIG_PACK,PROOFRIG_SCENARIO_ID,PROOFRIG_TIMEOUT_S
```
