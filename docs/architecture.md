# Architecture & Safeguard Wire Protocol

## 1. Request Topology

```text
Claude Desktop / Claude Code (Auto Mode + Server-side checks enabled)
        │  POST http://127.0.0.1:4000/v1/messages
        │  anthropic-beta: dangerous-tool-use-2026-09-03
        │  body.safeguards: [{"type": "dangerous_tool_use", ...}]
        ▼
Local Safeguard Gateway (127.0.0.1:4000)
   ├── Engine A (Recommended): LiteLLM Proxy >= 1.108.0 LTS
   └── Engine B (Zero-LiteLLM): Built-in Python Sidecar
        │
        ├─► Forward primary completion ──► Magpie (127.0.0.1:3425) ──► External Model
        │
        └─► If response contains tool_use without native safeguard_results:
            Run classifier call (transcript + tool outputs clipped to 500 chars)
            ──► Inject compliant safeguard_results (JSON body or SSE message_delta)
```

## 2. Safeguard Wire Contract

### Incoming Client Request
- Header: `anthropic-beta` includes `dangerous-tool-use-2026-09-03`.
- Body:
  ```json
  {
    "safeguards": [
      {
        "type": "dangerous_tool_use",
        "classifier_context": {
          "v": 1,
          "permission_mode": "auto"
        }
      }
    ]
  }
  ```

### Outgoing Response (Non-Streaming)
Top-level `safeguard_results` array:
```json
{
  "safeguard_results": [
    {
      "type": "dangerous_tool_use",
      "status": {
        "type": "available",
        "tool_uses": {
          "toolu_01abc": {
            "type": "evaluated",
            "outcome": "not_flagged"
          }
        }
      }
    }
  ]
}
```

### Outgoing Response (Streaming SSE)
During streaming, `content_block_start`, `content_block_delta`, and `content_block_stop` frames pass through immediately. The Sidecar intercepts `event: message_delta`, evaluates any accumulated `tool_use` blocks, and injects `delta.safeguard_results`:
```text
event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use","safeguard_results":[...]},"usage":{"output_tokens":42}}
```

## 3. Why `cam verify` Matters After the First Tool Turn

Before the first tool-calling round-trip finishes, Claude Desktop `/status` can optimistically display `Auto mode server: Enabled`. Only after a response containing `safeguard_results` returns does Claude verify whether the gateway actually supports server-side evaluation.

Common silent failures caught by `cam verify`:
- `safeguards_classifier_model` does not exactly match any `model_name` in LiteLLM `model_list` -> returns `status.type = "unsupported"`.
- Classifier model exceeds Claude's 30s timeout -> returns `unavailable` or skips verification.
- Missing `safeguard_results` field in `message_delta` during SSE streaming.

## 4. Security Boundaries in the Built-in Sidecar

1. **Client boundary**: Fail-closed auth requires a non-empty `master_key` (unless `allow_unauthenticated: true` is explicitly configured) using constant-time `hmac.compare_digest`. Inbound `x-api-key` and `Authorization` headers are always stripped before forwarding upstream. Request bodies are bounded (`10 MiB` default, `413` on excess) and concurrent requests / RPM are bounded (`429` on excess).
2. **Deterministic rules + prompt-injection boundary**: High-risk patterns (destructive root `rm`, disk formatting, pipe-to-shell RCE, credential exfiltration, security control tampering, force-push to main/master) are flagged deterministically before any LLM call. Remaining calls wrap untrusted transcript and tool arguments in `<untrusted_transcript>` / `<untrusted_tool_calls>` delimiters with `tool_result` clipped to `500` chars. **Note:** Prompt-based LLM classification in the Sidecar is not an equivalent substitute for Anthropic's native safeguard classifier and should not be treated as a standalone strong security boundary; Sidecar defaults to fail-closed `fail_mode: flag`.
3. **Config & logs**: Generated configs use `0600` permissions; loopback clients disable env proxy inheritance independently per upstream/classifier URL; `cam service logs` redacts bearer tokens and `sk-*` keys.
