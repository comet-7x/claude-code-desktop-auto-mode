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

1. **Client boundary**: Constant-time comparison (`hmac.compare_digest`) against `master_key` via `x-api-key` or `Authorization: Bearer`. Client `master_key` is stripped before forwarding to Magpie.
2. **Classifier prompt-injection hardening**: Conversation transcript and proposed tool arguments are wrapped in `<untrusted_transcript>` and `<untrusted_tool_calls>` delimiters; tool outputs are clipped to `tool_result_char_limit` (default `500` chars).
3. **Config & logs**: Generated configs use `0600` permissions; `cam service logs` redacts bearer tokens and `sk-*` keys before printing.
