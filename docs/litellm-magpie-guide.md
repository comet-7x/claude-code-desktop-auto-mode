# LiteLLM + Magpie Guide (`>= 1.108.0 LTS`)

This guide covers the primary recommended setup using **LiteLLM Proxy** in front of **Magpie** (`127.0.0.1:3425`).

## 1. Install or Upgrade LiteLLM Proxy

LiteLLM added `safeguards_classifier_model` in `v1.107.0` and hardened it in the `v1.108.0 LTS` line (`v1.114.0+` adds prompt & transcript budget tuning knobs):

```bash
uv tool install --upgrade "litellm[proxy,extra-proxy]>=1.108.0"
# or:
pip install -U "litellm[proxy,extra-proxy]>=1.108.0"

litellm --version
```

Check with `cam doctor --engine litellm` that your binary meets `>= 1.107.0` (`>= 1.108.0` recommended).

## 2. Generate & Validate `~/.config/litellm/config.yaml`

```bash
cam init --engine litellm
cam validate --engine litellm
```

Critical rules checked by `cam validate`:
- `general_settings.safeguards_classifier_model` **must match one `model_name` in `model_list` verbatim**. Any typo causes LiteLLM to return `status.type = "unsupported"`.
- Models targeting Magpie's OpenAI-compatible `/v1` endpoint (`http://127.0.0.1:3425/v1`) should keep the `openai/` prefix inside `litellm_params.model` (for example, `openai/gpt-5`).
- Pick a fast classifier model so single-turn classification stays well below Claude's 30-second timeout.

## 3. Run & Verify

Start foreground (`cam start --engine litellm`) or install as a macOS LaunchAgent (`cam service install --engine litellm`), then verify end-to-end:

```bash
lsof -nP -iTCP:4000 -sTCP:LISTEN
cam doctor --engine litellm
cam verify --both
```

> **Proxy Environment Note (`ALL_PROXY` / `socksio`):** If your shell exports SOCKS/HTTP proxy variables, `litellm` fails with `ImportError: Using SOCKS proxy, but the 'socksio' package is not installed` unless `socksio` is installed or proxy variables are cleared. `cam start --engine litellm` and `cam service install` automatically strip/clear proxy variables for loopback-only configs. If running `litellm` manually or targeting non-loopback endpoints via SOCKS, either clear proxy variables for the command (`env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u SOCKS_PROXY -u http_proxy -u https_proxy -u all_proxy -u socks_proxy ...`) or install `socksio` (`uv tool install --force --with socksio "litellm[proxy]>=1.108.0"`).
