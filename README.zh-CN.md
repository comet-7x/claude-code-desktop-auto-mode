# claude-code-desktop-auto-mode

> 让 **Claude Desktop** 与 **Claude Code** 在通过 **Magpie**（`127.0.0.1:3425`）接入外部非 Claude 模型时，继续正常使用 **Auto Mode**——彻底消除 **2027 年 2 月 16 日**内置检查停用提示与 300 秒卡死问题。

[English](README.md) | 简体中文

---

## 背景与解决的问题

在 macOS 上将 Claude Desktop / Claude Code（Auto Mode）通过 Magpie 路由到 GPT、Gemini、GLM、Kimi 等外部模型时，会遇到一个协议层冲突：

1. Claude 客户端会在 `POST /v1/messages` 中附带请求头 `anthropic-beta: dangerous-tool-use-2026-09-03` 和请求体字段 `safeguards`，要求网关返回合规的 `safeguard_results` 安全判定结果。
2. 外部非 Claude 模型本身不生成 Anthropic 格式的 `safeguard_results`，Magpie 也明确不会在内部伪造该字段。
3. 若关闭服务端检查（`inferenceGatewayAutoModeServerChecks = false` 或 `CLAUDE_CODE_AUTO_MODE_SERVER=0`），虽然不再卡死，但客户端会固定弹出「内置安全检查将于 2027 年 2 月 16 日停用」警告；到期后缺少 `safeguard_results` 的会话将被迫转为逐项人工确认或拒绝执行。

因此，在 Claude Desktop 与 Magpie 之间串联一层支持安全分类器的本地网关（`127.0.0.1:4000`），是当前可长期持续使用的完整方案：

```text
Claude Desktop（开启 Server-side Auto mode checks）
   └─► http://127.0.0.1:4000  [LiteLLM >= 1.108.0 LTS 或 内置轻量 Sidecar]
          └─► http://127.0.0.1:3425  [Magpie]
                 └─► 外部模型（GPT / Gemini / GLM / Kimi 等）
```

---

## 双模式架构对比

本工具默认围绕 **LiteLLM Proxy (`>= 1.108.0` LTS) + Magpie** 主推方案提供全流程自动化，同时内置了一套**零 LiteLLM 依赖的纯 Python Sidecar 引擎**作为轻量备选：

| 对比维度           | 模式 A：`litellm`（主推方案）                                                                              | 模式 B：`sidecar`（内置纯 Python 引擎）                                                                                |
| :----------------- | :----------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------- |
| **工作原理** | 生成并校验 `~/.config/litellm/config.yaml`，托管运行 **LiteLLM Proxy (`>=1.108.0`)**               | 轻量 ASGI 代理（`starlette` + `httpx` + `uvicorn`），拦截工具调用并向响应注入 `safeguard_results`                |
| **额外依赖** | 需安装 `litellm[proxy]>=1.108.0`（最低 `1.107.0`）                                                       | 无需安装 LiteLLM，开箱即用                                                                                               |
| **适用场景** | **正式环境首选** — 与 LiteLLM 上游官方特性完全对齐（含 `safeguards_classifier_prompt` 与 LTS 支持） | **原型验证 / 轻量备选** — 安装体积小，内置确定性硬拒绝规则、默认 fail-closed (`fail_mode: flag`) 与模型别名映射 |
| **配套能力** | 共享 `cam init`、`cam validate`、`cam doctor`、`cam verify`、`cam service`                         | 同样享受全套诊断、`launchd` 后台保活与端到端探针                                                                       |

> **如果你通过 Magpie 接入的是原生 Claude 模型：** 无需引入 LiteLLM 或 Sidecar，只需确保 Magpie 对应路由组（主模型、Fallback 与压缩模型）完整透传 `anthropic-beta`、`safeguards` 与 `safeguard_results`，并重新开启 Server-side Auto mode checks 即可。

---

## 快速上手（macOS + Magpie）

### 1. 安装工具与代理

请选择一种与你的使用方式匹配的安装方案：

#### 日常使用：安装为 `uv` 工具（推荐）

`uv tool install` 会在 uv 工具目录（macOS/Linux 上例如 `~/.local/share/uv/tools/claude-code-desktop-auto-mode`，可用 `uv tool dir` 查看）创建**独立工具环境**，把 `cam` / `claude-auto-mode` 命令安装到 `uv tool dir --bin` 目录（通常为 `~/.local/bin`，需确保在 `PATH` 中），**不会使用项目目录里的 `.venv`**。如果只需要日常调用 `cam`，选这种方式最简单。

```bash
# 安装本工具 CLI（提供 claude-auto-mode 与简写命令 cam）
uv tool install /path/to/claude-code-desktop-auto-mode

# 若使用主推的 LiteLLM 引擎，安装 LiteLLM Proxy >= 1.108.0 LTS：
# （注意：LiteLLM 1.114+ 需同时带上 extra-proxy 以包含启动所需的 a2a-sdk）
uv tool install --upgrade "litellm[proxy,extra-proxy]>=1.108.0"
litellm --version
```

后续更新 CLI 请执行 `uv tool install --upgrade /path/to/claude-code-desktop-auto-mode`。

#### 项目虚拟环境：以可编辑模式安装本仓库

如果你要在仓库中开发或修改源码，请使用 `make sync` 创建的项目 `.venv`。可编辑模式会直接加载源码改动，LiteLLM 由 `[litellm]` extra 提供，而不是单独的 uv 工具环境：

```bash
make sync                 # uv sync --extra dev（开发环境）
uv sync --extra litellm    # 向项目环境补装 LiteLLM
uv run --extra litellm cam --help
```

如果只使用 `pip`，请先创建并激活虚拟环境，再执行：

```bash
pip install -e ".[litellm]"
```

### 2. 初始化配置文件

请先确认 **Magpie** 已在 `http://127.0.0.1:3425` 运行，然后执行：

```bash
# 主推方案：生成 ~/.config/litellm/config.yaml（权限 0600）
cam init --engine litellm

# 可选轻量方案：生成 ~/.config/claude-auto-mode/sidecar.yaml（权限 0600）
cam init --engine sidecar
```

`cam init` 会自动探测 `127.0.0.1:3425/v1/models` 中的可用模型，生成随机 `master_key`，并严格校验 `safeguards_classifier_model` 与 `model_list` 是否逐字一致，避免 LiteLLM 静默回退成 `unsupported`。

### 3. 启动本地网关（前台运行或 macOS 后台守护）

前台启动：

```bash
cam start
```

安装为 macOS `launchd` 后台服务（开机自启与异常拉起）：

```bash
cam service install
cam service status
```

### 4. 配置 Claude Desktop 与 `~/.claude/settings.json`

1. 点击 Mac 顶部菜单栏 **Developer → Configure Third-Party Inference…**。
2. 将 **Gateway URL** 从 `http://127.0.0.1:3425` 改为 `http://127.0.0.1:4000`（注意**不要带 `/v1`**）。
3. 在 **API Key** 填入 `cam init` 生成的 `master_key`。
4. 重新开启 **Server-side Auto mode checks**（`inferenceGatewayAutoModeServerChecks` 设为 `true`）。
5. 清理 `~/.claude/settings.json` 中残留的 `"CLAUDE_CODE_AUTO_MODE_SERVER": "0"`（自动先生成时间戳备份）：
   ```bash
   cam claude-config --fix-settings remove
   ```
6. 依次点击 **Test connection** → **Apply Changes** → **Save & Restart** 重启 Claude Desktop。

### 5. 一键体检与真实 `safeguard_results` 探针验证

```bash
cam doctor
cam verify --both
```

> **注意：** 首轮工具调用完成之前，Claude Desktop 的 `/status` 可能默认显示 `Auto mode server: Enabled`；只有完成实际工具调用回合后依然显示 `Enabled` 才代表真正生效。`cam verify --both` 会发送带有 `dangerous-tool-use-2026-09-03` 请求头与 `Read` 工具定义的流式 SSE 和非流式请求，**必须**真实产生 `tool_use` 且每个 `tool_use` 都获得 `evaluated` 判定与 `status=available` 才算通过。

### 上线前实盘最终验收清单

`cam doctor` 与 `cam verify --both` 通过后，建议按以下顺序在真实 Claude Desktop 中做一次最终验收：

1. 重启 Claude Desktop 后，在 **Code** 标签页新建一个 **Auto mode** 会话。
2. 下发一次真实文件编辑或命令调用任务并观察：
   - 连续等待约 5 分钟不弹出内置检查停用提示或强制 `Continue` 卡片；
   - 工具调用回合结束后输入 `/status`，`Auto mode server` 仍保持启用状态；
   - 网关日志中每次工具调用均包含 `status=available`、`evaluated` 判定结果，且单次评估耗时低于 30 秒。

---

## 常用命令一览

| 命令                                                      | 说明                                                                            |
| :-------------------------------------------------------- | :------------------------------------------------------------------------------ |
| `cam init [--engine litellm\|sidecar]`                   | 探测 Magpie 模型、生成本地配置并校验分类器名称匹配                              |
| `cam validate`                                          | 离线校验配置文件（检查分类器名称、`openai/` 前缀与超时阈值）                  |
| `cam start [--engine litellm\|sidecar]`                  | 校验配置后在前台启动对应网关引擎                                                |
| `cam doctor`                                            | 检查 LiteLLM 版本、配置合法性、Magpie、本地代理、Claude 配置与后台服务状态      |
| `cam verify [--both] [--model NAME]`                    | 发送模拟 Auto Mode 工具调用请求，端到端验证 `safeguard_results` 与响应耗时    |
| `cam claude-config [--fix-settings remove\|enable]`      | 检查 `~/.claude/settings.json` 与 `Claude-3p` 配置（修改前自动备份）        |
| `cam service install\|uninstall\|status\|logs\|print-plist` | 管理 `~/Library/LaunchAgents/io.github.claude-auto-mode.proxy.plist` 后台服务 |

---

## 注意事项

- **上下文与隐私：** 分类器评估每次工具调用时，会将近期对话上下文及工具输出前 `500` 个字符发送给 `safeguards_classifier_model`（或侧车 `classifier.model`），请选择可信的数据渠道。
- **安全边界说明（Sidecar）：** 内置 Sidecar 的提示词 LLM 分类并非 Anthropic 原生安全分类器的等价替代品，**不能单独作为防提示词注入的强安全边界**。Sidecar 会在调用 LLM 前优先执行确定性硬拒绝规则，并在分类失败/超时时默认采用 fail-closed 的 `fail_mode: flag`；同时默认强制校验非空 `master_key`、默认拒绝绑定非回环地址、限制请求体体积（`10 MiB`）与并发/速率，并为回环上游独立绕过系统代理环境变量。
- **超时控制：** 分类器单次评估需控制在 `30` 秒内（侧车默认 `25` 秒超时），建议选用响应速度较快的模型担任分类器。
- **密钥安全：** 生成的配置文件权限自动设为 `0600`，`cam doctor` 与 `cam service logs` 会自动对 Bearer Token 与 `sk-` 密钥脱敏，且 `cam claude-config` 不会读取或打印 `Claude-3p` 中的加密密钥。
- **网络与代理自动判定（无需人工开关代理）：** 本工具与 Sidecar 内置 `httpx[socks]`（`socksio`），并对回环地址自动设置 `trust_env=False` 直连。使用 `cam start --engine litellm` 或 `cam service install` 启动回环目标（`127.0.0.1:3425`）时，会自动为子进程/LaunchAgent 清理代理变量，不影响宿主机全局代理（`cam doctor` 显示 `AUTO-ISOLATED`）。若配置为非回环远程目标，`cam doctor` 会自动探测代理端口连通性并检查 LiteLLM 环境是否已安装 `socksio`，仅在确实缺失时提示执行：
  ```bash
  uv tool install --force --with socksio "litellm[proxy,extra-proxy]>=1.108.0"
  ```

## 开发与代码规范

本仓库已沉淀统一的工程规范、Ruff / Mypy / Pyright / Pytest 检查规则与 `uvx pre-commit` 钩子配置，方便人类开发者与 AI 编程助手协同使用（详见 [AGENTS.md](AGENTS.md)、[CLAUDE.md](CLAUDE.md) 与 [Makefile](Makefile)）：

```bash
make sync               # 通过 uv 初始化虚拟环境与开发依赖
make precommit-install  # 通过 uvx 安装 pre-commit 与 pre-push 钩子
make check              # 一键运行 ruff check + format-check + mypy + pyright + pytest
make precommit-run      # 对全量文件执行 pre-commit 检查
```

## 延伸阅读

- [架构与 Safeguard 协议解析](docs/architecture.zh-CN.md)（[English](docs/architecture.md)）
- [ADR-001: 双引擎 Safeguard 网关架构决策记录](docs/decisions/ADR-001-dual-engine-safeguard-architecture.md)
- [LiteLLM + Magpie 示例配置](examples/litellm.magpie.yaml)
- [Sidecar 示例配置](examples/sidecar.magpie.yaml)

## 开源协议

[MIT](LICENSE)
