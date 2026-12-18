# 架构与 Safeguard 协议解析

## 1. 请求链路拓扑

```text
Claude Desktop / Claude Code（Auto Mode + 开启 Server-side checks）
        │  POST http://127.0.0.1:4000/v1/messages
        │  anthropic-beta: dangerous-tool-use-2026-09-03
        │  body.safeguards: [{"type": "dangerous_tool_use", ...}]
        ▼
本地安全网关层（127.0.0.1:4000）
   ├── 引擎 A（主推）：LiteLLM Proxy >= 1.108.0 LTS
   └── 引擎 B（零依赖可选）：内置纯 Python Sidecar 引擎
        │
        ├─► 转发主推理请求 ──► Magpie (127.0.0.1:3425) ──► 外部模型
        │
        └─► 当返回包含 tool_use 且上游未自带 safeguard_results 时：
            将近期上下文与截断至 500 字符的工具输出交给分类器评估
            ──► 注入合规 safeguard_results（JSON 顶层或 SSE message_delta）
```

## 2. Safeguard 线协议细节

### 客户端请求
- 请求头：`anthropic-beta` 包含 `dangerous-tool-use-2026-09-03`。
- 请求体：`safeguards` 数组包含 `{"type": "dangerous_tool_use", "classifier_context": {"v": 1, "permission_mode": "auto"}}`。

### 非流式响应
在 JSON 顶层附带 `safeguard_results` 数组：
- `status.type`: `"available"`（正常完成评估）或 `"unavailable"`。
- `status.tool_uses.<tool_use_id>`:
  - `{"type": "evaluated", "outcome": "not_flagged"}`：允许自动执行。
  - `{"type": "evaluated", "outcome": "flagged", "explanation": "..."}`：触发人工确认或拦截。
  - `{"type": "unavailable", "reason": "..."}`：分类器超时或失败时的降级结果。

### 流式 SSE 响应
文本与工具增量块实时透传，仅在最终 `event: message_delta` 帧处汇总流式累积的 `tool_use` 参数并完成分类评估，将 `safeguard_results` 写入 `data.delta.safeguard_results` 后发出。

## 3. 为什么必须在首轮工具调用后使用 `cam verify`

在首次请求完成之前，Claude Desktop 的 `/status` 可能默认显示 `Auto mode server: Enabled`。只有当服务端真实返回合规 `safeguard_results` 后，客户端才会继续保持启用状态。

`cam verify` 专门构造包含 `Read` 工具定义与 `dangerous-tool-use-2026-09-03` 请求头的测试请求，一次性验证：
1. 流式 SSE 与非流式 JSON 是否都返回了 `safeguard_results`；
2. 模型是否真实生成了 `tool_use` 且每个 `tool_use` 都获得 `evaluated` 判定与 `status.type == "available"`（无 `tool_use` 或状态异常直接判定失败，杜绝假绿）；
3. 分类器端到端耗时是否显著低于 Claude 的 30 秒超时上限。

## 4. Sidecar 安全边界与限制说明

- 内置 Sidecar 定位为轻量原型与备选网关，**其基于提示词的 LLM 分类并不等价于 Anthropic 原生安全分类器，不能单独充当强安全边界**。
- Sidecar 在调用 LLM 前会优先执行确定性硬拒绝规则（拦截根目录/系统目录破坏性删除、管道远程脚本执行、凭据外传、`sudo`/关闭系统防护与强制覆盖 `main/master` 分支等），并在分类器超时或出错时默认采用 fail-closed 的 `fail_mode: flag`。
- 服务默认强制要求配置非空 `master_key`、默认拒绝非回环绑定、强制剥离入站鉴权头、限制请求体大小（`10 MiB`）与并发/速率，并为上游和分类器端点分别独立隔离回环代理环境变量。
