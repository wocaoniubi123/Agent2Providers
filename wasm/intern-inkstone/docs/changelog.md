# 版本记录

工程：`agent2api-wasm-intern-inkstone`　插件包 ID：`agent2api-wasm-intern-inkstone`
时间基准：2026-12-18

---

## 0.4.4（当前）

修用户反馈的偶发报错「端砚客户端对话流提前中断，未收到 message_end 结束标记」。

**现象**：ZCode 长会话（`msgs` 1200+、请求体 4.5–6 MB、带 1 张图）上偶发失败，日志里 3 次，
`promptTokens=0 / completionTokens=0`，耗时 7.6–13.6 秒；同一时段其它同类请求全部 200 成功
（`821251+320`、`787904 缓存` 等）。

**排查结论**：
- 上游直连复现 7 次（含 73.8 秒 / 4515 事件的超长回答、6 MB 带图请求）**全部正常收到 `message_end`**；
- 说明断流发生在上游或传输链路上，属于偶发，不是插件的确定性缺陷；
- 但这 3 次里客户端其实**已经收到了完整回答**，只是缺收尾标记，插件却把整条请求判成 502 失败。

**修改**：
- `Output` 增加 `meaningful` 标记（一旦输出过 content / thinking / tool_calls 即置位）；
- 流结束时若尚未收到 `message_end` **但已输出过有效内容**，按正常收尾处理：补一个
  `finish_reason: "stop"` 分片 + `data: [DONE]`，并正常落库会话状态，不再报错；
- 只有在**完全没输出任何内容**时，才报「尚未收到任何有效内容」并返回错误（这种情况确实该重试）。

## 0.4.3

围绕「注册」和「token 到期」两个实际反馈补齐。

- **未注册手机号预检**：短信登录前先查 `POST /register/check`（`{type:"phone",item:<手机号>}`）。未注册时直接返回
  「手机号 X 尚未注册书生·端砚账号，请先到 https://discovery.intern-ai.org.cn 用该手机号完成注册」，
  不再让用户看到 SSO 的 `A0101` 之类的原始错误。查询本身失败时不阻断登录。
- **token 到期可见**：
  - `account.view` 增加 `expiresAt`（毫秒）与 `expiresInDays`；
  - 剩余 ≤ 3 天或已过期时置 `needsRelogin` 并填 `needsReloginReason`（端砚无续期接口，只能重新登录）；
  - `token.expiring` 从固定 `false` 改为按 JWT `exp` 真实判断（支持宿主 `minLeadMs`）。
- **说明补充**：登录方式的 instructions 里写明「新手机号需先注册」。
- 验证：隔离环境确认 `expiresAt=1798770436000` / `expiresInDays=14`；未注册手机号返回中文指引；对话与工具调用回归通过。

## 0.4.2

修用户实测反馈的两个上游报错。

- **工具 schema 清洗**：桌面网关的 JSON Schema 适配器拒绝空 schema `{}`、`nullable`、`example`、`unevaluated*`，`additionalProperties: {}` 也不接受。新增递归清洗 `sanitize_tool_schema`：
  - 根空 schema → `{"type":"object","properties":{}}`，子空 schema → 全类型 union
  - `additionalProperties: {}` → `true`
  - 剔除非标准关键字；`nullable: true` 转 `type: ["x","null"]`
  - 无 `type` 但有 `properties` 的补 `"type":"object"`
  - 触发场景：ZCode 的 `ExitPlanMode`（`additionalProperties: {}`）→ 422 `tools[9].input_schema is unsupported by the JSON Schema adapter`
- **图片预算裁剪**：上游单请求最多 4 张图，第 5 张起 413 `image input exceeds the request budget`。插件改为保留历史中**最近的 4 张**，更早的替换为 `[较早的图片已省略：客户端通道单次请求最多 4 张图片]` 文本占位。
- 错误文案：命中图片预算错误时返回中文说明，而不是上游原文。
- 工具描述超 4096 字节改为**截断**（原来直接报错）。
- 验证：ZCode 55 个工具清洗后经网关 200；6 张图片历史裁到 4 张后 200；远程 `192.168.1.158` 已升级。

## 0.4.1

- provider ID 从 0.4.0 的 `intern-inkstone-desktop` **改回 `intern-inkstone-api`**，使 0.3.0 时期建的账号无需重建；显示名保持「书生·端砚（客户端通道）」。
- 装机验证：远程 3 个账号自动沿用，模型刷新 6 个、额度三个窗口正常。

## 0.4.0

- **换实现**：从 API Key 通道切到**桌面客户端协议通道**（`/api/orbit/v1/local-agent/*`），仅用 `uaa-token` + `id: ssoUid`。
- 新增：客户端协议下的工具调用（`tool_use_start/tool_input_delta/tool_use_end`）、工具结果回传（`tool_result`）、图片 base64、`thinking{enabled,effort}`、`system: string[]`、SSE `usage`。
- 模型目录改为 `/api/orbit/v1/local-agent/models`（6 个）。
- 此版本 provider ID 误用 `intern-inkstone-desktop`，仅在隔离环境验证，未部署 → 由 0.4.1 修正。

## 0.3.0

- 回到 **API Key 通道**（`https://discovery-api.intern-ai.org.cn/v1`），provider ID 改为 `intern-inkstone-api`。
- 能力：流式/非流式 OpenAI 兼容对话、`reasoning_content`、`tool_calls`、`image_url`、usage；9 个模型目录（`/v1/models` ∩ 公开目录）。
- 登录：手机号验证码（自动用 uaa-token 开通 `agent2api-*` API Key）、粘贴 `uaa-token` / `sk-…` / `sk-…|eyJ…` / 账号 JSON。
- 修复 **`byPhone` 缺 `autoLogin`** 导致的 `A0101 request parameter validation error`（用户截图报错）。

## 0.2.1

- 修 provider ID 冲突：从 `intern-inkstone` 改为 **`intern-inkstone-web`**，避免被社区 magpie 脚本插件（同一 provider id）抢占 → 解决"有老模块就装不上"。
- 网页对话框通道（`/api/orbit/v1/chat`），支持多轮 `chat_id` 映射、`thinking_mode`。
- 限制：`tools` 只接受数字 `tool_id`（服务端内置工具），无客户端函数调用、无图片、不转发 system → 后被 0.3.0 取代。

## 0.2.0

- 网页对话版初版，provider ID 用 `intern-inkstone`（**错误**：该 id 被 magpie 脚本插件占用，Agent2API 里脚本插件优先，WASM 包会被判定 `overridden_by` 而不加载）。
- 补 `byPhone` 的 `autoLogin: true`；修短信 captcha 响应多带字段导致宿主 502（宿主对该响应 `deny_unknown_fields`，只接受 `status/ticket/challenge`）。

## 0.1.0

- 首版，API Key 通道，含「仅 uaa-token 自动开通 API Key」流程。

---

## 决策记录

| 时间 | 决策 | 原因 |
| --- | --- | --- |
| 12-18 | 放弃网页对话框（0.2.x） | `tools` 无法传客户端函数，等于没有工具调用；无图片、无 system |
| 12-18 | 放弃 API Key 通道作为主线（0.3.0） | 单价是客户端通道的约 25 倍 |
| 12-18 | 采用客户端协议（0.4.x） | 便宜 ≈25 倍，且工具/图片/思考/usage 全支持 |
| 12-18 | provider ID 固定 `intern-inkstone-api` | 已有账号免重建；与老脚本模块 `intern-inkstone` 隔离 |
| 12-18 | 不接「万有无界」 | 阿里云 SSO + 私有多 Agent 工作台，无 API Key；按官方价计费，比客户端通道贵一个数量级 |

---

## 踩过的坑（按现象索引）

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 插件装了不加载 / 装不上 | provider id 被 magpie 脚本插件 `intern-inkstone` 占用（脚本优先） | 换独立 provider id |
| `A0101 request parameter validation error` | `byPhone` 缺 `autoLogin` | 补 `autoLogin: true` |
| 宿主报"插件返回的短信发送结果无效" | captcha 响应多带了 `retryAfterSeconds` 等键（宿主 `deny_unknown_fields`） | 只返回 `status/ticket/challenge` |
| 422 `tools[N].input_schema is unsupported by the JSON Schema adapter` | 空 schema / `nullable` / `example` / `unevaluated*` / `additionalProperties: {}` | 0.4.2 递归清洗 |
| 413 `image input exceeds the request budget` | 整个请求图片数 > 4 | 0.4.2 只保留最近 4 张 |
| 404 `turn not found` | 没先 `POST /chat/{id}/local-turns` | 每条消息前先建 turn |
| `turn_id must be a lowercase canonical UUID` | 用了任意字符串 | 生成标准 UUID v4 |
| `metadata.locale must be zh or en` | 传了 `zh-CN` | 传 `zh` |
| `messages[0].content must be an array` | content 传了字符串 | 包装成 `[{type:"text",text}]` |
| `thinking must be an object` | `thinking` 传了布尔 | 传 `{enabled: bool}` |
| `contains unsupported field lifecycle_owner` | 照逆向文档带了旧字段 | 不带 |
| Windows 构建 `link.exe` 失败 / `ld: cannot open output file` | 工程路径含中文，GNU ld 写坏路径 | `CARGO_TARGET_DIR` 指 ASCII 路径 + GNU host 工具链 |
| `rustup target add` 卡住 | 默认源在国内不通 | `RUSTUP_DIST_SERVER=https://rsproxy.cn` |
| 流水看不到刚发生的消耗 | 流水约 60 秒聚合刷新 | 轮询到 `credit_delta` / `request_count` 变化 |
| 未注册手机号「登录失败」 | SSO 只对已注册账号发登录验证码 | 0.4.3 起先查 `register/check` 并给出注册指引 |
| 偶发「对话流提前中断，未收到 message_end」 | 上游长会话偶发断流，但内容已经输出完 | 0.4.4 起已有有效输出即按正常收尾，不再报错 |
| `models.refresh` 报 `系统内存压力过大` | 宿主容量保护检测到 `memoryPressure`，把后台并发压成 0 | 宿主层问题，不是插件；换机器或调容量设置 |
| `register/byPhone` 总是 `A0101` | 未先对该号码调用 `register/getSmsCode`，或密码未按 `RSA("密码||时间戳")` 加密 | 需真实未注册号码实测后再实现 |
