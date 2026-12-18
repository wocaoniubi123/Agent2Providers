# 接手须知（给改 bug 的人）

这份是 Agent2API 提供商插件 `agent2api-wasm-intern-inkstone` 的完整源码（v0.4.4）。
先说结论：**代码量不大（约 3000 行 Rust），难点不在写代码，而在上游协议有很多隐式约束**——`docs/protocol.md` 里把踩过的每条报错和原因都记下来了，动手前请先看它。

---

## 1. 这是什么

把「书生·端砚」（Intern InkStone，上海 AI 实验室 OpenXLab 的科研 AI 平台）接入 Agent2API 网关，
让 OpenAI / Anthropic 客户端能用它的模型。

它走的是**桌面客户端协议**（`/api/orbit/v1/local-agent/*`），不是官方 OpenAI 兼容端点。
认证只需要网页登录态 `uaa-token`（JWT）+ `ssoUid`，不需要 API Key，也不需要安装桌面客户端。

**为什么选这条路**（三条通道实测对比，详见 README）：

| 通道 | 相对单价 | 客户端工具调用 | 图片 | 思考 | usage |
| --- | --- | --- | --- | --- | --- |
| TokenPlan API Key | 1× | ✅ | ✅ | 平台忽略参数 | ✅ |
| 网页对话框 `/api/orbit/v1/chat` | ≈1/4 | ❌ 只能传数字 `tool_id` | ❌ | 有限 | ❌ |
| **客户端协议（本插件）** | **≈1/25** | ✅ | ✅ ≤4 张 | ✅ | ✅ |

---

## 2. 怎么跑起来

```bash
cd agent2api-wasm-intern-inkstone
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

产物：`target/wasm32-unknown-unknown/release/agent2api_wasm_intern_inkstone.wasm`

### 两个必踩的坑

**① Windows 上必须用 GNU host 工具链**（除非装了 VS C++ Build Tools）。rustup 默认装的是 MSVC host，链接 proc-macro / build script 会失败。

```bash
rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
rustup target add wasm32-unknown-unknown --toolchain stable-x86_64-pc-windows-gnu
cargo +stable-x86_64-pc-windows-gnu build --release --target wasm32-unknown-unknown
```

国内装不上用镜像：`RUSTUP_DIST_SERVER=https://rsproxy.cn RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup`

**② 工程路径不能含非 ASCII 字符**（中文目录名）。GNU `ld` 会把 build script 的输出路径写坏，报
`ld: cannot open output file D:\...\xb2\xe2\xca\xd4...`。两种解法：把工程放到纯 ASCII 路径，或指定 ASCII 的 target 目录：

```bash
CARGO_TARGET_DIR=D:/a2a_build/intern-inkstone-target cargo +stable-x86_64-pc-windows-gnu build --release --target wasm32-unknown-unknown
```

### 打包成可安装的 zip

ZIP **根目录**放这些（不要多套一层文件夹）：

```
pack.json
wasm.json
intern_inkstone.wasm          ← 由 agent2api_wasm_intern_inkstone.wasm 重命名
assets/logo.svg
licenses/...
```

命名必须是 `{pack.id}-{pack.version}-wasm32-unknown-unknown.zip`。
然后 Agent2API → 插件 → 更多操作 → 从文件安装。

`dist/` 里已有打好的各版本 zip，可直接对照。

---

## 3. 代码结构

```
src/
├─ lib.rs      113 行   方法分派（agent2api 的 provider 协议入口）+ metadata
├─ account.rs  430 行   凭据解析、账号归一、identity、JWT 到期解析、公开视图同步
├─ api.rs      430 行   上游 HTTP 封装（客户端协议 + TokenPlan 额度 + SSO 注册检查）
├─ chat.rs    1030 行   ★核心：请求映射、SSE 转换、工具、图片、会话状态、断流容错
├─ login.rs    550 行   手机号验证码登录（SSO + 阿里云人机验证 + 未注册预检）
├─ models.rs   170 行   模型目录（在线刷新 + 离线兜底）
├─ usage.rs    180 行   墨点额度（5h / 7d / 月度包）
└─ errors.rs   165 行   错误分类
vendor/agent2api-wasm-sdk/   内置 SDK（AGPL-3.0），Cargo.toml 用 path 依赖
```

### 一次对话的完整链路（`chat.rs::forward`）

```
1. 读账号凭据 → uaa-token + ssoUid
2. convert_messages()   OpenAI messages → 桌面协议块数组
   - system/developer → system: string[]
   - assistant.tool_calls → {type:"tool_use", id, name, input}
   - role:"tool" → {type:"tool_result", tool_use_id, content:字符串, is_error:bool}
   - image_url data URL → {type:"image", source:{...}}
   - 图片超 4 张时保留最近 4 张，更早的替换成文本占位
3. convert_tools()      OpenAI tools → {name, description, input_schema}
   - sanitize_tool_schema() 递归清洗（关键，见下）
4. session → chat_id    按 prompt_cache_key 或 system+首条用户消息指纹映射，存 conversation state（6h TTL）
5. POST /chat/new                                    （没有可复用 chat_id 时）
6. POST /chat/{id}/local-turns                       （必须先建 turn，否则 404）
7. POST /local-agent/messages  (SSE)                 ← 真正推理
8. StreamState::handle() 逐事件转换：
   message_start   → 记 response_id / model
   thinking_delta  → reasoning_content
   content_delta   → content
   tool_use_start  → tool_calls[i] 起始
   tool_input_delta→ tool_calls[i].function.arguments 增量
   tool_use_end    → 若从没发过 delta，用 input 补全
   usage           → 末尾单独发一个 usage 分片
   message_end     → finish_reason + [DONE]
```

---

## 4. 上游协议的硬约束（改代码前必读）

这些**全部是实测出来的**，违反了上游会返回 4xx，而且错误信息常常看不出原因：

| 约束 | 违反时的报错 |
| --- | --- |
`turn_id` / `request_id` **必须是标准小写 UUID** | `turn_id must be a lowercase canonical UUID`
`metadata.locale` 只能是 `zh` 或 `en`（不是 `zh-CN`） | `metadata.locale must be zh or en`
`thinking` 必须是对象且 `enabled` 必填 | `thinking must be an object`
`tool_choice` 只能是 `{type:"auto"}` 或 `{type:"none"}` | `tool_choice.type must be auto or none`
`messages[].content` 必须是块数组，不能是字符串 | `messages[0].content must be an array`
`system` 必须是**字符串数组**，不是块对象 | `system must be an array` / `invalid JSON request`
`tool_result.content` 是**字符串**，`is_error` **必填** | `... is missing required field is_error`
每个历史 `tool_use` 必须恰好对应一个 `tool_result` | `every historical tool_use requires exactly one tool_result`
**单请求最多 4 张图片**（含历史里的） | `413 image input exceeds the request budget`
不能带逆向文档里的 `lifecycle_owner` 字段 | `contains unsupported field lifecycle_owner`
先 `local-turns` 再 `messages` | `404 turn not found`
同一个 `chat_id` + 同一个 `turn_id` 不能并发 | `409 another inference is already running for this turn`

### 工具 schema 必须清洗（最容易踩）

桌面网关的 JSON Schema 适配器**拒绝**这些：

- 任何位置的空 schema `{}`（根要换成 `{type:"object",properties:{}}`，嵌套换成全类型 union）
- `additionalProperties: {}` → 必须改成 `true`
- `nullable`、`example`、`unevaluated*`、`discriminator`、`xml`、`externalDocs`、`contentMediaType`、`contentEncoding` → 删掉
- 没有 `type` 但有 `properties` 的 → 补 `"type":"object"`

违反时只报 `tools[N].input_schema is unsupported by the JSON Schema adapter`，不说具体是哪个关键字。
ZCode 的 55 个工具里，`ExitPlanMode` 就因为有 `additionalProperties: {}` 被拒——这是 0.4.2 修的问题。

---

## 5. 已知问题 / 可以继续改的地方

### ① 上游偶发不给 `message_end`（0.4.4 已容错，但没根治）

**现象**：长会话（`msgs` 1200+、请求体 4.5–6 MB、带图）上偶发断流，报
`端砚客户端对话流提前中断，未收到 message_end 结束标记`，且 `promptTokens=0`。

**已做**：只要已经输出过有效内容（content / thinking / tool_calls），就补 `finish_reason:"stop"` + `[DONE]` 正常收尾，不再报错。

**没做**：断流时**会话状态仍然推进**了。如果断在半途（内容没输出完），下一轮会带着不完整的历史继续，模型可能困惑。
可以考虑：断流收尾时**不写回 `sent_count`**，让下一轮重新发送完整历史。需要权衡「重发导致重复计费」。

**排查结论**：上游直连复现 7 次（含 73.8 秒 / 4515 事件的超长回答、6 MB 带图请求）全部正常，所以不是插件的确定性缺陷。

### ② 注册流程没做完

`register/byPhone` 需要「先对该手机号调用过 `register/getSmsCode`」才通过参数校验，且密码要用 RSA 加密成 `"密码||时间戳"`（公钥从 `cipher/getPubKey` 取，1024 位 PKCS1v15）。
我手上没有未注册手机号，试了 6 组参数都返回 `A0101`，所以**只做了「未注册就提示去网页注册」**，没写提交逻辑。

接口细节都在 `docs/protocol.md` 的「2.3 注册」一节。有真实未注册号的话可以补完。

### ③ `uaa-token` 14 天过期，没有自动续期

SSO 没有 refresh 接口（前端 token 存 localStorage/cookie，过期就重新登录）。
已做：账号视图带 `expiresAt` / `expiresInDays`，剩余 ≤3 天时 `needsRelogin` 置位，`token.expiring` 返回 true。
**多个账号会在同一时间点一起过期**（如果同一天登录的话），这是个体验问题。

### ④ 客户端协议没有增量续传

每轮都要全量重发历史。所以长会话的 prompt 会很大（实测 62 万–86 万 token），
**缓存前缀稳定就特别重要**——工具列表在请求最前面，中途增删工具会让整段缓存失效（实测差 46 倍成本）。

### ⑤ 图片只支持 base64 data URL，远程 URL 会报错

上游只接受 `{type:"image", source:{type:"base64", media_type, data}}`。
如果要支持 URL，需要自己在插件里先下载再转 base64（注意：不能带账号 Cookie）。

---

## 6. 调试方法

### 看上游真实返回

```bash
# 拿一个账号的 uaa-token 和 ssoUid 后
curl -s -X POST 'https://discovery.intern-ai.org.cn/api/orbit/v1/local-agent/messages' \
  -H "Authorization: Bearer <uaa>" -H "id: <ssoUid>" \
  -H 'Content-Type: application/json' -H 'Accept: text/event-stream' \
  -d '{"protocol_version":"2.0","inference_kind":"turn","chat_id":<id>,"turn_id":"<uuid>","request_id":"<uuid>","model":"Deepseek-v4.1-Flash-1017","messages":[{"role":"user","content":[{"type":"text","text":"只回复 OK"}]}],"tools":[],"thinking":{"enabled":false},"system":[],"tool_choice":{"type":"none"},"metadata":{"locale":"zh","client_version":"0.3.1"}}'
```

### 隔离测试 Agent2API（不要碰生产库）

```bash
mkdir -p /d/a2a_build/a2a_home
AGENT2API_PROXY_HOME="D:/a2a_build/a2a_home" \
AGENT2API_HOST=127.0.0.1 AGENT2API_PROXY_PORT=3999 \
  ./agent2api-server.exe
# 首次注册管理员：GET /api/panel/captcha 解 altcha → POST /api/panel/setup?auth-mode=body
# 之后所有管理请求带 x-panel-token 头
```

完整的 REST 速查（装插件、加账号、刷模型、查额度、建网关 key）在 `docs/build-and-deploy.md` 第 5 节。

### 远程排查

`journalctl -u agent2api | grep -iE 'inkstone|❌|status=4'`，
最近一次请求的完整抓包在 `/var/lib/agent2api/debug/last-request.json`（含 messages/tools，可用来比对 schema）。

---

## 7. 不能动的东西

改之前务必确认这三条，否则线上会挂：

1. **provider id 必须保持 `intern-inkstone-api`** —— 已有账号的 `identity` 是 `intern-inkstone-api-<ssoUid>`，改了 id 所有账号全废。
2. **`pack.json` 的 `id` 保持 `agent2api-wasm-intern-inkstone`** —— 改了会被当成另一个包，不能覆盖升级。
3. **`wasm.json` 的 `origins` 不能加无关域名** —— 宿主会校验，加了会拒绝加载；也违反最小权限。

---

## 8. 参考

- 上游接口契约（实测记录）：`docs/protocol.md`
- 版本演进 + 踩坑索引：`docs/changelog.md`
- 构建/打包/验证清单：`docs/build-and-deploy.md`
- 逆向参考仓库：`github.com/3294682143-gif/inkstone-re-lab`（只做了静态分析，运行时行为是本插件实测补的）
- Agent2API 插件规范：`aimod-cc/Agent2API` 的 `docs/provider-plugins.md`，SDK 在 `ProvidersPlugin/Agent2Providers` 的 `wasm/sdk`

License：AGPL-3.0-only（因为 `vendor/agent2api-wasm-sdk` 是 AGPL）。
