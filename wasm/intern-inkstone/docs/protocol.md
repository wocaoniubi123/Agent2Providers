# 上游协议契约（实测逆查记录）

本文记录插件依赖的书生·端砚接口，全部来自 **2026-12-18 抓包实测**（未登录状态的公开接口 + 已登录账号的私有接口）。
上游随时可能变更；改协议时照本文逐字段比对，不要凭猜测补。

- Web / 控制台基址：`https://discovery.intern-ai.org.cn`
- TokenPlan API Key 基址：`https://discovery-api.intern-ai.org.cn`
- SSO：`https://sso.openxlab.org.cn`，`client_id=dagw07mkg1bazlxzoy31`

---

## 1. 鉴权

### 1.1 `uaa-token`（本插件唯一凭据）

- 位置：浏览器 Cookie，域 **`.openxlab.org.cn`**（**不是** `discovery.intern-ai.org.cn`，后者只有 `acw_tc` 等无关 cookie）
- 形态：JWT，`eyJ` 开头，约 293 字符，`iss: OpenXLab`
- 有效期：约 14 天
- 用法（按接口不同，需要区分）：

| 接口族 | 携带方式 |
| --- | --- |
| `/api/tokenplan/v1/credits/*`、`users/validate` | `Authorization: Bearer <uaa>`（只带 Cookie 会 401） |
| `/api/tokenplan/v1/keys*` | **只认** `Cookie: uaa-token=<uaa>`（带 Bearer 会 `-10002`） |
| `/api/orbit/v1/local-agent/*`、桌面 `chat*` | `Authorization: Bearer <uaa>` **+ `id: <ssoUid>`** |
| 网页 `/api/orbit/v1/chat*`（旧线路） | `Cookie: uaa-token=<uaa>` **+** `Authorization: Bearer <uaa>` |

- 失效判据：HTTP 401、`msgCode: "A0211"`、或 `code: -10002`。

### 1.2 `ssoUid`

从 `users/validate` 取（`data.ssoUid`），加号时插件自动校验并写入账号。桌面协议把它放在 `id` 请求头里。

---

## 2. 登录（OpenXLab SSO）

接口前缀：`https://sso.openxlab.org.cn/gw/uaa-be/api/v1/…`

### 2.1 发短信验证码

```
POST /gw/uaa-be/api/v1/login/getSmsCode
Content-Type: application/json
Origin: https://sso.openxlab.org.cn
Referer: https://sso.openxlab.org.cn/login?clientId=dagw07mkg1bazlxzoy31
captchaVerifyParam: <阿里云验证结果>
sceneId: 8eq3rdkp
prefix: lvtb1n

{"phone":"138xxxxxxxx"}
```

成功：`{"msgCode":"10000","success":true}`。失败返回 `msg`（如 `A0101 request parameter validation error`）。

### 2.2 短信登录

```
POST /gw/uaa-be/api/v1/login/byPhone
Content-Type: application/json
Origin / Referer 同上

{"phone":"…","code":"…","autoLogin":true,"clientId":"dagw07mkg1bazlxzoy31","source":""}
```

- **`autoLogin` 必填**。缺失时返回 `A0101 request parameter validation error`（早期版本报的就是这个）。
- 验证码错误：`A0223 sms code error`。
- 成功时 `uaa-token` 出现在 **`Set-Cookie`**（插件优先读它，其次读响应体 `data.uaaToken` / `data.token`）。

### 2.3 注册（短信登录的前提）

端砚的短信登录**只对已注册手机号发码**。注册与登录是两套接口：

```
POST /gw/uaa-be/api/v1/register/check
{"type":"phone","item":"<手机号>"}   →  {"data":{"exist":true|false}}      # 实测可用
```

已实测的其他注册相关接口（**写进插件前需要真实未注册手机号验证**）：

| 接口 | 观察 |
| --- | --- |
| `POST /cipher/getPubKey` `{"type":"register","from":"browser"}` | 返回 1024 位 RSA 公钥（DER base64）；`type` + `from` 缺一即 `A0101` |
| `POST /register/getSmsCode` `{"phone":...}` + 头 `captchaVerifyParam`/`sceneId`/`prefix` | 首次 `10000` 成功；重复调用 `A0221 sms code existed` |
| `POST /register/byPhone` `{phone,code,password,source,clientId}` | 前端把 `password` 加密成 `RSA_PKCS1v15("密码||时间戳")` 的 base64；**直接调用一律 `A0101`** —— 需配合已发码的手机号，未能实测成功路径 |

内容加密方式（前端 `R()` 函数）：`encrypt(原串 + Math.floor(Date.now()/1000))`，原串形如 `phone||password`（登录/注册）或 `password||confirm`。

插件 0.4.3 的处理：**登录前先查 `register/check`**，未注册直接返回中文注册指引；不代替网页注册。

### 2.3 人机验证（阿里云 SmartCaptcha V2）

- `prefix = lvtb1n`、`sceneId = 8eq3rdkp`、`region = cn`（取自 SSO 前端 JS 常量）
- 宿主回传 `captcha: {engine:"aliyun", param}`，插件原样放进 `captchaVerifyParam` 头
- 插件能力声明：`login.sms.v1` + `login.captcha.aliyun.v1`

---

## 3. 客户端协议通道（本插件使用）

请求头（三条接口一致，除 Accept）：

```
Authorization: Bearer <uaa>
id: <ssoUid>
Content-Type: application/json
Accept: application/json | text/event-stream
Origin: https://discovery.intern-ai.org.cn
```

### 3.1 模型目录

```
GET /api/orbit/v1/local-agent/models
```

响应 `{code:0, data:{protocol_version:"2.0", models:[…], limits:{…}}}`，模型字段：

`id`、`canonical_id`、`display_name`、`context_window`、`max_output_tokens`、`supports_tools`、`supports_thinking`、`supported_reasoning_efforts[]`、`supports_png_input`、`image_input_mime_types[]`、`supports_attachments`、`answer_transport`。

`limits`：`max_request_bytes` 8388608、`max_messages` 2000、`max_tools` 64、`max_tool_name_bytes` 64、`max_tool_description_bytes` 4096、`max_tool_input_schema_bytes` 262144、`max_start_prompt_bytes` 200000、`max_prompt_bytes` 4194304、`max_thinking_bytes` 524288、`max_answer_bytes` 524288。

### 3.2 新建会话

```
POST /api/orbit/v1/chat/new
{"scenario":2,"type":0,"provider":0,"agent":"local_agent"}
```

响应 `data.id` = 会话 id（正整数）。

### 3.3 创建轮次（必须先做）

```
POST /api/orbit/v1/chat/{chatId}/local-turns
{"turn_id":"<小写 UUID>","protocol_version":"2.0","execution_mode":"instant"|"deep",
 "model":"Deepseek-v4.1-Flash-1017","thinking_enabled":false,"user_prompt":"…"}
```

响应 `data.turn_id`（服务端可能返回新的 UUID，插件以返回值为准）、`message_id`、`status:"running"`、`checkpoint_seq`。

**不做这一步直接调 messages 会 404 `turn not found`。**

### 3.4 推理（SSE）

```
POST /api/orbit/v1/local-agent/messages
Accept: text/event-stream
```

```json
{
  "protocol_version": "2.0",
  "inference_kind": "turn",
  "chat_id": 1234567,
  "turn_id": "<uuid>",
  "request_id": "<uuid>",
  "model": "Deepseek-v4.1-Flash-1017",
  "messages": [ … ],
  "tools": [ … ],
  "thinking": { "enabled": false },
  "system": [ "…" ],
  "tool_choice": { "type": "auto" },
  "metadata": { "locale": "zh", "client_version": "0.3.1" },
  "max_output_tokens": 1024
}
```

字段约束（全部踩过）：

| 字段 | 约束 | 违反时 |
| --- | --- | --- |
| `protocol_version` | 必须 `"2.0"` | 422 `missing required field` |
| `turn_id` / `request_id` | **标准小写 UUID**（不是任意字符串） | `turn_id must be a lowercase canonical UUID` |
| `metadata.locale` | 只能是 `zh` / `en` | `metadata.locale must be zh or en` |
| `metadata.client_version` | 必填（插件填 `0.3.1`） | `metadata is missing required field client_version` |
| `system` | **字符串数组**（元素是字符串，不是块对象） | `system must be an array` / `invalid JSON request` |
| `thinking` | 必须是对象，`enabled` 必填 | `thinking must be an object` / `thinking is missing required field enabled` |
| `thinking.effort` | 只接受该模型声明的档位（Auto/Deepseek 仅 low/high） | `thinking.effort is invalid` |
| `tool_choice` | 只能是 `{"type":"auto"}` / `{"type":"none"}` | `tool_choice.type must be auto or none` |
| `messages[].content` | 必须是**块数组**（不能是字符串） | `messages[0].content must be an array` |
| `lifecycle_owner` | **不能带**（逆向文档里的旧字段） | `contains unsupported field lifecycle_owner` |

### 3.5 消息块

```json
{"type":"text","text":"…"}
{"type":"image","source":{"type":"base64","media_type":"image/png","data":"<base64>"}}
{"type":"tool_use","id":"call_x","name":"get_weather","input":{"city":"北京"}}
{"type":"tool_result","tool_use_id":"call_x","content":"<字符串>","is_error":false}
```

- `role:"user"` 承载 text / image / tool_result；`role:"assistant"` 承载 text / tool_use。
- `tool_result.content` 是**字符串**（传块数组会 `invalid JSON request`）；`is_error` **必填**。
- 每个历史 `tool_use` 必须恰好对应一个 `tool_result`，否则 `every historical tool_use requires exactly one tool_result`。
- 图片：只允许 `image/png`、`image/jpeg`；非完整静态 PNG 会报 `image must be a complete static PNG`。
- **图片张数上限 4**：第 5 张起整条请求 413 `image input exceeds the request budget`（`PAYLOAD_TOO_LARGE`）。注意计算的是**整个请求（含历史）**的图片数。
- 单张图片体积：实测 768×768 随机 PNG（base64 约 2.3 MB）可通过。

### 3.6 工具定义

```json
{"name":"get_weather","description":"…","input_schema":{ … JSON Schema … }}
```

- 是 **Anthropic 风格**（`name` / `description` / `input_schema`），不是 OpenAI 的 `{"type":"function","function":{…}}`。
- **JSON Schema 适配器很严格**，下列会 422 `tools[0].input_schema is unsupported by the JSON Schema adapter`：

  | 不支持 | 插件处理 |
  | --- | --- |
  | 空 schema `{}`（任意位置） | 根 → `{"type":"object","properties":{}}`；子 → 全类型 union |
  | `additionalProperties: {}` | 改成 `true` |
  | `nullable: true` | 删除；若原有 `type` 则改为 `["x","null"]` |
  | `example`、`unevaluatedProperties`、`unevaluatedItems`、`discriminator`、`xml`、`externalDocs`、`contentMediaType`、`contentEncoding` | 删除 |
  | schema 无 `type` 但有 `properties` | 补 `"type":"object"` |

  支持良好的：`properties` / `required` / `items` / `enum` / `const` / `anyOf` / `oneOf` / `allOf` / `not` / `if-then-else` / `$defs`+`$ref` / `patternProperties` / `propertyNames` / `prefixItems` / `additionalProperties: true|schema` / `exclusiveMinimum|Maximum` / `minItems` / `uniqueItems` / 类型数组 union。
- ZCode 的 55 个工具实测：**只有 `ExitPlanMode` 因 `additionalProperties: {}` 被拒**，清洗后全通过。

### 3.7 SSE 事件

帧格式：`data: <JSON>`，类型在 JSON 的 **`type`** 字段（**不是** `event`），无 `[DONE]`。

| `type` | 字段 | 处理 |
| --- | --- | --- |
| `message_start` | `response_id`、`model` | 作为 chunk id / model |
| `thinking_delta` | `text` | → `reasoning_content` 增量 |
| `content_delta` | `text` | → `content` 增量 |
| `tool_use_start` | `id`、`name` | → `tool_calls[i]` 起始 |
| `tool_input_delta` | `id`、`partial_json` | → `tool_calls[i].function.arguments` 增量 |
| `tool_use_end` | `id`、`input?` | 若从未发过 delta，用 `input` 序列化补全参数 |
| `usage` | `usage{input_tokens,output_tokens,cache_read_tokens?}` | 收尾时作为最后一个 chunk 的 `usage` |
| `message_end` | `stop_reason` | `end_turn`→`stop`、`tool_use`→`tool_calls`、`max_tokens`→`length`，然后发 `[DONE]` |
| `error` | `code`、`message`、`retryable` | 转结构化错误 |

序列规则：以 `message_start` 开始、`usage` 至多一次且在 `message_end` 之前、`message_end` 收尾。

> **实测注意**：长会话（数十万 token、多条消息）上上游偶发在内容输出完后直接断流、不给 `message_end`。
> 因此不要把「缺 `message_end`」一律当失败——只要已经收到过 `content_delta` / `thinking_delta`，
> 就应当按正常结束处理（补 `finish_reason` + `[DONE]`）。插件 0.4.4 起按此规则。

---

## 4. 额度与计费（uaa-token，Bearer）

### 4.1 余额

```
GET /api/tokenplan/v1/credits/balance
```

`data.available_credits`、`data.active_package_count`、`data.rpm_limit`、`data.tpm_limit`、`data.calculated_at`、
`data.usage_windows.{5h,7d}.{enabled,limit_credits,used_credits,remaining_credits,next_recover_at}`。

时间为北京时间、无时区字符串（`2026-12-18 15:27:18`），插件按 +08:00 转 Unix 毫秒。

### 4.2 积分包

```
GET /api/tokenplan/v1/credits/packages?page=1&page_size=20
```

`data.packages[]`：`pkg_id`、`remark`（如"每月免费基础包"）、`status`、`total_credits`、`remaining_credits`、`cycle_type`、`current_cycle.{start_at,end_at}`。

### 4.3 流水（核对单价用）

```
GET /api/tokenplan/v1/credits/transactions?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD&page=1&page_size=50
```

- `start_date` / `end_date` **都必填**，缺一个 400。
- `income_expense_type` 可选（`consume` / `platform_grant` / `all`）。
- 字段：`occurred_at`、`consume_channel`（`api_key` / `chat`）、`consume_channel_name`（"API消费" / "对话消费"）、`model`、`credit_delta`（负数）、`request_count`、`remark`。
- 模型名区分线路：网页 `…-internal`、客户端 `…-3rd`、API Key 无后缀。
- **流水按 ~60 秒聚合刷新**，取增量要轮询到金额或 `request_count` 变化为止。

### 4.4 用量汇总

```
GET /api/tokenplan/v1/usage/summary?start_date=…&end_date=…[&model=…]
```

`data.summary`：`request_count`、`total_tokens`、`input_uncached_tokens`、`input_cached_tokens`、`output_tokens`、`consumed_credits`、`model_credit_rank[]`。

### 4.5 公开模型价格

```
GET /api/tokenplan/v1/public/models?page=1&page_size=50     # page 必填
```

`data.models[]`：`id`、`display_name`、`input_types[]`、`context_length`、`capabilities[]`、`input_uncached_price`、`output_price`、`supported_protocols[]`。

### 4.6 单价结论（`DeepSeek-V4.1-Flash-1017`）

| 通道 | 未命中输入 | 命中缓存 | 输出 |
| --- | --- | --- | --- |
| API Key（公开价，实测吻合） | 1000 | 20 | 4000 |
| 客户端 `-3rd`（实测） | ≈ 40 | ≈ 0.87 | ≈ 162 |
| 网页 `-internal`（实测，thinking 关） | — | — | 短对话约 0.032 墨点/轮 |

### 4.7 API Key 管理（仅 0.3.0 线路用）

```
GET  /api/tokenplan/v1/keys?page=1&page_size=100      # 必须带 &keyword=（空也算），否则 -15100
POST /api/tokenplan/v1/keys   {"name":"…"}            # 头 Idempotency-Key: <uuid>
```

只认 `Cookie: uaa-token=…`。明文 `sk-…` **仅在创建时返回一次**。错误码：`-15110` API Key 达上限（10 把）、`-15108` 重名未返回明文。

---

## 5. 网页对话框通道（0.2.x，已弃用）

保留记录以便对照：

- `POST /api/orbit/v1/chat/new` `{"scenario":1}` → `data.id`
- `POST /api/orbit/v1/chat` `{scenario:1,thinking_mode,planning_mode,model,query,chat_id}` → SSE，类型在 **`event`** 字段：`workflow_started` → `message{thinking,answer}` → `message_end` → `followup` → `workflow_finished`；无 `[DONE]`、无 usage。
- `tools` 字段结构是 `{tool_id:<数字>, type:<字符串>}` —— 服务端内置工具绑定，**不能传客户端函数定义**，SSE 也没有工具回调事件。这是弃用的根本原因。
- 无图片输入、不转发 system。

---

## 6. TokenPlan API Key 推理（0.3.0）

- `https://discovery-api.intern-ai.org.cn/v1/chat/completions`（OpenAI 兼容）、`/v1/models`
- `Authorization: Bearer sk-…`，`stream_options.include_usage` 取真实 usage
- 支持 `tools` / `tool_calls`、`reasoning_content`、`image_url`
- 模型 9 个：`deepseek-v4.1-flash-1017`、`glm-5.3`、`kimi-k3.1-pro`、`qwen3.8-27b`、`Sage-A1.5`、`Sage-A1.5-1124`、`Sage-A1.5-Taiyi`、`Sage-S2.1-Flash`、`Atria-Dawn`
  （`Agents-A1` / `intern-s2` 已 deprecated；`intern-decision-4b` 仅 SystemOne 协议）

---

## 7. 参考

- 静态逆向仓库：`github.com/3294682143-gif/inkstone-re-lab`（`06-desktop/contracts/*`：cloud-gateway、inference-request、local-turn-lifecycle、auth-state、driver-jsonl）。该仓库只做静态分析（`P9 Windows 动态闭环 BLOCKED`），本文档的运行时行为均为本插件实测补全。
- 桌面客户端：`inkstone-desktop-0.3.1-setup.exe`（302 MB NSIS + Electron）。其主链即上述 `/local-agent/*`；包内另有 `/chat` + `workflow_finished` 支路，那是图像分析，不是聊天。
- magpie 社区 `magpie-community/plugins` 的 `packages/inkstone`：脚本插件，provider id `intern-inkstone`，API Key 通道。
