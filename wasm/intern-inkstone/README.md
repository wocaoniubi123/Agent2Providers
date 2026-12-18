# 书生·端砚（Intern InkStone）——Agent2API Provider 插件

把[书生·端砚](https://discovery.intern-ai.org.cn/chat/)接入 Agent2API 的 `/v1/*` 网关（OpenAI Chat / Anthropic Messages 等协议由网关统一转换）。

- 插件包 ID：`agent2api-wasm-intern-inkstone`
- 提供商 ID：`intern-inkstone-api`（显示名「**书生·端砚（客户端通道）**」）
- 当前版本：**0.4.4**
- 运行目标：`wasm32-unknown-unknown`，零 WASI 导入
- 包大小：ZIP 约 170 KB / `.wasm` 约 400 KB
- `wasm.json` 的 `verified` 仍为 `false`（见文末「未验证项」）

> 本插件走的是**桌面客户端的云端协议**（`/api/orbit/v1/local-agent/*`）。
> 只凭网页登录态 `uaa-token` 即可调用，**不需要安装或运行桌面客户端**，也不需要 TokenPlan API Key。

---

## 1. 为什么选这条通道

端砚有三条可用通道，2026-12-18 全部实测过：

| 项目 | API Key 通道<br>`discovery-api` | 网页对话框<br>`/api/orbit/v1/chat` | **客户端协议（本插件）**<br>`/api/orbit/v1/local-agent/messages` |
| --- | --- | --- | --- |
| 计费项 | `api_key / deepseek-v4.1-flash-1017` | `chat / …-internal` | `chat / …-3rd` |
| 相对单价 | 1×（官方公开价） | ≈ 1/4 | **≈ 1/25** |
| 客户端 function calling | ✅ | ❌ | ✅ |
| 工具结果回传 | ✅ | ❌ | ✅ |
| 图片输入 | ✅ | ❌ | ✅（≤ 4 张/请求） |
| 系统提示词 | ✅ | ❌ | ✅ |
| 思考（reasoning） | 平台忽略参数 | `thinking_mode` | ✅ 可控档位 |
| token usage | ✅ | ❌ | ✅ 含缓存命中 |

结论：**客户端协议通道能力最全、价格最低**，因此成为当前实现。

### 墨点单价实测（`DeepSeek-V4.1-Flash-1017`，2026-12-18）

按 `credits/transactions` 流水增量反推，同 prompt 长度梯度拟合：

| 通道 | 未命中输入 | 命中缓存 | 输出 |
| --- | --- | --- | --- |
| 客户端 `-3rd` | **≈ 40 墨点 / 1M** | **≈ 0.87 墨点 / 1M** | **≈ 162 墨点 / 1M** |
| API Key | 1000 墨点 / 1M | 20 墨点 / 1M | 4000 墨点 / 1M |

- 客户端通道 ≈ API Key 的 **1/25（4%）**，输入 / 缓存 / 输出三项同比缩放，不随使用形态变化。
- 缓存折扣约 **46 倍**。实测同一 1 万 token 前缀：首轮 0.421 墨点，第二轮命中 10,496 token 只扣 0.010 墨点。
- **缓存的关键是"前缀稳定"**。工具列表位于请求最前，中途增删工具或改顺序会让整段缓存失效，那一轮按未命中价计（贵 15 倍以上）。
- 96% 命中时有效输入 ≈ 2.44 墨点 / 1M：1 万墨点纯输入约 **41 亿 tokens**（无缓存仅 2.5 亿，API Key 通道仅 1000 万）。

> 注意：额度是否按上面的单价扣，取决于请求**是否真被路由到书生**。开了多提供商路由时，别的家接走的那条不算在此列。

---

## 2. 安装与升级

从 `dist/` 取最新的

```
agent2api-wasm-intern-inkstone-0.4.4-wasm32-unknown-unknown.zip
```

在 Agent2API → **插件 → 更多操作 → 从文件安装** 导入；已装旧版会原地覆盖，**账号不用重建**（provider ID 从 0.3.0 起一直是 `intern-inkstone-api`）。

`dist/` 里另外保留了两条历史线路的包，按需使用：

| 版本 | 通道 | provider ID | 用途 |
| --- | --- | --- | --- |
| 0.4.4 | 客户端协议 | `intern-inkstone-api` | **推荐**，功能全 + 最便宜 + 到期提示 + 断流容错 |
| 0.3.0 | API Key | `intern-inkstone-api` | 旧线路，被 0.4.x 覆盖 |
| 0.2.1 | 网页对话框 | `intern-inkstone-web` | 只适合纯聊天，无工具/图片 |

---

## 3. 添加账号

添加账号 → 选「**书生·端砚（客户端通道）**」，两种方式：

> **前提：手机号必须先在端砚注册过。** 端砚的短信登录只对已注册账号发码，未注册的手机号在 SSO 端收不到验证码。
> 注册入口：<https://discovery.intern-ai.org.cn>（网页上手机号注册，一次即可）。
> 0.4.3 起插件会先查 `register/check`，未注册时直接给出这条指引，而不是抛一个看不懂的 SSO 错误。

**① 手机号验证码登录**

输入 11 位手机号 → 完成阿里云人机验证 → 输入 6 位短信验证码。成功后保存 `uaa-token`，并自动校验取得 `ssoUid`。

**② 粘贴凭据**

接受：

- `uaa-token` 原文（`eyJ…` 开头的 JWT）
- `uaa-token=eyJ…`（从 DevTools 复制整条 Cookie 的形式）
- Agent2API 导出的账号 JSON（含 `uaaToken` / `metadata.uaaToken` / `pluginSecret.uaaToken`）
- 多行文本，每行一个（可写成 `name|eyJ…`）

`uaa-token` 在 `.openxlab.org.cn` 域下的 Cookie 里，约 14 天过期；过期后额度会报"登录态已过期"，重新登录或粘贴新 token 即可，账号不用删。

---

## 4. 功能与限制

### 支持

| 能力 | 说明 |
| --- | --- |
| 流式对话 | `/chat/new`(scenario:2) → `/chat/{id}/local-turns` → `/local-agent/messages`，SSE 转 OpenAI Chat 分片 |
| 工具调用 | OpenAI `tools` → `{name, description, input_schema}`；`tool_use_*` 事件 → `tool_calls` 增量；`finish_reason: tool_calls` |
| 工具结果 | `role:"tool"` + `tool_call_id` → `tool_result` 块 |
| 图片 | `image_url` 的 base64 data URL（PNG / JPEG）→ `image` 块 |
| 思考 | `reasoning_effort` / `thinking` → `thinking{enabled,effort}`；`thinking_delta` → `reasoning_content` |
| 系统提示 | `system` / `developer` → `system: string[]` |
| 多轮会话 | 按 `session`（`x-session-id` / `prompt_cache_key`）或 system+首条用户消息指纹映射 `chat_id`，6 小时 TTL；消息历史每轮完整发送 |
| 模型目录 | `/api/orbit/v1/local-agent/models` 在线刷新，离线兜底 6 个模型 |
| 墨点额度 | 5 小时窗口 / 7 天窗口 / 月度免费包 |
| 到期提示 | 账号视图带 `expiresAt` / `expiresInDays`；剩余 ≤3 天时 `needsRelogin` 置位并给出原因，`token.expiring` 同步返回 true（端砚无续期接口，只能重新登录） |

### 模型（在线目录 2026-12-18）

| ID | 上下文 | 最大输出 | 思考档位 |
| --- | --- | --- | --- |
| `Auto`（Default，canonical `deepseek-v4.1-flash-1017`） | 1,000,000 | 65,536 | low / high |
| `Deepseek-v4.1-Flash-1017` | 1,000,000 | 65,536 | low / high |
| `GLM-5.3` | 1,000,000 | 131,072 | low / medium / high |
| `书生-S2.1-Flash` | 524,288 | 131,072 | low / high |
| `书生-Atria-Dawn` | 512,000 | 32,768 | 无档位 |
| `书生-A1.5` | 256,000 | 16,384 | low / medium / high |

### 已知限制（上游协议本身）

> **必须已注册**：未注册手机号无法短信登录（见上一节）。插件不替代网页注册流程。

- **单请求最多 4 张图片**。超出时插件保留历史中**最近的 4 张**，更早的替换为 `[较早的图片已省略…]` 文本占位，避免整条请求失败。
- **工具 schema 会被清洗**：桌面网关的 JSON Schema 适配器不接受空 schema `{}`、`nullable`、`example`、`unevaluated*`；`additionalProperties: {}` 会改成 `true`，空 schema 会改成全类型 union。语义基本不变，但 `nullable: true` 会变成 `type: ["x","null"]`。
- **`tool_choice` 只支持 `auto` / `none`**，其它取值（`required` / `any` / 指定函数）会被映射为 `auto`。
- **只支持 PNG / JPEG 的 base64 data URL**，远程图片 URL 会明确报错。
- **`system` 是字符串数组**，多条 system 消息会逐条下发。
- 请求上限（上游 `/local-agent/models` 的 `limits`）：请求体 8 MiB、消息数 2000、工具数 64、工具名 64 字节、工具描述 4096 字节、工具 schema 256 KiB。
- **历史每轮完整重发**：客户端协议没有增量续传，长会话每轮都是全量 prompt（这也是缓存前缀稳定很重要的原因）。
- **上游偶发不给 `message_end`**：长会话（数十万 token）上实测偶发断流。0.4.4 起若已经输出过有效内容，就按正常收尾（补 `finish_reason` + `[DONE]`），不再把用户已经看到的完整回答记成失败。

---

## 5. 构建

依赖 Rust 1.88+ 与 `wasm32-unknown-unknown`；SDK 已 vendored 在 `vendor/agent2api-wasm-sdk`（AGPL-3.0-only，全文见 `licenses/`）。

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

### Windows 注意

工程路径含非 ASCII 字符（如 `D:\Desktop\测试用\…`）时，GNU 链接器会把构建脚本的输出路径写坏而失败。把 `CARGO_TARGET_DIR` 指到纯 ASCII 路径即可；本机没有 VS C++ build tools 时必须用 GNU host 工具链：

```bash
CARGO_TARGET_DIR=D:/a2a_build/intern-inkstone-target \
  cargo +stable-x86_64-pc-windows-gnu build --release --target wasm32-unknown-unknown
```

产物：`…/release/agent2api_wasm_intern_inkstone.wasm`。

### 打包

ZIP 根目录放这些（不要多套一层目录）：

```
pack.json
wasm.json
intern_inkstone.wasm        # 由 agent2api_wasm_intern_inkstone.wasm 重命名
assets/logo.svg
licenses/agent2api-wasm-sdk-AGPL-3.0.txt
```

命名必须是 `{pack.id}-{pack.version}-wasm32-unknown-unknown.zip`。可用 `dist/pkg/` 作为暂存目录，改完 `pack.json` / wasm 后重新压一次。

---

## 6. 目录结构

```
agent2api-wasm-intern-inkstone/
├─ pack.json                 包清单（单 provider、入口、图标）
├─ wasm.json                 沙箱权限（origins / requires / memory）
├─ Cargo.toml
├─ src/
│  ├─ lib.rs                 方法分派 + provider metadata
│  ├─ account.rs             凭据解析 / 账号归一 / identity
│  ├─ api.rs                 上游 HTTP（客户端协议 + TokenPlan 额度）
│  ├─ chat.rs                对话转发：请求映射、SSE 转换、工具、图片、会话状态
│  ├─ login.rs               手机号验证码登录（SSO + 阿里云验证）
│  ├─ models.rs              模型目录（在线 + 兜底）
│  ├─ usage.rs               墨点额度
│  └─ errors.rs              错误分类
├─ assets/logo.svg
├─ vendor/agent2api-wasm-sdk 内置 SDK
├─ licenses/
├─ docs/
│  ├─ protocol.md            上游接口契约（逆查记录）
│  ├─ build-and-deploy.md    构建、打包、隔离测试、安装验证清单
│  └─ changelog.md           版本演进与踩坑索引
└─ dist/                     打好的 zip + 暂存目录 pkg/
```

细节见 [`docs/protocol.md`](docs/protocol.md)（接口契约与逆查记录）、[`docs/build-and-deploy.md`](docs/build-and-deploy.md)（构建/打包/测试/验证清单）、[`docs/changelog.md`](docs/changelog.md)（版本演进与踩坑索引）。

---

## 7. 验证情况

**已实测通过**（隔离 Agent2API 3.7.2 + 远程 3.7.2）：

- 安装 / 预览 / 加载就绪，`crashes: 0`
- 账号导入（仅 `uaa-token`，自动取 `ssoUid`）/ 模型刷新 6 个 / 墨点额度 3 个窗口
- 非流式 + 流式对话、`reasoning_effort=high` → `reasoning_content`、`[DONE]`、usage
- 工具调用（`tool_calls` + `finish_reason: tool_calls`）、工具结果回传、图片输入
- ZCode 的 55 个工具（清洗后）与含 6 张图片的历史（裁到 4 张）经网关调用均 200
- 0.4.3 新增：账号视图返回 `expiresAt=1798770436000` / `expiresInDays=14`；未注册手机号返回中文注册指引
- 0.4.4：长回答流式回归通过（583 个分片、`[DONE]` 与 `finish_reason` 齐全、usage 正常计入）

**未验证 / 待确认**（`verified` 仍为 `false` 的原因）：

- 手机号验证码登录的**完整真实链路**（真实短信 → `byPhone` → `uaa-token`）：发送验证码一步（返回阿里云验证配置）已验证，收码后的换 token 未用真实手机号走通。
- **自动注册**未实现：`register/byPhone` 需要「先对该手机号调用过 `register/getSmsCode`」才会通过参数校验，手上没有未注册手机号可验证，因此只做「未注册即提示去网页注册」，不提交无法验证的注册请求。
- 上游若调整协议或限制（图片张数、schema 规则），需要重新抓包比对。

---

## 8. 声明

非官方实现，与上海人工智能实验室 / OpenXLab 无关；使用前请自行确认是否符合其服务条款。仓库内代码以 **AGPL-3.0-only** 发布（因依赖同为 AGPL 的 `agent2api-wasm-sdk`）。
