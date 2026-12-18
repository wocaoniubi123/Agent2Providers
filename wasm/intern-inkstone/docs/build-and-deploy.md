# 构建与发布清单

面向"改完代码要出包、装到网关、验证"的日常操作。协议细节见 [`protocol.md`](protocol.md)，版本演进见 [`changelog.md`](changelog.md)。

---

## 1. 本机工具链（已就绪）

| 项 | 状态 |
| --- | --- |
| rustup / cargo | `~/.cargo/bin`（rustc 1.100.1） |
| host 工具链 | `stable-x86_64-pc-windows-gnu`（**必须**用这个，本机没有 VS C++ build tools） |
| wasm target | `wasm32-unknown-unknown`（GNU 工具链下安装） |
| SDK | `vendor/agent2api-wasm-sdk`（已 vendored，含 `licenses/`） |

> 新机器重装时：
> ```bash
> # 默认源在国内常卡住，用镜像
> RUSTUP_DIST_SERVER=https://rsproxy.cn RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup \
>   rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
> RUSTUP_DIST_SERVER=https://rsproxy.cn \
>   rustup target add wasm32-unknown-unknown --toolchain stable-x86_64-pc-windows-gnu
> ```

---

## 2. 编译

```bash
cd "D:/Desktop/测试用/agent2api-wasm-intern-inkstone"
export PATH="$HOME/.cargo/bin:$PATH"
CARGO_TARGET_DIR=D:/a2a_build/intern-inkstone-target \
  cargo +stable-x86_64-pc-windows-gnu build --release --target wasm32-unknown-unknown
```

产物：`D:/a2a_build/intern-inkstone-target/wasm32-unknown-unknown/release/agent2api_wasm_intern_inkstone.wasm`

**为什么要 `CARGO_TARGET_DIR`**：工程路径 `D:\Desktop\测试用\…` 含非 ASCII，GNU ld 处理 build script 的输出路径时会乱码，报 `link.exe failed` 或 `ld: cannot open output file …\xb2\xe2…`。

改版本号时要同步改三处：`Cargo.toml` 的 `version`、`pack.json` 的 `version`、文档里的版本号。

---

## 3. 打包

```bash
cd "D:/Desktop/测试用/agent2api-wasm-intern-inkstone"
cp "D:/a2a_build/intern-inkstone-target/wasm32-unknown-unknown/release/agent2api_wasm_intern_inkstone.wasm" dist/intern_inkstone.wasm
mkdir -p dist/pkg/assets dist/pkg/licenses
cp pack.json wasm.json dist/intern_inkstone.wasm dist/pkg/
cp assets/logo.svg dist/pkg/assets/
cp licenses/agent2api-wasm-sdk-AGPL-3.0.txt dist/pkg/licenses/
```

然后压成 `dist/agent2api-wasm-intern-inkstone-<version>-wasm32-unknown-unknown.zip`（文件放在 **ZIP 根**，不要套一层目录），并生成同名 `.sha256`。

用 Python 一次做完（避免 Windows 下 `zip` 不可用）：

```bash
python - <<'PY'
import zipfile, hashlib, os
root = r"D:/Desktop/测试用/agent2api-wasm-intern-inkstone"
pkg = os.path.join(root, "dist", "pkg")
zp = os.path.join(root, "dist", "agent2api-wasm-intern-inkstone-0.4.2-wasm32-unknown-unknown.zip")
with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
    for d, _, fs in os.walk(pkg):
        for f in sorted(fs):
            full = os.path.join(d, f)
            z.write(full, os.path.relpath(full, pkg).replace("\\", "/"))
h = hashlib.sha256(open(zp, "rb").read()).hexdigest()
open(zp + ".sha256", "w").write(f"{h}  {os.path.basename(zp)}\n")
print(os.path.getsize(zp), h)
PY
```

包体约束（宿主会校验）：ZIP ≤ 24 MiB、`.wasm` ≤ 16 MiB、单 provider、ZIP 根有 `pack.json` / `wasm.json` / 入口 wasm。

自检：

```bash
python -c "d=open(r'D:/Desktop/测试用/agent2api-wasm-intern-inkstone/dist/intern_inkstone.wasm','rb').read(); print(len(d), 'wasi' , d.count(b'wasi'), 'a2a_call', d.count(b'a2a_call'))"
```

期望 `wasi 0`、`a2a_call 1`（零 WASI 是硬要求）。

---

## 4. 隔离测试（不碰生产数据）

```bash
mkdir -p /d/a2a_build/a2a_home
cd /tmp/a2a_server/dist
AGENT2API_PROXY_HOME="D:/a2a_build/a2a_home" \
AGENT2API_HOST="127.0.0.1" AGENT2API_PROXY_PORT="3999" \
  ./agent2api-server.exe
```

首次需注册管理员：`GET /api/panel/captcha` 拿 altcha 题 → 解 `sha256(salt+n)==challenge` → `POST /api/panel/setup?auth-mode=body`（头 `x-panel-auth-mode: body`）。返回的 `accessToken` 放 `x-panel-token` 头。

服务端二进制来自 GitHub release `agent2api-server-windows-amd64.zip`（直连常 reset，加 `-x http://127.0.0.1:7897` 走本机代理）。

测完收尾：

```bash
for pid in $(netstat -ano | grep ":3999 " | grep LISTENING | awk '{print $5}' | sort -u); do taskkill //PID $pid //F; done
rm -rf /d/a2a_build/a2a_home
```

---

## 5. 安装与验证

### 5.1 本机（桌面版）

Agent2API → **插件 → 更多操作 → 从文件安装** → 选 zip。账号不用重建（provider id 稳定）。

### 5.2 远程（headless，192.168.1.158:3065）

面板 Web 登录后拿 `x-panel-token`，然后：

```bash
# 预览
curl -X POST "http://192.168.1.158:3065/api/plugins/install?preview=true" \
  -H "x-panel-token: <token>" -H "Content-Type: application/zip" \
  --data-binary @dist/agent2api-wasm-intern-inkstone-0.4.2-wasm32-unknown-unknown.zip

# 正式安装
curl -X POST "http://192.168.1.158:3065/api/plugins/install" \
  -H "x-panel-token: <token>" -H "Content-Type: application/zip" \
  --data-binary @dist/agent2api-wasm-intern-inkstone-0.4.2-wasm32-unknown-unknown.zip
```

### 5.3 验证清单

| 项 | 做法 | 期望 |
| --- | --- | --- |
| 插件就绪 | `GET /api/plugins`，看 `packs[].host` | `ready:true, running:true, crashes:0, lastError:null` |
| 模型目录 | `POST /api/models/refresh {"providers":["intern-inkstone-api"]}` | `failed:0`，6 个客户端模型 |
| 额度 | `GET /api/accounts/usage?id=<accountId>` | `queryStatus:"success"`，三个窗口有数 |
| 对话 | `POST /v1/chat/completions`（带网关 key） | 200，`content` 正常 |
| 工具 | 带 `tools` 请求 | `finish_reason:"tool_calls"`，`tool_calls[].function.arguments` 有值 |
| 工具结果 | `assistant.tool_calls` + `role:"tool"` 再发一轮 | 200，回答基于工具结果 |
| 图片 | `image_url` 传 base64 data URL | 200 |
| 错误日志 | `GET /api/stats/requests?limit=50&view=list&summary=0`，看 `status` / `error` | 无 4xx/5xx |

远程排查日志（需 sudo）：

```bash
echo <sudo密码> | sudo -S -p '' journalctl -u agent2api --since '2026-12-18 12:43:00' --no-pager \
  | grep -iE 'inkstone|image|schema|413|422|❌'
```

最近一次请求的完整抓包：`/var/lib/agent2api/debug/last-request.json`（含 messages/tools，可用于比对 schema）。

---

## 6. 发布到社区（可选，尚未做）

若要发布成第三方插件：

1. GitHub 公开仓库，根目录放 `pack.json` + `wasm.json` + `assets/`，加 topic **`agent2api-plugin`**。
2. 建正式 Release（非 draft / 非 prerelease），上传 `{id}-{version}-wasm32-unknown-unknown.zip` 与 `.sha256`。
3. 真实账号端到端验证通过后，才把 `wasm.json` 的 `verified` 改成 `true`。

当前 `verified: false` 的原因是手机号验证码登录的完整真实链路（收码 → `byPhone` → `uaa-token`）尚未用真实手机号走通；其余能力均已实测。
