//! WPS 灵犀的固定来源与路径；不接受用户覆盖 host/path。

pub const PROVIDER: &str = "wps-lingxi";
pub const BASE: &str = "https://lingxi.wps.cn";

/// 模型目录（含倍率、思考档位、上下文）
pub const PLANS_PATH: &str = "/api/aioffice/v1/sessions/plans";
/// 对话（SSE）
pub const CHAT_PATH: &str = "/api/public/v1/agent-runtime/chat/completions";
/// 智点余额
pub const BALANCE_PATH: &str = "/api/public/v1/credits/balance";
/// 收入明细（积分包名字 task_name 的来源）
pub const CREDITS_TRANSACTION_PATH: &str = "/api/public/v1/credits/transaction/list?type=income&include_future=true";
/// 成长计划（每日登录 / 每日任务 / 成长任务）
pub const GROWTH_PLAN_PATH: &str = "/api/public/v1/growth_plan";
/// 新人体验（新人智点，无需验证码）
pub const NEW_USER_TRIAL_CHECK_PATH: &str = "/api/public/v1/privileges/new_user_trial/check?entry_point=pc_web";
pub const NEW_USER_TRIAL_CLAIM_PATH: &str = "/api/public/v1/privileges/new_user_trial/claim";
/// 对话前的会话 / run 登记
pub const COWORK_SESSIONS_PATH: &str = "/api/aioffice/v1/cowork/sessions";
pub const CREDITS_RUNS_PATH: &str = "/api/public/v1/credits/runs";
/// 体验版免费订阅（月度 800 智点）状态 / 领取
pub const MONTHLY_STATUS_PATH: &str = "/api/public/v1/privileges/monthly/status";
pub const MONTHLY_CLAIM_PATH: &str = "/api/public/v1/privileges/monthly/claim";

/// 桌面态固定指纹
pub const ACCESS_ID: &str = "lx_426d245fefe40087";
/// WPS-2 签名密钥（客户端全局固定）
pub const APPKEY: &str = "nEBOC8vQh3kEL5v2OuQWF5PsxYUHvC1ld89NCyle/g0=";
pub const USER_AGENT: &str = "Go-http-client/1.1";
pub const CLIENT_VERSION: &str = "222";

/// 网页登录打开的页面
pub const LOGIN_URL: &str = "https://lingxi.wps.cn/_desktop/lingxi/";

pub const MAX_SID_CHARS: usize = 512;
pub const MAX_UID_CHARS: usize = 64;
