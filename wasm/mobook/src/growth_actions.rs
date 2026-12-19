//! 成长任务 API 执行器：按活动 ID 调用墨宝自己的业务接口，完成后再由
//! `onboarding_claim` 统一领取墨豆。
//!
//! 复用文件：
//! - 审校专家：上传一份最小 PDF 并发送文件审校（每次算 1 次稿件审校）；
//! - 图片笔记：上传内置测试图片、创建 IMAGE 笔记并触发智能总结；
//! - 录音笔记：现场生成 301 秒 WAV、创建 AUDIO 笔记；
//! - 专家/技能/小红书：创建对应专家会话并发送一次请求。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::{
    bot_of, fetch_task_list, gateway_code, gateway_message, gateway_signed, GROWTH_TASK_IDS,
};

const PNG_NOTE: &[u8] = include_bytes!("growth_note.png");
const DOCX_REVIEW: &[u8] = include_bytes!("growth_review.docx");
const SKILL_REFERENCE: &str = "[WORD]参考文献（页下注/文末）核查";
const SKILL_PDF_COMPARE: &str = "对校（PDF文档比对）";
const SKILL_PROPOSAL: &str = "选题报告 AI生成";

struct Api {
    token: String,
    app: i64,
    user: i64,
    bot_id: i64,
    bot_token: String,
    bot_status: String,
}

pub fn task_status(items: &[Value], activity_id: i64) -> i64 {
    crate::task_item(items, activity_id)
        .and_then(|item| item["userTaskRecord"]["status"].as_i64())
        .unwrap_or(0)
}

fn task_finish_count(items: &[Value], activity_id: i64) -> i64 {
    crate::task_item(items, activity_id)
        .and_then(|item| item["userTaskRecord"]["ext"]["finishCounts"].as_i64())
        .unwrap_or(0)
}

impl Api {
    fn new(token: &str, app: i64, user: i64) -> Result<Self> {
        let Some((bot_id, bot_token, bot_status)) = bot_of(token, user, app) else {
            return Err(Error::http(502, "墨宝没有可用机器人凭据，无法执行成长任务"));
        };
        Ok(Self { token: token.to_string(), app, user, bot_id, bot_token, bot_status })
    }

    fn call(&self, path: &str, body: &Value) -> Result<Value> {
        gateway_signed(&self.token, path, body, self.user, self.app)
    }

    fn new_session(&self, agent_id: i64, agent_type: &str, version: &str) -> Result<(i64, String)> {
        let mut body = json!({
            "agent_id": agent_id,
            "agent_type": agent_type,
            "bot_id": self.bot_id,
            "bot_token": self.bot_token
        });
        if !version.is_empty() {
            body["version"] = json!(version);
        }
        let response = self.call("/chat/new_session", &body)?;
        if gateway_code(&response) != 0 {
            return Err(Error::http(502, gateway_message(&response, "创建墨宝会话失败")));
        }
        let data = &response["data"];
        let sid = data["session_id"].as_i64().unwrap_or(0);
        if sid <= 0 {
            return Err(Error::http(502, "墨宝没有返回会话 ID"));
        }
        Ok((sid, data["agent_clone_code"].as_str().unwrap_or("").to_string()))
    }

    fn send_chat(
        &self,
        sid: i64,
        agent_id: i64,
        clone_code: &str,
        model: &str,
        text: &str,
        files: Value,
        skills: Value,
    ) -> Result<()> {
        let mut message = json!({
            "text": text,
            "human_input_text": text,
            "files": files,
            "review_revision_scope": [],
            "corpus": []
        });
        if skills.as_array().is_some_and(|array| !array.is_empty()) {
            message["skills_scope"] = skills;
        }
        let agent_code = if agent_id == 13 { "AI_CLAW" } else { "CHAT" };
        let mut body = json!({
            "session_id": sid,
            "options": { "thinking": 0, "networking": 1 },
            "message": message,
            "attachments": [],
            "agent_id": agent_id,
            "agent_clone_code": clone_code,
            "agent_code": agent_code,
            "bot_id": self.bot_id,
            "bot_token": self.bot_token
        });
        if !model.is_empty() {
            body["model"] = json!(model);
        }
        let response = self.call(
            "/chat/chat_service",
            &body,
        )?;
        if gateway_code(&response) != 0 {
            return Err(Error::http(502, gateway_message(&response, "发送墨宝对话失败")));
        }
        Ok(())
    }

    fn exact_chat(&self, agent_id: i64, version: &str, model: &str, text: &str, skills: Value) -> Result<()> {
        let (sid, clone) = if agent_id == 13 {
            let (sid, clone) = self.new_session(13, "mobook", "")?;
            (sid, clone)
        } else {
            self.new_session(agent_id, "specialist", version)?
        };
        self.send_chat(sid, agent_id, &clone, model, text, json!([]), skills)
    }

    fn activate(&self, activity_id: i64) {
        let _ = self.call(
            "/activity/addUserTask",
            &json!({ "userId": self.user, "activityId": activity_id }),
        );
    }

    fn upload_oss(&self, file_name: &str, mime: &str, bytes: &[u8]) -> Result<(String, String)> {
        let sts = self.call(
            "/user/getStsTokenByAsync",
            &json!({ "sourceFileName": file_name, "isPrivate": 1 }),
        )?;
        if gateway_code(&sts) != 0 {
            return Err(Error::http(502, gateway_message(&sts, "获取墨宝上传凭据失败")));
        }
        let data = &sts["data"];
        let key = format!(
            "{}{}",
            data["uploadDir"].as_str().unwrap_or(""),
            data["ossFileKey"].as_str().unwrap_or("")
        );
        let protocol = data["protocol"].as_str().unwrap_or("https");
        let endpoint = data["endPoint"].as_str().unwrap_or("dcg-mobook-prod.shuwenda.com");
        let boundary = format!("----mobook-growth-{}", sdk::now());
        let fields = [
            ("key", key.clone()),
            ("policy", data["policy"].as_str().unwrap_or("").to_string()),
            ("OSSAccessKeyId", data["tempAccessKeyId"].as_str().unwrap_or("").to_string()),
            ("Signature", data["signature"].as_str().unwrap_or("").to_string()),
            ("x-oss-security-token", data["tempSecurityToken"].as_str().unwrap_or("").to_string()),
            ("success_action_status", "200".to_string()),
            ("Content-Type", mime.to_string()),
        ];
        let mut body = Vec::with_capacity(bytes.len() + 2048);
        for (name, value) in fields {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes());
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\n").as_bytes(),
        );
        body.extend_from_slice(format!("Content-Type: {mime}\r\n\r\n").as_bytes());
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = format!("{protocol}://{endpoint}");
        let response = http::open_raw_timeout(
            "POST",
            &url,
            json!({ "content-type": format!("multipart/form-data; boundary={boundary}") }),
            Some(&body),
            60_000,
        )?;
        let status = response.status;
        if !(200..300).contains(&status) {
            let detail = response
                .bytes(64 * 1024)
                .map(|bytes| String::from_utf8_lossy(&bytes).chars().take(200).collect::<String>())
                .unwrap_or_default();
            return Err(Error::http(502, format!("上传素材到墨宝失败（HTTP {status}）：{detail}")));
        }
        let _ = response.bytes(64 * 1024);
        let signed = self.call("/user/generateSignUrl", &json!({ "cloudPlatform": 0, "fileName": key }))?;
        if gateway_code(&signed) != 0 {
            return Err(Error::http(502, gateway_message(&signed, "生成素材签名地址失败")));
        }
        let url = signed["data"]["filePath"].as_str().unwrap_or("").to_string();
        if url.is_empty() {
            return Err(Error::http(502, "墨宝没有返回素材签名地址"));
        }
        Ok((key, url))
    }

    fn upload_chat_file(&self, file_name: &str, key: &str) -> Result<i64> {
        let response = self.call(
            "/chat/upload_file",
            &json!({ "file_name": file_name, "file_url": key, "agent_id": 0 }),
        )?;
        if gateway_code(&response) != 0 {
            return Err(Error::http(502, gateway_message(&response, "登记聊天文件失败")));
        }
        let file_id = response["data"]["file_id"].as_i64().unwrap_or(0);
        if file_id <= 0 {
            return Err(Error::http(502, "墨宝没有返回聊天文件 ID"));
        }
        Ok(file_id)
    }

    fn skill_chat(&self, skill_name: &str, skill_code: &str, skill_id: i64, text: &str) -> Result<()> {
        let skill = json!([{
            "addChat": true,
            "url": "",
            "name": skill_name,
            "shortName": skill_name,
            "bizType": "skill",
            "skillCode": skill_code,
            "skillId": skill_id
        }]);
        self.exact_chat(16, "1.0.45", "", text, skill)
    }

    fn scheduled_task_chat(&self, model: &str) -> Result<()> {
        let (sid, clone) = self.new_session(13, "mobook", "")?;
        let human = "请帮我创建一个定时任务：每天上午9:00提醒我“记得喝水”，请直接创建。";
        let text = format!("设置一个定时任务，每天  告诉我 ，请按要求执行。\n{human}");
        let message = json!({
            "text": text,
            "human_input_text": human,
            "files": [],
            "review_revision_scope": [{
                "id": "scheduled-task-draft",
                "value": -94001,
                "title": "新建定时任务",
                "slotConfig": [
                    { "type": "text", "key": "pre1", "value": "设置一个定时任务，每天 " },
                    { "type": "content", "key": "time", "defaultValue": "", "placeholder": "时间" },
                    { "type": "text", "key": "mid", "value": " 告诉我 " },
                    { "type": "content", "key": "reminder", "defaultValue": "", "placeholder": "提醒内容" },
                    { "type": "text", "key": "post", "value": "，请按要求执行。" }
                ]
            }],
            "corpus": []
        });
        let mut body = json!({
            "session_id": sid,
            "options": { "thinking": 0, "networking": 1 },
            "message": message,
            "attachments": [],
            "agent_id": 13,
            "agent_clone_code": clone,
            "agent_code": "AI_CLAW",
            "bot_id": self.bot_id,
            "bot_token": self.bot_token
        });
        if !model.is_empty() {
            body["model"] = json!(model);
        }
        let response = self.call("/chat/chat_service", &body)?;
        if gateway_code(&response) != 0 {
            return Err(Error::http(502, gateway_message(&response, "发送定时任务对话失败")));
        }
        Ok(())
    }
}

fn sample_wav() -> Vec<u8> {
    // 301 秒、2 kHz、8 bit 单声道：足够声明 5 分钟录音，约 602 KB，低于内联阈值。
    let rate = 2_000u32;
    let seconds = 301u32;
    let data_len = rate * seconds;
    let mut out = Vec::with_capacity(44 + data_len as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    out.resize(44 + data_len as usize, 128);
    out
}

fn add_note(
    api: &Api,
    title: &str,
    content_type: &str,
    file_name: &str,
    mime: &str,
    bytes: &[u8],
    extra: Value,
) -> Result<(i64, i64)> {
    let (_, url) = api.upload_oss(file_name, mime, bytes)?;
    let format = file_name.rsplit('.').next().unwrap_or("");
    let child = json!({
        "contentType": content_type,
        "ossUrl": url,
        "mimeType": mime,
        "fileFormat": format,
        "fileSize": bytes.len(),
        "title": title
    });
    let mut body = json!({
        "botToken": api.bot_token,
        "title": title,
        "contentType": content_type,
        "children": [child]
    });
    if content_type == "IMAGE" {
        body["cover"] = json!(url);
    }
    if let Some(map) = body.as_object_mut() {
        if let Some(extra_map) = extra.as_object() {
            for (key, value) in extra_map {
                map.insert(key.clone(), value.clone());
            }
        }
    }
    let response = api.call("/resource/addNote", &body)?;
    if gateway_code(&response) != 0 {
        return Err(Error::http(502, gateway_message(&response, "创建墨宝笔记失败")));
    }
    let content_id = response["data"]["id"].as_i64().unwrap_or(0);
    let library_id = response["data"]["libraryId"].as_i64().unwrap_or(0);
    if content_id <= 0 || library_id <= 0 {
        return Err(Error::http(502, "墨宝没有返回笔记 ID"));
    }
    Ok((content_id, library_id))
}

fn wait_image_summary(api: &Api, content_id: i64, library_id: i64) -> Result<()> {
    let mut summarize_sent = false;
    for _ in 0..6 {
        let _ = sdk::sleep(1_000);
        let detail = api.call(
            "/resource/getContentDetail",
            &json!({ "libraryId": library_id, "contentId": content_id }),
        )?;
        let data = &detail["data"];
        let status = data["processStatus"].as_str().unwrap_or("");
        let ready = data["summaryReady"].as_bool() == Some(true);
        if status == "SUMMARIZING" || status == "DONE" || data["previewReady"].as_bool() == Some(true) {
            if !summarize_sent {
                let _ = api.call(
                    "/resource/summarizeNote",
                    &json!({
                        "botToken": api.bot_token,
                        "contentId": content_id,
                        "libraryId": library_id,
                        "persist": true
                    }),
                );
                summarize_sent = true;
            }
            if ready || status == "DONE" {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// 按活动 ID 触发对应业务动作；只做缺失的任务，已领取/已完成的会跳过。
pub fn complete_pending(
    token: &str,
    app: i64,
    user: i64,
    items: &[Value],
) -> Vec<String> {
    let mut warnings = Vec::new();
    let Ok(api) = Api::new(token, app, user) else {
        warnings.push("没有可用机器人凭据，无法自动完成成长任务".to_string());
        return warnings;
    };
    let pending = |id: i64| task_status(items, id) < 2;

    // 先领取任务（任务未开启前发生的行为不计入进度）。
    for (activity_id, _) in GROWTH_TASK_IDS {
        if task_status(items, *activity_id) == 0 {
            api.activate(*activity_id);
        }
    }

    // 桌面端/默认墨宝对话和 3 专家任务都使用默认专家 13。
    if pending(20) || pending(23) {
        if let Err(error) = api.exact_chat(13, "", "eco", "你好", json!([])) {
            warnings.push(format!("默认对话：{}", error.message));
        }
    }
    if pending(23) {
        if let Err(error) = api.exact_chat(35, "1.0.1", "qwen4-max", "你好，请只回复：收到", json!([])) {
            warnings.push(format!("首席审校：{}", error.message));
        }
        if !(pending(14) || pending(16) || pending(17) || pending(18) || pending(22) || pending(24)) {
            if let Err(error) = api.exact_chat(16, "1.0.45", "", "测试，请只回复：收到", json!([])) {
                warnings.push(format!("审校专家：{}", error.message));
            }
        }
    }

    if pending(19) && api.bot_status == "ready" {
        match api.scheduled_task_chat("booksgpt") {
            Ok(()) => {
                let mut finished = false;
                for _ in 0..12 {
                    let _ = sdk::sleep(1_000);
                    if let Ok(latest) = crate::fetch_task_list(&api.token, api.app, api.user) {
                        if task_status(&latest, 19) >= 2 {
                            finished = true;
                            break;
                        }
                    }
                }
                // 有些账号的 booksgpt 路由不生成回复；改用账号默认模型再发一次。
                if !finished {
                    if let Err(error) = api.scheduled_task_chat("") {
                        warnings.push(format!("创建定时任务：{}", error.message));
                    }
                }
            }
            Err(error) => warnings.push(format!("创建定时任务：{}", error.message)),
        }
    }

    if pending(15) {
        if let Err(error) = api.exact_chat(22, "3.1.1", "", "请为《活着》写一篇简短的小红书图文笔记，包含标题和3个要点。", json!([])) {
            warnings.push(format!("小红书笔记：{}", error.message));
        }
    }

    let skill_names = crate::task_item(items, 24)
        .and_then(|item| item["userTaskRecord"]["ext"]["skillNames"].as_array())
        .cloned()
        .unwrap_or_default();
    let skill_defs = [
        (16i64, SKILL_REFERENCE, "reference-word-reviser", 4739i64,
         "请核查这条参考文献格式是否规范：[1] 张三. 测试书稿[M]. 北京: 测试出版社, 2020."),
        (17, SKILL_PDF_COMPARE, "pdf-compare-unified", 4769,
         "请对校两段文字差异：原文：今天天气很好。修改稿：今天天气很好，适合出门。"),
        (18, SKILL_PROPOSAL, "book-proposal", 4767,
         "请为“人工智能与出版融合发展”生成一份简短的AI选题报告。"),
    ];
    for (task_id, name, code, id, text) in skill_defs {
        let already_used = skill_names
            .iter()
            .any(|value| value.as_str() == Some(name));
        let need = pending(task_id) || (pending(24) && !already_used);
        if !need {
            continue;
        }
        if let Err(error) = api.skill_chat(name, code, id, text) {
            warnings.push(format!("技能 {name}：{}", error.message));
        }
    }

    // 审校专家文件审校：task22 要 3 次，task14 至少要 1 次。
    let review_target = if pending(22) {
        (3 - task_finish_count(items, 22)).clamp(0, 3)
    } else if pending(14) {
        1
    } else {
        0
    };
    if review_target > 0 {
        let mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let mut file_ids = Vec::new();
        for index in 0..review_target {
            let file_id = api
                .upload_oss("growth_review.docx", mime, DOCX_REVIEW)
                .and_then(|(key, _)| api.upload_chat_file("growth_review.docx", &key));
            match file_id {
                Ok(id) => file_ids.push(id),
                Err(error) => {
                    warnings.push(format!("审校文件上传第 {} 次：{}", index + 1, error.message));
                    break;
                }
            }
        }
        let mut sessions = Vec::new();
        if !file_ids.is_empty() {
            for index in 0..file_ids.len() {
                match api.new_session(16, "specialist", "1.0.45") {
                    Ok((sid, clone)) => {
                        if let Err(error) = api.send_chat(
                            sid,
                            16,
                            &clone,
                            "",
                            "你好，请只回复：收到",
                            json!([]),
                            json!([]),
                        ) {
                            warnings.push(format!("审校专家预热第 {} 次：{}", index + 1, error.message));
                            break;
                        }
                        sessions.push((sid, clone));
                    }
                    Err(error) => {
                        warnings.push(format!("审校专家会话：{}", error.message));
                        break;
                    }
                }
            }
        }
        if !sessions.is_empty() {
            // 新建专家会话先完成一次普通对话再投文件，服务端才会把后续文件
            // 计为正式稿件审校；每次审校使用独立 file_id，复用同一个文件只计一次。
            let _ = sdk::sleep(4_500);
            for (index, ((sid, clone), file_id)) in
                sessions.into_iter().zip(file_ids.into_iter()).enumerate()
            {
                let files = json!([{
                    "file_id": file_id,
                    "is_referenced": 0,
                    "source": "upload"
                }]);
                if let Err(error) =
                    api.send_chat(sid, 16, &clone, "", " ", files, json!([]))
                {
                    warnings.push(format!("审校专家第 {} 次：{}", index + 1, error.message));
                    break;
                }
            }
        }
    }

    if pending(28) {
        match add_note(
            &api,
            "成长任务图片笔记",
            "IMAGE",
            "growth_note.png",
            "image/png",
            PNG_NOTE,
            json!({}),
        ) {
            Ok((content_id, library_id)) => {
                if let Err(error) = wait_image_summary(&api, content_id, library_id) {
                    warnings.push(format!("图片笔记总结：{}", error.message));
                }
            }
            Err(error) => warnings.push(format!("图片笔记：{}", error.message)),
        }
    }

    if pending(29) {
        let wav = sample_wav();
        match add_note(
            &api,
            "成长任务录音笔记",
            "AUDIO",
            "growth_audio.wav",
            "audio/wav",
            &wav,
            json!({
                "durationMs": 301000,
                "metadata": { "durationMs": 301000, "noteScene": "DICTATION" }
            }),
        ) {
            Ok((content_id, library_id)) => {
                // 音频转写可能稍慢；只做一次轻量探活/总结请求，失败不影响领奖判定。
                let _ = sdk::sleep(1_000);
                let _ = api.call(
                    "/resource/getContentDetail",
                    &json!({ "libraryId": library_id, "contentId": content_id }),
                );
                let _ = api.call(
                    "/resource/summarizeNote",
                    &json!({
                        "botToken": api.bot_token,
                        "contentId": content_id,
                        "libraryId": library_id,
                        "persist": true
                    }),
                );
            }
            Err(error) => warnings.push(format!("录音笔记：{}", error.message)),
        }
    }

    // 给平台异步事件入账一点时间，再交给上层统一轮询/领取。
    let _ = sdk::sleep(500);
    warnings
}

/// 轮询任务列表直到所有白名单任务达到“已完成/已领取”，最多等 20 秒。
/// 定时任务和审校专家是模型异步执行，实测可能超过 20 秒才回写完成状态。
pub fn wait_until_completed(token: &str, app: i64, user: i64) -> Vec<Value> {
    let mut items = fetch_task_list(token, app, user).unwrap_or_default();
    let bot_ready = crate::bot_of(token, user, app)
        .is_some_and(|(_, _, status)| status == "ready");
    for _ in 0..20 {
        let all_ready = GROWTH_TASK_IDS.iter().all(|(id, _)| {
            let status = task_status(&items, *id);
            (*id == 19 && !bot_ready && status < 2) || status >= 2
        });
        if all_ready {
            break;
        }
        let _ = sdk::sleep(1_000);
        if let Ok(fresh) = fetch_task_list(token, app, user) {
            items = fresh;
        }
    }
    items
}
