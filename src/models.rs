//! 模型目录：`GET /api/model-status`（运行状态端点，不是 `/v1/models`）。
//!
//! - 只取 `modelGroup` 当 id **和**展示名：上游没有下发任何展示名，不编「Codely 基础版」这类假名；
//!   也**不把 `status` 拼进名字**——状态是分钟级波动的运行态，拼进名字会让目录与显示名漂移。
//! - `outage` / `degraded` 的模型**全量保留**：目录因临时故障隐藏模型，会让「模型消失」与
//!   「模型下架」同形。
//! - 不声明 `contextWindow` / `maxOutputTokens`：官方客户端配置里的 `context=202752` /
//!   `maxTokens=16384` 是全局默认，不是逐模型下发；照抄等于把默认值编造成该模型的能力。
//!   这两项是可选字段，省略后由宿主按自己的占位处理。
//! - 读不到（无凭据 / 非 2xx / 非 JSON / 空目录）时回退到参考实现实测的 8 个兜底模型。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::{account, errors, network, token, util};

/// 兜底目录（逐字来自 `/api/model-status` 实测）。
pub const FALLBACK: [&str; 8] = [
    "codely-core",
    "codely-basic",
    "codely-flash",
    "codely-air",
    "codely-vl",
    "DeepSeek-V4.1-Flash",
    "GLM-5.3-FLASH",
    "KIMI-K3",
];

/// 实测（2026-10-20，真凭据逐模型探测）的能力：(id, 支持推理, 支持图片)。
/// 未登记的模型不声明这两项——不按名字推断（`codely-vl` 名字带 vl 却拒图）。
const ABILITIES: [(&str, bool, bool); 5] = [
    ("codely-core", true, false),
    ("codely-basic", false, true),
    ("codely-flash", true, true),
    ("codely-air", true, true),
    ("codely-vl", false, false),
];

fn row(id: &str, source: &str) -> Value {
    let (reasoning, images) = ABILITIES
        .iter()
        .find(|(known, _, _)| *known == id)
        .map(|(_, reasoning, images)| (Some(*reasoning), Some(*images)))
        .unwrap_or((None, None));
    // function calling 是网关层能力（实测 codely-basic / codely-core 均返回标准 delta.tool_calls）。
    let mut row = json!({
        "id": id,
        "name": id,
        "supportsToolCall": true,
        "source": source,
        "verified": false
    });
    if let Some(reasoning) = reasoning {
        row["supportsReasoning"] = json!(reasoning);
    }
    if let Some(images) = images {
        row["supportsImages"] = json!(images);
    }
    row
}

pub fn fallback_rows() -> Vec<Value> {
    FALLBACK.iter().map(|id| row(id, "reference")).collect()
}

/// 从 model-status 报文生成目录行；任何 status 都保留。
pub fn rows_from(status: &Value, source: &str) -> Vec<Value> {
    let mut rows: Vec<Value> = Vec::new();
    let Some(models) = status["models"].as_array().filter(|models| models.len() <= 4096) else {
        return rows;
    };
    for item in models {
        let Some(id) = item["modelGroup"]
            .as_str()
            .map(str::trim)
            .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control))
        else {
            continue;
        };
        if rows.iter().any(|row| row["id"] == id) {
            continue;
        }
        rows.push(row(id, source));
    }
    rows
}

fn static_list() -> Value {
    json!({ "models": fallback_rows(), "meta": { "remote": false, "refreshed_at": 0 } })
}

fn remote_rows() -> Result<Vec<Value>> {
    let current = account::current()?;
    let access = token::ensure(false)?;
    current.unchanged()?;
    let raw = network::send_account(&network::model_status(&access))?;
    if !raw.ok() {
        return Err(errors::http_failure(raw.status, "模型目录查询"));
    }
    let body = network::json(&raw, "模型目录")?;
    Ok(rows_from(&body, "upstream"))
}

pub fn list(params: &Value) -> Result<Value> {
    if params["account"].as_str().is_none_or(str::is_empty) {
        return Ok(static_list());
    }
    match remote_rows() {
        // 空数组也不算成功：否则「远端读到了但为空」会把兜底表永久顶掉。
        Ok(rows) if !rows.is_empty() => Ok(json!({
            "models": rows,
            "meta": { "remote": true, "refreshed_at": util::now()? }
        })),
        _ => Ok(static_list()),
    }
}

pub fn refresh(params: &Value) -> Result<Value> {
    if params["account"].as_str().is_none_or(str::is_empty) {
        return Ok(json!({
            "refreshed": false,
            "message": "没有主程序选定的 Codely 账号，已保留兜底目录"
        }));
    }
    match remote_rows() {
        Ok(rows) if !rows.is_empty() => Ok(sdk::catalog::refreshed(rows)),
        Ok(_) => Ok(sdk::catalog::failed("Codely 模型目录为空，已保留兜底目录")),
        Err(error) => Ok(sdk::catalog::failed(&format!(
            "Codely 模型目录读取失败（{}），已保留兜底目录",
            error.message
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoints;

    #[test]
    fn fallback_lists_the_eight_recorded_models_verbatim() {
        let rows = fallback_rows();
        assert_eq!(rows.len(), 8);
        for row in &rows {
            assert_eq!(row["id"], row["name"]);
            assert!(row["id"].as_str().is_some_and(|id| FALLBACK.contains(&id)));
            assert!(row.get("contextWindow").is_none());
            assert!(row.get("maxOutputTokens").is_none());
        }
        assert_eq!(rows[0]["id"], "codely-core");
        assert_eq!(rows[7]["id"], "KIMI-K3");
    }

    #[test]
    fn remote_rows_use_model_group_for_id_and_name_and_keep_every_status() {
        let status = json!({ "stale": false, "models": [
            { "modelGroup": "codely-basic", "status": "operational", "tokPerS": 101.3 },
            { "modelGroup": "codely-core", "status": "degraded" },
            { "modelGroup": " KIMI-K3 ", "status": "outage" },
            { "modelGroup": "some-new-model" },
            { "modelGroup": "codely-basic" },
            { "modelGroup": "" },
            { "status": "operational" },
            "not-an-object"
        ] });
        let rows = rows_from(&status, "upstream");
        let ids: Vec<&str> = rows.iter().map(|row| row["id"].as_str().unwrap_or_default()).collect();
        assert_eq!(ids, ["codely-basic", "codely-core", "KIMI-K3", "some-new-model"]);
        for row in &rows {
            assert_eq!(row["id"], row["name"], "status is never folded into the name");
            assert_eq!(row["source"], "upstream");
            assert!(row.get("contextWindow").is_none());
        }
        assert_eq!(rows[0]["supportsImages"], true);
        // codely-basic 实测无思考链：如实声明为不支持推理。
        assert_eq!(rows[0]["supportsReasoning"], false);
        assert_eq!(rows[1]["supportsReasoning"], true);
        assert_eq!(rows[1]["supportsImages"], false);
        // 未实测的模型不编造推理 / 图片能力。
        assert!(rows[2].get("supportsReasoning").is_none());
        assert!(rows[2].get("supportsImages").is_none());
        assert!(rows.iter().all(|row| row["supportsToolCall"] == true));
    }

    #[test]
    fn malformed_status_payloads_yield_no_rows() {
        assert!(rows_from(&json!({}), "upstream").is_empty());
        assert!(rows_from(&json!({ "models": "x" }), "upstream").is_empty());
        assert!(rows_from(&json!({ "models": [] }), "upstream").is_empty());
        let huge = json!({ "models": vec![json!({ "modelGroup": "m" }); 4097] });
        assert!(rows_from(&huge, "upstream").is_empty());
        assert!(endpoints::MODEL_STATUS.ends_with("/api/model-status"));
    }
}
