//! 登录入口的文案与声明：网页设备授权 + 令牌粘贴 / 凭据 JSON 导入（兜底）。

use agent2api_wasm_sdk::{json, Value};

/// 归一化主程序传来的语言标记；认不出时用简体中文，不因语言标记拒绝登录。
pub fn locale(value: Option<&str>) -> &'static str {
    let value = value.unwrap_or("zh-CN").trim();
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("en") {
        "en"
    } else if lower.starts_with("ja") {
        "ja"
    } else if lower.starts_with("ko") {
        "ko"
    } else if lower.starts_with("pt") {
        "pt-BR"
    } else if lower.starts_with("zh")
        && ["tw", "hk", "mo", "hant"].iter().any(|mark| lower.contains(mark))
    {
        "zh-Hant"
    } else {
        "zh-CN"
    }
}

struct Texts {
    device: &'static str,
    device_hint: &'static str,
    paste: &'static str,
    paste_hint: &'static str,
    json: &'static str,
    json_hint: &'static str,
    credential: &'static str,
    note: &'static str,
}

fn texts(locale: &str) -> Texts {
    match locale {
        "en" => Texts {
            device: "Browser device authorization",
            device_hint: "Approve the Codely (Unity China) account on the official page; the account is added automatically. No local callback is used.",
            paste: "Paste tokens",
            paste_hint: "Paste the access_token; add the refresh_token to enable automatic renewal.",
            json: "Import credentials JSON",
            json_hint: "Select or paste a JSON with access_token (and optionally refresh_token) to add the account.",
            credential: "Credentials JSON",
            note: "Note",
        },
        "ja" => Texts {
            device: "ブラウザーでデバイス認証",
            device_hint: "公式ページで Codely（Unity 中国版）アカウントを認証すると自動で追加されます。ローカルコールバックは使いません。",
            paste: "トークンを貼り付け",
            paste_hint: "access_token を貼り付けてください。refresh_token を追加すると自動更新に対応します。",
            json: "認証情報 JSON を取り込み",
            json_hint: "access_token（任意で refresh_token）を含む JSON を選択または貼り付けてアカウントを取り込みます。",
            credential: "認証情報 JSON",
            note: "メモ",
        },
        "ko" => Texts {
            device: "브라우저 기기 인증",
            device_hint: "공식 페이지에서 Codely(Unity 중국판) 계정을 인증하면 자동으로 추가됩니다. 로컬 콜백은 사용하지 않습니다.",
            paste: "토큰 붙여넣기",
            paste_hint: "access_token을 붙여넣으세요. refresh_token을 추가하면 자동 갱신이 지원됩니다.",
            json: "자격 증명 JSON 가져오기",
            json_hint: "access_token(선택적으로 refresh_token)이 포함된 JSON을 선택하거나 붙여넣어 계정을 추가합니다.",
            credential: "자격 증명 JSON",
            note: "메모",
        },
        "pt-BR" => Texts {
            device: "Autorizar dispositivo no navegador",
            device_hint: "Autorize a conta Codely (Unity China) na página oficial; a conta é adicionada automaticamente, sem retorno local.",
            paste: "Colar tokens",
            paste_hint: "Cole o access_token; inclua o refresh_token para ativar a renovação automática.",
            json: "Importar JSON de credenciais",
            json_hint: "Selecione ou cole um JSON com access_token (e, opcionalmente, refresh_token) para adicionar a conta.",
            credential: "Credenciais JSON",
            note: "Observação",
        },
        "zh-Hant" => Texts {
            device: "網頁裝置授權",
            device_hint: "在官方頁面確認 Codely（Unity 團結引擎）帳號授權即可自動新增帳號，不使用本機回呼。",
            paste: "貼上權杖",
            paste_hint: "貼上 access_token 即可新增帳號；一併提供 refresh_token 可支援自動續期。",
            json: "匯入憑據 JSON",
            json_hint: "選擇或貼上包含 access_token（可選 refresh_token）的 JSON 即可匯入帳號。",
            credential: "憑據 JSON",
            note: "備註",
        },
        _ => Texts {
            device: "网页设备授权",
            device_hint: "在打开的 Codely（Unity 团结引擎）官方页面完成登录并确认授权，即可自动添加账号；不使用本机回调。",
            paste: "粘贴令牌",
            paste_hint: "粘贴 access_token 即可添加账号；一并提供 refresh_token 可支持自动续期。",
            json: "导入凭据 JSON",
            json_hint: "选择或粘贴包含 access_token（可选 refresh_token）的 JSON 即可导入账号。",
            credential: "凭据 JSON",
            note: "备注",
        },
    }
}

/// `admin.action auth.methods` 的入口声明。
pub fn methods(locale: &str) -> Value {
    let text = texts(locale);
    json!({ "methods": [
        { "methodIndex": 0, "type": "oauth", "label": text.device, "instructions": text.device_hint,
            "prompts": [], "browserMode": "choice", "manualCallback": false, "callbackInput": "url" },
        { "methodIndex": 1, "type": "api", "label": text.paste, "instructions": text.paste_hint, "prompts": [
            { "key": "accessToken", "type": "text", "label": "Access Token", "secret": true },
            { "key": "refreshToken", "type": "text", "label": "Refresh Token", "secret": true, "optional": true },
            { "key": "name", "type": "text", "label": text.note, "optional": true } ] },
        { "methodIndex": 2, "type": "api", "label": text.json, "instructions": text.json_hint, "prompts": [
            { "key": "credentialJson", "type": "text", "label": text.credential, "secret": true },
            { "key": "name", "type": "text", "label": text.note, "optional": true } ] }
    ] })
}

/// 登录窗口上给用户的操作说明。
pub fn instructions(locale: &str, user_code: &str, expires_s: i64) -> String {
    let minutes = (expires_s / 60).max(1);
    match locale {
        "en" if user_code.is_empty() => format!("Sign in to your Codely (Unity China) account on the official page and approve access (valid for {minutes} min)."),
        "en" => format!("Approve access on the official page; enter the code {user_code} if asked (valid for {minutes} min)."),
        "ja" if user_code.is_empty() => format!("公式ページで Codely（Unity 中国版）アカウントにログインして承認してください（{minutes} 分間有効）。"),
        "ja" => format!("公式ページで承認してください。コードの入力を求められたら {user_code} を入力します（{minutes} 分間有効）。"),
        "ko" if user_code.is_empty() => format!("공식 페이지에서 Codely(Unity 중국판) 계정으로 로그인하고 승인하세요({minutes}분간 유효)."),
        "ko" => format!("공식 페이지에서 승인하세요. 코드를 요구하면 {user_code}을 입력하세요({minutes}분간 유효)."),
        "pt-BR" if user_code.is_empty() => format!("Entre na sua conta Codely (Unity China) na página oficial e aprove o acesso (válido por {minutes} min)."),
        "pt-BR" => format!("Aprove o acesso na página oficial; informe o código {user_code} se solicitado (válido por {minutes} min)."),
        "zh-Hant" if user_code.is_empty() => format!("在官方頁面登入 Codely（Unity 團結引擎）帳號並確認授權（{minutes} 分鐘內有效）。"),
        "zh-Hant" => format!("在官方頁面確認授權；如需輸入驗證碼請填寫 {user_code}（{minutes} 分鐘內有效）。"),
        _ if user_code.is_empty() => format!("在打开的官方页面登录 Codely（Unity 团结引擎）账号并确认授权（{minutes} 分钟内有效），完成后自动添加账号。"),
        _ => format!("在打开的官方页面确认授权；如需输入验证码请填写 {user_code}（{minutes} 分钟内有效），完成后自动添加账号。"),
    }
}

/// 轮询中的非终态提示。
pub fn progress(locale: &str, step: &str) -> &'static str {
    match (locale, step) {
        ("en", "expired") => "Device authorization was canceled or expired; start again.",
        ("ja", "expired") => "デバイス認証が取り消されたか期限切れです。再度開始してください。",
        ("ko", "expired") => "기기 인증이 취소되었거나 만료되었습니다. 다시 시작하세요.",
        ("pt-BR", "expired") => "A autorização foi cancelada ou expirou; inicie novamente.",
        ("zh-Hant", "expired") => "裝置授權已取消或過期，請重新發起。",
        (_, "expired") => "设备授权已取消或过期，请重新发起。",
        ("en", "unknown") => "The previous authorization result could not be confirmed. Start again; the authorization code was not re-exchanged.",
        ("ja", "unknown") => "前回の認証結果を確認できません。認証コードを再交換せず、新しい認証を開始してください。",
        ("ko", "unknown") => "이전 인증 결과를 확인하지 못했습니다. 인증 코드를 다시 교체하지 않았으니 새 인증을 시작하세요.",
        ("pt-BR", "unknown") => "O resultado anterior não foi confirmado. Inicie novamente; o código de autorização não foi trocado de novo.",
        ("zh-Hant", "unknown") => "上輪授權結果未確認，請重新發起；未重複兌換授權碼。",
        (_, "unknown") => "上轮授权结果未确认，请重新发起；未重复兑换授权码。",
        ("en", _) => "The authorization service is temporarily unreachable. Waiting before retrying.",
        ("ja", _) => "認証サービスに一時的に接続できません。再試行を待っています。",
        ("ko", _) => "인증 서비스에 일시적으로 연결할 수 없습니다. 재시도를 기다립니다.",
        ("pt-BR", _) => "O serviço de autorização está temporariamente indisponível. Aguardando nova tentativa.",
        ("zh-Hant", _) => "裝置授權服務暫時不可達，正在等待重試。",
        _ => "设备授权服务暂时不可达，正在等待重试。",
    }
}

/// 终态失败的说明。
pub fn failure(locale: &str, kind: &str, detail: &str) -> String {
    let detail = if detail.is_empty() { String::new() } else { format!("：{detail}") };
    match (locale, kind) {
        ("en", "denied") => format!("Authorization was denied{detail}."),
        ("en", "expired") => "The device code expired. Start again.".to_string(),
        ("en", "completed") => "The authorization code was already taken. Start again.".to_string(),
        ("en", "transport") => "Cannot reach the Codely sign-in service after 5 consecutive failures. Try again later.".to_string(),
        ("en", "rejected") => format!("The sign-in service rejected the poll request{detail}."),
        ("en", "exchange") => format!("Exchanging the authorization code for tokens failed{detail}."),
        ("en", "account") => format!("The account could not be created{detail}."),
        (_, "denied") => format!("授权已被拒绝{detail}。"),
        (_, "expired") => "设备码已过期，请重新发起登录".to_string(),
        (_, "completed") => format!("授权码已被取走，请重新发起登录{detail}"),
        (_, "transport") => "无法连接 Codely 登录服务（连续 5 次失败），请稍后重试".to_string(),
        (_, "rejected") => format!("Codely 设备码轮询失败{detail}"),
        (_, "exchange") => format!("Codely 令牌交换失败{detail}"),
        (_, "account") => format!("Codely 账号未能建立{detail}"),
        _ => format!("Codely 设备码轮询返回异常状态{detail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_is_normalized_and_never_rejected() {
        assert_eq!(locale(Some("zh-Hans")), "zh-CN");
        assert_eq!(locale(Some("zh-CN")), "zh-CN");
        assert_eq!(locale(Some("zh-TW")), "zh-Hant");
        assert_eq!(locale(Some("en-US")), "en");
        assert_eq!(locale(Some("pt-BR")), "pt-BR");
        assert_eq!(locale(None), "zh-CN");
        assert_eq!(locale(Some("fr")), "zh-CN");
    }

    #[test]
    fn methods_declare_device_authorization_and_token_fallbacks() -> agent2api_wasm_sdk::Result<()> {
        let declared = methods("zh-CN");
        let list = declared["methods"].as_array().ok_or_else(|| agent2api_wasm_sdk::Error::new("methods"))?;
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["type"], "oauth");
        assert_eq!(list[0]["methodIndex"], 0);
        assert_eq!(list[1]["methodIndex"], 1);
        assert_eq!(list[1]["prompts"][0]["key"], "accessToken");
        assert_eq!(list[2]["prompts"][0]["key"], "credentialJson");
        for locale in ["en", "ja", "ko", "pt-BR", "zh-Hant", "zh-CN"] {
            let declared = methods(locale);
            assert!(declared["methods"].is_array());
            assert!(!instructions(locale, "ABCD", 900).is_empty());
            assert!(!instructions(locale, "", 900).is_empty());
            for step in ["expired", "unknown", "retry"] {
                assert!(!progress(locale, step).is_empty());
            }
            for kind in ["denied", "expired", "completed", "transport", "rejected", "exchange", "account", "unknown"] {
                assert!(!failure(locale, kind, "x").is_empty(), "{locale} {kind}");
            }
        }
        Ok(())
    }
}
