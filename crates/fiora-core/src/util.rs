//! 跨模块支撑（单点实现，避免散落重复）。

/// ISO-8601 UTC 时间戳（零依赖实现）。
pub fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let z = days as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// 词边界包含匹配：ASCII 词（如 "rce"）不误配 "source"/"resource"；
/// 中文短语天然有边界。所有定性关键词匹配统一走这里。
pub fn contains_word(hay: &str, word: &str) -> bool {
    let h = hay.to_lowercase();
    let w = word.to_lowercase();
    for (i, _) in h.match_indices(&w) {
        let before = h[..i].chars().next_back();
        let after = h[i + w.len()..].chars().next();
        let boundary = |c: Option<char>| c.map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
        if boundary(before) && boundary(after) {
            return true;
        }
    }
    false
}

/// 否定语境检测：关键词命中处的前文是否在否定它（「未见绕过」「无法绕过」
/// 「不存在绕过」「非 RCE」「not exploitable」）。所有「从自由文本里猜定性」的
/// 关键词匹配在采信前都要过这一道，否则模型写一句否定句反而成了肯定证据。
pub fn is_negated(hay: &str, idx: usize) -> bool {
    let before: String = hay[..idx]
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    // 中文否定词与关键词之间常隔一个动词（「不构成命令执行」「不能实现 RCE」），
    // 所以看前文 6 个字里**是否出现**否定词，而不是紧贴关键词。
    const NEG: &[&str] = &[
        "未见",
        "无法",
        "不能",
        "不可",
        "不曾",
        "并未",
        "没有",
        "不存在",
        "难以",
        "排除",
        "不构成",
        "不形成",
        "不导致",
        "不会",
        "不是",
        "非",
        "未",
        "无",
        "not ",
        "no ",
        "cannot",
        "never",
        "without",
        "unlikely",
    ];
    NEG.iter().any(|n| before.contains(n))
}

#[cfg(test)]
mod tests {
    #[test]
    fn negation_is_detected_before_the_keyword() {
        assert!(super::is_negated(
            "现场未见绕过",
            "现场未见绕过".find("绕过").unwrap()
        ));
        assert!(super::is_negated(
            "该问题非 RCE",
            "该问题非 RCE".find("RCE").unwrap()
        ));
        assert!(super::is_negated(
            "no bypass possible",
            "no bypass possible".find("bypass").unwrap()
        ));
        assert!(!super::is_negated(
            "论证了白名单绕过",
            "论证了白名单绕过".find("绕过").unwrap()
        ));
        assert!(!super::is_negated("可 RCE", "可 RCE".find("RCE").unwrap()));
    }
    #[test]
    fn word_boundary_no_source_false_positive() {
        assert!(super::contains_word("RCE via pickle", "rce"));
        assert!(super::contains_word("可导致 RCE：", "rce"));
        assert!(
            !super::contains_word("source_url 无校验", "rce"),
            "source 不算 RCE"
        );
        assert!(!super::contains_word("resource leak", "rce"));
        assert!(super::contains_word("任意代码执行", "代码执行"));
    }
}
