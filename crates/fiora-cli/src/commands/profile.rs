//! `fiora profile` —— 项目画像（Agent Native）：模型读仓库提取画像、历史 CVE
//! 模式与狩猎优先级，落 `.fiora/profile.json`（可审计），供判定/探索/组合复用。

use std::path::Path;

/// `fiora profile` —— 项目画像（Agent Native）：模型读仓库提取画像、历史 CVE
/// 模式与狩猎优先级，落 `.fiora/profile.json`（可审计），供判定/探索/组合复用。
///
/// 与 `--profile`（模型档位）无关：那个是 judge/budget 模型组合，这个是仓库画像。
pub(crate) fn cmd_profile(root: &Path, model: Option<String>, refresh: bool) -> Result<(), String> {
    let root = root.canonicalize().map_err(|e| format!("root: {e}"))?;
    let base = root.join(".fiora");
    let out_path = base.join("profile.json");
    if out_path.exists() && !refresh {
        println!("profile: 已有 {}（--refresh 重提）", out_path.display());
        return Ok(());
    }
    let proj = crate::support::config(&base);
    let model = model.or_else(|| proj.default_model.clone());
    let runner = crate::support::model_runner(&base, model.as_deref())?;
    let info_md = fiora_processor::load_info_md(&root);
    println!(
        "profile: 模型提取项目画像（{}）…",
        model.clone().unwrap_or_else(|| "pi 默认模型".into())
    );
    let mut profile = fiora_processor::run_proj_profile(&runner, &root, &info_md, model.clone())
        .map_err(|e| format!("画像提取失败：{e}"))?;
    profile.generated_at = fiora_core::util::now_iso();
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;
    std::fs::write(
        &out_path,
        serde_json::to_string_pretty(&profile).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("profile: {}", profile.summary);
    println!("profile: 栈：{}", profile.stack.join(" · "));
    if !profile.cve_patterns.is_empty() {
        println!("profile: 历史 CVE 模式 {} 条", profile.cve_patterns.len());
    }
    for (i, h) in profile.hunting_priorities.iter().enumerate() {
        println!("  狩猎优先级 {}: {} —— {}", i + 1, h.focus, h.reason);
    }
    println!("profile: 已落账 {}", out_path.display());

    // INFO.md 草稿：画像已经把业务/入口/信任边界读出来了，用户不必从零手写。
    // 只在 INFO.md 不存在或仍是 init 生成的空模板时写；用户改过的内容不碰。
    let info = root.join("INFO.md");
    let current = std::fs::read_to_string(&info).unwrap_or_default();
    if is_empty_template(&current) {
        let draft = render_info_draft(&profile);
        std::fs::write(&info, draft).map_err(|e| e.to_string())?;
        println!("profile: 已生成 INFO.md 草稿（按画像填写，请复核后补充业务细节）");
    }
    Ok(())
}

/// init 生成的空模板特征：各小节标题下没有实质内容。
fn is_empty_template(text: &str) -> bool {
    // init 模板的「实质行」是「这个服务是：」这类带冒号的空提示，以及括号里的填写指引。
    let filled = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('>'))
        .filter(|l| !l.starts_with("（") && !l.starts_with('('))
        // 「这个服务是：」= 提示语，不是内容；「这个服务是：计费网关」才是内容
        .filter(|l| !(l.ends_with('：') || l.ends_with(':')))
        .count();
    text.trim().is_empty() || filled == 0
}

/// 由画像渲染 INFO.md（与 init 模板同结构：业务 / 核心资产 / 信任边界）。
fn render_info_draft(p: &fiora_processor::ProjProfile) -> String {
    let mut out = String::from("# 仓库语义理解（INFO.md）\n\n");
    out.push_str("> 此文件注入所有 AI 判定 prompt。下面是 `fiora profile` 按代码提取的草稿，\n");
    out.push_str("> 请复核并补充只有团队知道的业务细节（核心资产在哪、鉴权在哪一层）。\n\n");
    out.push_str("## 业务\n");
    out.push_str(&format!("{}\n\n", p.summary));
    if !p.stack.is_empty() {
        out.push_str(&format!("技术栈：{}\n\n", p.stack.join(" · ")));
    }
    out.push_str("## 核心资产\n");
    out.push_str("（用户数据 / 凭据 / 资金 / 权限 … 在哪：请补充）\n\n");
    out.push_str("## 信任边界\n");
    if p.trust_boundaries.is_empty() {
        out.push_str("（哪些入口是外部的、哪些是内部的、鉴权在哪一层：请补充）\n");
    } else {
        for t in &p.trust_boundaries {
            out.push_str(&format!("- {t}\n"));
        }
    }
    if !p.entry_surfaces.is_empty() {
        out.push_str("\n### 入口面（画像提取）\n");
        for e in &p.entry_surfaces {
            out.push_str(&format!("- {e}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::is_empty_template;

    #[test]
    fn only_the_empty_init_template_is_overwritten() {
        let init = "# 仓库语义理解（INFO.md）\n\n> 此文件注入所有 AI 判定 prompt。\n\n## 业务\n这个服务是：\n\n## 核心资产\n（用户数据 / 凭据 / 权限 …在哪）\n\n## 信任边界\n（哪些入口是外部的）\n";
        assert!(is_empty_template(init), "init 空模板可以被草稿替换");
        assert!(is_empty_template(""), "不存在 = 可写");
        let edited = "# 仓库语义理解\n\n## 业务\n内部计费网关，对接结算系统。\n";
        assert!(!is_empty_template(edited), "用户改过的内容绝不覆盖");
    }
}
