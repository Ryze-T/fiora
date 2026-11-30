# Fiora 架构总览

> 面向二次开发与代码阅读。实现细节见各 crate 顶部文档注释；本文回答「东西在哪、怎么串起来、往哪扩」。

## 分层地图（对应 DESIGN.md 的 L0-L5）

```
crates/
├── fiora-core       L0 状态核心：三实体账本（FileRecord/Finding/Chain）+ Evidence
│                    AuditMeta（阶段/模型溯源）· TTL 租约调度 · 成本记账 · ProjectConfig · util
├── fiora-scanner    L1 候选生成：OpenGrep 桥 · Fiora Rules（三级规则库）· 规则起草通道
│                    技术栈检测 · Surface Inventory（覆盖率分母）
├── fiora-evidence   L2 证据协议：预装配骨架 · 三者齐备（sink×source×entry）· 诚实分级
├── fiora-processor  L3 判定大脑：pi 驱动 · 三段式（triage/judge/revalidate）
│                    verdict 契约 · 机械核查（五族语义降级 + CVE 消歧）· 链式引擎 · 语义探索
├── fiora-verify     L4 验证：确定性差分（pre/post-patch）· 验证结论回填口（verify record）
├── fiora-report     展现层：用户模板渲染（暗色/自动统计/mermaid 链）· 验证就绪清单（report.json）
│                    · SARIF 2.1.0 导出（CI/Code Scanning）
├── fiora-eval       L5 评测：语料格式 · 打分器（recall/precision/每真洞成本）
└── fiora-cli        入口：clap 契约 + 命令分发（commands/ 按组拆分）
```

## 数据流

```
scan(规则+语义) → candidates ──┐
surface inventory ────────────┼→ evidence(骨架) → process(判定/verdict) → findings
INFO.md(业务上下文) ──────────┘                                  │
                                                                 ├→ compose(组合假设 → 确认会话) → chains
                                                                 └→ verify(确定性差分 + Agent 回填) → verification
findings + chains + verification + coverage → report(HTML) / eval(打分)
```

## 关键设计决定（为什么长这样）

| 决定 | 理由 |
|---|---|
| 三实体账本 + append-only | 换模型重跑 = 严格改进；身份锚定 sink+函数，title/行号不参与 |
| 判定必须挂证据 | `verdict.evidenceRef` 指向 Evidence；无证据的 TP 被 schema 拒收 |
| 两轴定级（危害 × 可达性） | `preconditions` 字段 + 报告部署形态矩阵；防「RCE」标签夸大 |
| 链只来自 compose 的确认会话 | 类别相近的两条发现不是链；必须有会话真追过它们之间的流，存活者才落成 `Chain` |
| 验证三级诚实标注 | live > trigger > code-proof；徽章以真实执行为准，不冒充 |
| 规则/Prompt 全是运行时数据 | 改数据不重编译；三级规则目录可覆盖内置 |
| 报告溯源取自账本 | `AuditMeta`（stage/model/severity）append-only 记录；零模型跑就说零模型，不硬编码自述 |
| 可达性档位由判定模型输出 | `Finding.reach_tier` 是枚举（unconditional/network/deploy-mode/supply-chain/workflow）；旧账本回落到关键词推断 |
| 复核只做一次 | `Finding.revalidated_at` 有值即跳过，`process` 重跑不再重复复核 |
| 判定输出解码期合法 | pi 扩展在模型**已给出最终回答之后**注入 `response_format: json_schema`；过早注入会让模型发不出 tool_calls（实测），修复轮从头套 |
| `eval` 每案例重置账本 | `corpus/*/repo/.fiora` 本地常驻旧状态，不清理就测的是旧结论 |
| SARIF 确定性 + 身份指纹 | 丢误报、按 (file,line,id) 排序、`partialFingerprints` 键住 finding id（行号漂移不改身份） |

## 扩展点（二次开发入口）

| 想做什么 | 改哪里 |
|---|---|
| 加漏洞规则 | `fiora rules add`（或 `crates/fiora-scanner/rules/builtin/*.yaml` 提 PR） |
| 改判定 prompt | `~/.fiora/prompts/judge.md` 覆盖（不改代码） |
| 改/加技术栈 playbook | `~/.fiora/prompts/tech/<tag>.md`（内置在 `fiora-processor/assets/tech/`），判定 / 探索计划 / 组合三个会话都读 |
| 改判定输出的形状 | `fiora-processor/assets/judge-output.schema.json`（structured output 的 schema）与 `verdict.rs` 的 `JudgeOutput` 必须同源，`schema_tests` 锁住 |
| 换 structured output 的注入方式 | `fiora-processor/assets/pi/json-schema.mjs`（pi 扩展，`before_provider_request` 改请求体） |
| 新 CLI 命令 | `crates/fiora-cli/src/commands/<组>.rs` + main.rs 契约 |
| 换审计 Agent 运行时 | `fiora-processor/src/pi.rs`（PiRunner，契约：JSON 事件流 + usage/cost） |
| 扩语义核查表 | `fiora-processor/src/guard_check.rs`（一族一个 GuardFamily 常量） |
| 换报告版式 | `docs/REPORT-TEMPLATE.md` 先改规范 → `fiora-report/src/template.{css,js}` → 契约测试 |

## 测试策略

- 单元/契约测试随 crate（`cargo test`）；报告有**模板契约测试**锁结构、SARIF 有确定性与严重度映射测试；
- e2e：fake-pi 脚本驱动全流程（不烧模型）；真实验证走 `docs/TUTORIAL.md` 的实验室；
- 回归：`fiora eval --corpus corpus --rule-only`（零模型下限门禁，CI 必跑）→ `fiora eval --corpus corpus`（判定通道不掉分）。
  判定通道的分数**依赖模型**：同一框架下 volc 基线 36/36，mimo-v2.6-pro 在 structured output
  落地后 32/36（剩余 4 个是语料无调用方，已补入口）。换模型请重新冷跑建基线，不要跨模型比。
