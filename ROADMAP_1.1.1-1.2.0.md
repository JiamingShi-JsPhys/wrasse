# wrasse 1.1.1 → 1.2.0 完整规划

目标：把下一阶段规划里的**全部建议**压缩到 1.1.1 和 1.2.0 两个版本内实现。这份文件是计划与验收标准，不代表已经实现。

## 事实基线（2026-12，tag v1.1.0）

- 版本 `1.1.0`；当前工作区已开始 1.1.1，测试 326 个。
- 62 条规则；62 finding 的漏洞语料 + 16 个安全样本。
- 两层跨函数数据流；L1 增量缓存（HMAC）；原子报告写入；外部可信抑制文件。
- 文档计数已统一；`DocumentedCountsTests` 覆盖 README/README_zh/REVIEW/CONTRIBUTING/AGENTS/ROADMAP。

## 版本定位

| 版本 | 主题 | 一句话目标 |
|---|---|---|
| 1.1.1 | Contract · Policy · Interoperability | 扫描器成为稳定、可决策、可集成的引擎 |
| 1.2.0 | Language · Depth · Ecosystem | JS/TS 项目模型 + 深度分析 + Agent/CI + 生态 |

## 全部建议的归属

| # | 建议 | 版本 | 最小可交付定义 |
|---|---|---|---|
| 1 | JS/TS 深度分析 | 1.2.0 | 可选 AST + 项目索引 + 12–15 条结构性规则 |
| 2 | 跨函数/跨模块数据流 | 1.2.0 | 三层污点 + 有界调用图 + sink 绑定 sanitizer |
| 3 | 危险行为/能力分析 | 1.2.0 | 能力清单 + 组合证据，不做 malware 判定 |
| 4 | Policy Engine + Coverage | 1.1.1 | 三个 profile、decision、覆盖率参与决策 |
| 5 | Agent / CI Supply Chain | 1.2.0 | GitHub Actions + MCP/Agent 配置规则组 |
| 6 | 外部 Scanner Interoperability | 1.1.1 导入层，1.2.0 扩展 | Gitleaks / OSV / Semgrep / ClamAV 导入与来源标注 |
| 7 | 标准化 Finding Schema | 1.1.1 | 版本化 JSON Schema + ruleset/tree digest |
| 8 | Benchmark / Precision 体系 | 1.1.1 建立，持续 | 五类语料 + Precision/Recall/Coverage 指标 |
| 9 | 受控规则扩展机制 | 1.1.1 元数据与格式，1.2.0 第三方包 | 元数据标准化；规则包只做声明式扩展 |
| 10 | Go 等更多语言 | 1.2.0 | Go 行级 + 基础 AST 规则，coverage 标 partial |
| 11 | IDE / 编辑器集成 | 1.2.0 | VS Code 扩展 MVP：JSON 输出、Problems 定位 |
| 12 | Intake / 陌生代码准入 | 1.1.1 起步，1.2.0 完整 | `untrusted-submission` + digest + 能力清单 + 来源报告 |

---

# 1.1.1 · Contract, Policy & Interoperability

> 进度（2026-12）：Schema、digests、coverage、Policy、外部导入（含 ClamAV）、规则包、规则元数据、五类语料、benchmark 脚本与 CI 构建/安装矩阵已完成；SEC-10 实测受 GitHub Code Scanning 权限阻塞（当前 token 无所需 scope，仓库尚无分析）。

**主题**：让输出可以被机器长期依赖，并让扫描结果能变成「通过 / 复核 / 阻断」的决定。不改检测行为。

## 交付

### 1. Finding Schema v1
- `schemas/finding-v1.json`；顶层 `schema_version`、`tool`、`version`、`mode`、`ruleset_digest`、`target{tree_digest,commit_sha?}`、`scan{complete,skipped,coverage}`、`summary`、`findings`、`policy?`。
- 现有 JSON 字段保持；新增字段一律 additive。

### 2. Digests
- `ruleset_digest()`：对决定结果的包内 `.py` 做稳定 sha256。
- `tree_digest(index)`：`(相对路径, 内容 sha256)` 排序摘要；跳过/不可读文件带标记参与。
- JSON 与 SARIF 都写入两个 digest。

### 3. Coverage
- 按语言与模式统计 `deep / partial / line / unsupported`。
- 只采集；1.1.1 的 Policy 决策读取它。

### 4. Policy Engine
- `--profile developer|ci|untrusted-submission` 与 `--policy <file>`。
- `policy.decision`：`pass | review_required | block`；`block=2`，review 默认 0，`--strict-review` 时 3，不完整扫描仍 4。
- 仓库内策略只能收紧，不能放宽。
- `require_complete`、`require_supported_language`、`unknown` 三类策略。
- `--require-digest <sha256>`；`--git-commit` 写入 `target.commit_sha`。

### 5. Intake 基线
- `untrusted-submission`：完整扫描、digest 必填、历史密钥扫描、抑制只认 `WRASSE_TRUSTED_SUPPRESSIONS`。
- 被抑制但未可信的 finding 计入 `review_required`，不消失。

### 6. 外部 Scanner 导入
- 统一 `ExternalFinding`：`source.scanner`、`scanner_version`、`verification: not_verified_by_wrasse`。
- 适配 Gitleaks JSON、OSV-Scanner JSON、Semgrep SARIF、ClamAV JSON（可选）。
- 原生与外部 finding 分开统计/过滤；去重按 `(scanner, rule, file, line, fingerprint)`。

### 7. Benchmark / Precision 体系
- `tests/corpus/` 五类：vulnerable、secure、adversarial、framework、regression。
- `scripts/benchmark.py`：Precision / Recall / Coverage / 扫描时间；CI 保存结果。
- 每条规则必须有 positive / negative / boundary 样本、CWE、语言。

### 8. 规则元数据与规则包格式 v1
- `Rule` 增加 `language`、`framework`、`sources`、`sinks`、`sanitizers`、`tests`。
- `wrasse rules export --format json` 输出完整元数据。
- `wrasse pack install <path>` 读取声明式 JSON/YAML；规则包不能执行任意 Python，只能启用内置 detector 或补充元数据。

### 9. 发布验证
- CI：wheel/sdist 构建、干净 venv 安装、版本一致、npm tarball 哈希。
- 执行 SEC-10：GitHub Code Scanning 两次提交对照并记录。

## 验收

- schema 校验、digest 稳定性、coverage 计数、Policy 三 profile、外部导入来源、规则包无代码执行，全部有测试。
- 345 个测试全绿；既有 findings 在默认 profile 下不变。
- 不完整扫描在 `untrusted-submission` 下不会显示为通过。
- `wrasse rules export --format json` 每字段完整。
- benchmark 脚本输出 Precision/Recall/Coverage。

## 不做

- 不新增检测规则（JS/TS 规则放 1.2.0）。
- 不引入运行时第三方依赖；测试依赖可选用。
- 不做规则级任意逻辑插件。

---

# 1.2.0 · Language, Depth & Ecosystem

**主题**：把 JS/TS 从行级正则升级为项目模型，并把分析深度、Agent/CI、能力清单、Go、IDE 与第三方规则包一次补齐。

## 交付

### 1. JS/TS 项目模型
- `pip install wrasse[js]`：tree-sitter + JavaScript/TypeScript grammar；未安装退回行级，coverage 标 `line`。
- 文件、模块、import/export、符号、类方法、路由：Next.js App Router/Pages、Express、NestJS controller。
- 静态 import 调用图；动态/计算属性不建边；歧义标 `unknown`。

### 2. JS/TS 规则组（12–15 条）
- 认证缺失、IDOR/所有权、SQL/命令注入、SSRF、XSS、路径穿越、前端公开变量泄密、危险动态执行、配置（debug/CORS/TLS）。
- Next.js handler：`searchParams`/`params` → DB → response，检查认证与 owner/tenant 约束。
- 新增 JS/TS vulnerable/secure/adversarial 语料。

### 3. 跨模块数据流
- 有界深度默认 3、上限 4；每条路径有 evidence chain。
- Source / Sink / Sanitizer 按 sink 类型绑定：HTML 转义不抵 SQL，`shlex.quote` 不抵 HTML。
- 无法解析的调用记 `unknown` 并计入 coverage。

### 4. Behavior Inventory
- `wrasse inspect . --capabilities`：进程执行、动态执行、远程下载、凭据读取、外联、破坏性操作、持久化。
- 组合行为只输出 `needs_review` 与证据链；不输出 malware 标签，不执行样本。

### 5. Agent / CI Supply Chain
- GitHub Actions：`pull_request_target` + 高权限 + 外部 Action + Secrets 组合。
- MCP / Claude Code / Cursor：过宽权限、任意 shell、自动批准。
- 新 focus：`--focus agent`。

### 6. Go 支持（partial）
- 行级规则 + 基础 AST（函数、调用、import）；coverage 标 `partial`。
- 至少 6 条：命令执行、SQL 拼接、SSRF、弱 TLS、硬编码凭据、危险反序列化/动态执行。

### 7. 外部 Scanner 扩展
- `--external-report` 统一入口；多份报告合并、来源统计、SARIF 输出保留 provenance。

### 8. 第三方规则包
- 规则包可声明内置 detector 引用（白名单），不执行任意代码。
- `wrasse pack list|install|remove`；包摘要写入 JSON `tool.rule_packs`。

### 9. IDE 集成 MVP
- VS Code 扩展：调用 `wrasse audit --format json`，Problems 面板显示 finding，支持跳转；不做自动修复。

### 10. 完整 Intake
- `wrasse audit ./submission --profile untrusted-submission --format json -o report.json`
- 报告包含 digest、coverage、decision、能力清单、外部结果来源。

## 验收

- `wrasse[js]` 后 TS coverage 为 `deep`；未安装为 `line`；Python-only 项目变慢不超过 10%。
- JS/TS 至少 10 个 vulnerable、8 个 secure 样本全对；现有 Python findings 逐字段不变。
- 三层调用链命中，四层不追并计入 unknown/coverage；每条数据流规则有 sanitizer 正反样本。
- GitHub Actions / MCP 不安全组合有 vulnerable/secure 样本。
- `--capabilities` 不含 malware 判定词。
- Go 6 条规则正反样本通过。
- VS Code 扩展能定位 finding；规则包不能执行任意代码。
- 默认 profile 下既有 Python findings 不变。

## 不做

- 不做 TypeScript 类型推断、泛型解析、React 组件树分析。
- 不做完整跨项目污点、多态/回调/DI 精确解析。
- 不做杀毒/malware 判定，不执行样本。
- 默认不自动修改源码。
- 不开放任意 Python 插件执行。
- 不自建依赖漏洞数据库。

---

## 依赖顺序

```
1.1.1 Schema / digest / coverage / policy / external import / benchmark / rule metadata
   └── 1.2.0 JS/TS project model + rules + cross-module taint + behavior + Agent/CI + Go + IDE + packs
```

1.1.1 是契约与决策层；1.2.0 是分析与生态层。1.2.0 的所有输出继续遵循 1.1.1 的 Schema 与 Policy，不另起格式。

## 资源风险（如实说明）

把所有建议压进两个版本，1.1.1 实际上要完成原先 1.1.1 + 1.1.2 的全部内容，1.2.0 要完成原先 1.2.0 + 1.2.1 的全部内容。每个版本的「最小可交付」就是上面的验收项；任何一项做不完，应停在当前版本，不应把未验证能力写进 README 或 Release。
