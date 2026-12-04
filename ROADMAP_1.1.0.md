# wrasse 1.1.0 路线图

主题：**可信 · 更快 · 更可解释**。

1.1.0 是工程成熟度版本，不是规则数量版本。目标是把已经成立的安全承诺用测试锁住，补上两个真实缺口——双层跨函数数据流与增量扫描，并让 Finding 能长期追踪。

## 进度（2026-12，本地）

- **M1 Foundation：已完成。** 单一版本源、文档计数测试、脱敏全通道矩阵、文件边界回归、fix_kind 检查、SARIF 结构测试、动态版本构建。
- **M2 Analysis：已完成。** 双层污点（深度 2，有界）、confidence 与 severity 分离、62 条规则的 CWE、SARIF 指纹与 verified fixes。
- **M3 Performance & Integration：已完成。** 按内容/版本/规则/配置失效的 L1 缓存、`wrasse cache`、带理由的抑制、GitHub Actions 与 pre-commit 模板。
- **M4 Release：本地 Benchmark 已完成，发布未做。** 7 个真实项目的耗时与逐条误报复核见 `docs/benchmark.md`；按要求不提交、不推送、不发布。

## 基线（2026-12 核对源码后）

| 项 | 事实 |
|---|---|
| 规则 | 62 条，severity 只有 critical / high / medium |
| 测试 | 345 个（Python），另有 6 个 npm 启动器测试 |
| 语料 | 53 组埋点（62 条 finding）、16 个安全样本 |
| 凭据脱敏 | 已覆盖 `scheme://user:pw@`、`?password=`、Oracle、JDBC、provider key、长随机串；在 Finding 创建时统一处理 |
| 文件边界 | symlink 目录/文件一律不跟随；超大文件、超预算记入 `skipped` 并让退出码为 4；`safe_read` 再 resolve |
| 数据流 | 最多两层函数；符号为 `(path, qualified name)`，import 按作用域解析，歧义不建边 |
| 增量扫描 | 每文件 L1 缓存，HMAC 签名；结构性规则每次在完整索引上重跑 |
| 报告写入 | 统一原子写入，拒绝符号链接目标 |
| Suppression | 仓库内配置只影响报告；门禁只认 `WRASSE_TRUSTED_SUPPRESSIONS` 指向的受保护文件 |

公开评审里「连接串密码未脱敏」「symlink 未处理」「自动修复无验证器」三条已经过时或前提不成立：wrasse 不应用补丁，`fix.minus/plus` 只是展示。

## 非目标（1.1.0 不做）

- 完整跨项目污点分析、多语言深度 AST（Java/Go/Rust）。
- 自动改写用户源码。
- MCP Server、SaaS、模型辅助判断。
- 为凑数量新增规则；新规则必须同时带漏洞样本、安全样本和 CWE。

## Milestone 1 · Foundation（P0）

发布阻塞项。全部是「让已有的承诺可验证」。

| 任务 | 文件 | 测试 | 验收 |
|---|---|---|---|
| 单一版本源 | `src/wrasse/__init__.py`、`pyproject.toml` | `VersionConsistencyTests` | pyproject 用 `attr` 读版本；npm/README 漂移即失败 |
| 文档计数一致 | `README*.md`、`CONTRIBUTING.md`、`REVIEW.md` | `DocumentedCountsTests` | 测试数、语料数、版本号全部由测试校验 |
| 脱敏全通道矩阵 | `tests/test_wrasse.py` | `MaskingChannelTests`、`MaskTextTests` | text / JSON / SARIF / HTML 均无原始凭据；PostgreSQL / Redis / JDBC / Oracle / Mongo 形态覆盖 |
| 文件边界回归 | `tests/` | 新增 symlink、超大文件、预算耗尽用例 | 越界读取不可能；不完整扫描退出码 4 |
| Fix 清单 | `src/wrasse/rules.py` | 新增测试：每条规则的 `fix_kind` 合法 | `verified` / `template` / `manual` 三态有定义 |
| 打包与安装 | `pyproject.toml`、CI | 新增 wheel/sdist 构建、干净 venv 安装、`wrasse --version` 断言 | 构建产物版本与代码一致 |

## Milestone 2 · Analysis Engine（P1）

| 任务 | 文件 | 测试 | 验收 |
|---|---|---|---|
| 双层跨函数污点 | `structure.py::_interproc` | 两层 helper 的 SSRF / SQL / 命令注入样本 | 链路可追到 sink；超过深度上限不报 confirmed |
| Sanitizer 按 sink 分类 | `structure.py` | HTML 转义不得抵 SQL、`shlex.quote` 不得抵 HTML | 每条路径独立判断，不用一个布尔代表全部已净化 |
| 循环与递归上限 | `structure.py` | 递归 helper、互相调用 | 有界终止，结果确定 |
| Finding.confidence | `core.py`、`facts.py`、`structure.py` | 三态映射测试 | severity 与 confidence 分离，JSON/SARIF 都输出 |
| 规则元数据 | `rules.py` | 每条规则有 CWE、语言、置信度 | `wrasse rules show` 显示 CWE |
| SARIF 指纹 | `report.py` | `partialFingerprints` = 稳定 Finding id | GitHub Code Scanning 跨行移动可去重 |

## Milestone 3 · Performance & Integration（P1）

| 任务 | 文件 | 测试 | 验收 |
|---|---|---|---|
| 增量缓存 | 新增 `cache.py`、`cli.py` | 冷扫描与缓存扫描结果逐字段相等 | Finding id / severity / status / evidence / fix 完全一致 |
| 缓存 Key | `cache.py` | 改文件、改规则、改配置、改版本各触发失效 | Key 含 content hash + wrasse 版本 + 规则集版本 + 配置 hash |
| 缓存不可信 | `cache.py` | 损坏 JSON、symlink、越界路径 | 自动回退完整扫描，不丢 finding |
| 缓存命令 | `cli.py` | `--no-cache`、`cache clear`、`cache stats` | 默认行为明确，离线可用 |
| SARIF fixes | `report.py` | verified 修复生成 replacement；manual 不生成 | 只输出可证明的补丁 |
| CI 模板 | `integrations/` | 模板可被 yamllint / actionlint 解析 | GitHub Actions 与 pre-commit 各一份 |

## Milestone 4 · Release

- 全平台矩阵（Linux / Windows / macOS × Python 3.11–3.13）。
- 公开 Benchmark：首次扫描、缓存扫描、1.4 万文件语料。
- 验收清单：`docs/release-checklist.md`。
- 中英文 README、CHANGELOG、`wrasse --version` 三者一致。

## 不可妥协的三条

1. 缓存不能让漏洞消失。
2. 修复建议不能让代码更不安全。
3. 扫描不完整不能显示为通过。
