# 命令速查

wrasse 只有一类操作：扫描一个目录，把结论按行给你。下面的划分按**你打算拿它做什么**，不按功能多少。

---

## 一般使用者：四条命令够用

日常只有两个时刻会用到它——写完一批代码想确认一遍；看到一条结论想知道怎么办。

| 命令 | 作用 | 什么时候用 |
|---|---|---|
| `wrasse` | 进入会话：先显示上次扫描的结果，再给一个提示符 | 不确定该敲什么的时候 |
| `wrasse audit .` | 扫描当前目录，输出红/绿行 | 提交前、交接前、上线前 |
| `wrasse review` | 逐条过一遍，`n` 下一条、`o` 打开文件、`e` 解释、`q` 退出 | 想认真处理，而不是只看数量 |
| `wrasse explain 3` | 第 3 条的完整说明（含触发证据与替换写法） | 看不懂某一条为什么被报 |
| `wrasse open 3` | 在编辑器里打开第 3 条所在的行 | 准备动手改 |

会话里也可以直接敲完整命令，例如 `audit . --focus privacy`。

会话本身是带补全的：

- 敲 `/` 列出全部命令，继续输入就是过滤；`Tab` 补全到选中的那条，`↑↓` 换选中，`Esc` 关掉菜单，`Enter` 直接执行选中的那条。窗口放不下时列表自己滚动（`↑ n more` / `↓ n more`），不会把命令藏起来。
- `/config` 打开设置面板：`↑↓` 选行，`Enter` 或空格换值，`Esc` 返回，改动立刻写进 `.wrasse/config.json`。
- 光标键移动、退格、`Home`/`End` 都能用；没有 TTY 时（例如脚本里）自动退回普通输入。

**怎么读结果**：`●` 后面是严重度，规则 id 前的 `?` 表示 `needs_review`——结构上成立，但可能由仓库外的东西补上，所以不计入 `--fail-on`。红行是现有代码，绿行是替换内容；绿行如果是注释，说明正确的通用写法无法证明，需要人判断。

**退出码**：`0` 干净，`1` 内部错误，`2` 有 finding 达到阈值，`3` 路径不是项目，`4` 扫描没跑完（**不能当成通过**）。

---

## 高级使用者

### 只看这次改了什么

```bash
wrasse audit . --diff main
```
只报 main 之后新增行上的问题。

配合 hook 使用（`quick` 只跑 L1，秒级）：

```bash
wrasse audit . --mode quick --diff HEAD
```

### 存量问题先冻结，只盯新增

```bash
wrasse baseline create
```
把当前结果记进 `.wrasse/baseline.json`。

```bash
wrasse audit . --baseline
```
之后只显示基线之后新增的。

```bash
wrasse baseline diff
```
看这次和基线差在哪。

### 接进 CI / 代码扫描

```bash
wrasse audit . --format sarif -o wrasse.sarif --fail-on high
```

SARIF 可直接上传 GitHub Code Scanning。`--fail-on` 有 `critical|high|medium|low|none`，默认 `high`；`needs_review` 永远不参与拦截。

第三方已经报过的问题可以去重：

```bash
wrasse audit . --sarif existing.sarif
```
与已有 SARIF 重复的不再输出。

### 控制扫描范围与深度

| 参数 | 作用 |
|---|---|
| `--focus privacy` / `ai` | 只报一条主线 |
| `--mode quick` | 只跑 L1 行级规则，不建 AST（适合 pre-commit） |
| `--mode standard` | 默认，含数据流与结构性授权检查 |
| `--include-tests` | 连 `tests/` `examples/` 一起扫（默认跳过） |
| `--context 5` | 每条 finding 显示前后 5 行（默认 2） |
| `--lang zh` | 这一次用中文（长期设置写进 config） |
| `--no-cache` | 忽略增量缓存，也不写入 |

### 联网与历史

```bash
wrasse audit . --online
```
到 PyPI / npm 核对包是否存在、版本是否存在（默认离线）。

```bash
wrasse audit . --history
```
扫 git 历史里已删除但仍可提取的密钥。

`--online` 是唯一会让数据离开本机的东西，运行时会明说查了哪些包。`--history` 需要目录是 git 仓库。

### 增量缓存

```bash
wrasse audit .
```

第一次扫描把行级结果写进 `.wrasse/cache.json`；下一次只有内容变了的文件重跑 L1。结构性规则（跨文件授权、数据流、路由继承）每次都在完整索引上重跑，缓存不会让它们消失。缓存 key 同时包含文件内容、wrasse 版本、规则集与配置；任何一项不匹配就自动退回完整扫描。

```bash
wrasse cache stats
```
查看条目数、大小与失效原因。

```bash
wrasse cache clear
```
删除缓存，下一次恢复冷扫描。

`--no-state` 同时禁用状态文件和缓存；`--no-cache` 只针对缓存。

### 抑制：接受一条 finding，但必须写理由

```bash
wrasse suppress add WR-1a2b3c4d --reason "host 来自只读配置，已人工确认"
wrasse suppress list
wrasse suppress remove WR-1a2b3c4d
```

条目写进 `.wrasse/ignore.json`。没有 `reason` 的条目会被拒绝；手工编辑 JSON 时，空理由的条目也会被忽略而不是让整份文件失效。被抑制的 finding 从输出中移除，stderr 会报告数量，JSON 的 `summary.suppressed` 也有计数——不会静默消失。

**仓库内的抑制只影响报告，不影响 CI 门禁。** 判断 `--fail-on` 时，wrasse 会把这些 finding 放回门禁；只有环境变量 `WRASSE_TRUSTED_SUPPRESSIONS` 指向的、项目之外的受保护文件里的条目才能放行：

```bash
WRASSE_TRUSTED_SUPPRESSIONS=/etc/wrasse/suppressions.json wrasse audit . --fail-on high
```

该文件的格式与 `ignore.json` 相同，但必须是绝对路径、不能是符号链接、不能位于被扫描项目内。CI 应把它放在 PR 无法修改的位置。`approved_by` / `expires` 只是说明字段，不是身份认证。

### Policy 与机器接口

```bash
wrasse audit . --profile ci --format json
wrasse audit . --profile untrusted-submission --require-digest <sha256> --git-commit
```

`--profile developer | ci | untrusted-submission` 输出 `policy.decision`：`pass`、`review_required`、`block`。`--policy <file>` 只能收紧当前 profile，仓库内 `.wrasse/policy.json` 也一样。`--require-digest` 要求 `target.tree_digest` 匹配；`--git-commit` 把 HEAD 写进 `target.commit_sha`。

`--format json` 包含 `schema_version`、`ruleset_digest`、`target.tree_digest`、`scan.coverage`。Schema 在 `schemas/finding-v1.json`。

### 导入外部扫描结果

```bash
wrasse audit . --external-report gitleaks.json --external-report semgrep.sarif
```

支持 Gitleaks JSON、OSV JSON、SARIF。导入结果写入 `external_findings`，保留 `source.scanner` 与 `verification: not_verified_by_wrasse`，不计入 wrasse 原生 finding。

### 规则包

```bash
wrasse pack validate pack.json
wrasse pack install pack.json
wrasse pack list
```

规则包是声明式 JSON（name、version、rules），只能启用内置规则或补充元数据，不能执行任意代码。

### 设置：语言、阈值、模式

设置存在项目里的 `.wrasse/config.json`，可以提交进仓库，让团队和 CI 用同一套：

```bash
wrasse config
```
当前值与来源（默认值会标出来）。

```bash
wrasse config set lang zh
```
这个项目以后都出中文。

```bash
wrasse config set fail_on critical
```
CI 只拦 critical。

```bash
wrasse config set mode quick
```
默认只跑 L1。

```bash
wrasse config unset lang
```
删掉这一项，回到默认。

可设的键：`lang`（`en`/`zh`）、`fail_on`（`critical`/`high`/`medium`/`low`/`none`）、`mode`（`quick`/`standard`）、`focus`（`privacy`/`ai`/`all`）。文件本体就是一串键值：

```json
{"lang": "zh", "fail_on": "high"}
```

优先级只有两层：**命令行参数覆盖这一次，其余看 `.wrasse/config.json`，都没有就用内置默认**。语言没有单独的命令，也没有环境变量——它只是面板里的第一行。

`.wrasse/` 下只有 `last.json`（扫描状态，记下不带版本库）被忽略；`config.json` 和 `baseline.json` 可以提交，让团队与 CI 对齐。

### 输出与机器消费

```bash
wrasse audit . --format json
```
完整结构，含证据与 id。

```bash
wrasse audit . --format html -o r.html
```
单文件，离线可看。

```bash
wrasse audit . --no-state
```
不写 `.wrasse/last.json`（CI 里用）。

### 规则本身

```bash
wrasse rules list
```
62 条，按主线分组。

```bash
wrasse rules show authz/route-without-auth
```
单条：判定、状态、为什么、怎么改。

```bash
wrasse rules export --format md --lang zh -o rules.md
```
导出整份清单。

### 把仓库交给 AI 之前

```bash
wrasse preflight .
```
只看"这个仓库能不能放心让 Agent 打开"。

专查：`.env` 是否被忽略、Agent 配置里有没有可疑命令、配置里有没有密钥、有没有对外隧道。

### 环境

```bash
wrasse doctor
```
Python 版本、可选依赖（javalang）、状态目录、网络开关。

---

## 一张表：哪个场景用哪条

| 场景 | 命令 |
|---|---|
| 提交前快速过一遍 | `wrasse audit . --mode quick` |
| 认真处理现有问题 | `wrasse review` |
| PR 里只审新增 | `wrasse audit . --diff origin/main` |
| 存量太多，先冻结 | `wrasse baseline create` |
| CI 卡口 | `--format sarif --fail-on high` |
| 只关心隐私泄露 | `wrasse audit . --focus privacy` |
| 交接/开源前 | `wrasse audit . --online --history` |
| 固定语言/阈值/模式 | `wrasse config set lang zh` |
| 交给 Agent 前 | `wrasse preflight .` |
| 想加规则 | `wrasse rules show <id>`，再看 [CONTRIBUTING.md](../CONTRIBUTING.md) |
