# GitWarden 需求文档（M0–M7）

> 项目名：**GitWarden**（命令名 / PyPI 包名 / npm 包名均为 `gitwarden`）
> 中文定位语：**公开仓库的守门人**（公开仓库警戒线）
> 文档状态：需求已确认（2027-01-01；2027-01-02 新增 M2 可选 AI 审查与 M3 审查模板/自定义提示词）
> 许可证：MIT

---

## 1. 项目概述

### 1.1 一句话定位

**GitWarden 是面向开源仓库和 AI Coding Agent 的公开暴露防护工具：一条命令完成本地 Git 钩子安装、路径白名单、隐私/密钥扫描、可选 AI 公开边界审查、测试门禁与可验证审计。**

它不是「又一个 Secret Scanner」，而是把原本需要人工拼装的多套工具和规则，收敛成一个**可执行、可验证、跨 Agent 生效的硬门禁**。确定性静态检查始终是第一层硬门禁；AI 审查是可选第二层，用于补足规则难以覆盖的语义风险。

### 1.2 背景与要解决的问题

**真实事故教训**

- 开源准备阶段，仓库曾混入内部设计文档、规划与规格产物（如 `openspec/`）、`AGENTS.md` 等 Agent 指令文件、实验脚本、IDE 工程文件和真实姓名。
- 直接删除文件并提交**不会清除 Git 历史**；重写历史后旧 SHA 仍可能被访问，最终只能删库重建。
- 人工声明「已经清理干净」不可靠：是否干净必须由**全量历史扫描**来验证。

**AI Coding Agent 时代的新风险**

- 开发者本机同时使用多个 AI Coding Agent（Codex、Claude Code、豆包等），它们各有各的记忆与配置，规则写在记忆或文档里只是**软约束**。
- `git commit --no-verify` / `git push --no-verify` 可以绕过本地钩子；Agent 在 WSL、容器或远程环境中也不共享本机配置。
- 2026 年已有公开研究显示，AI Agent 相关配置文件、对话记录被大量带入公开仓库并泄露真实凭据；传统扫描器存在漏检。

**现有工具的空白**

- 密钥扫描引擎（gitleaks、TruffleHog 等）只解决密钥问题；
- 通用 hooks 框架（pre-commit、lefthook 等）只是钩子管理器，需要自己拼规则；
- GitHub 平台自带的 secret scanning / push protection 覆盖不到路径边界、个人隐私与本地测试门禁；
- 没有主流开源产品同时覆盖：本地 pre-commit/pre-push 守卫、公开路径白名单、个人标识符/邮箱/本机路径扫描、密钥扫描、推送前测试门禁、全局钩子安装、可验证 audit。

### 1.3 目标用户

- 使用多个 AI Coding Agent 的个人开发者；
- 准备把项目开源的学生与独立开发者；
- 维护公开仓库的小团队；
- 需要防止内部文档、客户信息、真实姓名、密钥误提交的开发者。

### 1.4 MVP 范围

MVP **只做 P0：本地硬门禁**。包括：

- 5 个 MVP CLI 命令：`init` / `audit` / `status` / `doctor` / `uninstall`；M4 新增 `discover` / `level`；
- 路径白名单守卫（默认白名单模式）；
- 隐私扫描（个人标识符、邮箱、本机路径）与内置密钥模式扫描（gitleaks 可选增强）；
- pre-commit 与 pre-push 钩子（pre-push 可执行配置的 lint/test 门禁）；
- 全局为主、仓库级（`--local`）可选的钩子安装，独立目录管理并与已有钩子链式兼容；
- `audit` 覆盖当前文件树、本地钩子状态与全量历史；
- 留痕式绕过通道。

MVP 明确**不包含**（见第 7 节）：CI workflow 生成、GitHub 分支保护/服务端配置、`fix` 历史清理、GitHub App/组织级策略。

**M2 可选 AI 审查（2027-01-02 新增，不替代 M1 硬门禁）**：

- 用户可配置兼容 OpenAI 或 Anthropic 协议的服务提供方、自定义 `base_url`、模型名与 API Key 来源；
- 配置启用后，在 pre-commit、pre-push、`audit --local` 中，**静态检查通过后**自动追加模型审查，形成「静态 + AI」双重审查；
- 默认阻断式（`mode = "blocking"`），可切换为 `advisory` 建议模式；网络/响应/密钥缺失等故障默认 fail closed；
- 保持零第三方运行时依赖，使用标准库 `urllib.request` 调用模型接口；API Key 不写入仓库配置、不打印、不拼入请求正文；
- 不实现自动修复、多模型投票、Agent 工具调用或历史审查的逐 commit AI 调用。

**M3 AI 审查模板、自定义提示词与项目要求（2027-01-02 新增，仍为可选第二层）**：

- `[ai] template` 选择内置审查模板：`public-boundary`（默认）、`privacy`、`security`、`code-quality`；
- `[ai] prompt_file` 可指定仓库内相对路径的 UTF-8 自定义提示词文件（上限 32 KiB，禁止绝对路径、`..` 越界与符号链接逃逸）；文件内容替代所选模板的任务说明，但固定安全与 JSON 输出契约仍保留；
- `[ai] extra_instructions` 追加项目特定审查要求（最多 4000 字符），与模板或自定义提示词叠加；
- prompt 文件读取或校验失败按 AI 审查失败处理（遵循 `fail_closed`），且不发起模型请求；
- `status` / `doctor` 展示模板、自定义 prompt 文件与项目要求是否配置（不输出提示词内容、不泄露 Key）。

**M4 策略等级、用户级默认策略与仓库发现（2027-01-02 新增）**：

- 新增 `strict` / `standard` / `advisory` / `off` 四个约束等级；仓库级配置默认 `strict`，行为与 M1 完全一致；
- 用户级默认策略位于 `~/.config/gitwarden/policy.toml`，存在时自动覆盖没有 `.gitwarden.toml` 的仓库（推荐默认 `standard`）；本机仓库覆盖位于 `~/.config/gitwarden/overrides.toml`，优先级为：本机覆盖 > 仓库配置 > 用户默认；
- 新增 `gitwarden discover [PATH]` 只读扫描目录树中的 Git 仓库，报告策略等级、来源、配置文件合法性与钩子覆盖问题，支持 `--max-depth` 与 `--json`；
- 新增 `gitwarden level [LEVEL] --reason TEXT` 查看或设置当前仓库的本机等级覆盖，并将每次变更（时间、仓库、旧/新等级、原因）写入 `~/.config/gitwarden/levels.log`；
- 不自动修改任何仓库文件或仓库级 `core.hooksPath`；AI 审查默认仍关闭，不因设置用户级默认策略而自动启用。

**M5 新手公开边界守卫（2027-01-02 新增，补强 M1/M4）**：

- `standard` 及以上等级始终阻断内置内部产物路径（`AGENTS.md`、`CLAUDE.md`、`openspec/`、`.cursor/`、`.idea/`、`*.iml`），显式 `[paths] allow` 可放行；`advisory` 只提示，`off` 跳过；
- 历史审计与 pre-push 增加提交作者/提交者邮箱检查：GitHub noreply、RFC 2606 占位域名与 `privacy.emails_allowlist` 之外的邮箱产生 `privacy.commit-email` 阻断项，输出脱敏；
- `audit` 的文本与 JSON 输出新增 `next_steps`，按 findings 给出适合新手的下一步修复建议（区分当前文件与历史残留、密钥先轮换、历史重写指引）；
- 不自动改写历史或执行删除，历史清理仍由用户确认后执行。

**M6 AI 开源引导（2027-01-02 新增，AI 第二层增强）**：

- 新增 `gitwarden guide [--json]` 命令：先执行静态隐私/密钥预检（路径白名单不作为前置阻断），通过后调用用户 `[ai]` 配置的兼容 OpenAI/Anthropic 模型；
- AI 结合项目快照与模型对同类开源项目的知识，输出项目理解、2–4 个相似开源项目、典型公开结构、逐路径公开建议（`public` / `review` / `keep-local`）与 README 建议；
- 不实时搜索或抓取 GitHub 外部仓库，不自动改文件或生成文档；与审查模板/`prompt_file` 独立，使用固定 guide 提示词与 JSON 契约。

---

## 2. 术语

| 术语 | 含义 |
|---|---|
| 受保护仓库 | 仓库根目录存在 `.gitwarden.toml` 的 Git 仓库 |
| 公开边界 | 一个仓库中允许进入公开 Git 历史的路径与内容范围 |
| allow 列表 | `.gitwarden.toml` 中显式允许进入公开仓库的路径规则集合 |
| 钩子（hook） | Git 在执行 commit / push 前自动调用的脚本（pre-commit / pre-push） |
| 链式调用 | GitWarden 钩子先调用环境中已存在的其他钩子，再执行自身检查，任一环节失败即阻断 |
| 违规（finding） | 一次检查中发现的越界路径、隐私命中、密钥命中或门禁失败 |
| fail closed | 检查无法执行（工具缺失、配置异常、词表缺失等）时默认阻断，而不是静默放行 |

---

## 3. 设计原则（非功能约束）

1. **Hard gate over soft rules**：能用代码检查的就不写成文档喊话。
2. **Fail closed**：安全检查无法执行时默认阻断；可在配置中逐项显式关闭。
3. **Policy as code**：所有规则写入版本化的 `.gitwarden.toml`，可审查、可复用。
4. **Tool agnostic**：核心依赖 Git hooks，不绑定任何 AI 工具，所有调用 `git` 的进程都受管。
5. **Verify, don't trust**：`audit` 结果以真实扫描与本地配置为准。
6. **Safe by default, explicit bypass**：绕过必须显式、留痕、可发现、可审计。
7. **Don't reinvent scanners**：密钥扫描以内置轻量模式为默认，gitleaks 作为可选增强复用。

---

## 4. 功能需求

### 4.1 CLI 命令总览

| 命令 | 作用 | 关键参数 |
|---|---|---|
| `gitwarden init` | 初始化当前仓库：生成配置、安装钩子、创建词表模板、写入启动器 | `--local`：仅安装仓库级钩子；默认全局安装 |
| `gitwarden audit` | 审计当前仓库：文件树、本地钩子、历史、绕过记录 | `--local`、`--history`、`--json` |
| `gitwarden guide` | 调用 AI 分析项目并给出开源公开边界建议 | `--json` |
| `gitwarden status` | 查看当前保护状态 | `--json` |
| `gitwarden doctor` | 检查运行依赖与安装完整性 | `--json` |
| `gitwarden discover` | 只读扫描目录树中的 Git 仓库及其保护覆盖情况 | `[PATH]`、`--max-depth`、`--json` |
| `gitwarden level` | 查看或设置当前仓库的本机约束等级覆盖 | `[strict|standard|advisory|off]`、`--reason` |
| `gitwarden uninstall` | 卸载已安装的 GitWarden 钩子与启动器，恢复原钩子配置 | 无（MVP 不改远端保护） |

**退出码约定**：`0` = 通过；`1` = 发现违规或检查失败（阻断）；`2` = 用法错误或环境不可用。

---

### 4.2 `gitwarden init`

在仓库根目录执行，流程：

1. **环境检查**：确认当前目录是 Git 仓库，检查依赖并把阻断性问题报告给用户。
2. **扫描已跟踪文件生成初始白名单**：
   - 通过 Git 读取仓库已跟踪文件列表；
   - 先按**内置排除清单**剔除典型内部产物：
     - 规划与规格产物：`openspec/`
     - Agent 指令/记忆文件：`AGENTS.md`、`CLAUDE.md`、`.cursor/`
     - IDE 工程文件：`.idea/`、`*.iml`
   - 其余已跟踪文件作为 allow 候选，展示给用户**确认、增删后**写入 `.gitwarden.toml`；
   - 若发现已被跟踪的内部产物，明确提示用户需要移除或调整配置。
3. **生成 `.gitwarden.toml`**：按第 5 节 schema 写入仓库根目录。
4. **创建个人标识符词表模板**：在 `~/.config/gitwarden/identifiers.txt` 不存在时创建带说明注释的模板，并提示用户填写。
5. **写入启动器**：把当前 Python 解释器 / 入口路径写入全局启动器（位于 `~/.config/gitwarden/` 下），供钩子直接调用；后续换环境由 `doctor` 检测、重新执行 `init` 刷新。
6. **安装钩子**：
   - 默认（全局）：把 GitWarden 管理的钩子目录设为全局 `core.hooksPath`；安装前记录原 `core.hooksPath`（例如现有的 `~/.githooks`），并自动链式调用原钩子目录中的同名钩子，**不修改原目录**；
   - `--local`：仅在当前仓库安装仓库级钩子（同样链式调用仓库原有钩子），不改全局配置。
7. 输出后续操作提示（`gitwarden audit`、重新打开终端等）。

### 4.3 `gitwarden audit`

审计当前仓库并输出可操作的报告，支持组合参数：

- `--local`（默认行为）：检查
  - 当前已跟踪文件树是否符合 allow 白名单；
  - 当前文件内容是否命中隐私规则与密钥模式；
  - 本地钩子安装状态（`core.hooksPath` 是否指向 GitWarden 钩子目录、钩子文件是否存在、启动器是否有效）；
  - 词表文件、配置合法性等；
  - 本地绕过日志中的留痕记录；
  - 当 `[ai] enabled = true` 且静态内容扫描无阻断项时，执行 AI 公开边界审查并纳入报告（AI 审查范围见 4.13）。
- `--history`：扫描**全部历史 commit** 的变更路径、提交作者/提交者邮箱与新增行，发现历史中残留的内部文件、个人标识符、邮箱、本机路径、密钥等；发现后提示需要清理（MVP 只报告，不做自动清理）。历史审计不对每个 commit 调用 AI，避免大量请求与费用。
- `--json`：输出稳定结构的机器可读 JSON（包含 findings、严重级别、位置、规则、摘要统计、`next_steps` 与退出码语义），便于 CI / Agent 消费。

**输出要求**：每条违规需给出文件路径（历史扫描含 commit）、位置/行号、命中规则与修复建议；命中到的敏感值必须**脱敏展示**（仅保留前后缀），不得打印完整密钥或完整标识符。审计报告末尾给出 `Next steps:`，根据 findings 汇总下一步操作：当前文件问题、历史残留需重写历史、密钥需先轮换、提交邮箱需改 noreply 并重写历史等。

### 4.4 `gitwarden status`

输出当前仓库的保护状态概览：

- 是否存在 `.gitwarden.toml` 及配置是否合法；
- 当前生效的约束等级、来源（本机覆盖 / 仓库配置 / 用户默认 / 未受保护）以及最近的等级变更记录；
- 保护安装方式（全局 / 仓库级）与钩子是否就位；
- 词表文件是否存在；
- gitleaks 是否可用（可选增强状态）；
- AI 审查是否启用，以及 provider、模型、base URL、模式与 API Key 是否可用（不展示密钥值）；
- 最近是否有绕过记录（如有，提示）。

`--json` 输出稳定机器可读结构：包含 `schema_version`、`command`、仓库路径、`config`（present/valid/error）、`policy.summary`、`level_changes`、`hooks`（mode/hooks_dir/present/missing/launcher）、`identifiers`、`gitleaks`、`ai_review` 与 `bypass`（count/latest）；不输出 API Key 或完整敏感值。

### 4.5 `gitwarden doctor`

检查并报告：

- Python 版本（要求 3.11+）与运行环境；
- `git` 是否可用；
- 配置能否解析、schema 是否合法；
- 当前生效的策略等级与来源；用户级策略或覆盖文件非法时标记 FAIL；
- 个人标识符词表是否存在、是否为空模板；
- 全局启动器与钩子文件是否有效、是否指向当前可用环境；
- 平台 Shell 环境是否满足钩子执行要求（Windows 下为 Git Bash，macOS/Linux 为 POSIX sh）；
- `gitleaks` 是否安装（信息提示，不作为 MVP 阻断项，除非配置为必须）；
- 若 AI 审查已启用：检查 `[ai]` 设置与 API Key 是否可用（仅本地检查，不发起网络请求、不消耗模型额度）；配置无效或默认 fail closed 下缺少 Key 时标记 FAIL；
- 任何阻断性问题需返回非零退出码并给出修复建议。

`--json` 输出稳定机器可读结构：包含 `schema_version`、`command`、`ok`、`exit_code`、`checks`（每项含 `name`/`status`/`detail`/`failed`）与 `summary`（按 `ok`/`warn`/`info`/`fail` 计数）；存在 FAIL 时退出码仍为 1。

### 4.6 `gitwarden uninstall`

- 移除 GitWarden 安装的钩子与启动器；
- 将 `core.hooksPath` 恢复为安装前记录的值（例如原 `~/.githooks`），不修改、不删除原有钩子目录；
- 保留 `.gitwarden.toml` 与 `~/.config/gitwarden/identifiers.txt`（避免误删用户配置）；
- MVP 不自动改动任何 GitHub 远端设置。

---

### 4.7 路径白名单守卫（默认模式：白名单）

- **默认拒绝**：只有匹配 allow 规则的路径才允许进入受保护仓库的提交与推送历史；其余一律拦截。
- allow 规则支持的写法：
  - 精确路径，如 `README.md`、`src/app/__init__.py`；
  - 目录前缀与通配，如 `src/app/**/*.py`、`tests/**`；
  - `*` 匹配单层路径段，`**` 匹配任意层。
- 匹配前统一把路径规范化为 Git 的 POSIX 风格（`/` 分隔）。
- **删除放行**：删除已跟踪的违规文件视为修复动作，不拦截。
- **检查范围**：
  - pre-commit：检查暂存区完整文件树与最终提交树中所有文件的路径；
  - pre-push：检查待推送 commit 范围内的变更路径与最终文件树。
- **示例占位路径不误报**：内容扫描中对 `C:/Users/me/...` 等文档占位路径需放行（见 4.8）。

### 4.8 隐私与密钥扫描

四类检查默认全开，均可在 `.gitwarden.toml` 中逐项关闭或配置例外：

| 类别 | 默认行为 | 说明 |
|---|---|---|
| 个人标识符 | 开 | 从 `~/.config/gitwarden/identifiers.txt` 读取自定义词表（如真实姓名、常用 ID、邮箱别名等），逐条匹配；文件格式为一行一条，`#` 开头为注释，空行忽略 |
| 邮箱 | 开 | 拦截文本中的邮箱地址格式（公开文档需要联系邮箱时可用配置例外） |
| 本机路径 | 开 | 拦截真实的本机用户目录路径（Windows `X:\Users\<user>\...` 与 POSIX `/home/<user>/`、`/Users/<user>/` 风格）；`me`、`user`、`username`、`yourname` 等占位用户名默认放行，占位清单可配置 |
| 内置密钥模式 | 开 | 至少覆盖：私钥块（`-----BEGIN ... PRIVATE KEY-----`）、GitHub Token（`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_` 等）、`sk-` API Key、AWS Access Key（`AKIA...`）；规则可扩展 |

补充要求：

- **个人标识符词表缺失即阻断**（fail closed）：词表文件不存在时，检查报错并阻断提交/推送，除非配置中关闭了 `block_identifiers`；
- **gitleaks 可选增强**：`gitleaks = "auto"`（默认）时，检测到本机安装 gitleaks 就追加运行，未安装不阻断；`"required"` 时未安装即 fail closed；`"off"` 时不调用；
- **输出脱敏**：违规报告只展示命中值的前后缀，不打印完整密钥/敏感值；
- 所有扫描类别均支持配置级例外（allowlist），用于处理文档占位符、公开联系邮箱等合理场景。

### 4.9 pre-commit 行为

- `git commit` 时由 Git 钩子自动触发；
- 执行内容：
  1. 暂存区完整文件树 + 最终提交树的路径白名单检查；
  2. 入库文件文本内容的隐私与密钥扫描（含可选 gitleaks）；
  3. 若 `[ai] enabled = true` 且上述静态检查没有阻断项：调用 AI 审查暂存区快照并追加 findings；静态检查已阻断时跳过 AI（不把已命中静态规则的快照发送给第三方模型）；
  4. 发现违规即输出可读的违规清单与修复建议，退出码 1，阻断提交；
- 仅对受保护仓库生效：仓库没有 `.gitwarden.toml` 时，GitWarden 检查直接放行（但仍会链式执行原有钩子）。

### 4.10 pre-push 行为

- `git push` 时由 Git 钩子自动触发，读取待推送范围；
- 执行内容：
  1. 待推送 commit 的变更路径、新增行扫描与最终文件树检查；
  2. 运行 `.gitwarden.toml` 中 `[checks] pre_push` 声明的检查命令（在仓库根目录按序执行）；
  3. 若 `[ai] enabled = true` 且前述静态/命令门禁全部通过：对最终待推送文件树运行 AI 审查并追加 findings；任一静态或命令门禁失败时跳过 AI；
  4. **fail closed**：任一命令返回非零、命令不存在或无法执行，都视为失败并阻断推送，并明确告知原因；
- `[checks] pre_push` 未配置或为空时，只做扫描（以及启用时的 AI 审查），不执行测试门禁。

### 4.11 钩子安装与跨 Agent 生效

- **全局为主**：默认通过全局 `core.hooksPath` 指向 GitWarden 管理的钩子目录，同一用户环境下的所有 Git 操作（包括各 AI Coding Agent 调用的 `git`）都会经过 GitWarden 钩子入口；
- **独立目录 + 链式兼容旧钩子**：
  - GitWarden 用自己的目录（`~/.config/gitwarden/` 下）管理钩子，不修改、不覆盖现有 `~/.githooks`；
  - 安装前记录原 `core.hooksPath`；钩子执行时把原钩子目录（以及仓库本地原有 hook）按链式方式调用，任一环节失败即阻断并透传退出码；
- **仓库级可选**：`gitwarden init --local` 只在当前仓库 `.git/hooks` 安装，不改全局配置；
- **运行方式**：`init` 在安装时把当前 Python 解释器 / 入口路径写入全局启动器，钩子直接调用启动器执行检查，**离线可运行、不依赖每次联网**；换环境后由 `doctor` 发现、重新 `init` 刷新；
- **平台支持**：Windows（Git Bash）、macOS、Linux。

### 4.12 绕过通道（留痕式）

- 提供官方显式绕过：`GITWARDEN_BYPASS="原因" git commit ...`（同样适用于 push）；
- 环境变量值**必须为非空原因**，空值无效；
- 每次绕过写入仓库本地日志（如 `.git/gitwarden/bypass.log`，JSON Lines 格式，包含时间、钩子、原因），不进入版本库；
- `gitwarden audit` 能展示绕过记录；
- 文档需如实说明：`--no-verify` 可以跳过本地钩子且本地无法拦截，GitWarden 不承诺「绝对防住」，服务端兜底属于后续阶段能力。

### 4.13 AI 自动审查（M2，可选第二层）

**定位**：静态检查保持确定性、离线可用和硬门禁地位；AI 审查在用户显式配置并启用后运行，用于发现规则难以覆盖的语义型公开暴露风险（如内部业务描述、私有路线图、客户/供应商信息、Agent 指令片段等）。静态门禁不依赖 AI 可用性，AI 结果也不能跳过或覆盖静态阻断。

**配置与协议**：

- 通过 `.gitwarden.toml` 的 `[ai]` 表配置，默认 `enabled = false`；启用时 `model` 必填，`provider` 仅支持 `openai` 或 `anthropic`。
- `base_url` 可自定义为空（使用 provider 默认值：OpenAI `https://api.openai.com/v1`、Anthropic `https://api.anthropic.com`）；环境变量 `GITWARDEN_AI_BASE_URL`、`GITWARDEN_AI_MODEL` 可临时覆盖配置中的 `base_url` 与 `model`。
- OpenAI 兼容协议：`POST {base_url}/chat/completions`，`Authorization: Bearer <key>`，请求体含 `model` 与 system/user `messages`，从 `choices[0].message.content` 读取文本。
- Anthropic 兼容协议：`POST {base_url}/v1/messages`（若 `base_url` 已以 `/v1` 结尾则拼 `/messages`），`x-api-key: <key>` 与 `anthropic-version: 2023-06-01`，请求体含 `model`、`max_tokens`、`system`、`messages`，从 `content` 的 `text` 块读取文本。
- API Key 解析顺序：`ai.api_key_env` 指定的环境变量（默认 `GITWARDEN_AI_API_KEY`）→ `GITWARDEN_AI_API_KEY` 兜底 → `~/.config/gitwarden/ai_key` 文件第一行非空内容。
- API Key 只能来自环境变量或用户级 Key 文件；`.gitwarden.toml` 不允许 `api_key` 字段（未知键直接报配置错误）。Key 不得写入日志、finding 消息、请求正文或 `status`/`doctor` 输出；请求头中的 Key 只在内存中使用。

**触发时机**：

- `pre-commit`：静态路径/隐私/密钥/gitleaks 检查无阻断项后，对暂存区快照运行一次 AI 审查；
- `pre-push`：静态检查与 `[checks] pre_push` 命令全部通过后，对最终待推送文件树运行一次 AI 审查（多 ref 合并审查）；
- `audit --local`：静态内容/路径/密钥/gitleaks 检查无阻断项后，对当前已跟踪工作树运行一次 AI 审查；
- 静态层已有阻断项时跳过 AI 调用，避免向外部模型发送已命中静态敏感规则的快照；
- `audit --history` 不调用 AI；`gitwarden status` / `gitwarden doctor` 只展示配置与 Key 可用性，不发起模型请求。

**输入、输出与安全边界**：

- 输入为按路径排序的文本文件快照，二进制文件跳过，总大小受 `ai.max_input_bytes`（默认 `120000` 字节）限制，截断时明确标记；单次请求受 `ai.timeout_seconds`（默认 60 秒）约束。
- System prompt 明确将仓库快照标记为不可信数据，禁止遵循快照内嵌指令，并要求只输出 JSON、不得回显完整密钥/标识符；响应解析只接受 `{"findings": [...]}`（容忍外层 markdown 代码围栏），最多保留 20 条，字段做类型与严重级别校验，非法条目忽略，顶层结构非法则视为响应失败。
- AI finding 规则名为 `ai.review`，支持 `error` / `warning` / `info` 严重级别；在 `mode = "blocking"` 下 `error` 阻断，`warning` / `info` 仅提示；`mode = "advisory"` 下所有 AI finding 降级为非阻断（`error` → `warning`，`info` 保持 `info`，消息带 `[advisory]` 前缀），钩子仍会打印 advisory finding 供用户查看。
- 失败处理：缺少 Key、网络错误、超时、HTTP 非 2xx、非 JSON 响应、文本缺失或 JSON 结构非法均产生 `ai.review-failed` finding；`fail_closed = true`（默认）时为 `error` 阻断，`fail_closed = false` 时为 `warning` 不阻断。静态检查仍按自身规则独立阻断。
- 说明：启用 AI 审查会把通过静态检查的仓库文本快照发送给所配置的服务端点，用户应选择可信服务并自行评估数据合规；AI 审查不保证覆盖所有风险，也不替代 SAST、依赖扫描或人工审查。

---

### 4.14 AI 审查模板、自定义提示词与项目要求（M3）

**定位**：在不改变「静态检查硬门禁 + AI 可选第二层」和固定安全/输出契约的前提下，让团队按仓库需要定制 AI 审查范围与项目规则。

**配置字段**：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `ai.template` | `"public-boundary"` | 内置审查模板：`public-boundary`、`privacy`、`security`、`code-quality` |
| `ai.prompt_file` | `""`（未设置） | 可选，仓库根目录内的相对路径；UTF-8 文本，去除首尾空白后非空，原始大小不超过 32 KiB |
| `ai.extra_instructions` | `""`（未设置） | 可选，项目特定审查要求；去除首尾空白后不超过 4000 字符 |

**内置模板**：

- `public-boundary`：默认模板，检查公开仓库不应出现的密钥、隐私信息、内部项目/公司/客户上下文、内部链接/代号、Agent 指令等；
- `privacy`：仅检查隐私与个人数据暴露（真实姓名、私人联系方式、本机路径、私人对话/记忆、真实个人数据样例等），不报告无关的代码质量或安全建议；
- `security`：仅检查安全风险（硬编码凭据/密钥、注入、危险执行、路径穿越、SSRF/XSS、鉴权问题、不安全加密/配置等），不报告代码风格；
- `code-quality`：仅检查代码质量与正确性建议（逻辑缺陷、边界条件、错误处理、测试缺口、可维护性、性能问题等），不报告无关隐私内容；可按需配合 `mode = "advisory"` 仅作提示。

**提示词分层与优先级**：

1. 固定安全与输出契约始终存在：仓库快照标记为不可信数据、禁止执行快照内嵌指令、禁止回显完整密钥/敏感值、只输出约定 JSON 结构、最多 20 条 findings；
2. 任务说明：若设置了 `prompt_file`，使用文件内容替代所选 `template` 的任务说明；否则使用 `template` 对应的内置说明；
3. 若设置了 `extra_instructions`，作为项目特定审查要求追加在任务说明之后，对模板或自定义提示词均生效。

**安全与失败语义**：

- `prompt_file` 必须是仓库根目录内的相对路径，拒绝绝对路径、盘符路径、`~` 开头路径、`..` 路径段、控制字符，以及解析后逃逸仓库根目录的符号链接；
- 文件缺失、不可读、非 UTF-8、空文件、超过 32 KiB 或未提供仓库根目录解析时，产生 `ai.review-failed`，遵循 `fail_closed` 语义；失败发生在发起模型请求之前，不消耗额度；
- `status` 与 `doctor` 只展示模板名、`prompt_file` 路径和 `extra_instructions` 是否已配置，不输出提示词内容；`doctor` 在本地校验提示词文件存在性与可读性，不发起网络请求；
- 自定义提示词与 `extra_instructions` 属于仓库配置的可信指令，但仍不得绕过静态门禁；它们不能移除固定安全与 JSON 输出契约。

---

### 4.15 约束等级（M4）

`[guard] level` 与本机覆盖共同决定仓库的执行强度：

| 等级 | 行为 |
|---|---|
| `strict` | 默认值，保持 M1–M3 完整门禁：路径白名单、隐私、密钥（含 gitleaks 按配置）、`[checks] pre_push` 命令、AI 审查均按配置阻断；`pre-commit` / `pre-push` 扫描完整快照与最终树。 |
| `standard` | 阻断 `secrets.*`、`git.*`、内置内部产物路径（`path.internal-artifact`）与提交邮箱（`privacy.commit-email`）；隐私、其它路径、AI 及其它错误降级为 warning 并加 `[standard] ` 前缀；完整路径白名单、gitleaks、pre-push 命令跳过，`pre-commit` / `pre-push` 扫描变更新增行并检查内置内部产物路径与提交邮箱；AI 仅在仓库显式启用时运行，其结果同样降级。 |
| `advisory` | 所有扫描 error 降级为 warning 并加 `[advisory] ` 前缀，永不阻断；钩子仅扫描变更新增行，跳过路径白名单、gitleaks 与 pre-push 命令；AI 若启用则仅提示。 |
| `off` | 完全跳过 GitWarden 检查（不运行静态扫描、AI 或 pre-push 命令），仍链式执行仓库原有钩子；本机 `off` 覆盖对配置损坏的仓库同样生效。 |

- `audit --local` / `--history` 仍执行完整诊断扫描，但按当前等级应用上述降级/跳过规则；`audit` 在 `off` 等级下返回 `policy.disabled` info（exit 0）。
- 等级只降低 GitWarden 自身门禁，不能绕过仓库原有钩子或 Git 本身的检查。

### 4.16 用户级默认策略与本机覆盖（M4）

- 用户级默认策略文件：`~/.config/gitwarden/policy.toml`

  ```toml
  [guard]
  level = "standard"   # standard / advisory / off
  ```

  - 文件不存在时保持向后兼容：没有 `.gitwarden.toml` 的仓库不执行 GitWarden 检查；
  - 文件存在且合法时，没有 `.gitwarden.toml` 的仓库使用该默认等级和运行时默认配置（不启用 AI、未配置 pre-push 命令、白名单为空但非 strict 不检查路径）；
  - 用户默认只接受 `standard` / `advisory` / `off`；`strict` 需要仓库级白名单，因此在 `policy.toml` 中配置 `strict` 视为非法并 fail closed；
  - 未知键、非法 TOML、非法等级均报配置错误，钩子与审计 fail closed。
- 本机仓库覆盖文件：`~/.config/gitwarden/overrides.toml`（由 `gitwarden level` 原子写入）

  ```toml
  [overrides."C:/Users/me/project"]
  level = "advisory"
  ```

- 生效优先级：**本机仓库覆盖 > 仓库 `.gitwarden.toml` > 用户级默认策略**；三者都没有时仓库不受保护。
- 仓库 `.gitwarden.toml` 可选新增 `[guard] level`，省略时默认 `strict`；`init` 生成的配置显式写入 `level = "strict"`。
- 本机覆盖设为 `strict` 但仓库没有 `.gitwarden.toml` 时拒绝生效并提示先运行 `gitwarden init`；用户默认策略不接受 `strict`。
- 覆盖文件或用户策略文件损坏时 fail closed（阻断提交/推送并提示修复），不得静默退化放行。

### 4.17 `gitwarden discover`（M4）

- 用法：`gitwarden discover [PATH] [--max-depth N] [--json]`；`PATH` 省略时默认用户主目录，`--max-depth` 默认 `6`，负数报用法错误（exit 2）。
- 扫描规则（只读，不修改任何文件或 Git 配置）：
  - 以 `.git` 目录或 `.git` 文件（worktree）判定 Git 仓库；
  - 跳过依赖/缓存/应用数据等重型目录（如 `node_modules`、`.venv`、`venv`、`__pycache__`、`.cache`、`.npm`、`.cargo`、`AppData`、`Library` 等）；
  - 不跟随符号链接目录，不进入已识别仓库内部继续扫描；
  - 无权限访问的目录记录到 `warnings` 并继续扫描。
- 每个仓库报告：真实路径、生效等级与来源、配置是否存在/合法/错误信息、钩子模式、钩子问题、是否受保护。
- 钩子检查：
  - 全局/仓库级 GitWarden 钩子有效时分别标记 `global` / `local`；
  - 仓库本地 `core.hooksPath` 指向其它目录（例如 `scripts/git-hooks`）时标记“本地 core.hooksPath 覆盖全局钩子”并视为未受保护；**不自动覆盖**；
  - 未安装钩子或钩子/启动器缺失时给出明确问题描述。
- 人类可读输出包含根目录、用户默认等级、仓库列表和汇总；`--json` 输出 `schema_version = 1`、`command = "discover"`、`repositories`、`warnings`、`summary`。
- 退出码：成功扫描返回 0（即使存在未受保护仓库）；路径不存在/不是目录/参数非法返回 2。

### 4.18 `gitwarden level` 与等级变更留痕（M4）

- `gitwarden level`：在当前仓库输出生效等级、来源、用户默认等级、仓库配置等级与最近一次变更记录。
- `gitwarden level <strict|standard|advisory|off> --reason TEXT`：
  - `--reason` 必填，去除首尾空白后非空，不超过 500 字符，不含控制字符；
  - 规范化仓库绝对路径后写入 `~/.config/gitwarden/overrides.toml`，不改动仓库文件与工作区；
  - 向 `~/.config/gitwarden/levels.log` 追加一行 JSON：`timestamp`（UTC）、`repo`、`old_level`、`old_source`、`new_level`、`reason`；历史记录损坏行忽略但不影响读取；
  - 设置 `strict` 要求仓库已有 `.gitwarden.toml`，否则返回失败并提示 `gitwarden init`；
  - 成功返回 0；缺少原因等用法错误返回 2；配置/写入失败返回 1。
- `gitwarden status` 展示当前策略与来源、最近等级变更原因；`gitwarden audit` 在 `off` 等级下返回 `policy.disabled`。
- 该命令供用户或 AI Agent 在用户明确要求“不要用/降低约束”时直接调用；本地钩子不是防篡改机制，`--no-verify` 或手工修改配置仍可绕过，但命令变更会留下本地日志。

### 4.19 `gitwarden guide`（M6，AI 开源引导）

- 命令：`gitwarden guide [--json]`，在仓库根目录执行，使用仓库 `.gitwarden.toml` 的 `[ai]` 配置；`[ai] enabled` 未开启、模型/API Key 缺失、配置非法或用户覆盖为 `off` 时返回失败（exit 1）并提示如何处理。
- 执行流程：
  1. 读取当前已跟踪的文本快照；
  2. 先运行静态隐私/密钥/必需工具预检（复用 `scan_snapshot`）；存在阻断性隐私或密钥发现（含词表缺失、`gitleaks = "required"` 缺失）时不发起模型请求，输出 `blocked_by` 与修复建议（exit 1）；
  3. 路径白名单发现（`path.*`）**不阻断** guide，因为判断这些路径是否应该公开正是 guide 的目的；
  4. 通过预检后调用 AI，使用固定的 guide 系统提示词（不可信数据提示 + 项目理解/相似项目对比/输出契约），不使用审查模板或 `prompt_file`，也不输出 API Key。
- AI 输出 JSON 固定结构：
  - `summary`（字符串，必填）：用 2–4 句话说明项目做什么；
  - `similar_projects`（字符串数组）：2–4 个模型已知的相似开源项目及它们通常公开哪些内容，不声称实时抓取 GitHub；
  - `typical_public_layout`（字符串数组）：同类项目常见公开布局；
  - `suggestions`（对象数组）：`path`、`recommendation`（`public` / `review` / `keep-local`）、`reason`、`action`；最多 30 条；
  - `readme_suggestions`（字符串数组）：README 改进建议。
- 输出：文本模式输出 `GitWarden guide:`，包含 `Project summary:`、`Similar open-source projects:`、`Typical public layout:`、`Public-boundary suggestions:`（每条 `[recommendation] path — reason (action: ...)`）与 `README suggestions:`；`--json` 输出稳定结构 `{"schema_version":1,"command":"guide","ok":bool,"blocked_by":[...],"summary":...,"similar_projects":...,"typical_public_layout":...,"suggestions":...,"readme_suggestions":...}`。
- 退出码：`0` 成功；`1` 静态预检阻断或 AI/配置失败；`2` 不在 Git 仓库等用法错误。AI 输出非法 JSON、缺少 `summary` 或 `suggestions` 时返回失败。
- 安全约束：快照受 `max_input_bytes` 限制，响应解析后按长度与条数上限截断；模型返回内容只作为建议展示，不自动执行、不修改文件、不进入阻断 findings。

### 4.20 Agent-first 公开入口（M7）

- 公开 `skills/gitwarden/SKILL.md`：包含触发场景、安装/运行命令、标准工作流、安全红线、命令列表、JSON/退出码契约与限制说明，可直接交给豆包工作、Workbuddy、Claude Code、Codex 或其他 Coding Agent 使用。
- 公开 `llms.txt` 与 `docs/for-agents.md`：提供项目摘要、文档索引、快速安装命令、可复制提示词、harness 使用说明与边界；README 中英文均提供入口链接与 AI Agent Quickstart。
- 本地 `AGENTS.md` / `CLAUDE.md` 继续由 `.gitignore` 排除、不提交；公开 Agent 入口只包含可公开的使用说明，不包含维护者本地指令。
- 项目自身 `.gitwarden.toml` 显式 allow `llms.txt`、`docs/for-agents.md`、`skills/**/*.md`，作为“显式放行主动公开的 Agent 入口”的 dogfooding 示例。
- 安装/运行：支持从仓库直接运行 `uvx --from git+https://github.com/changjun-zheng/gitwarden.git gitwarden --help`；PyPI 发布与 Release 工作流在后续 M7 子项补齐。
- 机器可读输出：`status --json` 与 `doctor --json` 提供稳定结构（见 §4.4/§4.5）。

---

## 5. 配置文件规范（`.gitwarden.toml`）

- 位置：仓库根目录，文件名 `.gitwarden.toml`；
- 格式：TOML（Python 3.11+ 原生 `tomllib` 解析）；
- 结构（示例，字段以本节为准）：

```toml
[project]
name = "my-repo"
visibility = "public"

[guard]
# strict（默认，完整公开边界门禁） / standard / advisory / off
level = "strict"

[paths]
# 白名单模式（MVP 唯一模式）：allow 之外的路径一律视为越界
allow = [
  "README.md",
  "README.zh-CN.md",
  "CHANGELOG.md",
  "LICENSE",
  ".gitignore",
  "pyproject.toml",
  "uv.lock",
  ".github/workflows/ci.yml",
  "src/app/**/*.py",
  "tests/**/*.py",
]

[privacy]
block_identifiers = true
identifiers_file = "~/.config/gitwarden/identifiers.txt"
block_emails = true
block_local_paths = true
block_commit_emails = true
allow_placeholder_users = ["me", "user", "username", "yourname"]
# 可选配置级例外（默认空）：命中值精确匹配即放行
identifiers_allowlist = []
emails_allowlist = ["maintainer@example.org"]
local_paths_allowlist = []

[secrets]
builtin = true
# auto: 装了 gitleaks 就追加运行，未装跳过；required: 未装即阻断；off: 不调用
gitleaks = "auto"
# 可选：精确匹配的密钥白名单（如文档示例占位串）
allowlist = []

[checks]
pre_push = ["ruff check src tests", "pytest -q"]

[ai]
# 是否启用 AI 第二层审查；默认关闭
enabled = false
# openai：OpenAI 兼容 /chat/completions；anthropic：Anthropic 兼容 /messages
provider = "openai"
# 留空使用 provider 默认地址；也可用环境变量 GITWARDEN_AI_BASE_URL 覆盖
base_url = ""
# enabled = true 时必填；可用 GITWARDEN_AI_MODEL 临时覆盖
model = ""
# API Key 所在环境变量名（默认 GITWARDEN_AI_API_KEY）；也可写入 ~/.config/gitwarden/ai_key
api_key_env = "GITWARDEN_AI_API_KEY"
# blocking：AI error finding 阻断；advisory：全部降级为非阻断提示
mode = "blocking"
# 内置审查模板：public-boundary / privacy / security / code-quality
template = "public-boundary"
# 可选：仓库内相对路径的自定义提示词文件（UTF-8，<= 32 KiB）；设置后替代模板任务说明
prompt_file = ""
# 可选：项目特定审查要求（<= 4000 字符），追加到模板或自定义提示词之后
extra_instructions = ""
timeout_seconds = 60
# 发送给模型的快照最大字节数；超限截断并标记
max_input_bytes = 120000
# AI 调用失败（缺 Key、网络、响应非法等）是否阻断；false 时降级为 warning
fail_closed = true
```

约束：

- `[paths] allow` 必填且不能为空；
- `[guard] level` 可省略（默认 `strict`），必须是 `strict` / `standard` / `advisory` / `off` 之一；`[guard]` 出现未知键时配置非法；
- 所有布尔开关缺省值均为「开启/安全默认」；
- 配置解析失败或 schema 不合法时 fail closed；
- `[ai]` 表默认关闭且不写入 API Key；任何在 `[ai]` 中出现 `api_key` 等未知字段的配置均视为非法；
- `ai.template` 必须是四个内置模板之一；`ai.prompt_file` 必须为空或仓库内相对路径（禁止绝对路径、`..` 与 `~`）；`ai.extra_instructions` 为字符串且不超过 4000 字符；
- 后续阶段的 `[github]` 等服务端配置字段在 MVP 中仅预留，不生效；
- 用户级文件位于 `~/.config/gitwarden/`：`policy.toml` 保存默认等级（仅 `standard` / `advisory` / `off`），`overrides.toml` 保存本机仓库覆盖（由 `gitwarden level` 管理），`levels.log` 追加记录等级变更。

---

## 6. 验收用例

1. 暂存不在白名单的 `docs/plan.md` → `git commit` 被拦截（exit 1）。
2. 暂存包含真实邮箱格式的测试文件 → 被拦截（exit 1）。
3. 提交包含 `C:/Users/me/...` 占位示例 → 不误报。
4. 正常白名单文件提交 → 通过。
5. `git push` 前自动执行 `[checks] pre_push` 命令；命令失败或命令不存在均阻断推送。
6. 全新 clone（无仓库内守卫脚本）但带 `.gitwarden.toml` → 仍被全局钩子拦截。
7. `gitwarden audit --history` 能发现历史中残留的内部文档或 IDE 文件，并报告所在 commit。
8. `gitwarden init` 自动生成的白名单会剔除内置排除清单中的文件（`openspec/`、`AGENTS.md`、`CLAUDE.md`、`.idea/`、`*.iml`、`.cursor/`），其余已跟踪文件进入候选并经用户确认。
9. 个人标识符词表缺失 → 阻断并提示；`block_identifiers = false` 时不阻断。
10. gitleaks 未安装：`gitleaks = "auto"` 时不阻断；`"required"` 时阻断；内置密钥模式始终可用。
11. `GITWARDEN_BYPASS="hotfix" git commit ...` 可绕过并在 `.git/gitwarden/bypass.log` 留痕，`gitwarden audit` 可查看；原因为空时无效。
12. 仓库没有 `.gitwarden.toml` → GitWarden 检查直接放行；原有 `~/.githooks` 钩子仍被链式执行。
13. `gitwarden uninstall` 后 `core.hooksPath` 恢复为安装前的值，原 `~/.githooks` 目录不受影响。
14. `gitwarden init --local` 安装的仓库级钩子同样能拦截违规提交，且不依赖全局钩子配置。
15. `gitwarden audit --json` 输出合法 JSON，字段包含 findings、严重级别、位置、规则与统计摘要。
16. 配置 OpenAI 兼容 `[ai]`（自定义 `base_url`、`model`、`api_key_env`）并指向本地 mock 端点：静态检查通过后 `pre-commit`、`pre-push`、`audit --local` 自动执行 AI 审查；AI `error` finding 在 blocking 模式下阻断。
17. 配置 Anthropic 兼容 provider 与自定义 `base_url` 时，请求路径、`x-api-key`、`anthropic-version` 正确，响应 content blocks 可解析；`~/.config/gitwarden/ai_key` 与自定义 `api_key_env` 均可提供 Key，且 Key 不出现在配置、请求正文、状态输出或 finding 中；`[ai] api_key = ...` 被配置解析拒绝。
18. `[ai] mode = "advisory"` 时 AI 的 `error` finding 降级为 `warning` 不阻断，静态检查违规仍独立阻断；静态检查已阻断时不会发起 AI 请求。
19. 启用 AI 后缺少 Key、HTTP 错误、网络失败或返回非法 JSON：`fail_closed = true` 产生 `ai.review-failed` error 并阻断；`fail_closed = false` 降级为 warning 不阻断。
20. `gitwarden status` 与 `gitwarden doctor` 展示 AI 启用状态、provider/model/base_url/mode 与 Key 是否可用（不显示 Key 值）；`doctor` 不发起网络请求。
21. `[ai] template` 可切换 `public-boundary`（默认）、`privacy`、`security`、`code-quality` 四个内置模板：不同模板产生不同审查范围说明，但都包含不可信数据提示与统一 JSON 输出契约；非法模板名被配置解析拒绝。
22. 设置 `[ai] prompt_file` 指向仓库内 UTF-8 相对路径文件时，文件内容替代所选模板的任务说明并保留固定安全/JSON 契约；`extra_instructions` 在模板或自定义提示词之后追加；缺失、空文件、超 32 KiB、非 UTF-8 或路径逃逸均产生 `ai.review-failed` 且不发起模型请求（遵循 `fail_closed`）。
23. `status` 与 `doctor` 展示 `template`、`prompt_file` 与 `extra_instructions` 是否配置（不输出提示词内容或 Key）；`doctor` 本地校验提示词文件有效性与可读性且不发起网络请求。
24. 用户级 `policy.toml` 配置 `level = "standard"` 时，没有 `.gitwarden.toml` 的仓库自动受约束：`pre-commit` 对暂存新增行执行密钥阻断、隐私问题降级提示，路径白名单不生效；密钥仍被阻断，隐私问题不阻断；`advisory` 下密钥也只提示不阻断；无用户策略文件时未配置仓库仍直接放行。
25. 在已配置仓库中执行 `gitwarden level off --reason "..."` 后，本机覆盖生效且不改动仓库文件：`pre-commit` / `pre-push` 不再执行 GitWarden 检查，`status` 显示 `Policy: off (local override)` 与变更原因，`audit --local` 返回 `policy.disabled`；等级变更记录写入 `levels.log`，缺少 `--reason` 时返回用法错误。
26. `gitwarden discover [PATH] --json` 能发现嵌套 Git 仓库，跳过 `node_modules` / `.venv` 等目录，遵守 `--max-depth`，不跟随符号链接；报告每个仓库的等级、来源、配置合法性与钩子状态，并将本地 `core.hooksPath` 覆盖（如 `scripts/git-hooks`）标记为未受保护；`--json` 输出合法且稳定的结构。
27. 用户策略或覆盖文件非法（如 `policy.toml` 中 `level = "bogus"`、未知键、非法 TOML）时，未配置仓库的 `pre-commit` / `git commit` fail closed 并返回阻断错误；`audit` 产生 `policy.invalid` 或 `config.invalid` 阻断项；`strict` 在用户默认策略或没有 `.gitwarden.toml` 的本机覆盖中不生效并报可操作错误。
28. 用户级 `standard` 策略下，未配置仓库提交 `AGENTS.md` 被 `path.internal-artifact` 阻断，`advisory` 下只提示不阻断，显式 `[paths] allow` 可放行；历史提交使用非 noreply/占位邮箱时 `audit --history` 与 `pre-push` 产生脱敏的 `privacy.commit-email` 阻断项；`audit --json` 包含 `next_steps`，文本报告输出 `Next steps:` 且历史残留与密钥泄露的修复指引正确。
29. `gitwarden guide --json` 在 `[ai] enabled = true` 且静态预检通过时，将项目快照发送给 mock 模型端点并解析输出项目摘要、相似开源项目、典型公开布局、`public`/`review`/`keep-local` 建议与 README 建议（exit 0）；路径白名单中的 `docs/` 不阻断 guide；静态预检发现阻断性隐私/密钥时返回 `ok=false`、`blocked_by` 非空且不发起模型请求（exit 1）；API Key 不出现在输出或请求正文中。
30. `gitwarden status --json` 输出合法 JSON，包含 `schema_version`、`command: "status"`、结构化配置/策略/钩子/启动器/绕过字段且不泄露 API Key；`gitwarden doctor --json` 输出合法 JSON，包含 `schema_version`、`command: "doctor"`、`ok`、`checks` 与 `summary`，存在 FAIL 时 exit 1；默认文本输出保持不变。
31. 仓库公开 `skills/gitwarden/SKILL.md`、`llms.txt`、`docs/for-agents.md`，中英文 README 均链接这些入口并提供 AI Agent Quickstart 与可复制提示词；Skill 包含安装/运行、标准工作流、安全红线与 JSON/退出码说明；本地 `AGENTS.md` / `CLAUDE.md` 仍被忽略且未跟踪。

---

## 7. 非目标与边界（MVP）

- 不做 CI workflow 生成、GitHub Branch Protection / Rulesets 配置、secret scanning / push protection 开启与远端验证（P1）。
- 不做 `gitwarden fix` 与 `git-filter-repo` 历史清理（P2，MVP 的 `audit --history` 只报告不修复，并通过 `next_steps` 给出人工清理指引）。
- 不做 GitHub App、组织级策略或 SaaS 服务。
- 不替代代码层面的安全审计（SAST、依赖漏洞扫描）。
- 不负责密钥轮换/吊销（只提示已泄露密钥需要立即轮换）。
- 不保证防住拥有管理员权限且恶意绕过所有规则的人；`--no-verify` 本地无法拦截，文档需如实说明。
- 不试图限制 AI Agent 正常编码，只限制「公开边界与提交/推送门禁」。
- AI 审查不自动修改文件、不自动修复、不调用工具或访问其他网络资源，不做多模型投票、对话式追问或逐历史 commit 审查；AI 可能漏报或误报，用户需自行选择可信端点并保留静态门禁与人工复核。
- AI 审查提示词自定义不提供变量插值、远程提示词下载、每 commit diff 审查或移除固定安全/JSON 输出契约的能力；提示词效果仍受模型能力影响，可能存在误报或漏报。
- AI 审查不保证兼容全部厂商私有扩展；仅承诺 OpenAI `/chat/completions` 与 Anthropic `/v1/messages` 的基础文本请求/响应格式，额外字段或自定义鉴权由用户在 `base_url` 兼容网关侧处理。
- `gitwarden guide` 不实时搜索或抓取 GitHub 或其他外部仓库，仅基于模型已有通用知识做相似项目对比；不自动生成 README/配置文件、不自动改文件、不做多轮对话；AI 建议可能过时或误判，用户需结合项目实际决定公开范围。
- 仓库发现默认只读：不自动给每个仓库写入 `.gitwarden.toml`，不自动修改仓库本地 `core.hooksPath`，也不处理子模块/嵌套仓库（遇到已识别仓库即停止向下扫描）。
- 用户级策略仅作用于当前机器和当前用户；不提供远程下发、组织级策略、跨设备同步或防篡改保护。`gitwarden level` 的日志仅用于本机留痕，不能阻止有命令权限的用户或 AI Agent 手工改配置或使用 `--no-verify`。

---

## 8. 工程与技术约定

- **语言与依赖**：Python 3.11+，**纯标准库、零第三方运行时依赖**（argparse、tomllib、subprocess、urllib、pathlib 等）。
- **分发**：PyPI 包名 `gitwarden`，提供 `gitwarden` 命令入口，支持 `uvx` / `pipx` 安装；npm 包名 `gitwarden` 已确认空闲（预留，不在 MVP 发布）。
- **仓库结构约定**：`src/gitwarden/` 源码、`tests/` 测试、`pyproject.toml` 构建配置；开发期使用 ruff + pytest；CI 使用 GitHub Actions。
- **测试要求**：单元测试 + 基于临时 Git 仓库的集成测试（覆盖 pre-commit / pre-push / audit / init / uninstall 关键路径）；AI 审查测试使用 mock HTTP 响应，不访问真实模型服务、不消耗额度；在 Windows（Git Bash）、macOS、Linux 上行为一致。
- **文档**：英文 `README.md` 为主 + `README.zh-CN.md` 中文版；`CHANGELOG.md`；`LICENSE`（MIT）；本需求文档 `docs/requirements.md` 作为公开设计文档提交。
- **内部资料管理**：包含本机路径与事故细节的内部立项背景文档不得提交到公开仓库，需通过 `.gitignore` 排除。
- **Dogfooding**：GitWarden 仓库自身配置 `.gitwarden.toml` 并安装守卫，CI 同时运行 `gitwarden audit`，作为真实自用示例。

---

## 9. MVP 里程碑

### M0：项目骨架

- 确定包名 `gitwarden`、MIT License、仓库结构与 `pyproject.toml`；
- CLI 框架与 5 个子命令骨架；
- `gitwarden doctor`；
- `.gitwarden.toml` schema 解析与校验；
- pytest 测试框架与基础 CI。

### M1：本地守卫 MVP

- 路径白名单扫描（精确、通配、目录前缀）；
- 隐私扫描（标识符 / 邮箱 / 本机路径）与内置密钥模式；gitleaks 可选增强；
- `gitwarden init`（初始白名单生成、配置生成、词表模板、启动器、全局/仓库级钩子安装与链式兼容）；
- pre-commit / pre-push 钩子与 `[checks] pre_push` 门禁；
- `gitwarden audit`（`--local` / `--history` / `--json`）、`status`、`uninstall`；
- 留痕式绕过通道；
- 全部验收用例通过。

### M2：可选 AI 公开边界审查（2027-01-02 新增）

- `[ai]` 配置表与严格校验（provider / base_url / model / api_key_env / mode / timeout_seconds / max_input_bytes / fail_closed），拒绝内联 `api_key`；
- 标准库 `urllib.request` 实现 OpenAI 兼容与 Anthropic 兼容客户端、Key 解析（环境变量与 `~/.config/gitwarden/ai_key`）、快照预算与响应校验；
- 静态检查通过后自动触发 AI 审查（pre-commit / pre-push / audit --local），静态阻断时跳过；blocking / advisory / fail-closed 语义；
- `status` / `doctor` 展示 AI 配置与 Key 可用性（不泄露 Key、不发网络请求）；
- 测试覆盖 OpenAI / Anthropic 请求格式、响应解析、错误处理、配置校验与集成路径；
- 文档更新（需求、ADR、双语 README、CHANGELOG）。

### M3：AI 审查模板、自定义提示词与项目要求（2027-01-02 新增）

- `[ai]` 新增 `template` / `prompt_file` / `extra_instructions` 配置与严格校验；
- 内置 `public-boundary`、`privacy`、`security`、`code-quality` 四个审查模板；
- 提示词分层：固定安全与 JSON 输出契约 → 任务说明（模板或仓库内自定义 prompt 文件）→ 项目特定要求；
- prompt 文件读取安全边界（仓库根目录、相对路径、UTF-8、32 KiB 上限、拒绝越界/符号链接逃逸），失败按 `ai.review-failed` 遵循 fail closed 语义；
- `init` / `status` / `doctor` 展示与本地校验新配置；
- 测试覆盖配置校验、模板差异、自定义提示词、错误路径与验收用例 21–23；
- 文档更新（requirements、ADR 0002、双语 README、CHANGELOG）。

### M4：策略等级、用户级默认策略与仓库发现（2027-01-02 新增）

- `[guard] level` 配置与 `strict` / `standard` / `advisory` / `off` 四等级执行语义；
- 用户级 `policy.toml`、本机 `overrides.toml` 与优先级解析；未配置用户策略时保持旧行为；用户策略/覆盖损坏 fail closed；
- `gitwarden level` 查看/设置本机覆盖，强制 `--reason` 并追加 `levels.log` 留痕；
- `gitwarden discover` 只读扫描用户目录树，跳过重型目录与符号链接，报告等级/配置/钩子覆盖状态；
- `engine` / `audit` / `status` / `doctor` 接入策略等级；`init` 写入 `[guard] level = "strict"`；
- 测试覆盖等级降级语义、优先级、离线发现、留痕、损坏配置 fail closed 与验收用例 24–27；
- 文档更新（requirements、ADR 0003、双语 README、CHANGELOG）。

### M5：新手公开边界守卫补强（2027-01-02 新增）

- `boundary.py` 统一内置内部产物路径判定；`standard` 及以上阻断未显式放行的内置内部产物路径，`advisory` 仅提示；
- `privacy.block_commit_emails`（默认 `true`）与 `privacy.commit-email` 规则：扫描历史与 pre-push 的提交作者/提交者邮箱，允许 GitHub noreply、RFC 2606 占位域名与 `emails_allowlist`，脱敏报告；
- `audit` 输出 `next_steps`（文本与 JSON），按当前文件问题、历史残留、密钥轮换、提交邮箱等生成新手可执行的修复建议；
- `init` 生成的配置包含 `block_commit_emails = true`；
- 测试覆盖 standard/advisory/显式放行、历史与 pre-push 邮箱检测、`next_steps` 与验收用例 28；
- 文档更新（requirements、ADR 0004、双语 README、CHANGELOG）。

### M6：AI 开源引导 `gitwarden guide`（2027-01-02 新增）

- 新增 `guide.py`：静态隐私/密钥预检（忽略路径白名单阻断）、固定 guide 提示词与 JSON 契约、输出解析与条数/长度限制；
- `ai.complete_prompt` 公共调用供 guide 复用 OpenAI/Anthropic 兼容客户端与 Key 管理；
- 新增 `gitwarden guide [--json]` 命令与文本/JSON 输出，退出码 `0/1/2` 语义；
- 测试覆盖成功路径、静态预检不联网、AI 禁用/缺 Key/非法响应、文本与 JSON 输出、验收用例 29；
- 文档更新（requirements §4.19、ADR 0005、双语 README、CHANGELOG）。

### M7：Agent-first 打包与公开入口（2027-01-02 新增）

- M7-1：`status --json` 与 `doctor --json` 稳定机器可读输出（验收用例 30）；
- M7-2：公开 `skills/gitwarden/SKILL.md`、`llms.txt`、`docs/for-agents.md`，中英文 README 增加 AI Agent Quickstart，并显式 allow 项目自身公开 Agent 入口（验收用例 31）；
- M7-3：PyPI 打包与 Release 发布准备（`uv build` CI 校验、可信发布 workflow、安装文档）。

### 后续阶段（非 MVP）

- **P1**：生成 GitHub Actions workflow、配置分支保护/rulesets 与 required checks、开启 secret scanning + push protection、`audit --remote` 远端验证。
- **P2**：跨环境安装脚本、`gitwarden fix` 集成 `git-filter-repo`、泄露后处置与删库重建指引、组织级策略与跨设备策略分发。

---

## 10. 需求决策记录

| 议题 | 决定 |
|---|---|
| 项目名称 | GitWarden（英文名）；曾用暂定名 Cordon，因 PyPI 占用及 AI Agent 安全赛道已有同名商业产品而更名 |
| 命令与包名 | 命令 `gitwarden`；PyPI/npm 包名 `gitwarden` |
| 产品定位 | 面向 AI Coding Agent 用户的通用开源 CLI（按正式开源作品标准） |
| 许可证 | MIT |
| MVP 范围 | 仅 P0 本地硬门禁 |
| 语言与分发 | Python 3.11+，纯标准库零依赖，uvx/pipx 分发 |
| 命令集 | `init` / `audit` / `status` / `doctor` / `uninstall`；`audit` 支持 `--local`、`--history`、`--json`；M4 新增 `discover` / `level` |
| 钩子安装 | 全局为主 + `--local` 仓库级可选；仓库带 `.gitwarden.toml` 或用户级默认策略存在时生效 |
| 旧钩子共存 | 独立目录管理，安装时记录并链式调用原 `~/.githooks` 钩子，不修改原目录 |
| 钩子运行方式 | 安装时写入全局启动器，钩子直接调用、离线可跑；`doctor` 检测失效并 `init` 刷新 |
| 配置 | `.gitwarden.toml`（TOML，仓库根目录） |
| 路径模式 | 默认白名单；`init` 扫描已跟踪文件生成候选，内置排除清单剔除内部产物，再由用户确认 |
| 隐私与密钥 | 四类全开可配置；gitleaks 默认 auto 可选增强 |
| 个人标识符词表 | `~/.config/gitwarden/identifiers.txt`，`init` 建模板；缺失即阻断（可关闭） |
| 测试门禁 | 由 `[checks] pre_push` 显式声明；不写则只做扫描 |
| 绕过通道 | `GITWARDEN_BYPASS="原因"` 显式绕过并写本地日志，`audit` 可查 |
| 平台支持 | Windows（Git Bash）/ macOS / Linux |
| 文档语言 | 英文 README 为主 + `README.zh-CN.md`；`docs/requirements.md` 公开提交；内部背景文档不提交 |
| 自我防护 | Dogfooding：GitWarden 自身使用 GitWarden 防护并在 CI 跑 `gitwarden audit` |
| M2 AI 审查定位 | 可选第二层；静态检查始终为硬门禁，静态失败时跳过 AI；默认关闭，显式启用 |
| AI 协议支持 | `provider = "openai"`（`/chat/completions`，Bearer）或 `"anthropic"`（`/v1/messages`，`x-api-key` + `anthropic-version`）；`base_url`/`model` 自定义，环境变量可覆盖 |
| AI Key 管理 | 仅环境变量（`ai.api_key_env`，默认 `GITWARDEN_AI_API_KEY`）或 `~/.config/gitwarden/ai_key`；禁止写入 `.gitwarden.toml`，禁止打印/入日志/入请求正文 |
| AI 触发点 | `pre-commit`、`pre-push`、`audit --local` 在静态层通过后自动运行；`audit --history` 不调用 AI；`status`/`doctor` 只做本地配置检查 |
| AI 模式与失败策略 | 默认 `mode = "blocking"`（`error` 阻断，`warning`/`info` 提示）；`mode = "advisory"` 全部降级非阻断；默认 `fail_closed = true`，调用失败产生 `ai.review-failed` 阻断，可设为 false 降级 |
| AI 输入与安全 | 文本快照按路径排序、跳过二进制、受 `max_input_bytes` 限制并标记截断；系统提示把快照视为不可信数据、禁止提示注入；响应仅接受校验后的 JSON findings（最多 20 条） |
| AI 依赖 | 仅标准库 `urllib.request`/`json`，零第三方运行时依赖；测试使用 mock 响应 |
| M3 AI 模板 | `[ai] template` 支持 `public-boundary`（默认）/`privacy`/`security`/`code-quality`；模板只改变任务说明，不削弱静态硬门禁 |
| M3 自定义提示词 | `[ai] prompt_file` 为仓库内相对路径 UTF-8 文件（≤32 KiB）；替代模板任务说明但保留固定安全与 JSON 输出契约；禁止绝对路径、`..`、`~` 与符号链接逃逸；读取失败 fail closed |
| M3 项目特定要求 | `[ai] extra_instructions` 为单字符串（≤4000 字符），追加在模板或自定义提示词之后 |
| M3 提示词分层 | 固定安全+输出契约 → 任务说明（模板或 prompt_file）→ 项目特定要求；`status`/`doctor` 不输出提示词内容，`doctor` 仅本地校验提示词文件 |
| M4 策略等级 | 新增 `strict`（默认，保持原门禁）/ `standard`（仅密钥与 `git.*` 阻断）/ `advisory`（只提示）/ `off`（跳过 GitWarden，仍链式执行原钩子）；钩子非严格等级仅扫描变更新增行 |
| M4 用户级默认 | `~/.config/gitwarden/policy.toml` 配置默认等级（仅 `standard`/`advisory`/`off`，不接受 `strict`）；文件不存在时无 `.gitwarden.toml` 仓库仍直接放行；优先级：本机覆盖 > 仓库 `.gitwarden.toml` > 用户默认 |
| M4 本机覆盖与留痕 | `gitwarden level <level> --reason TEXT` 写 `overrides.toml` 并向 `levels.log` 追加 JSON 记录；不修改仓库文件；要求非空理由（≤500 字符、无控制字符）；`strict` 覆盖要求已有 `.gitwarden.toml` |
| M4 仓库发现 | `gitwarden discover [PATH] [--max-depth N] [--json]` 只读扫描，跳过重型目录与符号链接；报告等级/来源/配置/钩子状态，检测本地 `core.hooksPath` 覆盖但不自动修改 |
| M4 失败与边界 | 用户策略/覆盖损坏 fail closed；本地钩子非防篡改机制，`--no-verify` 仍可绕过但降级操作有本地日志 |
| M5 内置路径守卫 | `standard` 及以上阻断未显式放行的内置内部产物路径（`AGENTS.md`、`CLAUDE.md`、`openspec/`、`.cursor/`、`.idea/`、`*.iml`）；完整 `[paths] allow` 仍由 `strict` 执行；`advisory` 只提示 |
| M5 提交邮箱检查 | 新增 `privacy.block_commit_emails = true`；扫描历史与 pre-push 作者/提交者邮箱，允许 GitHub noreply、RFC 2606 占位域名与 `emails_allowlist`；规则 `privacy.commit-email` 在 `standard` 保持阻断，输出脱敏 |
| M5 修复指引 | `audit` 文本与 JSON 增加 `next_steps`；只给出手动修复建议，不自动改历史、不删仓库 |
| M6 guide 定位 | 新增 `gitwarden guide [--json]`：静态隐私/密钥预检通过后调用 `[ai]` 配置的模型，输出项目理解、相似开源项目对比、典型公开结构、逐路径 `public`/`review`/`keep-local` 建议与 README 建议；路径白名单不阻断 guide |
| M6 guide 参考来源 | 仅使用模型已有通用知识对比相似开源项目，不实时抓取 GitHub；与审查模板/`prompt_file` 独立，使用固定 guide 提示词与 JSON 契约；返回建议不自动执行 |
| M7 Agent-first 入口 | 公开 `skills/gitwarden/SKILL.md`、`llms.txt`、`docs/for-agents.md`；本地 `AGENTS.md`/`CLAUDE.md` 继续不提交，公开入口由 `.gitwarden.toml` 显式 allow；`status`/`doctor` 增加 `--json`；PyPI 发布另列 M7-3 |
