# GitWarden 开发流程与协作规范

> 适用对象：个人开发者（Owner）+ AI Coding Agent 工具（Codex、Claude Code、豆包等）
> 版本：v1.2（2027-01-02）
> 关联文档：`docs/requirements.md`（需求基线）、`AGENTS.md`（Agent 本地指令，不提交）

---

## 1. 目的与原则

本规范面向**单人 + 多 Agent** 的开发模式，用行业成熟的软件工程实践替代「多人团队的人肉流程」，在保持开发效率的同时保证质量与公开边界安全。

核心原则：

1. **单一事实源**：需求看 `docs/requirements.md`，流程看本文档，架构决策看 ADR，变更看 `CHANGELOG.md`；聊天记录和 Agent 记忆不作为依据。
2. **自动化门禁优先**：能用 Git 钩子、CI、分支保护检查的，不靠自觉；检查失败默认阻断（fail closed）。
3. **小步快跑、可回滚**：小 Issue、短分支、小提交、Squash 合并，`main` 始终可发布。
4. **公开边界最优先**：仓库永远按公开状态对待，任何秘密、个人标识符、本机路径、内部文档都不得进入 Git 历史。
5. **先定范围再写代码**：`docs/requirements.md` 范围之外的需求一律先评审入文档，不静默扩张。

---

## 2. 角色与职责

| 角色 | 承担者 | 职责 |
|---|---|---|
| 产品负责人（Owner） | 你 | 决定做什么 / 不做什么，确认需求与范围变更，最终验收，合并与发布 |
| 主控 Agent | 主对话 Agent | 需求理解、任务拆解、编码、测试、文档、自审、开 PR、汇报 |
| 执行 / 评审 Agent | 其他 AI 工具 | 并行调研与实现、作为「第二双眼睛」审查 diff 与边界条件 |
| 自动化守门员 | Git hooks + CI + GitHub 保护 | 运行 ruff / pytest / GitWarden 自身守卫，执行分支保护，失败即阻断 |

分工原则：**人对需求和范围负责，Agent 对实现质量负责，自动化对底线负责。**

---

## 3. 文档体系（单一事实源）

| 文档 | 位置 | 内容 | 是否公开提交 |
|---|---|---|---|
| 需求基线 | `docs/requirements.md` | 范围、功能需求、验收用例、决策记录 | 是 |
| 开发流程 | `docs/development-process.md` | 本文档：流程、规范、WBS、DoR/DoD | 是 |
| 架构决策记录 | `docs/adr/ADR-XXXX-*.md` | 重要技术决策的背景、选项与结论 | 是 |
| 变更日志 | `CHANGELOG.md` | Keep a Changelog 格式的版本变更 | 是 |
| 使用文档 | `README.md` / `README.zh-CN.md` | 安装、使用、示例 | 是 |
| Agent 指令 | `AGENTS.md` | 给所有 AI Coding Agent 的开发约束（本地） | **否**（`.gitignore` 排除） |
| 内部背景资料 | 本地保留 | 含本机路径与事故细节的立项背景 | **否**（`.gitignore` 排除） |

更新规则：需求变化先改 `docs/requirements.md`；重要实现决策补 ADR；每个用户可见变更写进 `CHANGELOG.md`。

---

## 4. 开发全流程

```text
需求/Issue → 建分支 → 写失败测试(红) → 最小实现(绿) → 重构 → 本地门禁
→ 自审 + 第二评审 → PR + CI → Squash 合并 main → CHANGELOG / Tag 发布
```

### 4.1 需求与任务拆分

- `docs/requirements.md` 是需求基线。新增或变更需求必须：提 Issue → Owner 确认 → 更新需求文档与决策记录（重大技术决策补 ADR）→ 再实施。
- **每个任务一个 Issue**，必须写清：背景、目标、验收标准（可勾选清单）、范围内 / 范围外、测试要点；并标注对应的需求验收用例编号（如「验收用例 #5」）。
- 任务粒度：一个 PR 的 diff 建议控制在 **400 行以内**，能在 30–60 分钟内审完；超出则拆分。
- Issue 标签约定：
  - 类型：`type:feat` / `type:fix` / `type:docs` / `type:test` / `type:refactor` / `type:chore` / `type:ci`
  - 模块：`area:cli` / `area:policy` / `area:scanner` / `area:hooks` / `area:git` / `area:audit` / `area:docs`
  - 优先级：`priority:p0` / `priority:p1` / `priority:p2`
  - 里程碑：按 GitHub 仓库当前配置的 Milestone 填写，不固定写死编号

### 4.2 分支策略（Trunk-Based）

- `main` 永远保持可发布、受保护；所有开发通过**短生命周期分支 + PR** 合入。
- 分支命名：`<type>/<issue编号>-<简短英文描述>`，例如：
  - `feat/12-glob-matcher`
  - `fix/18-path-normalize-windows`
  - `docs/3-readme-quickstart`
- 一个分支只做一件事；生命周期建议不超过 2–3 天；合并后立即删除。
- 禁止直接推送 `main`；仓库初始化提交与紧急修复（hotfix）除外，且必须事后说明。

### 4.3 开发循环（小步 TDD）

1. **红**：先按验收标准写会失败的测试（或先写最小复现）；
2. **绿**：写刚好通过的最小实现；
3. **重构**：在测试保护下整理结构；
4. 小步提交（Conventional Commits，见第 5 节）；
5. 完成后推送分支并开 PR；未完成也可先开 Draft PR 暴露进度。

### 4.4 本地质量门禁

本地固定执行（不得跳过）：

```bash
uv sync                                # 安装开发依赖（ruff、pytest）
uv run ruff check .                    # 静态检查
uv run ruff format --check .           # 格式检查
uv run pytest -q                       # 全部测试
```

- 仓库自身已安装 GitWarden 钩子（dogfooding），提交与推送自动受检。
- **禁止**使用 `--no-verify` 跳过检查；禁止为通过检查而删除测试、放宽规则或关闭 lint。修问题，不绕门禁。

### 4.5 自审与评审（「双人规则」的个人版）

提交 PR 前，作者必须完成自审清单：

- [ ] 变更严格对应 Issue，没有夹带无关修改；
- [ ] 新增/修改行为有对应测试，验收用例可复现；
- [ ] 边界条件与错误路径已考虑，失败时符合 fail closed；
- [ ] 无密钥、个人标识符、本机绝对路径、内部资料进入 diff；
- [ ] 跨平台路径与编码处理正确（Windows Git Bash / macOS / Linux）；
- [ ] 文档同步（需求、README、CHANGELOG、ADR 按需）；
- [ ] 命名的清晰度与公开函数 Google 风格 docstring。

重要变更（`policy` / `scanner` / `hooks` / `git` / `audit` 核心逻辑）额外要求「第二评审」：让另一个 Agent 以挑错视角审查 diff（边界、绕过、fail closed、误报/漏报），人类在合并前抽查关键部分。

### 4.6 PR 与 CI

- PR 标题使用 Conventional Commits 格式（英文），Squash 合并后即 `main` 的提交信息。
- PR 必填内容：
  - 关联 Issue（`Closes #N`）
  - 变更内容（What / Why）
  - 测试与验证（贴命令结果、对应验收用例）
  - 风险与回滚
  - 自审清单勾选
- CI 必需检查（required checks，以 `.github/workflows/ci.yml` 为准）：
  - `lint`：ruff check + format check + GitWarden 自检审计（`gitwarden init --local --yes && gitwarden audit --local --history`）
  - `test`：pytest（Windows / macOS / Linux × Python 3.11–3.13 矩阵，`test-matrix` 全部通过后由 `test` 汇总）
- 合并策略：**Squash and merge**，合并后删除分支。
- `main` 分支保护：要求 PR、要求上述状态检查通过、禁止 force push 与删除分支、`enforce_admins = true`；**不设置强制人工批准**（单人项目无法自我 approve，用自审 + 第二评审替代）。

### 4.7 版本与发布

- 版本号遵循 **SemVer**：`MAJOR.MINOR.PATCH`；1.0 之前允许在 MINOR 版本做破坏性变更，PATCH 只做修复。
- 发布节奏：完成一个里程碑或一批用户可见变更后发布，打 tag `v0.x.y`。
- 发布步骤：
  1. 确认 `main` CI 全绿、验收用例通过；
  2. 更新 `CHANGELOG.md`（Added / Changed / Fixed / Removed / Security）；
  3. 打 tag `v0.x.y` 并推送；
  4. 创建 GitHub Release，说明基于 CHANGELOG；
  5. 发布后检查安装方式（`uvx --from gitwarden gitwarden --version`）。

### 4.8 缺陷修复流程

1. 建 `type:fix` Issue，写清复现步骤与环境；
2. 先提交一个能复现失败的回归测试；
3. `fix/<issue>-<slug>` 分支修复，PR 关联 Issue；
4. 合并后按需发布 PATCH 版本。

---

## 5. 提交规范（Conventional Commits）

格式：`<type>(<scope>): <subject>`

- 标题用**英文**、祈使语气、小写开头、不超过 72 字符、句尾不加句号；
- 正文说明「为什么改」（What & Why），可留空；
- 页脚引用 Issue：`Closes #12`；破坏性变更用 `feat!:` 并在页脚写 `BREAKING CHANGE:`。

| type | 用途 |
|---|---|
| `feat` | 新功能 |
| `fix` | 缺陷修复 |
| `docs` | 文档 |
| `test` | 测试 |
| `refactor` | 重构（不改行为） |
| `perf` | 性能 |
| `chore` | 杂项（依赖、脚手架） |
| `ci` | CI / 工作流 |
| `build` | 构建配置 |
| `revert` | 回滚 |

常用 scope：`cli`、`policy`、`scanner`、`hooks`、`git`、`audit`、`config`、`ci`、`docs`、`tests`、`release`。

示例：

```text
feat(policy): support ** recursive glob in allow list
fix(hooks): preserve exit code when chaining legacy hooks
docs(readme): add quickstart for uvx installation
```

规则：本地可有 WIP 提交，但合入 `main` 前必须 Squash；禁止提交缓存、构建产物、临时文件与任何敏感内容。

---

## 6. 代码规范（Python 3.11+ · 纯标准库）

### 6.1 依赖与结构

- **运行时零第三方依赖**，只用 Python 标准库；`ruff`、`pytest` 仅作为开发依赖（PEP 735 `[dependency-groups] dev`）。
- 不新增运行时第三方依赖；确有必要的，先提 Issue 由 Owner 决策。
- 目录结构：

```text
src/gitwarden/        # 包源码（cli、config、policy、scanner、hooks、git、audit 等模块）
tests/                # 单元测试 + 集成测试
docs/                 # requirements.md、development-process.md、adr/
pyproject.toml        # 构建与工具配置
CHANGELOG.md
README.md / README.zh-CN.md
LICENSE
```

### 6.2 风格与质量

- 以 `pyproject.toml` 中的 ruff 配置为准（目标 Python 3.11，行宽 100，启用 `E/F/W/I/B/UP` 等规则组）；
- 所有公开函数、类、模块提供**类型注解**与 **Google 风格 docstring**；
- 数据模型优先用 `dataclass`；避免全局可变状态；
- 错误处理：不吞异常、不用裸 `except`；错误信息可操作（说明原因 + 修复建议）；CLI 退出码严格遵循 `0 / 1 / 2` 约定；
- 安全默认：**fail closed**；输出命中值时**脱敏**（只展示前后缀），绝不打印完整密钥/标识符；
- 跨平台：一律 `pathlib` + POSIX 路径规范化；`subprocess` 用参数列表、避免 `shell=True`；文本读写显式 `encoding="utf-8"`；
- CLI 输出与错误信息使用英文（开源工具惯例），源码注释与内部文档可用中文。

### 6.3 测试规范

- 框架：`pytest`；测试目录镜像源码模块；
- 单元测试覆盖纯逻辑（配置解析、glob 匹配、隐私/密钥规则、钩子脚本生成等）；
- 集成测试基于 `tmp_path` 创建临时 Git 仓库，真实执行 `git init/add/commit/push` 验证钩子与审计行为（需本机有 `git`，Windows 下使用 Git Bash 环境）；
- 验收用例全部落地为自动化测试，命名体现编号，例如 `test_acceptance_01_block_non_whitelisted_path`；
- 测试必须确定性、离线、可重复；不依赖网络与真实用户目录（`HOME` 等路径注入临时目录）；
- 不为覆盖率而写无意义断言；核心模块（`policy`、`scanner`、`hooks`、`audit`）应保持充分覆盖。

### 6.4 代码审核重点

- 逻辑正确性与边界条件（空仓库、无提交仓库、detached HEAD、分支删除、unicode 路径、超长行、二进制文件等）；
- 绕过风险：`--no-verify`、配置缺失、工具缺失是否 fail closed；
- 误报/漏报：占位用户名、文档示例路径、公开联系邮箱等；
- 性能：钩子阶段只扫描必要范围，避免全历史开销进入 commit 阶段。

---

## 7. AI Agent 协作机制

- **入口文件**：`AGENTS.md`（本地，不提交）是所有 Agent 的统一指令入口；每个 Agent 开工前先阅读 `AGENTS.md`，再按其阅读路由读取相关的 `docs/requirements.md`、本流程文档或 ADR 章节，不要求每次全文通读。
- **同一门禁**：Agent 与人类遵守完全相同的分支、提交、测试与审核规则；Agent 无权跳过钩子或 CI。
- **写操作互斥**：同一分支同一时间只允许一个写入方；并行任务使用独立分支 / worktree，由主控 Agent 统一收口。
- **范围自律**：只改 Issue 涉及的文件；发现相邻问题另开 Issue 记录，不夹带私修。
- **任务收尾报告**必须包含：改动摘要、涉及文件、执行的检查与结果、遗留风险、后续建议。
- **上下文交接**：以 Issue、PR 描述、ADR、CHANGELOG 为准，不依赖聊天记录或某个 Agent 的私有记忆。
- **提交 / 推送前的三道审核**（由 AI 主动执行并在回复中汇报）：
  1. **公开性与隐私审查**：检查 diff、暂存区、待推送历史与最终文件树，确认无真实姓名/个人标识符、邮箱/手机号、内网 IP、本机绝对路径、密钥凭据、内部链接；
  2. **项目边界与文档审查**：只允许源代码、测试、样例、构建配置、LICENSE、README、CHANGELOG 与已确认公开的设计文档；内部背景资料、`AGENTS.md` 等 Agent 指令、实验脚本未经确认一律不得提交；
  3. **代码审核**：逻辑与边界、测试覆盖与回归、`ruff` 与 `pytest` 结果。
  若密钥、私人邮箱、内部文档等已经进入远端或历史：视为已泄露，立即停止继续推送并通知 Owner；**先轮换/吊销可能暴露的凭据，再处理历史**。历史重写、重建仓库、强制推送等破坏性操作必须先获得 Owner 明确同意，且永远不要 force push `main`。
- **禁止事项清单**：
  - 禁止 `git commit --no-verify` / `git push --no-verify`（除 `GITWARDEN_BYPASS="原因"` 留痕绕过外）；
  - 禁止直接推送 `main`；
  - 禁止提交任何内部文档、个人标识符、本机路径、密钥；
  - 禁止擅自修改需求范围与验收标准；
  - 禁止新增运行时第三方依赖；
  - 禁止删除/弱化测试或规则来「让检查变绿」。

---

## 8. 开发范围（做什么 / 不做什么）

### 8.1 历史工作分解（M0–M6）

> 以下为 M0–M6 的初始工作分解与依赖关系，用于追溯各模块的来源；M0–M6 均已完成，当前进展与能力以 `docs/requirements.md` §9 和 `CHANGELOG.md` 为准。

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M0-1 | 仓库骨架 | `pyproject.toml`（包名 `gitwarden`、`requires-python >= 3.11`、console script）、`src/gitwarden/`、`tests/`、MIT `LICENSE`、README 骨架、`CHANGELOG.md` | — |
| M0-2 | CLI 骨架 | 5 个子命令入口、`--help`/`--version`、退出码约定 | M0-1 |
| M0-3 | 配置加载与校验 | `.gitwarden.toml` schema 解析、默认值、非法配置 fail closed | M0-1 |
| M0-4 | `doctor` 基础检查 | Python/git/配置/词表/启动器/Shell 环境检查 | M0-2, M0-3 |
| M0-5 | 测试与 CI 骨架 | pytest 框架、GitHub Actions（lint + 三平台测试） | M0-1 |
| M1-1 | 路径策略模块 | allow 精确/前缀/glob 匹配、路径规范化、删除放行 | M0-3 |
| M1-2 | 隐私扫描模块 | 个人标识符词表、邮箱、本机路径、占位用户名放行 | M0-3 |
| M1-3 | 密钥扫描模块 | 内置密钥模式 + gitleaks 可选适配（auto/required/off） | M0-3 |
| M1-4 | Git 数据访问层 | 暂存区/最终树/待推送范围/全量历史读取 | M0-1 |
| M1-5 | 钩子安装器 | 全局 hooksPath + `--local`、旧钩子链式兼容、启动器生成 | M1-4 |
| M1-6 | `init` 流程 | 初始白名单生成（内置排除清单 + 用户确认）、配置与词表模板 | M1-1, M1-5 |
| M1-7 | 钩子执行器 | pre-commit 检查；pre-push 扫描 + `[checks] pre_push` 门禁 | M1-1~M1-4 |
| M1-8 | `audit` 与绕过通道 | `--local` / `--history` / `--json`、`GITWARDEN_BYPASS` 留痕日志 | M1-1~M1-4 |
| M1-9 | `status` / `doctor` / `uninstall` 完整化 | 与需求文档 4.4–4.6 一致 | M1-5, M1-8 |
| M1-10 | Dogfooding 与发布 | 自身 `.gitwarden.toml`、CI 跑 `gitwarden audit`、双语文档、验收用例全过、发布 `v0.1.0` | 全部 |

**M2 可选 AI 审查（2027-01-02 新增，v0.2.0）**：

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M2-1 | `[ai]` 配置与校验 | schema、默认关闭、provider/mode/超时/预算校验、拒绝内联 `api_key`、`init` 生成示例段 | M0-3 |
| M2-2 | AI Provider 客户端 | 标准库 `urllib.request`；OpenAI/Anthropic 兼容协议、Key 解析（env + `~/.config/gitwarden/ai_key`）、快照预算、JSON 响应校验 | M2-1 |
| M2-3 | 双重审查接线 | pre-commit / pre-push / audit --local 静态通过后调用 AI；blocking/advisory/fail_closed 语义；静态失败跳过 AI | M2-2, M1-7, M1-8 |
| M2-4 | 状态与诊断 | `status` / `doctor` 展示 AI 就绪状态（不泄露 Key、不发网络请求） | M2-1 |
| M2-5 | 测试、文档与发布 | mock HTTP 测试覆盖、需求 §4.13、ADR 0001、双语 README、CHANGELOG、验收用例 16–20 通过、发布 `v0.2.0` | M2-3, M2-4 |

**M3 AI 审查模板、自定义提示词与项目要求（2027-01-02 新增）**：

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M3-1 | 模板与提示词配置 | `[ai]` 增加 `template` / `prompt_file` / `extra_instructions` 及严格校验；`init` 生成默认字段 | M2-1 |
| M3-2 | 提示词分层与模板 | 四个内置模板；prompt 文件安全加载（仓库内相对路径、UTF-8、32 KiB、拒绝逃逸/空文件），失败按 `ai.review-failed` fail closed；项目要求追加 | M3-1, M2-2 |
| M3-3 | 状态与诊断 | `status` / `doctor` 展示模板、提示词文件与项目要求是否配置（不输出提示词内容或 Key）；`doctor` 本地校验 prompt 文件 | M3-1 |
| M3-4 | 测试与文档 | 单测/验收用例 21–23、mock HTTP 覆盖模板/自定义提示词/错误路径；requirements §4.14、ADR 0002、双语 README、CHANGELOG | M3-2, M3-3 |

**M4 策略等级、用户级默认策略与仓库发现（2027-01-02 新增）**：

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M4-1 | 等级配置与策略解析 | `[guard] level` 校验、`policy.py` 读取 `policy.toml` / `overrides.toml`、优先级解析、`apply_level` 降级语义、损坏配置 fail closed | M0-3 |
| M4-2 | 钩子与审计接入 | pre-commit / pre-push 按等级走完整扫描或变更新增行；非严格跳过路径白名单、gitleaks、pre-push 命令；`audit`/`status`/`doctor` 展示并按等级处理；`off` 覆盖可绕过损坏仓库配置 | M4-1, M1-7, M1-8 |
| M4-3 | `gitwarden level` 与留痕 | 查看当前等级/来源/最近变更；设置本机覆盖（强制 `--reason`、原子写 `overrides.toml`、追加 `levels.log` JSONL）；`strict` 校验仓库配置 | M4-1 |
| M4-4 | `gitwarden discover` 仓库发现 | 只读扫描目录树、默认主目录、深度限制、跳过重型目录/符号链接、检测本地 `core.hooksPath` 覆盖；人类可读与 `--json` 输出 | M4-1 |
| M4-5 | 测试与文档 | 单测与验收用例 24–27 覆盖等级语义、优先级、发现、留痕与 fail closed；requirements §4.15–4.18、ADR 0003、双语 README、CHANGELOG | M4-2~M4-4 |

**M5 新手公开边界守卫补强（2027-01-02 新增）**：

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M5-1 | 内置内部产物路径守卫 | `boundary.py` 统一内置排除清单；`standard` 及以上阻断 `path.internal-artifact`，显式 allow 可放行，`advisory` 仅提示；钩子与审计接入 | M4-1, M1-7, M1-8 |
| M5-2 | 提交邮箱检查 | `privacy.block_commit_emails` 配置、`privacy.commit-email` 规则；`audit --history` 与 pre-push 扫描作者/提交者邮箱，允许 noreply/占位域名/allowlist 并脱敏；`init` 生成配置 | M0-3, M1-2 |
| M5-3 | 新手修复指引 | `audit` 文本与 JSON 增加 `next_steps`，覆盖当前文件、历史残留、密钥轮换、提交邮箱等修复建议 | M1-8 |
| M5-4 | 测试与文档 | 单测与验收用例 28 覆盖等级阻断、邮箱检测、修复指引；requirements §4.3/§4.8/§4.15、ADR 0004、双语 README、CHANGELOG | M5-1~M5-3 |

**M6 AI 开源引导 `gitwarden guide`（2027-01-02 新增）**：

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M6-1 | AI 调用复用 | `ai.complete_prompt` 公共函数供 guide 复用 OpenAI/Anthropic 客户端，不改变既有审查行为 | M2-2 |
| M6-2 | guide 模块 | `guide.py`：固定 guide 提示词与 JSON 契约、解析与长度/条数限制、静态隐私/密钥预检（忽略路径白名单阻断）、文本/JSON 输出 | M6-1, M1-2, M1-3 |
| M6-3 | CLI 入口 | 新增 `gitwarden guide [--json]` 与退出码语义；AI 未启用/缺 Key/非法响应给出可操作错误 | M6-2 |
| M6-4 | 测试与文档 | 单测与验收用例 29；requirements §4.19、ADR 0005、双语 README、CHANGELOG | M6-2, M6-3 |

**M7 Agent-first 打包与公开入口（2027-01-02 新增）**：

| 编号 | 工作项 | 交付物 / 完成标准 | 依赖 |
|---|---|---|---|
| M7-1 | 机器可读状态输出 | `status --json` 与 `doctor --json` 稳定结构、测试与文档；验收用例 30 | M1-9, M2-4 |
| M7-2 | 公开 Agent 入口 | `skills/gitwarden/SKILL.md`、`llms.txt`、`docs/for-agents.md`；中英文 README AI Agent Quickstart；`.gitwarden.toml` 显式 allow；ADR 0006；验收用例 31 | M7-1 |
| M7-3 | PyPI 打包与发布准备 | `uv build` CI 校验、PyPI Trusted Publishing release workflow、安装与发布说明 | M7-2 |

**建议开发顺序**：`M0-1 → M0-2 / M0-3 → M0-4 / M0-5 → M1-1 与 M1-2 / M1-3 可并行 → M1-4 → M1-5 → M1-6 → M1-7 → M1-8 → M1-9 → M1-10 → M2-1 → M2-2 → M2-3 → M2-4 → M2-5 → M3-1 → M3-2 → M3-3 → M3-4 → M4-1 → M4-2 / M4-3 / M4-4 → M4-5 → M5-1 / M5-2 / M5-3 → M5-4 → M6-1 → M6-2 → M6-3 → M6-4 → M7-1 → M7-2 → M7-3`。

**历史里程碑出口标准（验收基线）**：

- **M0 出口**：可编辑安装；`gitwarden --help` 正常；配置校验有测试；`doctor` 可用；CI 在 Windows / macOS / Linux 全绿。
- **M1 出口**：`docs/requirements.md` 第 6 节 15 条验收用例全部通过（尽量自动化）；三平台钩子行为一致；dogfooding 生效；`v0.1.0` 发布。
- **M2 出口**：`docs/requirements.md` 第 6 节验收用例 16–20 通过（mock HTTP，不访问真实模型）；`status` / `doctor` 正确展示 AI 状态且不泄露 Key；双语文档与 ADR 更新；`v0.2.0` 发布。
- **M3 出口**：`docs/requirements.md` 第 6 节验收用例 21–23 通过（mock HTTP，不访问真实模型）；模板/自定义提示词/错误路径测试覆盖；`status` / `doctor` 展示新配置且不泄露提示词内容或 Key；双语文档与 ADR 0002 更新。
- **M4 出口**：`docs/requirements.md` 第 6 节验收用例 24–27 通过；四等级语义、优先级、`discover`、`level` 留痕与损坏配置 fail closed 均有单测/验收覆盖；既有 strict 行为与旧测试全部保持通过；双语文档与 ADR 0003 更新。
- **M5 出口**：`docs/requirements.md` 第 6 节验收用例 28 通过；`standard` 阻断内置内部产物路径、显式 allow 放行、`advisory` 仅提示；提交邮箱检查在历史审计与 pre-push 生效且脱敏；`next_steps` 在文本与 JSON 中正确输出；双语文档与 ADR 0004 更新。
- **M6 出口**：`docs/requirements.md` 第 6 节验收用例 29 通过；`gitwarden guide --json` 成功解析 mock 响应并输出建议；静态预检阻断时不发起模型请求；AI 禁用/缺 Key/非法响应错误可操作；双语文档与 ADR 0005 更新。
- **M7 出口**：`status --json` / `doctor --json` 与公开 Agent 入口可用（验收用例 30–31 通过）；PyPI 构建与发布 workflow 就绪；双语 README、ADR 0006 与 CHANGELOG 更新。

### 8.2 明确不做（Out of Scope）

**留待后续阶段（已规划，不在当前范围实现）**

- P1：GitHub Actions workflow 生成、Branch Protection / Rulesets 与 required checks 配置、secret scanning 与 push protection 开启、`audit --remote` 远端验证；
- P2：跨环境安装脚本、`gitwarden fix` 与 `git-filter-repo` 历史清理集成、组织级策略与跨设备策略分发、GitHub App。

**永久非目标（不做）**

- 不做密钥轮换 / 吊销（只提示已泄露密钥需立即轮换）；
- 不替代 SAST / 依赖漏洞扫描；
- 不承诺防住拥有管理员权限且恶意绕过规则的人；
- 不做 IDE 扩展、GUI 配置界面、SaaS 服务；
- 当前不发布 npm 包（仅预留空闲包名）；
- 不提供中文 CLI 输出（文档双语的 README 即可）；
- 不限制 AI Agent 正常编码，只限制公开边界与提交 / 推送门禁；
- M2 的 AI 审查不做自动修复、多模型投票、Agent 工具调用、历史逐 commit 审查，也不新增第三方运行时依赖；
- M3 的提示词自定义不提供变量插值、远程提示词下载、每 commit diff 审查，且不能移除固定安全/JSON 输出契约；
- M4 的仓库发现不自动给仓库写配置、不覆盖仓库本地 `core.hooksPath`、不处理嵌套子模块；用户级策略不提供远程同步、组织级策略或防篡改能力；
- M5 的修复指引不自动改写历史或删库；提交邮箱检查只读本地 Git 元数据，不访问 GitHub 账户验证邮箱绑定关系（仅按 noreply / 占位域名 / allowlist 判断）；
- M6 的 guide 不实时抓取 GitHub 外部仓库、不自动生成文件、不进入阻断 findings，也不替代用户对公开范围的最终判断。

### 8.3 范围变更控制

- 任何超出 `docs/requirements.md` 与本节范围的改动，必须先提 Issue 说明价值、成本与替代方案，由 Owner 确认并更新需求文档决策记录（重大技术方案补 ADR）后才能实施。
- 「顺手小改」不属于任何 Issue 时，先记 Issue，不直接夹带进当前 PR。

---

## 9. Definition of Ready / Definition of Done

**DoR（任务可开工）**

- [ ] 问题与目标清晰，验收标准可验证
- [ ] 已对应需求文档条目或验收用例编号（或已补 ADR）
- [ ] 范围内 / 范围外明确，依赖与风险已识别
- [ ] 测试要点已列出

**DoD（任务算完成）**

- [ ] 实现与测试齐备，对应验收用例验证通过
- [ ] `uv run ruff check .`、`uv run ruff format --check .`、`uv run pytest -q` 全过
- [ ] CI 必需检查全绿
- [ ] 相关文档已更新（需求 / README / CHANGELOG / ADR）
- [ ] 三道审核通过（公开隐私、边界文档、代码），diff 干净无敏感内容
- [ ] PR 已自审 + 核心模块有第二评审，已 Squash 合并并删除分支

---

## 10. 模板附录

### 10.1 Issue 模板

```markdown
## 背景 / 问题

## 目标与验收标准
- [ ] ...

## 范围
- 包含：
- 不包含：

## 对应需求 / 验收用例
- requirements.md §x.x / 验收用例 #n

## 测试要点

## 风险与备注
```

### 10.2 PR 模板

```markdown
## 关联 Issue
Closes #

## 变更内容（What & Why）

## 测试与验证
- [ ] `uv run ruff check .`
- [ ] `uv run ruff format --check .`
- [ ] `uv run pytest -q`
- [ ] 对应验收用例：#n

## 风险与回滚

## 自审清单
- [ ] 改动限定在 Issue 范围内
- [ ] 已通过三道审核（公开隐私 / 边界文档 / 代码）
- [ ] 文档与 CHANGELOG 已按需更新
```

### 10.3 ADR 模板

```markdown
# ADR-XXXX: <决策标题>

- 日期：YYYY-MM-DD
- 状态：提议 / 已接受 / 已废弃

## 背景与问题

## 可选方案
1. ...
2. ...

## 决策
选择：...；原因：...

## 后果与影响
- 正面：
- 负面 / 风险：
```

### 10.4 CHANGELOG 模板（Keep a Changelog）

```markdown
## [Unreleased]

### Added
### Changed
### Fixed
### Removed
### Security
```
