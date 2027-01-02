# GitWarden

[![CI](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml)

[English](README.md) | **简体中文**

**面向开源仓库与 AI Coding Agent 的公开边界守卫工具。**

GitWarden 把仓库卫生规则变成可执行、可验证的硬门禁：路径白名单、个人标识符与密钥扫描、推送前测试门禁，以及同时覆盖当前文件树与完整 Git 历史的审计命令。

> **状态：** v0.2.0 —— 本地守卫 MVP + 可选 AI 公开边界审查；AI 审查模板、自定义提示词与项目要求已合入 main（待下个版本发布）。零第三方运行时依赖（仅 Python 3.11+ 标准库）。暂未发布到 PyPI，请从源码运行。

## 为什么需要 GitWarden

- 内部设计文档、Agent 指令文件、IDE 文件、真实姓名和密钥可能经由任意 AI Coding Agent 或工具混入公开仓库。
- 删除文件清不掉 Git 历史，本地钩子也可以被 `--no-verify` 跳过。
- GitWarden 把公开边界做成硬门禁：策略写在版本化的 `.gitwarden.toml` 里，由 Git 钩子强制执行，并可用 `gitwarden audit` 验证。

## 功能

- **`gitwarden init`** —— 扫描已跟踪文件并剔除内置内部产物（`openspec/`、`AGENTS.md`、`CLAUDE.md`、`.cursor/`、`.idea/`、`*.iml`）后生成 `.gitwarden.toml`，创建词表模板、写入启动器，并安装全局（默认）或仓库级（`--local`）钩子；原钩子会被链式调用，pre-push 的 stdin 也会完整传递。
- **`gitwarden audit`** —— 本地审计（`--local`）检查跟踪路径、文件内容、钩子安装状态与绕过记录；历史审计（`--history`）扫描所有 commit 的变更路径、提交作者/提交者邮箱与新增行；`--json` 输出稳定的机器可读结构（含 `next_steps` 修复建议），文本输出末尾包含 `Next steps:` 提示。启用 `[ai]` 后，`--local` 在静态检查通过后追加 AI 审查。
- **`gitwarden guide`** —— 使用 `[ai]` 配置的模型理解项目，并基于模型已知的同类开源项目对比典型公开结构，给出哪些文件应公开、需复核或留在本地的建议；调用模型前必须先通过静态隐私/密钥预检，路径白名单发现不阻断 guide；支持 `--json`。
- **`gitwarden status`** —— 展示配置合法性、当前生效的策略等级与来源、最近等级变更、钩子安装方式、启动器状态、词表文件、gitleaks 可用性、AI 审查就绪状态（不显示 Key 值）与最近绕过记录；支持 `--json`。
- **`gitwarden doctor`** —— 检查 Python、Git、POSIX shell（Windows 为 Git Bash）、配置、策略解析、词表文件、AI 审查本地就绪状态、启动器解释器、已安装钩子文件与可选 gitleaks；不发起网络请求；支持 `--json`。
- **`gitwarden discover`** —— 只读扫描目录树（默认用户主目录）中的 Git 仓库，报告生效等级/来源、配置合法性、钩子覆盖情况与仓库本地 `core.hooksPath` 覆盖；支持 `--max-depth` 和 `--json`。
- **`gitwarden level`** —— 查看当前生效等级与来源，或设置本机仓库覆盖（`strict` / `standard` / `advisory` / `off`），必须通过 `--reason` 说明原因并写入 `~/.config/gitwarden/levels.log`。
- **`gitwarden uninstall`** —— 移除 GitWarden 钩子与启动器，恢复安装前的 `core.hooksPath`，保留配置与词表文件。
- **扫描能力** —— 路径白名单、个人标识符词表、邮箱、提交作者/提交者邮箱、本机用户路径、内置密钥模式（私钥块、GitHub Token、`sk-` API Key、AWS Access Key）以及可选 gitleaks 集成（`auto` / `required` / `off`）；报告中的敏感命中值会脱敏。
- **可选 AI 审查** —— 支持配置兼容 OpenAI 或 Anthropic 协议的端点、自定义 `base_url`、模型名与 API Key 来源；启用后在 `pre-commit`、`pre-push`、`audit --local` 中于静态检查通过后自动执行第二层审查；默认 blocking-on-error 与 fail closed，可切换 advisory 模式；支持内置审查模板、仓库内自定义提示词文件与项目特定审查要求。
- **显式绕过** —— `GITWARDEN_BYPASS="原因" git commit`（或 push）会跳过 GitWarden 检查并向 `.git/gitwarden/bypass.log` 追加一行 JSON 记录，`audit` 可查看；空原因无效。

## 快速开始

需要 Python 3.11+ 与 Git；Windows 下钩子通过 Git Bash 运行。

```bash
# 在本仓库源码中运行
uv sync
uv run gitwarden init --yes          # 全局钩子（推荐），或加 --local
uv run gitwarden audit --local --history
uv run gitwarden status
uv run gitwarden doctor
```

命令列表：

```text
gitwarden init [--local] [--yes]
gitwarden audit [--local] [--history] [--json]
gitwarden guide [--json]
gitwarden status [--json]
gitwarden doctor [--json]
gitwarden discover [PATH] [--max-depth N] [--json]
gitwarden level [strict|standard|advisory|off] [--reason TEXT]
gitwarden uninstall
```

退出码：`0` 通过；`1` 发现违规或检查失败；`2` 用法或环境错误。

## AI Agent 快速开始

GitWarden 可以被 AI Coding Agent 直接拉取、安装和使用，不需要用户手动下载配置：

- **[skills/gitwarden/SKILL.md](skills/gitwarden/SKILL.md)** —— 可直接加载的 Agent Skill，包含工作流与安全红线。
- **[docs/for-agents.md](docs/for-agents.md)** —— 安装步骤、harness 说明与可复制提示词。
- **[llms.txt](llms.txt)** —— 面向 LLM 的紧凑项目索引。

无需克隆即可运行（需要 Python 3.11+、Git 与 `uv`）：

```bash
uvx --from git+https://github.com/changjun-zheng/gitwarden.git gitwarden --help
```

可直接复制给 Agent 的提示词：

> 克隆或拉取 GitWarden，阅读 `skills/gitwarden/SKILL.md`，然后用 `gitwarden status --json`、`gitwarden doctor --json` 和 `gitwarden audit --local --history --json` 检查当前仓库。使用脱敏值解释阻断项并提出具体修复方案。不要使用 `--no-verify`，不要降低策略等级，不要打印密钥。

## AI 开源引导

在开源前运行 `gitwarden guide`（需要在 `.gitwarden.toml` 中设置 `[ai] enabled = true` 并配置模型与 API Key）：

```bash
gitwarden guide          # 可读的项目理解与公开边界建议
gitwarden guide --json   # 稳定的机器可读报告
```

guide 会先对已跟踪文件执行静态隐私与密钥预检。存在阻断项时只输出阻断项与修复建议，不发起模型请求；路径白名单发现（如 `docs/`）不会阻断 guide，因为判断这些路径是否应该公开正是它的用途。

预检通过后，模型会输出项目简介、2–4 个相似开源项目（来自模型已有知识，不实时抓取 GitHub）、典型公开布局、逐路径建议（`public` / `review` / `keep-local`）以及 README 改进建议。guide 输出仅作建议，不会修改文件，也不会参与提交阻断。

## 配置（`.gitwarden.toml`）

```toml
[project]
name = "my-repo"
visibility = "public"

[guard]
# strict（默认，完整公开边界门禁）/ standard / advisory / off
level = "strict"

[paths]
# 默认拒绝的白名单：不在列表中的路径会阻断 commit 与 push。
allow = [
  ".gitwarden.toml",
  "README.md",
  "LICENSE",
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
# 可选的精确值例外：
identifiers_allowlist = []
emails_allowlist = []
local_paths_allowlist = []

[secrets]
builtin = true
# auto：装了 gitleaks 就使用；required：缺失即阻断；off：关闭
gitleaks = "auto"
allowlist = []

[checks]
# 推送前在仓库根目录按序执行的命令；命令缺失或非零都会阻断。
pre_push = ["ruff check .", "ruff format --check .", "pytest -q"]

[ai]
# 可选 AI 第二层审查；默认关闭
enabled = false
provider = "openai"                 # 或 "anthropic"
base_url = ""                       # 留空使用 provider 默认地址；环境变量 GITWARDEN_AI_BASE_URL 可覆盖
model = ""                          # 启用时必填；环境变量 GITWARDEN_AI_MODEL 可覆盖
api_key_env = "GITWARDEN_AI_API_KEY"
mode = "blocking"                   # "blocking" 或 "advisory"
template = "public-boundary"        # public-boundary / privacy / security / code-quality
prompt_file = ""                    # 可选：仓库内相对路径的 UTF-8 提示词文件（<= 32 KiB）
extra_instructions = ""             # 可选：项目特定审查要求（<= 4000 字符）
timeout_seconds = 60
max_input_bytes = 120000
fail_closed = true
```

- 仓库根目录存在 `.gitwarden.toml`，或存在用户级默认策略 `~/.config/gitwarden/policy.toml` 时，仓库受保护；两者都没有时未配置仓库直接放行，但原有钩子仍会被链式执行。
- 优先级：本机仓库覆盖（`~/.config/gitwarden/overrides.toml`，由 `gitwarden level` 管理）> 仓库 `.gitwarden.toml` > 用户级默认策略。
- `pre-commit` 检查暂存路径与内容；`pre-push` 检查待推送 commit 的路径、新增行、提交邮箱、最终文件树，并 fail closed 执行 `[checks] pre_push`。`standard` / `advisory` 下钩子只扫描新增行并跳过完整路径白名单、gitleaks 与 pre-push 命令，但仍执行内置内部产物路径守卫（`AGENTS.md`、`CLAUDE.md`、`openspec/`、`.cursor/`、`.idea/`、`*.iml`）；`standard` 还会阻断个人提交邮箱。详见下文。
- 个人标识符词表一行一条（忽略 `#` 注释与空行）；词表文件缺失时默认阻断提交，除非 `block_identifiers = false`。
- API Key 不允许写入 `.gitwarden.toml`（`api_key` 会作为未知键被拒绝）；请使用环境变量或用户级 Key 文件。

## 用户级策略与仓库发现

如果希望本机所有没有 `.gitwarden.toml` 的仓库自动继承一个基础约束，可以配置用户级默认策略：

```toml
# ~/.config/gitwarden/policy.toml
[guard]
level = "standard"   # standard / advisory / off（strict 需要仓库级白名单）
```

| 等级 | 钩子行为 |
|---|---|
| `strict` | 默认值，完整公开边界门禁：路径白名单、隐私、密钥（含可选 gitleaks）、`[checks] pre_push` 与 AI 审查均按配置阻断。 |
| `standard` | 阻断 `secrets.*`、Git 基础设施错误、内置内部产物路径（`path.internal-artifact`）与个人提交邮箱（`privacy.commit-email`）；其余隐私、路径、AI 等错误降级为带 `[standard]` 前缀的 warning。钩子扫描新增行与内置内部产物路径，跳过完整路径白名单、gitleaks 与 pre-push 命令。 |
| `advisory` | 所有扫描 error 降级为带 `[advisory]` 前缀的 warning，永不阻断。钩子只扫描新增行，跳过路径白名单、gitleaks 与 pre-push 命令。 |
| `off` | 完全跳过 GitWarden 检查；仓库原有钩子仍会被链式执行。 |

`policy.toml` 不存在时，没有 `.gitwarden.toml` 的仓库保持不受保护（向后兼容）。用户策略或覆盖文件非法时 fail closed。

提交邮箱检查允许 GitHub noreply 地址、RFC 2606 占位域名（`example.com`/`example.org`/`example.net`、`.invalid`、`.test`、`.example`）以及 `privacy.emails_allowlist`；个人邮箱会以脱敏形式报告为 `privacy.commit-email`。如确需公开维护者邮箱可加入 `emails_allowlist`，或设置 `block_commit_emails = false`。该检查只读取本地 Git 元数据，不重写历史，也不验证 GitHub 账号绑定关系。

`audit` 发现问题时可查看文本末尾的 `Next steps:`（JSON 中为 `next_steps`）：它会告诉你是移动文件、轮换密钥、更换提交邮箱，还是重写历史；GitWarden 不会自动改写历史。

只读查看本机仓库覆盖情况：

```bash
gitwarden discover                  # 扫描用户主目录
gitwarden discover ~/projects --max-depth 4
gitwarden discover --json
```

降低或停用单个仓库的约束（例如 AI Agent 按用户明确要求执行）：

```bash
gitwarden level                     # 查看生效等级与最近一次变更
gitwarden level advisory --reason "legacy private repository"
gitwarden level off --reason "user asked to stop using GitWarden here"
```

`gitwarden level` 写入 `~/.config/gitwarden/overrides.toml`（不修改仓库文件），并向 `~/.config/gitwarden/levels.log` 追加包含时间、仓库路径、旧/新等级与原因的记录。`discover` 只报告仓库本地 `core.hooksPath` 覆盖（例如 `scripts/git-hooks`），不会静默修改。本地钩子仍可通过 `git --no-verify` 绕过；等级变更会留痕，但不是防篡改边界。

## 可选 AI 审查

AI 审查是第二层：静态检查始终先运行并保持硬门禁地位。只要静态检查（或 `[checks] pre_push` 命令）产生阻断项，GitWarden 直接阻断，不会调用模型。

在 `.gitwarden.toml` 中配置端点：

```toml
[ai]
enabled = true
provider = "openai"                       # 兼容 OpenAI
base_url = "https://api.example.com/v1"   # 自定义网关 / base URL
model = "your-model"
api_key_env = "MY_AI_API_KEY"             # 也可把 Key 写入 ~/.config/gitwarden/ai_key
mode = "blocking"                         # 或 "advisory"
fail_closed = true
```

兼容 Anthropic 的端点示例：

```toml
[ai]
enabled = true
provider = "anthropic"
base_url = "https://api.anthropic.com"    # 缺少 /v1 时自动补齐
model = "your-claude-model"
api_key_env = "ANTHROPIC_API_KEY"
mode = "blocking"
```

然后通过配置的环境变量提供 Key（或写入 `~/.config/gitwarden/ai_key` 的第一行非空内容）：

```bash
export MY_AI_API_KEY="..."                  # 仅在当前 shell 生效，切勿提交
uv run gitwarden doctor                     # 本地检查配置与 Key，不发起网络请求
uv run gitwarden status                     # 展示就绪状态，不显示 Key 值
uv run gitwarden audit --local              # 先静态检查，启用后追加 AI 审查
```

协议与行为说明：

- **端点格式：** OpenAI 兼容发送 `POST {base_url}/chat/completions`，使用 `Authorization: Bearer <key>`；Anthropic 兼容发送 `POST {base_url}/v1/messages`（`base_url` 已以 `/v1` 结尾时拼 `/messages`），使用 `x-api-key` 与 `anthropic-version: 2023-06-01`。
- **Key 解析顺序：** `ai.api_key_env` 指定环境变量 → `GITWARDEN_AI_API_KEY` 兜底 → `~/.config/gitwarden/ai_key` 第一行非空内容。Key 不会打印、写日志、写入 finding 或拼入请求正文。
- **触发时机：** `pre-commit`（暂存区快照）、`pre-push`（最终待推送文件树）、`audit --local`（已跟踪工作树）在静态检查通过后各执行一次 AI 请求；`audit --history` 不调用 AI。
- **Finding 语义：** AI finding 规则名为 `ai.review`，严重级别为 `error` / `warning` / `info`。`blocking` 模式下 `error` 阻断，`warning`/`info` 仅提示；`advisory` 模式下全部降级为非阻断（消息带 `[advisory]` 前缀）。
- **失败处理：** 缺少 Key、超时、HTTP 错误或响应非法会产生 `ai.review-failed`；`fail_closed = true`（默认）时阻断，`false` 时降级为 warning。
- **数据边界：** 发送给所配置端点的文本快照按路径排序、跳过二进制文件、受 `max_input_bytes` 限制并带截断标记；系统提示把仓库内容视为不可信数据以降低提示注入风险。请仅在信任该端点处理仓库内容时启用。

### 审查模板、自定义提示词与项目要求

在 `[ai]` 中选择模板或添加项目规则：

```toml
[ai]
enabled = true
provider = "openai"
base_url = "https://api.example.com/v1"
model = "your-model"
template = "privacy"                          # 仅检查隐私
# template = "security"                       # 仅检查安全
# template = "code-quality"                   # 代码质量建议（可配 mode = "advisory"）
# template = "public-boundary"                # 默认：公开边界全面检查
prompt_file = "prompts/review.md"             # 可选：仓库内相对路径；设置后替代模板任务说明
extra_instructions = """
Never publish customer names or internal roadmap details.
Prefer reporting concrete file/line evidence.
"""
```

- **内置模板**：`public-boundary`（默认，公开边界全面检查）、`privacy`（仅隐私与个人数据暴露）、`security`（仅安全风险，如硬编码凭据、注入、危险执行等）、`code-quality`（仅代码质量与正确性建议）。
- **自定义提示词文件**：`prompt_file` 必须是仓库根目录内的相对路径，UTF-8 编码、非空、原始大小不超过 32 KiB；禁止绝对路径、盘符路径、`~`、`..` 与符号链接逃逸。设置后替代所选模板的任务说明。
- **项目特定要求**：`extra_instructions` 为单个字符串（最多 4000 字符），在模板或自定义提示词之后追加，适合写“禁止出现客户名/内部路线图”等仓库专属规则。
- **提示词分层**：固定安全与 JSON 输出契约始终保留（快照标记为不可信数据、只输出 `findings` JSON、不完整回显密钥、最多 20 条）；随后是任务说明（`prompt_file` 或 `template`）；最后追加 `extra_instructions`。
- **失败与诊断**：提示词文件缺失、不可读、非 UTF-8、空文件、超限或路径越界会产生 `ai.review-failed`，遵循 `fail_closed`，且不会发起模型请求；`status`/`doctor` 仅显示模板名、文件路径与 `extra_instructions` 是否配置（不输出提示词内容或 Key），`doctor` 本地校验提示词文件而不访问网络。

## 边界与非目标

- `--no-verify` 可以跳过本地钩子，GitWarden 无法在本地拦截；用户级策略覆盖只在本地留痕，不构成防篡改边界。服务端保护（GitHub 分支保护、push protection、CI workflow 生成）属于后续阶段。
- `audit --history` 只报告历史问题，不自动重写历史；如果敏感内容已进入历史，应立即停止推送并在发布前清理历史。
- GitWarden 不替代 SAST、依赖漏洞扫描或密钥轮换；如果真实密钥已被提交，请立即轮换。
- AI 审查可能漏报或误报，不会修改代码、自动修复、调用工具，也不保证兼容厂商私有扩展；静态检查、测试门禁与人工复核仍不可替代。
- 当前 v0.2.0 已发布本地 P0 门禁与可选 AI 审查；main 另包含 AI 审查模板、自定义提示词、用户级策略等级、仓库发现与带留痕的等级变更（未发布）。

## 开发

需要 Python 3.11+ 与 [uv](https://docs.astral.sh/uv/)。

```bash
uv sync
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
uv run gitwarden --help
```

项目文档：

- [需求文档](docs/requirements.md)
- [开发流程与协作规范](docs/development-process.md)
- [ADR 0001：可选 AI 审查](docs/adr/0001-optional-ai-review.md)
- [ADR 0002：AI 审查模板与自定义提示词](docs/adr/0002-ai-review-templates.md)
- [ADR 0003：用户级策略等级、本地覆盖与只读仓库发现](docs/adr/0003-policy-levels-and-discovery.md)
- [ADR 0004：内置产物守卫、提交邮箱检查与审计修复指引](docs/adr/0004-standard-artifact-guard-and-commit-privacy.md)
- [ADR 0005：AI 开源边界引导](docs/adr/0005-ai-open-source-guide.md)
- [ADR 0006：Agent-first 打包与公开入口](docs/adr/0006-agent-first-packaging.md)
- [面向 AI Agent 的使用说明](docs/for-agents.md)

## 许可证

[MIT](LICENSE)
