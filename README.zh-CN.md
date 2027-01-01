# GitWarden

[![CI](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml)

**面向开源仓库与 AI Coding Agent 的公开边界守卫工具。**

GitWarden 把仓库卫生规则变成可执行、可验证的硬门禁：路径白名单、个人标识符与密钥扫描、推送前测试门禁，以及同时覆盖当前文件树与完整 Git 历史的审计命令。

> **状态：** v0.1.0 —— 本地守卫 MVP。零第三方运行时依赖（仅 Python 3.11+ 标准库）。暂未发布到 PyPI，请从源码运行。

## 为什么需要 GitWarden

- 内部设计文档、Agent 指令文件、IDE 文件、真实姓名和密钥可能经由任意 AI Coding Agent 或工具混入公开仓库。
- 删除文件清不掉 Git 历史，本地钩子也可以被 `--no-verify` 跳过。
- GitWarden 把公开边界做成硬门禁：策略写在版本化的 `.gitwarden.toml` 里，由 Git 钩子强制执行，并可用 `gitwarden audit` 验证。

## 功能（v0.1.0）

- **`gitwarden init`** —— 扫描已跟踪文件并剔除内置内部产物（`openspec/`、`AGENTS.md`、`CLAUDE.md`、`.cursor/`、`.idea/`、`*.iml`）后生成 `.gitwarden.toml`，创建词表模板、写入启动器，并安装全局（默认）或仓库级（`--local`）钩子；原钩子会被链式调用，pre-push 的 stdin 也会完整传递。
- **`gitwarden audit`** —— 本地审计（`--local`）检查跟踪路径、文件内容、钩子安装状态与绕过记录；历史审计（`--history`）扫描所有 commit 的变更路径与新增行；`--json` 输出稳定的机器可读结构。
- **`gitwarden status`** —— 展示配置合法性、钩子安装方式、启动器状态、词表文件、gitleaks 可用性与最近绕过记录。
- **`gitwarden doctor`** —— 检查 Python、Git、POSIX shell（Windows 为 Git Bash）、配置、词表文件、启动器解释器、已安装钩子文件与可选 gitleaks。
- **`gitwarden uninstall`** —— 移除 GitWarden 钩子与启动器，恢复安装前的 `core.hooksPath`，保留配置与词表文件。
- **扫描能力** —— 路径白名单、个人标识符词表、邮箱、本机用户路径、内置密钥模式（私钥块、GitHub Token、`sk-` API Key、AWS Access Key）以及可选 gitleaks 集成（`auto` / `required` / `off`）；报告中的敏感命中值会脱敏。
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
gitwarden status
gitwarden doctor
gitwarden uninstall
```

退出码：`0` 通过；`1` 发现违规或检查失败；`2` 用法或环境错误。

## 配置（`.gitwarden.toml`）

```toml
[project]
name = "my-repo"
visibility = "public"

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
```

- 只有仓库根目录存在 `.gitwarden.toml` 时才受保护；没有配置的仓库直接放行，但原有钩子仍会被链式执行。
- `pre-commit` 检查暂存路径与内容；`pre-push` 检查待推送 commit 的路径、新增行、最终文件树，并 fail closed 执行 `[checks] pre_push`。
- 个人标识符词表一行一条（忽略 `#` 注释与空行）；词表文件缺失时默认阻断提交，除非 `block_identifiers = false`。

## 边界与非目标（MVP）

- `--no-verify` 可以跳过本地钩子，GitWarden 无法在本地拦截；服务端保护（GitHub 分支保护、push protection、CI workflow 生成）属于后续阶段。
- `audit --history` 只报告历史问题，不自动重写历史；如果敏感内容已进入历史，应立即停止推送并在发布前清理历史。
- GitWarden 不替代 SAST、依赖漏洞扫描或密钥轮换；如果真实密钥已被提交，请立即轮换。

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

- [需求文档（MVP）](docs/requirements.md)
- [开发流程与协作规范](docs/development-process.md)

## 许可证

[MIT](LICENSE)
