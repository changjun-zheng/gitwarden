# GitWarden

[![CI](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/changjun-zheng/gitwarden/actions/workflows/ci.yml)

**面向开源仓库与 AI Coding Agent 的公开边界守卫工具。**

GitWarden 把仓库卫生规则变成可执行、可验证的硬门禁：路径白名单、个人标识符与密钥扫描、推送前测试门禁，以及同时覆盖当前文件树与完整 Git 历史的审计命令。

> **状态：** 早期开发阶段（M0）。尚未发布任何版本；下方命令与配置为 MVP 计划内容。

## 为什么需要 GitWarden

- 内部设计文档、Agent 指令文件、IDE 文件、真实姓名和密钥可能经由任意 AI Coding Agent 或工具混入公开仓库。
- 删除文件清不掉 Git 历史，本地钩子也可以被 `--no-verify` 跳过。
- GitWarden 把公开边界做成硬门禁：策略写在版本化的 `.gitwarden.toml` 里，由 Git 钩子强制执行，并可用 `gitwarden audit` 验证。

## MVP 计划功能

- `gitwarden init` —— 生成 `.gitwarden.toml`，安装钩子（默认全局，可选 `--local`），创建个人标识符词表模板。
- `gitwarden audit` —— 审计当前文件树、本地钩子与完整历史（`--local`、`--history`、`--json`）。
- `gitwarden status` / `gitwarden doctor` / `gitwarden uninstall`。
- 路径白名单、个人标识符 / 邮箱 / 本机路径扫描、内置密钥模式、gitleaks 可选集成。
- 推送前 lint/test 门禁、显式且留痕的绕过通道、与已有钩子的链式兼容。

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
