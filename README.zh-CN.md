# leakpeek 🔍

[![ci](https://github.com/0718lol/leakpeek/actions/workflows/ci.yml/badge.svg)](https://github.com/0718lol/leakpeek/actions/workflows/ci.yml) ![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen) ![node](https://img.shields.io/badge/node-%3E%3D18-339933) ![license](https://img.shields.io/badge/license-MIT-blue)

**看看你的 AI 编程 Agent 都泄露了什么。** 一条命令，扫遍 Claude Code、Codex、Gemini CLI 等 Agent 存在你硬盘上的会话记录、提问历史、shell 快照和配置文件，告诉你：

- 🔑 **明文躺在日志里的 API key 和 `.env` 密钥**：Agent `cat` 过你的 `.env`，内容就永远留在某个 `.jsonl` 里了
- 🧨 **Agent 真正执行过的危险命令**：`rm -rf ~/`、`git push --force`、`curl … | sh`、`git reset --hard`、`DROP TABLE` ……
- 📂 **它读过的敏感文件**：`.env`、`~/.aws/credentials`、SSH 私钥、`.npmrc` ……
- ⚙️ **有风险的 Agent 配置**：`Bash(*)` 全放行、`bypassPermissions`、Codex 的 `danger-full-access`、写进 allow 规则和 MCP 配置里的 key，还有被你遗忘、却依然存着 key 的 `config.toml.bak`

每个泄露的密钥还会告诉你**它是怎么进去的**：*你自己贴的*、*工具输出带出*（Agent 读了文件）、*Agent 写进了命令*，还是躺在配置文件 / shell 快照 / 文件备份里。

[English](README.md)

```bash
npx leakpeek
```

![leakpeek HTML 报告](docs/report.zh.jpg)

## 为什么需要它

编程 Agent 会把**所有东西**都记到你的用户目录里：你贴过的每段提示、它读过的每个文件、每条命令的输出。这对 `--resume` 很方便，但在下面这些时候就很危险：

- 你"就这一次"把 key 直接贴进了对话；
- Agent 为了调试跑了 `cat .env` 或 `printenv`；
- 你备份或同步了整个用户目录、分享了录屏，或者某个恶意包、恶意插件去读了 `~/.claude` 或 `~/.codex`。

gitleaks、trufflehog 这类工具扫的是**你的代码仓库**，没人去扫 **Agent 的日志**。leakpeek 扫的就是这块。

## 用法

```bash
npx leakpeek                       # 扫描本机所有 Agent
npx leakpeek --since 7d            # 只看最近 7 天改动过的日志
npx leakpeek --agent claude,codex  # 只扫部分 Agent
npx leakpeek --html                # 生成 leakpeek-report.html（已打码，可直接分享）
npx leakpeek --html --theme dark   # 暗色报告（还有 auto：跟随系统）
npx leakpeek --json                # 机器可读输出，密钥已打码
npx leakpeek --fail-on high        # 有高危发现时退出码为 1（适合定时任务 / CI）
npx leakpeek --lang zh             # 中文输出（默认跟随 $LANG）

npx leakpeek redact                # 预演：列出哪些日志文件里有密钥
npx leakpeek redact --yes          # 原地替换成 [REDACTED:<规则>]
npx leakpeek ignore '#1e29d76074'  # 隐藏某个密钥（测试 key、已作废的 key……）
npx leakpeek ignore sudo rm-rf     # 或者关掉整条规则
npx leakpeek ignore                # 查看已忽略的项，用 unignore 恢复
npx leakpeek rules                 # 查看全部规则 id
```

忽略列表保存在 `~/.config/leakpeek/ignore.json`。里面存的是密钥的哈希指纹，不是密钥本身。

`redact` 只改**日志**（会话记录、历史、快照、备份），**从不改配置文件**：配置里的 key 正在被使用，正确做法是轮换后改用环境变量或钥匙串。2 分钟内还在写入的会话文件会自动跳过（很可能有 Agent 正在运行），除非加 `--force`。脱敏只是清掉本地副本，**key 已经发给过模型服务商，一定要轮换。**

## 支持的 Agent

Claude Code、Codex、Gemini CLI、Copilot CLI、opencode、Cursor、Qwen Code、Windsurf，其他目录可以用 `--path <dir>` 指定。各 Agent 具体扫描哪些路径见 [README.md](README.md#supported-agents)。

项目级配置（`.claude/settings.local.json`、`.mcp.json` 等）会根据会话记录里的工作目录自动找到。专门存放凭据的文件（`~/.codex/auth.json`、`~/.claude/.credentials.json`、`oauth_creds.json`）会跳过，因为 key 本来就该在那里。

## 检测内容

- **密钥（24 条规则）**：Anthropic、OpenAI、OpenRouter、DeepSeek / Moonshot 等 `sk-…` 格式、GitHub、GitLab、AWS、Google、Slack、Stripe、Hugging Face、npm、PyPI、Groq、Replicate、SendGrid、Telegram、私钥块、带密码的数据库 URL，以及 `*_API_KEY=`、`*_SECRET=`、`*_TOKEN=` 这类赋值（会做熵检测，忽略 `sk-your-key-here` 之类的占位符）。
- **危险命令（17 条规则）**：只统计 Agent **通过 shell 工具真正执行过**的命令。它在聊天里*说*了一句 "rm -rf /" 不算。
- **敏感文件读取**：`.env*`（不含 `.env.example`）、SSH 私钥、`.pem/.key/.p12`、AWS / Docker / kube 凭据、`.npmrc/.pypirc/.netrc`、云服务账号 JSON。
- **配置风险**：allow 列表里的 shell 通配符、预先放行的高危命令、`bypassPermissions`、YOLO / 自动批准开关、Codex 的 `approval_policy="never"` 加 `danger-full-access`、把整个用户目录设为可信。

## 隐私

- 100% 本地运行，零依赖，不发任何网络请求。
- **从不打印密钥原文**：终端、JSON、HTML 里都只显示 `sk-pro…C6WJ` 这种打码形式。

## 同系列

- [tokenpenny](https://github.com/0718lol/tokenpenny)：看清 Agent 把 token 和钱花在了哪里
- [skill-slim](https://github.com/0718lol/skill-slim)：给 Agent 的 skill 和上下文文件做体检、瘦身

## 许可证

MIT
