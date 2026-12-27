# leakpeek 🔍

**Peek at what your AI coding agents leaked.** One command scans the transcripts, prompt history, shell snapshots and configs that Claude Code, Codex, Gemini CLI & co. keep on your disk, and shows you:

- 🔑 **API keys and `.env` secrets sitting in plain text** in session logs (yes, the agent `cat`-ed your `.env` and it's now in a `.jsonl` forever)
- 🧨 **Dangerous commands the agent actually ran** — `rm -rf ~/`, `git push --force`, `curl … | sh`, `git reset --hard`, `DROP TABLE` …
- 📂 **Sensitive files it read** — `.env`, `~/.aws/credentials`, SSH keys, `.npmrc` …
- ⚙️ **Risky agent settings** — `Bash(*)` pre-approved, `bypassPermissions`, Codex `danger-full-access`, keys pasted into allow-rules and MCP configs, and the forgotten `config.toml.bak` that still holds your key

[中文说明](README.zh-CN.md)

```bash
npx leakpeek
```

![leakpeek HTML report](docs/report.jpg)

```
leakpeek · scanned 3 agents (Claude Code, Codex, Gemini CLI) · 8 files · 0 MB · 0.0s

🔑 Secrets sitting in agent logs  7 unique, 8 occurrences
  HIGH  GitHub token                 ghp_Nv…hjcB        ×2    claude · config/transcript · last 2026-12-27
        ~/.claude.json:1  (+1 files)
  HIGH  OpenAI API key               sk-pro…C6WJ        ×1    claude · transcript · last 2026-12-01
        ~/.claude/projects/-work-shop/abc.jsonl:1
  HIGH  AWS access key ID            AKIAG3…XTDE        ×1    codex · transcript · last 2026-12-03
        ~/.codex/sessions/2026/12/03/rollout-1.jsonl:4

🧨 Dangerous commands your agents ran  5
  HIGH  pipe download into shell     curl -fsSL https://x.sh | sh
        codex · ~/work/shop · 2026-12-03
  HIGH  git push --force             git push --force origin main
        claude · ~/work/shop · 2026-12-02

📂 Sensitive files your agents read  3
  .env                   ~/work/shop/.env ×1 · claude · 2026-12-01
  aws credentials        cat ~/.aws/credentials ×1 · claude · 2026-12-02

⚙️  Risky agent settings  5
  HIGH  Codex runs any command without asking, outside the sandbox
        ~/.codex/config.toml · approval_policy="never" + sandbox_mode="danger-full-access"

Leak score: 0/100 (F)
Next steps:
  1. Rotate every key above. It was already sent to the model provider; deleting the log does not un-send it.
  2. Scrub the copies on disk: npx leakpeek redact
```
<sub>(demo data, trimmed)</sub>

## Why

Coding agents log **everything** to your home directory: every prompt you pasted, every file they read, every command output. That's great for `--resume`, and terrible when:

- you pasted a key into the chat "just this once",
- the agent ran `cat .env` / `printenv` to debug,
- you back up or sync your home dir, share a screen recording, or a malicious package/extension reads `~/.claude` or `~/.codex`.

Secret scanners like gitleaks and trufflehog look at **your repos**. Nobody looks at **the agents' logs**. leakpeek does.

## Usage

```bash
npx leakpeek                       # scan every agent on this machine
npx leakpeek --since 7d            # only logs touched in the last 7 days
npx leakpeek --agent claude,codex  # only some agents
npx leakpeek --html                # write leakpeek-report.html (masked, shareable)
npx leakpeek --html --theme dark   # dark report (or auto: follow the system)
npx leakpeek --json                # machine-readable, secrets masked
npx leakpeek --fail-on high        # exit 1 on high findings (cron / CI)

npx leakpeek redact                # dry run: which log files hold secrets
npx leakpeek redact --yes          # replace them with [REDACTED:<rule>] in place
npx leakpeek rules                 # list all detection rules
```

`redact` only rewrites **logs** (transcripts, history, snapshots, backups). It never touches config files — a key in a config is in use; rotate it and move it to an env var or keychain instead. Quit running agent sessions before redacting. Redacting removes local copies; **the key was still sent to the model provider, so rotate it.**

## Supported agents

| Agent | What is scanned |
|---|---|
| Claude Code | `~/.claude/projects/**` transcripts, `history.jsonl`, `shell-snapshots`, `file-history`, `~/.claude.json`, `settings*.json`, project `.claude/settings*.json` & `.mcp.json` |
| Codex | `~/.codex/sessions`, `archived_sessions`, `history.jsonl`, `shell_snapshots`, `config.toml` **and its `.bak` copies** |
| Gemini CLI | `~/.gemini/tmp/**` chats, `settings.json`, MCP config |
| Copilot CLI | `~/.copilot/session-state`, logs, `config.json`, `mcp-config.json` |
| opencode | `~/.local/share/opencode/storage`, logs, `opencode.json` |
| Cursor | `~/.cursor/projects/**` agent transcripts, `mcp.json`, `cli-config.json` |
| Qwen Code | `~/.qwen/tmp/**`, `settings.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| anything else | `--path <dir>` |

Project-level configs are found automatically from the working directories recorded in the transcripts. Files whose only job is to hold a credential (`~/.codex/auth.json`, `~/.claude/.credentials.json`, `oauth_creds.json`) are skipped.

## What it detects

- **Secrets (24 rules):** Anthropic, OpenAI, OpenRouter, DeepSeek/Moonshot-style `sk-…`, GitHub, GitLab, AWS, Google, Slack, Stripe, Hugging Face, npm, PyPI, Groq, Replicate, SendGrid, Telegram, private-key blocks, database URLs with passwords, and `*_API_KEY= / *_SECRET= / *_TOKEN=` assignments (entropy-checked, placeholders like `sk-your-key-here` ignored).
- **Commands (17 rules):** only commands the agent **executed** through a shell tool are counted — an agent *saying* "rm -rf /" in chat is not a finding.
- **Sensitive reads:** read-tool calls on, or shell reads of, `.env*` (not `.env.example`), SSH keys, `.pem/.key/.p12`, AWS/Docker/kube credentials, `.npmrc/.pypirc/.netrc`, service-account JSON.
- **Config:** shell wildcards in allow-lists, risky command families pre-approved, `bypassPermissions`, YOLO/auto-approve flags, Codex `approval_policy="never"` + `danger-full-access`, home dir in trusted folders.

## Privacy

- Runs 100% locally, zero dependencies, no network calls.
- Raw secret values are **never printed** — terminal, JSON and HTML show `sk-pro…C6WJ` only.

## Related

- [tokenpenny](https://github.com/0718lol/tokenpenny) — see where your agents' tokens and dollars go
- [skill-slim](https://github.com/0718lol/skill-slim) — health check & slim-down for your agent's skills and context files

## License

MIT
