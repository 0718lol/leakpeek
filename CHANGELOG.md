# Changelog

## 0.2.0 — 2026-12-27

- **Where did it come from?** Every secret now says how it got into the log: you pasted it, it came back in tool output, the agent put it in a command, or it sits in a config / shell snapshot / file backup.
- **Ignore list.** Each finding shows an id (`#fingerprint` for secrets, rule id for the rest). `leakpeek ignore <id>` hides it, `unignore` brings it back, `--no-ignore` shows everything. Stored in `~/.config/leakpeek/ignore.json`, never the secret itself.
- **Safer redact.** Files written in the last 2 minutes (a running agent) are skipped unless `--force`.
- **Fewer false positives.** `rm -rf dist` inside the project is no longer flagged (only absolute, home and `../` paths); `env | grep X` is not an env dump; a dotted file name is no longer mistaken for a read command.
- **Chinese output** for rule names, file categories and config warnings (`--lang zh`, or automatic from `$LANG`).
- New light HTML report with score ring, `--theme light|dark|auto`.
- CI on Linux / Windows × Node 18 / 20 / 22 (macOS tested locally). `npm run bench` (~100 MB/s).

## 0.1.0 — 2026-12-27

- First version: secrets in agent logs, dangerous commands, sensitive file reads, risky configs; terminal / JSON / HTML output; `redact`.
