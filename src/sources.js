import fs from 'node:fs';
import path from 'node:path';

// Where each agent keeps transcripts, prompt history, shell snapshots, file
// backups and config. Paths are relative to the home directory.
// kind: "log"    -> transcripts / history / snapshots (safe to redact)
//       "config" -> settings & MCP config (report only, never rewritten)
export const AGENTS = [
  {
    id: 'claude', label: 'Claude Code',
    log: ['.claude/projects', '.claude/history.jsonl', '.claude/shell-snapshots', '.claude/file-history', '.claude/todos', '.claude/debug'],
    config: ['.claude.json', '.claude/settings.json', '.claude/settings.local.json', '.claude/mcp.json'],
  },
  {
    id: 'codex', label: 'Codex',
    log: ['.codex/sessions', '.codex/archived_sessions', '.codex/history.jsonl', '.codex/shell_snapshots', '.codex/log', '.codex/transcription-history.jsonl'],
    // config.toml plus its backups (config.toml.bak-2026…) and side configs
    config: [{ dir: '.codex', match: /\.toml(?:\.|$)|\.toml\.bak/ }],
  },
  {
    id: 'gemini', label: 'Gemini CLI',
    log: ['.gemini/tmp', '.gemini/history'],
    config: ['.gemini/settings.json', '.gemini/config/mcp_config.json', '.gemini/config/config.json'],
  },
  {
    id: 'copilot', label: 'Copilot CLI',
    log: ['.copilot/session-state', '.copilot/history-session-state', '.copilot/logs', '.copilot/command-history-state.json'],
    config: ['.copilot/config.json', '.copilot/mcp-config.json'],
  },
  {
    id: 'opencode', label: 'opencode',
    log: ['.local/share/opencode/storage', '.local/share/opencode/log'],
    config: ['.config/opencode/opencode.json', '.config/opencode/opencode.jsonc', '.config/opencode/config.json'],
  },
  {
    id: 'cursor', label: 'Cursor',
    log: ['.cursor/projects', '.cursor/chats'],
    config: ['.cursor/mcp.json', '.cursor/cli-config.json'],
  },
  {
    id: 'qwen', label: 'Qwen Code',
    log: ['.qwen/tmp'],
    config: ['.qwen/settings.json'],
  },
  {
    id: 'windsurf', label: 'Windsurf',
    log: [],
    config: ['.codeium/windsurf/mcp_config.json'],
  },
];

// Files whose whole job is to hold a credential. Finding a token there is
// expected, so they are skipped.
const CREDENTIAL_STORES = new Set([
  'auth.json', '.credentials.json', 'oauth_creds.json', 'google_accounts.json',
  'installation_id', 'user_id',
]);

const TEXT_EXT = new Set(['.jsonl', '.json', '.jsonc', '.log', '.txt', '.md', '.toml', '.sh', '.zsh', '.bash', '.ndjson', '']);
const MAX_FILE = 200 * 1024 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git', 'plugins', 'vendor_imports', 'cache', 'skills', 'extensions']);

function walk(abs, out, depth = 0) {
  let st;
  try { st = fs.lstatSync(abs); } catch { return; }
  if (st.isSymbolicLink()) return;
  if (st.isDirectory()) {
    if (depth > 0 && SKIP_DIRS.has(path.basename(abs))) return;
    if (depth > 8) return;
    let ents = [];
    try { ents = fs.readdirSync(abs); } catch { return; }
    for (const e of ents) walk(path.join(abs, e), out, depth + 1);
    return;
  }
  if (!st.isFile()) return;
  const base = path.basename(abs);
  if (CREDENTIAL_STORES.has(base)) return;
  const ext = path.extname(base).toLowerCase();
  if (!TEXT_EXT.has(ext) && !/\.bak|\.backup|@v\d+$/.test(base)) return;
  if (st.size === 0 || st.size > MAX_FILE) return;
  out.push({ path: abs, size: st.size, mtime: st.mtimeMs });
}

/**
 * Discover files to scan.
 * @returns {{agents: object[], files: {path,size,mtime,agent,kind}[]}}
 */
export function discover(home, { only = null, since = 0, extraPaths = [] } = {}) {
  const files = [];
  const found = [];
  for (const a of AGENTS) {
    if (only && !only.includes(a.id)) continue;
    const before = files.length;
    for (const kind of ['log', 'config']) {
      for (const p of a[kind]) {
        const list = [];
        if (typeof p === 'object') {
          const dir = path.join(home, p.dir);
          let ents = [];
          try { ents = fs.readdirSync(dir); } catch { /* none */ }
          for (const e of ents) {
            if (!p.match.test(e)) continue;
            const abs = path.join(dir, e);
            try {
              const st = fs.statSync(abs);
              if (st.isFile() && st.size > 0 && st.size < MAX_FILE) list.push({ path: abs, size: st.size, mtime: st.mtimeMs });
            } catch { /* gone */ }
          }
        } else {
          walk(path.join(home, p), list);
        }
        for (const f of list) {
          if (kind === 'log' && since && f.mtime < since) continue;
          if (files.some((x) => x.path === f.path)) continue;
          files.push({ ...f, agent: a.id, kind });
        }
      }
    }
    if (files.length > before) found.push(a);
  }
  for (const p of extraPaths) {
    const list = [];
    walk(path.resolve(p), list);
    for (const f of list) files.push({ ...f, agent: 'custom', kind: 'log' });
    if (list.length && !found.some((a) => a.id === 'custom')) found.push({ id: 'custom', label: 'Custom path' });
  }
  return { agents: found, files };
}

const PROJECT_CONFIGS = [
  ['.claude/settings.json', 'claude'], ['.claude/settings.local.json', 'claude'], ['.mcp.json', 'claude'],
  ['.cursor/mcp.json', 'cursor'], ['.gemini/settings.json', 'gemini'], ['.codex/config.toml', 'codex'],
  ['.vscode/mcp.json', 'copilot'], ['.qwen/settings.json', 'qwen'],
];

/** Project-level config files the agents read (found via cwd in transcripts). */
export function projectConfigs(cwds) {
  const out = [];
  for (const cwd of cwds) {
    for (const [rel, agent] of PROJECT_CONFIGS) {
      const p = path.join(cwd, rel);
      try {
        const st = fs.statSync(p);
        if (st.isFile() && st.size > 0 && st.size < MAX_FILE) out.push({ path: p, size: st.size, mtime: st.mtimeMs, agent, kind: 'config', project: cwd });
      } catch { /* missing */ }
    }
  }
  return out;
}
