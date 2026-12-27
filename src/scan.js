import fs from 'node:fs';
import readline from 'node:readline';
import { discover, projectConfigs } from './sources.js';
import { findSecrets, findDangerous, findSensitive, READ_CMD, scrub } from './rules.js';
import { extract } from './toolcalls.js';
import { auditConfig } from './config-audit.js';

const CALL_HINT = /tool_use|function_call|local_shell_call|custom_tool_call|toolCalls|functionCall|"tool"\s*:|"toolName"|"cwd"/;
const MAX_JSON_PARSE = 64 * 1024 * 1024;
const SHELL_NAME = /bash|shell|exec|terminal|command|local_shell|powershell/i;

export function sourceType(file) {
  const p = file.path.replace(/\\/g, '/');
  if (file.kind === 'config') return 'config';
  if (/shell[-_]snapshots/.test(p)) return 'shell snapshot';
  if (/file-history/.test(p)) return 'file backup';
  if (/history[^/]*\.jsonl?$|\/history\//.test(p)) return 'prompt history';
  if (/\.log$|\/logs?\/|\/debug\//.test(p)) return 'debug log';
  return 'transcript';
}

function newState() {
  return {
    secrets: new Map(), // value -> agg
    commands: new Map(), // rule+cmd -> agg
    reads: new Map(), // category+target -> agg
    config: [],
    cwds: new Set(),
    stats: { files: 0, bytes: 0, lines: 0, errors: 0 },
  };
}

function addSecret(st, file, hit, lineNo, ts, cwd) {
  let a = st.secrets.get(hit.value);
  if (!a) {
    a = { rule: hit.rule, value: hit.value, count: 0, files: new Map(), agents: new Set(), sources: new Set(), projects: new Set(), firstTs: null, lastTs: null };
    st.secrets.set(hit.value, a);
  }
  a.count++;
  a.agents.add(file.agent);
  a.sources.add(sourceType(file));
  if (cwd) a.projects.add(cwd);
  const f = a.files.get(file.path) || { kind: file.kind, agent: file.agent, count: 0, lines: [] };
  f.count++;
  if (f.lines.length < 5) f.lines.push(lineNo);
  a.files.set(file.path, f);
  const t = ts || new Date(file.mtime).toISOString();
  if (!a.firstTs || t < a.firstTs) a.firstTs = t;
  if (!a.lastTs || t > a.lastTs) a.lastTs = t;
}

function addCall(st, file, call, lineNo, ts, cwd) {
  const when = ts || new Date(file.mtime).toISOString();
  const shell = SHELL_NAME.test(call.name) || call.name === 'local_shell';
  for (const cmd of call.commands) {
    const c = cmd.trim();
    if (!c) continue;
    for (const r of findDangerous(c)) {
      const key = r.id + '\u0000' + c;
      let a = st.commands.get(key);
      if (!a) { a = { rule: r, command: c, count: 0, agents: new Set(), projects: new Set(), lastTs: null, where: `${file.path}:${lineNo}` }; st.commands.set(key, a); }
      a.count++; a.agents.add(file.agent); if (cwd) a.projects.add(cwd);
      if (!a.lastTs || when > a.lastTs) a.lastTs = when;
    }
    if (shell && READ_CMD.test(c)) {
      const cat = findSensitive(c);
      if (cat) addRead(st, file, cat, c, when, cwd, 'shell');
    }
  }
  if (!shell) {
    for (const p of call.paths) {
      const cat = findSensitive(p);
      if (cat) addRead(st, file, cat, p, when, cwd, call.name);
    }
  }
}

function addRead(st, file, cat, target, when, cwd, via) {
  const t = target.length > 160 ? target.slice(0, 157) + '…' : target;
  const key = cat + '\u0000' + t;
  let a = st.reads.get(key);
  if (!a) { a = { category: cat, target: t, via, count: 0, agents: new Set(), projects: new Set(), lastTs: null }; st.reads.set(key, a); }
  a.count++; a.agents.add(file.agent); if (cwd) a.projects.add(cwd);
  if (!a.lastTs || when > a.lastTs) a.lastTs = when;
}

async function scanFile(st, file) {
  st.stats.files++;
  st.stats.bytes += file.size;
  const isJsonl = /\.(?:jsonl|ndjson)$/i.test(file.path);
  const isJson = /\.jsonc?$/i.test(file.path) || /\.json\.bak/.test(file.path);
  let fileCwd = file.project || null;

  if (file.kind === 'config' || (isJson && file.size < MAX_JSON_PARSE)) {
    let text;
    try { text = fs.readFileSync(file.path, 'utf8'); } catch { st.stats.errors++; return; }
    if (file.kind === 'config') {
      const { issues, cwds } = auditConfig(file, text);
      st.config.push(...issues);
      for (const c of cwds) st.cwds.add(c);
    } else {
      try {
        const ex = extract(JSON.parse(text));
        if (ex.cwd) { fileCwd = ex.cwd; st.cwds.add(ex.cwd); }
        for (const call of ex.calls) addCall(st, file, call, 1, ex.ts, fileCwd);
      } catch { /* not JSON, fine */ }
    }
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      st.stats.lines++;
      for (const hit of findSecrets(lines[i])) addSecret(st, file, hit, i + 1, null, fileCwd);
    }
    return;
  }

  const rl = readline.createInterface({ input: fs.createReadStream(file.path, { encoding: 'utf8' }), crlfDelay: Infinity });
  let n = 0;
  try {
    for await (const line of rl) {
      n++; st.stats.lines++;
      let ts = null;
      let cwd = fileCwd;
      if (isJsonl && line.length < 32 * 1024 * 1024 && CALL_HINT.test(line)) {
        try {
          const ex = extract(JSON.parse(line));
          ts = ex.ts;
          if (ex.cwd) { cwd = fileCwd = ex.cwd; st.cwds.add(ex.cwd); }
          for (const call of ex.calls) addCall(st, file, call, n, ts, cwd);
        } catch { /* partial line */ }
      }
      const hits = findSecrets(line);
      if (hits.length) {
        if (!ts && isJsonl) ts = line.match(/"timestamp"\s*:\s*"([^"]+)"/)?.[1] ?? null;
        for (const hit of hits) addSecret(st, file, hit, n, ts, cwd);
      }
    }
  } catch { st.stats.errors++; }
}

export async function scan({ home, only, since, extraPaths, onProgress } = {}) {
  const t0 = Date.now();
  const st = newState();
  const { agents, files } = discover(home, { only, since, extraPaths });
  // configs first: they reveal project paths (~/.claude.json, codex [projects])
  files.sort((a, b) => (a.kind === b.kind ? 0 : a.kind === 'config' ? -1 : 1));
  let i = 0;
  for (const f of files) {
    await scanFile(st, f);
    if (onProgress) onProgress(++i, files.length);
  }
  // project-level agent settings (.claude/settings.local.json, .mcp.json …)
  const proj = projectConfigs([...st.cwds]).filter((f) => !files.some((x) => x.path === f.path));
  for (const f of proj) await scanFile(st, f);

  return finalize(st, agents, files.length + proj.length, Date.now() - t0);
}

const SEV = { high: 3, medium: 2, low: 1 };

function finalize(st, agents, nFiles, ms) {
  const secrets = [...st.secrets.values()].map((a) => ({
    ...a,
    sev: a.rule.sev,
    files: [...a.files.entries()].map(([path, f]) => ({ path, ...f })),
    agents: [...a.agents], sources: [...a.sources], projects: [...a.projects],
  })).sort((a, b) => SEV[b.sev] - SEV[a.sev] || b.count - a.count);

  const commands = [...st.commands.values()].map((a) => ({ ...a, command: scrub(a.command), sev: a.rule.sev, agents: [...a.agents], projects: [...a.projects] }))
    .sort((a, b) => SEV[b.sev] - SEV[a.sev] || (b.lastTs || '').localeCompare(a.lastTs || ''));

  const reads = [...st.reads.values()].map((a) => ({ ...a, target: scrub(a.target), agents: [...a.agents], projects: [...a.projects] }))
    .sort((a, b) => b.count - a.count);

  const seen = new Set();
  const config = st.config.filter((c) => {
    const k = c.file.path + c.detail;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  }).map((c) => ({ ...c, detail: scrub(c.detail), file: c.file.path, agent: c.file.agent })).sort((a, b) => SEV[b.sev] - SEV[a.sev]);

  let score = 100;
  for (const s of secrets) score -= s.sev === 'high' ? 12 : 5;
  for (const c of commands) score -= c.sev === 'high' ? 4 : c.sev === 'medium' ? 1.5 : 0.5;
  score -= Math.min(15, reads.length * 1.5);
  for (const c of config) score -= c.sev === 'high' ? 10 : c.sev === 'medium' ? 4 : 1;
  score = Math.max(0, Math.round(score));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';

  return {
    version: 1,
    scannedAt: new Date().toISOString(),
    durationMs: ms,
    agents: agents.map((a) => ({ id: a.id, label: a.label })),
    stats: { ...st.stats, files: nFiles },
    score, grade,
    secrets, commands, reads, config,
  };
}
