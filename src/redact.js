import fs from 'node:fs';
import path from 'node:path';

const PK_BLOCK = /-----BEGIN ([A-Z ]*)PRIVATE KEY( BLOCK)?-----[\s\S]*?-----END \1PRIVATE KEY\2-----/g;

/**
 * Plan which log files to rewrite. Config files are never touched: a key in a
 * config is in use, the fix there is to rotate it and move it to a secret store.
 */
export function plan(result) {
  const byFile = new Map();
  for (const s of result.secrets) {
    for (const f of s.files) {
      if (f.kind !== 'log') continue;
      const e = byFile.get(f.path) || { path: f.path, agent: f.agent, secrets: [], count: 0 };
      e.secrets.push(s);
      e.count += f.count;
      byFile.set(f.path, e);
    }
  }
  return [...byFile.values()].sort((a, b) => b.count - a.count);
}

export function redactFile(entry) {
  const st = fs.statSync(entry.path);
  let text = fs.readFileSync(entry.path, 'utf8');
  let n = 0;
  // longest first so a secret contained in another is not half-replaced
  const vals = entry.secrets.filter((s) => s.rule.id !== 'private-key').sort((a, b) => b.value.length - a.value.length);
  for (const s of vals) {
    const parts = text.split(s.value);
    if (parts.length > 1) { n += parts.length - 1; text = parts.join(`[REDACTED:${s.rule.id}]`); }
  }
  if (entry.secrets.some((s) => s.rule.id === 'private-key')) {
    text = text.replace(PK_BLOCK, () => { n++; return '[REDACTED:private-key]'; });
  }
  if (!n) return 0;
  const tmp = path.join(path.dirname(entry.path), `.${path.basename(entry.path)}.leakpeek-${process.pid}.tmp`);
  fs.writeFileSync(tmp, text, { mode: st.mode });
  fs.renameSync(tmp, entry.path);
  try { fs.utimesSync(entry.path, st.atime, st.mtime); } catch { /* keep going */ }
  return n;
}
