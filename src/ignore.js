import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/** Stable short id for a secret, safe to print and to store. */
export const fingerprint = (value) => crypto.createHash('sha256').update(value).digest('hex').slice(0, 10);

export function configDir(home) {
  if (process.env.LEAKPEEK_CONFIG_DIR) return process.env.LEAKPEEK_CONFIG_DIR;
  return path.join(process.env.XDG_CONFIG_HOME || path.join(home, '.config'), 'leakpeek');
}

const file = (home) => path.join(configDir(home), 'ignore.json');

/**
 * Ignore list: {entries:[{id, note, added}]}. An id is either a secret
 * fingerprint (10 hex chars) or a rule / category id such as "sudo", "rm-rf",
 * "env-assign", ".env" or "codex-no-approval".
 */
export function loadIgnore(home) {
  try {
    const j = JSON.parse(fs.readFileSync(file(home), 'utf8'));
    const entries = Array.isArray(j.entries) ? j.entries.filter((e) => e && typeof e.id === 'string') : [];
    return { path: file(home), entries, ids: new Set(entries.map((e) => e.id)) };
  } catch {
    return { path: file(home), entries: [], ids: new Set() };
  }
}

export function saveIgnore(home, entries) {
  const p = file(home);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify({ entries }, null, 2) + '\n', { mode: 0o600 });
  return p;
}
