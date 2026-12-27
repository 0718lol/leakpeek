// Generate a large fake ~/.claude and time a scan:  node scripts/bench.mjs [files=8]
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { scan } from '../src/scan.js';

const nFiles = Number(process.argv[2] || 8);
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'lpbench-'));
const dir = path.join(home, '.claude/projects/-x');
fs.mkdirSync(dir, { recursive: true });
const words = 'the quick brown fox implements a REST API with TOKEN_COUNT and MAX_TOKENS settings in TypeScript; AUTH_HEADER handling, PASSWORD_MIN_LENGTH=12. '.repeat(20);
const img = 'data:image/png;base64,' + Buffer.from(Array.from({ length: 300000 }, (_, i) => (i * 7919 + (i >> 3)) % 256)).toString('base64');
const lines = [];
for (let i = 0; i < 4000; i++) {
  lines.push(JSON.stringify({ type: 'assistant', cwd: '/x', timestamp: '2026-12-01T00:00:00Z', message: { content: [{ type: 'tool_use', name: 'Bash', input: { command: 'npm test && git status' } }] } }));
  lines.push(JSON.stringify({ type: 'user', message: { content: [{ type: 'tool_result', content: words.repeat(5) }] } }));
  if (i % 100 === 0) lines.push(JSON.stringify({ type: 'user', message: { content: [{ type: 'image', source: { data: img } }] } }));
}
const s = lines.join('\n');
for (let f = 0; f < nFiles; f++) fs.writeFileSync(path.join(dir, `s${f}.jsonl`), s);

const t0 = Date.now();
const r = await scan({ home });
const ms = Date.now() - t0;
console.log(`${(r.stats.bytes / 1048576).toFixed(0)} MB, ${r.stats.lines} lines in ${ms} ms → ${((r.stats.bytes / 1048576) / (ms / 1000)).toFixed(0)} MB/s; secrets=${r.secrets.length} commands=${r.commands.length}`);
fs.rmSync(home, { recursive: true, force: true });
