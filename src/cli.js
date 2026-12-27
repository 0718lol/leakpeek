import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scan } from './scan.js';
import { renderText, toJSON, lang, C, tilde, setHome } from './report.js';
import { renderHtml } from './html.js';
import { plan, redactFile } from './redact.js';
import { AGENTS } from './sources.js';
import { SECRET_RULES, COMMAND_RULES, SENSITIVE_FILES, mask } from './rules.js';
import { CONFIG_RULES } from './config-audit.js';
import { loadIgnore, saveIgnore } from './ignore.js';

const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const HELP = `leakpeek ${pkg.version} — peek at what your AI coding agents leaked

Usage
  npx leakpeek                     scan every agent on this machine
  npx leakpeek redact              show which log files would be scrubbed
  npx leakpeek redact --yes        replace leaked secrets in logs with [REDACTED:…]
  npx leakpeek ignore <id>...      hide a finding: a secret's #fingerprint or a rule id
  npx leakpeek ignore              list what is ignored
  npx leakpeek unignore <id>...    show it again
  npx leakpeek rules               list detection rules (ids usable with ignore)

Options
  --agent <ids>      only these agents: ${AGENTS.map((a) => a.id).join(',')}
  --since <when>     only logs modified since 7d / 24h / 2026-12-01
  --path <dir>       also scan this directory (repeatable)
  --json             machine-readable output (secrets masked)
  --html [file]      write a shareable HTML report (default leakpeek-report.html)
  --theme <t>        HTML theme: light (default) | dark | auto
  --all              do not truncate lists
  --fail-on <sev>    exit 1 if a finding at high|medium|low or above exists
  --lang <en|zh>     output language (default: from $LANG)
  --home <dir>       pretend this is the home directory
  --no-ignore        report everything, even ignored findings
  --force            redact: also rewrite logs modified in the last 2 minutes
  --note <text>      ignore: remember why
  -v, --version      print version
  -h, --help         show this help

Everything runs locally. Nothing is uploaded. Raw secret values are never printed.`;

function parseArgs(argv) {
  const o = { cmd: 'scan', agent: null, since: 0, paths: [], json: false, html: null, theme: 'light', all: false, yes: false, failOn: null, lang: null, home: null, noIgnore: false, force: false, note: '', args: [] };
  const a = [...argv];
  if (a[0] && !a[0].startsWith('-')) o.cmd = a.shift();
  while (a.length) {
    const k = a.shift();
    if (!k.startsWith('-') && ['ignore', 'unignore'].includes(o.cmd)) { o.args.push(k.replace(/^#/, '')); continue; }
    const val = () => { const v = a.shift(); if (v === undefined) throw new Error(`${k} needs a value`); return v; };
    switch (k) {
      case '--agent': case '--agents': case '-a': o.agent = val().split(',').map((s) => s.trim()).filter(Boolean); break;
      case '--since': o.since = parseSince(val()); break;
      case '--path': case '-p': o.paths.push(val()); break;
      case '--json': o.json = true; break;
      case '--html': o.html = a[0] && !a[0].startsWith('-') ? a.shift() : 'leakpeek-report.html'; break;
      case '--all': o.all = true; break;
      case '--theme': o.theme = val(); break;
      case '--yes': case '-y': o.yes = true; break;
      case '--fail-on': o.failOn = val(); break;
      case '--lang': o.lang = val(); break;
      case '--home': o.home = val(); break;
      case '--no-ignore': o.noIgnore = true; break;
      case '--force': o.force = true; break;
      case '--note': o.note = val(); break;
      case '-v': case '--version': o.cmd = 'version'; break;
      case '-h': case '--help': o.cmd = 'help'; break;
      default: throw new Error(`unknown option ${k}`);
    }
  }
  return o;
}

export function parseSince(s) {
  const m = /^(\d+)\s*([dhwm])$/.exec(s);
  if (m) return Date.now() - Number(m[1]) * { h: 3600e3, d: 86400e3, w: 7 * 86400e3, m: 30 * 86400e3 }[m[2]];
  const t = Date.parse(s);
  if (Number.isNaN(t)) throw new Error(`bad --since value: ${s}`);
  return t;
}

const SEV = { low: 1, medium: 2, high: 3 };

export async function main(argv) {
  let o;
  try { o = parseArgs(argv); } catch (e) { console.error(`leakpeek: ${e.message}\n\n${HELP}`); return 2; }
  if (o.cmd === 'help') { console.log(HELP); return 0; }
  if (o.cmd === 'version') { console.log(pkg.version); return 0; }
  if (o.cmd === 'rules') { printRules(); return 0; }
  if (!['scan', 'redact', 'ignore', 'unignore'].includes(o.cmd)) { console.error(`leakpeek: unknown command "${o.cmd}"\n\n${HELP}`); return 2; }

  const home = path.resolve(o.home || process.env.LEAKPEEK_HOME || os.homedir());
  setHome(home);
  const lng = lang(o.lang);
  if (o.cmd === 'ignore' || o.cmd === 'unignore') return ignoreCmd(home, o, lng);
  const ign = o.noIgnore ? new Set() : loadIgnore(home).ids;
  const tty = process.stderr.isTTY && !o.json;
  const result = await scan({
    home, only: o.agent, since: o.since, extraPaths: o.paths, ignore: ign,
    onProgress: tty ? (i, n) => { if (i % 25 === 0 || i === n) process.stderr.write(`\r${C.dim(`scanning ${i}/${n} files…`)}`); } : null,
  });
  if (tty) process.stderr.write('\r\x1b[K');

  if (o.cmd === 'redact') return redact(result, o, lng);

  if (o.json) console.log(JSON.stringify(toJSON(result), null, 2));
  else console.log(renderText(result, { all: o.all, lng }));
  if (o.html) {
    fs.writeFileSync(o.html, renderHtml(result, { lng, theme: o.theme }));
    if (!o.json) console.log(C.dim(`\nHTML report → ${path.resolve(o.html)}`));
  }
  if (o.failOn) {
    const min = SEV[o.failOn] ?? 1;
    const worst = Math.max(0, ...[...result.secrets, ...result.commands, ...result.config].map((x) => SEV[x.sev] || 0));
    if (worst >= min) return 1;
  }
  return 0;
}

function redact(result, o, lng) {
  const zh = lng === 'zh';
  const files = plan(result);
  if (!files.length) {
    console.log(zh ? '日志里没有需要清理的密钥。' : 'No secrets in agent logs to scrub.');
    return 0;
  }
  const total = files.reduce((n, f) => n + f.count, 0);
  console.log(C.bold(zh ? `${files.length} 个日志文件里有 ${total} 处明文密钥：` : `${total} secret occurrences in ${files.length} log files:`));
  for (const f of files.slice(0, o.all ? Infinity : 20)) {
    console.log(`  ${C.cyan('×' + f.count)}  ${tilde(f.path)}  ${C.dim(f.secrets.map((s) => mask(s.value)).join(' '))}`);
  }
  if (!o.all && files.length > 20) console.log(C.dim(`  … ${files.length - 20} more`));
  const cfg = result.secrets.filter((s) => s.files.some((f) => f.kind === 'config'));
  if (cfg.length) console.log(C.yellow(zh ? `\n另有 ${cfg.length} 个密钥在配置文件里，不会自动改动：请轮换后改用环境变量或钥匙串。` : `\n${cfg.length} secrets live in config files; those are left alone. Rotate them and move them to env vars / a keychain.`));
  if (!o.yes) {
    console.log(`\n${zh ? '这是预演，没有改动任何文件。确认后运行：' : 'Dry run, nothing changed. To scrub them run:'} ${C.cyan('npx leakpeek redact --yes')}`);
    console.log(C.dim(zh ? '提示：先退出正在运行的 Agent 会话。脱敏只清理本地副本，密钥本身仍需轮换。' : 'Tip: quit running agent sessions first. Scrubbing only removes local copies; rotate the keys anyway.'));
    return 0;
  }
  let n = 0, failed = 0, done = 0;
  const busy = [];
  for (const f of files) {
    // a session still being written would race with us and could lose its last lines
    if (!o.force && isBusy(f.path)) { busy.push(f); continue; }
    try { n += redactFile(f); done++; } catch (e) { failed++; console.error(C.red(`  ✗ ${tilde(f.path)}: ${e.message}`)); }
  }
  if (done || !busy.length) console.log(C.green(zh ? `\n✓ 已替换 ${n} 处，涉及 ${done} 个文件。别忘了轮换密钥。` : `\n✓ Replaced ${n} occurrences in ${done} files. Now rotate those keys.`));
  else console.log('');
  if (busy.length) {
    console.log(C.yellow(zh ? `跳过了 ${busy.length} 个 2 分钟内还在写入的会话文件（可能有 Agent 正在运行）。退出会话后重试，或加 --force。` : `Skipped ${busy.length} files written in the last 2 minutes (an agent may be running). Quit it and retry, or add --force.`));
    for (const f of busy) console.log(C.dim(`  ${tilde(f.path)}`));
  }
  return failed ? 1 : 0;
}

function isBusy(p) {
  try { return Date.now() - fs.statSync(p).mtimeMs < 120e3; } catch { return false; }
}

function ignoreCmd(home, o, lng) {
  const zh = lng === 'zh';
  const cur = loadIgnore(home);
  if (!o.args.length) {
    if (!cur.entries.length) console.log(zh ? `忽略列表为空（${tilde(cur.path)}）` : `Nothing ignored (${tilde(cur.path)})`);
    for (const e of cur.entries) console.log(`  ${C.cyan(e.id.padEnd(22))} ${C.dim(e.added?.slice(0, 10) || '')} ${e.note || ''}`);
    return 0;
  }
  const known = new Set([...SECRET_RULES.map((r) => r.id), ...COMMAND_RULES.map((r) => r.id), ...SENSITIVE_FILES.map((r) => r.id), ...Object.keys(CONFIG_RULES)]);
  let entries = cur.entries;
  if (o.cmd === 'unignore') {
    const before = entries.length;
    entries = entries.filter((e) => !o.args.includes(e.id));
    saveIgnore(home, entries);
    console.log(zh ? `已恢复 ${before - entries.length} 项` : `Removed ${before - entries.length} entries`);
    return 0;
  }
  for (const id of o.args) {
    if (!/^[0-9a-f]{10}$/.test(id) && !known.has(id)) {
      console.error(C.red(zh ? `不认识的 id：${id}（应为密钥的 10 位 #指纹，或 leakpeek rules 里的规则 id）` : `Unknown id: ${id} (expected a secret's 10-char #fingerprint or a rule id from \`leakpeek rules\`)`));
      return 2;
    }
    if (!entries.some((e) => e.id === id)) entries.push({ id, note: o.note || undefined, added: new Date().toISOString() });
  }
  const p = saveIgnore(home, entries);
  console.log(C.green(zh ? `✓ 已忽略 ${o.args.join(', ')}（保存在 ${tilde(p)}）` : `✓ Ignored ${o.args.join(', ')} (saved to ${tilde(p)})`));
  return 0;
}

function printRules() {
  console.log(C.bold('Secrets'));
  for (const r of SECRET_RULES) console.log(`  ${r.sev.padEnd(6)} ${r.id.padEnd(14)} ${r.name}`);
  console.log(C.bold('\nDangerous commands'));
  for (const r of COMMAND_RULES) console.log(`  ${r.sev.padEnd(6)} ${r.id.padEnd(14)} ${r.name}`);
  console.log(C.bold('\nSensitive files'));
  for (const r of SENSITIVE_FILES) console.log(`  ${r.id}`);
  console.log(C.bold('\nRisky settings'));
  for (const [id, [sev, name]] of Object.entries(CONFIG_RULES)) console.log(`  ${sev.padEnd(6)} ${id.padEnd(18)} ${name}`);
  console.log(C.bold('\nAgents'));
  for (const a of AGENTS) console.log(`  ${a.id.padEnd(10)} ${a.label}`);
}
