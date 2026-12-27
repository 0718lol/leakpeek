import os from 'node:os';
import { mask, ruleName, categoryName } from './rules.js';

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));
export const C = { red: c('31'), yellow: c('33'), green: c('32'), dim: c('2'), bold: c('1'), cyan: c('36'), magenta: c('35') };

export const ORIGIN = {
  en: {
    pasted: 'you pasted it', 'tool-output': 'came back in tool output', 'tool-call': 'agent put it in a command',
    'agent-reply': 'agent echoed it', 'shell-env': 'shell env snapshot', 'file-backup': 'file backup',
    config: 'config file', log: 'debug log', transcript: 'transcript',
  },
  zh: {
    pasted: '你自己贴的', 'tool-output': '工具输出带出', 'tool-call': 'Agent 写进了命令',
    'agent-reply': 'Agent 回复里复述', 'shell-env': 'shell 环境快照', 'file-backup': '文件备份',
    config: '配置文件', log: '调试日志', transcript: '会话记录',
  },
};
export const originLabel = (o, lng) => (ORIGIN[lng] || ORIGIN.en)[o] || o;
export const configTitle = (x, lng) => (lng === 'zh' && x.titleZh) || x.title;

const T = {
  en: {
    scanned: 'scanned', agents: 'agents', files: 'files', none: 'No agent logs found.',
    secrets: '🔑 Secrets sitting in agent logs', commands: '🧨 Dangerous commands your agents ran',
    reads: '📂 Sensitive files your agents read', config: '⚙️  Risky agent settings',
    clean: 'nothing found', unique: 'unique', times: 'occurrences', more: 'more — use --all',
    score: 'Leak score', next: 'Next steps', ignored: 'ignored',
    rotate: 'Rotate every key above. It was already sent to the model provider; deleting the log does not un-send it.',
    redact: 'Scrub the copies on disk:', review: 'Review the settings flagged above.',
    fp: 'False positive? Hide it:', allgood: 'Looks clean. Keep it that way: npx leakpeek --since 7d in a weekly cron.',
    last: 'last', files_more: 'files',
  },
  zh: {
    scanned: '已扫描', agents: '个 Agent', files: '个文件', none: '没有找到任何 Agent 日志。',
    secrets: '🔑 躺在 Agent 日志里的密钥', commands: '🧨 Agent 执行过的危险命令',
    reads: '📂 Agent 读过的敏感文件', config: '⚙️  有风险的 Agent 配置',
    clean: '未发现', unique: '个不同密钥', times: '次出现', more: '条未显示，加 --all 查看全部',
    score: '泄露评分', next: '下一步', ignored: '已忽略',
    rotate: '轮换上面列出的每一个密钥。它们已经发给过模型服务商，删日志并不能撤回。',
    redact: '清理磁盘上的明文副本：', review: '检查上面标出的配置项。',
    fp: '有误报？隐藏它：', allgood: '很干净。建议每周跑一次：npx leakpeek --since 7d',
    last: '最近', files_more: '个文件',
  },
};

export function lang(opt) {
  if (opt) return opt.startsWith('zh') ? 'zh' : 'en';
  const l = process.env.LC_ALL || process.env.LC_MESSAGES || process.env.LANG || Intl.DateTimeFormat().resolvedOptions().locale || '';
  return /^zh/i.test(l) ? 'zh' : 'en';
}

let home = os.homedir();
export const setHome = (h) => { home = h.replace(/[\\/]+$/, ''); };
export const tilde = (p) => (p && home && p.startsWith(home) ? '~' + p.slice(home.length) : p);
export const scrubHome = (s) => (s && home ? s.split(home + '/').join('~/').split(home + '\\').join('~\\') : s);
const day = (t) => (t ? t.slice(0, 10) : '');
const sevTag = (s) => (s === 'high' ? C.red('HIGH') : s === 'medium' ? C.yellow('MED ') : C.dim('LOW '));
const width = (s) => [...String(s)].reduce((w, ch) => w + (/[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe4f\uff00-\uff60\uffe0-\uffe6]/.test(ch) ? 2 : 1), 0);
const pad = (s, n) => { s = String(s); const w = width(s); return w >= n ? s : s + ' '.repeat(n - w); };
const one = (s, n) => { s = s.replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

export function renderText(r, { all = false, lng = 'en', limit = 12 } = {}) {
  const t = T[lng] || T.en;
  const out = [];
  const L = (s = '') => out.push(s);
  const cap = (arr) => (all ? arr : arr.slice(0, limit));
  const rest = (arr) => { if (!all && arr.length > limit) L(C.dim(`   … ${arr.length - limit} ${t.more}`)); };

  const ign = r.stats.ignored ? ` · ${r.stats.ignored} ${t.ignored}` : '';
  L(C.bold('leakpeek') + C.dim(` · ${t.scanned} ${r.agents.length} ${t.agents} (${r.agents.map((a) => a.label).join(', ') || '-'}) · ${r.stats.files.toLocaleString()} ${t.files} · ${(r.stats.bytes / 1048576).toFixed(0)} MB · ${(r.durationMs / 1000).toFixed(1)}s${ign}`));
  if (!r.agents.length) { L(); L(t.none); return out.join('\n'); }
  L();

  const occ = r.secrets.reduce((n, s) => n + s.count, 0);
  L(C.bold(t.secrets) + C.dim(r.secrets.length ? `  ${r.secrets.length} ${t.unique}, ${occ} ${t.times}` : `  ${t.clean}`));
  for (const s of cap(r.secrets)) {
    const how = s.origins.map((o) => originLabel(o, lng)).join(', ');
    L(`  ${sevTag(s.sev)}  ${pad(ruleName(s.rule, lng), 28)} ${C.cyan(pad(mask(s.value), 18))} ${pad('×' + s.count, 5)} ${C.dim(`${s.agents.join(',')} · ${how} · ${t.last} ${day(s.lastTs)}`)}`);
    const f = s.files[0];
    L(C.dim(`        ${tilde(f.path)}:${f.lines[0]}${s.files.length > 1 ? `  (+${s.files.length - 1} ${t.files_more})` : ''}  #${s.fp}`));
  }
  rest(r.secrets);
  L();

  L(C.bold(t.commands) + C.dim(r.commands.length ? `  ${r.commands.length}` : `  ${t.clean}`));
  for (const x of cap(r.commands)) {
    L(`  ${sevTag(x.sev)}  ${pad(ruleName(x.rule, lng), 28)} ${one(scrubHome(x.command), 60)}`);
    L(C.dim(`        ${x.agents.join(',')}${x.projects[0] ? ' · ' + tilde(x.projects[0]) : ''} · ${day(x.lastTs)}${x.count > 1 ? ` · ×${x.count}` : ''}  #${x.rule.id}`));
  }
  rest(r.commands);
  L();

  L(C.bold(t.reads) + C.dim(r.reads.length ? `  ${r.reads.length}` : `  ${t.clean}`));
  for (const x of cap(r.reads)) {
    L(`  ${pad(categoryName(x.category, lng), 22)} ${one(scrubHome(x.target), 64)} ${C.dim(`×${x.count} · ${x.agents.join(',')} · ${day(x.lastTs)}`)}`);
  }
  rest(r.reads);
  L();

  L(C.bold(t.config) + C.dim(r.config.length ? `  ${r.config.length}` : `  ${t.clean}`));
  for (const x of cap(r.config)) {
    L(`  ${sevTag(x.sev)}  ${configTitle(x, lng)}`);
    L(C.dim(`        ${tilde(x.file)} · ${one(scrubHome(x.detail), 90)}  #${x.id}`));
  }
  rest(r.config);
  L();

  const col = r.score >= 75 ? C.green : r.score >= 50 ? C.yellow : C.red;
  L(`${C.bold(t.score)}: ${col(C.bold(`${r.score}/100 (${r.grade})`))}`);
  const steps = [];
  if (r.secrets.length) {
    steps.push(t.rotate);
    if (r.secrets.some((s) => s.files.some((f) => f.kind === 'log'))) steps.push(`${t.redact} ${C.cyan('npx leakpeek redact')}`);
  }
  if (r.config.length) steps.push(t.review);
  if (r.secrets.length || r.commands.length || r.config.length) steps.push(`${t.fp} ${C.cyan('npx leakpeek ignore <#id>')}`);
  if (!steps.length) steps.push(t.allgood);
  L(C.bold(t.next) + ':');
  steps.forEach((s, i) => L(`  ${i + 1}. ${s}`));
  return out.join('\n');
}

/** JSON-safe result: never prints the raw secret. */
export function toJSON(r) {
  return {
    ...r,
    secrets: r.secrets.map(({ value, rule, ...s }) => ({ ...s, rule: rule.id, name: rule.name, masked: mask(value) })),
    commands: r.commands.map(({ rule, ...x }) => ({ ...x, rule: rule.id, name: rule.name })),
  };
}
