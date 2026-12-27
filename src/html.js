import { mask, ruleName, categoryName } from './rules.js';
import { tilde, scrubHome, originLabel, configTitle } from './report.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
const day = (t) => (t ? t.slice(0, 10) : '');
const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

const AGENT_COLOR = {
  claude: '#d97757', codex: '#10a37f', gemini: '#4285f4', copilot: '#8957e5',
  opencode: '#f59e0b', cursor: '#111827', qwen: '#615ced', windsurf: '#0ea5a4', custom: '#64748b',
};

const T = {
  en: {
    title: 'leakpeek report', tagline: 'What your AI coding agents leaked', files: 'files', scanned: 'Scanned',
    score: 'Leak score', grades: { A: 'Looking clean', B: 'Minor issues', C: 'Needs attention', D: 'Leaky', F: 'Act now' },
    secrets: 'Secrets in agent logs', commands: 'Dangerous commands run', reads: 'Sensitive files read', config: 'Risky settings',
    copies: 'copies', none: { secrets: 'No secrets found in agent logs', commands: 'No dangerous commands', reads: 'No sensitive file reads', config: 'No risky settings' },
    sev: { high: 'High', medium: 'Medium', low: 'Low' }, last: 'last seen', times: '×',
    next: 'What to do next',
    steps: ['Rotate every key listed above — it was already sent to the model provider.', 'Scrub the local copies: <code>npx leakpeek redact --yes</code>', 'Tighten the settings flagged above.'],
    foot: 'Values are masked. Everything ran locally — nothing left this machine.',
  },
  zh: {
    title: 'leakpeek 报告', tagline: '看看你的 AI 编程 Agent 泄露了什么', files: '个文件', scanned: '扫描于',
    score: '泄露评分', grades: { A: '很干净', B: '小问题', C: '需要处理', D: '漏得厉害', F: '马上处理' },
    secrets: '日志里的密钥', commands: '执行过的危险命令', reads: '读过的敏感文件', config: '有风险的配置',
    copies: '处副本', none: { secrets: '日志里没有发现密钥', commands: '没有危险命令', reads: '没有读取敏感文件', config: '配置没有风险' },
    sev: { high: '高危', medium: '中危', low: '低危' }, last: '最近', times: '×',
    next: '下一步',
    steps: ['轮换上面列出的每一个密钥：它们已经发给过模型服务商。', '清理本地明文副本：<code>npx leakpeek redact --yes</code>', '收紧上面标出的配置项。'],
    foot: '所有密钥均已打码。全程本地运行，没有任何数据离开这台电脑。',
  },
};

const agentChips = (ids) => ids.map((a) => `<span class="chip" style="--c:${AGENT_COLOR[a] || '#64748b'}">${esc(a)}</span>`).join('');
const pill = (s, t) => `<span class="pill ${s}">${esc(t.sev[s])}</span>`;

function section(icon, tone, title, count, rows, empty) {
  const body = rows.length ? `<ul class="rows">${rows.join('')}</ul>` : `<div class="empty"><span>✓</span>${esc(empty)}</div>`;
  return `<section class="panel"><header><span class="icon ${tone}">${icon}</span><h2>${esc(title)}</h2><span class="count ${rows.length ? tone : 'ok'}">${count}</span></header>${body}</section>`;
}

export function renderHtml(r, { lng = 'en', theme = 'light' } = {}) {
  const t = T[lng] || T.en;
  const occ = r.secrets.reduce((n, s) => n + s.count, 0);
  const tone = r.score >= 75 ? 'good' : r.score >= 50 ? 'warn' : 'bad';
  const ringColor = { good: '#22c55e', warn: '#f59e0b', bad: '#ef4444' }[tone];
  const C = 2 * Math.PI * 52;

  const secrets = r.secrets.map((s) => `<li>${pill(s.sev, t)}<div class="main"><div class="line"><b>${esc(ruleName(s.rule, lng))}</b><code class="val">${esc(mask(s.value))}</code><span class="times">${t.times}${s.count}</span></div><div class="meta">${agentChips(s.agents)}${s.origins.map((o) => `<span class="origin ${o}">${esc(originLabel(o, lng))}</span>`).join('')}<span class="path">${esc(tilde(s.files[0].path))}:${s.files[0].lines[0]}${s.files.length > 1 ? ` <em>+${s.files.length - 1}</em>` : ''}</span><span class="fp">#${s.fp}</span></div></div><time>${day(s.lastTs)}</time></li>`);
  const commands = r.commands.map((x) => `<li>${pill(x.sev, t)}<div class="main"><div class="line"><b>${esc(ruleName(x.rule, lng))}</b>${x.count > 1 ? `<span class="times">${t.times}${x.count}</span>` : ''}</div><pre class="cmd">$ ${esc(scrubHome(cut(x.command, 240)))}</pre><div class="meta">${agentChips(x.agents)}${x.projects[0] ? `<span class="path">${esc(tilde(x.projects[0]))}</span>` : ''}</div></div><time>${day(x.lastTs)}</time></li>`);
  const reads = r.reads.map((x) => `<li><span class="pill file">${esc(categoryName(x.category, lng))}</span><div class="main"><code class="target">${esc(scrubHome(x.target))}</code><div class="meta">${agentChips(x.agents)}<span class="times">${t.times}${x.count}</span></div></div><time>${day(x.lastTs)}</time></li>`);
  const config = r.config.map((x) => `<li>${pill(x.sev, t)}<div class="main"><div class="line"><b>${esc(configTitle(x, lng))}</b></div><code class="target">${esc(scrubHome(x.detail))}</code><div class="meta">${agentChips([x.agent])}<span class="path">${esc(tilde(x.file))}</span></div></div></li>`);

  const steps = [];
  if (r.secrets.length) steps.push(t.steps[0], t.steps[1]);
  if (r.config.length) steps.push(t.steps[2]);

  const stat = (icon, cls, n, label) => `<div class="stat ${n ? cls : 'zero'}"><span class="icon ${cls}">${icon}</span><div><b>${n}</b><small>${esc(label)}</small></div></div>`;

  return `<!doctype html><html lang="${lng === 'zh' ? 'zh-CN' : 'en'}" class="${theme === 'dark' ? 'dark' : theme === 'auto' ? 'auto' : ''}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(t.title)}</title><style>
:root{--bg:#f4f6fb;--panel:#fff;--text:#0f172a;--muted:#64748b;--line:#eef1f6;--soft:#f8fafc;--code:#4f46e5;--shadow:0 1px 2px rgba(15,23,42,.04),0 8px 24px rgba(15,23,42,.06)}
.dark{--bg:#0b1020;--panel:#131a2e;--text:#e2e8f0;--muted:#94a3b8;--line:#1e293b;--soft:#0f172a;--code:#a5b4fc;--shadow:0 8px 24px rgba(0,0,0,.35)}
@media (prefers-color-scheme:dark){.auto{--bg:#0b1020;--panel:#131a2e;--text:#e2e8f0;--muted:#94a3b8;--line:#1e293b;--soft:#0f172a;--code:#a5b4fc;--shadow:0 8px 24px rgba(0,0,0,.35)}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 22px 40px}
.hero{position:relative;overflow:hidden;border-radius:22px;padding:30px 34px;color:#fff;background:linear-gradient(120deg,#6366f1 0%,#8b5cf6 45%,#ec4899 100%);box-shadow:0 18px 40px rgba(99,102,241,.28);display:flex;align-items:center;gap:28px}
.hero:before,.hero:after{content:"";position:absolute;border-radius:50%;background:rgba(255,255,255,.12)}.hero:before{width:260px;height:260px;right:-60px;top:-110px}.hero:after{width:160px;height:160px;right:180px;bottom:-90px}
.hero .txt{flex:1;position:relative;z-index:1}.brand{display:flex;align-items:center;gap:10px;font-size:28px;font-weight:800;letter-spacing:-.02em}.brand i{font-style:normal;background:rgba(255,255,255,.2);border-radius:12px;width:44px;height:44px;display:grid;place-items:center;font-size:22px}
.hero p{margin:6px 0 14px;font-size:16px;opacity:.92}.hero .chips{display:flex;flex-wrap:wrap;gap:6px}.hero .chips span{background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.25);padding:3px 10px;border-radius:999px;font-size:12px}
.hero .sub{margin-top:12px;font-size:12px;opacity:.8}
.ring{position:relative;z-index:1;width:168px;height:168px;flex:none;background:rgba(255,255,255,.95);border-radius:50%;display:grid;place-items:center;box-shadow:0 10px 30px rgba(0,0,0,.15)}
.ring svg{position:absolute;inset:8px;transform:rotate(-90deg)}.ring .n{text-align:center;color:#0f172a;line-height:1.1}.ring .n b{font-size:38px;font-weight:800;color:${ringColor}}.ring .n small{display:block;font-size:11px;color:#64748b;margin-top:2px}.ring .n em{display:inline-block;margin-top:5px;font-style:normal;font-size:10.5px;font-weight:700;color:#fff;background:${ringColor};padding:1px 7px;border-radius:999px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:20px 0 6px}
.stat{background:var(--panel);border-radius:16px;padding:16px 18px;display:flex;align-items:center;gap:14px;box-shadow:var(--shadow)}.stat b{font-size:26px;font-weight:800;display:block;line-height:1.1}.stat small{color:var(--muted);font-size:12px}.stat.zero b{color:var(--muted)}
.icon{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;font-size:19px;flex:none}
.icon.red{background:#fee2e2}.icon.orange{background:#ffedd5}.icon.blue{background:#dbeafe}.icon.violet{background:#ede9fe}
.dark .icon.red{background:#3b1219}.dark .icon.orange{background:#3a2210}.dark .icon.blue{background:#10264a}.dark .icon.violet{background:#25174a}
.panel{background:var(--panel);border-radius:18px;margin-top:18px;box-shadow:var(--shadow);overflow:hidden}
.panel header{display:flex;align-items:center;gap:12px;padding:16px 20px;border-bottom:1px solid var(--line)}.panel h2{margin:0;font-size:16px;flex:1}
.count{min-width:28px;text-align:center;font-weight:700;font-size:13px;padding:2px 10px;border-radius:999px}.count.red{background:#fee2e2;color:#b91c1c}.count.orange{background:#ffedd5;color:#c2410c}.count.blue{background:#dbeafe;color:#1d4ed8}.count.violet{background:#ede9fe;color:#6d28d9}.count.ok{background:#dcfce7;color:#15803d}
.rows{list-style:none;margin:0;padding:0}.rows li{display:flex;gap:14px;align-items:flex-start;padding:14px 20px;border-bottom:1px solid var(--line)}.rows li:last-child{border-bottom:0}.rows li:hover{background:var(--soft)}
.main{flex:1;min-width:0}.line{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.line b{font-weight:600}
.pill{flex:none;font-size:11px;font-weight:700;padding:3px 9px;border-radius:999px;margin-top:1px;min-width:46px;text-align:center}
.pill.high{background:#fee2e2;color:#b91c1c}.pill.medium{background:#fef3c7;color:#b45309}.pill.low{background:#f1f5f9;color:#475569}.pill.file{background:#dbeafe;color:#1d4ed8;min-width:0}
.dark .pill.high{background:#450a0a;color:#fca5a5}.dark .pill.medium{background:#451a03;color:#fcd34d}.dark .pill.low{background:#1e293b;color:#cbd5e1}.dark .pill.file{background:#172554;color:#93c5fd}
code,pre{font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.val{background:#eef2ff;color:var(--code);padding:2px 8px;border-radius:7px}.dark .val{background:#1e1b4b}
.target{display:inline-block;margin-top:4px;color:var(--code);word-break:break-all}
.cmd{margin:8px 0 2px;background:#0f172a;color:#e2e8f0;padding:9px 12px;border-radius:10px;white-space:pre-wrap;word-break:break-all}
.meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:6px;font-size:12px;color:var(--muted)}.path{word-break:break-all}.meta em{font-style:normal;background:var(--soft);border:1px solid var(--line);padding:0 6px;border-radius:6px}
.chip{font-size:11px;font-weight:600;color:var(--c);background:color-mix(in srgb,var(--c) 12%,transparent);padding:1px 8px;border-radius:999px}
.times{font-size:12px;color:var(--muted);font-weight:600}
.origin{font-size:11px;font-weight:600;padding:1px 8px;border-radius:6px;background:var(--soft);border:1px solid var(--line);color:var(--text)}.origin.pasted{background:#fef3c7;border-color:#fde68a;color:#92400e}.origin.tool-output{background:#e0f2fe;border-color:#bae6fd;color:#075985}.origin.tool-call{background:#fce7f3;border-color:#fbcfe8;color:#9d174d}
.dark .origin.pasted{background:#422006;border-color:#713f12;color:#fde68a}.dark .origin.tool-output{background:#082f49;border-color:#0c4a6e;color:#bae6fd}.dark .origin.tool-call{background:#500724;border-color:#831843;color:#fbcfe8}
.fp{margin-left:auto;font:11px ui-monospace,Menlo,monospace;color:var(--muted);opacity:.7}
time{flex:none;font-size:12px;color:var(--muted);margin-top:2px}
.empty{display:flex;align-items:center;gap:10px;padding:18px 20px;color:#15803d}.empty span{width:24px;height:24px;border-radius:50%;background:#dcfce7;display:grid;place-items:center;font-weight:700}
.next{margin-top:18px;border-radius:18px;padding:18px 22px;background:linear-gradient(120deg,#eef2ff,#fdf2f8);border:1px solid #e0e7ff}.dark .next{background:linear-gradient(120deg,#1e1b4b,#3b0a2a);border-color:#312e81}
.next h3{margin:0 0 8px;font-size:15px}.next ol{margin:0;padding-left:20px}.next li{margin:4px 0}.next code{background:var(--panel);padding:1px 6px;border-radius:6px;color:var(--code)}
footer{text-align:center;color:var(--muted);font-size:12px;margin-top:26px}footer a{color:#6366f1;text-decoration:none;font-weight:600}
@media (max-width:760px){.hero{flex-direction:column;align-items:flex-start}.stats{grid-template-columns:repeat(2,1fr)}}
</style></head><body><main>
<div class="hero"><div class="txt"><div class="brand"><i>🔍</i>leakpeek</div><p>${esc(t.tagline)}</p>
<div class="chips">${r.agents.map((a) => `<span>${esc(a.label)}</span>`).join('')}</div>
<div class="sub">${esc(t.scanned)} ${esc(r.scannedAt.slice(0, 16).replace('T', ' '))} UTC · ${r.stats.files.toLocaleString()} ${esc(t.files)} · ${(r.stats.bytes / 1048576).toFixed(1)} MB</div></div>
<div class="ring"><svg viewBox="0 0 128 128"><circle cx="64" cy="64" r="52" fill="none" stroke="#eef1f6" stroke-width="12"/><circle cx="64" cy="64" r="52" fill="none" stroke="${ringColor}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${((Math.max(r.score, 2) / 100) * C).toFixed(1)} ${C.toFixed(1)}"/></svg>
<div class="n"><b>${r.score}</b><small>${esc(t.score)}</small><em>${r.grade} · ${esc(t.grades[r.grade])}</em></div></div></div>
<div class="stats">${stat('🔑', 'red', r.secrets.length, `${t.secrets} · ${occ} ${t.copies}`)}${stat('🧨', 'orange', r.commands.length, t.commands)}${stat('📂', 'blue', r.reads.length, t.reads)}${stat('⚙️', 'violet', r.config.length, t.config)}</div>
${section('🔑', 'red', t.secrets, r.secrets.length, secrets, t.none.secrets)}
${section('🧨', 'orange', t.commands, r.commands.length, commands, t.none.commands)}
${section('📂', 'blue', t.reads, r.reads.length, reads, t.none.reads)}
${section('⚙️', 'violet', t.config, r.config.length, config, t.none.config)}
${steps.length ? `<div class="next"><h3>✨ ${esc(t.next)}</h3><ol>${steps.map((s) => `<li>${s}</li>`).join('')}</ol></div>` : ''}
<footer>${esc(t.foot)} · <a href="https://github.com/0718lol/leakpeek">leakpeek</a></footer>
</main></body></html>`;
}
