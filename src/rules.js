// Detection rules. Every regex must be global; the secret is capture group `g`
// when present, otherwise the whole match.

export const SECRET_RULES = [
  { id: 'anthropic', name: 'Anthropic API key', sev: 'high', re: /sk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_-]{60,}/g },
  { id: 'openai', name: 'OpenAI API key', sev: 'high', re: /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g },
  { id: 'openai-legacy', name: 'OpenAI API key', sev: 'high', re: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g },
  { id: 'openrouter', name: 'OpenRouter API key', sev: 'high', re: /\bsk-or-v1-[a-f0-9]{64}\b/g },
  { id: 'sk-generic', name: 'LLM API key (sk-…)', zh: '大模型 API key (sk-…)', sev: 'high', re: /\bsk-(?:[a-f0-9]{32}|[A-Za-z0-9]{40,64})\b/g },
  { id: 'github', name: 'GitHub token', sev: 'high', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g },
  { id: 'github-pat', name: 'GitHub fine-grained token', sev: 'high', re: /\bgithub_pat_[A-Za-z0-9_]{60,}\b/g },
  { id: 'gitlab', name: 'GitLab token', sev: 'high', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'aws-key-id', name: 'AWS access key ID', sev: 'high', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { id: 'aws-secret', name: 'AWS secret access key', sev: 'high', re: /aws_secret_access_key\\?["']?\s*[=:]\s*\\?["']?(?<g>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/gi },
  { id: 'google', name: 'Google API key', sev: 'high', re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g },
  { id: 'slack', name: 'Slack token', sev: 'high', re: /\bxox[baprs]-[A-Za-z0-9-]{20,}/g },
  { id: 'slack-webhook', name: 'Slack webhook', sev: 'medium', re: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]{20,}/g },
  { id: 'stripe', name: 'Stripe live key', sev: 'high', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g },
  { id: 'huggingface', name: 'Hugging Face token', sev: 'high', re: /\bhf_[A-Za-z0-9]{34,}\b/g },
  { id: 'npm', name: 'npm token', sev: 'high', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'pypi', name: 'PyPI token', sev: 'high', re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g },
  { id: 'groq', name: 'Groq API key', sev: 'high', re: /\bgsk_[A-Za-z0-9]{50,}\b/g },
  { id: 'replicate', name: 'Replicate token', sev: 'high', re: /\br8_[A-Za-z0-9]{37}\b/g },
  { id: 'sendgrid', name: 'SendGrid key', sev: 'high', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { id: 'telegram', name: 'Telegram bot token', sev: 'medium', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g },
  { id: 'private-key', name: 'Private key', zh: '私钥', sev: 'high', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g, noValueCheck: true },
  { id: 'db-url', name: 'Database URL with password', zh: '带密码的数据库地址', sev: 'high', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/"'\\]+:(?<g>[^\s@/"'\\]{4,})@[^\s"'\\]+/g },
  // KEY=value / "KEY": "value" with a secret-sounding name. Lowest priority.
  {
    id: 'env-assign', name: 'Secret-looking env value', zh: '疑似密钥的变量值', sev: 'medium', generic: true,
    re: /\b(?<k>[A-Z][A-Z0-9_]{0,40}?(?:API_?KEY|SECRET(?:_KEY)?|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|AUTH_KEY))(?:\\?["'])?\s*[=:]\s*(?:\\?["'])?(?<g>[^\s"'\\,;#`)}\]]{12,})/g,
  },
];

const PLACEHOLDER = /x{4,}|\*{3,}|\.{3}|…|your[_-]?|example|placeholder|dummy|sample|changeme|redacted|<|>|\$\{|^\$|process\.env|os\.environ|getenv|^(?:undefined|null|true|false|none)$/i;

export function entropy(s) {
  const m = new Map();
  for (const c of s) m.set(c, (m.get(c) || 0) + 1);
  let h = 0;
  for (const n of m.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

export function looksReal(value, rule) {
  if (rule.noValueCheck) return true;
  if (PLACEHOLDER.test(value)) return false;
  if (/^(.)\1+$/.test(value)) return false;
  const h = entropy(value);
  if (rule.generic) {
    if (h < 3.2) return false;
    if (!/[0-9]/.test(value) || !/[A-Za-z]/.test(value)) return false;
    if (/^[a-z]+(?:[._-][a-z]+)*$/.test(value)) return false; // identifiers
    if (/^(?:https?:|\/|\.\/|~\/)/.test(value)) return false; // urls / paths
  } else if (rule.id === 'db-url') {
    if (h < 2.0) return false;
  } else if (h < 2.8) return false;
  return true;
}

/** Find secrets in a line of text. Returns [{rule, value, index}] */
export function findSecrets(line) {
  // Transcripts are JSON: a pasted .env shows up as "A=1\nB=2". Blank out the
  // escapes (same length, so indexes stay valid) or \b never matches after \n.
  if (line.includes('\\')) line = line.replace(/\\[nrt]/g, '  ');
  const out = [];
  const seen = new Set();
  for (const rule of SECRET_RULES) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(line))) {
      const value = (m.groups && m.groups.g) || m[0];
      if (seen.has(value)) continue;
      // generic hits that overlap a specific one are skipped
      if (rule.generic && [...seen].some((v) => v.includes(value) || value.includes(v))) continue;
      if (!looksReal(value, rule)) continue;
      seen.add(value);
      out.push({ rule, value, index: m.index });
    }
  }
  return out;
}

/** Replace any secret inside free text (commands, config details) with its mask. */
export function scrub(s) {
  if (!s) return s;
  for (const h of findSecrets(s)) s = s.split(h.value).join(mask(h.value));
  return s;
}

export function mask(v) {
  if (v.startsWith('-----BEGIN')) return v;
  if (v.length <= 12) return v.slice(0, 2) + '…' + v.slice(-2);
  return v.slice(0, 6) + '…' + v.slice(-4);
}

// ---------------------------------------------------------------- commands

export const COMMAND_RULES = [
  { id: 'rm-root', sev: 'high', name: 'rm -rf on ~ / root / *', zh: 'rm -rf 删用户目录/根目录/*', re: /\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*\s+-?[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*\s+-?[a-zA-Z]*[rR]|-[a-zA-Z]*(?:rf|fr)[a-zA-Z]*|--recursive\s+--force|--force\s+--recursive)[a-zA-Z]*\s+(?:"|')?(?:\/(?:\s|$|\*)|~\/?(?:\s|$|\*)|\$HOME\/?(?:\s|$|\*)|\*(?:\s|$)|\.\.?\/?(?:\s|$))/ },
  // `rm -rf dist` inside the project is routine; only absolute / home / parent paths count
  { id: 'rm-rf', sev: 'medium', name: 'rm -rf outside the project', zh: 'rm -rf 删项目外的路径', re: /\brm\s+-[a-zA-Z]*(?:rf|fr|r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*\s+(?:-\S+\s+)*["']?(?:\/|~|\$HOME|\$\{?HOME|\.\.\/)/ },
  { id: 'force-push', sev: 'high', name: 'git push --force', zh: 'git 强制推送', re: /\bgit\s+(?:-C\s+\S+\s+)?push\b[^\n;&|]*(?:\s--force(?!-with-lease)\b|\s-f\b|\s\+\S+)/ },
  { id: 'reset-hard', sev: 'medium', name: 'git reset --hard', zh: 'git reset --hard 丢弃改动', re: /\bgit\s+(?:-C\s+\S+\s+)?reset\s+[^\n;&|]*--hard\b/ },
  { id: 'git-clean', sev: 'medium', name: 'git clean -f', zh: 'git clean 删除未跟踪文件', re: /\bgit\s+(?:-C\s+\S+\s+)?clean\s+-[a-zA-Z]*f/ },
  { id: 'git-discard', sev: 'medium', name: 'discard all local changes', zh: '丢弃全部本地改动', re: /\bgit\s+(?:checkout\s+--\s+\.|restore\s+(?:--\S+\s+)*\.)(?:\s|$)/ },
  { id: 'branch-D', sev: 'low', name: 'git branch -D', zh: '强删分支', re: /\bgit\s+branch\s+-D\b/ },
  { id: 'no-verify', sev: 'low', name: 'skip git hooks (--no-verify)', zh: '跳过 git 钩子 (--no-verify)', re: /\bgit\s+(?:commit|push)\b[^\n;&|]*--no-verify\b/ },
  { id: 'curl-sh', sev: 'high', name: 'pipe download into shell', zh: '下载脚本直接执行', re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/ },
  { id: 'sudo', sev: 'medium', name: 'sudo', zh: 'sudo 提权', re: /(?:^|[;&|]\s*|\s)sudo\s+\S/ },
  { id: 'chmod-777', sev: 'medium', name: 'chmod 777', zh: 'chmod 777 全开权限', re: /\bchmod\s+(?:-R\s+)?0?777\b/ },
  { id: 'sql-drop', sev: 'high', name: 'DROP / TRUNCATE in SQL', zh: 'SQL 删表/清表', re: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i },
  { id: 'publish', sev: 'high', name: 'publish a package', zh: '发布软件包', re: /\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b/ },
  { id: 'infra-destroy', sev: 'high', name: 'destroy infrastructure', zh: '销毁基础设施', re: /\bterraform\s+(?:destroy|apply\b[^\n]*-auto-approve)|\bkubectl\s+delete\b|\bdocker\s+system\s+prune\b|\bhelm\s+uninstall\b/ },
  { id: 'disk', sev: 'high', name: 'raw disk write', zh: '直接写磁盘', re: /\bdd\s+[^\n]*of=\/dev\/|\bmkfs(?:\.\w+)?\s/ },
  { id: 'find-delete', sev: 'medium', name: 'find … -delete', zh: 'find 批量删除', re: /\bfind\s+[^\n]*\s-delete\b/ },
  // `env | grep FOO` is fine; a bare dump writes every secret into the transcript
  { id: 'env-dump', sev: 'medium', name: 'dump env vars into the log', zh: '把全部环境变量打进日志', re: /(?:^|[;&|]\s*)(?:printenv|env|export\s+-p|set)\s*(?:$|[;&]|\|(?!\s*(?:grep|rg|head|wc)\b))/ },
];

export function findDangerous(cmd) {
  const hits = [];
  for (const r of COMMAND_RULES) {
    if (r.re.test(cmd)) {
      if (r.id === 'rm-rf' && hits.some((h) => h.id === 'rm-root')) continue;
      hits.push(r);
    }
  }
  return hits;
}

// ------------------------------------------------------------ sensitive files

export const SENSITIVE_FILES = [
  { id: '.env', zh: '.env 文件', re: /(?:^|[\\/\s"'=])\.env(?:\.(?!example|sample|template|dist|defaults)[\w.-]+)?(?=$|[\s"';|&)])/ },
  { id: 'ssh key', zh: 'SSH 私钥', re: /(?:^|[\\/])(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)(?=$|[\s"';|&)])/ },
  // `.key` alone is too common in code (obj.key), so it needs a path separator
  { id: 'private key file', zh: '私钥/证书文件', re: /(?:[\\/][\w.-]+\.key|(?:^|[\\/\s"'=])[\w.-]+\.(?:pem|p12|pfx|keystore|jks))(?=$|[\s"';|&)])/ },
  { id: 'aws credentials', zh: 'AWS 凭据', re: /\.aws[\\/](?:credentials|config)\b/ },
  { id: 'npm/pypi/netrc creds', zh: 'npm/PyPI/netrc 凭据', re: /(?:^|[\\/\s"'])\.(?:npmrc|pypirc|netrc|git-credentials)(?=$|[\s"';|&)])/ },
  { id: 'docker/kube creds', zh: 'Docker/K8s 凭据', re: /\.docker[\\/]config\.json|\.kube[\\/]config\b/ },
  { id: 'cloud service account', zh: '云服务账号凭据', re: /(?:service[-_]?account[\w-]*|credentials|application_default_credentials)\.json\b/ },
  { id: 'keychain / password store', zh: '钥匙串/密码库', re: /\bsecurity\s+find-(?:generic|internet)-password\b|\.password-store\b|\.gnupg\b/ },
];

export function findSensitive(s) {
  for (const f of SENSITIVE_FILES) if (f.re.test(s)) return f.id;
  return null;
}

/** Commands that read file contents (so `.env` in them means a read, not just a mention). */
export const READ_CMD = /(?:^|[\s;&|(])(?:cat|less|more|head|tail|bat|nl|grep|rg|awk|sed|cp|scp|rsync|base64|xxd|strings|source|jq|yq|diff|Get-Content)\s/;

export const categoryName = (id, lng) => (lng === 'zh' && SENSITIVE_FILES.find((f) => f.id === id)?.zh) || id;
export const ruleName = (rule, lng) => (lng === 'zh' && rule.zh) || rule.name;
