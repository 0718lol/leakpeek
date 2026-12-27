// Risky settings in agent config files.

const SHELL_ANY = /^(?:Bash|Shell|run_shell_command|shell)(?:\((?:\*|:\*|\*\*)?\))?$/;
const SHELL_RISKY = /^(?:Bash|Shell)\((?:rm|sudo|curl|wget|git push|git reset|chmod|docker|kubectl|terraform|npm publish|python|node|bash|sh|eval)[\s:*]/;
const FLAG_KEY = /^(?:yolo|yoloMode|bypassPermissions|dangerously\w*|skipDangerous\w*|autoApprove|auto_approve|alwaysAllow|allowAll\w*|allow_all\w*|autoAccept)$/i;

function issue(sev, title, file, detail) { return { sev, title, file, detail }; }

function walkJson(o, fn, p = []) {
  if (!o || typeof o !== 'object') return;
  for (const [k, v] of Object.entries(o)) {
    fn(k, v, p);
    if (v && typeof v === 'object') walkJson(v, fn, [...p, k]);
  }
}

export function auditConfig(file, text) {
  const out = [];
  const cwds = [];
  const base = file.path.split(/[\\/]/).pop();

  if (/\.toml/.test(base)) {
    const approval = text.match(/^\s*approval_policy\s*=\s*"([^"]+)"/m)?.[1];
    const sandbox = text.match(/^\s*sandbox_mode\s*=\s*"([^"]+)"/m)?.[1];
    if (approval === 'never' && sandbox === 'danger-full-access') {
      out.push(issue('high', 'Codex runs any command without asking, outside the sandbox', file, 'approval_policy="never" + sandbox_mode="danger-full-access"'));
    } else if (sandbox === 'danger-full-access') {
      out.push(issue('medium', 'Codex sandbox disabled', file, 'sandbox_mode="danger-full-access"'));
    } else if (approval === 'never') {
      out.push(issue('low', 'Codex never asks for approval', file, 'approval_policy="never"'));
    }
    for (const m of text.matchAll(/^\s*\[projects\."([^"]+)"\]/gm)) cwds.push(m[1]);
    return { issues: out, cwds };
  }

  let json;
  try { json = JSON.parse(text.replace(/^\s*\/\/.*$/gm, '')); } catch { return { issues: out, cwds }; }

  const checkAllow = (list, where) => {
    if (!Array.isArray(list)) return;
    for (const r of list) {
      if (typeof r !== 'string') continue;
      if (SHELL_ANY.test(r)) out.push(issue('high', 'Any shell command is pre-approved', file, `${where}: "${r}"`));
      else if (SHELL_RISKY.test(r)) out.push(issue('medium', 'Risky command family pre-approved', file, `${where}: "${r}"`));
    }
  };

  checkAllow(json?.permissions?.allow, 'permissions.allow');
  if (json?.permissions?.defaultMode === 'bypassPermissions') {
    out.push(issue('high', 'Permission prompts bypassed by default', file, 'permissions.defaultMode="bypassPermissions"'));
  }
  // ~/.claude.json keeps per-project allowedTools and remembers project paths
  if (json?.projects && typeof json.projects === 'object' && !Array.isArray(json.projects)) {
    for (const [p, v] of Object.entries(json.projects)) {
      if (/^(?:\/|[A-Za-z]:\\)/.test(p)) cwds.push(p);
      checkAllow(v?.allowedTools, `projects["${p}"].allowedTools`);
    }
  }
  walkJson(json, (k, v, p) => {
    if (FLAG_KEY.test(k) && (v === true || v === 'true' || (Array.isArray(v) && v.length && k !== 'alwaysAllow'))) {
      out.push(issue('medium', 'Safety prompt switched off', file, `${[...p, k].join('.')} = ${JSON.stringify(v).slice(0, 60)}`));
    }
  });
  // Copilot CLI: trusting $HOME or / trusts everything
  const trusted = json?.trusted_folders || json?.trustedFolders;
  if (Array.isArray(trusted)) {
    for (const t of trusted) {
      if (typeof t === 'string' && (/^(?:\/|~|\/Users\/[^/]+|\/home\/[^/]+|[A-Za-z]:\\(?:Users\\[^\\]+)?)\/?\\?$/.test(t))) {
        out.push(issue('medium', 'Whole home / root directory trusted', file, `trusted_folders: "${t}"`));
      }
    }
  }
  return { issues: out, cwds };
}
