// Format-agnostic extraction of tool calls from agent transcripts.
//
// Claude Code : {type:"tool_use", name:"Bash", input:{command}}  / Read input.file_path
// Codex       : payload {type:"function_call", name:"shell"|"exec_command", arguments:"{\"command\":[..]}"}
//               payload {type:"local_shell_call", action:{command:[..]}}
//               payload {type:"custom_tool_call", name:"exec", input:"..."}
// Gemini/Qwen : toolCalls [{name:"run_shell_command", args:{command}}], read_file args.absolute_path
// Copilot/opencode: {tool|toolName, input|args|parameters}

const NAME_KEYS = ['name', 'tool', 'toolName', 'tool_name', 'function'];
const ARG_KEYS = ['input', 'args', 'arguments', 'parameters', 'params', 'action', 'state'];
const CMD_KEYS = ['command', 'cmd', 'commands', 'script', 'shell_command'];
const PATH_KEYS = ['file_path', 'filePath', 'path', 'absolute_path', 'absolutePath', 'file', 'filename', 'target_file', 'paths', 'notebook_path'];
const SHELLISH = /bash|shell|exec|terminal|command|run|local_shell|powershell|sh$/i;

function asText(v) {
  if (typeof v === 'string') return v;
  if (Array.isArray(v) && v.every((x) => typeof x === 'string')) {
    // ["bash","-lc","..."] -> the script
    if (v.length >= 3 && /(?:^|\/)(?:ba|z)?sh$/.test(v[0]) && /^-l?c$/.test(v[1])) return v.slice(2).join(' ');
    return v.join(' ');
  }
  return null;
}

function parseArgs(v) {
  if (typeof v === 'string') {
    const t = v.trim();
    if (t.startsWith('{')) { try { return JSON.parse(t); } catch { /* raw */ } }
    return v;
  }
  return v;
}

function collect(args, name, out) {
  if (typeof args === 'string') {
    if (SHELLISH.test(name || '')) out.commands.push(args);
    return;
  }
  if (!args || typeof args !== 'object') return;
  for (const k of CMD_KEYS) {
    const t = asText(args[k]);
    if (t) out.commands.push(t);
  }
  for (const k of PATH_KEYS) {
    const v = args[k];
    if (typeof v === 'string') out.paths.push(v);
    else if (Array.isArray(v)) for (const x of v) if (typeof x === 'string') out.paths.push(x);
  }
  // opencode nests state.input
  if (args.input && typeof args.input === 'object') collect(args.input, name, out);
}

// ------------------------------------------------------------------ origin

const OUTPUT_T = /tool_result|_output$|functionResponse|function_response|tool_response|toolResult|^result$/i;
const CALL_T = /tool_use|function_call$|custom_tool_call$|local_shell_call|functionCall|tool_call$/i;

function classify(o) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return null;
  const t = String(o.type ?? '');
  if (OUTPUT_T.test(t) || o.role === 'tool' || o.functionResponse) return 'tool-output';
  if (CALL_T.test(t)) return 'tool-call';
  if (typeof o.name === 'string' && (o.args || o.arguments || o.input || o.parameters)) return 'tool-call';
  if (o.type === 'user_message') return 'pasted';
  const role = o.role ?? (/^(?:user|assistant|gemini|model)$/.test(t) ? t : undefined);
  if (role === 'user') return 'pasted';
  if (role === 'assistant' || role === 'model' || role === 'gemini') return 'agent-reply';
  return null;
}

/**
 * Who put a secret into the transcript? Finds the string leaf containing
 * `value` and classifies its nearest meaningful ancestor.
 * @returns 'pasted' | 'tool-output' | 'tool-call' | 'agent-reply' | null
 */
export function originOf(root, value) {
  // Claude stores tool output on user turns: {type:"user", message:{content:[{type:"tool_result"}]}}
  // and `toolUseResult` beside it, so search depth-first and keep the ancestor chain.
  const stack = [[root, []]];
  let guard = 0;
  while (stack.length && guard++ < 200000) {
    const [o, chain] = stack.pop();
    if (typeof o === 'string') {
      if (o.includes(value)) {
        for (let i = chain.length - 1; i >= 0; i--) {
          const c = classify(chain[i].node);
          if (c) return chain[i].key === 'toolUseResult' ? 'tool-output' : c;
          if (chain[i].key === 'toolUseResult') return 'tool-output';
        }
        return null;
      }
      continue;
    }
    if (!o || typeof o !== 'object') continue;
    for (const k of Object.keys(o)) {
      const v = o[k];
      if (v && (typeof v === 'object' || typeof v === 'string')) stack.push([v, [...chain, { node: o, key: k }]]);
    }
  }
  return null;
}

/**
 * Walk a parsed JSON value. Returns {calls:[{name,commands,paths}], cwd, ts}
 */
export function extract(root) {
  const res = { calls: [], cwd: null, ts: null };
  const stack = [root];
  let guard = 0;
  while (stack.length && guard++ < 200000) {
    const o = stack.pop();
    if (!o || typeof o !== 'object') continue;
    if (Array.isArray(o)) { for (const x of o) stack.push(x); continue; }

    if (!res.cwd && typeof o.cwd === 'string' && o.cwd.startsWith('/')) res.cwd = o.cwd;
    if (!res.cwd && typeof o.cwd === 'string' && /^[A-Za-z]:\\/.test(o.cwd)) res.cwd = o.cwd;
    if (!res.ts) {
      const t = o.timestamp ?? o.ts ?? o.created_at ?? o.createdAt ?? o.startTime;
      if (typeof t === 'string' && /^\d{4}-\d\d-\d\d/.test(t)) res.ts = t;
      else if (typeof t === 'number' && t > 1e12) res.ts = new Date(t).toISOString();
    }

    const nameKey = NAME_KEYS.find((k) => typeof o[k] === 'string');
    const argKey = ARG_KEYS.find((k) => o[k] !== undefined && o[k] !== null);
    const isCall = nameKey && argKey && (o.type === undefined || /tool|call|function|shell/i.test(String(o.type)));
    if (o.type === 'local_shell_call' && o.action) {
      const call = { name: 'local_shell', commands: [], paths: [] };
      collect(o.action, 'shell', call);
      if (call.commands.length) res.calls.push(call);
    } else if (isCall && !/_output$|result/i.test(String(o.type || ''))) {
      const name = o[nameKey];
      const call = { name, commands: [], paths: [] };
      collect(parseArgs(o[argKey]), name, call);
      if (call.commands.length || call.paths.length) res.calls.push(call);
    }
    for (const k in o) {
      const v = o[k];
      if (v && typeof v === 'object') stack.push(v);
    }
  }
  return res;
}
