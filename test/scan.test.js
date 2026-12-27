import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scan } from '../src/scan.js';
import { findSecrets, findDangerous, findSensitive } from '../src/rules.js';
import { plan, redactFile } from '../src/redact.js';
import { toJSON, renderText } from '../src/report.js';
import { renderHtml } from '../src/html.js';

import { KEYS, fixture } from './fixture.js';

test('rules: secrets, placeholders, commands, files', () => {
  assert.equal(findSecrets(`key=${KEYS.openai}`)[0].rule.id, 'openai');
  assert.equal(findSecrets('OPENAI_API_KEY=sk-your-key-here').length, 0);
  assert.equal(findSecrets('AKIAIOSFODNN7EXAMPLE').length, 0);
  assert.equal(findSecrets('MAX_TOKENS=4096').length, 0);
  assert.equal(findSecrets(`\\"GITHUB_TOKEN\\": \\"${KEYS.github}\\"`).length, 1, 'specific rule wins over generic');
  assert.deepEqual(findDangerous('git push --force-with-lease').map((r) => r.id), []);
  assert.deepEqual(findDangerous('rm -rf ./build').map((r) => r.id), ['rm-rf']);
  assert.deepEqual(findDangerous('rm -rf ~/').map((r) => r.id), ['rm-root']);
  assert.equal(findSensitive('/a/b/.env.example'), null);
  assert.equal(findSensitive('/a/b/.env.local'), '.env');
  assert.equal(findSensitive('const k = obj.key; run(k)'), null);
  assert.equal(findSensitive('cat certs/server.key'), 'private key file');
  assert.equal(findSensitive('openssl x509 -in cert.pem'), 'private key file');
});

test('scan finds secrets, commands, reads and config issues across agents', async () => {
  const { home, proj } = fixture();
  const r = await scan({ home });
  const ids = r.secrets.map((s) => s.rule.id).sort();
  assert.ok(ids.includes('openai'));
  assert.ok(ids.includes('github'));
  assert.ok(ids.includes('aws-key-id'));
  assert.ok(ids.includes('db-url'));
  assert.ok(ids.includes('sk-generic'), 'key in codex config backup');
  assert.ok(ids.includes('anthropic'), 'key in project allow rule');
  assert.ok(ids.includes('env-assign'), 'STRIPE_SECRET_KEY=… from a .env dump');
  const gh = r.secrets.find((s) => s.rule.id === 'github');
  assert.ok(gh.files.some((f) => f.kind === 'config') && gh.files.some((f) => f.kind === 'log'));
  assert.ok(!r.secrets.some((s) => s.files.some((f) => f.path.endsWith('auth.json'))), 'auth.json skipped');
  assert.ok(!r.secrets.some((s) => s.value.includes('EXAMPLE')));

  const cmds = r.commands.map((c) => c.rule.id);
  for (const id of ['force-push', 'rm-root', 'curl-sh', 'reset-hard', 'env-dump']) assert.ok(cmds.includes(id), id);
  assert.equal(r.commands.filter((c) => c.rule.id === 'rm-root').length, 1, 'text mention is not a command');
  assert.ok(r.commands.find((c) => c.rule.id === 'force-push').projects.includes(proj));

  const reads = r.reads.map((x) => x.category);
  for (const id of ['.env', 'aws credentials', 'ssh key']) assert.ok(reads.includes(id), id);

  const cfg = r.config.map((c) => c.title).join('\n');
  assert.match(cfg, /Any shell command/);
  assert.match(cfg, /bypassed/);
  assert.match(cfg, /Codex runs any command/);
  assert.match(cfg, /Risky command family/);
  assert.ok(r.score < 40);
  assert.deepEqual(r.agents.map((a) => a.id).sort(), ['claude', 'codex', 'gemini']);
});

test('json and html never contain raw secrets', async () => {
  const { home } = fixture();
  const r = await scan({ home });
  const out = JSON.stringify(toJSON(r)) + renderHtml(r) + renderText(r, { all: true });
  for (const k of Object.values(KEYS)) assert.ok(!out.includes(k), 'leaked ' + k.slice(0, 6));
});

test('redact scrubs logs, leaves configs alone', async () => {
  const { home } = fixture();
  const r = await scan({ home });
  const files = plan(r);
  assert.ok(files.length >= 2);
  assert.ok(files.every((f) => !f.path.includes('config.toml')));
  for (const f of files) redactFile(f);
  const log = fs.readFileSync(path.join(home, '.claude/projects/-work-shop/abc.jsonl'), 'utf8');
  assert.ok(!log.includes(KEYS.openai) && !log.includes(KEYS.github));
  assert.match(log, /\[REDACTED:openai\]/);
  for (const l of log.trim().split('\n')) JSON.parse(l); // still valid JSONL
  assert.ok(fs.readFileSync(path.join(home, '.claude.json'), 'utf8').includes(KEYS.github));
  const again = await scan({ home });
  assert.equal(plan(again).length, 0);
});

test('--since skips old logs', async () => {
  const { home } = fixture();
  const old = new Date('2020-01-01');
  for (const rel of ['.claude/projects/-work-shop/abc.jsonl', '.codex/sessions/2026/12/03/rollout-1.jsonl', '.gemini/tmp/hash/chats/session-1.json']) fs.utimesSync(path.join(home, rel), old, old);
  const r = await scan({ home, since: Date.parse('2025-01-01') });
  assert.equal(r.commands.length, 0);
});
