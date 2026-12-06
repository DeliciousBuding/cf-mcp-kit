import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { build } from 'esbuild';
import type { Miniflare } from 'miniflare';
import { startMiniflare } from './miniflare.js';
import { beforeAll, expect, it, vi } from 'vitest';
import { scaffoldMcpWorker } from '@cf-mcp-kit/cli';
import {
  base64UrlEncode, clearJwksCache, createD1RateLimiter, createMcpHandler, createOAuthServer,
  D1OAuthStore, D1_OAUTH_SCHEMA_SQL, McpToolRegistry, MemoryOAuthStore, pruneD1Maintenance,
  verifyCloudflareAccessJwt,
} from '@cf-mcp-kit/core';

const origin = 'https://notes.example.org';
const compatibilityDate = '2025-09-06';

it('scaffolds a runnable worker with renamed scopes, ignored secrets and placeholder bindings', async () => {
  const root = realpathSync(process.cwd());
  const temp = mkdtempSync(join(root, '.scaffold-test-'));
  let mf: Miniflare | undefined;
  try {
    const targetDir = join(temp, 'worker');
    const out = scaffoldMcpWorker({ name: 'research-notes', scopePrefix: 'notes', publicOrigin: origin, targetDir });
    expect(() => scaffoldMcpWorker({ name: 'research-notes', targetDir })).toThrow(/exists/);
    const text = (file: string) => readFileSync(join(targetDir, file), 'utf8');
    for (const file of out.files) expect(existsSync(join(targetDir, file))).toBe(true);
    expect(text('.gitignore').split(/\r?\n/)).toEqual(expect.arrayContaining(['.dev.vars', '.wrangler/', 'wrangler.jsonc']));
    const cfg = JSON.parse(text('wrangler.example.jsonc'));
    expect(cfg).toMatchObject({ name: 'research-notes', vars: { PUBLIC_ORIGIN: origin },
      kv_namespaces: [{ binding: 'OAUTH_KV', id: 'REPLACE_WITH_KV_NAMESPACE_ID' }] });
    expect(JSON.parse(text('package.json')).name).toBe('research-notes');
    expect(JSON.parse(text('tsconfig.json')).compilerOptions.strict).toBe(true);
    const bundle = await build({
      entryPoints: [join(targetDir, cfg.main)],
      format: 'esm',
      bundle: true,
      write: false,
      alias: { '@cf-mcp-kit/core': join(root, 'packages/core/src/index.ts') },
    });
    mf = startMiniflare({ modules: true, script: bundle.outputFiles[0]!.text, compatibilityDate,
      kvNamespaces: ['OAUTH_KV'], bindings: cfg.vars });
    const prm = await mf.dispatchFetch(origin + '/.well-known/oauth-protected-resource/mcp');
    expect(await prm.json()).toMatchObject({ resource: origin + '/mcp', resource_name: 'research-notes',
      scopes_supported: ['notes:read', 'notes:write', 'offline_access'] });
  } finally {
    try { await mf?.dispose(); } finally {
      expect(dirname(realpathSync(temp))).toBe(root);
      rmSync(temp, { recursive: true });
    }
  }
});

it('rejects invalid scaffold names and scope prefixes before writing', () => {
  const root = realpathSync(process.cwd());
  const temp = mkdtempSync(join(root, '.scaffold-test-'));
  try {
    const targetDir = join(temp, 'worker');
    expect(() => scaffoldMcpWorker({ name: 'invalid name', targetDir })).toThrow(/name/);
    for (const scopePrefix of ['invalid scope', 'x', 'a'.repeat(26), '']) {
      expect(() => scaffoldMcpWorker({ name: 'valid-name', scopePrefix, targetDir })).toThrow(/scopePrefix/);
    }
    expect(existsSync(targetDir)).toBe(false);
  } finally {
    expect(dirname(realpathSync(temp))).toBe(root);
    rmSync(temp, { recursive: true });
  }
});

it('D1 executes the schema, atomically consumes once and limits a concurrent burst', async () => {
  const mf = startMiniflare({ modules: true, compatibilityDate, script: 'export default {fetch() {return new Response()}}', d1Databases: ['DB'] });
  try {
    const db = await mf.getD1Database('DB');
    for (const sql of D1_OAUTH_SCHEMA_SQL.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(sql).run();
    let now = 0;
    const store = new D1OAuthStore(db, { nowMs: () => now });
    await store.put('once', { id: 1 }, 2);
    expect(await store.get('once')).toEqual({ id: 1 });
    const values = await Promise.all(Array.from({ length: 8 }, () => store.consumeOnce('once')));
    expect(values.filter(Boolean)).toEqual([{ id: 1 }]);
    await store.put('expiry', 1, 2);
    await store.put('expired-on-consume', 2, 2);
    await store.put('overwrite', 'old', 1);
    await store.put('overwrite', 'new');
    now = 2000;
    expect(await store.get('expiry')).toBeNull();
    expect(await store.consumeOnce('expired-on-consume')).toBeNull();
    expect(await store.get('overwrite')).toBe('new');
    await store.delete('overwrite');
    expect(await store.get('overwrite')).toBeNull();
    const limit = createD1RateLimiter(db, { nowFn: () => now });
    const ctx = { request: new Request(origin), bucket: 'token', key: 'subject', windowSeconds: 10, limit: 3 };
    const burst = await Promise.all(Array.from({ length: 8 }, () => limit(ctx)));
    expect(burst.filter(r => r.allowed).map(r => r.remaining).sort()).toEqual([0, 1, 2]);
    expect(burst.filter(r => !r.allowed).map(r => r.retryAfterSeconds)).toEqual(Array(5).fill(10));
    expect((await limit({ ...ctx, key: 'other' })).allowed).toBe(true);
    now += 9999;
    expect(await limit(ctx)).toMatchObject({ allowed: false, retryAfterSeconds: 1 });
    now += 1;
    expect(await limit(ctx)).toMatchObject({ allowed: true, remaining: 2 });
  } finally { await mf.dispose(); }
});

const algorithm = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
const teamDomain = 'team.example.org';
const nowSeconds = () => 1700000000;
const claims = { iss: `https://${teamDomain}`, aud: ['worker'], email: 'Operator@example.org', sub: 'operator',
  nbf: nowSeconds() - 1, exp: nowSeconds() + 600 };
const encode = (value: unknown) => base64UrlEncode(new TextEncoder().encode(JSON.stringify(value)));
let keys: CryptoKeyPair;
let jwk: JsonWebKey;
beforeAll(async () => {
  keys = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  jwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
});

async function sign(payload: Record<string, unknown>, key = keys.privateKey) {
  const input = `${encode({ alg: 'RS256', kid: 'test-rsa' })}.${encode(payload)}`;
  const signature = await crypto.subtle.sign(algorithm.name, key, new TextEncoder().encode(input));
  return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
}

function accessConfig() {
  clearJwksCache();
  const fetchImpl = vi.fn<typeof fetch>(async url => {
    expect(url).toBe(`https://${teamDomain}/cdn-cgi/access/certs`);
    return Response.json({ keys: [{ ...jwk, kid: 'test-rsa' }] });
  });
  return { nowSeconds, teamDomain, audience: 'worker', allowedEmails: ['operator@example.org'], fetchImpl };
}

it('verifies a real RSA-2048 Access signature with cached JWKS and rejects an unrelated signing key', async () => {
  const config = accessConfig();
  const token = await sign(claims);
  for (let i = 0; i < 2; i++) {
    expect(await verifyCloudflareAccessJwt(token, config)).toMatchObject({ email: 'operator@example.org', sub: 'operator' });
  }
  expect(config.fetchImpl).toHaveBeenCalledTimes(1);
  const foreign = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  expect(await verifyCloudflareAccessJwt(await sign(claims, foreign.privateKey), config)).toBeNull();
});

it.each([
  ['expired', { exp: nowSeconds() - 60 }], ['future', { nbf: nowSeconds() + 61 }], ['wrong audience', { aud: ['elsewhere'] }],
  ['wrong issuer', { iss: 'https://other.example.net' }], ['email outside allowlist', { email: 'another@example.net' }],
] as const)('rejects an authentically signed Access assertion with %s', async (_, change) => {
  expect(await verifyCloudflareAccessJwt(await sign({ ...claims, ...change }), accessConfig())).toBeNull();
});

it('scaffolds the D1 atomic template, runs migrations in workerd D1, and prunes expired rows', async () => {
  const root = realpathSync(process.cwd());
  const temp = mkdtempSync(join(root, '.scaffold-d1-'));
  let mf: Miniflare | undefined;
  try {
    const targetDir = join(temp, 'worker');
    const out = scaffoldMcpWorker({
      name: 'notes-d1-mcp',
      template: 'd1',
      scopePrefix: 'notes',
      publicOrigin: origin,
      targetDir,
    });
    expect(out.template).toBe('d1');
    expect(out.files).toContain('migrations/0001_oauth_and_guards.sql');
    const cfg = JSON.parse(readFileSync(join(targetDir, 'wrangler.example.jsonc'), 'utf8'));
    expect(cfg.d1_databases[0]).toMatchObject({ binding: 'DB', database_id: 'REPLACE_WITH_D1_DATABASE_ID' });

    const bundle = await build({
      entryPoints: [join(targetDir, cfg.main)],
      format: 'esm',
      bundle: true,
      write: false,
      alias: { '@cf-mcp-kit/core': join(root, 'packages/core/src/index.ts') },
    });
    mf = startMiniflare({
      modules: true,
      script: bundle.outputFiles[0]!.text,
      compatibilityDate,
      d1Databases: ['DB'],
      bindings: cfg.vars,
    });
    const db = await mf.getD1Database('DB');
    const migrationSql = readFileSync(join(targetDir, 'migrations/0001_oauth_and_guards.sql'), 'utf8');
    for (const stmt of migrationSql.split(';').map((s) => s.trim()).filter(Boolean)) {
      await db.prepare(stmt).run();
    }
    const prm = await mf.dispatchFetch(origin + '/.well-known/oauth-protected-resource/mcp');
    expect(await prm.json()).toMatchObject({
      resource: origin + '/mcp',
      resource_name: 'notes-d1-mcp',
      scopes_supported: ['notes:read', 'notes:write', 'offline_access'],
    });

    // Insert expired oauth row & stale guard row, then verify pruneD1Maintenance cleans both
    const store = new D1OAuthStore(db, { nowMs: () => 1_000 });
    await store.put('stale-key', { ok: true }, 1);
    await db
      .prepare('INSERT INTO request_guards (bucket, window_start_ms, count) VALUES (?, ?, ?)')
      .bind('old:bucket', 1_000, 1)
      .run();
    const pruned = await pruneD1Maintenance(db, { nowMs: 10 * 24 * 60 * 60 * 1000 });
    expect(pruned.oauthPruned).toBe(1);
    expect(pruned.guardsPruned).toBe(1);
  } finally {
    try {
      await mf?.dispose();
    } finally {
      expect(dirname(realpathSync(temp))).toBe(root);
      rmSync(temp, { recursive: true });
    }
  }
});

it('supports MCP resources/list, resources/read with scope filtering, 2026-07-28 negotiation, and consentPage customization', async () => {
  const registry = new McpToolRegistry().registerResource({
    uri: 'ui://demo/overview',
    name: 'Overview Widget',
    mimeType: 'text/html;profile=mcp-app',
    requiredScopes: ['demo:read'],
    handler: ({ auth }) => ({
      uri: 'ui://demo/overview',
      mimeType: 'text/html;profile=mcp-app',
      text: `<h1>Hello ${auth.label}</h1>`,
    }),
  });
  const mcp = createMcpHandler({
    serverInfo: { name: 'res-demo', version: '0.1.0' },
    registry,
  });
  const auth = {
    subject: 'sub1',
    label: 'alice',
    clientId: 'cl_1',
    scopes: ['demo:read'],
    audience: `${origin}/mcp`,
    issuer: origin,
  };

  const rpc = (body: unknown) =>
    mcp(
      new Request(`${origin}/mcp`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      }),
      {},
      auth,
    ).then((r) => r.json() as Promise<Record<string, unknown>>);

  const init = await rpc({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2026-07-28' },
  });
  expect(init.result).toMatchObject({
    protocolVersion: '2026-07-28',
    capabilities: { tools: { listChanged: false }, resources: { listChanged: false } },
  });

  const list = await rpc({ jsonrpc: '2.0', id: 2, method: 'resources/list' });
  expect((list.result as { resources: unknown[] }).resources).toEqual([
    { uri: 'ui://demo/overview', name: 'Overview Widget', mimeType: 'text/html;profile=mcp-app' },
  ]);

  const read = await rpc({
    jsonrpc: '2.0',
    id: 3,
    method: 'resources/read',
    params: { uri: 'ui://demo/overview' },
  });
  expect((read.result as { contents: unknown[] }).contents).toEqual([
    { uri: 'ui://demo/overview', mimeType: 'text/html;profile=mcp-app', text: '<h1>Hello alice</h1>' },
  ]);

  // Verify unpermitted scope cannot see or read the resource
  const deniedList = await mcp(
    new Request(`${origin}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'resources/read', params: { uri: 'ui://demo/overview' } }),
    }),
    {},
    { ...auth, scopes: [] },
  ).then((r) => r.json() as Promise<Record<string, unknown>>);
  expect((deniedList.error as { code: number }).code).toBe(-32002);

  // Verify consentPage customization renders custom brand and escaped footerNote
  const oauth = createOAuthServer({
    origin,
    serviceName: 'demo-svc',
    scopesSupported: ['demo:read'],
    store: new MemoryOAuthStore(),
    redirectUriPolicy: { allowedHosts: ['chatgpt.com'] },
    operatorGate: { subjectPrefix: 'demo', passphrase: 'long-passphrase-value' },
    consentPage: { brandName: 'Custom Brand', footerNote: 'Secrets stay <in> Worker.' },
  });
  const reg = await oauth.handleRequest(
    new Request(`${origin}/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://chatgpt.com/cb'], client_name: 'Demo' }),
    }),
  );
  const { client_id } = (await reg!.json()) as { client_id: string };
  const authRes = await oauth.handleRequest(
    new Request(
      `${origin}/authorize?response_type=code&client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent('https://chatgpt.com/cb')}&code_challenge=${'A'.repeat(43)}&code_challenge_method=S256`,
    ),
  );
  const html = await authRes!.text();
  expect(html).toContain('Custom Brand');
  expect(html).toContain('Secrets stay &lt;in&gt; Worker.');
});
