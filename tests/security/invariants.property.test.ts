import fc from 'fast-check';
import { expect, it, vi } from 'vitest';
import {
  base64UrlDecode, base64UrlEncode, createMcpWorker, createOAuthServer, createSafeLogger,
  hashPbkdf2Sha256, jsonToolResult, McpToolRegistry, MemoryOAuthStore, redactString, redactValue,
  signHmacToken, type SignedTokenClaims,
} from '@cf-mcp-kit/core';
import {
  approve, authorization, callback, consent, exchange, issue, oauthError, origin, passphrase,
  post, read, refresh, register, registerRequest, rpc, tokenPair, write,
} from '../oauth-flow.js';

const runs = { numRuns: 100 };
const verifier = fc.string({ unit: fc.constantFrom(...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-'), minLength: 43, maxLength: 128 });
const fragment = fc.uint8Array({ minLength: 18, maxLength: 48 }).map(base64UrlEncode);
const challengeHeader = `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`;
const signingKey = crypto.randomUUID();
const epoch = 1700000000;

function fixture(signed = true, passwordHash?: string) {
  const nowMs = () => epoch * 1000;
  const store = new MemoryOAuthStore(nowMs);
  const operatorGate = { subjectPrefix: 'test', passphrase, passphraseHash: passwordHash };
  const redirectUriPolicy = { allowedHosts: ['chatgpt.com'] };
  const options = { serviceName: 'test', store, origin, nowMs, scopesSupported: [read, write], requiredScopes: [read],
    tokenSigningSecret: signed ? signingKey : undefined, operatorGate, redirectUriPolicy };
  const oauth = createOAuthServer(options);
  const send = async (req: Request) => (await oauth.handleRequest(req))!;
  const handler = vi.fn(() => jsonToolResult({ ok: true }));
  const registry = new McpToolRegistry<{ enabled: boolean }>();
  registry.register({ name: 'write', isWrite: true, requiredScopes: [write], description: 'Write', handler,
    inputSchema: { type: 'object', required: ['confirmed'], additionalProperties: false, properties: { confirmed: { const: true } } } });
  registry.register({ name: 'read', requiredScopes: [read], description: 'Read', handler, inputSchema: { type: 'object' } });
  const worker = createMcpWorker({ ...options, version: '1', resolveOrigin: () => origin, resolveStore: () => store,
    resolveTokenSigningSecret: () => options.tokenSigningSecret, resolveOperatorGate: () => operatorGate,
    resolveRedirectUriPolicy: () => redirectUriPolicy, writeEnabled: env => env.enabled, registry, maxMcpBodyBytes: 512 });
  const mcp = async (req: Request, enabled = true) => worker.fetch!(req as Parameters<NonNullable<typeof worker.fetch>>[0], { enabled }, {} as ExecutionContext);
  return { send, oauth, handler, store, mcp };
}

it('INV-1 rejects disallowed redirects during both registration and authorization', async () => {
  const { send } = fixture();
  const client = await register(send);
  await fc.assert(fc.asyncProperty(fragment, async suffix => {
    const url = await authorization(client, 'v'.repeat(43));
    for (const uri of [`javascript:${suffix}`, `data:text/plain,${suffix}`, `http://evil.example.org/${suffix}`,
      `https://chatgpt.com@example.org/${suffix}`, `${callback}#${suffix}`, `${callback}\\${suffix}`,
      `${callback}\t${suffix}`, `https://notchatgpt.com/${suffix}`, '', `${callback}/${suffix.repeat(90)}`]) {
      const dcr = await send(registerRequest(uri));
      expect(dcr.status).toBe(400);
      const metadata = await dcr.json();
      expect(metadata).toMatchObject({ error: 'invalid_redirect_uri' });
      expect(metadata).not.toHaveProperty('client_id');
      url.searchParams.set('redirect_uri', uri);
      const res = await send(new Request(url));
      expect(res.status).toBe(400);
      expect(res.headers.has('set-cookie')).toBe(false);
      expect(res.headers.has('location')).toBe(false);
    }
    url.searchParams.set('redirect_uri', callback.replace('/callback', '/other/../callback'));
    expect((await send(new Request(url))).status).toBe(400);
  }), runs);
});

it('INV-2 requires S256 and binds exchange to the exact verifier', async () => {
  const { send } = fixture();
  const client = await register(send);
  await fc.assert(fc.asyncProperty(verifier, verifier, async (valid, wrong) => {
    fc.pre(valid !== wrong);
    for (const [method, hasChallenge] of [['S256', false], ['plain', true], ['', true]] as const) {
      const url = await authorization(client, valid);
      if (method) url.searchParams.set('code_challenge_method', method);
      else url.searchParams.delete('code_challenge_method');
      if (!hasChallenge) url.searchParams.delete('code_challenge');
      const response = await send(new Request(url));
      expect(response.status).toBe(400);
      expect(response.headers.has('location') || response.headers.has('set-cookie')).toBe(false);
    }
    const code = await issue(send, client, valid);
    await oauthError(await send(exchange(client, code, wrong)), 'invalid_grant');
    await tokenPair(await send(exchange(client, code, valid)));
  }), runs);
});

it('INV-3 issues one token pair and revokes its grant on authorization code replay', async () => {
  await fc.assert(fc.asyncProperty(verifier, fc.boolean(), fc.boolean(), async (pkce, signed, concurrent) => {
    const { send, oauth } = fixture(signed);
    const client = await register(send);
    const code = await issue(send, client, pkce);
    const redeem = () => send(exchange(client, code, pkce));
    const responses = concurrent ? await Promise.all([redeem(), redeem()]) : [await redeem(), await redeem()];
    expect(responses.map(r => r.status).sort()).toEqual([200, 400]);
    await oauthError(responses.find(r => r.status === 400)!, 'invalid_grant');
    const pair = await tokenPair(responses.find(r => r.status === 200)!);
    await oauthError(await send(refresh(client, pair.refresh_token)), 'invalid_grant');
    expect(await oauth.verifyBearer(rpc('ping', {}, `Bearer ${pair.access_token}`))).toMatchObject({ ok: false, status: 401 });
  }), runs);
});

it('INV-4 rejects damaged signatures, expired tokens, foreign bindings and revoked grants', async () => {
  await fc.assert(fc.asyncProperty(fragment, fc.integer({ min: 0, max: 31 }), fc.integer({ min: 1, max: 255 }), async (nonce, byte, mask) => {
    const { oauth, send, store } = fixture();
    const claims: SignedTokenClaims = { typ: 'at+hmac', iss: origin, aud: origin + '/mcp', sub: nonce, jti: nonce,
      gid: nonce, iat: epoch - 300, exp: epoch + 600, cid: 'client', lbl: 'label', scp: [read] };
    await store.put(`grant:${nonce}`, { revoked: false });
    const good = await signHmacToken(claims, signingKey);
    const check = (token: string) => oauth.verifyBearer(rpc('ping', {}, `Bearer ${token}`));
    expect((await check(good)).ok).toBe(true);
    const segments = good.split('.');
    const signature = base64UrlDecode(segments[2]!);
    signature[byte] = signature[byte]! ^ mask;
    segments[2] = base64UrlEncode(signature);
    const invalid = [segments.join('.')];
    for (const change of [{ exp: epoch - byte }, { aud: origin + '/' + nonce }, { iss: 'https://issuer.example.net' }]) {
      invalid.push(await signHmacToken({ ...claims, ...change }, signingKey));
    }
    for (const token of invalid) {
      expect(await check(token)).toMatchObject({ ok: false, status: 401, wwwAuthenticate: expect.stringContaining(challengeHeader) });
    }
    expect((await send(post('/oauth/revoke', new URLSearchParams({ token: good })))).status).toBe(200);
    expect(await check(good)).toMatchObject({ ok: false, status: 401, wwwAuthenticate: expect.stringContaining(challengeHeader) });
    const sibling = await signHmacToken({ ...claims, jti: nonce + '-sibling' }, signingKey);
    expect(await check(sibling)).toMatchObject({ ok: false, status: 401 });
    await store.delete(`grant:${nonce}`);
    expect(await check(sibling)).toMatchObject({ ok: false, status: 401 });
  }), runs);
});

it('INV-5 authenticates and checks resource scope before dispatching any tool', async () => {
  const { send, mcp, handler } = fixture();
  const client = await register(send);
  await fc.assert(fc.asyncProperty(fragment, verifier, async (noise, pkce) => {
    const code = await issue(send, client, pkce, [write]);
    const pair = await tokenPair(await send(exchange(client, code, pkce)));
    for (const header of [undefined, noise, `Basic ${noise}`, `Bearer ${noise}`, `Bearer bnVsbA.${noise}.${noise}`]) {
      const res = await mcp(rpc('tools/call', { name: 'read' }, header));
      expect(res.status).toBe(401);
      expect(res.headers.get('www-authenticate')).toContain(challengeHeader);
    }
    const res = await mcp(rpc('tools/call', { name: 'write', arguments: { confirmed: true } }, `Bearer ${pair.access_token}`));
    expect(res.status).toBe(403);
    expect(res.headers.get('www-authenticate')).toContain(challengeHeader);
    expect(res.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
    expect(handler).not.toHaveBeenCalled();
  }), runs);
});

it('INV-6 rejects absent or mismatched browser binding and consumes handles before PBKDF2', async () => {
  const { send } = fixture(true, await hashPbkdf2Sha256(passphrase));
  const client = await register(send);
  const derive = vi.spyOn(crypto.subtle, 'deriveBits');
  try {
    await fc.assert(fc.asyncProperty(verifier, fragment, async (pkce, noise) => {
      const tx = await consent(send, client, pkce);
      derive.mockClear();
      expect((await send(approve({ ...tx, handle: tx.handle + noise }))).status).toBe(400);
      expect((await send(approve({ ...tx, cookie: '' }))).status).toBe(400);
      expect((await send(approve({ ...tx, cookie: tx.cookie + noise }))).status).toBe(403);
      expect((await send(approve(tx))).status).toBe(400);
      expect(derive).not.toHaveBeenCalled();
      const fresh = await consent(send, client, pkce);
      expect((await send(approve(fresh))).status).toBe(302);
      expect((await send(approve(fresh))).status).toBe(400);
      expect(derive).toHaveBeenCalledTimes(1);
    }), runs);
  } finally { derive.mockRestore(); }
});

it('INV-7 redacts known secrets, bearer credentials, JWTs and named sensitive fields', () => {
  fc.assert(fc.property(fragment, fragment, (secret, known) => {
    const token = `eyJhbGciOiJIUzI1NiJ9.${secret}.${secret}`;
    const lines: string[] = [];
    const logger = createSafeLogger({ sink: (_, line) => lines.push(line), secrets: () => [known] });
    for (const field of ['authorization', 'passphrase', 'code_verifier', 'refresh_token', 'x-api-key', 'x-auth-token']) {
      const message = `${field}=${secret} opaque ${known} Bearer ${secret} ${token}`;
      const record = { nested: [{ [field]: secret }], detail: message, [known]: 'dynamic key' };
      lines.push(redactString(message, [known]), redactString(JSON.stringify({ [field]: secret })),
        JSON.stringify(redactValue(record, [known])));
      logger.warn(message, record);
    }
    for (const line of lines) {
      expect(line).not.toContain(secret);
      expect(line).not.toContain(known);
    }
  }), { numRuns: 200 });
});

it('INV-8 enforces both write gates, strict argument schemas and byte limits', async () => {
  const { send, mcp, handler } = fixture();
  const client = await register(send);
  await fc.assert(fc.asyncProperty(verifier, fragment, fc.integer({ min: 513, max: 1200 }), async (pkce, key, size) => {
    for (const scopes of [[read], [read, write]]) {
      const pair = await tokenPair(await send(exchange(client, await issue(send, client, pkce, scopes), pkce)));
      const auth = `Bearer ${pair.access_token}`;
      for (const enabled of [false, true]) {
        handler.mockClear();
        const call = (args: unknown) => mcp(rpc('tools/call', { name: 'write', arguments: args }, auth), enabled);
        const list = await (await mcp(rpc('tools/list', {}, auth), enabled)).json<{ result: { tools: { name: string }[] } }>();
        const granted = enabled && scopes.includes(write);
        expect(list.result.tools.some(tool => tool.name === 'write')).toBe(granted);
        for (const args of [null, {}, { confirmed: false }, { confirmed: true, [key]: true }, { confirmed: true, constructor: 1 }]) {
          expect(await (await call(args)).json()).toMatchObject({ result: { isError: true } });
        }
        expect(handler).not.toHaveBeenCalled();
        const result = await (await call({ confirmed: true })).json();
        expect(result).toMatchObject({ result: { structuredContent: granted ? { ok: true } : { code: 'unknown_tool' } } });
        expect((await call({ confirmed: true, value: 'a'.repeat(size) })).status).toBe(413);
        expect(handler).toHaveBeenCalledTimes(Number(granted));
      }
    }
  }), runs);
});

it('rejects untrusted browser origins and malformed request IDs before dispatch', async () => {
  const { send, handler, mcp } = fixture();
  const client = await register(send);
  const pkce = 'k'.repeat(43);
  const pair = await tokenPair(await send(exchange(client, await issue(send, client, pkce), pkce)));
  const header = `Bearer ${pair.access_token}`;
  const blocked = rpc('tools/call', { name: 'read' }, header);
  blocked.headers.set('origin', 'https://other.example.net');
  expect((await mcp(blocked)).status).toBe(403);
  const malformed = post('/mcp', JSON.stringify({ jsonrpc: '2.0', id: {}, method: 'tools/call', params: { name: 'read' } }), { authorization: header });
  expect(await (await mcp(malformed)).json()).toMatchObject({ error: { code: -32600 } });
  expect(handler).not.toHaveBeenCalled();
  const sameOrigin = rpc('tools/call', { name: 'read' }, header);
  sameOrigin.headers.set('origin', origin);
  expect((await mcp(sameOrigin)).status).toBe(200);
  expect(handler).toHaveBeenCalledTimes(1);
});

it('rejects ambiguous OAuth parameters and revokes the rotated family on refresh replay', async () => {
  const { send, oauth } = fixture(false);
  const client = await register(send);
  const pkce = 'p'.repeat(43);
  const url = await authorization(client, pkce);
  url.searchParams.append('redirect_uri', callback);
  expect((await send(new Request(url))).status).toBe(400);
  const pair = await tokenPair(await send(exchange(client, await issue(send, client, pkce), pkce)));
  const body = new URLSearchParams(await refresh(client, pair.refresh_token).text());
  body.append('client_id', client);
  await oauthError(await send(post('/oauth/token', body)), 'invalid_request');
  const rotated = await tokenPair(await send(refresh(client, pair.refresh_token)));
  await oauthError(await send(refresh(client, pair.refresh_token)), 'invalid_grant');
  expect(await oauth.verifyBearer(rpc('ping', {}, `Bearer ${rotated.access_token}`))).toMatchObject({ ok: false, status: 401 });
  await oauthError(await send(refresh(client, rotated.refresh_token)), 'invalid_grant');
});
