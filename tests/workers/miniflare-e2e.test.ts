import { build } from 'esbuild';
import { type Miniflare, Response as RuntimeResponse } from 'miniflare';
import { startMiniflare } from '../miniflare.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { UnauthorizedError, type OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { OAuthClientInformationMixed, OAuthTokens } from '@modelcontextprotocol/sdk/shared/auth.js';
import { beforeAll, expect, it } from 'vitest';
import { randomToken } from '@cf-mcp-kit/core';
import {
  approve, callback, consent, exchange, issue, issuedCode, oauthError, origin, passphrase, post, read, refresh,
  register, registerRequest, rpc, tokenPair, write, type Dispatch,
} from '../oauth-flow.js';

const compatibilityDate = '2025-09-06';
let bundle: string;
beforeAll(async () => {
  const result = await build({ entryPoints: ['templates/basic-mcp-worker/src/index.ts'], bundle: true, format: 'esm', write: false });
  bundle = result.outputFiles[0]!.text;
});

function transport(mf: Miniflare): Dispatch {
  return async req => {
    const headers: Record<string, string> = {};
    req.headers.forEach((value, name) => { headers[name] = value; });
    const raw = await mf.dispatchFetch(req.url, { method: req.method, headers,
      body: req.body ? await req.text() : undefined, redirect: 'manual' });
    return new Response(await raw.text(), { status: raw.status, headers: [...raw.headers.entries()] });
  };
}

it('connects the official SDK through discovery, DCR, interactive PKCE and a tool call', async () => {
  const mf = startMiniflare({ modules: true, script: bundle, compatibilityDate, kvNamespaces: ['OAUTH_KV'],
    bindings: { PUBLIC_ORIGIN: origin, OWNER_PASSPHRASE: passphrase } });
  const send = transport(mf);
  let info: OAuthClientInformationMixed | undefined;
  let tokens: OAuthTokens | undefined;
  let authorizationUrl: URL | undefined;
  let verifier = '';
  const provider: OAuthClientProvider = {
    redirectUrl: callback,
    clientMetadata: { client_name: 'SDK smoke', redirect_uris: [callback], token_endpoint_auth_method: 'none', scope: read },
    state: () => 'return-state',
    clientInformation: () => info, saveClientInformation: value => { info = value; },
    tokens: () => tokens, saveTokens: value => { tokens = value; },
    codeVerifier: () => verifier, saveCodeVerifier: value => { verifier = value; },
    redirectToAuthorization: url => { authorizationUrl = url; },
  };
  const visits: string[] = [];
  const openTransport = () => new StreamableHTTPClientTransport(new URL('/mcp', origin), {
    authProvider: provider,
    fetch: async (url, init) => {
      const target = new URL(url);
      expect(target.origin).toBe(origin);
      const response = await send(new Request(url, init));
      visits.push(`${init?.method ?? 'GET'} ${target.pathname} ${response.status}`);
      return response;
    },
  });
  const client = new Client({ name: 'sdk-smoke', version: '1.0.0' });
  try {
    const initial = openTransport();
    await expect(client.connect(initial)).rejects.toThrow(UnauthorizedError);
    expect(authorizationUrl?.pathname).toBe('/authorize');
    const page = await send(new Request(authorizationUrl!));
    const cookie = page.headers.get('set-cookie')!.split(';')[0]!;
    const handle = (await page.text()).match(/name="handle" value="([^"]+)"/)![1]!;
    const code = issuedCode(await send(approve({ cookie, handle })));
    await initial.finishAuth(code);
    const session = openTransport();
    await client.connect(session);
    expect(session.protocolVersion).toBe('2025-11-25');
    expect((await client.listTools()).tools.map(tool => tool.name)).toEqual(['server_status']);
    expect((await client.callTool({ name: 'server_status', arguments: {} })).structuredContent).toMatchObject({ ok: true });
    expect(visits).toEqual(expect.arrayContaining(['POST /mcp 401', 'GET /.well-known/oauth-protected-resource/mcp 200',
      'GET /.well-known/oauth-authorization-server 200', 'POST /oauth/register 201', 'POST /oauth/token 200']));
  } finally {
    await client.close();
    await mf.dispose();
  }
});

it.each([false, true])('template OAuth and MCP with real KV and WRITE_TOOLS_ENABLED=%s', async enabled => {
  const mf = startMiniflare({ modules: true, script: bundle, compatibilityDate, kvNamespaces: ['OAUTH_KV'],
    bindings: { PUBLIC_ORIGIN: origin, OWNER_PASSPHRASE: passphrase, WRITE_TOOLS_ENABLED: String(enabled), TOKEN_SIGNING_SECRET: randomToken() } });
  const send = transport(mf);
  try {
    for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
      const res = await send(new Request(origin + path));
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ resource: origin + '/mcp', authorization_servers: [origin] });
    }
    const metadata = await send(new Request(origin + '/.well-known/oauth-authorization-server'));
    expect(await metadata.json()).toMatchObject({ issuer: origin, authorization_endpoint: origin + '/authorize',
      registration_endpoint: origin + '/oauth/register', token_endpoint: origin + '/oauth/token', code_challenge_methods_supported: ['S256'] });
    await oauthError(await send(registerRequest('https://unlisted.example.net/return')), 'invalid_redirect_uri');
    const client = await register(send);
    const pkce = randomToken(48);
    const tx = await consent(send, client, pkce);
    for (const flag of ['HttpOnly', 'SameSite=Lax', 'Secure', 'Path=/']) expect(tx.cookieHeader).toContain(flag);
    expect(tx.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(tx.headers.get('referrer-policy')).toBe('no-referrer');
    expect(tx.headers.get('cache-control')).toBe('no-store');
    expect((await send(approve(tx, [read], 'incorrect'))).status).toBe(403);
    expect((await send(approve(tx))).status).toBe(400);
    expect((await send(approve(await consent(send, client, pkce), []))).status).toBe(400);

    const scopes = enabled ? [read, write] : [read];
    const granted = await consent(send, client, pkce, [read, write]);
    const code = issuedCode(await send(approve(granted, [read, write])));
    await oauthError(await send(exchange(client, code, randomToken(48))), 'invalid_grant');
    const pair = await tokenPair(await send(exchange(client, code, pkce)));
    expect(pair.scope).toBe(scopes.join(' '));
    const header = `Bearer ${pair.access_token}`;
    const noAuth = await send(rpc('initialize'));
    expect(noAuth.status).toBe(401);
    expect(noAuth.headers.get('www-authenticate')).toContain(`resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`);
    const init = await send(rpc('initialize', { protocolVersion: '2025-06-18' }, header));
    expect(init.headers.get('mcp-session-id')).toBeTruthy();
    expect(await init.json()).toMatchObject({ result: { protocolVersion: '2025-06-18', serverInfo: { name: 'basic-mcp-worker' } } });
    const list = await (await send(rpc('tools/list', {}, header))).json<{ result: { tools: { name: string }[] } }>();
    expect(list.result.tools.map(t => t.name)).toEqual(enabled ? ['server_status', 'echo_note'] : ['server_status']);
    expect(await (await send(rpc('tools/call', { name: 'server_status' }, header))).json())
      .toMatchObject({ result: { structuredContent: { ok: true, scopes } } });
    const writeCall = { name: 'echo_note', arguments: { note: 'hello', confirmed: true } };
    expect(await (await send(rpc('tools/call', writeCall, header))).json()).toMatchObject({ result: {
      structuredContent: enabled ? { accepted: true, length: 5 } : { code: 'unknown_tool' },
    } });

    await oauthError(await send(refresh(client, pair.refresh_token, 'admin')), 'invalid_scope');
    const rotated = await tokenPair(await send(refresh(client, pair.refresh_token, read)));
    expect(rotated.scope).toBe(read);
    expect(rotated.refresh_token).not.toBe(pair.refresh_token);
    const narrowed = `Bearer ${rotated.access_token}`;
    expect(await (await send(rpc('tools/call', writeCall, narrowed))).json()).toMatchObject({ result: { isError: true } });
    expect((await send(post('/oauth/revoke', new URLSearchParams({ token: rotated.refresh_token })))).status).toBe(200);
    expect((await send(rpc('ping', {}, narrowed))).status).toBe(401);
    expect((await send(rpc('ping', {}, header))).status).toBe(401);

    // Use a live, independent grant so that replay is the sole reason for revocation.
    const replayCode = await issue(send, client, pkce);
    const live = await tokenPair(await send(exchange(client, replayCode, pkce)));
    expect((await send(rpc('ping', {}, `Bearer ${live.access_token}`))).status).toBe(200);
    await oauthError(await send(exchange(client, replayCode, pkce)), 'invalid_grant');
    expect((await send(rpc('ping', {}, `Bearer ${live.access_token}`))).status).toBe(401);
    await oauthError(await send(refresh(client, live.refresh_token)), 'invalid_grant');
  } finally { await mf.dispose(); }
});

it('workerd proxy delivers the first SSE event before upstream can emit the second', async () => {
  const proxy = await build({ stdin: { contents: `
    import { createMcpProxyHandler } from '@cf-mcp-kit/core';
    export default { fetch(req, env) {
      return createMcpProxyHandler({ upstreamUrl: 'https://upstream.example.org/mcp',
        upstreamHeaders: () => ({ 'x-test-subject': 'operator' }), fetchImpl: (url, init) => env.UPSTREAM.fetch(url, init)
      })(req, env, { subject: 'operator' });
    } };`, resolveDir: process.cwd() }, bundle: true, write: false, format: 'esm' });
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const mf = startMiniflare({ workers: [
    { name: 'proxy', modules: true, compatibilityDate, script: proxy.outputFiles[0]!.text, serviceBindings: { UPSTREAM: 'upstream' } },
    { name: 'upstream', modules: true, compatibilityDate, serviceBindings: { GATE: async () => { await barrier; return new RuntimeResponse(); } },
      script: `export default { async fetch(req, env) {
        const rpc = await req.json();
        if (rpc.method !== 'ping' || req.headers.get('x-test-subject') !== 'operator' || req.headers.has('authorization')) return new Response(null, {status: 400});
        const enc = new TextEncoder();
        const body = new ReadableStream({ async start(c) {
          c.enqueue(enc.encode('data: first\\n\\n'));
          await env.GATE.fetch('https://gate.example.org/');
          c.enqueue(enc.encode('data: second\\n\\n')); c.close();
        } });
        return new Response(body, { headers: { 'content-type': 'text/event-stream', 'mcp-session-id': req.headers.get('mcp-session-id') } });
      } };` },
  ] });
  try {
    const res = await mf.dispatchFetch(origin + '/mcp', { method: 'POST', headers: { 'mcp-session-id': 'session-7', authorization: 'Bearer local' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('text/event-stream');
    expect(res.headers.get('mcp-session-id')).toBe('session-7');
    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    let text = '';
    while (!text.includes('\n\n')) {
      const chunk = await reader.read();
      expect(chunk.done).toBe(false);
      text += decoder.decode(chunk.value, { stream: true });
    }
    expect(text).toBe('data: first\n\n');
    release();
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      text += decoder.decode(chunk.value, { stream: true });
    }
    expect(text + decoder.decode()).toBe('data: first\n\ndata: second\n\n');
  } finally { release(); await mf.dispose(); }
});
