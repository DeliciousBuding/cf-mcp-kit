import { expect } from 'vitest';
import { computeS256Challenge } from '@cf-mcp-kit/core';

export const origin = 'https://worker.example.org';
export const callback = 'https://chatgpt.com/callback';
export const read = 'demo:read';
export const write = 'demo:write';
export const passphrase: string = crypto.randomUUID();
export type Dispatch = (request: Request) => Promise<Response>;

export function post(path: string, body: URLSearchParams | string, headers?: Record<string, string>) {
  return new Request(origin + path, { method: 'POST', body, headers });
}

export function registerRequest(uri = callback) {
  return post('/oauth/register', JSON.stringify({ redirect_uris: [uri] }), { 'content-type': 'application/json' });
}

export async function register(send: Dispatch) {
  const res = await send(registerRequest());
  expect(res.status).toBe(201);
  const { client_id } = await res.json<{ client_id: string }>();
  expect(client_id).toEqual(expect.any(String));
  return client_id;
}

export async function authorization(client: string, verifier: string, scopes = [read]) {
  const url = new URL('/authorize', origin);
  url.search = new URLSearchParams({ response_type: 'code', client_id: client, redirect_uri: callback,
    resource: origin + '/mcp', state: 'return-state', scope: scopes.join(' '),
    code_challenge: await computeS256Challenge(verifier), code_challenge_method: 'S256' }).toString();
  return url;
}

export async function consent(send: Dispatch, client: string, verifier: string, scopes = [read]) {
  const response = await send(new Request(await authorization(client, verifier, scopes)));
  expect(response.status).toBe(200);
  const cookieHeader = response.headers.get('set-cookie') ?? '';
  const handle = (await response.text()).match(/name="handle" value="([^"]+)"/)?.[1];
  expect(handle).toBeTruthy();
  expect(cookieHeader).toMatch(/^__Host-cfmcp_consent=/);
  return { handle: handle!, cookie: cookieHeader.split(';')[0]!, cookieHeader, headers: response.headers };
}

export function approve(tx: { handle: string; cookie: string }, scopes = [read], password = passphrase) {
  const params = new URLSearchParams({ handle: tx.handle, decision: 'approve', passphrase: password });
  scopes.forEach(s => params.append('scope', s));
  return post('/authorize', params, tx.cookie ? { cookie: tx.cookie } : {});
}

export function issuedCode(res: Response) {
  expect(res.status).toBe(302);
  const url = new URL(res.headers.get('location')!);
  expect(url.origin + url.pathname).toBe(callback);
  expect(url.searchParams.get('iss')).toBe(origin);
  expect(url.searchParams.get('state')).toBe('return-state');
  const code = url.searchParams.get('code');
  expect(code).toBeTruthy();
  return code!;
}

export async function issue(send: Dispatch, client: string, verifier: string, scopes = [read]) {
  const tx = await consent(send, client, verifier, scopes);
  return issuedCode(await send(approve(tx, scopes)));
}

export function exchange(client: string, code: string, verifier: string) {
  return post('/oauth/token', new URLSearchParams({ grant_type: 'authorization_code', code, client_id: client,
    redirect_uri: callback, code_verifier: verifier }));
}

export function refresh(client: string, token: string, scope?: string) {
  return post('/oauth/token', new URLSearchParams({ grant_type: 'refresh_token', refresh_token: token,
    client_id: client, ...(scope === undefined ? {} : { scope }) }));
}

export async function tokenPair(response: Response) {
  expect(response.status).toBe(200);
  const pair = await response.json<{ access_token: string; refresh_token: string; scope: string }>();
  expect(pair).toMatchObject({ token_type: 'Bearer', access_token: expect.any(String), refresh_token: expect.any(String) });
  return pair;
}

export function rpc(method: string, params: unknown = {}, authorization?: string) {
  return post('/mcp', JSON.stringify({ id: 1, jsonrpc: '2.0', method, params }), {
    'content-type': 'application/json', ...(authorization === undefined ? {} : { authorization }),
  });
}

export async function oauthError(response: Response, error: string) {
  expect(response.status).toBe(400);
  const body = await response.json();
  expect(body).toMatchObject({ error });
  expect(body).not.toHaveProperty('access_token');
}
