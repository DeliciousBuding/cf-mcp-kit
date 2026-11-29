#!/usr/bin/env node
/**
 * Minimal CLI entry point:
 *   cf-mcp-kit init <name> [--template basic|d1] [--dir <path>] [--scope <prefix>] [--origin <https://...>] [--force]
 *   cf-mcp-kit hash-password [passphrase]
 */

import { resolve } from 'node:path';
import { scaffoldMcpWorker, type TemplateKind } from './index.js';

function usage(): void {
  console.log(`cf-mcp-kit — Cloudflare Workers OAuth 2.1 + MCP Scaffolder

Usage:
  cf-mcp-kit init <name> [options]
  cf-mcp-kit hash-password [passphrase]

Options (init):
  --template <basic|d1>  Storage flavor: "d1" (atomic D1, zero KV writes) or "basic" (KV) [default: basic]
  --dir <path>           Target directory (default: ./<name>)
  --scope <prefix>       OAuth scope prefix (default: first name segment if 2–25 characters,
                         otherwise the first 25 characters of the name)
  --origin <url>         Placeholder PUBLIC_ORIGIN (default: https://<name>.example.com)
  --force                Overwrite existing directory
  -h, --help             Show this help
`);
}

async function hashPbkdf2(passphrase: string): Promise<string> {
  const iterations = 100_000;
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256),
  );
  const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');
  return `pbkdf2_sha256$${iterations}$${b64(salt)}$${b64(derived)}`;
}

async function main(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv.includes('-h') || argv.includes('--help')) {
    usage();
    return 0;
  }

  const [command, firstArg, ...rest] = argv;

  if (command === 'hash-password') {
    let passphrase = firstArg ?? '';
    if (!passphrase && !process.stdin.isTTY) {
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
      passphrase = Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
    }
    if (!passphrase || passphrase.length < 12) {
      console.error('Error: provide a passphrase of at least 12 characters (via argument or stdin).');
      return 1;
    }
    const hash = await hashPbkdf2(passphrase);
    console.log(hash);
    return 0;
  }

  if (command !== 'init' || !firstArg || firstArg.startsWith('-')) {
    console.error('Error: expected `init <name>` or `hash-password [passphrase]`.');
    usage();
    return 1;
  }

  let dir: string | undefined;
  let scopePrefix: string | undefined;
  let publicOrigin: string | undefined;
  let template: TemplateKind = 'basic';
  let force = false;

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i]!;
    if (arg === '--force') {
      force = true;
    } else if (arg === '--dir' && rest[i + 1]) {
      dir = rest[++i];
    } else if (arg === '--scope' && rest[i + 1]) {
      scopePrefix = rest[++i];
    } else if (arg === '--origin' && rest[i + 1]) {
      publicOrigin = rest[++i];
    } else if (arg === '--template' && rest[i + 1]) {
      const val = rest[++i];
      if (val !== 'basic' && val !== 'd1') {
        console.error(`Error: invalid --template "${val}" (use "basic" or "d1").`);
        return 1;
      }
      template = val;
    } else {
      console.error(`Unknown option: ${arg}`);
      return 1;
    }
  }

  try {
    const result = scaffoldMcpWorker({
      targetDir: resolve(dir ?? firstArg),
      name: firstArg,
      template,
      scopePrefix,
      publicOrigin,
      force,
    });
    console.log(`Created ${result.name} (${result.template}) at ${result.targetDir}`);
    console.log(`Scopes: ${result.scopePrefix}:read, ${result.scopePrefix}:write`);
    console.log('Next steps:');
    console.log('  1. cp wrangler.example.jsonc wrangler.jsonc');
    console.log('  2. cp .dev.vars.example .dev.vars');
    if (result.template === 'd1') {
      console.log('  3. npm install && npm run db:migrate:local && npm run dev');
    } else {
      console.log('  3. npm install && npm run dev');
    }
    return 0;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
