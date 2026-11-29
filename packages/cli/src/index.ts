/**
 * Programmatic scaffold generator for creating a new Cloudflare Workers MCP project
 * from `templates/basic-mcp-worker` (KV) or `templates/d1-mcp-worker` (D1 atomic, zero KV writes).
 */

import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export type TemplateKind = 'basic' | 'd1';

export interface ScaffoldOptions {
  /** Target directory where the new worker project will be created */
  targetDir: string;
  /** Kebab-case Worker/package name, e.g. my-notes-mcp */
  name: string;
  /** Template flavor: 'd1' (recommended, atomic D1 + zero KV writes) or 'basic' (KV). Default: 'basic'. */
  template?: TemplateKind;
  /** Defaults to the first name segment if it is 2–25 characters, otherwise the first 25 characters of the name. */
  scopePrefix?: string;
  /** Canonical placeholder origin in wrangler.example.jsonc */
  publicOrigin?: string;
  /** Overwrite if targetDir already exists (default: false) */
  force?: boolean;
}

export interface ScaffoldResult {
  targetDir: string;
  name: string;
  template: TemplateKind;
  scopePrefix: string;
  files: string[];
}

const VALID_NAME_RE = /^[a-z][a-z0-9-]{1,48}$/;
const VALID_SCOPE_RE = /^[a-z][a-z0-9_-]{1,24}$/;

export function getTemplateDir(template: TemplateKind = 'basic'): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const folder = template === 'd1' ? 'd1-mcp-worker' : 'basic-mcp-worker';
  return resolve(here, '../dist/templates', folder);
}

export function scaffoldMcpWorker(options: ScaffoldOptions): ScaffoldResult {
  const name = options.name.trim();
  if (!VALID_NAME_RE.test(name)) {
    throw new Error(
      `Invalid worker name "${name}". Use lowercase kebab-case (2-49 chars, starting with a letter).`,
    );
  }

  const template: TemplateKind = options.template ?? 'basic';
  if (template !== 'basic' && template !== 'd1') {
    throw new Error(`Invalid template "${String(template)}". Use "basic" or "d1".`);
  }

  const firstSegment = name.split('-', 1)[0]!;
  const defaultScope = VALID_SCOPE_RE.test(firstSegment) ? firstSegment : name.slice(0, 25);
  const scopePrefix = (options.scopePrefix ?? defaultScope).trim();
  if (!VALID_SCOPE_RE.test(scopePrefix)) {
    throw new Error(`Invalid scopePrefix "${scopePrefix}". Use 2–25 characters starting with a lowercase letter, followed by lowercase letters, digits, _ or -.`);
  }

  const publicOrigin = (options.publicOrigin ?? `https://${name}.example.com`).replace(/\/+$/, '');
  const targetDir = resolve(options.targetDir);

  if (existsSync(targetDir) && !options.force) {
    throw new Error(`Target directory already exists: ${targetDir} (pass --force to overwrite)`);
  }

  const templateDir = getTemplateDir(template);
  if (!existsSync(templateDir)) {
    throw new Error(`Template directory not found: ${templateDir}`);
  }

  mkdirSync(targetDir, { recursive: true });
  cpSync(templateDir, targetDir, { recursive: true, force: Boolean(options.force) });

  const replacements: Array<[string, string]> = [
    ['basic-mcp-worker', name],
    ['d1-mcp-worker', name],
    ['my-mcp-worker', name],
    ['https://mcp.example.com', publicOrigin],
    ['demo:read', `${scopePrefix}:read`],
    ['demo:write', `${scopePrefix}:write`],
  ];

  const filesToPatch = [
    'package.json',
    'wrangler.example.jsonc',
    '.dev.vars.example',
    'src/index.ts',
  ];

  for (const rel of filesToPatch) {
    const filePath = join(targetDir, rel);
    if (!existsSync(filePath)) continue;
    let content = readFileSync(filePath, 'utf8');
    for (const [from, to] of replacements) {
      content = content.split(from).join(to);
    }
    writeFileSync(filePath, content, 'utf8');
  }

  const standaloneTsconfig = {
    compilerOptions: {
      target: 'ES2023',
      module: 'ESNext',
      moduleResolution: 'Bundler',
      lib: ['ES2023', 'WebWorker'],
      strict: true,
      noUncheckedIndexedAccess: true,
      skipLibCheck: true,
      noEmit: true,
      types: ['@cloudflare/workers-types'],
    },
    include: ['src/**/*.ts'],
  };
  writeFileSync(
    join(targetDir, 'tsconfig.json'),
    `${JSON.stringify(standaloneTsconfig, null, 2)}\n`,
    'utf8',
  );

  writeFileSync(
    join(targetDir, '.gitignore'),
    ['node_modules/', 'dist/', '.wrangler/', '.dev.vars', 'wrangler.jsonc', 'worker-configuration.d.ts', ''].join(
      '\n',
    ),
    'utf8',
  );

  const extraFiles = template === 'd1' ? ['migrations/0001_oauth_and_guards.sql'] : [];
  return {
    targetDir,
    name,
    template,
    scopePrefix,
    files: [...filesToPatch, ...extraFiles, 'tsconfig.json', '.gitignore'],
  };
}
