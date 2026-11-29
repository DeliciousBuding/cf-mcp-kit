#!/usr/bin/env node
/**
 * Public repository hygiene & secret scanner for cf-mcp-kit and derived Workers.
 *
 * Usage:
 *   node scripts/secret-scan.mjs            # working tree only
 *   node scripts/secret-scan.mjs --history  # working tree + all git blob history
 *
 * Optional env:
 *   PRIVATE_DOMAIN=example.net              # flag any subdomain of a private deployment domain
 *
 * Exits 1 on any finding; matched values are redacted in output.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const ROOT = process.cwd();

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.wrangler',
  'dist',
  'coverage',
  '.worktrees',
]);

const SKIP_FILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'worker-configuration.d.ts',
  '.dev.vars',
  'wrangler.jsonc',
  'wrangler.toml',
]);

const SKIP_EXT = /\.(png|jpg|jpeg|gif|webp|ico|woff2?|ttf|zip|gz|tgz|pdf)$/i;

const extraPrefixes = (process.env.EXTRA_SECRET_PREFIXES ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter((s) => /^[A-Za-z0-9_-]{2,}$/.test(s));

const PATTERNS = [
  { name: 'cloudflare api token', re: /\bcfat_[A-Za-z0-9_-]{20,}/g },
  { name: 'github token', re: /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g },
  { name: 'private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g }, // # leak-guard-allow:LG-CCF1466D
  { name: 'aws access key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g },
  { name: 'openai key', re: /\bsk-[A-Za-z0-9]{20,}/g },
  ...(extraPrefixes.length > 0
    ? [
        {
          name: 'custom secret prefix',
          re: new RegExp(`\\b(?:${extraPrefixes.join('|')})_[A-Za-z0-9_-]{16,}`, 'g'),
        },
      ]
    : []),
  {
    name: 'real cloudflare kv/d1 id in example',
    re: /"(?:id|database_id)"\s*:\s*"[0-9a-f]{32}"/gi,
  },
  {
    name: 'local absolute path',
    re: /(?:[A-Za-z]:\\(?:Users|Code|Projects)\\|\/Users\/[A-Za-z0-9._-]+\/)/g,
  },
  ...(process.env.PRIVATE_DOMAIN?.trim()
    ? [
        {
          name: 'private deployment domain',
          re: new RegExp(
            `\\b[A-Za-z0-9-]+\\.${process.env.PRIVATE_DOMAIN.trim().replace(/\./g, '\\.')}\\b`,
            'gi',
          ),
        },
      ]
    : []),
  {
    name: 'personal email',
    re: /\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  { name: 'bearer literal', re: /\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*\b/g },
];

function redact(match) {
  if (match.length <= 8) return '***';
  return `${match.slice(0, 4)}...${match.slice(-3)} (len ${match.length})`;
}

function scanText(label, text, out) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    for (const pattern of PATTERNS) {
      pattern.re.lastIndex = 0;
      let match;
      while ((match = pattern.re.exec(line)) !== null) {
        out.push(`${label}:${i + 1} [${pattern.name}] ${redact(match[0])}`);
      }
    }
  }
}

function walk(dir, files) {
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry) || SKIP_FILES.has(entry)) continue;
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) walk(full, files);
    else if (!SKIP_EXT.test(entry)) files.push(full);
  }
}

function scanTree() {
  const out = [];
  const files = [];
  walk(ROOT, files);
  for (const file of files) {
    let text;
    try {
      text = readFileSync(file, 'utf8');
    } catch {
      continue;
    }
    scanText(relative(ROOT, file), text, out);
  }
  return out;
}

function scanHistory() {
  const out = [];
  try {
    execFileSync('git', ['rev-parse', '--verify', 'HEAD'], { stdio: 'ignore' });
  } catch {
    return out;
  }

  const blobs = execFileSync(
    'git',
    ['rev-list', '--objects', '--branches', '--tags', '--remotes', 'HEAD'],
    {
      encoding: 'utf8',
      maxBuffer: 256 * 1024 * 1024,
    },
  )
    .split('\n')
    .map((line) => line.trim().split(/\s+/))
    .filter((parts) => parts.length === 2);

  if (blobs.length === 0) return out;

  // Filter to blob objects only (avoids false positives on tagger emails in annotated tags)
  const types = new Map();
  const checked = execFileSync('git', ['cat-file', '--batch-check'], {
    input: blobs.map(([sha]) => sha).join('\n'),
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  for (const line of checked.split('\n')) {
    const [sha, type] = line.split(' ');
    if (sha && type) types.set(sha, type);
  }

  for (const [sha, name] of blobs) {
    if (types.get(sha) !== 'blob' || SKIP_EXT.test(name)) continue;
    if (SKIP_FILES.has(name.split('/').pop())) continue;
    let text;
    try {
      text = execFileSync('git', ['cat-file', '-p', sha], {
        encoding: 'utf8',
        maxBuffer: 32 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      continue;
    }
    scanText(`history:${name}`, text, out);
  }
  return out;
}

const findings = scanTree();
if (process.argv.includes('--history')) {
  findings.push(...scanHistory());
}

if (findings.length > 0) {
  console.error(`secret-scan: ${findings.length} finding(s)`);
  for (const finding of findings) console.error(`  ${finding}`);
  process.exit(1);
}
console.log('secret-scan: clean');
